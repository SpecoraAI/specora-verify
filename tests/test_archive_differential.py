"""Every archive the verifier accepts unpacks to exactly the bytes it hashed.

The guarantee is the verifier's own extraction (``bundle verify
--extract-to``): for every accepted archive this test checks that it writes
exactly the files and folders the scan reported, byte for byte, with modes
0644 and 0755. As a second line of defence it also extracts each accepted
archive with Python ``zipfile``, Info-ZIP ``unzip``, ``bsdtar`` and, on
macOS, ``ditto`` and the system ``tar``, and requires each tool to exit 0
and write the same tree (files, their SHA-256, and folders, empty ones
included). Extractors run under a UTF-8 locale; ``bsdtar`` under the C
locale cannot write non-ASCII names at all.

A required extractor that is not installed fails the test. Set
``SPECORA_DIFFERENTIAL_PARTIAL=1`` to run with the tools that are present;
the run then reports which tools it skipped.

The corpus holds archives with one field changed from a valid archive,
seeded random combinations of such changes, archives written by common
tools, and the archives from earlier reviews that extracted differently.
Set ``SPECORA_ZIP_CORPUS`` to one or more folders (separated by the path
separator) of ``.zip`` files, searched recursively, to add them.
"""

from __future__ import annotations

import io
import locale
import os
import random
import shutil
import stat
import struct
import subprocess
import sys
import unicodedata
import warnings
import zipfile
import zlib
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from specora_verify.validators import extract as extract_module
from specora_verify.validators.extract import (
    DIR_MODE,
    FILE_MODE,
    UNSUPPORTED_PLATFORM,
    ExtractionError,
    extract_scanned,
)
from specora_verify.validators.zipscan import ArchiveScan, scan_archive
from tests.test_archive_names_and_streams import _lengths_but_no_distances
from tests.zipbuild import (
    NOTES,
    ROWS,
    U32,
    Member,
    build,
    bundle_of,
    extra,
    honest_members,
    sha256,
)

LIMIT = 1 << 30
PARTIAL = os.environ.get("SPECORA_DIFFERENTIAL_PARTIAL") == "1"
REQUIRED = ["python-zipfile", "unzip", "bsdtar"] + (
    ["ditto", "macos-tar"] if sys.platform == "darwin" else []
)


def _utf8_env() -> dict[str, str]:
    env = dict(os.environ)
    for name in ("C.UTF-8", "en_US.UTF-8", "C.utf8"):
        try:
            locale.setlocale(locale.LC_CTYPE, name)
        except locale.Error:
            continue
        else:
            locale.setlocale(locale.LC_CTYPE, "")
            env["LC_ALL"] = name
            break
    return env


ENV = _utf8_env()


def _python_extract(archive: Path, target: Path) -> int:
    with zipfile.ZipFile(archive) as zf:
        zf.extractall(target)
    return 0


def _tool(cmd: list[str]) -> Callable[[Path, Path], int]:
    def run(archive: Path, target: Path) -> int:
        argv = [part.format(zip=archive, dir=target) for part in cmd]
        proc = subprocess.run(
            argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False, env=ENV
        )
        return proc.returncode

    return run


def _extractors() -> dict[str, Callable[[Path, Path], int]]:
    found: dict[str, Callable[[Path, Path], int]] = {"python-zipfile": _python_extract}
    unzip = shutil.which("unzip")
    if unzip:
        found["unzip"] = _tool([unzip, "-o", "-q", "{zip}", "-d", "{dir}"])
    bsdtar = shutil.which("bsdtar")
    if bsdtar:
        found["bsdtar"] = _tool([bsdtar, "-xf", "{zip}", "-C", "{dir}"])
    if sys.platform == "darwin":
        if shutil.which("ditto"):
            found["ditto"] = _tool(["ditto", "-x", "-k", "{zip}", "{dir}"])
        if Path("/usr/bin/tar").exists():
            found["macos-tar"] = _tool(["/usr/bin/tar", "-xf", "{zip}", "-C", "{dir}"])
    return found


EXTRACTORS = _extractors()
MISSING = [name for name in REQUIRED if name not in EXTRACTORS]


@pytest.fixture(autouse=True)
def _required_extractors() -> None:
    if not MISSING:
        return
    if not PARTIAL:
        pytest.fail(
            "required extractors are not installed: " + ", ".join(MISSING) + " (install them, "
            "or set SPECORA_DIFFERENTIAL_PARTIAL=1 for a partial run)"
        )
    message = "partial differential run; skipped extractors: " + ", ".join(MISSING)
    print(message, file=sys.stderr)
    warnings.warn(message, stacklevel=1)


def _expected_tree(scan: ArchiveScan) -> dict[str, str]:
    """What an extraction must write: files (SHA-256) and every folder ("dir")."""
    tree: dict[str, str] = {}
    for name in scan.names:
        parts = name.rstrip("/").split("/")
        for depth in range(1, len(parts)):
            tree[unicodedata.normalize("NFC", "/".join(parts[:depth]))] = "dir"
        if name.endswith("/"):
            tree[unicodedata.normalize("NFC", name.rstrip("/"))] = "dir"
    for name, digest in scan.digests.items():
        tree[unicodedata.normalize("NFC", name)] = digest.sha256
    return tree


def _walk(
    root: Path, *, fix_modes: bool = False
) -> Iterator[tuple[str, str, int | None, os.stat_result]]:
    """Yield (relative name, entry name, parent folder descriptor, lstat) under ``root``.

    On POSIX this walks by descriptor, so names longer than the platform's
    path limit below a deep temporary folder can still be read. With
    ``fix_modes``, folders and files are made readable before they are used
    (an extractor may have copied restrictive bits from the archive).
    """
    if hasattr(os, "fwalk"):
        for dirpath, dirnames, filenames, dirfd in os.fwalk(root):
            rel_dir = Path(dirpath).relative_to(root)
            for name in dirnames + filenames:
                info = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
                if fix_modes and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                    os.chmod(name, 0o700 if stat.S_ISDIR(info.st_mode) else 0o600, dir_fd=dirfd)
                yield (rel_dir / name).as_posix(), name, dirfd, info
    else:
        for dirpath, dirnames, filenames in os.walk(root):
            for name in dirnames + filenames:
                path = Path(dirpath, name)
                info = path.lstat()
                if fix_modes and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                    path.chmod(0o700 if stat.S_ISDIR(info.st_mode) else 0o600)
                yield path.relative_to(root).as_posix(), str(path), None, info


def _read(name: str, dirfd: int | None) -> bytes:
    fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0),
                 dir_fd=dirfd)  # fmt: skip
    with os.fdopen(fd, "rb") as handle:
        return handle.read()


def _tree(root: Path, *, fix_modes: bool = True) -> dict[str, str]:
    """Everything under ``root``: NFC relative name -> SHA-256, "dir" or a kind."""
    # Permission bits are compared only for the verifier's own extraction;
    # the other tools' trees are made readable while walking.
    found: dict[str, str] = {}
    for rel, name, dirfd, info in _walk(root, fix_modes=fix_modes):
        rel = unicodedata.normalize("NFC", rel)
        if stat.S_ISLNK(info.st_mode):
            found[rel] = "symlink"
        elif stat.S_ISDIR(info.st_mode):
            found[rel] = "dir"
        elif not stat.S_ISREG(info.st_mode):
            found[rel] = "special"
        else:
            found[rel] = sha256(_read(name, dirfd))
    return found


def _modes(root: Path) -> list[str]:
    """Paths under ``root`` whose mode is not 0644 (files) or 0755 (folders)."""
    wrong = []
    for rel, _, _, info in _walk(root):
        mode = stat.S_IMODE(info.st_mode)
        want = DIR_MODE if stat.S_ISDIR(info.st_mode) else FILE_MODE
        if mode != want:
            wrong.append(f"{rel}: {oct(mode)}")
    return wrong


def _check_verifier_extraction(raw: bytes, scan: ArchiveScan, workdir: Path) -> list[str]:
    target = workdir / "specora-verify"
    if not extract_module._USE_DIR_FD:
        # Windows: the verifier refuses to extract at all, and creates nothing.
        try:
            extract_scanned(raw, scan, target)
        except ExtractionError as exc:
            if UNSUPPORTED_PLATFORM not in str(exc) or target.exists():
                return [f"specora-verify: refused otherwise: {exc}"]
            return []
        return ["specora-verify: extracted where extraction is refused"]
    try:
        written = extract_scanned(raw, scan, target)
    except Exception as exc:
        return [f"specora-verify: raised {type(exc).__name__}: {exc}"]
    problems = []
    if written != scan.names:
        problems.append("specora-verify: wrote a different list of names")
    if os.name == "posix":
        problems += [f"specora-verify: mode {m}" for m in _modes(target)]
    got = _tree(target, fix_modes=False)
    expected = _expected_tree(scan)
    if got != expected:
        diff = sorted(set(got.items()) ^ set(expected.items()))[:4]
        problems.append(f"specora-verify: {diff}")
    return problems


def _check_accepted(raw: bytes, workdir: Path) -> list[str]:
    """Extract an accepted archive with the verifier and every tool; return the differences."""
    scan = scan_archive(raw, LIMIT)
    if scan.errors:
        return []
    problems = _check_verifier_extraction(raw, scan, workdir)
    expected = _expected_tree(scan)
    archive = workdir / "a.zip"
    archive.write_bytes(raw)
    for tool, extract in EXTRACTORS.items():
        target = workdir / tool
        shutil.rmtree(target, ignore_errors=True)
        target.mkdir()
        try:
            code = extract(archive, target)
        except Exception as exc:  # an extractor refusing is a difference too
            problems.append(f"{tool}: raised {type(exc).__name__}: {exc}")
            continue
        if code != 0:
            problems.append(f"{tool}: exit {code}")
        got = _tree(target)
        if got != expected:
            diff = sorted(set(got.items()) ^ set(expected.items()))[:4]
            problems.append(f"{tool}: {diff}")
    return problems


# --- the generated corpus -------------------------------------------------

UT_LOCAL = extra(0x5455, b"\x03" + b"\x10\x20\x30\x40" * 2)
UT_CENTRAL = extra(0x5455, b"\x01" + b"\x10\x20\x30\x40")
UX = extra(0x7875, b"\x01\x04\xf5\x01\x00\x00\x04\x14\x00\x00\x00")


def _unicode_path(member: Member, path: bytes) -> bytes:
    """An Info-ZIP Unicode Path field whose CRC matches the member's name."""
    return extra(0x7075, b"\x01" + struct.pack("<I", zlib.crc32(member.raw_name)) + path)


def _apply(member: Member, change: dict) -> None:
    for key, value in change.items():
        setattr(member, key, value(member) if callable(value) else value)


MEMBER_CHANGES: dict[str, dict] = {
    "stored": {"method": 0},
    "level_bits": {"flags": 0x0002},
    "flag_04": {"flags": 0x0004},
    "flag_10": {"flags": 0x0010},
    "flag_20": {"flags": 0x0020},
    "flag_1000": {"flags": 0x1000},
    "descriptor": {"descriptor": "signed"},
    "descriptor_unsigned": {"descriptor": "unsigned"},
    "descriptor_64": {"descriptor": "signed64"},
    "extra_allowed": {"local_extra": UT_LOCAL + UX, "central_extra": UT_CENTRAL + UX},
    "extra_java": {"local_extra": extra(0xCAFE, b""), "central_extra": extra(0xCAFE, b"")},
    "extra_unicode_path": {"local_extra": lambda m: _unicode_path(m, b"other.txt")},
    "extra_unicode_path_central": {"central_extra": lambda m: _unicode_path(m, b"other.txt")},
    "extra_unicode_path_same": {
        "local_extra": lambda m: _unicode_path(m, m.raw_name),
        "central_extra": lambda m: _unicode_path(m, m.raw_name),
    },
    "extra_unix_attrs": {
        "local_extra": extra(0x6C78, b"\x05\x14\x03" + struct.pack("<I", 0xA1FF0000))
    },
    "extra_unknown": {"local_extra": extra(0x4242, b"abcd")},
    "extra_malformed": {"central_extra": b"\x55\x54\x09"},
    "mode_zero": {"mode": 0o644},
    "mode_dir": {"mode": stat.S_IFDIR | 0o755},
    "mode_link": {"mode": stat.S_IFLNK | 0o777},
    "mode_fifo": {"mode": stat.S_IFIFO | 0o644},
    "mode_setuid": {"mode": 0o104755},
    "mode_exec": {"mode": 0o100755},
    "dos_dir": {"dos": 0x10},
    "dos_archive": {"dos": 0x20},
    "dos_volume": {"dos": 0x08},
    "host_dos": {"system": 0, "mode": 0},
    "host_ntfs": {"system": 10},
    "host_macos": {"system": 19},
    "host_other": {"system": 15},
    "comment": {"comment": b"note"},
    "local_name": {"local": {"name": b"other.txt"}},
    "local_time": {"local": {"time": 0x6001}},
    "local_flags": {"local": {"flags": 0x0800}},
    "local_method": {"local": {"method": 0}},
    "local_crc": {"local": {"crc": 1}},
    "central_offset": {"central": {"offset": 1}},
}

NAME_SETS: dict[str, dict[str, bytes]] = {
    "ascii": {"notes.txt": NOTES},
    "utf8_nfc": {"café.txt": NOTES},
    "utf8_nfd": {"café.txt": NOTES},
    "case_collision": {"Notes.txt": NOTES, "notes.txt": ROWS},
    "folder_case": {"Dir/a.txt": NOTES, "dir/b.txt": ROWS},
    "dot_component": {"./notes.txt": NOTES},
    "dotdot": {"../notes.txt": NOTES},
    "reserved": {"COM¹.txt": NOTES},
    "long_component": {"a" * 256: NOTES},
    "invisible": {"no​tes.txt": NOTES},
    "nested": {"a/b/c/d.txt": NOTES, "a/b/e.txt": ROWS},
}

ARCHIVE_CHANGES: dict[str, dict] = {
    "plain": {},
    "zip64_consistent": {"zip64": {}, "end": {"cd_offset": U32}},
    "zip64_unneeded": {"zip64": {}},
    "zip64_disagrees": {"zip64": {"count": 1}, "end": {"cd_offset": U32}},
    "zip64_ext": {"zip64": {"ext": b"\x00" * 8}, "end": {"cd_offset": U32}},
    "archive_comment": {"comment": b"hello"},
    "bytes_before": {"before": b"#!/bin/sh\n"},
    "bytes_after": {"after": b"\x00" * 4},
}


def _single_changes() -> Iterator[tuple[str, bytes]]:
    for label, change in MEMBER_CHANGES.items():
        for index in (0, 1):
            members = honest_members()
            _apply(members[index], change)
            yield f"member{index}_{label}", build(members)
    for label, files in NAME_SETS.items():
        yield f"names_{label}", build(bundle_of(files))
        raw_members = bundle_of(files)
        for m in raw_members:
            if isinstance(m.name, str):
                m.name = m.name.encode("utf-8")  # no UTF-8 flag
        yield f"names_{label}_noflag", build(raw_members)
    for label, change in ARCHIVE_CHANGES.items():
        yield f"archive_{label}", build(honest_members(), **change)


def _random_combinations(count: int) -> Iterator[tuple[str, bytes]]:
    rng = random.Random(20261215)
    member_labels = sorted(MEMBER_CHANGES)
    for n in range(count):
        files = NAME_SETS[rng.choice(["ascii", "utf8_nfc", "nested"])]
        members = bundle_of(files)
        chosen = []
        for m in members:
            for _ in range(rng.randint(0, 2)):
                label = rng.choice(member_labels)
                chosen.append(label)
                _apply(m, MEMBER_CHANGES[label])
        archive_label = rng.choice(sorted(ARCHIVE_CHANGES))
        yield (
            f"random{n}_{archive_label}_{'+'.join(chosen)}",
            build(members, **ARCHIVE_CHANGES[archive_label]),
        )


def _review_archives() -> Iterator[tuple[str, bytes]]:
    """Archives that earlier reviews found extracting differently; all are refused now."""
    for system in (0, 3):
        files = {"ledger/++.ndjson": b"first\n", "ledger/\u00fc.ndjson": b"second, longer\n"}
        yield f"review_host{system}_pair", build(bundle_of(files, system=system))
        yield f"review_host{system}_cafe", build(bundle_of({"caf\u00e9.txt": NOTES}, system=system))
    yield "review_semi_pair", build(bundle_of({"notes.txt": b"a\n", "notes.txt;1": b"b\n"}))
    for name in ("notes.txt;", "notes.txt;123456", "x;1;2", "a/b;1"):
        yield f"review_semi_{name}", build(bundle_of({name: NOTES}))
    long_name = "/".join(["d" * 200] * 6)
    yield "review_long_path", build(bundle_of({long_name: NOTES}))
    yield "review_deep_path", build(bundle_of({"/".join(["d"] * 600): NOTES}))
    yield "review_namedfork", build(bundle_of({"a/..namedfork/rsrc": NOTES}))
    for hlit in (258, 286):
        members = bundle_of({"ledger/rows.ndjson": b"a" * 64})
        members[1].payload = _lengths_but_no_distances(hlit, b"a" * 64)
        yield f"review_deflate_nodist_{hlit}", build(members)
    for ch in ("\u034f", "\u3164", "\ufe0f", "\u2800"):
        yield f"review_invisible_{ord(ch):04x}", build(bundle_of({f"a{ch}b.txt": NOTES}))


def _external_corpus() -> Iterator[tuple[str, bytes]]:
    folders = os.environ.get("SPECORA_ZIP_CORPUS")
    if not folders:
        return
    for folder in folders.split(os.pathsep):
        for path in sorted(Path(folder).rglob("*.zip")):
            yield f"external_{path}", path.read_bytes()


def test_accepted_archives_unpack_to_the_hashed_bytes(tmp_path):
    corpus = [
        *_single_changes(),
        *_random_combinations(150),
        *_review_archives(),
        *_external_corpus(),
    ]
    accepted = 0
    failures = []
    for label, raw in corpus:
        scan = scan_archive(raw, LIMIT)  # never raises
        if scan.errors:
            continue
        accepted += 1
        workdir = tmp_path / str(accepted)
        workdir.mkdir()
        problems = _check_accepted(raw, workdir)
        if problems:
            failures.append(f"{label}: {problems}")
    print(f"accepted {accepted} of {len(corpus)} archives; extractors: specora-verify, "
          + ", ".join(EXTRACTORS))  # fmt: skip
    assert accepted >= 20, f"only {accepted} archives accepted; the corpus is too narrow"
    assert not failures, "\n".join(failures)


def test_the_corpus_reaches_refusals_for_every_kind_of_change():
    refused = sum(1 for _, raw in _single_changes() if scan_archive(raw, LIMIT).errors)
    assert refused >= 60


def test_every_review_archive_is_refused():
    accepted = [label for label, raw in _review_archives() if not scan_archive(raw, LIMIT).errors]
    # Host 3 with a non-ASCII name is the honest form of the DOS-host case.
    assert accepted == ["review_host3_pair", "review_host3_cafe"]


# --- archives written by common tools ------------------------------------

SOURCE = {
    "manifest.json": b'{"schema_version": "1.1.0"}\n',
    "ledger/rows.ndjson": ROWS * 20,
    "notes.txt": NOTES,
    "empty.txt": b"",
    "sub/deep/data.bin": bytes(range(256)) * 8,
    "café.txt": NOTES,
}
ASCII_ONLY = [name for name in SOURCE if name.isascii()]


def _write_source(root: Path) -> None:
    for name, content in SOURCE.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)


def _python_archives(root: Path, out: Path) -> dict[str, Path]:
    made = {}
    for label, method in (
        ("python_deflated", zipfile.ZIP_DEFLATED),
        ("python_stored", zipfile.ZIP_STORED),
    ):
        path = out / f"{label}.zip"
        with zipfile.ZipFile(path, "w", method) as zf:
            for name in SOURCE:
                zf.write(root / name, name)
        made[label] = path
    path = out / "python_zip64.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in SOURCE.items():
            with zf.open(name, "w", force_zip64=True) as f:
                f.write(content)
    made["python_zip64"] = path

    class Unseekable:
        def __init__(self) -> None:
            self.data = bytearray()

        def write(self, b: bytes) -> int:
            self.data += b
            return len(b)

        def flush(self) -> None:
            pass

    for label, method in (
        ("python_stream", zipfile.ZIP_DEFLATED),
        ("python_stream_stored", zipfile.ZIP_STORED),
    ):
        sink = Unseekable()
        with zipfile.ZipFile(sink, "w", method) as zf:  # type: ignore[arg-type]
            for name, content in SOURCE.items():
                zf.writestr(name, content)
        path = out / f"{label}.zip"
        path.write_bytes(bytes(sink.data))
        made[label] = path
    base = shutil.make_archive(str(out / "shutil"), "zip", root)
    made["shutil_make_archive"] = Path(base)
    # The documented way to write non-ASCII names on Windows: record Unix.
    path = out / "python_unix_host.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in SOURCE.items():
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (0o40755 if name.endswith("/") else 0o100644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, content)
    made["python_unix_host"] = path
    return made


# Python's zipfile records DOS on Windows (create_system 0), and a non-ASCII
# name from DOS is refused by rule (README, "Making a bundle"): only that.
_DOS_HOST_ON_WINDOWS = (
    "python_deflated",
    "python_stored",
    "python_zip64",
    "python_stream",
    "python_stream_stored",
    "shutil_make_archive",
)


def _refused_as_documented_on_windows(label: str, errors: list[str]) -> bool:
    return (
        sys.platform == "win32"
        and label in _DOS_HOST_ON_WINDOWS
        and errors == [e for e in errors if "café.txt" in e and "written on DOS" in e]
    )


def _tool_archives(root: Path, out: Path) -> dict[str, Path]:
    """Archives from installed tools, ASCII names only (see the module notes)."""
    made = {}
    names = ASCII_ONLY
    commands: dict[str, list[str] | str] = {}
    if shutil.which("zip"):
        commands["zip_r"] = ["zip", "-q", "-r", "{out}", *names]
        commands["zip_X9"] = ["zip", "-q", "-X", "-9", "{out}", *names]
        commands["zip_D0"] = ["zip", "-q", "-D", "-0", "{out}", *names]
        commands["zip_pipe"] = "zip -q - " + " ".join(names) + " | cat > {out}"
    if shutil.which("bsdtar"):
        commands["bsdtar"] = ["bsdtar", "--format", "zip", "-cf", "{out}", *names]
    if sys.platform == "darwin" and Path("/usr/bin/tar").exists():
        commands["macos_tar"] = ["/usr/bin/tar", "--format", "zip", "-cf", "{out}", *names]
    if shutil.which("jar"):
        commands["jar"] = ["jar", "cfM", "{out}", *names]
        commands["jar_cf"] = ["jar", "cf", "{out}", *names]
    if shutil.which("bsdtar"):
        commands["bsdtar_store"] = [
            "bsdtar", "--format", "zip", "--options", "zip:compression=store", "-cf", "{out}",
            *names,
        ]  # fmt: skip
    for label, cmd in commands.items():
        path = out / f"{label}.zip"
        if isinstance(cmd, str):
            subprocess.run(cmd.format(out=path), shell=True, cwd=root, check=True, timeout=60)
        else:
            argv = [part.format(out=path) for part in cmd]
            subprocess.run(argv, cwd=root, check=True, capture_output=True, timeout=60)
        made[label] = path
    if sys.platform == "darwin" and shutil.which("ditto"):
        ascii_root = out / "ascii-src"
        for name in names:
            target = ascii_root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(SOURCE[name])
        for label, args in (("ditto_norsrc", ["--norsrc"]), ("ditto", [])):
            path = out / f"{label}.zip"
            subprocess.run(
                ["ditto", "-c", "-k", *args, str(ascii_root), str(path)], check=True, timeout=60
            )
            made[label] = path
    return made


def test_archives_from_common_tools_are_accepted_and_unpack_identically(tmp_path):
    src = tmp_path / "src"
    out = tmp_path / "out"
    src.mkdir()
    out.mkdir()
    _write_source(src)
    archives = {**_python_archives(src, out), **_tool_archives(src, out)}
    failures = []
    for label, path in archives.items():
        raw = path.read_bytes()
        scan = scan_archive(raw, LIMIT)
        if scan.errors:
            # Plain ditto -c -k adds AppleDouble entries for files with
            # extended attributes; those are refused with a reason.
            if label == "ditto" and all("macOS metadata" in e for e in scan.errors):
                continue
            if _refused_as_documented_on_windows(label, scan.errors):
                continue
            failures.append(f"{label}: refused: {scan.errors}")
            continue
        workdir = tmp_path / f"x-{label}"
        workdir.mkdir()
        problems = _check_accepted(raw, workdir)
        if problems:
            failures.append(f"{label}: {problems}")
    assert not failures, "\n".join(failures)


def _without_utf8_flag(raw: bytes) -> bytes:
    """Clear flag bit 11 in the one local header and the one central record."""
    out = bytearray(raw)
    central = struct.unpack_from("<I", out, len(out) - 22 + 16)[0]
    for offset, field in ((0, 6), (central, 8)):
        (flags,) = struct.unpack_from("<H", out, offset + field)
        struct.pack_into("<H", out, offset + field, flags & ~0x0800)
    return bytes(out)


def test_non_ascii_names_without_the_utf8_flag_are_refused_with_a_reason():
    # Info-ZIP zip, ditto and bsdtar on macOS write such names as raw UTF-8
    # without flag bit 11; Python's zipfile then reads them as cp437 and
    # writes another file name. The verifier refuses them and says why. The
    # archive is built here, the same way on every platform: Python's zipfile
    # writes the name as UTF-8 with the flag, which is then cleared.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        info = zipfile.ZipInfo("café.txt", date_time=(2026, 1, 1, 0, 0, 0))
        info.create_system = 3  # Unix, where a non-ASCII name is otherwise accepted
        info.external_attr = 0o100644 << 16
        zf.writestr(info, b"x")
    flagged = buf.getvalue()
    unflagged = _without_utf8_flag(flagged)
    assert zipfile.ZipFile(io.BytesIO(unflagged)).infolist()[0].flag_bits & 0x0800 == 0
    assert scan_archive(flagged, LIMIT).errors == []
    errors = scan_archive(unflagged, LIMIT).errors
    assert any("UTF-8 flag" in e for e in errors), errors


@pytest.mark.skipif(not shutil.which("zip"), reason="Info-ZIP zip is not installed")
def test_a_zip_tool_non_ascii_name_gets_the_verdict_its_utf8_flag_calls_for(tmp_path):
    # Whether this platform's zip sets flag bit 11 for a non-ASCII name
    # varies. Without the flag the name must be refused with the reason; with
    # it, accepted under the same name.
    src = tmp_path / "src"
    src.mkdir()
    _write_source(src)
    path = tmp_path / "zip.zip"
    subprocess.run(["zip", "-q", "-r", str(path), "café.txt"], cwd=src, check=True)
    raw = path.read_bytes()
    (info,) = zipfile.ZipFile(io.BytesIO(raw)).infolist()
    flagged = bool(info.flag_bits & 0x0800)
    scan = scan_archive(raw, LIMIT)
    seen = f"flags {info.flag_bits:#06x}, name {info.filename!r}, errors {scan.errors}"
    if flagged or info.filename.isascii():
        assert scan.errors == [], seen
        assert scan.names == [info.filename], seen
    else:
        assert any("UTF-8 flag" in e for e in scan.errors), seen
