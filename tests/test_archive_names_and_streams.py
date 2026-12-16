"""More of the canonical subset: name hosts, name shapes, limits and deflate streams.

Each refused case is an archive that unzip tools extract differently from
the bytes the verifier hashes, or cannot extract at all. Each accepted case
is an archive common tools write.
"""

from __future__ import annotations

import io
import shutil
import subprocess
import time
import tracemalloc
import zipfile
import zlib
from pathlib import Path

import pytest

from specora_verify.cli import main
from specora_verify.validators.bundle import verify_bundle
from specora_verify.validators.zipscan import (
    MAX_DEPTH,
    MAX_ENTRIES,
    MAX_NAME_BYTES,
    scan_archive,
)
from tests.zipbuild import NOTES, Member, build, bundle_of, manifest

DOS, UNIX, NTFS, MACOS = 0, 3, 10, 19
LIMIT = 1 << 30


def _verify(tmp_path: Path, raw: bytes):
    path = tmp_path / "bundle.zip"
    path.write_bytes(raw)
    return verify_bundle(path)


def _refused(tmp_path: Path, raw: bytes, reason: str) -> None:
    result = _verify(tmp_path, raw)
    text = " ".join(result.errors)
    assert not result.valid, "archive was accepted"
    assert reason.lower() in text.lower(), text
    with pytest.raises(SystemExit) as exc:
        main(["bundle", "verify", str(tmp_path / "bundle.zip"), "--allow-unauthenticated"])
    assert exc.value.code == 2


def _accepted(tmp_path: Path, raw: bytes) -> None:
    result = _verify(tmp_path, raw)
    assert result.valid, result.errors


def _bundle(files: dict[str, bytes], **kw) -> bytes:
    return build(bundle_of(files, **kw))


# --- names under a DOS host ---------------------------------------------


@pytest.mark.parametrize("name", ["ü.txt", "café.txt", "文件/数据.txt"])
def test_non_ascii_name_from_a_dos_host_is_refused(tmp_path, name):
    _refused(tmp_path, _bundle({name: NOTES}, system=DOS), "DOS code page")


def test_dos_host_pair_that_unzip_writes_to_one_file_is_refused(tmp_path):
    files = {"ledger/++.ndjson": b"first\n", "ledger/ü.ndjson": b"second, different\n"}
    _refused(tmp_path, _bundle(files, system=DOS), "DOS code page")


def test_ascii_names_from_a_dos_host_are_accepted(tmp_path):
    _accepted(tmp_path, _bundle({"notes.txt": NOTES}, system=DOS))


@pytest.mark.parametrize("system", [UNIX, NTFS, MACOS])
def test_non_ascii_name_from_other_hosts_is_accepted(tmp_path, system):
    _accepted(tmp_path, _bundle({"café.txt": NOTES}, system=system))


def _jar() -> str | None:
    jar = shutil.which("jar")
    if jar is None:
        return None
    try:
        probe = subprocess.run([jar, "--version"], capture_output=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return jar if probe.returncode == 0 else None


def _jar_bundle(tmp_path: Path, files: dict[str, bytes], flags: str) -> Path:
    src = tmp_path / "src"
    for name, content in files.items():
        target = src / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    (src / "manifest.json").write_bytes(manifest(files))
    out = tmp_path / "bundle.zip"
    subprocess.run([_jar() or "jar", flags, str(out), "."], cwd=src, check=True, timeout=120)
    return out


@pytest.mark.skipif(_jar() is None, reason="jar is not installed")
def test_real_jar_with_non_ascii_names_is_refused(tmp_path):
    out = _jar_bundle(tmp_path, {"++.txt": b"row one\n", "ü.txt": b"second file\n"}, "cfM")
    result = verify_bundle(out)
    assert not result.valid
    assert "DOS code page" in " ".join(result.errors)


@pytest.mark.skipif(_jar() is None, reason="jar is not installed")
def test_real_jar_with_ascii_names_is_accepted(tmp_path):
    out = _jar_bundle(tmp_path, {"notes.txt": NOTES, "ledger/rows.ndjson": b"{}\n"}, "cfM")
    assert verify_bundle(out).valid


@pytest.mark.skipif(_jar() is None, reason="jar is not installed")
def test_real_jar_with_its_own_manifest_folder_is_in_the_subset(tmp_path):
    # Plain "jar cf" adds META-INF/ (a deflated, empty directory entry) and
    # META-INF/MANIFEST.MF. The archive is in the subset; bundle verify still
    # refuses it unless the bundle manifest lists MANIFEST.MF.
    out = _jar_bundle(tmp_path, {"notes.txt": NOTES}, "cf")
    scan = scan_archive(out.read_bytes(), LIMIT)
    assert scan.errors == []
    assert "META-INF/MANIFEST.MF" in scan.digests
    result = verify_bundle(out)
    assert not result.valid
    assert "not listed" in " ".join(result.errors)


# --- name shapes ---------------------------------------------------------


@pytest.mark.parametrize(
    "name", ["notes.txt;1", "notes.txt;", "notes.txt;123456", "x;1;2", "a;1/b.txt"]
)
def test_version_suffix_is_refused(tmp_path, name):
    _refused(tmp_path, _bundle({name: NOTES}), "';' and digits")


def test_pair_that_unzip_writes_to_one_file_is_refused(tmp_path):
    _refused(tmp_path, _bundle({"notes.txt": b"a\n", "notes.txt;1": b"b\n"}), "';' and digits")


def test_semicolon_inside_a_name_is_accepted(tmp_path):
    _accepted(tmp_path, _bundle({"a;b.txt": NOTES, "c;1x.txt": NOTES}))


@pytest.mark.parametrize("name", ["a/..namedfork/rsrc", "..namedfork", "..data/x.txt"])
def test_component_starting_with_two_dots_is_refused(tmp_path, name):
    _refused(tmp_path, _bundle({name: NOTES}), "'..'")


@pytest.mark.parametrize("name", ["PROGRA~1/x.txt", "LONGNA~1.TXT", "a~12"])
def test_windows_short_name_form_is_refused(tmp_path, name):
    _refused(tmp_path, _bundle({name: NOTES}), "short-name")


@pytest.mark.parametrize("name", ["$MFT", "$Extend/x.txt", "$mftmirr"])
def test_ntfs_metadata_name_is_refused(tmp_path, name):
    _refused(tmp_path, _bundle({name: NOTES}), "NTFS metadata")


def test_tilde_names_that_are_not_short_names_are_accepted(tmp_path):
    _accepted(tmp_path, _bundle({"a~b.txt": NOTES, "backup~": NOTES, "longername~1.txt": NOTES}))


@pytest.mark.parametrize(
    "ch",
    [
        "͏",
        "ㅤ",
        "ᅟ",
        "ᅠ",
        "ﾠ",
        "︀",
        "️",
        "\U000e0100",
        "⠀",
        "᠋",
        "឴",
    ],
)
def test_invisible_characters_are_refused(tmp_path, ch):
    _refused(tmp_path, _bundle({f"a{ch}b.txt": NOTES}), "invisible")


# --- length and depth ----------------------------------------------------


def _name_of(total_bytes: int) -> str:
    parts = []
    remaining = total_bytes
    while remaining > 0:
        take = min(200, remaining)
        parts.append("d" * take)
        remaining -= take + 1
    name = "/".join(parts)
    return name[:total_bytes]


def test_name_at_the_length_limit_is_accepted(tmp_path):
    name = _name_of(MAX_NAME_BYTES)
    assert len(name.encode()) == MAX_NAME_BYTES
    _accepted(tmp_path, _bundle({name: NOTES}))


def test_name_over_the_length_limit_is_refused(tmp_path):
    _refused(tmp_path, _bundle({_name_of(MAX_NAME_BYTES + 1): NOTES}), "longer than 512")


def test_the_stated_limits():
    # Stated in docs/migration-2.0.md. 512 bytes leaves room for the folder a
    # path-based unzip tool writes into: macOS refuses paths over 1024 bytes.
    assert MAX_NAME_BYTES == 512
    assert MAX_DEPTH == 32
    assert MAX_ENTRIES == 100_000


@pytest.mark.skipif(not hasattr(__import__("os"), "fwalk"), reason="POSIX path limits")
def test_python_zipfile_writes_the_longest_name_below_a_400_byte_folder(tmp_path):
    name = _name_of(MAX_NAME_BYTES)
    folder = tmp_path
    while len(str(folder).encode()) < 400:
        folder = folder / ("t" * 50)
    folder.mkdir(parents=True)
    raw = _bundle({name: NOTES})
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        zf.extractall(folder)
    assert (folder / name).read_bytes() == NOTES


def test_an_archive_with_no_entries_is_refused(tmp_path):
    raw = b"PK\x05\x06" + b"\x00" * 18
    assert "no entries" in " ".join(scan_archive(raw, LIMIT).errors)
    _refused(tmp_path, raw, "no entries")


def test_more_entries_than_the_limit_are_refused_before_reading_them():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        for i in range(MAX_ENTRIES + 1):
            zf.writestr(f"d/{i}", b"")
    raw = buf.getvalue()
    started = time.perf_counter()
    errors = scan_archive(raw, LIMIT).errors
    assert "more than 100000 entries" in " ".join(errors), errors
    assert time.perf_counter() - started < 1.0


def test_name_at_the_depth_limit_is_accepted(tmp_path):
    _accepted(tmp_path, _bundle({"/".join(["d"] * MAX_DEPTH): NOTES}))


def test_name_over_the_depth_limit_is_refused(tmp_path):
    _refused(tmp_path, _bundle({"/".join(["d"] * (MAX_DEPTH + 1)): NOTES}), "deep")


def test_component_over_255_bytes_is_refused(tmp_path):
    _refused(tmp_path, _bundle({"a" * 256: NOTES}), "255")


def _measure(raw: bytes) -> tuple[float, int, list[str]]:
    tracemalloc.start()
    start = time.perf_counter()
    try:
        scan = scan_archive(raw, LIMIT)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return time.perf_counter() - start, peak, scan.errors


def test_very_deep_names_are_refused_in_bounded_time_and_memory():
    # One name with 32,767 components (the review's deep case) and four of them.
    deep = "/".join(["d"] * 32767)
    for copies in (1, 4):
        members = [Member(f"{i}/{deep}", b"x", method=0) for i in range(copies)]
        raw = build(members)
        elapsed, peak, errors = _measure(raw)
        assert errors and ("longer than" in errors[0] or "deep" in errors[0])
        assert len(errors[0]) < 600  # the message shows a shortened name
        assert elapsed < 2.0, elapsed
        # Bound: under 32 MiB of Python allocations beyond the archive itself.
        assert peak < 32 * 1024 * 1024, peak


def test_many_names_at_the_limits_are_checked_in_linear_time_and_memory():
    # 4,000 entries, each 31 folders deep and close to the 512-byte limit:
    # every prefix is distinct, which made the old prefix sets quadratic.
    members = []
    for i in range(4000):
        parts = [f"{i:04d}{'x' * 11}"] * 31 + [f"f{i}"]
        members.append(Member("/".join(parts), b"x", method=0))
    raw = build(members)
    elapsed, peak, errors = _measure(raw)
    assert errors == []
    assert elapsed < 10.0, elapsed
    # Bound: peak Python allocations under 20 times the archive size.
    assert peak < 20 * len(raw), (peak, len(raw))


# --- deflate streams -----------------------------------------------------


class _BitWriter:
    def __init__(self) -> None:
        self.value = 0
        self.count = 0

    def bits(self, value: int, n: int) -> None:
        self.value |= value << self.count
        self.count += n

    def code(self, code: int, n: int) -> None:
        # Huffman codes are written most significant bit first.
        for i in range(n - 1, -1, -1):
            self.bits((code >> i) & 1, 1)

    def data(self) -> bytes:
        return self.value.to_bytes((self.count + 7) // 8, "little")


def _lengths_but_no_distances(hlit: int, content: bytes) -> bytes:
    """A dynamic block declaring ``hlit`` literal/length codes and only zero-length
    distance codes; it encodes ``content`` (one repeated byte) with literals."""
    assert len(set(content)) == 1
    byte = content[0]
    w = _BitWriter()
    w.bits(1, 1)  # final block
    w.bits(2, 2)  # dynamic
    w.bits(hlit - 257, 5)
    w.bits(0, 5)  # one distance code
    order = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15)
    cl_lengths = {0: 1, 1: 2, 2: 2}  # code-length code: 0 -> "0", 1 -> "10", 2 -> "11"
    cl_codes = {0: (0, 1), 1: (2, 2), 2: (3, 2)}
    w.bits(18 - 4, 4)  # 18 code-length code lengths, through symbol 1
    for symbol in order[:18]:
        w.bits(cl_lengths.get(symbol, 0), 3)
    # Literal/length lengths: the byte 1, end-of-block 2, symbol 257 2, rest 0.
    lit = [0] * hlit
    lit[byte], lit[256], lit[257] = 1, 2, 2
    for n in [*lit, 0]:  # then the single distance code length, 0
        w.code(*cl_codes[n])
    for _ in content:
        w.code(0, 1)  # the byte: code "0"
    w.code(2, 2)  # end of block: code "10"
    return w.data()


@pytest.mark.parametrize("hlit", [258, 286])
def test_length_codes_without_distance_codes_are_refused(tmp_path, hlit):
    content = b"a" * 64
    stream = _lengths_but_no_distances(hlit, content)
    assert zlib.decompressobj(-15).decompress(stream) == content  # zlib alone accepts it
    files = {"ledger/rows.ndjson": content}
    members = bundle_of(files)
    members[1].payload = stream
    _refused(tmp_path, build(members), "no distance codes")


def test_huffman_only_stream_is_accepted(tmp_path):
    content = b"abcabcabd" * 20
    c = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zlib.Z_HUFFMAN_ONLY)
    files = {"ledger/rows.ndjson": content}
    members = bundle_of(files)
    members[1].payload = c.compress(content) + c.flush()
    _accepted(tmp_path, build(members))


# --- honest archives that were refused before ----------------------------


def test_exactly_65535_entries_without_zip64_is_in_the_subset():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        for i in range(65535):
            zf.writestr(f"d/{i}", b"")
    raw = buf.getvalue()
    assert raw[-22 + 10 : -22 + 12] == b"\xff\xff"  # count written as 65,535
    assert b"PK\x06\x06" not in raw[-200:]  # no ZIP64 end record
    assert scan_archive(raw, LIMIT).errors == []


class _Unseekable(io.RawIOBase):
    def __init__(self) -> None:
        self.buf = bytearray()

    def writable(self) -> bool:
        return True

    def write(self, b) -> int:  # type: ignore[override]
        self.buf += b
        return len(b)


def test_stored_entries_written_to_a_stream_are_accepted(tmp_path):
    files = {"notes.txt": NOTES, "ledger/rows.ndjson": b"{}\n"}
    out = _Unseekable()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("manifest.json", manifest(files))
        for name, content in files.items():
            zf.writestr(name, content)
    raw = bytes(out.buf)
    assert b"PK\x07\x08" in raw  # data descriptors were written
    _accepted(tmp_path, raw)


def test_stored_entry_with_descriptor_whose_data_holds_the_signature_is_refused(tmp_path):
    files = {"notes.txt": b"before PK\x07\x08 after\n"}
    members = bundle_of(files, method=0)
    members[1].descriptor = "signed"
    _refused(tmp_path, build(members), "descriptor signature")


def test_deflated_empty_directory_entry_is_accepted(tmp_path):
    members = bundle_of({"notes.txt": NOTES})
    members.append(Member("docs/", b"", method=8))
    _accepted(tmp_path, build(members))


def test_deflated_directory_entry_with_content_is_refused(tmp_path):
    members = bundle_of({"notes.txt": NOTES})
    members.append(Member("docs/", b"", method=8, payload=zlib.compress(b"x")[2:-4]))
    _refused(tmp_path, build(members), "more bytes")
