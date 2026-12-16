"""bundle verify reads an archive the way every common unzip tool would.

Python's zipfile reads an entry through the central directory. Info-ZIP
``unzip`` and macOS ``ditto`` read it through the entry's local header. When
the two disagree, the bytes the verifier hashes are not the bytes a person
unpacks, so every such archive must fail, even with --allow-unauthenticated.

The archives below are written by a small writer in this file, so the local
header and the central directory can be set independently.
"""

from __future__ import annotations

import io
import json
import shutil
import stat
import struct
import subprocess
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from specora_verify.cli import main
from specora_verify.hash import sha256_hex
from specora_verify.validators.bundle import (
    DEFAULT_MAX_UNCOMPRESSED_BYTES,
    verify_bundle,
)

ROWS = b"".join(b'{"id":"%d","decision":"deny"}\n' % i for i in range(1, 6))
ADDED_ROW = b'{"id":"6","decision":"allow","note":"row added later"}\n'


def _manifest(files: dict[str, bytes]) -> bytes:
    return json.dumps(
        {
            "schema_version": "1.1.0",
            "bundle_created_at": "2026-03-01T00:00:00Z",
            "artifacts": [
                {"name": n, "sha256": sha256_hex(c), "size_bytes": len(c)} for n, c in files.items()
            ],
        },
        sort_keys=True,
    ).encode()


def _deflate(data: bytes, level: int = 9) -> bytes:
    c = zlib.compressobj(level, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


@dataclass
class Entry:
    """One archive entry. ``local`` overrides fields in the local header only."""

    name: str
    data: bytes
    method: int
    crc: int
    csize: int
    usize: int
    flags: int = 0
    mode: int = stat.S_IFREG | 0o644
    trailer: bytes = b""
    local: dict[str, Any] = field(default_factory=dict)


def entry(name: str, content: bytes, method: int = 0, **kw: Any) -> Entry:
    data = _deflate(content) if method == 8 else content
    return Entry(
        name=name,
        data=data,
        method=method,
        crc=zlib.crc32(content),
        csize=len(data),
        usize=len(content),
        **kw,
    )


def build(
    entries: list[Entry],
    *,
    count: int | None = None,
    comment: bytes = b"",
    gap_after: dict[int, bytes] | None = None,
) -> bytes:
    out = bytearray()
    central = bytearray()
    for index, e in enumerate(entries):
        offset = len(out)
        flags = e.flags | (0x0800 if not e.name.isascii() else 0)
        loc = {
            "name": e.name.encode(),
            "method": e.method,
            "flags": flags,
            "crc": e.crc,
            "csize": e.csize,
            "usize": e.usize,
            "extra": b"",
            **e.local,
        }
        out += struct.pack(
            "<4sHHHHHIIIHH",
            b"PK\x03\x04",
            20,
            loc["flags"],
            loc["method"],
            0,
            0x21,
            loc["crc"],
            loc["csize"],
            loc["usize"],
            len(loc["name"]),
            len(loc["extra"]),
        )
        out += loc["name"] + loc["extra"] + e.data + e.trailer
        if gap_after and index in gap_after:
            out += gap_after[index]
        name = e.name.encode()
        central += struct.pack(
            "<4sHHHHHHIIIHHHHHII",
            b"PK\x01\x02",
            0x0314,
            20,
            flags,
            e.method,
            0,
            0x21,
            e.crc,
            e.csize,
            e.usize,
            len(name),
            0,
            0,
            0,
            0,
            e.mode << 16,
            offset,
        )
        central += name
    start = len(out)
    out += central
    n = len(entries) if count is None else count
    out += struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, n, n, len(central), start, len(comment))
    out += comment
    return bytes(out)


def honest(extra_entries: list[Entry] | None = None, *, method: int = 0) -> list[Entry]:
    files = {"ledger/rows.ndjson": ROWS}
    return [
        entry("manifest.json", _manifest(files)),
        entry("ledger/rows.ndjson", ROWS, method),
        *(extra_entries or []),
    ]


def _run(tmp_path: Path, data: bytes, capsys, *extra: str) -> tuple[bool, int, str]:
    path = tmp_path / "b.zip"
    path.write_bytes(data)
    valid = verify_bundle(path).valid
    with pytest.raises(SystemExit) as exc:
        main(["bundle", "verify", str(path), "--allow-unauthenticated", *extra])
    captured = capsys.readouterr()
    return valid, int(exc.value.code or 0), captured.out + captured.err


def _fails(tmp_path: Path, data: bytes, capsys, *extra: str) -> str:
    valid, code, out = _run(tmp_path, data, capsys, *extra)
    assert not valid, out
    assert code == 2, out
    assert "INTERNAL_ERROR" not in out, out
    return out


# --- controls ------------------------------------------------------------


@pytest.mark.parametrize("method", [0, 8])
def test_hand_built_honest_archive_passes(method, tmp_path, capsys):
    valid, code, out = _run(tmp_path, build(honest(method=method)), capsys)
    assert valid and code == 0, out


# --- M1: local header and central directory must agree --------------------


def test_trailing_row_hidden_after_deflate_stream_fails(tmp_path, capsys):
    """Central directory: deflated, five rows. Local header: stored, six rows."""
    data = _deflate(ROWS, level=0) + ADDED_ROW
    ledger = Entry(
        name="ledger/rows.ndjson",
        data=data,
        method=8,
        crc=zlib.crc32(ROWS),
        csize=len(data),
        usize=len(ROWS),
        local={"method": 0, "crc": zlib.crc32(data), "usize": len(data)},
    )
    entries = [entry("manifest.json", _manifest({"ledger/rows.ndjson": ROWS})), ledger]
    _fails(tmp_path, build(entries), capsys)


@pytest.mark.parametrize(
    ("field_name", "value"),
    [
        ("method", 8),
        ("crc", 0x12345678),
        ("csize", 30),
        ("usize", 30),
        ("flags", 0x0002),
        ("name", b"ledger/rows.ndjsoX"),
    ],
)
def test_local_header_field_differs_from_central_directory(field_name, value, tmp_path, capsys):
    entries = honest()
    entries[1].local[field_name] = value
    out = _fails(tmp_path, build(entries), capsys)
    assert "local header" in out.lower(), out


def test_end_record_entry_count_differs_from_directory(tmp_path, capsys):
    _fails(tmp_path, build(honest(), count=1), capsys)


def test_central_directory_declares_huge_size_for_small_entry(tmp_path, capsys):
    entries = honest()
    entries[1].usize = 4 * 1024**3 - 1
    entries[1].local["usize"] = entries[1].usize
    _fails(tmp_path, build(entries), capsys)


def test_stored_entry_with_hidden_tail_fails(tmp_path, capsys):
    entries = honest()
    entries[1].data = ROWS + ADDED_ROW
    entries[1].csize = len(entries[1].data)
    _fails(tmp_path, build(entries), capsys)


def test_bytes_after_deflate_stream_fail_even_when_headers_agree(tmp_path, capsys):
    entries = honest(method=8)
    entries[1].data += ADDED_ROW
    entries[1].csize = len(entries[1].data)
    _fails(tmp_path, build(entries), capsys)


def test_entry_whose_data_does_not_match_its_crc_fails_cleanly(tmp_path, capsys):
    entries = honest()
    entries[1].crc ^= 1
    _fails(tmp_path, build(entries), capsys)


def test_encrypted_entry_fails_cleanly(tmp_path, capsys):
    entries = honest()
    entries[1].flags = 0x0001
    _fails(tmp_path, build(entries), capsys)


def test_unsupported_compression_method_fails(tmp_path, capsys):
    entries = honest()
    entries[1].method = 12
    _fails(tmp_path, build(entries), capsys)


def test_free_bytes_after_data_descriptor_fail(tmp_path, capsys):
    entries = honest()
    e = entries[1]
    e.flags = 0x0008
    e.local.update({"crc": 0, "csize": 0, "usize": 0})
    e.trailer = struct.pack("<4sIII", b"PK\x07\x08", e.crc, e.csize, e.usize) + b"\0" * 16
    _fails(tmp_path, build(entries), capsys)


def test_data_descriptor_that_disagrees_with_central_directory_fails(tmp_path, capsys):
    entries = honest()
    e = entries[1]
    e.flags = 0x0008
    e.local.update({"crc": 0, "csize": 0, "usize": 0})
    e.trailer = struct.pack("<4sIII", b"PK\x07\x08", e.crc, e.csize, e.usize + 1)
    _fails(tmp_path, build(entries), capsys)


def test_good_data_descriptor_passes(tmp_path, capsys):
    # Data descriptors are accepted on deflated entries only.
    entries = honest(method=8)
    e = entries[1]
    e.flags = 0x0008
    e.local.update({"crc": 0, "csize": 0, "usize": 0})
    e.trailer = struct.pack("<4sIII", b"PK\x07\x08", e.crc, e.csize, e.usize)
    valid, code, out = _run(tmp_path, build(entries), capsys)
    assert valid and code == 0, out


def test_large_local_extra_field_fails(tmp_path, capsys):
    entries = honest()
    entries[1].local["extra"] = struct.pack("<HH", 0x6666, 2048) + b"A" * 2048
    _fails(tmp_path, build(entries), capsys)


def test_malformed_local_extra_field_fails(tmp_path, capsys):
    entries = honest()
    entries[1].local["extra"] = struct.pack("<HH", 0x5455, 40) + b"\0" * 5
    _fails(tmp_path, build(entries), capsys)


def test_bytes_between_entries_fail(tmp_path, capsys):
    _fails(tmp_path, build(honest(), gap_after={0: b"hidden"}), capsys)


def test_second_end_record_in_comment_fails(tmp_path, capsys):
    inner = build(honest())
    _fails(tmp_path, build(honest(), comment=inner[-22:]), capsys)


def test_whole_second_archive_in_comment_fails(tmp_path, capsys):
    inner = build(honest())
    _fails(tmp_path, build(honest(), comment=inner), capsys)


def test_two_directory_records_sharing_one_local_header_fail(tmp_path, capsys):
    raw = build(honest() + [entry("other.txt", ROWS)])
    zf = zipfile.ZipFile(io.BytesIO(raw))
    start = zf.start_dir
    central = raw[start:]
    # Point the third central record at the second entry's local header.
    third = central.find(b"PK\x01\x02", central.find(b"PK\x01\x02", 4) + 4)
    second_offset = zf.infolist()[1].header_offset
    patched = bytearray(raw)
    struct.pack_into("<I", patched, start + third + 42, second_offset)
    _fails(tmp_path, bytes(patched), capsys)


# --- S1: entry types, permissions and names ------------------------------


@pytest.mark.parametrize(
    "mode",
    [
        stat.S_IFIFO | 0o644,
        stat.S_IFCHR | 0o644,
        stat.S_IFBLK | 0o644,
        stat.S_IFSOCK | 0o644,
        stat.S_IFREG | stat.S_ISUID | 0o755,
        stat.S_IFREG | stat.S_ISGID | 0o755,
    ],
)
def test_special_entry_types_and_setid_bits_fail(mode, tmp_path, capsys):
    files = {"ledger/rows.ndjson": ROWS, "x": b"x"}
    entries = [
        entry("manifest.json", _manifest(files)),
        entry("ledger/rows.ndjson", ROWS),
        entry("x", b"x", mode=mode),
    ]
    _fails(tmp_path, build(entries), capsys)


@pytest.mark.parametrize(
    "name",
    [
        "a.txt:stream",
        "CON",
        "nul.txt",
        "dir/aux.json",
        "com1",
        "LPT9.log",
        "trailing.",
        "trailing ",
        "new\nline",
        "carriage\rreturn",
        "tab\there",
        "right‮to-left",
        "a<b",
        "a>b",
        'a"b',
        "a|b",
        "a?b",
        "a*b",
    ],
)
def test_windows_hostile_names_fail(name, tmp_path, capsys):
    files = {"ledger/rows.ndjson": ROWS, name: b"x"}
    entries = [
        entry("manifest.json", _manifest(files)),
        entry("ledger/rows.ndjson", ROWS),
        entry(name, b"x"),
    ]
    out = _fails(tmp_path, build(entries), capsys)
    assert "unsafe" in out.lower(), out


def test_names_equal_after_unicode_normalization_fail(tmp_path, capsys):
    nfc = unicodedata.normalize("NFC", "café.txt")
    nfd = unicodedata.normalize("NFD", nfc)
    assert nfc != nfd
    files = {nfc: b"1", nfd: b"2"}
    entries = [entry("manifest.json", _manifest(files)), entry(nfc, b"1"), entry(nfd, b"2")]
    _fails(tmp_path, build(entries), capsys)


def test_file_beside_directory_of_same_name_fails(tmp_path, capsys):
    files = {"a": b"1", "a/b": b"2"}
    entries = [entry("manifest.json", _manifest(files)), entry("a", b"1"), entry("a/b", b"2")]
    _fails(tmp_path, build(entries), capsys)


def test_plain_names_with_spaces_and_unicode_pass(tmp_path, capsys):
    files = {"ledger/rows ndjson.txt": b"1", "notes/café.txt": b"2"}
    entries = [entry("manifest.json", _manifest(files))] + [entry(n, c) for n, c in files.items()]
    valid, code, out = _run(tmp_path, build(entries), capsys)
    assert valid and code == 0, out


# --- S2: size limit -------------------------------------------------------


def test_default_limit_is_one_gibibyte():
    assert DEFAULT_MAX_UNCOMPRESSED_BYTES == 1024**3


def _zeros_bundle(size: int) -> bytes:
    zeros = bytes(size)
    files = {"ledger/zeros.bin": zeros}
    return build([entry("manifest.json", _manifest(files)), entry("ledger/zeros.bin", zeros, 8)])


def test_archive_over_the_limit_fails_and_option_raises_it(tmp_path, capsys):
    data = _zeros_bundle(2_000_000)
    _, code, out = _run(tmp_path, data, capsys, "--max-uncompressed-bytes", "1000000")
    assert code == 2, out
    assert "--max-uncompressed-bytes" in out, out
    valid, code, out = _run(tmp_path, data, capsys, "--max-uncompressed-bytes", "3000000")
    assert code == 0, out


def test_library_limit_applies(tmp_path):
    path = tmp_path / "z.zip"
    path.write_bytes(_zeros_bundle(2_000_000))
    assert not verify_bundle(path, max_uncompressed_bytes=1_000_000).valid
    assert verify_bundle(path, max_uncompressed_bytes=3_000_000).valid


def test_entry_that_inflates_past_its_declared_size_fails(tmp_path, capsys):
    zeros = bytes(500_000)
    files = {"ledger/zeros.bin": zeros[:10]}
    e = entry("ledger/zeros.bin", zeros, 8)
    e.usize = 10
    e.crc = zlib.crc32(zeros[:10])
    e.local.update({"usize": 10, "crc": e.crc})
    _fails(tmp_path, build([entry("manifest.json", _manifest(files)), e]), capsys)


@pytest.mark.parametrize("value", ["0", "-1", "abc"])
def test_limit_option_must_be_positive(value, tmp_path, capsys):
    path = tmp_path / "b.zip"
    path.write_bytes(build(honest()))
    with pytest.raises(SystemExit) as exc:
        main(["bundle", "verify", str(path), "--max-uncompressed-bytes", value])
    assert exc.value.code in (2, 3)
    assert exc.value.code != 0


# --- archives written by common tools still pass ---------------------------


def _tree(tmp_path: Path) -> Path:
    root = tmp_path / "src"
    (root / "ledger").mkdir(parents=True)
    (root / "ledger" / "rows.ndjson").write_bytes(ROWS)
    (root / "manifest.json").write_bytes(_manifest({"ledger/rows.ndjson": ROWS}))
    return root


TOOLS: dict[str, list[str]] = {
    "zip": ["zip", "-q", "-r", "-X", "{out}", "manifest.json", "ledger"],
    "zip-no-dirs": ["zip", "-q", "-r", "-D", "-9", "{out}", "manifest.json", "ledger"],
    "bsdtar": ["bsdtar", "--format", "zip", "-cf", "{out}", "manifest.json", "ledger"],
    "jar": ["jar", "cfM", "{out}", "manifest.json", "ledger"],
}


@pytest.mark.parametrize("tool", sorted(TOOLS))
def test_archives_from_common_tools_pass(tool, tmp_path, capsys):
    argv = TOOLS[tool]
    if shutil.which(argv[0]) is None:
        pytest.skip(f"{argv[0]} is not installed")
    root = _tree(tmp_path)
    out_path = tmp_path / "tool.zip"
    subprocess.run(
        [a.replace("{out}", str(out_path)) for a in argv], cwd=root, check=True, timeout=60
    )
    valid, code, out = _run(tmp_path, out_path.read_bytes(), capsys)
    assert valid and code == 0, out


def test_archive_from_shutil_passes(tmp_path, capsys):
    root = _tree(tmp_path)
    archive = shutil.make_archive(str(tmp_path / "made"), "zip", root_dir=root)
    valid, code, out = _run(tmp_path, Path(archive).read_bytes(), capsys)
    assert valid and code == 0, out


def test_zip64_entries_from_python_pass(tmp_path, capsys):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in (
            ("manifest.json", _manifest({"ledger/rows.ndjson": ROWS})),
            ("ledger/rows.ndjson", ROWS),
        ):
            with zf.open(name, "w", force_zip64=True) as f:
                f.write(content)
    valid, code, out = _run(tmp_path, buf.getvalue(), capsys)
    assert valid and code == 0, out
