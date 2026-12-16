"""bundle verify refuses archives that are unsafe or ambiguous to unpack.

The verifier never extracts, but a "verified" archive must not be hostile to
whoever unpacks it, and every byte of the archive must belong to an entry the
verifier read. Each case below must fail even with --allow-unauthenticated.
"""

from __future__ import annotations

import io
import json
import stat
import zipfile
from pathlib import Path

import pytest

from specora_verify.cli import main
from specora_verify.hash import sha256_hex
from specora_verify.validators.bundle import verify_bundle


def _manifest(files: dict[str, bytes]) -> bytes:
    return json.dumps(
        {
            "schema_version": "1.1.0",
            "bundle_created_at": "2026-03-01T00:00:00Z",
            "artifacts": [
                {"name": n, "sha256": sha256_hex(c), "size_bytes": len(c)} for n, c in files.items()
            ],
        }
    ).encode()


def _zip_bytes(files: dict[str, bytes], extra=None, *, compression=zipfile.ZIP_STORED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression) as zf:
        zf.writestr("manifest.json", _manifest(files))
        for name, content in files.items():
            zf.writestr(name, content)
        if extra:
            extra(zf)
    return buf.getvalue()


GOOD = {"ledger/rows.ndjson": b'{"id":"1"}\n'}


def _check(tmp_path: Path, data: bytes, capsys) -> tuple[bool, int, str]:
    path = tmp_path / "b.zip"
    path.write_bytes(data)
    valid = verify_bundle(path).valid
    with pytest.raises(SystemExit) as exc:
        main(["bundle", "verify", str(path), "--allow-unauthenticated"])
    captured = capsys.readouterr()
    return valid, int(exc.value.code or 0), captured.out + captured.err


def test_good_bundle_passes(tmp_path, capsys):
    valid, code, out = _check(tmp_path, _zip_bytes(GOOD), capsys)
    assert valid and code == 0, out


def test_good_bundle_with_empty_directory_entry_passes(tmp_path, capsys):
    data = _zip_bytes(GOOD, lambda zf: zf.writestr("ledger/", b""))
    valid, code, out = _check(tmp_path, data, capsys)
    assert valid and code == 0, out


def test_good_deflated_bundle_passes(tmp_path, capsys):
    valid, code, out = _check(tmp_path, _zip_bytes(GOOD, compression=zipfile.ZIP_DEFLATED), capsys)
    assert valid and code == 0, out


class _Unseekable(io.RawIOBase):
    def __init__(self) -> None:
        self.buf = bytearray()

    def writable(self) -> bool:
        return True

    def write(self, b) -> int:
        self.buf += b
        return len(b)


def test_good_streamed_bundle_with_data_descriptors_passes(tmp_path, capsys):
    sink = _Unseekable()
    with zipfile.ZipFile(sink, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        with zf.open("manifest.json", "w") as f:
            f.write(_manifest(GOOD))
        for name, content in GOOD.items():
            with zf.open(name, "w") as f:
                f.write(content)
    valid, code, out = _check(tmp_path, bytes(sink.buf), capsys)
    assert valid and code == 0, out


@pytest.mark.parametrize(
    "name", ["../evil.txt", "../../evil.txt", "/etc/passwd", "a\\..\\b.txt", "C:/x.txt", "a/./b"]
)
def test_unsafe_entry_names_fail(name, tmp_path, capsys):
    valid, code, out = _check(tmp_path, _zip_bytes({name: b"x"}), capsys)
    assert not valid and code == 2, out
    assert "unsafe" in out.lower(), out


def test_names_differing_only_by_case_fail(tmp_path, capsys):
    valid, code, out = _check(tmp_path, _zip_bytes({"A.txt": b"1", "a.txt": b"2"}), capsys)
    assert not valid and code == 2, out


def test_symlink_entry_fails(tmp_path, capsys):
    def add_link(zf: zipfile.ZipFile) -> None:
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, b"/etc/passwd")

    files = {**GOOD}
    # The manifest lists the link with the right hash, so only its type is wrong.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("manifest.json", _manifest({**files, "link": b"/etc/passwd"}))
        for n, c in files.items():
            zf.writestr(n, c)
        add_link(zf)
    valid, code, out = _check(tmp_path, buf.getvalue(), capsys)
    assert not valid and code == 2, out
    assert "symbolic link" in out.lower(), out


def test_directory_entry_holding_data_fails(tmp_path, capsys):
    data = _zip_bytes(GOOD, lambda zf: zf.writestr("hidden/", b"secret payload"))
    valid, code, out = _check(tmp_path, data, capsys)
    assert not valid and code == 2, out


def test_data_before_the_archive_fails(tmp_path, capsys):
    data = b"#!/bin/sh\necho hello\nexit 0\n" + _zip_bytes(GOOD)
    valid, code, out = _check(tmp_path, data, capsys)
    assert not valid and code == 2, out


def test_two_joined_archives_fail(tmp_path, capsys):
    first = _zip_bytes({"ledger/rows.ndjson": b"other content\n"})
    valid, code, out = _check(tmp_path, first + _zip_bytes(GOOD), capsys)
    assert not valid and code == 2, out


def test_data_after_the_archive_fails(tmp_path, capsys):
    valid, code, out = _check(tmp_path, _zip_bytes(GOOD) + b"trailing", capsys)
    assert not valid and code == 2, out
