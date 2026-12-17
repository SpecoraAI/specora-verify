"""Archives from Python zipfile with many empty or folder entries are accepted up to the limit.

Each deflated entry has its own decoding budget, so an archive of many empty
deflated files, or of folder entries written deflated as ``jar`` does, is
accepted up to ``MAX_ENTRIES`` and refused above it with a message that says
so.
"""

from __future__ import annotations

import io
import zipfile

import pytest

from specora_verify.validators.zipscan import MAX_ENTRIES, scan_archive


def _zip(names: list[str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in names:
            archive.writestr(name, b"")
    return buf.getvalue()


@pytest.mark.parametrize("kind", ["files", "folders"])
def test_the_entry_limit_of_empty_deflated_entries_is_accepted(kind):
    names = [f"f{i:06d}" if kind == "files" else f"d{i:06d}/" for i in range(MAX_ENTRIES)]
    raw = _zip(names)
    scan = scan_archive(raw, 1 << 30)
    assert scan.errors == []
    assert len(scan.names) == MAX_ENTRIES


def test_one_entry_over_the_limit_is_refused_with_a_true_message():
    raw = _zip([f"f{i:06d}" for i in range(MAX_ENTRIES + 1)])
    errors = scan_archive(raw, 1 << 30).errors
    assert len(errors) == 1
    assert f"{MAX_ENTRIES + 1:,}" in errors[0] or str(MAX_ENTRIES + 1) in errors[0], errors
    assert "compressor" not in errors[0]
