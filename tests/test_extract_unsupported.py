"""Where folders cannot be opened by descriptor (Windows), extraction is refused.

Without ``dir_fd`` and ``O_NOFOLLOW`` the extraction steps could only be taken
by path, which cannot keep its guarantee (it writes only inside the folder it
created). There ``--extract-to`` is a usage error before any work, and the
library raises ``ExtractionError``; nothing is created. These tests make
``_USE_DIR_FD`` false to check that on every platform, and one checks that
Windows is such a platform.
"""

from __future__ import annotations

import json
import sys

import pytest

from specora_verify.cli import main
from specora_verify.validators import extract as extract_module
from specora_verify.validators.bundle import verify_bundle
from specora_verify.validators.extract import (
    UNSUPPORTED_PLATFORM,
    ExtractionError,
    check_target,
    extract_scanned,
)
from specora_verify.validators.zipscan import scan_archive
from tests.zipbuild import build, honest_members


@pytest.fixture
def no_descriptors(monkeypatch):
    monkeypatch.setattr(extract_module, "_USE_DIR_FD", False)


def test_the_library_refuses_and_creates_nothing(tmp_path, no_descriptors):
    raw = build(honest_members())
    scan = scan_archive(raw, 1 << 30)
    assert not scan.errors
    target = tmp_path / "out"
    with pytest.raises(ExtractionError, match="not available on this platform"):
        check_target(target)
    with pytest.raises(ExtractionError, match="not available on this platform"):
        extract_scanned(raw, scan, target)
    assert not target.exists()


def test_verify_bundle_reports_the_refusal_and_extracts_nothing(tmp_path, no_descriptors):
    path = tmp_path / "bundle.zip"
    path.write_bytes(build(honest_members()))
    target = tmp_path / "out"
    result = verify_bundle(path, extract_to=target, allow_unauthenticated=True)
    assert result.extraction_error is not None
    assert UNSUPPORTED_PLATFORM in result.extraction_error
    assert result.extracted_to is None
    assert not target.exists()


@pytest.mark.parametrize("fmt", ["json", "text"])
def test_the_command_line_refuses_extract_to_as_a_usage_error(
    tmp_path, capsys, no_descriptors, fmt
):
    path = tmp_path / "bundle.zip"
    path.write_bytes(build(honest_members()))
    target = tmp_path / "out"
    argv = ["--format", fmt, "bundle", "verify", str(path), "--allow-unauthenticated",
            "--extract-to", str(target)]  # fmt: skip
    with pytest.raises(SystemExit) as exc:
        main(argv)
    captured = capsys.readouterr()
    assert exc.value.code == 3
    assert not target.exists()
    if fmt == "json":
        data = json.loads(captured.out)
        assert (data["verdict"], data["error"]["code"]) == ("ERROR", "USAGE_ERROR")
        assert UNSUPPORTED_PLATFORM in data["error"]["message"]
        assert "Nothing was verified" in data["error"]["message"]
    else:
        assert UNSUPPORTED_PLATFORM in captured.out + captured.err


@pytest.mark.skipif(sys.platform != "win32", reason="checks the platform itself, on Windows")
def test_windows_has_no_descriptor_support_for_extraction():
    assert not extract_module._USE_DIR_FD
