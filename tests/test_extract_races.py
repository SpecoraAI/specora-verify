"""Extraction never follows a link, replaces a file or deletes one it did not create.

Each test changes the target while an extraction runs, at the point a
concurrent writer or a hostile parent folder could: a file written into the
folder under an archive name or under another name, a folder put where a
file will go, an extracted file written to or replaced before the run ends,
and the target swapped for a symbolic link after it was checked. In every case the
extraction stops, the other party's files are left exactly as they were,
and nothing this run created is left behind. A killed run leaves no staging
folder and no partly written file under an archive name. A target that
cannot be read or written is a usage error.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from specora_verify.cli import main
from specora_verify.validators import extract as extract_module
from specora_verify.validators.bundle import verify_bundle
from tests.zipbuild import NOTES, ROWS, build, bundle_of, honest_members

pytestmark = pytest.mark.skipif(
    not extract_module._USE_DIR_FD, reason="needs descriptor-relative file operations"
)


def _bundle(tmp_path: Path) -> Path:
    path = tmp_path / "bundle.zip"
    path.write_bytes(build(honest_members()))
    return path


def _before_writing(monkeypatch, name: str, action) -> None:
    """Run ``action`` just before the extraction writes entry ``name``."""
    write_file = extract_module._FdTree.write_file

    def hooked(self, rel, raw, scan):
        if rel == name:
            action()
        return write_file(self, rel, raw, scan)

    monkeypatch.setattr(extract_module._FdTree, "write_file", hooked)


def _extract(tmp_path: Path, target: Path):
    return verify_bundle(
        _bundle(tmp_path), extract_to=target, extract_into_empty_dir=True,
        allow_unauthenticated=True,
    )  # fmt: skip


def _tree(root: Path) -> dict[str, bytes | None]:
    out: dict[str, bytes | None] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for d in dirnames:
            out[Path(dirpath, d).relative_to(root).as_posix() + "/"] = None
        for f in filenames:
            out[Path(dirpath, f).relative_to(root).as_posix()] = Path(dirpath, f).read_bytes()
    return out


def test_a_file_written_under_an_archive_name_is_never_replaced(tmp_path, monkeypatch):
    target = tmp_path / "out"
    target.mkdir()
    mine = b"the user's own notes, written while the extraction ran\n"
    _before_writing(monkeypatch, "notes.txt", lambda: (target / "notes.txt").write_bytes(mine))
    result = _extract(tmp_path, target)
    assert result.extracted_to is None
    assert "notes.txt appeared in the target" in (result.extraction_error or "")
    assert _tree(target) == {"notes.txt": mine}


def test_a_folder_put_where_a_file_goes_is_left_with_its_contents(tmp_path, monkeypatch):
    """The review's clobber-then-fail case: nothing of the user's is deleted."""
    target = tmp_path / "out"
    target.mkdir()

    def user_writes() -> None:
        (target / "notes.txt").mkdir()
        (target / "notes.txt" / "keep").write_text("user file\n")
        (target / "own.json").write_text("the user's own file\n")

    _before_writing(monkeypatch, "notes.txt", user_writes)
    result = _extract(tmp_path, target)
    assert result.extracted_to is None
    assert _tree(target) == {
        "notes.txt/": None,
        "notes.txt/keep": b"user file\n",
        "own.json": b"the user's own file\n",
    }


def test_a_file_that_appears_under_another_name_stops_the_extraction(tmp_path, monkeypatch):
    target = tmp_path / "out"
    target.mkdir()
    _before_writing(
        monkeypatch, "notes.txt", lambda: (target / "unrelated.txt").write_text("not ours\n")
    )
    result = _extract(tmp_path, target)
    assert result.extracted_to is None
    assert "unrelated.txt appeared in the target" in (result.extraction_error or "")
    assert _tree(target) == {"unrelated.txt": b"not ours\n"}


def test_an_extracted_file_replaced_before_a_failure_is_not_deleted(tmp_path, monkeypatch):
    target = tmp_path / "out"
    target.mkdir()
    replacement = b"the user replaced this file\n"

    def replace_then_fail() -> None:
        (target / "manifest.json").unlink()
        (target / "manifest.json").write_bytes(replacement)
        (target / "notes.txt").write_text("collides\n")

    _before_writing(monkeypatch, "notes.txt", replace_then_fail)
    result = _extract(tmp_path, target)
    assert result.extracted_to is None
    # manifest.json is no longer the file this run created, so it stays.
    assert _tree(target) == {"manifest.json": replacement, "notes.txt": b"collides\n"}


def _after_writing(monkeypatch, action) -> None:
    """Run ``action`` once every entry is written, before the run finishes."""
    check = extract_module._FdTree.check_nothing_else

    def hooked(self, target):
        action()
        return check(self, target)

    monkeypatch.setattr(extract_module._FdTree, "check_nothing_else", hooked)


def test_a_write_into_an_extracted_file_stops_the_run_and_is_kept(tmp_path, monkeypatch):
    """The review's clobber case: the user's write is kept, and the run does not pass."""
    target = tmp_path / "out"
    target.mkdir()
    mine = b"USER'S OWN NOTES, written while extraction ran\n"
    _after_writing(monkeypatch, lambda: (target / "notes.txt").write_bytes(mine))
    result = _extract(tmp_path, target)
    assert result.extracted_to is None
    assert "notes.txt was changed while extracting" in (result.extraction_error or "")
    assert _tree(target) == {"notes.txt": mine}


def test_a_file_rewritten_in_place_before_a_failure_is_not_deleted(tmp_path, monkeypatch):
    target = tmp_path / "out"
    target.mkdir()
    mine = b"USER'S OWN manifest.json\n"

    def rewrite_then_collide() -> None:
        (target / "manifest.json").write_bytes(mine)  # same file, new content
        (target / "notes.txt").write_text("collides\n")

    _before_writing(monkeypatch, "notes.txt", rewrite_then_collide)
    result = _extract(tmp_path, target)
    assert result.extracted_to is None
    assert _tree(target) == {"manifest.json": mine, "notes.txt": b"collides\n"}


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="no symbolic links")
def test_a_target_swapped_for_a_link_after_the_check_is_not_followed(tmp_path, monkeypatch):
    target = tmp_path / "out"
    target.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    check = extract_module.check_target

    def swap_after_check(path, allow):
        exists = check(path, allow)
        target.rename(tmp_path / "moved")
        target.symlink_to(elsewhere, target_is_directory=True)
        return exists

    monkeypatch.setattr(extract_module, "check_target", swap_after_check)
    result = _extract(tmp_path, target)
    assert result.extracted_to is None
    assert "symbolic link" in (result.extraction_error or "")
    assert list(elsewhere.iterdir()) == []
    assert list((tmp_path / "moved").iterdir()) == []


def test_a_new_target_created_by_someone_else_after_the_check_is_not_used(tmp_path, monkeypatch):
    target = tmp_path / "out"
    check = extract_module.check_target

    def create_after_check(path, allow):
        exists = check(path, allow)
        target.mkdir()
        (target / "theirs.txt").write_text("theirs\n")
        return exists

    monkeypatch.setattr(extract_module, "check_target", create_after_check)
    result = verify_bundle(_bundle(tmp_path), extract_to=target, allow_unauthenticated=True)
    assert result.extracted_to is None
    assert _tree(target) == {"theirs.txt": b"theirs\n"}


_KILL_SCRIPT = """
import os, signal, sys
sys.path.insert(0, sys.argv[1])
from specora_verify.validators import extract
from specora_verify.validators.bundle import verify_bundle
write_fd = extract._write_fd
count = [0]
def dying(fd, raw, start, end, method):
    count[0] += 1
    if count[0] == 2:
        os.write(fd, b"half")
        os.kill(os.getpid(), signal.SIGKILL)
    return write_fd(fd, raw, start, end, method)
extract._write_fd = dying
verify_bundle(sys.argv[2], extract_to=sys.argv[3], extract_into_empty_dir=True,
              allow_unauthenticated=True)
"""


@pytest.mark.parametrize("existing", [True, False], ids=["existing-folder", "new-folder"])
def test_a_killed_run_leaves_no_staging_folder_and_no_partial_archive_file(tmp_path, existing):
    target = tmp_path / "mine"
    if existing:
        target.mkdir()
    script = tmp_path / "scripts" / "kill.py"
    script.parent.mkdir()
    script.write_text(_KILL_SCRIPT)
    repo = Path(__file__).resolve().parent.parent
    proc = subprocess.run(
        [sys.executable, "-I", str(script), str(repo), str(_bundle(tmp_path)), str(target)],
        capture_output=True,
        timeout=60,
    )
    assert proc.returncode == -signal.SIGKILL
    left = _tree(target)
    assert not any(name.startswith(".specora-extract") for name in left), left
    complete = {"manifest.json"}
    partial = [n for n in left if n.rpartition("/")[2].startswith(extract_module.PARTIAL_PREFIX)]
    assert len(partial) <= 1, left
    for name in set(left) - set(partial):
        assert name in complete | {"ledger/"}, left
    if "manifest.json" in left:
        manifest = json.loads(left["manifest.json"] or b"")
        assert manifest["schema_version"]


def _run(argv: list[str], capsys) -> tuple[int, dict]:
    with pytest.raises(SystemExit) as exc:
        main(["--format", "json", *argv])
    return int(exc.value.code or 0), json.loads(capsys.readouterr().out)


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs POSIX, not root")
@pytest.mark.parametrize(
    ("mode", "message"), [(0o555, "is not writable"), (0o333, "is not readable")]
)
def test_an_existing_target_that_cannot_be_used_is_a_usage_error(tmp_path, capsys, mode, message):
    target = tmp_path / "locked"
    target.mkdir()
    target.chmod(mode)
    try:
        code, doc = _run(
            ["bundle", "verify", str(_bundle(tmp_path)), "--allow-unauthenticated",
             "--extract-to", str(target), "--extract-into-empty-dir"],
            capsys,
        )  # fmt: skip
    finally:
        target.chmod(0o755)
    assert (code, doc["verdict"], doc["error"]["code"]) == (3, "ERROR", "USAGE_ERROR"), doc
    assert message in doc["error"]["message"], doc
    assert "INTERNAL_ERROR" not in json.dumps(doc)


@pytest.mark.skipif(not Path("/dev/null").exists(), reason="needs /dev/null")
def test_a_target_under_a_file_is_a_usage_error(tmp_path, capsys):
    code, doc = _run(
        ["bundle", "verify", str(_bundle(tmp_path)), "--allow-unauthenticated",
         "--extract-to", "/dev/null/x"],
        capsys,
    )  # fmt: skip
    assert (code, doc["verdict"], doc["error"]["code"]) == (3, "ERROR", "USAGE_ERROR"), doc


def test_a_new_target_is_filled_without_any_temporary_name_left(tmp_path):
    target = tmp_path / "fresh"
    bundle = tmp_path / "b.zip"
    bundle.write_bytes(build(bundle_of({"a.txt": ROWS, "d/b.txt": NOTES})))
    result = verify_bundle(bundle, extract_to=target, allow_unauthenticated=True)
    assert result.extracted_to == str(target), result.extraction_error
    assert sorted(_tree(target)) == ["a.txt", "d/", "d/b.txt", "manifest.json"]
