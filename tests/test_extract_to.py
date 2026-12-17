"""bundle verify --extract-to writes exactly the verified bytes, or nothing.

Extraction happens only when the run passes in full, that is when it exits 0:
for a bundle, which carries no signature, only with --allow-unauthenticated.
It creates the target folder (which must not exist), or with
--extract-into-empty-dir fills an existing empty folder and keeps it, writes
regular files and folders under the validated names with modes 0644 and 0755
less the umask, never follows a symbolic link at the target, and on any
failure leaves nothing behind.
"""

from __future__ import annotations

import errno
import json
import os
import stat
from pathlib import Path

import pytest

from specora_verify.cli import main
from specora_verify.validators import extract as extract_module
from specora_verify.validators.bundle import verify_bundle
from tests.zipbuild import NOTES, ROWS, Member, build, bundle_of, honest_members, sha256

posix_only = pytest.mark.skipif(os.name != "posix", reason="permission bits are POSIX")


def _run(argv: list[str], capsys) -> tuple[int, str]:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    captured = capsys.readouterr()
    return int(exc.value.code or 0), captured.out + captured.err


def _bundle(tmp_path: Path, members: list[Member] | None = None) -> Path:
    path = tmp_path / "bundle.zip"
    path.write_bytes(build(members if members is not None else honest_members()))
    return path


def _files(root: Path) -> dict[str, str]:
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for d in dirnames:
            out[Path(dirpath, d).relative_to(root).as_posix() + "/"] = "dir"
        for f in filenames:
            path = Path(dirpath, f)
            out[path.relative_to(root).as_posix()] = sha256(path.read_bytes())
    return out


def test_extracts_the_verified_files(tmp_path, capsys):
    bundle = _bundle(tmp_path)
    target = tmp_path / "out"
    code, out = _run(
        ["bundle", "verify", str(bundle), "--allow-unauthenticated", "--extract-to", str(target)],
        capsys,
    )
    assert code == 0, out
    assert "Extracted the verified files to" in out
    files = _files(target)
    assert files["notes.txt"] == sha256(NOTES)
    assert files["ledger/rows.ndjson"] == sha256(ROWS)
    assert set(files) == {"manifest.json", "notes.txt", "ledger/", "ledger/rows.ndjson"}


@pytest.mark.parametrize("ci", [False, True], ids=["plain", "ci"])
def test_nothing_is_written_unless_the_run_exits_0(tmp_path, capsys, ci):
    target = tmp_path / "out"
    code, out = _run(
        ["--format", "json", *(["--ci"] if ci else []), "bundle", "verify",
         str(_bundle(tmp_path)), "--extract-to", str(target)],
        capsys,
    )  # fmt: skip
    data = json.loads(out)
    assert code == (2 if ci else 1)
    assert data["verdict"] == "VERIFIED_LIMITED"
    assert data["limitations"] == ["not_authenticated"]
    assert data["extracted_to"] is None
    assert "--allow-unauthenticated" in data["extraction_error"]
    assert not target.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["bundle.zip"]


def test_with_ci_and_allow_unauthenticated_the_run_exits_0_and_extracts(tmp_path, capsys):
    target = tmp_path / "out"
    code, out = _run(
        ["--format", "json", "--ci", "bundle", "verify", str(_bundle(tmp_path)),
         "--allow-unauthenticated", "--extract-to", str(target)],
        capsys,
    )  # fmt: skip
    assert code == 0, out
    assert json.loads(out)["extracted_to"] == str(target)
    assert (target / "notes.txt").read_bytes() == NOTES


def test_the_library_extracts_only_a_full_pass(tmp_path):
    bundle = _bundle(tmp_path)
    result = verify_bundle(bundle, extract_to=tmp_path / "a")
    assert result.valid and result.extracted_to is None
    assert not (tmp_path / "a").exists()
    result = verify_bundle(bundle, extract_to=tmp_path / "b", allow_unauthenticated=True)
    assert result.extracted_to == str(tmp_path / "b")


@posix_only
def test_archive_permission_bits_are_ignored(tmp_path):
    members = honest_members()
    members[1].mode = stat.S_IFREG | 0o000
    members[2].mode = stat.S_IFREG | 0o777
    members.append(Member("empty/", b"", method=0, mode=stat.S_IFDIR | 0o000))
    files = {"ledger/rows.ndjson": ROWS, "notes.txt": NOTES}
    target = tmp_path / "out"
    old = os.umask(0o022)
    try:
        result = verify_bundle(
            _bundle(tmp_path, members), extract_to=target, allow_unauthenticated=True
        )
    finally:
        os.umask(old)
    assert result.valid and result.extracted_to == str(target), result.errors
    assert sorted(_files(target)) == ["empty/", "ledger/", "ledger/rows.ndjson", "manifest.json",
                                      "notes.txt"]  # fmt: skip
    for path in [target, target / "empty", target / "ledger"]:
        assert stat.S_IMODE(path.stat().st_mode) == 0o755
    for name in ["manifest.json", *files]:
        assert stat.S_IMODE((target / name).stat().st_mode) == 0o644


def _modes(root: Path) -> dict[str, int]:
    out = {".": stat.S_IMODE(root.stat().st_mode)}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = Path(dirpath, name)
            out[path.relative_to(root).as_posix()] = stat.S_IMODE(path.stat().st_mode)
    return out


@posix_only
def test_the_umask_applies(tmp_path, capsys):
    target = tmp_path / "out"
    old = os.umask(0o077)
    try:
        code, out = _run(
            ["bundle", "verify", str(_bundle(tmp_path)), "--allow-unauthenticated",
             "--extract-to", str(target)],
            capsys,
        )  # fmt: skip
    finally:
        os.umask(old)
    assert code == 0, out
    assert _modes(target) == {".": 0o700, "ledger": 0o700, "ledger/rows.ndjson": 0o600,
                              "manifest.json": 0o600, "notes.txt": 0o600}  # fmt: skip


@posix_only
def test_no_mode_is_wider_than_0644_and_0755_even_with_umask_0(tmp_path):
    target = tmp_path / "out"
    old = os.umask(0)
    try:
        result = verify_bundle(_bundle(tmp_path), extract_to=target, allow_unauthenticated=True)
    finally:
        os.umask(old)
    assert result.extracted_to == str(target), result.extraction_error
    assert _modes(target) == {".": 0o755, "ledger": 0o755, "ledger/rows.ndjson": 0o644,
                              "manifest.json": 0o644, "notes.txt": 0o644}  # fmt: skip


@posix_only
def test_an_existing_private_folder_is_kept_and_filled(tmp_path, capsys):
    target = tmp_path / "priv"
    target.mkdir(mode=0o700)
    os.chmod(target, 0o700)
    before = target.stat()
    held = os.open(target, os.O_RDONLY)  # like a shell whose working folder it is
    old = os.umask(0o077)
    try:
        code, out = _run(
            ["bundle", "verify", str(_bundle(tmp_path)), "--allow-unauthenticated",
             "--extract-to", str(target), "--extract-into-empty-dir"],
            capsys,
        )  # fmt: skip
        after = target.stat()
        assert code == 0, out
        assert (after.st_ino, after.st_dev) == (before.st_ino, before.st_dev)
        assert stat.S_IMODE(after.st_mode) == 0o700
        assert sorted(os.listdir(held)) == ["ledger", "manifest.json", "notes.txt"]
        assert _modes(target)["notes.txt"] == 0o600
    finally:
        os.umask(old)
        os.close(held)


def test_a_failure_in_an_existing_folder_leaves_it_empty(tmp_path, monkeypatch):
    target = tmp_path / "out"
    target.mkdir()
    real_link = os.link
    calls = []

    def failing(src, dst, *args, **kwargs):
        calls.append(dst)
        if len(calls) == 2:
            raise OSError(errno.ENOSPC, "no space left")
        return real_link(src, dst, *args, **kwargs)

    monkeypatch.setattr(extract_module.os, "link", failing)
    result = verify_bundle(
        _bundle(tmp_path), extract_to=target, extract_into_empty_dir=True,
        allow_unauthenticated=True,
    )  # fmt: skip
    assert result.extracted_to is None
    assert "no space left" in (result.extraction_error or "")
    assert target.is_dir()
    assert list(target.iterdir()) == []


def test_nothing_is_written_when_verification_fails(tmp_path, capsys):
    members = honest_members()
    members[2].content = b"changed\n"
    target = tmp_path / "out"
    code, out = _run(
        ["bundle", "verify", str(_bundle(tmp_path, members)), "--allow-unauthenticated",
         "--extract-to", str(target)],
        capsys,
    )  # fmt: skip
    assert code == 2, out
    assert not target.exists()
    assert "Not extracted" in out


def test_nothing_is_written_for_a_refused_archive(tmp_path):
    members = bundle_of({"notes.txt;1": NOTES})
    target = tmp_path / "out"
    result = verify_bundle(
        _bundle(tmp_path, members), extract_to=target, allow_unauthenticated=True
    )
    assert not result.valid
    assert not target.exists()


def test_existing_folder_is_refused(tmp_path, capsys):
    target = tmp_path / "out"
    target.mkdir()
    (target / "keep.txt").write_text("keep")
    code, out = _run(
        ["bundle", "verify", str(_bundle(tmp_path)), "--allow-unauthenticated",
         "--extract-to", str(target)],
        capsys,
    )  # fmt: skip
    assert code == 3, out
    assert "already exists" in out
    assert sorted(p.name for p in target.iterdir()) == ["keep.txt"]


def test_non_empty_folder_is_refused_even_with_the_empty_dir_option(tmp_path, capsys):
    target = tmp_path / "out"
    target.mkdir()
    (target / "keep.txt").write_text("keep")
    code, out = _run(
        ["bundle", "verify", str(_bundle(tmp_path)), "--allow-unauthenticated",
         "--extract-to", str(target), "--extract-into-empty-dir"],
        capsys,
    )  # fmt: skip
    assert code == 3, out
    assert "not empty" in out
    assert sorted(p.name for p in target.iterdir()) == ["keep.txt"]


def test_empty_folder_is_used_only_with_the_option(tmp_path, capsys):
    target = tmp_path / "out"
    target.mkdir()
    bundle = str(_bundle(tmp_path))
    code, _ = _run(
        ["bundle", "verify", bundle, "--allow-unauthenticated", "--extract-to", str(target)],
        capsys,
    )
    assert code == 3
    assert list(target.iterdir()) == []
    code, out = _run(
        ["bundle", "verify", bundle, "--allow-unauthenticated", "--extract-to", str(target),
         "--extract-into-empty-dir"],
        capsys,
    )  # fmt: skip
    assert code == 0, out
    assert (target / "notes.txt").read_bytes() == NOTES


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="no symbolic links")
def test_symbolic_link_target_is_never_followed(tmp_path, capsys):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "out"
    try:
        link.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("cannot create symbolic links here")
    code, out = _run(
        ["bundle", "verify", str(_bundle(tmp_path)), "--allow-unauthenticated",
         "--extract-to", str(link), "--extract-into-empty-dir"],
        capsys,
    )  # fmt: skip
    assert code == 3, out
    assert "symbolic link" in out
    assert list(real.iterdir()) == []


def test_missing_parent_folder_is_refused(tmp_path):
    target = tmp_path / "no" / "such" / "out"
    result = verify_bundle(_bundle(tmp_path), extract_to=target, allow_unauthenticated=True)
    assert result.valid
    assert result.extracted_to is None
    assert "does not exist" in (result.extraction_error or "")
    assert not (tmp_path / "no").exists()


def test_a_failure_part_way_leaves_nothing_behind(tmp_path, monkeypatch):
    real_write = extract_module._write_fd
    calls = []

    def failing(*args, **kwargs):
        calls.append(args[0])
        if len(calls) == 2:
            raise OSError("disk full")
        return real_write(*args, **kwargs)

    monkeypatch.setattr(extract_module, "_write_fd", failing)
    bundle = _bundle(tmp_path)
    before = sorted(p.name for p in tmp_path.iterdir())
    target = tmp_path / "out"
    result = verify_bundle(bundle, extract_to=target, allow_unauthenticated=True)
    assert result.valid
    assert "disk full" in (result.extraction_error or "")
    assert not target.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == before  # no staging folder left


def test_extract_into_empty_dir_needs_extract_to(tmp_path, capsys):
    code, out = _run(
        ["bundle", "verify", str(_bundle(tmp_path)), "--extract-into-empty-dir"], capsys
    )
    assert code == 3, out
    assert "needs --extract-to" in out


def test_an_unusable_target_is_a_usage_error_before_any_work(tmp_path, capsys):
    target = tmp_path / "out"
    target.mkdir()
    (target / "keep.txt").write_text("keep")
    code, out = _run(
        ["--format", "json", "bundle", "verify", str(_bundle(tmp_path)),
         "--allow-unauthenticated", "--extract-to", str(target)],
        capsys,
    )  # fmt: skip
    data = json.loads(out)
    assert code == 3
    assert (data["verdict"], data["error"]["code"]) == ("ERROR", "USAGE_ERROR")
    assert "already exists" in data["error"]["message"]


def test_extraction_error_is_an_error_verdict_in_json(tmp_path, capsys, monkeypatch):
    def failing(*args, **kwargs):
        raise OSError(errno.ENOSPC, "no space left")

    monkeypatch.setattr(extract_module.os, "link", failing)
    code, out = _run(
        ["--format", "json", "bundle", "verify", str(_bundle(tmp_path)),
         "--allow-unauthenticated", "--extract-to", str(tmp_path / "out")],
        capsys,
    )  # fmt: skip
    data = json.loads(out)
    assert code == 3
    assert data["verdict"] == "ERROR"
    assert data["limitations"] == []
    assert "no space left" in data["extraction_error"]
    assert not (tmp_path / "out").exists()


def test_longest_accepted_name_is_written_below_a_deep_target(tmp_path):
    from specora_verify.validators.zipscan import MAX_DEPTH, MAX_NAME_BYTES

    part = "d" * 100
    name = "/".join([part] * 4) + "/" + "f" * (MAX_NAME_BYTES - 4 * 101)
    assert len(name.encode()) == MAX_NAME_BYTES
    deep = tmp_path
    for _ in range(8):
        deep = deep / ("t" * 100)
    deep.mkdir(parents=True)
    members = bundle_of({name: NOTES, "/".join(["x"] * (MAX_DEPTH - 1)) + "/y": ROWS})
    target = deep / "out"
    result = verify_bundle(
        _bundle(tmp_path, members), extract_to=target, allow_unauthenticated=True
    )
    assert result.valid, result.errors
    if os.name == "posix":
        assert result.extracted_to == str(target), result.extraction_error
    else:  # path-based writes may meet the Windows path limit; then nothing is left
        assert result.extracted_to or not target.exists()
