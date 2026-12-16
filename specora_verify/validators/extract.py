"""Write out exactly the bytes a canonical archive scan hashed.

``extract_scanned`` is the extraction that ``bundle verify --extract-to``
uses. It reads the same in-memory archive bytes the scan checked, decodes
each file entry again, and refuses to finish unless every file it wrote has
the SHA-256 and size the scan reported. So the tree it leaves is the tree
that was verified, whatever other unzip tools would do with the archive.

The tree is written into a new, private staging folder and moved into place
only when every file has been written and checked; on any failure the
staging folder is removed and the target is left as it was. A new target is
the staging folder itself, created next to it and renamed. An existing empty
folder (``allow_empty_target``) is kept: the staging folder is created inside
it and its contents are moved up, so the folder keeps its own mode, owner
and identity.

Files are created with mode 0644 and folders with 0755, less whatever the
process umask removes, so a umask of 077 gives 0600 and 0700. Nothing is
ever given more access than that; the archive's own permission bits are
ignored. Only regular files and folders are created, under the names the
scan validated. The target must not exist, or, with ``allow_empty_target``,
must be an empty folder; it is never followed if it is a symbolic link.

Where the platform supports it (Linux, macOS and other POSIX systems), every
folder is opened with ``O_NOFOLLOW`` and each name part is created relative
to its parent folder's descriptor, so no symbolic link is followed inside
the staging folder and the length of the target path does not limit the
names that can be written.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import tempfile
import zlib
from pathlib import Path

from specora_verify.validators.zipscan import METHOD_STORED, ArchiveScan

FILE_MODE = 0o644
DIR_MODE = 0o755
_CHUNK = 1 << 20
_OPEN_FLAGS = (
    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
)


class ExtractionError(Exception):
    """Nothing was extracted; the message says why."""


def _check_target(target: Path, allow_empty_target: bool) -> bool:
    """Return whether the target exists (as an empty folder we may replace)."""
    try:
        info = target.lstat()
    except FileNotFoundError:
        if not target.parent.is_dir():
            raise ExtractionError(f"The folder that would hold {target} does not exist") from None
        return False
    if stat.S_ISLNK(info.st_mode):
        raise ExtractionError(f"{target} is a symbolic link; extraction never follows one")
    if not stat.S_ISDIR(info.st_mode):
        raise ExtractionError(f"{target} exists and is not a folder")
    if not allow_empty_target:
        raise ExtractionError(
            f"{target} already exists; give a new folder name, or pass "
            "--extract-into-empty-dir to use an existing empty folder"
        )
    if any(target.iterdir()):
        raise ExtractionError(f"{target} is not empty; extraction never writes into a used folder")
    return True


def _umask() -> int:
    """The process umask (read by setting it and restoring it at once)."""
    mask = os.umask(0o077)
    os.umask(mask)
    return mask


def _make_dir(path: str) -> None:
    try:
        os.mkdir(path, DIR_MODE)
    except FileExistsError:
        if not stat.S_ISDIR(os.lstat(path).st_mode):
            raise ExtractionError(f"Cannot create folder {path}: something else is there") from None


_USE_DIR_FD = (
    os.mkdir in os.supports_dir_fd
    and os.open in os.supports_dir_fd
    and hasattr(os, "O_DIRECTORY")
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "fchmod")
)
_DIR_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def _open_child_dir(parent_fd: int, part: str) -> int:
    """Create (if needed) and open folder ``part`` under ``parent_fd``, never via a link."""
    try:
        os.mkdir(part, DIR_MODE, dir_fd=parent_fd)
    except FileExistsError:
        pass
    try:
        fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
    except OSError:
        raise ExtractionError(f"Cannot create folder {part}: something else is there") from None
    return fd


def _write_tree_fd(staging: str, raw: bytes, scan: ArchiveScan) -> list[str]:
    root = os.open(staging, _DIR_OPEN_FLAGS)
    written: list[str] = []
    try:
        for name in scan.names:
            parts = name.rstrip("/").split("/")
            folders = parts if name.endswith("/") else parts[:-1]
            opened = [root]
            try:
                for part in folders:
                    opened.append(_open_child_dir(opened[-1], part))
                if not name.endswith("/"):
                    start, end, method = scan.spans[name]
                    fd = os.open(parts[-1], _OPEN_FLAGS, FILE_MODE, dir_fd=opened[-1])
                    _check_written(name, scan, _write_fd(fd, raw, start, end, method))
            finally:
                for fd in opened[1:]:
                    os.close(fd)
            written.append(name)
    finally:
        os.close(root)
    return written


def _write_tree_paths(staging: str, raw: bytes, scan: ArchiveScan) -> list[str]:
    written: list[str] = []
    for name in scan.names:
        parts = name.rstrip("/").split("/")
        path = staging
        for part in parts[:-1]:
            path = os.path.join(path, part)
            _make_dir(path)
        path = os.path.join(path, parts[-1])
        if name.endswith("/"):
            _make_dir(path)
        else:
            start, end, method = scan.spans[name]
            _check_written(name, scan, _write_file(path, raw, start, end, method))
        written.append(name)
    return written


def _check_written(name: str, scan: ArchiveScan, got: tuple[str, int]) -> None:
    expected = scan.digests[name]
    if got != (expected.sha256, expected.size):
        raise ExtractionError(f"{name} decoded differently while extracting; nothing was extracted")


def _write_file(path: str, raw: bytes, start: int, end: int, method: int) -> tuple[str, int]:
    """Write one entry's decoded bytes to a new file at ``path``."""
    return _write_fd(os.open(path, _OPEN_FLAGS, FILE_MODE), raw, start, end, method)


def _write_fd(fd: int, raw: bytes, start: int, end: int, method: int) -> tuple[str, int]:
    """Write one entry's decoded bytes to ``fd`` and close it; return SHA-256 and length."""
    digest = hashlib.sha256()
    size = 0
    try:
        with os.fdopen(fd, "wb", closefd=False) as out:
            view = memoryview(raw)[start:end]
            if method == METHOD_STORED:
                for pos in range(0, len(view), _CHUNK):
                    chunk = view[pos : pos + _CHUNK]
                    out.write(chunk)
                    digest.update(chunk)
                    size += len(chunk)
            else:
                decoder = zlib.decompressobj(-15)
                for pos in range(0, len(view), _CHUNK):
                    piece = decoder.decompress(view[pos : pos + _CHUNK])
                    out.write(piece)
                    digest.update(piece)
                    size += len(piece)
                piece = decoder.flush()
                out.write(piece)
                digest.update(piece)
                size += len(piece)
    finally:
        os.close(fd)
    return digest.hexdigest(), size


def _move_children(staging: str, target: Path) -> None:
    """Move every entry of ``staging`` into ``target`` and remove ``staging``.

    ``target`` was empty apart from ``staging``. If a move fails, what was
    already moved is removed again, so the folder is left empty.
    """
    moved: list[Path] = []
    try:
        for child in sorted(os.listdir(staging)):
            os.rename(os.path.join(staging, child), target / child)
            moved.append(target / child)
        os.rmdir(staging)
    except BaseException:
        for path in moved:
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path, ignore_errors=True)
            else:
                path.unlink(missing_ok=True)
        raise


def extract_scanned(
    raw: bytes, scan: ArchiveScan, target: Path | str, *, allow_empty_target: bool = False
) -> list[str]:
    """Write the files and folders of an accepted scan of ``raw`` under ``target``.

    Returns the names written, in archive order. Raises ExtractionError (with
    nothing left behind) if the scan has errors, the target is not usable, or
    any written file differs from what the scan hashed.
    """
    if scan.errors:
        raise ExtractionError("The archive was not accepted; nothing was extracted")
    target = Path(target)
    exists = _check_target(target, allow_empty_target)
    # An existing folder is filled from a staging folder inside it, so the
    # folder itself is never replaced; a new target is the staging folder.
    staging = tempfile.mkdtemp(
        prefix=".specora-extract-", dir=str(target if exists else target.parent)
    )
    try:
        if _USE_DIR_FD:
            written = _write_tree_fd(staging, raw, scan)
        else:
            written = _write_tree_paths(staging, raw, scan)
        if exists:
            _move_children(staging, target)
        else:
            # mkdtemp made it 0700; give it the mode a new folder gets.
            os.chmod(staging, DIR_MODE & ~_umask())
            os.rename(staging, target)
    except BaseException as exc:
        shutil.rmtree(staging, ignore_errors=True)
        if isinstance(exc, ExtractionError):
            raise
        if isinstance(exc, OSError):
            raise ExtractionError(f"Could not extract to {target}: {exc}") from None
        raise
    return written
