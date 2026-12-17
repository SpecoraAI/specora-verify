"""Write out exactly the bytes a canonical archive scan hashed.

``extract_scanned`` is the extraction that ``bundle verify --extract-to``
uses. It reads the same in-memory archive bytes the scan checked, decodes
each file entry again, and refuses to finish unless every file it wrote has
the SHA-256 and size the scan reported. So the tree it leaves is the tree
that was verified, whatever other unzip tools would do with the archive.

The target is a new folder, or, with ``allow_empty_target``, an existing
empty folder, which is kept with its own mode, owner and identity. It is
opened once, never through a symbolic link, and everything is created
inside it relative to that open folder: folders with ``mkdir``, files under
a temporary ``.specora-partial-`` name with ``O_EXCL`` and ``O_NOFOLLOW``,
then linked to their final name once their bytes are checked. Nothing is
ever renamed over, replaced or deleted that this run did not create. If an
entry this run did not create turns up in the tree (a file written into the
folder by something else while the extraction runs), the extraction stops,
and so does a change to a file it finished. On any failure the run removes
what it created, checking each entry's identity first and keeping any file
that something else wrote to, and leaves everything else as it found it.

A run that is killed can leave the files it had finished, and at most one
``.specora-partial-`` file, in the target. It never leaves a staging folder
behind and never leaves a partly written file under an archive name.

Files are created with mode 0644 and folders with 0755, less whatever the
process umask removes, so a umask of 077 gives 0600 and 0700. Nothing is
ever given more access than that; the archive's own permission bits are
ignored. Only regular files and folders are created, under the names the
scan validated.

The descriptor-based steps need POSIX support for ``dir_fd`` (Linux, macOS
and other POSIX systems). Elsewhere the same steps are taken by path.
"""

from __future__ import annotations

import errno
import hashlib
import os
import secrets
import stat
import zlib
from pathlib import Path

from specora_verify.validators.zipscan import METHOD_STORED, ArchiveScan

FILE_MODE = 0o644
DIR_MODE = 0o755
PARTIAL_PREFIX = ".specora-partial-"
_CHUNK = 1 << 20
_OPEN_FLAGS = (
    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
)
_DIR_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_USE_DIR_FD = (
    hasattr(os, "O_DIRECTORY")
    and hasattr(os, "O_NOFOLLOW")
    and all(
        f in os.supports_dir_fd for f in (os.mkdir, os.open, os.stat, os.unlink, os.rmdir, os.link)
    )
    and os.listdir in os.supports_fd
)
# Errors that mean the file system cannot make hard links at all.
_NO_LINKS = {errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV, errno.EMLINK}


class ExtractionError(Exception):
    """Nothing was extracted; the message says why."""


def check_target(target: Path | str, allow_empty_target: bool) -> bool:
    """Check that ``target`` can receive an extraction; return whether it exists.

    Raises ExtractionError with a message for the user when the target is a
    symbolic link or a file, exists without ``allow_empty_target``, is not
    empty, cannot be read or written, or has no folder to hold it.
    """
    target = Path(target)
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        parent = target.parent
        if not parent.is_dir():
            raise ExtractionError(f"The folder that would hold {target} does not exist") from None
        if not os.access(parent, os.W_OK | os.X_OK):
            raise ExtractionError(
                f"Cannot create {target}: the folder that would hold it is not writable"
            ) from None
        return False
    except OSError as exc:
        raise ExtractionError(f"Cannot use {target}: {exc.strerror or exc}") from None
    if stat.S_ISLNK(info.st_mode):
        raise ExtractionError(f"{target} is a symbolic link; extraction never follows one")
    if not stat.S_ISDIR(info.st_mode):
        raise ExtractionError(f"{target} exists and is not a folder")
    if not allow_empty_target:
        raise ExtractionError(
            f"{target} already exists; give a new folder name, or pass "
            "--extract-into-empty-dir to use an existing empty folder"
        )
    if not os.access(target, os.R_OK | os.X_OK):
        raise ExtractionError(f"{target} is not readable, so it cannot be checked to be empty")
    if not os.access(target, os.W_OK | os.X_OK):
        raise ExtractionError(f"{target} is not writable")
    try:
        entries = os.listdir(target)
    except OSError as exc:
        raise ExtractionError(f"Cannot read {target}: {exc.strerror or exc}") from None
    if entries:
        raise ExtractionError(f"{target} is not empty; extraction never writes into a used folder")
    return True


def _appeared(name: str) -> ExtractionError:
    return ExtractionError(
        f"{name} appeared in the target while extracting, and was not written by this run; "
        "nothing was extracted and it was left as it was"
    )


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _state(info: os.stat_result) -> tuple[int, int, int]:
    """What changes when anything writes to a file: size, modification and change times."""
    return info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _changed(name: str) -> ExtractionError:
    return ExtractionError(
        f"{name} was changed while extracting by something other than this run; "
        "nothing was extracted and the changed file was left as it was"
    )


class _FdTree:
    """Create entries under an open target folder and remember what was created."""

    def __init__(self, root_fd: int) -> None:
        self.root = root_fd
        self.dirs: dict[str, tuple[int, int]] = {"": _identity(os.fstat(root_fd))}
        # (folder relative path, name, is folder, identity), in creation order
        self.created: list[tuple[str, str, bool, tuple[int, int]]] = []
        # The state of each finished file, so a file someone else wrote to is noticed and kept.
        self.states: dict[tuple[str, str], tuple[int, int, int]] = {}
        self.links = True

    def open_dir(self, rel: str) -> int:
        """Open created folder ``rel`` (``""`` is the target), checking every step."""
        fd = os.dup(self.root)
        walked = ""
        try:
            for part in rel.split("/") if rel else []:
                walked = f"{walked}/{part}" if walked else part
                child = os.open(part, _DIR_OPEN_FLAGS, dir_fd=fd)
                os.close(fd)
                fd = child
                if _identity(os.fstat(fd)) != self.dirs.get(walked):
                    raise ExtractionError(f"{walked} was replaced while extracting")
        except BaseException:
            os.close(fd)
            raise
        return fd

    def make_dir(self, rel: str) -> None:
        parent, _, name = rel.rpartition("/")
        fd = self.open_dir(parent)
        try:
            try:
                os.mkdir(name, DIR_MODE, dir_fd=fd)
            except FileExistsError:
                raise _appeared(rel) from None
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISDIR(info.st_mode):
                raise _appeared(rel)
            self.dirs[rel] = _identity(info)
            self.created.append((parent, name, True, _identity(info)))
        finally:
            os.close(fd)

    def write_file(self, rel: str, raw: bytes, scan: ArchiveScan) -> None:
        """Write entry ``rel``; it gets its archive name only once its bytes are checked."""
        start, end, method = scan.spans[rel]
        parent, _, name = rel.rpartition("/")
        fd = self.open_dir(parent)
        try:
            if not self.links:
                _check_written(
                    rel, scan, self._write_new(fd, parent, name, raw, start, end, method)
                )
                self._record(fd, parent, name)
                return
            partial = PARTIAL_PREFIX + secrets.token_hex(8)
            _check_written(rel, scan, self._write_new(fd, parent, partial, raw, start, end, method))
            entry = self.created[-1]
            try:
                os.link(partial, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
            except FileExistsError:
                raise _appeared(rel) from None
            except OSError as exc:
                if exc.errno not in _NO_LINKS:
                    raise
                # This file system has no hard links: write the final name directly.
                self.links = False
                os.unlink(partial, dir_fd=fd)
                self.created.pop()
                _check_written(
                    rel, scan, self._write_new(fd, parent, name, raw, start, end, method)
                )
                self._record(fd, parent, name)
                return
            self.created[-1] = (parent, name, False, entry[3])
            os.unlink(partial, dir_fd=fd)
            self._record(fd, parent, name)
        finally:
            os.close(fd)

    def _record(self, dir_fd: int, parent: str, name: str) -> None:
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if _identity(info) != self.created[-1][3]:
            raise _appeared(f"{parent}/{name}" if parent else name)
        self.states[(parent, name)] = _state(info)

    def _write_new(
        self, dir_fd: int, parent: str, name: str, raw: bytes, start: int, end: int, method: int
    ) -> tuple[str, int]:
        try:
            fd = os.open(name, _OPEN_FLAGS, FILE_MODE, dir_fd=dir_fd)
        except FileExistsError:
            raise _appeared(f"{parent}/{name}" if parent else name) from None
        self.created.append((parent, name, False, _identity(os.fstat(fd))))
        return _write_fd(fd, raw, start, end, method)

    def check_nothing_else(self, target: Path) -> None:
        """Every entry in every created folder was created by this run."""
        expected: dict[str, set[str]] = {rel: set() for rel in self.dirs}
        for parent, name, _, _ in self.created:
            expected[parent].add(name)
        for rel, names in expected.items():
            fd = self.open_dir(rel)
            try:
                extra = sorted(set(os.listdir(fd)) - names)
            finally:
                os.close(fd)
            if extra:
                raise _appeared(f"{rel}/{extra[0]}" if rel else extra[0])
        for (parent, name), state in self.states.items():
            fd = self.open_dir(parent)
            try:
                if _state(os.stat(name, dir_fd=fd, follow_symlinks=False)) != state:
                    raise _changed(f"{parent}/{name}" if parent else name)
            finally:
                os.close(fd)

    def remove_created(self) -> None:
        """Remove what this run created, newest first, only if it is still the same entry.

        A file that something else wrote to after this run finished it holds
        someone else's data, so it is kept.
        """
        for parent, name, is_dir, identity in reversed(self.created):
            try:
                fd = self.open_dir(parent)
            except (OSError, ExtractionError):
                continue
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if _identity(info) != identity:
                    continue
                known = self.states.get((parent, name))
                if not is_dir and known is not None and _state(info) != known:
                    continue
                if is_dir:
                    os.rmdir(name, dir_fd=fd)  # fails, and keeps it, if anything else is inside
                else:
                    os.unlink(name, dir_fd=fd)
            except OSError:
                continue
            finally:
                os.close(fd)


class _PathTree:
    """The same steps by path, for platforms without ``dir_fd``."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.dirs: set[str] = {""}
        self.created: list[tuple[str, bool, tuple[int, int]]] = []
        self.states: dict[str, tuple[int, int, int]] = {}

    def make_dir(self, rel: str) -> None:
        path = self.root / rel
        try:
            os.mkdir(path, DIR_MODE)
        except FileExistsError:
            raise _appeared(rel) from None
        self.dirs.add(rel)
        self.created.append((rel, True, _identity(os.lstat(path))))

    def write_file(self, rel: str, raw: bytes, scan: ArchiveScan) -> None:
        start, end, method = scan.spans[rel]
        try:
            fd = os.open(self.root / rel, _OPEN_FLAGS, FILE_MODE)
        except FileExistsError:
            raise _appeared(rel) from None
        self.created.append((rel, False, _identity(os.fstat(fd))))
        _check_written(rel, scan, _write_fd(fd, raw, start, end, method))
        self.states[rel] = _state(os.lstat(self.root / rel))

    def check_nothing_else(self, target: Path) -> None:
        names = {rel for rel, _, _ in self.created}
        for rel in self.dirs:
            for child in os.listdir(self.root / rel):
                if (f"{rel}/{child}" if rel else child) not in names:
                    raise _appeared(f"{rel}/{child}" if rel else child)
        for rel, state in self.states.items():
            if _state(os.lstat(self.root / rel)) != state:
                raise _changed(rel)

    def remove_created(self) -> None:
        for rel, is_dir, identity in reversed(self.created):
            path = self.root / rel
            try:
                info = os.lstat(path)
                if _identity(info) != identity:
                    continue
                if not is_dir and rel in self.states and _state(info) != self.states[rel]:
                    continue
                if is_dir:
                    os.rmdir(path)
                else:
                    os.unlink(path)
            except OSError:
                continue


def _fill(tree: _FdTree | _PathTree, raw: bytes, scan: ArchiveScan, target: Path) -> list[str]:
    written: list[str] = []
    for name in scan.names:
        parts = name.rstrip("/").split("/")
        folders = parts if name.endswith("/") else parts[:-1]
        for depth in range(1, len(folders) + 1):
            rel = "/".join(folders[:depth])
            if rel not in tree.dirs:
                tree.make_dir(rel)
        if not name.endswith("/"):
            tree.write_file(name, raw, scan)
        written.append(name)
    tree.check_nothing_else(target)
    return written


def _check_written(name: str, scan: ArchiveScan, got: tuple[str, int]) -> None:
    expected = scan.digests[name]
    if got != (expected.sha256, expected.size):
        raise ExtractionError(f"{name} decoded differently while extracting; nothing was extracted")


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


def _open_target(target: Path, exists: bool) -> tuple[int, tuple[int, int] | None]:
    """Open the target folder once; create it first if it is new.

    Returns its descriptor and, for a new target, its identity (so a failed
    run removes the folder it created and nothing else).
    """
    target = Path(os.path.abspath(target))  # a name to open; symbolic links are not resolved
    parent_fd = os.open(str(target.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        created = None
        if not exists:
            try:
                os.mkdir(target.name, DIR_MODE, dir_fd=parent_fd)
            except FileExistsError:
                raise _appeared(str(target)) from None
            created = _identity(os.stat(target.name, dir_fd=parent_fd, follow_symlinks=False))
        try:
            fd = os.open(target.name, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ExtractionError(
                    f"{target} is a symbolic link or not a folder; extraction never follows one"
                ) from None
            raise
        if (created is not None and _identity(os.fstat(fd)) != created) or os.listdir(fd):
            os.close(fd)
            raise ExtractionError(f"{target} changed while extracting; nothing was extracted")
        return fd, created
    finally:
        os.close(parent_fd)


def _remove_new_target(target: Path, created: tuple[int, int]) -> None:
    try:
        if _identity(os.lstat(target)) == created:
            os.rmdir(target)
    except OSError:
        pass


def extract_scanned(
    raw: bytes, scan: ArchiveScan, target: Path | str, *, allow_empty_target: bool = False
) -> list[str]:
    """Write the files and folders of an accepted scan of ``raw`` under ``target``.

    Returns the names written, in archive order. Raises ExtractionError if the
    scan has errors, the target is not usable, an entry this run did not
    create turns up in the tree, or any written file differs from what the
    scan hashed. Then everything this run created is removed again.
    """
    if scan.errors:
        raise ExtractionError("The archive was not accepted; nothing was extracted")
    target = Path(target)
    exists = check_target(target, allow_empty_target)
    tree: _FdTree | _PathTree
    created: tuple[int, int] | None = None
    root_fd = None
    try:
        if _USE_DIR_FD:
            root_fd, created = _open_target(target, exists)
            tree = _FdTree(root_fd)
        else:
            if not exists:
                os.mkdir(target, DIR_MODE)
                created = _identity(os.lstat(target))
            tree = _PathTree(target)
    except OSError as exc:
        raise ExtractionError(f"Could not extract to {target}: {exc.strerror or exc}") from None
    try:
        return _fill(tree, raw, scan, target)
    except BaseException as exc:
        tree.remove_created()
        if created is not None:
            _remove_new_target(target, created)
        if isinstance(exc, ExtractionError):
            raise
        if isinstance(exc, OSError):
            raise ExtractionError(
                f"Could not extract to {target}: {exc.strerror or exc}; nothing was extracted"
            ) from None
        raise
    finally:
        if root_fd is not None:
            os.close(root_fd)
