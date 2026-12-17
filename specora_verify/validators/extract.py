"""Write out exactly the bytes a canonical archive scan hashed.

``extract_scanned`` is the extraction that ``bundle verify --extract-to``
uses. It reads the same in-memory archive bytes the scan checked, decodes
each file entry again, and refuses to finish unless every file it wrote has
the SHA-256 and size the scan reported. So the tree it leaves is the tree
that was verified, whatever other unzip tools would do with the archive.

The target is always a new folder:

1. The target path is used as given, never normalised. Its last part must be
   a plain name (not empty, ``.`` or ``..``). The folder that holds it is the
   rest of the path as given (``.`` when there is none), opened once with
   ``O_DIRECTORY | O_NOFOLLOW``: the operating system resolves that path, so
   ``lnk/../out`` goes where ``mkdir lnk/../out`` would put it, and if that
   folder's own last part is a symbolic link the run is refused.
2. The target is created inside that folder with ``mkdir`` (which fails if
   anything already has that name) and mode 0700, so no other account can
   look inside while it is being filled.
3. Every folder and file is created inside it relative to an open folder
   descriptor, files with ``O_CREAT | O_EXCL | O_NOFOLLOW`` and mode 0600.
4. When every file is written, each is opened again, checked to be the file
   this run created and hashed again against the scan.
5. Only then are the final modes set: 0644 for files and 0755 for folders,
   less whatever the process umask removes (a umask of 077 gives 0600 and
   0700). The archive's own permission bits are ignored.
6. Last, the target name must still refer to the folder created in step 2.

On any failure, or a signal that reaches Python as an exception (the command
line maps SIGINT, SIGTERM and SIGHUP to one), the run removes what it
created, newest first, checking each entry's identity, and the target with
it. Only regular files and folders are created, under the names the scan
validated.

Threat model: another program running as the same user can change any file
that user owns, including files this run is writing; extraction does not try
to defend against that. Its guarantee is that the tree it reports is the
verified tree as of its own final check, that it never follows a symbolic
link inside the target, and that it never writes outside the new folder.

Where the platform has no ``dir_fd`` support (Windows) the same steps are
taken by path.
"""

from __future__ import annotations

import hashlib
import os
import zlib
from pathlib import Path

from specora_verify.validators.zipscan import METHOD_STORED, ArchiveScan

FILE_MODE = 0o644
DIR_MODE = 0o755
_PRIVATE_FILE = 0o600
_PRIVATE_DIR = 0o700
_CHUNK = 1 << 20
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CREATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | getattr(os, "O_BINARY", 0)
_READ_FLAGS = os.O_RDONLY | _NOFOLLOW | getattr(os, "O_BINARY", 0)
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _NOFOLLOW
_USE_DIR_FD = (
    hasattr(os, "O_DIRECTORY")
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "fchmod")
    and all(f in os.supports_dir_fd for f in (os.mkdir, os.open, os.stat, os.unlink, os.rmdir))
)


class ExtractionError(Exception):
    """Nothing was extracted; the message says why."""


def split_target(target: Path | str) -> tuple[str, str]:
    """Split a target path, as given, into (holding folder, new folder name).

    Raises ExtractionError when the last part is not a plain name.
    """
    text = os.fspath(target)
    seps = "/" + (os.sep if os.sep != "/" else "")
    trimmed = text.rstrip(seps)
    parent, name = os.path.split(trimmed)
    if not text or not trimmed or name in ("", ".", ".."):
        raise ExtractionError(
            f"--extract-to needs a new folder name as the last part of the path, got {text!r}"
        )
    return parent or ".", name


def check_target(target: Path | str) -> None:
    """Check, without changing anything, that ``target`` can be created.

    Raises ExtractionError with a message for the user when the last part is
    not a plain name, something already has that name, or the folder that
    would hold it does not exist, is a symbolic link, or is not writable.
    """
    parent, name = split_target(target)
    fd = _open_parent(parent, target)
    try:
        try:
            if fd is not None:
                os.stat(name, dir_fd=fd, follow_symlinks=False)
            else:
                os.lstat(os.path.join(parent, name))
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise ExtractionError(f"Cannot use {target}: {exc.strerror or exc}") from None
        else:
            raise ExtractionError(
                f"{target} already exists; extraction only creates a new folder, "
                "so give a name that is not in use"
            )
        if not os.access(parent, os.W_OK | os.X_OK):
            raise ExtractionError(
                f"Cannot create {target}: the folder that would hold it is not writable"
            )
    finally:
        if fd is not None:
            os.close(fd)


def _open_parent(parent: str, target: Path | str) -> int | None:
    """Open the holding folder as given, refusing a final symbolic link."""
    if not _USE_DIR_FD:
        if not os.path.isdir(parent) or os.path.islink(parent):
            raise ExtractionError(f"The folder that would hold {target} is not a usable folder")
        return None
    try:
        return os.open(parent, _DIR_FLAGS)
    except FileNotFoundError:
        raise ExtractionError(f"The folder that would hold {target} does not exist") from None
    except OSError as exc:
        if os.path.islink(parent):
            raise ExtractionError(
                f"The folder that would hold {target} is a symbolic link ({parent}); "
                "give the path without it"
            ) from None
        raise ExtractionError(f"Cannot use {target}: {exc.strerror or exc}") from None


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _umask() -> int:
    """The process umask (read by setting it and restoring it at once)."""
    mask = os.umask(0o077)
    os.umask(mask)
    return mask


class _NewTree:
    """Entries created under the new target, by descriptor or by path."""

    def __init__(self, parent: str, parent_fd: int | None, name: str) -> None:
        self.parent = parent
        self.parent_fd = parent_fd
        self.name = name
        self.root: tuple[int, int] | None = None
        # (relative path, is folder, identity), in creation order
        self.created: list[tuple[str, bool, tuple[int, int]]] = []

    def _open_dir(self, rel: str) -> int:
        """Open created folder ``rel`` (``""`` is the target) without following links."""
        assert self.parent_fd is not None
        fd = os.open(self.name, _DIR_FLAGS, dir_fd=self.parent_fd)
        try:
            for part in rel.split("/") if rel else []:
                child = os.open(part, _DIR_FLAGS, dir_fd=fd)
                os.close(fd)
                fd = child
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _path(self, rel: str) -> str:
        return os.path.join(self.parent, self.name, *(rel.split("/") if rel else []))

    def make_root(self) -> None:
        try:
            if self.parent_fd is not None:
                os.mkdir(self.name, _PRIVATE_DIR, dir_fd=self.parent_fd)
                info = os.stat(self.name, dir_fd=self.parent_fd, follow_symlinks=False)
            else:
                os.mkdir(self._path(""), _PRIVATE_DIR)
                info = os.lstat(self._path(""))
        except FileExistsError:
            raise ExtractionError(
                f"{os.path.join(self.parent, self.name)} already exists; extraction only "
                "creates a new folder"
            ) from None
        self.root = _identity(info)

    def make_dir(self, rel: str) -> None:
        parent, _, name = rel.rpartition("/")
        if self.parent_fd is None:
            os.mkdir(self._path(rel), _PRIVATE_DIR)
            self.created.append((rel, True, _identity(os.lstat(self._path(rel)))))
            return
        fd = self._open_dir(parent)
        try:
            os.mkdir(name, _PRIVATE_DIR, dir_fd=fd)
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            self.created.append((rel, True, _identity(info)))
        finally:
            os.close(fd)

    def write_file(self, rel: str, raw: bytes, scan: ArchiveScan) -> None:
        start, end, method = scan.spans[rel]
        parent, _, name = rel.rpartition("/")
        if self.parent_fd is None:
            out = os.open(self._path(rel), _CREATE_FLAGS, _PRIVATE_FILE)
        else:
            fd = self._open_dir(parent)
            try:
                out = os.open(name, _CREATE_FLAGS, _PRIVATE_FILE, dir_fd=fd)
            finally:
                os.close(fd)
        self.created.append((rel, False, _identity(os.fstat(out))))
        _check_written(rel, scan, _write_fd(out, raw, start, end, method))

    def _open_entry(self, rel: str, is_dir: bool) -> int:
        if self.parent_fd is None:
            return os.open(self._path(rel), os.O_RDONLY if is_dir else _READ_FLAGS)
        if is_dir:
            return self._open_dir(rel)
        parent, _, name = rel.rpartition("/")
        fd = self._open_dir(parent)
        try:
            return os.open(name, _READ_FLAGS, dir_fd=fd)
        finally:
            os.close(fd)

    def recheck(self, scan: ArchiveScan) -> None:
        """Open every file again; it must be the one created, with the scanned bytes."""
        for rel, is_dir, identity in self.created:
            if is_dir:
                continue
            fd = self._open_entry(rel, False)
            try:
                if _identity(os.fstat(fd)) != identity:
                    raise ExtractionError(f"{rel} was replaced while extracting")
                digest = hashlib.sha256()
                size = 0
                while chunk := os.read(fd, _CHUNK):
                    digest.update(chunk)
                    size += len(chunk)
            finally:
                os.close(fd)
            _check_written(rel, scan, (digest.hexdigest(), size))

    def set_final_modes(self) -> None:
        mask = _umask()
        entries = [(rel, is_dir) for rel, is_dir, _ in self.created]
        # Files first, then folders deepest first, then the target itself.
        ordered = [e for e in entries if not e[1]]
        ordered += sorted((e for e in entries if e[1]), key=lambda e: -e[0].count("/"))
        ordered.append(("", True))
        for rel, is_dir in ordered:
            mode = (DIR_MODE if is_dir else FILE_MODE) & ~mask
            if self.parent_fd is None:
                os.chmod(self._path(rel), mode)
                continue
            fd = self._open_entry(rel, is_dir)
            try:
                os.fchmod(fd, mode)
            finally:
                os.close(fd)

    def check_root(self) -> None:
        """The target name must still be the folder this run created."""
        try:
            if self.parent_fd is not None:
                info = os.stat(self.name, dir_fd=self.parent_fd, follow_symlinks=False)
            else:
                info = os.lstat(self._path(""))
        except OSError:
            info = None
        if info is None or _identity(info) != self.root:
            raise ExtractionError(
                f"{os.path.join(self.parent, self.name)} no longer names the folder this run "
                "created"
            )

    def remove_created(self) -> list[str]:
        """Remove what this run created, newest first; return what could not be removed."""
        left: list[str] = []
        for rel, is_dir, identity in reversed(self.created):
            if not self._remove(rel, is_dir, identity):
                left.append(rel)
        if self.root is not None and not self._remove("", True, self.root):
            left.append(".")
        return left

    def _remove(self, rel: str, is_dir: bool, identity: tuple[int, int]) -> bool:
        try:
            if self.parent_fd is None:
                path = self._path(rel)
                if _identity(os.lstat(path)) == identity:
                    (os.rmdir if is_dir else os.unlink)(path)
                return True
            if rel == "":
                info = os.stat(self.name, dir_fd=self.parent_fd, follow_symlinks=False)
                if _identity(info) == identity:
                    os.rmdir(self.name, dir_fd=self.parent_fd)
                return True
            parent, _, name = rel.rpartition("/")
            fd = self._open_dir(parent)
            try:
                if _identity(os.stat(name, dir_fd=fd, follow_symlinks=False)) == identity:
                    if is_dir:
                        os.rmdir(name, dir_fd=fd)
                    else:
                        os.unlink(name, dir_fd=fd)
            finally:
                os.close(fd)
            return True
        except FileNotFoundError:
            return True
        except OSError:
            return False


def _check_written(name: str, scan: ArchiveScan, got: tuple[str, int]) -> None:
    expected = scan.digests[name]
    if got != (expected.sha256, expected.size):
        raise ExtractionError(f"{name} decoded differently while extracting")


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


def extract_scanned(raw: bytes, scan: ArchiveScan, target: Path | str) -> list[str]:
    """Write the files and folders of an accepted scan of ``raw`` into a new folder.

    Returns the names written, in archive order. Raises ExtractionError if the
    scan has errors, the target cannot be created, or any written file differs
    from what the scan hashed; everything this run created is then removed.
    """
    if scan.errors:
        raise ExtractionError("The archive was not accepted; nothing was extracted")
    parent, name = split_target(target)
    parent_fd = _open_parent(parent, target)
    tree = _NewTree(parent, parent_fd, name)
    try:
        try:
            tree.make_root()
        except OSError as exc:
            raise ExtractionError(f"Cannot create {target}: {exc.strerror or exc}") from None
        try:
            written: list[str] = []
            made: set[str] = set()
            for entry in scan.names:
                parts = entry.rstrip("/").split("/")
                folders = parts if entry.endswith("/") else parts[:-1]
                for depth in range(1, len(folders) + 1):
                    rel = "/".join(folders[:depth])
                    if rel not in made:
                        tree.make_dir(rel)
                        made.add(rel)
                if not entry.endswith("/"):
                    tree.write_file(entry, raw, scan)
                written.append(entry)
            tree.recheck(scan)
            tree.set_final_modes()
            tree.check_root()
            return written
        except BaseException as exc:
            left = tree.remove_created()
            note = (
                f"; {len(left)} entries this run created could not be removed from {target}"
                if left
                else "; nothing was extracted"
            )
            if isinstance(exc, ExtractionError):
                raise ExtractionError(f"{exc}{note}") from None
            if isinstance(exc, OSError):
                raise ExtractionError(
                    f"Could not extract to {target}: {exc.strerror or exc}{note}"
                ) from None
            raise
    finally:
        if parent_fd is not None:
            os.close(parent_fd)
