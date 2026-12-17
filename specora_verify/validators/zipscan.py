"""Read a bundle archive only if it is a canonical ZIP, and hash what it holds.

A ZIP archive describes each entry twice (a local header in front of the data
and a record in the central directory) and allows many optional structures.
Different unzip tools trust different parts of it. Instead of refusing known
bad shapes one at a time, this module accepts only a small, canonical subset
of the format and refuses everything else with a reason. It parses the bytes
itself (``zipfile`` is not used), decompresses each entry, and returns the
SHA-256 of exactly the bytes it decompressed. ``extract.extract_scanned``
writes exactly those bytes; that is the supported extraction. The subset is a
second line of defence for other tools: the test suite checks it against
Python ``zipfile``, Info-ZIP ``unzip``, ``bsdtar`` and macOS ``ditto`` and
``tar``.

The subset:

Layout
    The file is: entries back to back from offset 0, then the central
    directory, then (only when a 32-bit field must be saturated) a ZIP64 end
    record of exactly 44 bytes and a locator, then the end record. No byte is
    outside these structures. No archive comment, no file comments, one disk.
    Central records appear in the same order as the entries. When a ZIP64 end
    record is present, at least one field of the ordinary end record is
    saturated and every other field equals the ZIP64 value. An entry count of
    exactly 65535 may stand without a ZIP64 record.

Headers
    Each local header has the same name, flags, compression method,
    modification time and date as its central record, and the same CRC-32
    and sizes (with flag bit 3 the local header may give zero for any of
    them). Version needed is at most 4.5.

Flags and methods
    Only flag bits 11 (UTF-8 names), 1 and 2 (compression level, read by no
    extractor) and 3 (data descriptor) are allowed. A data descriptor must
    carry its signature and match the central record (ZIP64 form only when
    the local header has a ZIP64 field); a stored entry with one must not
    contain the descriptor signature in its data. Methods: stored and
    deflated. No encryption.

Deflate streams
    Each stream is decoded by zlib (the bytes that are hashed) and walked by
    ``deflate_check``, an independent reading of RFC 1951 that refuses
    streams some inflaters reject: length codes without distance codes,
    incomplete or over-subscribed code sets (except the single one-bit code
    the format allows), bad repeat codes, a missing end-of-block code,
    reserved block types and symbols, distances before the start of the
    output, a bad stored-block length check and trailing bytes. Both must
    agree on the length. A deflated entry may be at most twice its size plus
    1024 bytes long (``MAX_DEFLATE_OVERHEAD``), so an entry that holds few or
    no bytes, a folder entry included, cannot carry a long stream. The
    walker's decoding work for the whole archive is budgeted (see
    ``deflate_check``) in proportion to the entries' declared sizes, so
    streams made of many empty blocks or code tables are refused instead of
    taking time out of proportion to the archive's size.

Extra fields (local and central)
    Only these ids, each with its documented layout: 0x5455 (extended
    timestamp), 0x7875 and 0x5855 (Unix owner and times), 0x000a (NTFS
    times), 0xcafe (Java marker, empty), and 0x0001 (ZIP64 sizes) exactly
    where a 32-bit field is saturated. None of them carries a name, a file
    type, a link target or content.

Attributes
    Host system DOS, Unix, NTFS or macOS. Files: DOS attributes limited to
    read-only, hidden, system, archive and normal; Unix type absent or
    regular; no setuid, setgid or sticky bit. Directories: name ends in "/",
    empty (stored, or deflated as an empty stream), Unix type absent or
    directory.

Names
    UTF-8 with flag bit 11, or plain ASCII; a non-ASCII name only from host
    Unix, NTFS or macOS (for DOS, Info-ZIP ``unzip`` converts names from a
    DOS code page whatever the flag says). Unicode NFC. At most 512 bytes
    and 32 levels. No control, format, private-use, unassigned, non-ASCII
    space or other invisible characters (``_INVISIBLE_RANGES``). Relative paths
    with no empty, "." or ".." component, no component starting with ".."
    (such as macOS "..namedfork"), no backslash, drive letter or character
    Windows refuses, no component over 255 bytes, ending in a dot or space
    or in ";" and digits, starting with a space, in Windows short-name form,
    naming an NTFS metadata file, or naming a Windows device (including the
    superscript-digit forms), and no macOS metadata entries ("._" names
    or a "__MACOSX" folder, which ``ditto`` turns into file metadata while
    other tools write them as files). No two names or folders that collide when
    letter case or Unicode normalization is ignored, and no file used as a
    folder.
"""

from __future__ import annotations

import hashlib
import re
import stat
import struct
import unicodedata
import zlib
from dataclasses import dataclass, field

from specora_verify.validators.deflate_check import (
    DeflateBudget,
    DeflateRefusedError,
    check_deflate,
)

LOCAL_SIG = b"PK\x03\x04"
CENTRAL_SIG = b"PK\x01\x02"
EOCD_SIG = b"PK\x05\x06"
ZIP64_EOCD_SIG = b"PK\x06\x06"
ZIP64_LOCATOR_SIG = b"PK\x06\x07"
DESCRIPTOR_SIG = b"PK\x07\x08"

FLAG_ENCRYPTED = 0x0001
FLAG_LEVEL_BITS = 0x0006
FLAG_DESCRIPTOR = 0x0008
FLAG_STRONG_ENCRYPTION = 0x0040
FLAG_UTF8 = 0x0800
FLAG_MASKED_HEADER = 0x2000
_ENCRYPTION_FLAGS = FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTION | FLAG_MASKED_HEADER

METHOD_STORED = 0
METHOD_DEFLATED = 8

MAX_VERSION_NEEDED = 45
MAX_COMPONENT_BYTES = 255
# A whole name may be at most 512 bytes, so that a tool writing by path can
# still put it under a folder of up to about 500 bytes (macOS refuses paths
# over 1024 bytes in all).
MAX_NAME_BYTES = 512
MAX_DEPTH = 32
# More entries than this are refused before any is read; it bounds the time
# and memory a scan of tiny entries takes.
MAX_ENTRIES = 100_000
# A deflated entry's compressed size may be at most twice its size plus this
# many bytes. Common compressors stay far below it (stored blocks add 5 bytes
# per 64 KiB; fixed codes at most 1 bit per byte), and it bounds the work of
# walking the stream of an entry that holds few or no bytes.
MAX_DEFLATE_OVERHEAD = 1024
ACCEPTED_HOST_SYSTEMS = {0: "DOS", 3: "Unix", 10: "NTFS", 19: "macOS"}
# Host systems under which unzip tools take a non-ASCII name's bytes as they
# are. Under DOS (0), Info-ZIP unzip converts the name from a DOS code page
# whatever the UTF-8 flag says, so a non-ASCII name is accepted only from
# these hosts.
NON_ASCII_NAME_HOSTS = frozenset({3, 10, 19})

EXTRA_ZIP64 = 0x0001
EXTRA_NTFS = 0x000A
EXTRA_TIMESTAMP = 0x5455
EXTRA_UNIX_OLD = 0x5855
EXTRA_UNIX_OWNER = 0x7875
EXTRA_JAVA = 0xCAFE
ALLOWED_EXTRA_IDS = frozenset(
    {EXTRA_ZIP64, EXTRA_NTFS, EXTRA_TIMESTAMP, EXTRA_UNIX_OLD, EXTRA_UNIX_OWNER, EXTRA_JAVA}
)

_DOS_FILE_BITS = 0x01 | 0x02 | 0x04 | 0x20 | 0x80
_DOS_DIRECTORY = 0x10
_U32 = 0xFFFFFFFF
_U16 = 0xFFFF
_CHUNK = 1 << 16
_KEEP_LIMIT = 1 << 20

_WINDOWS_FORBIDDEN = set('<>:"|?*\\')
_SUPERSCRIPT_DIGITS = {"¹": "1", "²": "2", "³": "3"}
_WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"} | {
    f"{base}{n}" for base in ("COM", "LPT") for n in range(10)
}
_REFUSED_CATEGORIES = {"Cc", "Cf", "Co", "Cs", "Cn", "Zl", "Zp"}
# Default-ignorable code points (Unicode DerivedCoreProperties) that are not
# already refused by category, plus blank symbols that render as nothing.
_INVISIBLE_RANGES = (
    (0x034F, 0x034F),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x2800, 0x2800),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFFA0, 0xFFA0),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)
# A trailing ";" with digits is a version suffix that unzip removes.
_VERSION_SUFFIX = re.compile(r";[0-9]*\Z")
# Windows 8.3 short-name form (for example LONGNA~1.TXT), which can name an
# existing long file on volumes that keep short names.
_SHORT_NAME = re.compile(r"[^.~]{1,6}~[0-9]{1,6}(?:\.[^.]{0,3})?\Z")
# NTFS metadata files at a volume root.
_NTFS_METAFILES = {
    "$mft",
    "$mftmirr",
    "$logfile",
    "$volume",
    "$attrdef",
    "$bitmap",
    "$boot",
    "$badclus",
    "$secure",
    "$upcase",
    "$extend",
    "$quota",
    "$objid",
    "$reparse",
}


def _invisible(ch: str) -> bool:
    code = ord(ch)
    return any(low <= code <= high for low, high in _INVISIBLE_RANGES)


class ArchiveRefusedError(Exception):
    """The archive is outside the accepted subset; the message says why."""


@dataclass(frozen=True)
class EntryDigest:
    """SHA-256 and length of the bytes an entry decompresses to."""

    sha256: str
    size: int


@dataclass
class ArchiveScan:
    """What a canonical archive holds: names, digests and kept contents."""

    errors: list[str] = field(default_factory=list)
    names: list[str] = field(default_factory=list)
    digests: dict[str, EntryDigest] = field(default_factory=dict)
    kept: dict[str, bytes] = field(default_factory=dict)
    # Where each file entry's data lies in the archive bytes and how it is
    # compressed: (start, end, method). Used to extract exactly the bytes
    # that were hashed.
    spans: dict[str, tuple[int, int, int]] = field(default_factory=dict)


@dataclass
class _Central:
    raw_name: bytes
    made_by: int
    version: int
    flags: int
    method: int
    time: int
    date: int
    crc: int
    csize: int
    usize: int
    offset: int
    internal: int
    external: int


# --- extra fields ---------------------------------------------------------


def _parse_extra(extra: bytes, where: str) -> dict[int, bytes]:
    fields: dict[int, bytes] = {}
    pos = 0
    while pos < len(extra):
        if pos + 4 > len(extra):
            raise ArchiveRefusedError(f"has a malformed {where} extra field")
        header_id, size = struct.unpack_from("<HH", extra, pos)
        pos += 4
        if pos + size > len(extra):
            raise ArchiveRefusedError(f"has a malformed {where} extra field")
        if header_id in fields:
            raise ArchiveRefusedError(f"repeats {where} extra field 0x{header_id:04x}")
        if header_id not in ALLOWED_EXTRA_IDS:
            raise ArchiveRefusedError(
                f"has {where} extra field 0x{header_id:04x}, which is not accepted "
                "(only timestamp, owner, NTFS time, Java marker and required ZIP64 fields are)"
            )
        data = extra[pos : pos + size]
        if not _extra_layout_ok(header_id, data, where):
            raise ArchiveRefusedError(f"has a malformed {where} extra field 0x{header_id:04x}")
        fields[header_id] = data
        pos += size
    return fields


def _extra_layout_ok(header_id: int, data: bytes, where: str) -> bool:
    """Whether an allow-listed field has its documented layout."""
    if header_id == EXTRA_TIMESTAMP:
        if not data or data[0] & ~0x07 or (len(data) - 1) % 4:
            return False
        times = (len(data) - 1) // 4
        present = bin(data[0] & 0x07).count("1")
        return times == present if where == "local" else times <= present
    if header_id == EXTRA_UNIX_OWNER:
        if len(data) < 3 or data[0] != 1:
            return False
        uid_size = data[1]
        if not 1 <= uid_size <= 8 or len(data) < 3 + uid_size:
            return False
        gid_size = data[2 + uid_size]
        return 1 <= gid_size <= 8 and len(data) == 3 + uid_size + gid_size
    if header_id == EXTRA_UNIX_OLD:
        return len(data) in (8, 12)
    if header_id == EXTRA_NTFS:
        return len(data) == 32 and struct.unpack_from("<HH", data, 4) == (1, 24)
    if header_id == EXTRA_JAVA:
        return len(data) == 0
    return header_id == EXTRA_ZIP64  # checked where the saturated fields are known


def _zip64_values(fields: dict[int, bytes], wanted: int, where: str) -> list[int]:
    """The ZIP64 values for ``wanted`` saturated fields; refuse any other layout."""
    data = fields.get(EXTRA_ZIP64)
    if wanted == 0:
        if data is not None:
            raise ArchiveRefusedError(f"has a {where} ZIP64 extra field although no size needs one")
        return []
    if data is None or len(data) != 8 * wanted:
        raise ArchiveRefusedError(f"has a missing or malformed {where} ZIP64 extra field")
    return [struct.unpack_from("<Q", data, 8 * i)[0] for i in range(wanted)]


# --- end records and central directory -----------------------------------


def _end_records(raw: bytes) -> tuple[int, int, int]:
    """Return (entry count, central directory offset, central directory end)."""
    size = len(raw)
    if size < 22:
        raise ArchiveRefusedError("Archive is too short to be a ZIP file")
    eocd_at = size - 22
    if raw[eocd_at : eocd_at + 4] != EOCD_SIG:
        last = raw.rfind(EOCD_SIG)
        if last != -1 and last + 22 <= size:
            (comment,) = struct.unpack_from("<H", raw, last + 20)
            if comment and last + 22 + comment == size:
                raise ArchiveRefusedError(
                    "Archive has a comment; archive comments are not accepted"
                )
        raise ArchiveRefusedError(
            "Archive does not end with an end record (not a ZIP file, or data after it)"
        )
    disk, cd_disk, n_disk, n_total, cd_size, cd_offset, comment = struct.unpack_from(
        "<HHHHIIH", raw, eocd_at + 4
    )
    if comment:
        raise ArchiveRefusedError("Archive end record declares a comment")
    if disk != 0 or cd_disk != 0:
        raise ArchiveRefusedError("Archive spans more than one disk")

    locator_at = eocd_at - 20
    saturated = _U16 in (n_disk, n_total) or _U32 in (cd_size, cd_offset)
    if locator_at >= 0 and raw[locator_at : locator_at + 4] == ZIP64_LOCATOR_SIG:
        _, loc_disk, z64_at, disks = struct.unpack_from("<4sIQI", raw, locator_at)
        if loc_disk != 0 or disks != 1:
            raise ArchiveRefusedError("Archive ZIP64 locator names another disk")
        if z64_at + 56 != locator_at or raw[z64_at : z64_at + 4] != ZIP64_EOCD_SIG:
            raise ArchiveRefusedError(
                "Archive ZIP64 end record is not directly in front of its locator, or has "
                "extensible data"
            )
        (z_size, _made, _need, z_disk, z_cd_disk, z_n_disk, z_n_total, z_cd_size, z_cd_offset) = (
            struct.unpack_from("<QHHIIQQQQ", raw, z64_at + 4)
        )
        if z_size != 44:
            raise ArchiveRefusedError("Archive ZIP64 end record has extensible data")
        if z_disk != 0 or z_cd_disk != 0:
            raise ArchiveRefusedError("Archive spans more than one disk")
        if not saturated:
            raise ArchiveRefusedError(
                "Archive has a ZIP64 end record although no field of its end record needs one"
            )
        pairs = (
            (n_disk, z_n_disk, _U16),
            (n_total, z_n_total, _U16),
            (cd_size, z_cd_size, _U32),
            (cd_offset, z_cd_offset, _U32),
        )
        for ordinary, z64, limit in pairs:
            if ordinary not in (limit, z64):
                raise ArchiveRefusedError("Archive end record and ZIP64 end record disagree")
        if z_n_disk != z_n_total:
            raise ArchiveRefusedError("Archive end record entry counts disagree")
        cd_end = z64_at
        n_total, cd_size, cd_offset = z_n_total, z_cd_size, z_cd_offset
    else:
        # Writers store exactly 65,535 entries in the 16-bit count without a
        # ZIP64 record; with no locator present that value is the count.
        if _U32 in (cd_size, cd_offset):
            raise ArchiveRefusedError(
                "Archive end record has a saturated field but no ZIP64 end record"
            )
        if n_disk != n_total:
            raise ArchiveRefusedError("Archive end record entry counts disagree")
        cd_end = eocd_at
    if cd_offset > cd_end or cd_offset + cd_size != cd_end:
        raise ArchiveRefusedError(
            "Archive central directory is not directly in front of its end record"
        )
    return n_total, cd_offset, cd_end


def _central_records(raw: bytes, count: int, start: int, end: int) -> list[_Central]:
    records: list[_Central] = []
    pos = start
    for _ in range(count):
        if pos + 46 > end or raw[pos : pos + 4] != CENTRAL_SIG:
            raise ArchiveRefusedError(
                "Archive central directory holds fewer records than its end record counts"
            )
        (
            made_by,
            version,
            flags,
            method,
            time,
            date,
            crc,
            csize,
            usize,
            name_len,
            extra_len,
            comment_len,
            disk,
            internal,
            external,
            offset,
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", raw, pos + 4)
        name_at = pos + 46
        next_pos = name_at + name_len + extra_len + comment_len
        if next_pos > end:
            raise ArchiveRefusedError("Archive central directory record runs past the directory")
        raw_name = raw[name_at : name_at + name_len]
        label = repr(raw_name.decode("utf-8", "replace"))
        if comment_len:
            raise ArchiveRefusedError(
                f"Archive entry {label} has a file comment; comments are not accepted"
            )
        if disk != 0:
            raise ArchiveRefusedError(f"Archive entry {label} names another disk")
        try:
            extra = raw[name_at + name_len : name_at + name_len + extra_len]
            fields = _parse_extra(extra, "central")
            wanted = [usize == _U32, csize == _U32, offset == _U32]
            values = _zip64_values(fields, sum(wanted), "central")
        except ArchiveRefusedError as exc:
            raise ArchiveRefusedError(f"Archive entry {label} {exc}") from None
        if wanted[0]:
            usize = values.pop(0)
        if wanted[1]:
            csize = values.pop(0)
        if wanted[2]:
            offset = values.pop(0)
        records.append(
            _Central(
                raw_name=raw_name,
                made_by=made_by,
                version=version,
                flags=flags,
                method=method,
                time=time,
                date=date,
                crc=crc,
                csize=csize,
                usize=usize,
                offset=offset,
                internal=internal,
                external=external,
            )
        )
        pos = next_pos
    if pos != end:
        raise ArchiveRefusedError(
            "Archive central directory holds more records than its end record counts"
        )
    return records


# --- names and attributes -------------------------------------------------


def _decode_name(rec: _Central) -> str:
    if rec.flags & FLAG_UTF8:
        try:
            return rec.raw_name.decode("utf-8")
        except UnicodeDecodeError:
            raise ArchiveRefusedError(
                f"Archive entry name {rec.raw_name!r} is not valid UTF-8 although its "
                "UTF-8 flag is set"
            ) from None
    if not rec.raw_name.isascii():
        raise ArchiveRefusedError(
            f"Archive entry name {rec.raw_name!r} has non-ASCII bytes without the UTF-8 flag; "
            "unzip tools read such names differently (write the archive with the UTF-8 flag)"
        )
    return rec.raw_name.decode("ascii")


def _check_name_host(rec: _Central, name: str) -> None:
    host = rec.made_by >> 8
    if not name.isascii() and host not in NON_ASCII_NAME_HOSTS:
        label = ACCEPTED_HOST_SYSTEMS.get(host, str(host))
        raise ArchiveRefusedError(
            f"Archive entry name {name!r} is not ASCII and the archive says it was written "
            f"on {label}; unzip converts such names from a DOS code page and writes a "
            "different name (write non-ASCII names with a tool that records Unix, for "
            "example Python zipfile on macOS or Linux)"
        )


def unsafe_name_reason(name: str) -> str | None:
    """Why an entry name is outside the accepted names, or None."""
    if not name:
        return "is empty"
    if len(name.encode("utf-8")) > MAX_NAME_BYTES:
        return f"is longer than {MAX_NAME_BYTES} bytes"
    if name.rstrip("/").count("/") >= MAX_DEPTH:
        return f"is more than {MAX_DEPTH} path components deep"
    if not unicodedata.is_normalized("NFC", name):
        return "is not in Unicode NFC"
    if name.isascii() and name.isprintable():
        characters = ""  # printable ASCII: nothing below can match
    else:
        characters = name
    for ch in characters:
        category = unicodedata.category(ch)
        if category == "Cc":
            return "contains a control character"
        if category in _REFUSED_CATEGORIES or _invisible(ch):
            return f"contains an invisible or unassigned character (U+{ord(ch):04X})"
        if category == "Zs" and ch != " ":
            return f"contains a non-ASCII space character (U+{ord(ch):04X})"
    if name.startswith("/"):
        return "is an absolute path"
    if len(name) >= 2 and name[1] == ":":
        return "starts with a drive letter"
    if "\\" in name:
        return "contains a backslash"
    if any(ch in _WINDOWS_FORBIDDEN for ch in name):
        return 'contains a character Windows does not allow (< > : " | ? *)'
    parts = name[:-1].split("/") if name.endswith("/") else name.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            return "has an empty, '.' or '..' path component"
        if len(part.encode("utf-8")) > MAX_COMPONENT_BYTES:
            return f"has a path component longer than {MAX_COMPONENT_BYTES} bytes"
        if part.endswith((".", " ")):
            return "has a path component ending in a dot or space"
        if part.startswith(" "):
            return "has a path component starting with a space"
        if part.startswith("._") or part == "__MACOSX":
            return (
                "is a macOS metadata entry, which ditto applies as file metadata while other "
                "tools write it as a file (create the archive with ditto --norsrc)"
            )
        if part.startswith(".."):
            return "has a path component starting with '..' (such as '..namedfork' on macOS)"
        if _VERSION_SUFFIX.search(part):
            return "has a path component ending in ';' and digits, which unzip removes"
        if _SHORT_NAME.match(part):
            return "has a path component in Windows short-name form (such as NAME~1.TXT)"
        if part.lower() in _NTFS_METAFILES:
            return "uses a name reserved for NTFS metadata"
        base = part.split(".")[0].rstrip(" ").upper()
        base = "".join(_SUPERSCRIPT_DIGITS.get(ch, ch) for ch in base)
        if base in _WINDOWS_RESERVED:
            return "uses a device name reserved on Windows"
    return None


def name_key(name: str) -> str:
    """Key under which two names land on the same file on some system."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).casefold())


def _attribute_error(rec: _Central, name: str) -> str | None:
    host = rec.made_by >> 8
    if host not in ACCEPTED_HOST_SYSTEMS:
        return f"was written on host system {host}; only DOS, Unix, NTFS and macOS are accepted"
    if rec.internal not in (0, 1):
        return "has internal attributes other than the text bit"
    dos = rec.external & 0xFF
    mode = rec.external >> 16
    kind = stat.S_IFMT(mode)
    if stat.S_ISLNK(mode):
        return "is a symbolic link"
    if mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
        return "has the setuid, setgid or sticky bit"
    if name.endswith("/"):
        if dos & ~(_DOS_FILE_BITS | _DOS_DIRECTORY) or kind not in (0, stat.S_IFDIR):
            return "is named as a directory but its attributes describe something else"
        return None
    if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
        return "is not a regular file or directory (a device, FIFO or socket)"
    if dos & ~_DOS_FILE_BITS or kind == stat.S_IFDIR:
        return "has attributes that do not describe a regular file"
    return None


def _show(name: str) -> str:
    """A name for a message, shortened when long."""
    return repr(name) if len(name) <= 200 else repr(name[:100] + "..." + name[-60:])


class _Node:
    """One path component in the tree of entry names, keyed by ``name_key``."""

    __slots__ = ("children", "is_dir_entry", "is_file", "spellings")

    def __init__(self) -> None:
        self.children: dict[str, _Node] = {}
        self.spellings: dict[str, None] = {}
        self.is_file = False
        self.is_dir_entry = False


def _name_errors(names: list[str]) -> list[str]:
    """Name rules, then collisions, in time and memory linear in the name bytes."""
    errors: list[str] = []
    for name in names:
        reason = unsafe_name_reason(name)
        if reason is not None:
            errors.append(f"Archive entry name is unsafe ({reason}): {_show(name)}")
    if errors:
        return errors

    root = _Node()
    for name in names:
        parts = name.rstrip("/").split("/")
        node = root
        for depth, part in enumerate(parts):
            child = node.children.get(name_key(part))
            if child is None:
                child = _Node()
                node.children[name_key(part)] = child
            if part not in child.spellings:
                child.spellings[part] = None
                if len(child.spellings) == 2:
                    errors.append(
                        "Archive entry names collide when letter case or Unicode "
                        "normalization is ignored: "
                        + ", ".join(
                            repr("/".join([*parts[:depth], s])) for s in sorted(child.spellings)
                        )
                    )
            last = depth == len(parts) - 1
            if not last and child.is_file:
                errors.append(
                    f"Archive entry {'/'.join(parts[: depth + 1])!r} is a file and also the "
                    f"directory of {name!r}"
                )
                break
            if last:
                if name.endswith("/"):
                    if child.is_file:
                        errors.append(
                            f"Archive entry {name.rstrip('/')!r} is a file and also a "
                            "directory entry"
                        )
                    child.is_dir_entry = True
                else:
                    if child.is_dir_entry:
                        errors.append(
                            f"Archive entry {name!r} is a file and also a directory entry"
                        )
                    elif child.children:
                        errors.append(
                            f"Archive entry {name!r} is a file and also the directory of "
                            "another entry"
                        )
                    child.is_file = True
            node = child
    return errors


# --- entries --------------------------------------------------------------


def _check_flags(rec: _Central) -> None:
    flags = rec.flags
    if flags & _ENCRYPTION_FLAGS:
        raise ArchiveRefusedError("is encrypted")
    if rec.method not in (METHOD_STORED, METHOD_DEFLATED):
        raise ArchiveRefusedError(
            f"uses compression method {rec.method}; only stored and deflated are accepted"
        )
    # Bits 1 and 2 only record a compression level; zip -9 sets them on
    # stored entries too, and no extractor reads them.
    allowed = FLAG_UTF8 | FLAG_LEVEL_BITS | FLAG_DESCRIPTOR
    if flags & ~allowed:
        raise ArchiveRefusedError(
            f"has general purpose flag bits 0x{flags & ~allowed:04x}, which are not accepted"
        )
    if rec.version > MAX_VERSION_NEEDED:
        raise ArchiveRefusedError(
            f"needs ZIP version {rec.version / 10:.1f}; at most 4.5 is accepted"
        )


def _check_entry(
    raw: bytes, rec: _Central, start: int, limit: int, name: str, budget: DeflateBudget
) -> tuple[int, EntryDigest | None, bytes | None, tuple[int, int]]:
    """Check one entry at ``start``.

    Returns the offset after it, its digest and content, and where its data lies.
    """
    if start + 30 > limit or raw[start : start + 4] != LOCAL_SIG:
        raise ArchiveRefusedError("has no valid local header")
    (_, version, flags, method, time, date, crc, csize, usize, name_len, extra_len) = (
        struct.unpack_from("<4sHHHHHIIIHH", raw, start)
    )
    name_at = start + 30
    data_at = name_at + name_len + extra_len
    if data_at > limit:
        raise ArchiveRefusedError("has a local header that runs into the central directory")
    if raw[name_at : name_at + name_len] != rec.raw_name:
        raise ArchiveRefusedError("has a different name in its local header and central directory")
    if flags != rec.flags:
        raise ArchiveRefusedError("has different flags in its local header and central directory")
    if method != rec.method:
        raise ArchiveRefusedError(
            "has a different compression method in its local header and central directory"
        )
    if (time, date) != (rec.time, rec.date):
        raise ArchiveRefusedError(
            "has a different modification time in its local header and central directory"
        )
    if version > MAX_VERSION_NEEDED:
        raise ArchiveRefusedError(f"needs ZIP version {version / 10:.1f}; at most 4.5 is accepted")
    fields = _parse_extra(raw[name_at + name_len : data_at], "local")

    if _U32 in (csize, usize):
        if not (csize == _U32 and usize == _U32):
            raise ArchiveRefusedError("has a local header with only one size in ZIP64 form")
        usize, csize = _zip64_values(fields, 2, "local")
    else:
        _zip64_values(fields, 0, "local")
    local = (crc, csize, usize)
    central = (rec.crc, rec.csize, rec.usize)
    if flags & FLAG_DESCRIPTOR:
        agrees = all(v in (0, want) for v, want in zip(local, central, strict=True))
    else:
        agrees = local == central
    if not agrees:
        raise ArchiveRefusedError(
            "has a different CRC-32 or size in its local header and central directory"
        )

    data_end = data_at + rec.csize
    if data_end > limit:
        raise ArchiveRefusedError("has data that runs into the central directory")
    end = data_end
    if flags & FLAG_DESCRIPTOR:
        fmt = "<4sIQQ" if EXTRA_ZIP64 in fields else "<4sIII"
        size = struct.calcsize(fmt)
        if data_end + size > limit:
            raise ArchiveRefusedError("has a data descriptor that runs into the central directory")
        sig, d_crc, d_csize, d_usize = struct.unpack_from(fmt, raw, data_end)
        if sig != DESCRIPTOR_SIG:
            raise ArchiveRefusedError("has a data descriptor without its signature")
        if (d_crc, d_csize, d_usize) != central:
            raise ArchiveRefusedError(
                "has a data descriptor that does not match the central directory"
            )
        end = data_end + size

    data = memoryview(raw)[data_at:data_end]
    if name.endswith("/"):
        if rec.usize or rec.crc:
            raise ArchiveRefusedError("is a directory entry that is not empty")
        if rec.method == METHOD_STORED and rec.csize:
            raise ArchiveRefusedError("is a directory entry that is not empty")
        if rec.method == METHOD_DEFLATED:
            # jar writes directory entries as an empty deflate stream.
            _inflate(data, rec, budget)
        return end, None, None, (data_at, data_end)

    if rec.method == METHOD_STORED:
        if rec.csize != rec.usize:
            raise ArchiveRefusedError("is stored but its compressed size differs from its size")
        if flags & FLAG_DESCRIPTOR and raw.find(DESCRIPTOR_SIG, data_at, data_end) != -1:
            # A reader that follows local headers finds the end of stored data
            # with no size by looking for the descriptor signature, so the data
            # must not contain it.
            raise ArchiveRefusedError(
                "is stored with a data descriptor and its data contains the descriptor "
                "signature, so a streaming reader would end it early"
            )
        if zlib.crc32(data) != rec.crc:
            raise ArchiveRefusedError("CRC-32 does not match its data")
        content = bytes(data) if len(data) <= _KEEP_LIMIT else None
        digest = EntryDigest(hashlib.sha256(data).hexdigest(), len(data))
        return end, digest, content, (data_at, data_end)
    digest, content = _inflate(data, rec, budget)
    return end, digest, content, (data_at, data_end)


def _inflate(
    data: memoryview, rec: _Central, budget: DeflateBudget
) -> tuple[EntryDigest, bytes | None]:
    """Decompress one entry, never producing more than its declared size."""
    if len(data) > 2 * rec.usize + MAX_DEFLATE_OVERHEAD:
        raise ArchiveRefusedError(
            f"has compressed data longer than twice its size plus {MAX_DEFLATE_OVERHEAD} "
            "bytes, which no common compressor writes"
        )
    digest = hashlib.sha256()
    crc = 0
    produced = 0
    keep: list[bytes] = []
    d = zlib.decompressobj(-15)
    pos = 0
    pending = b""
    try:
        while True:
            if not pending and pos < len(data):
                pending = bytes(data[pos : pos + _CHUNK])
                pos += len(pending)
            out = d.decompress(pending, _CHUNK)
            pending = d.unconsumed_tail
            produced += len(out)
            if produced > rec.usize:
                raise ArchiveRefusedError("decompresses to more bytes than its declared size")
            digest.update(out)
            crc = zlib.crc32(out, crc)
            if produced <= _KEEP_LIMIT:
                keep.append(out)
            if d.eof:
                break
            if not out and not pending and pos >= len(data):
                break
    except zlib.error as exc:
        raise ArchiveRefusedError(
            f"has compressed data that is not valid deflate data ({exc})"
        ) from None
    if not d.eof:
        raise ArchiveRefusedError("has compressed data that ends before its deflate stream does")
    if d.unused_data or pending or pos < len(data):
        raise ArchiveRefusedError("has bytes after the end of its compressed data")
    if produced != rec.usize:
        raise ArchiveRefusedError("decompresses to a different size than declared")
    if crc != rec.crc:
        raise ArchiveRefusedError("CRC-32 does not match its data")
    try:
        walked = check_deflate(data, rec.usize, budget)
    except DeflateRefusedError as exc:
        raise ArchiveRefusedError(f"has compressed data that {exc}") from None
    if walked != produced:
        raise ArchiveRefusedError("has compressed data that two decoders read differently")
    content = b"".join(keep) if produced <= _KEEP_LIMIT else None
    return EntryDigest(digest.hexdigest(), produced), content


# --- entry point ----------------------------------------------------------


def scan_archive(
    raw: bytes, max_uncompressed_bytes: int, keep: frozenset[str] = frozenset()
) -> ArchiveScan:
    """Check that ``raw`` is a canonical ZIP and hash every entry.

    Returns the entry names in archive order, the digest of every file entry,
    and the decompressed content of the names in ``keep`` (up to 1 MiB each).
    Any departure from the subset is reported in ``errors``; malformed input
    never raises.
    """
    scan = ArchiveScan()
    try:
        _scan(raw, max_uncompressed_bytes, keep, scan)
    except ArchiveRefusedError as exc:
        scan.errors.append(str(exc))
    except (struct.error, IndexError, ValueError, OverflowError) as exc:
        scan.errors.append(f"Archive is malformed ({exc})")
    if scan.errors:
        scan.digests.clear()
        scan.kept.clear()
    return scan


def _scan(raw: bytes, limit_bytes: int, keep: frozenset[str], scan: ArchiveScan) -> None:
    count, cd_offset, cd_end = _end_records(raw)
    if count == 0:
        raise ArchiveRefusedError("Archive has no entries")
    if count > MAX_ENTRIES:
        raise ArchiveRefusedError(f"Archive has more than {MAX_ENTRIES} entries ({count})")
    records = _central_records(raw, count, cd_offset, cd_end)

    names: list[str] = []
    for rec in records:
        name = _decode_name(rec)
        _check_name_host(rec, name)
        try:
            _check_flags(rec)
        except ArchiveRefusedError as exc:
            raise ArchiveRefusedError(f"Archive entry {name!r} {exc}") from None
        problem = _attribute_error(rec, name)
        if problem is not None:
            raise ArchiveRefusedError(f"Archive entry {name!r} {problem}")
        names.append(name)
    scan.names = names

    seen: dict[str, int] = {}
    for name in names:
        seen[name] = seen.get(name, 0) + 1
    duplicates = sorted(n for n, c in seen.items() if c > 1)
    if duplicates:
        raise ArchiveRefusedError(
            "Archive contains duplicate entry names: " + ", ".join(duplicates)
        )
    name_errors = _name_errors(names)
    if name_errors:
        scan.errors.extend(name_errors)
        return

    declared = sum(rec.usize for rec in records)
    if declared > limit_bytes:
        raise ArchiveRefusedError(
            f"Archive entries declare {declared} bytes uncompressed, more than the limit of "
            f"{limit_bytes} (raise it with --max-uncompressed-bytes)"
        )

    position = 0
    budget = DeflateBudget()  # decoding work for every deflate stream in the archive
    for rec, name in zip(records, names, strict=True):
        if rec.offset != position:
            if rec.offset < position:
                raise ArchiveRefusedError(f"Archive entries overlap at entry {name!r}")
            raise ArchiveRefusedError(
                "Archive has bytes outside its entries (data before the first entry, "
                "between entries, or out of central directory order)"
            )
        try:
            position, digest, content, span = _check_entry(
                raw, rec, position, cd_offset, name, budget
            )
        except ArchiveRefusedError as exc:
            raise ArchiveRefusedError(f"Archive entry {name!r} {exc}") from None
        if digest is not None:
            scan.digests[name] = digest
            scan.spans[name] = (span[0], span[1], rec.method)
            if name in keep and content is not None:
                scan.kept[name] = content
    if position != cd_offset:
        raise ArchiveRefusedError(
            "Archive has bytes between its last entry and its central directory"
        )
