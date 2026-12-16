"""A ZIP writer for tests where every header field can be set on its own.

Each ``Member`` describes one entry. Fields set in ``local`` or ``central``
override that header only, so tests can build archives whose two headers
disagree. ``build`` writes the entries, the central directory, an optional
ZIP64 end record and locator, and the end record.
"""

from __future__ import annotations

import hashlib
import json
import stat
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any

FLAG_DESCRIPTOR = 0x0008
FLAG_UTF8 = 0x0800
DOS_DIRECTORY = 0x10
U32 = 0xFFFFFFFF
U16 = 0xFFFF


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def deflate(data: bytes, level: int = 9) -> bytes:
    c = zlib.compressobj(level, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def extra(header_id: int, data: bytes) -> bytes:
    """One extra field: id, length, data."""
    return struct.pack("<HH", header_id, len(data)) + data


def manifest(files: dict[str, bytes]) -> bytes:
    """A bundle manifest listing ``files`` with their hash and size."""
    return json.dumps(
        {
            "schema_version": "1.1.0",
            "bundle_created_at": "2026-03-01T00:00:00Z",
            "artifacts": [
                {"name": n, "sha256": sha256(c), "size_bytes": len(c)} for n, c in files.items()
            ],
        },
        sort_keys=True,
    ).encode()


@dataclass
class Member:
    """One archive entry; ``local`` and ``central`` override one header each."""

    name: str | bytes
    content: bytes = b""
    method: int = 8
    flags: int = 0
    mode: int | None = None
    dos: int = 0
    system: int = 3
    version_needed: int = 20
    time: int = 0x6000
    date: int = 0x5A21
    local_extra: bytes = b""
    central_extra: bytes = b""
    comment: bytes = b""
    internal: int = 0
    descriptor: str | None = None  # None, "signed", "unsigned", "signed64"
    payload: bytes | None = None
    local: dict[str, Any] = field(default_factory=dict)
    central: dict[str, Any] = field(default_factory=dict)

    @property
    def raw_name(self) -> bytes:
        return self.name if isinstance(self.name, bytes) else self.name.encode("utf-8")

    @property
    def is_dir(self) -> bool:
        return self.raw_name.endswith(b"/")

    def data(self) -> bytes:
        if self.payload is not None:
            return self.payload
        return deflate(self.content) if self.method == 8 else self.content

    def external(self) -> int:
        mode = self.mode
        if mode is None:
            mode = (stat.S_IFDIR | 0o755) if self.is_dir else (stat.S_IFREG | 0o644)
        return (mode << 16) | self.dos


def build(
    members: list[Member],
    *,
    comment: bytes = b"",
    zip64: dict[str, Any] | None = None,
    end: dict[str, Any] | None = None,
    before: bytes = b"",
    after: bytes = b"",
) -> bytes:
    """Write an archive.

    ``zip64`` adds a ZIP64 end record and locator; its keys override the
    record's values (``ext`` adds extensible data). ``end`` overrides values
    of the ordinary end record. ``before`` and ``after`` add bytes in front of
    the first entry and after the end record.
    """
    out = bytearray(before)
    central = bytearray()
    for m in members:
        data = m.data()
        crc = zlib.crc32(m.content)
        flags = m.flags
        if not m.raw_name.isascii() and isinstance(m.name, str):
            flags |= FLAG_UTF8
        if m.descriptor:
            flags |= FLAG_DESCRIPTOR
        offset = len(out)
        loc = {
            "version": m.version_needed,
            "flags": flags,
            "method": m.method,
            "time": m.time,
            "date": m.date,
            "crc": 0 if m.descriptor else crc,
            "csize": 0 if m.descriptor else len(data),
            "usize": 0 if m.descriptor else len(m.content),
            "name": m.raw_name,
            "extra": m.local_extra,
        }
        loc.update(m.local)
        out += struct.pack(
            "<4sHHHHHIIIHH",
            b"PK\x03\x04",
            loc["version"],
            loc["flags"],
            loc["method"],
            loc["time"],
            loc["date"],
            loc["crc"] & U32,
            loc["csize"] & U32,
            loc["usize"] & U32,
            len(loc["name"]),
            len(loc["extra"]),
        )
        out += loc["name"] + loc["extra"] + data
        if m.descriptor == "signed":
            out += b"PK\x07\x08" + struct.pack("<III", crc, len(data), len(m.content))
        elif m.descriptor == "unsigned":
            out += struct.pack("<III", crc, len(data), len(m.content))
        elif m.descriptor == "signed64":
            out += b"PK\x07\x08" + struct.pack("<IQQ", crc, len(data), len(m.content))
        cen = {
            "made_by": (m.system << 8) | 20,
            "version": m.version_needed,
            "flags": flags,
            "method": m.method,
            "time": m.time,
            "date": m.date,
            "crc": crc,
            "csize": len(data),
            "usize": len(m.content),
            "name": m.raw_name,
            "extra": m.central_extra,
            "comment": m.comment,
            "disk": 0,
            "internal": m.internal,
            "external": m.external(),
            "offset": offset,
        }
        cen.update(m.central)
        central += struct.pack(
            "<4sHHHHHHIIIHHHHHII",
            b"PK\x01\x02",
            cen["made_by"],
            cen["version"],
            cen["flags"],
            cen["method"],
            cen["time"],
            cen["date"],
            cen["crc"] & U32,
            cen["csize"] & U32,
            cen["usize"] & U32,
            len(cen["name"]),
            len(cen["extra"]),
            len(cen["comment"]),
            cen["disk"],
            cen["internal"],
            cen["external"] & U32,
            cen["offset"] & U32,
        )
        central += cen["name"] + cen["extra"] + cen["comment"]
    cd_offset = len(out)
    out += central
    count = len(members)
    values = {
        "disk": 0,
        "cd_disk": 0,
        "count_disk": count,
        "count": count,
        "cd_size": len(central),
        "cd_offset": cd_offset,
        "comment_length": len(comment),
    }
    if zip64 is not None:
        z = {
            "size": None,
            "count_disk": count,
            "count": count,
            "cd_size": len(central),
            "cd_offset": cd_offset,
            "ext": b"",
            "locator_disk": 0,
            "disks": 1,
        }
        z.update(zip64)
        z64_at = len(out)
        size = 44 + len(z["ext"]) if z["size"] is None else z["size"]
        out += struct.pack(
            "<4sQHHIIQQQQ",
            b"PK\x06\x06",
            size,
            45,
            45,
            0,
            0,
            z["count_disk"],
            z["count"],
            z["cd_size"],
            z["cd_offset"],
        )
        out += z["ext"]
        out += struct.pack("<4sIQI", b"PK\x06\x07", z["locator_disk"], z64_at, z["disks"])
    if end:
        values.update(end)
    out += struct.pack(
        "<4sHHHHIIH",
        b"PK\x05\x06",
        values["disk"],
        values["cd_disk"],
        values["count_disk"] & U16,
        values["count"] & U16,
        values["cd_size"] & U32,
        values["cd_offset"] & U32,
        values["comment_length"],
    )
    out += comment + after
    return bytes(out)


ROWS = b"".join(b'{"id":"%d","decision":"deny"}\n' % i for i in range(1, 6))
NOTES = b"notes for the auditor\n" * 4


def honest_members(method: int = 8, **kw: Any) -> list[Member]:
    """manifest.json plus two listed files, every member with ``kw`` applied."""
    files = {"ledger/rows.ndjson": ROWS, "notes.txt": NOTES}
    return [
        Member("manifest.json", manifest(files), method=method, **kw),
        Member("ledger/rows.ndjson", ROWS, method=method, **kw),
        Member("notes.txt", NOTES, method=method, **kw),
    ]


def bundle_of(files: dict[str, bytes], method: int = 8, **kw: Any) -> list[Member]:
    """manifest.json listing ``files``, then the files."""
    return [Member("manifest.json", manifest(files), method=method, **kw)] + [
        Member(name, content, method=method, **kw) for name, content in files.items()
    ]
