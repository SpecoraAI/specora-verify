"""Step 1: read the five files of a package out of its ZIP container.

The archive is read by ``validators.zipscan``, the same strict reader
``bundle verify`` uses: it accepts only a small, unambiguous subset of ZIP,
bounds what it decompresses, and checks every CRC. Nothing is written to disk
and entry names are never used as paths; they are only compared, as exact
strings, with the five names of the format.
"""

from __future__ import annotations

import hashlib
import zlib
from collections import Counter
from typing import Any

from specora_verify.validators.zipscan import METHOD_DEFLATED, ArchiveScan, scan_archive

from .canonical import CanonicalError, parse_canonical
from .errors import PackageCheckError
from .text import quoted, safe_text

FILE_MANIFEST = "manifest.json"
FILE_PROXY_ATTEMPTS = "records/proxy_attempts.jsonl"
FILE_SELF_REPORTED = "records/self_reported.jsonl"
FILE_LIMITATIONS = "limitations.json"
FILE_SIGNATURE = "signature.json"
PACKAGE_ENTRIES: frozenset[str] = frozenset(
    {FILE_MANIFEST, FILE_PROXY_ATTEMPTS, FILE_SELF_REPORTED, FILE_LIMITATIONS, FILE_SIGNATURE}
)
# A reserved name: in version 1 its presence fails.
RESERVED_CONTROL_TRACE = "control_trace.json"

PACKAGE_SCHEMA_PREFIX = "specora.evidence-package/"
PACKAGE_SCHEMA = PACKAGE_SCHEMA_PREFIX + "v1"

# Limit on the archive's size and on the total size of its entries (1 GiB),
# the same default as ``bundle verify``.
DEFAULT_MAX_UNCOMPRESSED_BYTES = 1024**3


def entry_bytes(raw: bytes, scan: ArchiveScan, name: str) -> bytes:
    """The content of one entry of an archive that ``scan_archive`` accepted.

    The scan keeps entries of up to 1 MiB. A larger one is taken from the
    same archive bytes at the place the scan recorded, and must have the size
    and SHA-256 the scan computed.
    """
    kept = scan.kept.get(name)
    if kept is not None:
        return kept
    start, end, method = scan.spans[name]
    digest = scan.digests[name]
    data = raw[start:end]
    if method == METHOD_DEFLATED:
        data = zlib.decompressobj(-15).decompress(data, digest.size + 1)
    if len(data) != digest.size or hashlib.sha256(data).hexdigest() != digest.sha256:
        raise PackageCheckError(
            1, "archive_refused", f"{safe_text(name)} cannot be read consistently from the archive."
        )
    return data


def _other_version(raw: bytes, scan: ArchiveScan) -> str | None:
    """The manifest's schema when it names a package version other than 1."""
    if FILE_MANIFEST not in scan.digests:
        return None
    try:
        manifest: Any = parse_canonical(entry_bytes(raw, scan, FILE_MANIFEST))
    except CanonicalError:
        return None
    schema = manifest.get("schema") if type(manifest) is dict else None
    if (
        type(schema) is str
        and schema.startswith(PACKAGE_SCHEMA_PREFIX)
        and schema != PACKAGE_SCHEMA
    ):
        return schema
    return None


def read_entries(
    raw: bytes, max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES
) -> dict[str, bytes]:
    """Return the package files by name, or raise a step 1 failure."""
    if len(raw) > max_uncompressed_bytes:
        raise PackageCheckError(
            1,
            "archive_too_large",
            f"The archive is larger than the limit of {max_uncompressed_bytes} bytes "
            "(raise it with --max-uncompressed-bytes).",
        )
    scan = scan_archive(raw, max_uncompressed_bytes, keep=PACKAGE_ENTRIES)
    repeated = sorted(name for name, n in Counter(scan.names).items() if n > 1)
    if repeated:
        raise PackageCheckError(
            1, "duplicate_entry", f"The archive holds {quoted(repeated[0])} more than once."
        )
    if scan.errors:
        more = f" (and {len(scan.errors) - 1} more problems)" if len(scan.errors) > 1 else ""
        raise PackageCheckError(
            1,
            "archive_refused",
            "The ZIP archive is not one this tool accepts: "
            f"{safe_text(scan.errors[0], 400)}{more}.",
        )

    # Any other version fails, as section 13 of the format requires. It is
    # looked for first so that the report says "another version" and not
    # "unknown file" for a package this release cannot read.
    other = _other_version(raw, scan)
    if other is not None:
        raise PackageCheckError(
            1,
            "unsupported_version",
            f"The manifest has schema {quoted(other)}; this release checks {PACKAGE_SCHEMA} only. "
            "That alone does not mean the package was changed: ask Specora which tool checks "
            "this version.",
        )

    names = set(scan.names)
    if RESERVED_CONTROL_TRACE in names:
        raise PackageCheckError(
            1,
            "reserved_entry",
            "The archive holds control_trace.json, which is reserved and must not appear in a "
            "version 1 package.",
        )
    unknown = sorted(names - PACKAGE_ENTRIES)
    if unknown:
        raise PackageCheckError(
            1,
            "unknown_entry",
            f"The archive holds an entry named {quoted(unknown[0])}, which is not one of the five "
            "package files.",
        )
    missing = sorted(PACKAGE_ENTRIES - names)
    if missing:
        raise PackageCheckError(
            1, "missing_entry", "The archive does not hold " + ", ".join(missing) + "."
        )
    return {name: entry_bytes(raw, scan, name) for name in scan.names}


def evidence_package_schema(raw: bytes, scan: ArchiveScan) -> str | None:
    """The schema (or, failing that, a guess) when an archive is an evidence package.

    For commands that check other formats, so they can name the right
    command. Returns None when nothing says the archive is such a package.
    """
    if FILE_MANIFEST in scan.kept:
        other = _other_version(raw, scan)
        if other is not None:
            return other
        try:
            manifest: Any = parse_canonical(scan.kept[FILE_MANIFEST])
        except CanonicalError:
            manifest = None
        if type(manifest) is dict and manifest.get("schema") == PACKAGE_SCHEMA:
            return PACKAGE_SCHEMA
        return None
    if FILE_MANIFEST in scan.digests and {FILE_SIGNATURE, FILE_PROXY_ATTEMPTS} <= set(scan.names):
        return PACKAGE_SCHEMA  # a manifest too large to keep, beside a package's own files
    return None
