"""Golden vector files are never edited in place.

``tests/vector-hashes.sha256`` lists the SHA-256 of every file under
``specora_verify/vectors/``. A changed, added or removed vector file fails
this test until the list is updated in the same change, which makes the
change visible in review (docs/maintainer-checklist.md item 2). Hashes are of
the bytes as stored in git, so a checkout that turns LF into CRLF passes.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIST = ROOT / "tests" / "vector-hashes.sha256"
VECTORS = ROOT / "specora_verify" / "vectors"


def _listed() -> dict[str, str]:
    listed: dict[str, str] = {}
    for line in LIST.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        digest, _, name = line.partition("  ")
        listed[name] = digest
    return listed


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def _on_disk() -> set[str]:
    return {
        p.relative_to(ROOT).as_posix()
        for p in VECTORS.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts
    }


def test_every_listed_vector_file_is_unchanged():
    changed = [name for name, digest in _listed().items() if _digest(ROOT / name) != digest]
    assert changed == []


def test_no_vector_file_is_added_or_removed_without_updating_the_list():
    listed = set(_listed())
    assert sorted(_on_disk() - listed) == [], "added without a listed hash"
    assert sorted(listed - _on_disk()) == [], "listed but missing"
