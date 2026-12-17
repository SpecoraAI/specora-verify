"""CI guard: no internal planning or ticket labels in the public repo.

`specora-verify` is public. Labels from internal planning (ticket ids, epic
ids, phase names, milestone codes) mean nothing to a reader, and searching
for them one prefix at a time has missed some before. This guard scans every
git-tracked text file, case-insensitively, for:

  * ticket ids: ``PLATFORM-nnn``, ``CTRL-nnn``, ``GAP-nn``, ``AID-n``
  * epic ids: ``EPIC-...``
  * milestone and phase labels: ``K14``, ``Horizon A`` / ``B`` / ``C``
  * ``demo lane``

If this guard fails, remove the label; do not extend the allow-list. The
allow-list holds only files the project has decided to keep as they are:
published golden vectors (never edited in place) and test-case labels of the
QA harness. RCP requirement ids are wire data and are not matched here.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SELF = "tests/test_no_internal_labels.py"

_EDGE = r"(?<![A-Za-z0-9+/=_-])"  # not inside a word, an identifier or base64
_PATTERNS = {
    "ticket id": re.compile(_EDGE + r"(?:PLATFORM|CTRL|GAP)-[0-9]", re.IGNORECASE),
    "case id": re.compile(_EDGE + r"AID-[0-9]", re.IGNORECASE),
    "epic id": re.compile(_EDGE + r"EPIC-[A-Z0-9]", re.IGNORECASE),
    "milestone": re.compile(_EDGE + r"K14(?![0-9A-Za-z])", re.IGNORECASE),
    "phase": re.compile(r"\bHorizon [A-C]\b", re.IGNORECASE),
    "demo lane": re.compile(r"\bdemo[ _-]?lane", re.IGNORECASE),
}

# file -> labels kept there on purpose. Keep this tiny and justified.
_ALLOWED: dict[str, frozenset[str]] = {
    # Published golden vector; vector files are never edited in place.
    "specora_verify/vectors/agent-identity/revoked.json": frozenset({"demo lane"}),
    # The adversarial QA harness numbers its own test cases AID-00 to AID-14.
    "tools/qa/l3_adversarial.py": frozenset({"case id"}),
}

_BINARY_SUFFIXES = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".whl", ".gz", ".zip"}
)


def _tracked_files() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files"], cwd=_REPO_ROOT, capture_output=True, text=True, check=True
    )
    return [line for line in out.stdout.splitlines() if line.strip()]


def _hits() -> list[str]:
    hits = []
    for rel in _tracked_files():
        path = _REPO_ROOT / rel
        if rel == _SELF or path.suffix.lower() in _BINARY_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        allowed = _ALLOWED.get(rel, frozenset())
        for number, line in enumerate(text.splitlines(), 1):
            for name, pattern in _PATTERNS.items():
                if name not in allowed and pattern.search(line):
                    hits.append(f"{rel}:{number}: {name}: {line.strip()[:100]}")
    return hits


def test_no_internal_labels():
    assert _hits() == []


def test_the_patterns_catch_each_label():
    samples = {
        "ticket id": "see PLATFORM-470",
        "case id": "AID-3",
        "epic id": "(epic-b04)",
        "milestone": "the k14 date",
        "phase": "Horizon C work",
        "demo lane": "Demo lane represents",
    }
    for name, sample in samples.items():
        assert _PATTERNS[name].search(sample), name
    assert not _PATTERNS["milestone"].search("abcK14xyz")
    assert not _PATTERNS["ticket id"].search("map-1")


def test_every_allow_list_entry_is_still_needed():
    """An entry whose label is gone must be removed from the allow-list."""
    for rel, names in _ALLOWED.items():
        text = (_REPO_ROOT / rel).read_text(encoding="utf-8")
        for name in names:
            assert _PATTERNS[name].search(text), (rel, name)
