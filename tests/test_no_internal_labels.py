"""CI guard: no internal planning or ticket labels in the public repo.

`specora-verify` is public. Labels from internal planning (ticket ids, epic
ids, phase names, milestone codes, private design-note names) mean nothing to
a reader, and searching for them one prefix at a time has missed some before.
This guard scans every git-tracked text file, case-insensitively, for:

  * ticket ids: ``PLATFORM-nnn``, ``CTRL-nnn``, ``GAP-nn``, ``AID-n``, with
    ``-``, ``_``, a space or nothing between prefix and number
  * epic ids: ``EPIC-...``, ``Epic B04``, ``EPIC_B04``, and the bare epic shape
    ``A01`` to ``E09`` as a word of its own (not inside a hash)
  * milestone and phase labels: ``K14`` (also ``pre-K14``, ``_K14``),
    ``Horizon A`` / ``Horizon-B`` / ``Horizon_C``
  * ``demo lane`` and private design-note names (``design notes``,
    ``market-pressure``, ``-notes-2026``)

A prefix such as ``id=``, ``docs/``, ``pre-`` or ``_`` does not hide a label:
only a letter or digit right before it does (so ``SPECIFIC`` is not ``EPIC``).
A tracked file that is not valid UTF-8 fails the guard instead of being
skipped, unless it is an image or archive.

If this guard fails, remove the label; do not extend the allow-lists. They
hold only what the project has decided to keep: published golden vectors
(never edited in place), the QA harness's own case ids, and one test key id
that is part of pinned vectors.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SELF = "tests/test_no_internal_labels.py"

_EDGE = r"(?<![A-Za-z0-9])"  # a letter or digit right before means another word
_END = r"(?![A-Za-z0-9])"
_SEP = r"[ _-]?"
_PATTERNS = {
    "ticket id": re.compile(_EDGE + r"(?:PLATFORM|CTRL|GAP)" + _SEP + r"[0-9]", re.IGNORECASE),
    "case id": re.compile(_EDGE + r"AID" + _SEP + r"[0-9]", re.IGNORECASE),
    "epic id": re.compile(_EDGE + r"EPIC(?:-|[ _]?[A-Z][0-9]{2}" + _END + r")", re.IGNORECASE),
    "epic shape": re.compile(_EDGE + r"[A-E]0[0-9]" + _END, re.IGNORECASE),
    "milestone": re.compile(_EDGE + r"K14" + _END, re.IGNORECASE),
    "phase": re.compile(_EDGE + r"Horizon" + _SEP + r"[A-C]" + _END, re.IGNORECASE),
    "demo lane": re.compile(r"demo" + _SEP + r"lane", re.IGNORECASE),
    "design note": re.compile(
        r"design" + _SEP + r"notes|market" + _SEP + r"pressure|-notes-[0-9]{4}", re.IGNORECASE
    ),
}

# file -> labels kept there on purpose. Keep this tiny and justified.
_ALLOWED: dict[str, frozenset[str]] = {
    # Published golden vector; vector files are never edited in place.
    "specora_verify/vectors/agent-identity/revoked.json": frozenset({"demo lane"}),
    # The adversarial QA harness numbers its own test cases AID-00 to AID-14.
    "tools/qa/l3_adversarial.py": frozenset({"case id"}),
}

# Exact strings removed from every line before matching.
_ALLOWED_TEXT = (
    # Test key id inside pinned canonical-bundle vectors and their fixtures.
    "anthropic-compliance-test-key-a03",
    "req-a03",  # the fixture generator's request-id prefix for that key
)

_BINARY_SUFFIXES = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".whl", ".gz", ".zip"}
)


def _tracked_files() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files"], cwd=_REPO_ROOT, capture_output=True, text=True, check=True
    )
    return [line for line in out.stdout.splitlines() if line.strip()]


def _labels(line: str, allowed: frozenset[str] = frozenset()) -> list[str]:
    for text in _ALLOWED_TEXT:
        line = line.replace(text, "")
    return [name for name, pattern in _PATTERNS.items()
            if name not in allowed and pattern.search(line)]  # fmt: skip


def _hits() -> list[str]:
    hits = []
    for rel in _tracked_files():
        path = _REPO_ROOT / rel
        if rel == _SELF or path.suffix.lower() in _BINARY_SUFFIXES:
            continue
        try:
            text = path.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            hits.append(f"{rel}: not valid UTF-8, so it cannot be checked")
            continue
        allowed = _ALLOWED.get(rel, frozenset())
        for number, line in enumerate(text.splitlines(), 1):
            for name in _labels(line, allowed):
                hits.append(f"{rel}:{number}: {name}: {line.strip()[:100]}")
    return hits


def test_no_internal_labels():
    assert _hits() == []


_CAUGHT = [
    "see PLATFORM-470",
    "platform-460",
    "(GAP-15)",
    "gap-02",
    "CTRL-640",
    "AID-3",
    "aid-12",
    "EPIC-B04",
    "(epic-a03)",
    "the K14 date",
    "k14",
    "Horizon A",
    "horizon c",
    "Demo lane",
    "demo_lane",
    "demo-lane",
    "DEMO LANE",
    # forms an earlier version of this guard missed
    "pre-K14 launch",
    "post-K14",
    "_K14",
    "id=GAP-02",
    "docs/GAP-15.md",
    "GAP_15",
    "PLATFORM 470",
    "Epic B04",
    "EPIC_B04",
    "Horizon-A",
    "production C01 ceremony root",
    "see b01-reader-design-notes-2026-Q2.md",
    "the design-notes log",
    "market-pressure-test",
]
_NOT_CAUGHT = [
    "SPECIFIC",
    "abcK14xyz",
    "map-1",
    "sha256:c003f1c1e6b7",
    "key-a03b",
    "A010",
    "0b01",
    "anthropic-compliance-test-key-a03",
    "Horizon 3",
    "needs a design note reviewed",
    "Horizon D",
    "gapless",
    "aid the reader",
]


def test_the_patterns_catch_each_label():
    for sample in _CAUGHT:
        assert _labels(sample), sample
    for sample in _NOT_CAUGHT:
        assert not _labels(sample), sample


def test_a_file_that_is_not_utf8_fails_the_guard(tmp_path, monkeypatch):
    bad = tmp_path / "notes.md"
    bad.write_bytes(b"PLATFORM-470 \xff")
    monkeypatch.setattr(sys.modules[__name__], "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(sys.modules[__name__], "_tracked_files", lambda: ["notes.md"])
    assert _hits() == ["notes.md: not valid UTF-8, so it cannot be checked"]


def test_every_allow_list_entry_is_still_needed():
    """An entry whose label is gone must be removed from the allow-list."""
    for rel, names in _ALLOWED.items():
        text = (_REPO_ROOT / rel).read_text(encoding="utf-8")
        for name in names:
            assert _PATTERNS[name].search(text), (rel, name)
