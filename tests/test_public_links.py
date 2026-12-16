"""No document links to a repository a public reader cannot open."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]

# Repositories in the SpecoraAI organization that a public reader can open.
# An empty name is a link to the organization page itself.
PUBLIC_REPOSITORIES = {"", "specora-verify", "specora-verify.git", "homebrew-tap"}
LINK = re.compile(r"github\.com/SpecoraAI/([A-Za-z0-9._-]*)")


def test_no_links_to_unreadable_repositories():
    if shutil.which("git") is None or not (REPO / ".git").exists():
        pytest.skip("needs a git checkout to list tracked files")
    tracked = subprocess.run(
        ["git", "ls-files"], cwd=REPO, capture_output=True, text=True, check=True
    ).stdout.split()
    hits = []
    for rel in tracked:
        path = REPO / rel
        if path.suffix not in {".md", ".py", ".json", ".yml", ".yaml", ".toml", ".txt"}:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for name in LINK.findall(text):
            if name not in PUBLIC_REPOSITORIES:
                hits.append(f"{rel}: SpecoraAI/{name}")
    assert hits == []
