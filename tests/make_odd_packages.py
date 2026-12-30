"""Make the odd evidence packages that this repository does not store.

The set is in ``specora_verify/vectors/evidence-package/odd-packages/``. Five
of its packages are not files here, because Python's ``zipfile`` cannot read
every file in them, and what is stored here should be open to a check of its
content. ``expected.json`` says for each of them which stored package it is
made from and which bytes change, and holds the SHA-256 of every package.
Nothing is compressed here, so the bytes are the same on every machine.

    python tests/make_odd_packages.py FOLDER    write the five to FOLDER
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

SET = (
    Path(__file__).resolve().parents[1]
    / "specora_verify"
    / "vectors"
    / "evidence-package"
    / "odd-packages"
)


def expected() -> dict[str, dict[str, Any]]:
    """What ``expected.json`` says about each package, by file name."""
    cases: dict[str, dict[str, Any]] = json.loads(
        (SET / "expected.json").read_text(encoding="utf-8")
    )
    return cases


def package_bytes(name: str, case: dict[str, Any]) -> bytes:
    """The package: the stored file, or the one it is made from with its bytes changed.

    Raises ``ValueError`` when the bytes to change are not there or the hash differs.
    """
    data = bytearray((SET / case.get("made_from", name)).read_bytes())
    for change in case.get("changes", []):
        old, new = bytes.fromhex(change["old"]), bytes.fromhex(change["new"])
        part = slice(change["offset"], change["offset"] + len(old))
        if len(new) != len(old) or data[part] != old:
            raise ValueError(f"{name}: {case['made_from']} does not hold the bytes to change")
        data[part] = new
    if hashlib.sha256(data).hexdigest() != case["sha256"]:
        raise ValueError(f"{name}: the SHA-256 is not the one in expected.json")
    return bytes(data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("folder", type=Path, help="where to write the packages")
    folder: Path = parser.parse_args(argv).folder
    folder.mkdir(parents=True, exist_ok=True)
    for name, case in sorted(expected().items()):
        if "made_from" in case:
            (folder / name).write_bytes(package_bytes(name, case))
            print(folder / name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
