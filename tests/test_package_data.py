"""Every data file in the package is listed in package-data, so a wheel has it.

certify scaffold reads specora_verify/templates/; py.typed marks the package
as typed. A file present in the source tree but missing from the wheel only
fails after a pip install, so this checks the list against the tree.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PKG = REPO / "specora_verify"


def _patterns() -> list[str]:
    config = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    return config["tool"]["setuptools"]["package-data"]["specora_verify"]


def test_every_data_file_is_in_package_data():
    covered: set[Path] = set()
    for pattern in _patterns():
        covered.update(PKG.glob(pattern))
    data_files = {
        p
        for p in PKG.rglob("*")
        if p.is_file() and p.suffix not in (".py", ".pyc") and "__pycache__" not in p.parts
    }
    missing = sorted(str(p.relative_to(PKG)) for p in data_files - covered)
    assert not missing, f"not listed in [tool.setuptools.package-data]: {missing}"


def test_every_package_data_pattern_matches_a_file():
    empty = [p for p in _patterns() if not any(PKG.glob(p))]
    assert not empty, f"package-data patterns that match nothing: {empty}"


def test_py_typed_marker_exists():
    assert (PKG / "py.typed").is_file()


def test_sbom_names_the_package_version():
    """The SBOM's document namespace and package entry carry the release version."""
    import json

    from specora_verify import __version__

    sbom = json.loads((Path(__file__).resolve().parent.parent / "sbom.spdx.json").read_text())
    assert sbom["documentNamespace"].endswith(f"specora-verify-{__version__}")
    versions = {p.get("versionInfo") for p in sbom["packages"] if p.get("name") == "specora-verify"}
    assert versions == {__version__}
