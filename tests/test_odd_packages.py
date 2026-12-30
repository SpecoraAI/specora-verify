"""Every odd package gives the result, step and code its ``expected.json`` names.

The packages are in ``specora_verify/vectors/evidence-package/odd-packages/``.
``tests/make_odd_packages.py`` makes the five that are not stored.
The hash of each package is compared before the checker runs, so a failure
says whether the package or the result is another one.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tests.make_odd_packages import SET, expected, main, package_bytes

EXPECTED = expected()
MADE = {name for name, case in EXPECTED.items() if "made_from" in case}
RESULTS = {"verified": "VERIFIED_LIMITED", "failed": "FAILED", "key_refused": "ERROR"}


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_result_is_the_expected_one(name: str, tmp_path: Path) -> None:
    case = EXPECTED[name]
    try:
        data = package_bytes(name, case)
    except (OSError, ValueError) as exc:
        pytest.fail(f"the package is not the expected one, the checker did not run: {exc}")
    package = tmp_path / name
    package.write_bytes(data)
    command = [sys.executable, "-m", "specora_verify", "--format", "json", "package", "verify"]
    command += [str(package), "--public-key", str(SET / case["public_key"])]
    done = subprocess.run(
        [*command, "--key-id", case["key_id"]], capture_output=True, text=True, check=False
    )
    said = f"the package is the expected one, the checker says:\n{done.stdout}{done.stderr}"
    assert done.returncode == case["specora_verify_exit_code"], said
    report = json.loads(done.stdout)
    assert report["verdict"] == RESULTS[case["result"]], said
    if case["result"] == "failed":
        found = (report["failure"]["step"], report["failure"]["code"])
        assert found == (case["step"], case["code"]), said
    if case["result"] == "key_refused":
        assert report["error"]["code"] == "KEY_LOAD_ERROR", said


def test_every_package_is_listed_and_every_result_occurs() -> None:
    assert len(EXPECTED) == 48  # the README of the set and the changelog name this number
    assert len(MADE) == 5
    assert {p.name for p in SET.glob("*.zip")} == set(EXPECTED) - MADE
    assert {case["result"] for case in EXPECTED.values()} == set(RESULTS)


def test_the_script_writes_the_packages_that_are_not_stored(tmp_path: Path) -> None:
    assert main([str(tmp_path)]) == 0
    assert {p.name for p in tmp_path.iterdir()} == MADE
    for name in MADE:
        assert (tmp_path / name).read_bytes() == package_bytes(name, EXPECTED[name])


def test_another_hash_or_other_bytes_are_refused() -> None:
    name = "encrypted.zip"
    with pytest.raises(ValueError, match="SHA-256"):
        package_bytes(name, {**EXPECTED[name], "sha256": "0" * 64})
    with pytest.raises(ValueError, match="does not hold the bytes"):
        package_bytes(
            name, {**EXPECTED[name], "changes": [{"offset": 0, "old": "00", "new": "01"}]}
        )


def test_the_good_package_is_the_valid_example() -> None:
    example = SET.parent / "valid" / "normal.zip"
    assert (SET / "good-unchanged.zip").read_bytes() == example.read_bytes()
