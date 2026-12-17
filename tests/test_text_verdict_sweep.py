"""Every verification command's text report ends with the run's real verdict.

Each case of the JSON sweep is run twice, with ``--format json`` and with
the default text output. The last line of the text report on stdout must be
``Verdict: ...`` stating the same verdict and limitations as the JSON
document for the same input, and when that verdict is not VERIFIED no
``Verdict``, ``Status``, ``Result`` or ``Overall`` line on stdout may say
VERIFIED or PASS without saying the real verdict too.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")

from specora_verify.cli import main  # noqa: E402
from specora_verify.verdict import describe  # noqa: E402
from tests.test_json_sweep import GROUPS, World  # noqa: E402

_SUMMARY = re.compile(r"^\s*(Verdict|Status|Result|Overall|verification)\b", re.I)


def _fresh_targets(argv: list[str], tmp: Path, tag: str) -> list[str]:
    """Give each run its own --extract-to folder, which must not exist."""
    out = list(argv)
    for i, word in enumerate(out[:-1]):
        if word == "--extract-to":
            out[i + 1] = str(tmp / f"extract-{tag}-{len(list(tmp.iterdir()))}")
    return out


def _run(argv: list[str], capsys) -> tuple[int, str]:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    return int(exc.value.code or 0), capsys.readouterr().out


def _problems(argv: list[str], capsys, tmp: Path) -> list[str]:
    code, out = _run(["--format", "json", *_fresh_targets(argv, tmp, "json")], capsys)
    doc = json.loads(out)
    verdict, limitations = doc["verdict"], doc["limitations"]
    text_code, text = _run(_fresh_targets(argv, tmp, "text"), capsys)
    label = " ".join(argv)
    lines = [line for line in text.splitlines() if line.strip()]
    found: list[str] = []
    want = f"Verdict: {describe(verdict, limitations)}"
    if text_code != code:
        found.append(f"{label}: text exit {text_code}, JSON exit {code}")
    if not lines or lines[-1] != want:
        found.append(f"{label}: last stdout line {lines[-1:]!r}, JSON says {want!r}")
    if verdict != "VERIFIED":
        for line in lines[:-1]:
            if not _SUMMARY.match(line):
                continue
            claims = re.search(r"\b(VERIFIED|PASS)\b", line)
            if claims and verdict not in line:
                found.append(f"{label}: stdout says {line.strip()!r} for {verdict}")
    return found


@pytest.mark.parametrize("group", sorted(GROUPS))
def test_the_last_stdout_line_is_the_json_verdict(group, tmp_path, capsys):
    world = World(tmp_path)
    scratch = tmp_path / "extract-targets"
    scratch.mkdir()
    failures: list[str] = []
    runs = 0
    for argv, _expected in GROUPS[group](world):
        for ci in (False, True):
            failures += _problems([*(["--ci"] if ci else []), *argv], capsys, scratch)
            runs += 1
    assert runs >= 4
    assert not failures, "\n".join(failures)


def test_library_formatting_keeps_no_results(tmp_path):
    from specora_verify import output
    from specora_verify.validators.bundle import verify_bundle
    from tests.zipbuild import build, honest_members

    path = tmp_path / "bundle.zip"
    path.write_bytes(build(honest_members()))
    result = verify_bundle(path, allow_unauthenticated=True)
    output.RECORDED_RESULTS.clear()
    for _ in range(50):
        output.format_bundle_result(result, output_format="json")
        output.format_error("x", output_format="json", code="X", verdict="ERROR")
    assert output.RECORDED_RESULTS == []
    assert output.RECORDED_ERROR_VERDICTS == []


def test_emit_receipt_with_out_ends_with_the_receipt_verdict(tmp_path, capsys):
    from specora_verify.verdict import describe

    world = World(tmp_path)
    GROUPS["verify"](world)
    d = world.root / "verify"
    receipt = tmp_path / "r.json"
    code, out = _run(["emit-receipt", "--artifact", str(d / "a.json"), "--signature",
                      str(d / "a.sig"), "--public-key", str(world.pem), "--out", str(receipt)],
                     capsys)  # fmt: skip
    data = json.loads(receipt.read_text())["verification"]
    assert code == 1
    assert data["verdict"] == "VERIFIED_LIMITED"
    expected = f"Verdict: {describe(data['verdict'], data['limitations'])}"
    assert out.strip().splitlines()[-1] == expected


def test_a_usage_error_of_another_command_prints_no_verdict(capsys):
    code, out = _run(["canonicalize"], capsys)
    assert code == 3
    assert "Verdict:" not in out


def test_emit_receipt_without_out_prints_only_the_receipt(tmp_path, capsys):
    world = World(tmp_path)
    GROUPS["verify"](world)
    d = world.root / "verify"
    with pytest.raises(SystemExit) as excinfo:
        main(["emit-receipt", "--artifact", str(d / "a.json"), "--signature",
              str(d / "a.sig"), "--public-key", str(world.pem)])  # fmt: skip
    stdout = capsys.readouterr().out
    assert excinfo.value.code == 1
    assert "Verdict:" not in stdout
    assert json.loads(stdout)["verification"]["verdict"] == "VERIFIED_LIMITED"
