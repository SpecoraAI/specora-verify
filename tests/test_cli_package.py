"""CLI tests for `specora-verify package verify`.

VERIFIED (0) only with a pinned key, VERIFIED_LIMITED (1, or 2 under --ci)
for an unpinned key, FAILED (2) for a changed package or a wrong key, and
ERROR or NOT_VERIFIED (3) when no verdict can be reached. The report shows
the package's own limitations and what the check does not show.
"""

from __future__ import annotations

import ast
import base64
import json
import sys
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.asymmetric.ec import (  # noqa: E402
    SECP256R1,
    generate_private_key,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import (  # noqa: E402
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from specora_verify.cli import main  # noqa: E402
from specora_verify.evidence_package.canonical import canonical_bytes  # noqa: E402
from specora_verify.validators.bundle import verify_bundle  # noqa: E402
from tests.evidence_package_build import (  # noqa: E402
    EXPECTED,
    GAPS,
    LIMITATIONS,
    PROXY,
    TEST_FINGERPRINT,
    TEST_KEY_ID,
    TEST_KEY_PATH,
    VECTORS,
    WRONG_KEY_ID,
    WRONG_KEY_PATH,
    ZERO,
    Rebuilder,
    make_zip,
    read_zip,
)
from tests.test_core_without_crypto import _cli_without_crypto  # noqa: E402

KEY = ["--public-key", str(TEST_KEY_PATH), "--key-id", TEST_KEY_ID]
PIN = ["--expect-fingerprint", TEST_FINGERPRINT]
PACKAGE_DIR = Path(__file__).resolve().parents[1] / "specora_verify" / "evidence_package"


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    captured = capsys.readouterr()
    assert isinstance(excinfo.value.code, int)
    return excinfo.value.code, captured.out, captured.err


def _json(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, Any]]:
    code, out, err = _run(["--format", "json", *argv], capsys)
    doc = json.loads(out)  # exactly one JSON document
    assert "{" not in err, err
    assert doc["exit_code"] == code
    assert out.isascii()
    return code, doc


def _verify(package: Path | str, *args: str) -> list[str]:
    return ["package", "verify", str(package), *args]


# Verdicts ---------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(EXPECTED["valid"]))
def test_valid_package_with_a_pinned_key_is_verified(name, capsys) -> None:
    package = VECTORS / "valid" / f"{name}.zip"
    code, doc = _json(_verify(package, *KEY, *PIN), capsys)
    assert (code, doc["verdict"], doc["limitations"]) == (0, "VERIFIED", [])
    assert doc["package"]["proxy_attempts"] == EXPECTED["valid"][name]["proxy_attempts"]
    code, out, _ = _run(_verify(package, *KEY, *PIN), capsys)
    assert code == 0
    assert out.rstrip().endswith("Verdict: VERIFIED")


@pytest.mark.parametrize("ci", [False, True])
def test_unpinned_key_limits_the_verdict(ci, capsys) -> None:
    code, doc = _json([*(["--ci"] if ci else []), *_verify(GAPS, *KEY)], capsys)
    assert code == (2 if ci else 1)
    assert (doc["verdict"], doc["limitations"]) == ("VERIFIED_LIMITED", ["key_not_pinned"])
    assert doc["key_source"]["key_fingerprint_sha256"] == TEST_FINGERPRINT


@pytest.mark.parametrize("name", sorted(EXPECTED["tampered"]))
def test_tampered_package_fails_and_shows_no_contents(name, capsys) -> None:
    want = EXPECTED["tampered"][name]
    package = VECTORS / "tampered" / f"{name}.zip"
    code, doc = _json(_verify(package, *KEY, *PIN), capsys)
    assert (code, doc["verdict"], doc["valid"]) == (2, "FAILED", False)
    assert (doc["failure"]["step"], doc["failure"]["code"]) == (want["step"], want["code"])
    assert doc["package"] is None and doc["proves"] is None

    code, out, _ = _run(_verify(package, *KEY, *PIN), capsys)
    assert code == 2
    assert f"step {want['step']} of 13" in out
    assert "Do not rely on this package" in out
    assert "example-agent" not in out
    assert "Limitations stated" not in out
    assert out.rstrip().endswith("Verdict: FAILED")


def test_wrong_key_fails(capsys) -> None:
    wrong = ["--public-key", str(WRONG_KEY_PATH), "--key-id"]
    code, doc = _json(_verify(GAPS, *wrong, WRONG_KEY_ID), capsys)
    assert (code, doc["failure"]["code"]) == (2, "key_id_mismatch")
    code, doc = _json(_verify(GAPS, *wrong, TEST_KEY_ID), capsys)
    assert (code, doc["failure"]["code"]) == (2, "signature_invalid")


def test_wrong_pin_fails_before_the_package_is_read(capsys) -> None:
    code, doc = _json(_verify(GAPS, *KEY, "--expect-fingerprint", "ab" * 32), capsys)
    assert (code, doc["verdict"]) == (2, "FAILED")
    assert doc["error"]["code"] == "KEY_FINGERPRINT_MISMATCH"


def test_later_format_version_fails_with_its_own_code(tmp_path, capsys) -> None:
    rebuilder = Rebuilder()
    files = rebuilder.build(
        read_zip(GAPS), manifest_edit=lambda m: m.update(schema="specora.evidence-package/v9")
    )
    package = tmp_path / "later.zip"
    package.write_bytes(make_zip(files))
    code, doc = _json(_verify(package, *KEY, *PIN), capsys)
    assert (code, doc["failure"]["code"]) == (2, "unsupported_version")
    assert "specora.evidence-package/v9" in doc["failure"]["message"]


# What the report says -----------------------------------------------------------


def test_report_states_scope_counts_gaps_and_correction(capsys) -> None:
    _, out, _ = _run(_verify(GAPS, *KEY, *PIN), capsys)
    for text in (
        '"example-agent" (declared by the caller',
        '"example-provider"',
        "from 2026-01-13T09:00:00.000000Z up to, not including, 2026-01-13T10:00:00.000000Z",
        "Requests the Specora proxy received: 7",
        "Self-reported executions: 2",
        "Gaps: 2",
        "no outcome had been recorded when the package was built (abandoned)",
        'reason "seal_not_recorded"',
        'reason "abandoned"',
        EXPECTED["valid"]["two-gaps"]["supersedes_package_id"],
        "Attempts numbered 101 to 108 across the organization: 8 (in this package: 7, "
        "not in it: 1)",
    ):
        assert text in out, text


def test_every_limitation_of_the_package_is_shown_in_full(capsys) -> None:
    items = json.loads(read_zip(GAPS)[LIMITATIONS])["items"]
    assert len(items) == 10
    _, out, _ = _run(_verify(GAPS, *KEY, *PIN), capsys)
    assert "Limitations stated in the package: 10" in out
    for item in items:
        assert item["code"] in out
        assert item["text"] in out
    _, doc = _json(_verify(GAPS, *KEY, *PIN), capsys)
    assert doc["package"]["limitations"] == items


def test_report_does_not_overstate(capsys) -> None:
    """A pass says the package is intact and signed, and names what it does not show."""
    _, out, _ = _run(_verify(GAPS, *KEY, *PIN), capsys)
    _, doc = _json(_verify(GAPS, *KEY, *PIN), capsys)
    listed = " ".join(doc["does_not_prove"])
    for text in (
        "That the key you used is Specora's.",
        "from Specora directly, not from the package or from the person who sent it to you",
        "That every request was captured.",
        "It is not reconciled against the provider's logs",
        "on the paths that keep a record of every request",
        "That any control works, or that any AI output was correct.",
    ):
        assert text in out, text
        assert text in listed, text
    for word in ("tamper-proof", "guarantee", "accepts", "certified", "compliant"):
        assert word not in out.lower()


def test_zero_package_says_so_plainly(capsys) -> None:
    code, out, _ = _run(_verify(ZERO, *KEY, *PIN), capsys)
    assert code == 0
    assert "Requests the Specora proxy received: 0" in out
    assert "received no request for this agent name, provider and period" in out
    assert "had no attempts in this period on any agent or provider" in out


def test_package_text_cannot_control_the_terminal(tmp_path, capsys) -> None:
    rebuilder = Rebuilder()
    files = read_zip(GAPS)
    lim = json.loads(files[LIMITATIONS])
    lim["items"].append(
        {"code": "x\x1b[2Jy", "text": "bell\x07 \u202eoverride \u00e9\nVerdict: VERIFIED"}
    )
    package = tmp_path / "p.zip"
    package.write_bytes(make_zip(rebuilder.build(files, limitations_bytes=canonical_bytes(lim))))
    key = tmp_path / "key.b64"
    key.write_text(base64.b64encode(rebuilder.raw).decode(), encoding="ascii")
    argv = _verify(package, "--public-key", str(key), "--key-id", rebuilder.key_id)
    code, out, _ = _run(argv, capsys)
    assert code == 1
    assert out.isascii()
    assert "\x1b" not in out and "\x07" not in out
    assert "x\\u001b[2Jy  (not a code version 1 defines)" in out
    assert "\\u202eoverride \\u00e9\\u000aVerdict: VERIFIED" in out
    assert [line for line in out.splitlines() if line.startswith("Verdict:")] == [
        out.rstrip().splitlines()[-1]
    ]


def test_entry_name_in_a_failure_is_escaped(tmp_path, capsys) -> None:
    package = tmp_path / "p.zip"
    package.write_bytes(make_zip([*read_zip(GAPS).items(), ("evil\x1b[31m.txt", b"")]))
    code, out, _ = _run(_verify(package, *KEY, *PIN), capsys)
    assert code == 2
    assert "\x1b" not in out


# Inputs that give no verdict ------------------------------------------------------


@pytest.mark.parametrize(
    ("argv", "code"),
    [
        (_verify("missing.zip", *KEY), "FILE_NOT_FOUND"),
        (_verify(VECTORS, *KEY), "USAGE_ERROR"),
        (
            _verify(GAPS, "--public-key", "missing.pem", "--key-id", TEST_KEY_ID),
            "FILE_NOT_FOUND",
        ),
        (_verify(GAPS, "--public-key", str(TEST_KEY_PATH), "--key-id", ""), "USAGE_ERROR"),
        (_verify(GAPS, "--public-key", str(TEST_KEY_PATH)), "USAGE_ERROR"),
        (_verify(GAPS, "--key-id", TEST_KEY_ID), "USAGE_ERROR"),
        (_verify(GAPS, *KEY, "--max-uncompressed-bytes", "0"), "USAGE_ERROR"),
    ],
)
def test_unusable_input_is_an_error(argv, code, capsys) -> None:
    exit_code, doc = _json(argv, capsys)
    assert (exit_code, doc["verdict"]) == (3, "ERROR")
    assert doc["error"]["code"] == code


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not a key",
        base64.b64encode(b"\x00" * 31),
        b"01" + b"00" * 31,  # a small-order point
        b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        generate_private_key(SECP256R1())
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo),
    ],
    ids=["empty", "text", "31 bytes", "small order", "bad pem", "ec key"],
)
def test_unusable_key_is_an_error(content, tmp_path, capsys) -> None:
    key = tmp_path / "key"
    key.write_bytes(content)
    code, doc = _json(_verify(GAPS, "--public-key", str(key), "--key-id", TEST_KEY_ID), capsys)
    assert (code, doc["verdict"]) == (3, "ERROR")


def test_private_key_is_refused_and_not_repeated(tmp_path, capsys) -> None:
    pem = Ed25519PrivateKey.generate().private_bytes(  # made for this test only
        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
    )
    key = tmp_path / "private.pem"
    key.write_bytes(pem)
    argv = _verify(GAPS, "--public-key", str(key), "--key-id", TEST_KEY_ID)
    code, out, err = _run(argv, capsys)
    assert code == 3
    assert "holds a private key" in err
    assert pem.splitlines()[1].decode()[:20] not in out + err


def test_malformed_pin_is_not_a_verdict(capsys) -> None:
    code, doc = _json(_verify(GAPS, *KEY, "--expect-fingerprint", "xyz"), capsys)
    assert (code, doc["verdict"], doc["error"]["code"]) == (3, "NOT_VERIFIED", "BAD_FINGERPRINT")


def test_without_the_crypto_extra_nothing_is_verified() -> None:
    done = _cli_without_crypto(*_verify(GAPS, *KEY, *PIN))
    assert done.returncode == 3
    assert "Verdict: NOT_VERIFIED" in done.stdout


# bundle verify --------------------------------------------------------------------


@pytest.mark.parametrize("extra", [[], ["--allow-unauthenticated"]])
def test_bundle_verify_names_the_package_command(extra, capsys) -> None:
    for package in sorted((VECTORS / "valid").glob("*.zip")):
        code, doc = _json(["bundle", "verify", str(package), *extra], capsys)
        assert (code, doc["verdict"], doc["valid"]) == (3, "ERROR", False)
        assert "specora-verify package verify" in " ".join(doc["errors"])
        code, out, _ = _run(["bundle", "verify", str(package), *extra], capsys)
        assert code == 3
        assert "specora-verify package verify" in out


def test_bundle_verify_names_the_command_for_a_large_package(tmp_path) -> None:
    """A manifest over 1 MiB is not kept by the scan; the file names still tell."""
    files = {**read_zip(GAPS), "manifest.json": b" " * ((1 << 20) + 1)}
    package = tmp_path / "large.zip"
    package.write_bytes(make_zip(files))
    result = verify_bundle(package)
    assert (result.verdict, result.is_evidence_package) == ("ERROR", True)


def test_bundle_verify_does_not_extract_a_package(tmp_path, capsys) -> None:
    target = tmp_path / "out"
    code, _ = _json(
        ["bundle", "verify", str(GAPS), "--allow-unauthenticated", "--extract-to", str(target)],
        capsys,
    )
    assert code == 3
    assert not target.exists()


def test_other_zip_files_are_still_judged_as_bundles(tmp_path) -> None:
    for files in ({PROXY: b""}, {"manifest.json": b'{"schema":"something.else"}'}):
        path = tmp_path / "other.zip"
        path.write_bytes(make_zip(files))
        result = verify_bundle(path)
        assert (result.verdict, result.is_evidence_package) == ("FAILED", False)


# The checker's own code -------------------------------------------------------------


def test_checker_reads_only_what_it_is_given() -> None:
    """No network, process or temporary-file module is imported, and nothing is written."""
    allowed = {"specora_verify", "cryptography"} | set(sys.stdlib_module_names)
    refused = {"socket", "ssl", "http", "urllib", "ftplib", "smtplib", "subprocess", "tempfile"}
    for path in sorted(PACKAGE_DIR.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(text)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom) and not node.level:
                names = [node.module or ""]
            for name in names:
                top = name.split(".")[0]
                assert top in allowed and top not in refused, f"{path.name} imports {name}"
        for needle in ("extractall", "write_bytes", "write_text", '"wb"', '"w"'):
            assert needle not in text, f"{path.name} contains {needle}"
