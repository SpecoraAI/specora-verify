"""Tests for the release-file check (``python -m specora_verify.release``).

The signature tests use the real bundle that release 2.3.0 publishes for its
wheel, with the wheel's SHA-256 in place of the wheel. They run offline with
the trust root that the sigstore package ships. The tests after them replace
the signature step and the download.
"""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
import shutil
import subprocess
import sys
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from specora_verify import release

ROOT = Path(__file__).resolve().parents[1]
VERSION = "2.3.0"
WHEEL = "specora_verify-2.3.0-py3-none-any.whl"
WHEEL_SHA256 = "cc7c9e2088768071e4953440d5f82c489f456f479eabade5f0a1531b8e322a3f"
BUNDLE = Path(__file__).parent / "fixtures" / "release" / (WHEEL + ".sigstore.json")


# --- the signature step, with a real bundle ---------------------------------


def _check(digest: str, version: str = VERSION, bundle: str | None = None) -> Any:
    pytest.importorskip("sigstore")
    from sigstore.hashes import Hashed
    from sigstore_models.common.v1 import HashAlgorithm

    hashed: Any = Hashed(algorithm=HashAlgorithm.SHA2_256, digest=bytes.fromhex(digest))
    text = BUNDLE.read_text(encoding="utf-8") if bundle is None else bundle
    return release.verify_sigstore_signature(hashed, text, version, offline=True)


def test_a_published_file_is_verified() -> None:
    ok, log_index, error = _check(WHEEL_SHA256)
    assert (ok, error) == (True, None)
    assert log_index == 4573061699


def test_another_file_is_not_verified() -> None:
    ok, log_index, error = _check(hashlib.sha256(b"another file").hexdigest())
    assert (ok, log_index) == (False, None)
    assert error


@pytest.mark.parametrize("version", ["2.2.0", "2.3.1", "2.3"])
def test_the_file_of_another_release_is_not_verified(version: str) -> None:
    ok, _, error = _check(WHEEL_SHA256, version=version)
    assert ok is False
    assert error


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("SIGSTORE_EXPECTED_REPOSITORY", "SpecoraAI/another-repository"),
        ("SIGSTORE_OIDC_ISSUER", "https://issuer.example"),
        (
            "SIGSTORE_CERT_IDENTITY_PATTERN",
            "https://github.com/SpecoraAI/specora-verify/.github/workflows/other.yml"
            "@refs/tags/v{version}",
        ),
    ],
)
def test_each_pinned_value_decides(monkeypatch: pytest.MonkeyPatch, name: str, value: str) -> None:
    monkeypatch.setattr(release, name, value)
    assert _check(WHEEL_SHA256)[0] is False


@pytest.mark.parametrize("text", ["", "{}", "[]", "not json", "\ufffd"])
def test_an_unusable_bundle_is_not_verified(text: str) -> None:
    ok, _, error = _check(WHEEL_SHA256, bundle=text)
    assert ok is False
    assert error


def test_no_trust_root_means_could_not_check(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("sigstore")
    from sigstore.verify import Verifier

    def fail(*, offline: bool = False) -> None:
        raise RuntimeError("no trust root")

    monkeypatch.setattr(Verifier, "production", fail)
    with pytest.raises(release.CouldNotCheckError, match="no trust root"):
        release.verify_sigstore_signature(b"", "{}", VERSION)


def test_an_old_sigstore_package_means_could_not_check(monkeypatch: pytest.MonkeyPatch) -> None:
    sigstore = pytest.importorskip("sigstore")
    monkeypatch.setattr(sigstore, "__version__", "3.6.7")
    with pytest.raises(release.CouldNotCheckError, match=r"4\.0 or newer.*found 3\.6\.7"):
        _check(WHEEL_SHA256)


def test_no_sigstore_package_means_could_not_check(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setitem(sys.modules, "sigstore.models", None)
    artifact = tmp_path / WHEEL
    artifact.write_bytes(b"wheel")
    (tmp_path / (WHEEL + ".sigstore.json")).write_text("{}", encoding="utf-8")

    assert release.main([VERSION, "--artifact", str(artifact)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "specora-verify[sigstore]" in captured.err


# --- where the bundle comes from, and the exit codes ------------------------


@pytest.fixture
def signature_step(monkeypatch: pytest.MonkeyPatch) -> list[tuple[bytes, str, str, bool]]:
    """Replace the signature step. It accepts the bundle text ``good`` only."""
    calls: list[tuple[bytes, str, str, bool]] = []

    def fake(content: bytes, text: str, version: str, offline: bool = False) -> Any:
        calls.append((content, text, version, offline))
        return (True, 7, None) if text == "good" else (False, None, "bad signature")

    monkeypatch.setattr(release, "verify_sigstore_signature", fake)
    return calls


@pytest.fixture
def requests(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Replace the network. ``answer`` is the body, or the error to raise."""
    state: dict[str, Any] = {"urls": [], "answer": b"good"}

    def fake(url: str, timeout: float) -> io.BytesIO:
        state["urls"].append(url)
        if isinstance(state["answer"], Exception):
            raise state["answer"]
        return io.BytesIO(state["answer"])

    monkeypatch.setattr(release.urllib.request, "urlopen", fake)
    return state


@pytest.fixture
def artifact(tmp_path: Path) -> Path:
    path = tmp_path / WHEEL
    path.write_bytes(b"wheel")
    return path


def _http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://github.com/", code, "answer", None, None)  # type: ignore[arg-type]


def test_the_bundle_beside_the_file_is_used(
    signature_step: list[Any],
    requests: dict[str, Any],
    artifact: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    beside = artifact.with_name(artifact.name + ".sigstore.json")
    beside.write_text("good", encoding="utf-8")

    assert release.main([VERSION, "--artifact", str(artifact), "--offline"]) == 0
    assert signature_step == [(b"wheel", "good", VERSION, True)]
    assert requests["urls"] == []
    out = capsys.readouterr().out
    assert hashlib.sha256(b"wheel").hexdigest() in out
    assert out.endswith("Verified:  YES\n")


def test_otherwise_the_published_bundle_is_fetched(
    signature_step: list[Any], requests: dict[str, Any], artifact: Path
) -> None:
    assert release.main([VERSION, "--artifact", str(artifact)]) == 0
    assert requests["urls"] == [
        "https://github.com/SpecoraAI/specora-verify/releases/download/v2.3.0/"
        "specora_verify-2.3.0-py3-none-any.whl.sigstore.json"
    ]
    assert signature_step == [(b"wheel", "good", VERSION, False)]


def test_a_bad_signature_is_exit_1(
    signature_step: list[Any],
    requests: dict[str, Any],
    artifact: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    requests["answer"] = b"bad"
    assert release.main([VERSION, "--artifact", str(artifact), "--format", "json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["verified"] is False
    assert result["error"] == "bad signature"
    assert result["artifact"] == WHEEL


def test_no_published_bundle_is_exit_1(
    signature_step: list[Any],
    requests: dict[str, Any],
    artifact: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    requests["answer"] = _http_error(404)
    assert release.main([VERSION, "--artifact", str(artifact)]) == 1
    assert signature_step == []
    assert "Keep the published file name" in capsys.readouterr().out


@pytest.mark.parametrize(
    "answer",
    [
        _http_error(503),
        urllib.error.URLError("no route"),
        TimeoutError("timed out"),
        http.client.IncompleteRead(b"go"),
        b"x" * (release.MAX_BUNDLE_BYTES + 1),
    ],
    ids=["http-503", "url-error", "timeout", "cut-off", "too-large"],
)
def test_a_failed_download_is_exit_2(
    signature_step: list[Any],
    requests: dict[str, Any],
    artifact: Path,
    answer: Any,
    capsys: pytest.CaptureFixture[str],
) -> None:
    requests["answer"] = answer
    assert release.main([VERSION, "--artifact", str(artifact)]) == 2
    assert signature_step == []
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("Could not check: ")


def test_offline_without_a_bundle_is_exit_2(
    signature_step: list[Any], requests: dict[str, Any], artifact: Path
) -> None:
    assert release.main([VERSION, "--artifact", str(artifact), "--offline"]) == 2
    assert requests["urls"] == []
    assert signature_step == []


def test_without_a_file_there_is_no_result(
    signature_step: list[Any], requests: dict[str, Any], tmp_path: Path
) -> None:
    assert release.main([VERSION]) == 3
    assert release.main([VERSION, "--artifact", str(tmp_path / "missing")]) == 3
    assert release.main([VERSION, "--artifact", str(tmp_path)]) == 3
    assert requests["urls"] == []
    assert signature_step == []


@pytest.mark.parametrize("version", ["v2.3.0", "2.3", "2.3.0/../../x", "2.3.0@x", "2.3.0\n", ""])
def test_a_version_that_is_none_is_exit_3(
    signature_step: list[Any], requests: dict[str, Any], artifact: Path, version: str
) -> None:
    assert release.main([version, "--artifact", str(artifact)]) == 3
    assert requests["urls"] == []


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "specora_verify.release", *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_command_exits_1_for_a_changed_file(artifact: Path) -> None:
    """The real command, with the real bundle beside a file that is not the wheel."""
    pytest.importorskip("sigstore")
    shutil.copy(BUNDLE, artifact.with_name(BUNDLE.name))
    run = _run(VERSION, "--artifact", str(artifact), "--offline")
    assert run.returncode == 1, run.stderr
    assert run.stdout.endswith("Verified:  NO\n")


def test_the_command_exits_2_when_it_cannot_check(artifact: Path) -> None:
    run = _run(VERSION, "--artifact", str(artifact), "--offline")
    assert (run.returncode, run.stdout) == (2, "")
    assert run.stderr.startswith("Could not check: ")


@pytest.mark.parametrize("args", [(), (VERSION,), (VERSION, "--offline"), ("--format", "json")])
def test_the_command_exits_3_when_no_file_is_named(args: tuple[str, ...]) -> None:
    run = _run(*args)
    assert (run.returncode, run.stdout) == (3, "")
    assert "--artifact" in run.stderr


def test_help_is_exit_0() -> None:
    assert release.main(["--help"]) == 0


def test_the_file_name_cannot_change_the_address() -> None:
    url = release.bundle_url(VERSION, "a/../b?c#d")
    assert url == f"{release.GITHUB_RELEASES_URL}/v2.3.0/a%2F..%2Fb%3Fc%23d.sigstore.json"


def test_output_is_ascii(
    signature_step: list[Any],
    requests: dict[str, Any],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    artifact = tmp_path / "wh\u00e9el\u202e.whl"
    artifact.write_bytes(b"wheel")
    assert release.main([VERSION, "--artifact", str(artifact)]) == 0
    assert capsys.readouterr().out.isascii()
