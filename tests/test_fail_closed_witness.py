"""Witness commands: quorum counts distinct registered witnesses that report pass."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import (  # noqa: E402
    Encoding,
    PublicFormat,
)

from specora_verify.cli import main as _main  # noqa: E402
from specora_verify.validators.witness import (  # noqa: E402
    compute_witness_statement_signing_bytes,
    derive_witness_key_id,
)

ANCHOR_HASH = "a" * 64


def main(argv: list[str]) -> int:
    with pytest.raises(SystemExit) as exc:
        _main(argv)
    return int(exc.value.code or 0)


def _witness(org: str) -> tuple[Ed25519PrivateKey, dict]:
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    entry = {
        "witness_org_id": org,
        "org_name": org,
        "public_key": base64.b64encode(raw).decode(),
        "public_key_id": derive_witness_key_id(raw),
        "trust_level": "external",
        "status": "active",
        "registered_at": "2026-02-01T00:00:00Z",
        "revoked_at": None,
        "revocation_reason": None,
    }
    return key, entry


def _statement(key: Ed25519PrivateKey, org: str, key_id: str, n: int, result: str = "pass") -> dict:
    st = {
        "spec_id": "witness-statement",
        "schema_version": "1.0.0",
        "witness_statement_id": f"ws-12345678-1234-1234-1234-12345678{n:04d}",
        "timestamp": "2026-03-02T04:12:00Z",
        "anchor_hash": ANCHOR_HASH,
        "anchor_index": 7,
        "verified_surfaces": ["github_release"],
        "verification_result": result,
        "verification_timestamp": "2026-03-02T04:11:58Z",
        "witness_org_id": org,
        "witness_public_key_id": key_id,
    }
    digest = hashlib.sha256(compute_witness_statement_signing_bytes(st)).hexdigest()
    st["witness_signature"] = base64.b64encode(key.sign(digest.encode())).decode()
    return st


@pytest.fixture
def net(tmp_path: Path):
    ka, ea = _witness("org-a")
    kb, eb = _witness("org-b")
    reg = {
        "registry_version": 1,
        "generated_at": "2026-03-01T00:00:00Z",
        "registry_authority": "test",
        "witnesses": [ea, eb],
    }
    reg_path = tmp_path / "reg.json"
    reg_path.write_text(json.dumps(reg))
    return tmp_path, reg_path, (ka, ea), (kb, eb)


def _write_dir(base: Path, statements: list[dict]) -> Path:
    d = base / "stmts"
    d.mkdir(exist_ok=True)
    for i, st in enumerate(statements):
        (d / f"s{i}.json").write_text(json.dumps(st))
    return d


def _network(reg: Path, d: Path, *extra: str) -> int:
    return main(
        ["witness", "verify-network", "--registry", str(reg), "--statements-dir", str(d), *extra]
    )


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_two_honest_witnesses_meet_quorum(net) -> None:
    base, reg, (ka, ea), (kb, eb) = net
    d = _write_dir(
        base,
        [
            _statement(ka, "org-a", ea["public_key_id"], 1),
            _statement(kb, "org-b", eb["public_key_id"], 2),
        ],
    )
    # The registry chooses the witness keys, so it must be pinned for VERIFIED.
    assert _network(reg, d) == 1
    assert _network(reg, d, "--expect-registry-sha256", _sha(reg)) == 0
    assert _network(reg, d, "--expect-registry-sha256", "sha256:" + _sha(reg).upper()) == 0


def _json_run(argv: list[str], capsys) -> tuple[int, dict]:
    code = main(["--format", "json", *argv])
    out = capsys.readouterr().out
    return code, json.loads(out)


def test_an_unpinned_registry_is_verified_limited_key_not_pinned(net, capsys) -> None:
    base, reg, (ka, ea), (kb, eb) = net
    d = _write_dir(
        base,
        [
            _statement(ka, "org-a", ea["public_key_id"], 1),
            _statement(kb, "org-b", eb["public_key_id"], 2),
        ],
    )
    one = d / "s0.json"
    for argv in (
        ["witness", "verify-network", "--registry", str(reg), "--statements-dir", str(d)],
        ["witness", "verify", str(one), "--registry", str(reg)],
    ):
        code, doc = _json_run(argv, capsys)
        assert (code, doc["verdict"], doc["limitations"]) == (
            1, "VERIFIED_LIMITED", ["key_not_pinned"]
        ), doc  # fmt: skip
        assert doc["key_source"]["pinned_trust_anchor_checked"] is False
        code, doc = _json_run([*argv, "--expect-registry-sha256", _sha(reg)], capsys)
        assert (code, doc["verdict"], doc["limitations"]) == (0, "VERIFIED", []), doc
        assert doc["key_source"]["pinned_trust_anchor_checked"] is True
        assert doc["key_source"]["expected_key_file_sha256"] == _sha(reg)
        code, doc = _json_run([*argv, "--expect-registry-sha256", "ab" * 32], capsys)
        assert (code, doc["verdict"]) == (2, "FAILED"), doc
        assert "REGISTRY_SHA256_MISMATCH" in json.dumps(doc)
        code, doc = _json_run([*argv, "--expect-registry-sha256", "00"], capsys)
        assert (code, doc["verdict"]) == (3, "ERROR"), doc


def test_a_registry_pin_needs_a_registry(net, capsys) -> None:
    base, reg, (ka, ea), _ = net
    d = _write_dir(base, [_statement(ka, "org-a", ea["public_key_id"], 1)])
    code, doc = _json_run(
        ["witness", "verify", str(d / "s0.json"), "--expect-registry-sha256", _sha(reg)], capsys
    )
    assert (code, doc["verdict"]) == (3, "ERROR"), doc
    assert "needs --registry" in json.dumps(doc)


def test_one_key_claiming_two_orgs_does_not_meet_quorum(net, capsys) -> None:
    base, reg, (ka, ea), _ = net
    d = _write_dir(
        base,
        [
            _statement(ka, "fake-1", ea["public_key_id"], 1),
            _statement(ka, "fake-2", ea["public_key_id"], 2),
        ],
    )
    assert _network(reg, d) == 2


def test_single_statement_with_unregistered_org_fails(net, tmp_path: Path) -> None:
    base, reg, (ka, ea), _ = net
    p = tmp_path / "one.json"
    p.write_text(json.dumps(_statement(ka, "fake-1", ea["public_key_id"], 1)))
    assert main(["witness", "verify", str(p), "--registry", str(reg)]) == 2


def test_same_witness_twice_counts_once(net) -> None:
    base, reg, (ka, ea), _ = net
    d = _write_dir(
        base,
        [
            _statement(ka, "org-a", ea["public_key_id"], 1),
            _statement(ka, "org-a", ea["public_key_id"], 2),
        ],
    )
    assert _network(reg, d) == 2


def test_witnesses_reporting_fail_do_not_count(net) -> None:
    base, reg, (ka, ea), (kb, eb) = net
    d = _write_dir(
        base,
        [
            _statement(ka, "org-a", ea["public_key_id"], 1, result="fail"),
            _statement(kb, "org-b", eb["public_key_id"], 2, result="fail"),
        ],
    )
    assert _network(reg, d) == 2


def test_one_witness_reporting_fail_fails_the_run(net) -> None:
    base, reg, (ka, ea), (kb, eb) = net
    d = _write_dir(
        base,
        [
            _statement(ka, "org-a", ea["public_key_id"], 1),
            _statement(kb, "org-b", eb["public_key_id"], 2, result="fail"),
        ],
    )
    assert _network(reg, d, "--min-witnesses", "1") == 2


def test_unreadable_statement_file_fails_the_run(net) -> None:
    base, reg, (ka, ea), (kb, eb) = net
    d = _write_dir(
        base,
        [
            _statement(ka, "org-a", ea["public_key_id"], 1),
            _statement(kb, "org-b", eb["public_key_id"], 2),
        ],
    )
    (d / "bad.json").write_text('{"spec_id": "a", "spec_id": "b"}')
    assert _network(reg, d) == 2


def test_skip_signature_names_the_limitation(net, capsys) -> None:
    base, reg, (ka, ea), (kb, eb) = net
    d = _write_dir(
        base,
        [
            _statement(ka, "org-a", ea["public_key_id"], 1),
            _statement(kb, "org-b", eb["public_key_id"], 2),
        ],
    )
    code = _network(reg, d, "--dangerously-skip-signature")
    err = capsys.readouterr().err
    assert code == 0
    assert "VERIFIED_LIMITED" in err


@pytest.mark.parametrize("cmd", ["verify", "verify-network"])
@pytest.mark.parametrize("anchor_kind", ["missing", "no_hash"])
def test_anchor_that_cannot_be_used_is_an_error(
    net, tmp_path: Path, cmd: str, anchor_kind: str
) -> None:
    base, reg, (ka, ea), (kb, eb) = net
    sa = _statement(ka, "org-a", ea["public_key_id"], 1)
    d = _write_dir(base, [sa, _statement(kb, "org-b", eb["public_key_id"], 2)])
    anchor = tmp_path / "anchor.json"
    if anchor_kind == "no_hash":
        anchor.write_text(json.dumps({"chain_head_index": 1}))
    if cmd == "verify":
        p = tmp_path / "one.json"
        p.write_text(json.dumps(copy.deepcopy(sa)))
        code = main(["witness", "verify", str(p), "--registry", str(reg), "--anchor", str(anchor)])
    else:
        code = _network(reg, d, "--anchor", str(anchor))
    assert code == 3


# A suspended witness is not in good standing: its statement does not count
# toward quorum and does not pass on its own (proposed meaning, to be confirmed).


def _suspend_b(reg: Path) -> None:
    data = json.loads(reg.read_text())
    data["witnesses"][1]["status"] = "suspended"
    reg.write_text(json.dumps(data))


def test_suspended_witness_does_not_count_toward_quorum(net, capsys) -> None:
    base, reg, (ka, ea), (kb, eb) = net
    _suspend_b(reg)
    d = _write_dir(
        base,
        [
            _statement(ka, "org-a", ea["public_key_id"], 1),
            _statement(kb, "org-b", eb["public_key_id"], 2),
        ],
    )
    assert _network(reg, d) == 2
    out = capsys.readouterr().out
    assert "suspended" in out.lower(), out


def test_suspended_witness_with_quorum_one_is_not_a_clean_pass(net, capsys) -> None:
    base, reg, (ka, ea), (kb, eb) = net
    _suspend_b(reg)
    d = _write_dir(
        base,
        [
            _statement(ka, "org-a", ea["public_key_id"], 1),
            _statement(kb, "org-b", eb["public_key_id"], 2),
        ],
    )
    assert _network(reg, d, "--min-witnesses", "1") == 1


def test_suspended_witness_statement_does_not_pass(net, capsys) -> None:
    base, reg, _, (kb, eb) = net
    _suspend_b(reg)
    path = base / "s.json"
    path.write_text(json.dumps(_statement(kb, "org-b", eb["public_key_id"], 2)))
    assert main(["witness", "verify", str(path), "--registry", str(reg)]) == 2
    out = capsys.readouterr().out
    assert "suspended" in out.lower(), out
