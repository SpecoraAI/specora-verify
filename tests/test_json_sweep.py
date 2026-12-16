"""Every verification command prints exactly one JSON document that matches its exit code.

Each command with ``--format json`` is run in passing, limited and failing
cases: pinned, unpinned and wrongly pinned keys, revoked, retired and unknown
keys, tampered inputs, skip flags, missing keys and, for each, ``--ci``.
For every run:

- stdout holds exactly one JSON document and nothing else, and stderr holds
  no JSON document;
- its ``verdict`` and ``limitations`` agree with the exit code (VERIFIED is
  0; VERIFIED_LIMITED is 1, 2 under ``--ci``, or 0 when the run passed a
  flag that accepts the limitation, and names at least one limitation;
  FAILED and NO_EVIDENCE are 2; NOT_VERIFIED and ERROR are 3; only
  VERIFIED_LIMITED has limitations);
- a receipt, when one is written, states the same verdict and limitations.
"""

from __future__ import annotations

import base64
import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
from cryptography.hazmat.primitives import serialization  # noqa: E402

from specora_verify.cli import main  # noqa: E402
from specora_verify.fingerprint import compute_key_fingerprint, derive_key_id  # noqa: E402
from specora_verify.hash import compute_manifest_hash  # noqa: E402
from specora_verify.validators.registry import derive_registry_key_id  # noqa: E402
from tests.test_cli_agent_identity import PINNED_KEY_HEX, SAMPLE  # noqa: E402
from tests.test_expected_values import _stp_message  # noqa: E402
from tests.test_fail_closed import (  # noqa: E402
    GENESIS,
    _anchor,
    _anchor_dirs,
    _enterprise_bundle_and_attestation,
    _latest,
    _sign_attestation,
    _write,
)
from tests.test_fail_closed_witness import _statement, _witness  # noqa: E402
from tests.test_input_rules import _rcp_bundle, _stp_bundle  # noqa: E402
from tests.test_registry_key_id import _signed_snapshot  # noqa: E402
from tests.test_verdicts import _chain  # noqa: E402
from tests.zipbuild import build, honest_members  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
VECTORS = REPO / "specora_verify" / "vectors"
EXIT_FOR = {
    "VERIFIED": 0,
    "VERIFIED_LIMITED": 1,
    "FAILED": 2,
    "NO_EVIDENCE": 2,
    "NOT_VERIFIED": 3,
    "ERROR": 3,
}
ACCEPTING_FLAGS = {
    "--allow-unauthenticated",
    "--allow-unverified-requirements",
    "--dangerously-skip-signature",
    "--skip-signature",
    "--skip-signatures",
}
WRONG_PIN = "ab" * 32


def _documents(text: str) -> tuple[list[Any], str]:
    decoder = json.JSONDecoder()
    docs: list[Any] = []
    rest = []
    pos = 0
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        if text[pos] in "{[":
            try:
                value, pos = decoder.raw_decode(text, pos)
                docs.append(value)
                continue
            except json.JSONDecodeError:
                pass
        end = text.find("\n", pos)
        end = len(text) if end == -1 else end + 1
        rest.append(text[pos:end])
        pos = end
    return docs, "".join(rest)


def _run_and_check(argv: list[str], capsys, receipt: Path | None = None) -> str | None:
    """Run one case; return a description of what is wrong, or None."""
    if receipt is not None and receipt.exists():
        receipt.unlink()
    with pytest.raises(SystemExit) as exc:
        main(["--format", "json", *argv])
    code = int(exc.value.code or 0)
    captured = capsys.readouterr()
    docs, stray = _documents(captured.out)
    err_docs, _ = _documents(captured.err)
    label = " ".join(argv)
    if len(docs) != 1 or stray.strip():
        return f"{label}: exit {code}, stdout has {len(docs)} JSON documents and {stray!r}"
    if err_docs:
        return f"{label}: exit {code}, stderr has JSON {err_docs}"
    doc = docs[0]
    if not isinstance(doc, dict):
        return f"{label}: exit {code}, document is not an object"
    verdict, limitations = doc.get("verdict"), doc.get("limitations")
    if verdict not in EXIT_FOR or not isinstance(limitations, list):
        return f"{label}: exit {code}, verdict {verdict!r} limitations {limitations!r}"
    expected = EXIT_FOR[verdict]
    if verdict == "VERIFIED_LIMITED":
        if not limitations:
            return f"{label}: VERIFIED_LIMITED with no limitation"
        if "--ci" in argv:
            expected = 2
        if code == 0 and ACCEPTING_FLAGS & set(argv):
            expected = 0
    elif limitations:
        return f"{label}: {verdict} with limitations {limitations}"
    if code != expected:
        return f"{label}: exit {code} but JSON says {verdict} {limitations}"
    if receipt is not None and receipt.exists():
        data = json.loads(receipt.read_text())
        if (data.get("verdict"), data.get("limitations")) != (verdict, limitations):
            return (
                f"{label}: receipt says {data.get('verdict')} {data.get('limitations')}, "
                f"JSON says {verdict} {limitations}"
            )
    return None


# --- inputs ---------------------------------------------------------------


def _pem(path: Path, key) -> Path:
    path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return path


def _raw(key) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class World:
    """Keys and signed inputs for every command, in one folder."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.key = ed.Ed25519PrivateKey.generate()
        self.other = ed.Ed25519PrivateKey.generate()
        self.pem = _pem(root / "key.pem", self.key)
        self.other_pem = _pem(root / "other.pem", self.other)
        self.fingerprint = compute_key_fingerprint(_raw(self.key))

    def dir(self, name: str) -> Path:
        path = self.root / name
        path.mkdir(parents=True, exist_ok=True)
        return path

    def revocation_list(self, status: str | None) -> Path:
        keys = []
        if status is not None:
            keys.append(
                {
                    "derived_key_id": derive_key_id(self.fingerprint),
                    "fingerprint_sha256": self.fingerprint,
                    "status": status,
                }
            )
        path = self.root / f"revocation-{status}.json"
        path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "generated_at": "2026-01-01T00:00:00Z",
                    "authority": "example",
                    "keys": keys,
                }
            )
        )
        return path


Case = tuple[list[str], Path | None]


def _keyed_cases(base: list[str], world: World, skip_flag: str | None) -> list[list[str]]:
    """Key variants for a command whose ``base`` argv ends with no key option."""
    key = ["--public-key", str(world.pem)]
    cases = [
        [*base, *key],
        [*base, *key, "--expect-fingerprint", world.fingerprint],
        [*base, *key, "--expect-fingerprint", WRONG_PIN],
        [*base, "--public-key", str(world.other_pem)],
        [*base, "--public-key", str(world.other_pem), "--expect-fingerprint", world.fingerprint],
        base,
    ]
    if skip_flag is not None:
        cases += [[*base, skip_flag], [*base, *key, skip_flag]]
    return cases


def _certify_verify(world: World) -> list[list[str]]:
    d = world.dir("certify")
    bundle, attestation = _enterprise_bundle_and_attestation(d)
    path = _write(d / "att.json", attestation)
    sig = _sign_attestation(d, world.key, attestation)
    tampered = _write(d / "att-tampered.json", {**attestation, "tier": "changed"})
    base = ["certify", "verify", str(path), "--bundle", str(bundle), "--signature", str(sig)]
    return [
        *_keyed_cases(base, world, None),
        ["certify", "verify", str(tampered), "--bundle", str(bundle), "--signature", str(sig),
         "--public-key", str(world.pem), "--expect-fingerprint", world.fingerprint],
        ["certify", "verify", str(path)],
        ["certify", "verify",
         str(VECTORS / "certification" / "certification-attestation-1.0.0.json")],
    ]  # fmt: skip


def _verify_log(world: World) -> list[list[str]]:
    d = world.dir("log")
    log = d / "log.json"
    entries = _chain(3, world.key)
    log.write_text(json.dumps(entries))
    tampered = d / "log-tampered.json"
    entries[1] = {**entries[1], "decision": "changed"}
    tampered.write_text(json.dumps(entries))
    return [
        *_keyed_cases(["verify-log", "--log", str(log)], world, "--skip-signatures"),
        ["verify-log", "--log", str(tampered), "--public-key", str(world.pem)],
        ["verify-log", "--log", str(d / "missing.json")],
    ]


def _external_anchor(world: World) -> list[list[str]]:
    d = world.dir("ext")
    anchor = _anchor(1, GENESIS, world.key)
    path = _write(d / "a.json", anchor)
    tampered = _write(d / "a-tampered.json", {**anchor, "anchor_index": 5})
    return [
        *_keyed_cases(["verify-external-anchor", str(path)], world, "--skip-signature"),
        ["verify-external-anchor", str(tampered), "--public-key", str(world.pem)],
    ]


def _external_anchor_chain(world: World) -> list[list[str]]:
    d = world.dir("extchain")
    first = _anchor(1, GENESIS, world.key)
    second = _anchor(2, first["anchor_hash"], world.key)
    _write(d / "anchor-0001.json", first)
    _write(d / "anchor-0002.json", second)
    broken = world.dir("extchain-broken")
    _write(broken / "anchor-0001.json", first)
    _write(broken / "anchor-0002.json", {**second, "prev_anchor_hash": "0" * 64})
    return [
        *_keyed_cases(["verify-external-anchor-chain", str(d)], world, "--skip-signatures"),
        ["verify-external-anchor-chain", str(broken), "--public-key", str(world.pem)],
        ["verify-external-anchor-chain", str(world.dir("empty-anchors"))],
    ]


def _mirror_latest(world: World) -> list[list[str]]:
    base = _latest(world.dir("latest"), _anchor(1, GENESIS, world.key))
    other = _latest(world.dir("latest-other"), _anchor(1, GENESIS, world.other))
    return [
        *_keyed_cases(base, world, "--skip-signatures"),
        [*other, "--public-key", str(world.pem)],
    ]


def _mirror_anchors(world: World) -> list[list[str]]:
    first = _anchor(1, GENESIS, world.key)
    base = _anchor_dirs(world.dir("anchors"), [first, _anchor(2, first["anchor_hash"], world.key)])
    return _keyed_cases(base, world, "--skip-signatures")


def _registry(world: World) -> tuple[list[list[str]], list[list[str]]]:
    d = world.dir("registry")
    snap = _signed_snapshot(d, world.key, derive_registry_key_id(_raw(world.key)))
    tampered = d / "tampered.json"
    data = json.loads(snap.read_text())
    data["registry_authority"] = "changed"
    tampered.write_text(json.dumps(data))
    chain = world.dir("regchain")
    shutil.copy(snap, chain / "registry-v1.json")
    single = [
        *_keyed_cases(["registry", "verify", str(snap)], world, "--dangerously-skip-signature"),
        ["registry", "verify", str(tampered), "--public-key", str(world.pem)],
    ]
    chained = _keyed_cases(
        ["registry", "verify-chain", str(chain)], world, "--dangerously-skip-signature"
    )
    return single, chained


def _verify(world: World) -> list[list[str]]:
    d = world.dir("verify")
    payload = {"records": [{"id": "r1", "decision": "allow"}]}
    artifact = _write(d / "a.json", payload)
    sig = d / "a.sig"
    sig.write_text(
        base64.b64encode(world.key.sign(compute_manifest_hash(payload).encode())).decode()
    )
    tampered = _write(d / "a-tampered.json", {"records": [{"id": "r1", "decision": "deny"}]})
    base = ["verify", "--artifact", str(artifact), "--signature", str(sig)]
    cases = _keyed_cases(base, world, None)
    for status in ("active", "revoked", "retired", "suspended", None):
        rev = ["--revocation-list", str(world.revocation_list(status))]
        cases.append([*rev, *base, "--public-key", str(world.pem)])
        cases.append([*rev, "--require-trusted-key", *base, "--public-key", str(world.pem)])
    cases.append(["verify", "--artifact", str(tampered), "--signature", str(sig),
                  "--public-key", str(world.pem)])  # fmt: skip
    empty = _write(d / "empty.json", {"metadata": {}, "records": []})
    cases.append(["verify", "--artifact", str(empty), "--signature", str(sig),
                  "--public-key", str(world.pem)])  # fmt: skip
    return cases


def _agent_identity(world: World) -> list[list[str]]:
    d = world.dir("agent")
    cert = json.loads(SAMPLE.read_text())
    cert["subject"]["agent_id"] = "changed"
    tampered = _write(d / "tampered.json", cert)
    fingerprint = compute_key_fingerprint(bytes.fromhex(PINNED_KEY_HEX))
    base = ["agent-identity", "verify", str(SAMPLE), "--issuer-key-hex", PINNED_KEY_HEX]
    return [
        base,
        [*base, "--expect-fingerprint", fingerprint],
        [*base, "--expect-fingerprint", WRONG_PIN],
        ["agent-identity", "verify", str(tampered), "--issuer-key-hex", PINNED_KEY_HEX,
         "--expect-fingerprint", fingerprint],
        ["agent-identity", "verify", str(SAMPLE)],
    ]  # fmt: skip


def _witnesses(world: World) -> tuple[list[list[str]], list[list[str]]]:
    d = world.dir("witness")
    members = [_witness(f"org-{n}") for n in "abc"]
    statements = [_statement(k, e["witness_org_id"], e["public_key_id"], i + 1)
                  for i, (k, e) in enumerate(members)]  # fmt: skip

    def registry(name: str, revoked: bool) -> Path:
        entries = [dict(e) for _, e in members]
        if revoked:
            entries[0]["status"] = "revoked"
            entries[0]["revoked_at"] = "2026-02-15T00:00:00Z"
            entries[0]["revocation_reason"] = "test"
        path = d / name
        registry = {"registry_version": 1, "generated_at": "2026-03-01T00:00:00Z",
                    "registry_authority": "test", "witnesses": entries}  # fmt: skip
        path.write_text(json.dumps(registry))
        return path

    active, revoked = registry("reg.json", False), registry("reg-revoked.json", True)
    stmts = world.dir("witness/st")
    for i, st in enumerate(statements):
        _write(stmts / f"s{i}.json", st)
    one = _write(d / "one.json", statements[0])
    tampered = _write(d / "tampered.json", {**statements[0], "anchor_index": 9})
    single = [
        ["witness", "verify", str(one), "--registry", str(active)],
        ["witness", "verify", str(one), "--registry", str(revoked)],
        ["witness", "verify", str(tampered), "--registry", str(active)],
        ["witness", "verify", str(one)],
        ["witness", "verify", str(one), "--registry", str(active), "--dangerously-skip-signature"],
    ]
    network = []
    for reg in (active, revoked):
        for extra in (["--min-witnesses", "3"], ["--min-witnesses", "2"], ["--min-witnesses", "4"],
                      ["--min-witnesses", "3", "--dangerously-skip-signature"]):  # fmt: skip
            network.append(["witness", "verify-network", "--statements-dir", str(stmts),
                            "--registry", str(reg), *extra])  # fmt: skip
    return single, network


def _bundle(world: World) -> list[list[str]]:
    d = world.dir("bundle")
    good = d / "good.zip"
    good.write_bytes(build(honest_members()))
    members = honest_members()
    members[2].content = b"changed\n"
    bad = d / "bad.zip"
    bad.write_bytes(build(members))
    existing = world.dir("bundle/existing")
    (existing / "x").write_text("x")
    return [
        ["bundle", "verify", str(good)],
        ["bundle", "verify", str(good), "--allow-unauthenticated"],
        ["bundle", "verify", str(bad)],
        ["bundle", "verify", str(d / "missing.zip")],
        ["bundle", "verify", str(good), "--extract-to", str(d / "out-new")],
        ["bundle", "verify", str(good), "--extract-to", str(existing)],
        ["bundle", "verify", str(bad), "--extract-to", str(d / "out-bad")],
    ]


def _structural(world: World) -> list[list[str]]:
    d = world.dir("structural")
    manifest = VECTORS / "manifest" / "proof-manifest-1.0.0.json"
    expected = (VECTORS / "manifest" / "proof-manifest-1.0.0.sha256.txt").read_text().split()[0]
    stp_cert = (
        VECTORS / "stp-certification" / "compatible" / "stp-certification-attestation-1.0.0.json"
    )  # noqa: E501
    tampered_stp = _write(d / "stp-cert.json", {**json.loads(stp_cert.read_text()), "tier": "x"})
    anchor = VECTORS / "anchor" / "anchor-payload-1.0.0.json"
    receipt = VECTORS / "anchor-receipts" / "anchor-receipt-1.0.0.json"
    return [
        ["manifest", "verify", str(manifest)],
        ["manifest", "verify", str(manifest), "--expected-hash", expected],
        ["manifest", "verify", str(manifest), "--expected-hash", "0" * 64],
        ["anchor", "verify", str(anchor)],
        ["receipt", "verify", str(receipt)],
        ["certify", "check", "--tier", "enterprise", "--bundle", str(_rcp_bundle(d / "rcp"))],
        ["certify", "check", "--tier", "enterprise", "--bundle", str(_rcp_bundle(d / "rcp2")),
         "--allow-unverified-requirements"],
        ["certify", "check", "--tier", "enterprise", "--bundle", str(world.dir("structural/no"))],
        ["stp", "certify", "check", "--tier", "compatible", "--bundle", str(_stp_bundle(d / "s"))],
        ["stp", "certify", "verify", str(stp_cert)],
        ["stp", "certify", "verify", str(tampered_stp)],
        ["stp", "verify", str(_stp_message(d / "m"))],
        ["vectors", "verify"],
        ["anchor", "vectors", "verify"],
        ["receipt", "vectors", "verify"],
        ["certify", "vectors", "verify"],
        ["stp", "vectors", "verify"],
        ["stp", "certify", "vectors", "verify"],
    ]  # fmt: skip


def _receipt_cases(world: World) -> list[Case]:
    """Commands that write a receipt, with --emit-receipt."""
    receipt = world.root / "receipt.json"
    single, chained = _registry(world)
    _, network = _witnesses(world)
    cases: list[Case] = []
    for argv in [*single, *chained, *network, *_mirror_latest(world), *_mirror_anchors(world)]:
        cases.append(([*argv, "--emit-receipt", str(receipt)], receipt))
    return cases


GROUPS: dict[str, Callable[[World], list[list[str]]]] = {
    "certify verify": _certify_verify,
    "verify-log": _verify_log,
    "verify-external-anchor": _external_anchor,
    "verify-external-anchor-chain": _external_anchor_chain,
    "mirror verify-latest": _mirror_latest,
    "mirror verify-anchors": _mirror_anchors,
    "registry verify": lambda w: _registry(w)[0],
    "registry verify-chain": lambda w: _registry(w)[1],
    "verify": _verify,
    "agent-identity verify": _agent_identity,
    "witness verify": lambda w: _witnesses(w)[0],
    "witness verify-network": lambda w: _witnesses(w)[1],
    "bundle verify": _bundle,
    "structural and vector commands": _structural,
}


@pytest.mark.parametrize("group", sorted(GROUPS))
def test_every_case_prints_one_document_that_matches_the_exit_code(group, tmp_path, capsys):
    world = World(tmp_path)
    failures = []
    runs = 0
    for argv in GROUPS[group](world):
        for ci in (False, True):
            problem = _run_and_check([*(["--ci"] if ci else []), *argv], capsys)
            runs += 1
            if problem:
                failures.append(problem)
    assert runs >= 4
    assert not failures, "\n".join(failures)


def test_receipts_and_json_agree(tmp_path, capsys):
    world = World(tmp_path)
    failures = []
    for argv, receipt in _receipt_cases(world):
        for ci in (False, True):
            problem = _run_and_check([*(["--ci"] if ci else []), *argv], capsys, receipt)
            if problem:
                failures.append(problem)
    assert not failures, "\n".join(failures)


def test_the_sweep_covers_every_verification_command():
    from specora_verify.cli import _VERDICT_COMMANDS

    covered = set(GROUPS) - {"structural and vector commands"}
    covered |= {
        "manifest verify",
        "anchor verify",
        "receipt verify",
        "certify check",
        "stp certify check",
        "stp certify verify",
        "stp verify",
        "vectors verify",
        "anchor vectors verify",
        "receipt vectors verify",
        "certify vectors verify",
        "stp vectors verify",
        "stp certify vectors verify",
    }
    assert covered == set(_VERDICT_COMMANDS)
