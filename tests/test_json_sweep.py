"""Every verification command prints one JSON document with the expected outcome.

Each command with ``--format json`` is run in passing, limited and failing
cases: pinned, unpinned and wrongly pinned keys and registries, revoked,
retired and unknown keys, inputs with a changed field and inputs with an
added field that no signature covers, skip flags, missing keys and, for
each, ``--ci``. For every run:

- the verdict is the one the case expects (an added or changed field is
  FAILED, never VERIFIED);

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
import hashlib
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
from specora_verify.validators import extract as extract_module  # noqa: E402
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


def _run_and_check(
    argv: list[str], capsys, receipt: Path | None = None, *, expected: str | None = None
) -> str | None:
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
    if expected is not None:
        want = expected[1 if "--ci" in argv else 0] if isinstance(expected, tuple) else expected
        if verdict != want and not (want == E and verdict == NV):
            return f"{label}: expected {want}, got {verdict} {limitations} (exit {code})"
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
# A case is its command line and the verdict it must reach: one verdict, or a
# pair (without --ci, with --ci). The JSON checks above hold for every case;
# this checks the outcome. E stands for "no verdict reached" (exit 3), which
# the tool reports as ERROR or NOT_VERIFIED.
Expect = tuple[list[str], "str | tuple[str, str]"]
V, L, F, N, NV, E = "VERIFIED", "VERIFIED_LIMITED", "FAILED", "NO_EVIDENCE", "NOT_VERIFIED", "ERROR"
# A skip flag is refused under --ci.
SKIPPED = (L, E)


def _keyed_cases(
    base: list[str], world: World, skip_flag: str | None, *, no_key: str, skip_with_key: str = E
) -> list[Expect]:
    """Key variants for a command whose ``base`` argv ends with no key option."""
    key = ["--public-key", str(world.pem)]
    cases = [
        ([*base, *key], L),  # a caller key that is not pinned
        ([*base, *key, "--expect-fingerprint", world.fingerprint], V),
        ([*base, *key, "--expect-fingerprint", WRONG_PIN], F),
        ([*base, "--public-key", str(world.other_pem)], F),
        ([*base, "--public-key", str(world.other_pem), "--expect-fingerprint", world.fingerprint],
         F),
        (base, no_key),
    ]  # fmt: skip
    if skip_flag is not None:
        cases += [([*base, skip_flag], SKIPPED), ([*base, *key, skip_flag], skip_with_key)]
    return cases


def _pinned(world: World) -> list[str]:
    return ["--public-key", str(world.pem), "--expect-fingerprint", world.fingerprint]


def _certify_verify(world: World) -> list[Expect]:
    d = world.dir("certify")
    bundle, attestation = _enterprise_bundle_and_attestation(d)
    path = _write(d / "att.json", attestation)
    sig = _sign_attestation(d, world.key, attestation)
    changed = _write(d / "att-changed.json", {**attestation, "tier": "changed"})
    added = _write(d / "att-added.json", {**attestation, "note": "added"})
    base = ["certify", "verify", str(path), "--bundle", str(bundle), "--signature", str(sig)]
    signed = ["--bundle", str(bundle), "--signature", str(sig), *_pinned(world)]
    return [
        *_keyed_cases(base, world, None, no_key=E),
        (["certify", "verify", str(changed), *signed], F),
        (["certify", "verify", str(added), *signed], F),
        (["certify", "verify", str(path)], L),
        (["certify", "verify",
          str(VECTORS / "certification" / "certification-attestation-1.0.0.json")], L),
    ]  # fmt: skip


def _verify_log(world: World) -> list[Expect]:
    d = world.dir("log")
    log = d / "log.json"
    entries = _chain(3, world.key)
    log.write_text(json.dumps(entries))
    added = d / "log-added-field.json"
    added.write_text(json.dumps([entries[0], {**entries[1], "decision": "changed"}, entries[2]]))
    changed = d / "log-changed.json"
    changed.write_text(json.dumps([entries[0], {**entries[1], "artifact_sha256": "1" * 64},
                                   entries[2]]))  # fmt: skip
    return [
        *_keyed_cases(["verify-log", "--log", str(log)], world, "--skip-signatures", no_key=L),
        (["verify-log", "--log", str(added), *_pinned(world)], F),
        (["verify-log", "--log", str(changed), *_pinned(world)], F),
        (["verify-log", "--log", str(d / "missing.json")], E),
    ]


# anchor_key_id is a label outside anchor_hash and the signature: a changed
# label passes unless --expect-anchor-key-id names the value, and then fails.
KEY_ID = ["--expect-anchor-key-id", "test-key"]
OTHER_KEY_ID = ["--expect-anchor-key-id", "another-key"]


def _key_id_cases(base: list[str], relabelled: list[str], world: World) -> list[Expect]:
    """Match, mismatch and absent --expect-anchor-key-id, with the key pinned."""
    pinned = _pinned(world)
    return [
        ([*base, *pinned, *KEY_ID], V),
        ([*base, *pinned, *OTHER_KEY_ID], F),
        ([*relabelled, *pinned], V),
        ([*relabelled, *pinned, *KEY_ID], F),
        ([*base, "--expect-anchor-key-id", ""], E),
    ]


def _external_anchor(world: World) -> list[Expect]:
    d = world.dir("ext")
    anchor = _anchor(1, GENESIS, world.key)
    path = _write(d / "a.json", anchor)
    added = _write(d / "a-added-field.json", {**anchor, "anchor_index": 5})
    changed = _write(d / "a-changed.json", {**anchor, "chain_head_index": 5})
    relabelled = _write(d / "a-keyid.json", {**anchor, "anchor_key_id": "attacker-key-0001"})
    return [
        *_keyed_cases(["verify-external-anchor", str(path)], world, "--skip-signature", no_key=L),
        *_key_id_cases(
            ["verify-external-anchor", str(path)],
            ["verify-external-anchor", str(relabelled)],
            world,
        ),  # fmt: skip
        (["verify-external-anchor", str(added), *_pinned(world)], F),
        (["verify-external-anchor", str(changed), *_pinned(world)], F),
    ]


def _external_anchor_chain(world: World) -> list[Expect]:
    d = world.dir("extchain")
    first = _anchor(1, GENESIS, world.key)
    second = _anchor(2, first["anchor_hash"], world.key)
    _write(d / "anchor-0001.json", first)
    _write(d / "anchor-0002.json", second)
    added = world.dir("extchain-added-field")
    _write(added / "anchor-0001.json", first)
    _write(added / "anchor-0002.json", {**second, "prev_anchor_hash": "0" * 64})
    relabelled = world.dir("extchain-keyid")
    _write(relabelled / "anchor-0001.json", first)
    _write(relabelled / "anchor-0002.json", {**second, "anchor_key_id": "attacker-key-0001"})
    broken = world.dir("extchain-broken")
    _write(broken / "anchor-0001.json", first)
    _write(broken / "anchor-0002.json", _anchor(2, "0" * 64, world.key))
    return [
        *_keyed_cases(["verify-external-anchor-chain", str(d)], world, "--skip-signatures",
                      no_key=L),
        *_key_id_cases(["verify-external-anchor-chain", str(d)],
                       ["verify-external-anchor-chain", str(relabelled)], world),
        (["verify-external-anchor-chain", str(added), *_pinned(world)], F),
        (["verify-external-anchor-chain", str(broken), *_pinned(world)], F),
        (["verify-external-anchor-chain", str(world.dir("empty-anchors"))], F),
    ]  # fmt: skip


def _mirror_latest(world: World) -> list[Expect]:
    anchor = _anchor(1, GENESIS, world.key)
    base = _latest(world.dir("latest"), anchor)
    other = _latest(world.dir("latest-other"), _anchor(1, GENESIS, world.other))
    added = _latest(world.dir("latest-added-field"), {**anchor, "note": "added"})
    relabelled = _latest(
        world.dir("latest-keyid"), {**anchor, "anchor_key_id": "attacker-key-0001"}
    )
    return [
        *_keyed_cases(base, world, "--skip-signatures", no_key=L),
        *_key_id_cases(base, relabelled, world),
        ([*other, "--public-key", str(world.pem)], F),
        ([*added, *_pinned(world)], F),
    ]


def _mirror_anchors(world: World) -> list[Expect]:
    first = _anchor(1, GENESIS, world.key)
    second = _anchor(2, first["anchor_hash"], world.key)
    base = _anchor_dirs(world.dir("anchors"), [first, second])
    relabelled = _anchor_dirs(
        world.dir("anchors-keyid"), [first, {**second, "anchor_key_id": "attacker-key-0001"}]
    )
    return [
        *_keyed_cases(base, world, "--skip-signatures", no_key=L),
        *_key_id_cases(base, relabelled, world),
    ]


def _registry(world: World) -> tuple[list[Expect], list[Expect]]:
    d = world.dir("registry")
    snap = _signed_snapshot(d, world.key, derive_registry_key_id(_raw(world.key)))
    data = json.loads(snap.read_text())
    changed = d / "changed.json"
    changed.write_text(json.dumps({**data, "registry_authority": "changed"}))
    added = d / "added-field.json"
    added.write_text(json.dumps({**data, "note": "added"}))
    chain = world.dir("regchain")
    shutil.copy(snap, chain / "registry-v1.json")
    single = [
        *_keyed_cases(["registry", "verify", str(snap)], world, "--dangerously-skip-signature",
                      no_key=L),
        (["registry", "verify", str(changed), *_pinned(world)], F),
        (["registry", "verify", str(added), *_pinned(world)], F),
    ]  # fmt: skip
    chained = _keyed_cases(
        ["registry", "verify-chain", str(chain)], world, "--dangerously-skip-signature", no_key=L
    )
    return single, chained


def _verify(world: World) -> list[Expect]:
    d = world.dir("verify")
    payload = {"records": [{"id": "r1", "decision": "allow"}]}
    artifact = _write(d / "a.json", payload)
    sig = d / "a.sig"
    sig.write_text(
        base64.b64encode(world.key.sign(compute_manifest_hash(payload).encode())).decode()
    )
    changed = _write(d / "a-changed.json", {"records": [{"id": "r1", "decision": "deny"}]})
    added = _write(d / "a-added.json", {**payload, "note": "added"})
    base = ["verify", "--artifact", str(artifact), "--signature", str(sig)]
    # verify reports VERIFIED only for a key a revocation list names as active.
    cases = [(argv, L if expected == V else expected)
             for argv, expected in _keyed_cases(base, world, None, no_key=E)]  # fmt: skip
    # "suspended" is not a status the list format allows, so the list is refused.
    outcome = {"active": V, "revoked": F, "retired": L, "suspended": E, None: L}
    with_required = {"active": V, "revoked": F, "retired": F, "suspended": E, None: F}
    for status in ("active", "revoked", "retired", "suspended", None):
        rev = ["--revocation-list", str(world.revocation_list(status))]
        cases.append(([*rev, *base, "--public-key", str(world.pem)], outcome[status]))
        cases.append(
            ([*rev, "--require-trusted-key", *base, "--public-key", str(world.pem)],
             with_required[status])
        )  # fmt: skip
    for other in (changed, added):
        cases.append((["verify", "--artifact", str(other), "--signature", str(sig),
                       "--public-key", str(world.pem)], F))  # fmt: skip
    empty = _write(d / "empty.json", {"metadata": {}, "records": []})
    cases.append((["verify", "--artifact", str(empty), "--signature", str(sig),
                   "--public-key", str(world.pem)], N))  # fmt: skip
    return cases


def _agent_identity(world: World) -> list[Expect]:
    d = world.dir("agent")
    cert = json.loads(SAMPLE.read_text())
    changed = _write(d / "changed.json", {**cert, "subject": {**cert["subject"], "agent_id": "x"}})
    added = _write(d / "added-field.json", {**cert, "note": "added"})
    fingerprint = compute_key_fingerprint(bytes.fromhex(PINNED_KEY_HEX))
    key = ["--issuer-key-hex", PINNED_KEY_HEX]
    pin = ["--expect-fingerprint", fingerprint]
    base = ["agent-identity", "verify", str(SAMPLE), *key]
    return [
        (base, L),
        ([*base, *pin], V),
        ([*base, "--expect-fingerprint", WRONG_PIN], F),
        (["agent-identity", "verify", str(changed), *key, *pin], F),
        (["agent-identity", "verify", str(added), *key, *pin], F),
        (["agent-identity", "verify", str(SAMPLE)], E),
    ]


RX_VECTORS = VECTORS / "regulatory-export"


def _regulatory_export(world: World) -> list[Expect]:
    d = world.dir("regulatory-export")
    export_path = RX_VECTORS / "export.json"
    export = json.loads(export_path.read_text())
    keys_path = RX_VECTORS / "public-keys.json"
    keys = json.loads(keys_path.read_text())
    raw = base64.b64decode(
        json.loads((RX_VECTORS / "expected.json").read_text())["public_key_base64"]
    )
    pin = ["--expect-fingerprint", compute_key_fingerprint(raw)]
    changed = _write(d / "changed.json", {**export, "industry": "finance"})
    added = _write(d / "added-field.json", {**export, "compliance_score": None})
    unattested = _write(d / "unattested.json", {**export, "attestation_signature": None})
    retired = _write(
        d / "retired.json",
        {**keys, "keys": [{**keys["keys"][0], "status": "retired"}, keys["keys"][1]]},
    )
    revoked = _write(
        d / "revoked.json",
        {**keys, "keys": [{**keys["keys"][0], "status": "revoked"}, keys["keys"][1]]},
    )
    pem = RX_VECTORS / "public-key.pem"
    base = ["regulatory-export", "verify", str(export_path)]
    by_file = ["--public-key-file", str(pem)]
    by_doc = ["--public-keys-json", str(keys_path)]
    return [
        ([*base, *by_file], L),
        ([*base, *by_file, *pin], V),
        ([*base, *by_doc], L),
        ([*base, *by_doc, *pin], V),
        ([*base, *by_doc, "--expect-fingerprint", WRONG_PIN], F),
        ([*base, "--public-keys-json", str(retired), *pin], L),
        ([*base, "--public-keys-json", str(revoked), *pin], F),
        (["regulatory-export", "verify", str(changed), *by_doc, *pin], F),
        (["regulatory-export", "verify", str(added), *by_doc, *pin], F),
        (["regulatory-export", "verify", str(unattested), *by_doc, *pin], F),
        ([*base, *by_file, *by_doc], E),
        (base, E),
    ]  # fmt: skip


EP_VECTORS = VECTORS / "evidence-package"


def _package(world: World) -> list[Expect]:
    d = world.dir("package")
    expected = json.loads((EP_VECTORS / "expected.json").read_text())
    key = ["--public-key", str(EP_VECTORS / "keys" / "test-signing-key.pub.pem"),
           "--key-id", expected["key_id"]]  # fmt: skip
    wrong = ["--public-key", str(EP_VECTORS / "keys" / "wrong-key.pub.pem"),
             "--key-id", expected["key_id"]]  # fmt: skip
    pin = ["--expect-fingerprint", expected["key_fingerprint_sha256"]]
    good = str(EP_VECTORS / "valid" / "two-gaps.zip")
    base = ["package", "verify"]
    not_zip = d / "not-a-zip.zip"
    not_zip.write_bytes(b"not a zip")
    tampered = sorted((EP_VECTORS / "tampered").glob("*.zip"))
    return [
        ([*base, good, *key], L),
        ([*base, good, *key, *pin], V),
        ([*base, good, *key, "--expect-fingerprint", WRONG_PIN], F),
        ([*base, good, *wrong], F),
        *[([*base, str(path), *key, *pin], F) for path in tampered],
        ([*base, str(not_zip), *key, *pin], F),
        ([*base, str(d / "missing.zip"), *key], E),
        ([*base, good], E),
        (["bundle", "verify", good], E),
    ]


def _witnesses(world: World) -> tuple[list[Expect], list[Expect]]:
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

    def pin(path: Path) -> list[str]:
        return ["--expect-registry-sha256", hashlib.sha256(path.read_bytes()).hexdigest()]

    active, revoked = registry("reg.json", False), registry("reg-revoked.json", True)
    stmts = world.dir("witness/st")
    for i, st in enumerate(statements):
        _write(stmts / f"s{i}.json", st)
    one = _write(d / "one.json", statements[0])
    changed = _write(d / "changed.json", {**statements[0], "anchor_index": 9})
    added = _write(d / "added-field.json", {**statements[0], "note": "added"})
    reg = ["--registry", str(active)]
    single = [
        (["witness", "verify", str(one), *reg], L),
        (["witness", "verify", str(one), *reg, *pin(active)], V),
        (["witness", "verify", str(one), *reg, "--expect-registry-sha256", WRONG_PIN], F),
        (["witness", "verify", str(one), "--registry", str(revoked), *pin(revoked)], F),
        (["witness", "verify", str(changed), *reg, *pin(active)], F),
        (["witness", "verify", str(added), *reg, *pin(active)], F),
        (["witness", "verify", str(one)], L),
        (["witness", "verify", str(one), *reg, "--dangerously-skip-signature"], SKIPPED),
        (["witness", "verify", str(one), "--expect-registry-sha256", WRONG_PIN], E),
    ]
    network = []
    # Quorum 3 of 3 with one revoked witness fails; 2 of 3 passes with a limitation.
    for reg_path, at_three, at_two in ((active, V, V), (revoked, F, L)):
        base = ["witness", "verify-network", "--statements-dir", str(stmts),
                "--registry", str(reg_path)]  # fmt: skip
        for quorum, pinned in (("3", at_three), ("2", at_two), ("4", F)):
            unpinned = L if pinned == V else pinned
            network.append(([*base, "--min-witnesses", quorum], unpinned))
            network.append(([*base, "--min-witnesses", quorum, *pin(reg_path)], pinned))
        # Without signatures the registry still marks the revoked witness.
        skipped = SKIPPED if at_three == V else (F, E)
        network.append(([*base, "--min-witnesses", "3", "--dangerously-skip-signature"], skipped))
        network.append(([*base, "--expect-registry-sha256", WRONG_PIN], F))
    return single, network


def _bundle(world: World) -> list[Expect]:
    d = world.dir("bundle")
    good = d / "good.zip"
    good.write_bytes(build(honest_members()))
    members = honest_members()
    members[2].content = b"changed\n"
    bad = d / "bad.zip"
    bad.write_bytes(build(members))
    existing = world.dir("bundle/existing")
    can = extract_module._USE_DIR_FD
    (existing / "x").write_text("x")
    return [
        (["bundle", "verify", str(good)], L),
        (["bundle", "verify", str(good), "--allow-unauthenticated"], L),
        (["bundle", "verify", str(bad)], F),
        (["bundle", "verify", str(d / "missing.zip")], E),
        # Where extraction is refused (Windows), --extract-to is a usage error.
        (["bundle", "verify", str(good), "--extract-to", str(d / "out-new")], L if can else E),
        (["bundle", "verify", str(good), "--allow-unauthenticated", "--extract-to",
          str(existing)], E),
        (["bundle", "verify", str(bad), "--extract-to", str(d / "out-bad")], F if can else E),
    ]  # fmt: skip


def _structural(world: World) -> list[Expect]:
    d = world.dir("structural")
    manifest = VECTORS / "manifest" / "proof-manifest-1.0.0.json"
    expected = (VECTORS / "manifest" / "proof-manifest-1.0.0.sha256.txt").read_text().split()[0]
    stp_cert = (
        VECTORS / "stp-certification" / "compatible" / "stp-certification-attestation-1.0.0.json"
    )  # noqa: E501
    tampered_stp = _write(d / "stp-cert.json", {**json.loads(stp_cert.read_text()), "tier": "x"})
    anchor = VECTORS / "anchor" / "anchor-payload-1.0.0.json"
    receipt = VECTORS / "anchor-receipts" / "anchor-receipt-1.0.0.json"
    stp_message = _stp_message(d / "m")
    return [
        (["manifest", "verify", str(manifest)], L),
        (["manifest", "verify", str(manifest), "--allow-unauthenticated"], L),
        (["manifest", "verify", str(manifest), "--expected-hash", expected], V),
        (["manifest", "verify", str(manifest), "--expected-hash", "0" * 64], F),
        (["anchor", "verify", str(anchor)], L),
        (["receipt", "verify", str(receipt)], L),
        (["certify", "check", "--tier", "enterprise", "--bundle", str(_rcp_bundle(d / "rcp"))], L),
        (["certify", "check", "--tier", "enterprise", "--bundle", str(_rcp_bundle(d / "rcp2")),
          "--allow-unverified-requirements"], L),
        (["certify", "check", "--tier", "enterprise", "--bundle", str(world.dir("structural/no"))],
         F),
        (["stp", "certify", "check", "--tier", "compatible", "--bundle",
          str(_stp_bundle(d / "s"))], L),
        (["stp", "certify", "verify", str(stp_cert)], L),
        (["stp", "certify", "verify", str(tampered_stp)], F),
        (["stp", "verify", str(stp_message)], L),
        (["vectors", "verify"], V),
        (["anchor", "vectors", "verify"], V),
        (["receipt", "vectors", "verify"], V),
        (["certify", "vectors", "verify"], V),
        (["stp", "vectors", "verify"], NV),
        (["stp", "certify", "vectors", "verify"], V),
    ]  # fmt: skip


def _receipt_cases(world: World) -> list[tuple[list[str], str, Path]]:
    """Commands that write a receipt, with --emit-receipt."""
    receipt = world.root / "receipt.json"
    single, chained = _registry(world)
    _, network = _witnesses(world)
    cases = []
    for argv, expected in [*single, *chained, *network, *_mirror_latest(world),
                           *_mirror_anchors(world)]:  # fmt: skip
        cases.append(([*argv, "--emit-receipt", str(receipt)], expected, receipt))
    return cases


GROUPS: dict[str, Callable[[World], list[Expect]]] = {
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
    "regulatory-export verify": _regulatory_export,
    "package verify": _package,
    "witness verify": lambda w: _witnesses(w)[0],
    "witness verify-network": lambda w: _witnesses(w)[1],
    "bundle verify": _bundle,
    "structural and vector commands": _structural,
}


@pytest.mark.parametrize("group", sorted(GROUPS))
def test_every_case_prints_one_document_with_the_expected_outcome(group, tmp_path, capsys):
    world = World(tmp_path)
    failures = []
    runs = 0
    for argv, expected in GROUPS[group](world):
        for ci in (False, True):
            problem = _run_and_check([*(["--ci"] if ci else []), *argv], capsys, expected=expected)
            runs += 1
            if problem:
                failures.append(problem)
    assert runs >= 4
    assert not failures, "\n".join(failures)


def test_receipts_and_json_agree(tmp_path, capsys):
    world = World(tmp_path)
    failures = []
    for argv, expected, receipt in _receipt_cases(world):
        for ci in (False, True):
            problem = _run_and_check(
                [*(["--ci"] if ci else []), *argv], capsys, receipt, expected=expected
            )
            if problem:
                failures.append(problem)
    assert not failures, "\n".join(failures)


# Commands that need a subcommand, and spellings of --format that are refused.
INCOMPLETE = [[], ["vectors"], ["manifest"], ["bundle"], ["anchor"], ["anchor", "vectors"],
              ["receipt"], ["receipt", "vectors"], ["certify"], ["certify", "vectors"],
              ["read"], ["mirror"], ["witness"], ["registry"], ["stp"], ["stp", "vectors"],
              ["stp", "certify"], ["stp", "certify", "vectors"], ["agent-identity"],
              ["regulatory-export"], ["package"]]  # fmt: skip


@pytest.mark.parametrize("words", INCOMPLETE, ids=lambda w: " ".join(w) or "no command")
def test_an_incomplete_command_prints_one_error_document(words, capsys):
    problem = _run_and_check(words, capsys, expected=E)
    assert problem is None, problem


@pytest.mark.parametrize(
    "argv",
    [["--fo", "json", "bundle", "verify"], ["--form=json", "bundle", "verify", "x.zip"],
     ["--forma", "json"], ["--format", "json", "bundle", "verify", "x.zip", "--allow-unauth"],
     ["--format=json", "bundle", "verify", "x.zip", "--extract"]],
    ids=["fo", "form=", "forma", "subcommand option", "ambiguous option"],
)  # fmt: skip
def test_abbreviated_options_are_refused_as_one_error_document(argv, capsys):
    with pytest.raises(SystemExit) as exc:
        main(argv)
    captured = capsys.readouterr()
    docs, stray = _documents(captured.out)
    assert exc.value.code == 3
    assert len(docs) == 1 and not stray.strip(), captured.out
    assert docs[0]["verdict"] == "ERROR"
    assert docs[0]["error"]["code"] == "USAGE_ERROR"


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


def test_a_revoked_key_never_shows_valid_true(tmp_path, capsys):
    world = World(tmp_path)
    _verify(world)
    d = world.root / "verify"
    argv = ["--format", "json", "--revocation-list", str(world.revocation_list("revoked")),
            "verify", "--artifact", str(d / "a.json"), "--signature", str(d / "a.sig"),
            "--public-key", str(world.pem)]  # fmt: skip
    with pytest.raises(SystemExit) as exc:
        main(argv)
    doc = json.loads(capsys.readouterr().out)
    assert exc.value.code == 2
    assert (doc["verdict"], doc["valid"], doc["signature_valid"]) == ("FAILED", False, True)
    assert doc["trust"]["key_status"] == "revoked"
