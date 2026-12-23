#!/usr/bin/env python3
"""Build the evidence package vectors in specora_verify/vectors/evidence-package/.

Everything in them is synthetic: the organization, agent, provider, model,
requests and ledger entries are made up here. They are signed with TEST keys
whose seeds are published below on purpose. Anyone can sign with those keys,
so they must never be trusted for anything else and never pinned for a real
package.

The script follows docs/evidence-package-v1.md and does not import the
checker, so the vectors also test the checker against a second reading of the
format. Output is deterministic; ``--check`` fails when a committed file
differs from what the script builds.

    python tools/build_evidence_package_vectors.py
    python tools/build_evidence_package_vectors.py --check
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import sys
import zipfile
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid5

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

OUT = Path(__file__).resolve().parents[1] / "specora_verify" / "vectors" / "evidence-package"

# TEST keys, for these vectors only. The seeds are public on purpose.
TEST_KEY_ID = "evidence-package-vector-test-key"
TEST_KEY_SEED = hashlib.sha256(b"specora-verify evidence package vectors: TEST key").digest()
WRONG_KEY_ID = "evidence-package-vector-wrong-key"
WRONG_KEY_SEED = hashlib.sha256(b"specora-verify evidence package vectors: WRONG key").digest()

MANIFEST = "manifest.json"
PROXY = "records/proxy_attempts.jsonl"
SELF = "records/self_reported.jsonl"
LIMITATIONS = "limitations.json"
SIGNATURE = "signature.json"
OUTCOMES = ("sealed", "denied", "provider_error", "seal_failed", "abandoned")

_NAMESPACE = UUID("0d1f7c52-6b1e-4f0a-9a53-5c2b8e7d4a10")
AGENT = "example-agent"
PROVIDER = "example-provider"
MODEL = "example-model"
HASH_SCHEME = "example-request-hash-v1"
STALE_SECONDS = 900
SIGNED_AT = "2026-01-15T12:00:00Z"


def canonical(value: Any) -> bytes:
    """Section 3 of the format, for the values used here (no U+007F)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ident(name: str) -> str:
    return str(uuid5(_NAMESPACE, name))


def stamp(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def seconds(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


ORG_ID = ident("organization")


class Ledger:
    """A synthetic hash-chained ledger, by the formulas of section 7.4."""

    def __init__(self) -> None:
        self.position = 0
        self.previous: str | None = None

    def entry(self, execution_id: str, at: datetime) -> dict[str, Any]:
        self.position += 1
        artifact = sha256(f"synthetic payload of {execution_id}".encode())
        chain = {
            "artifact_sha256": artifact,
            "artifact_type": "llm_execution",
            "governance_domain": "example_domain",
            "ledger_position": self.position,
            "previous_evidence_hash": self.previous or "GENESIS",
            "timestamp_iso": seconds(at),
        }
        body = {
            "evidence_id": ident(f"evidence {execution_id}"),
            "org_id": ORG_ID,
            "ledger_position": self.position,
            "artifact_type": "llm_execution",
            "governance_domain": "example_domain",
            "source_artifact_id": execution_id,
            "artifact_reference": {"artifact_id": execution_id, "artifact_sha256": artifact},
            "artifact_sha256": artifact,
            "previous_evidence_hash": self.previous,
            "chain_hash": sha256(canonical(chain)),
        }
        sealed = {k: v for k, v in body.items() if v is not None}
        sealed["recorded_at"] = seconds(at)
        self.previous = str(body["chain_hash"])
        return {
            **body,
            "chain_timestamp": seconds(at),
            "recorded_at": stamp(at),
            "sealed_sha256": sha256(canonical(sealed)),
        }


def actor() -> dict[str, Any]:
    return {
        "org_id": ORG_ID,
        "auth_method": "api_key",
        "agent_name": AGENT,
        "agent_name_source": "caller_declared",
    }


def execution(execution_id: str, at: datetime, origin: str, tokens: int) -> dict[str, Any]:
    return {
        "execution_id": execution_id,
        "origin": origin,
        "provider": PROVIDER,
        "model": MODEL,
        "input_tokens": tokens,
        "output_tokens": tokens + 2,
        "reasoning_tokens": 0,
        "success": True,
        "created_at": stamp(at),
    }


def attempt(
    ledger: Ledger, seq: int, at: datetime, outcome: str, reason: str | None = None
) -> dict[str, Any]:
    abandoned = outcome == "abandoned"
    decision = ident(f"decision {seq}")
    ran = None
    entry = None
    if outcome in ("sealed", "seal_failed"):
        execution_id = ident(f"execution {seq}")
        ran = execution(execution_id, at + timedelta(seconds=1), "proxy_observed", 5 + seq)
        if outcome == "sealed":
            entry = ledger.entry(execution_id, at + timedelta(seconds=1, microseconds=250000))
    return {
        "record_kind": "proxy_attempt",
        "position": 0,
        "record_id": ident(f"attempt {seq}"),
        "seq": seq,
        "attempted_at": stamp(at),
        "path": "example_chat",
        "provider": PROVIDER,
        "model": MODEL,
        "agent_name": AGENT,
        "actor": actor(),
        "decision_id": decision,
        "request_hash": sha256(f"synthetic request {seq}".encode()),
        "request_hash_scheme": HASH_SCHEME,
        "outcome": outcome,
        "outcome_recorded": not abandoned,
        "outcome_reason": "abandoned" if abandoned else reason,
        "outcome_at": None if abandoned else stamp(at + timedelta(seconds=2)),
        "authorization": None
        if abandoned
        else {
            "decision_id": decision,
            "outcome": "deny" if outcome == "denied" else "allow",
            "checks": [
                {"name": "example_check", "result": "denied" if outcome == "denied" else "passed"}
            ],
        },
        "execution": ran,
        "ledger_entry": entry,
    }


def self_reported(ledger: Ledger, n: int, at: datetime, sealed: bool) -> dict[str, Any]:
    execution_id = ident(f"self-reported {n}")
    return {
        "record_kind": "self_reported_execution",
        "position": 0,
        "record_id": execution_id,
        "execution": execution(execution_id, at, "self_reported", 20 + n),
        "actor": actor(),
        "authorization": {"status": "not_authorized_by_issuer"},
        "field_sources": {"input_tokens": "caller_reported", "output_tokens": "caller_reported"},
        "ledger_entry": ledger.entry(execution_id, at) if sealed else None,
    }


def limitations(*more: dict[str, Any]) -> dict[str, Any]:
    items: list[dict[str, Any]] = [
        {
            "code": "population_is_requests_received_by_proxy",
            "text": "Only requests the issuer's proxy received for this scope and period are here. "
            "Calls the agent made by any other route are not.",
        },
        {
            "code": "paths_without_attempt_records",
            "paths": ["example_streaming"],
            "text": "Requests on the listed proxy paths write no attempt record and are not here.",
        },
        {
            "code": "agent_name_caller_declared",
            "text": "The agent name is declared by the caller and was not confirmed.",
        },
        {
            "code": "request_hash_scheme",
            "scheme": HASH_SCHEME,
            "keyed": False,
            "text": "Request hashes are unkeyed, so anyone who can guess a short request can "
            "confirm the guess.",
        },
        {
            "code": "abandoned_gap_rule",
            "abandoned_after_seconds": STALE_SECONDS,
            "text": "An attempt with no recorded outcome after this many seconds is a gap. Whether "
            "the request reached the provider is unknown.",
        },
        {
            "code": "sealed_payload_not_included",
            "text": "Sealed payloads are not in the package. Their hashes can be compared but not "
            "recomputed.",
        },
        {
            "code": "sequence_window_rows_out_of_scope_not_listed",
            "text": "Attempts in the numbering window that belong to other agents or providers are "
            "counted, not listed.",
        },
        {
            "code": "self_reported_not_observed",
            "text": "Self-reported executions were reported by the caller. The issuer did not see "
            "those calls.",
        },
        {
            "code": "executions_without_context_not_matched",
            "text": "Older execution records that carry no agent name cannot be matched to this "
            "scope and are not counted.",
        },
        {
            "code": "no_control_assessment",
            "text": "This package does not state that any control works or that any output was "
            "correct.",
        },
    ]
    return {"schema": "specora.evidence-package-limitations/v1", "items": [*items, *more]}


# Defined after the first packages were published, which stay as they are.
POLICY_CHECK_LIMITATION = {
    "code": "policy_check_error_did_not_stop_request",
    "text": "A record with the outcome `abandoned` carries no checks, so it does not show whether "
    "the request was compared with the organization's governance policies. Any other "
    "record without the check `governance_policy_record` was not compared with them. That "
    "check never stops a request. If its result is `error`, it failed or took too long, "
    "and whether the request met the policies is not known. If its result is "
    "`violation_recorded` with `event_write` set to `not_confirmed`, the violation was "
    "found, but the separate policy event may be missing.",
}


def jsonl(records: list[dict[str, Any]]) -> bytes:
    return b"".join(canonical(r) + b"\n" for r in records)


def private_key(seed: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(seed)


def sign(
    files: dict[str, bytes], name: str, supersedes: str | None = None, reason: str | None = None
) -> dict[str, bytes]:
    envelope: dict[str, Any] = {
        "schema": "specora.evidence-package-signature/v1",
        "package_id": ident(f"package {name}"),
        "org_id": ORG_ID,
        "manifest_sha256": sha256(files[MANIFEST]),
        "supersedes_package_id": supersedes,
        "supersede_reason": reason,
        "key_id": TEST_KEY_ID,
        "algorithm": "ed25519",
        "signed_at": SIGNED_AT,
    }
    signature = private_key(TEST_KEY_SEED).sign(canonical(envelope))
    envelope["signature"] = base64.b64encode(signature).decode("ascii")
    return {**files, SIGNATURE: canonical(envelope)}


def package(
    name: str,
    start: datetime,
    proxy: list[dict[str, Any]],
    reported: list[dict[str, Any]],
    window: tuple[int, int] | None,
    supersedes: str | None = None,
    reason: str | None = None,
    edit: Callable[[dict[str, Any]], None] | None = None,
    more_limitations: tuple[dict[str, Any], ...] = (),
) -> dict[str, bytes]:
    """The five files of a signed package. ``edit`` changes the manifest before signing."""
    for records in (proxy, reported):
        for i, record in enumerate(records, start=1):
            record["position"] = i
    outcomes = Counter(r["outcome"] for r in proxy)
    size = window[1] - window[0] + 1 if window else 0

    def reasons(*wanted: str) -> dict[str, int]:
        return dict(Counter(r["outcome_reason"] for r in proxy if r["outcome"] in wanted))

    files = {
        LIMITATIONS: canonical(limitations(*more_limitations)),
        PROXY: jsonl(proxy),
        SELF: jsonl(reported),
    }
    manifest: dict[str, Any] = {
        "schema": "specora.evidence-package/v1",
        "scope": {
            "org_id": ORG_ID,
            "agent_name": AGENT,
            "agent_name_source": "caller_declared",
            "provider": PROVIDER,
            "period_start": stamp(start),
            "period_end": stamp(start + timedelta(hours=1)),
            "period_rule": "start_inclusive_end_exclusive_utc",
        },
        "population": {
            "kind": "requests_received_by_specora_proxy",
            "statement": "requests_received" if proxy else "zero_requests_received",
            "proxy_attempt_count": len(proxy),
            "self_reported_count": len(reported),
        },
        "counts": {
            "proxy_attempts": {
                "total": len(proxy),
                **{o: outcomes[o] for o in OUTCOMES},
                "gaps": outcomes["seal_failed"] + outcomes["abandoned"],
                "denied_by_reason": reasons("denied"),
                "provider_error_by_reason": reasons("provider_error"),
                "gaps_by_reason": reasons("seal_failed", "abandoned"),
            },
            "self_reported": len(reported),
        },
        "executions_by_origin": {
            "proxy_observed_with_attempt_record": sum(1 for r in proxy if r["execution"]),
            "self_reported": len(reported),
            "proxy_observed_without_attempt_record": 0,
            "provider_log": 0,
        },
        "balance": {
            "rule": "total == sealed + denied + provider_error + seal_failed + abandoned",
            "in_flight": 0,
            "balanced": True,
        },
        "sequence": {
            "scheme": "per_org_gapless_v1",
            "org_window_first": window[0] if window else None,
            "org_window_last": window[1] if window else None,
            "org_window_size": size,
            "in_scope_rows": len(proxy),
            "out_of_scope_rows": size - len(proxy),
            "org_sequence_complete": True,
        },
        "request_hash_schemes": sorted({r["request_hash_scheme"] for r in proxy}),
        "gap_rule": {
            "abandoned_after_seconds": STALE_SECONDS,
            "rule": "no outcome recorded within this many seconds of the attempt",
        },
        "signing": {"key_id": TEST_KEY_ID, "algorithm": "ed25519"},
        "files": {n: {"bytes": len(d), "sha256": sha256(d)} for n, d in files.items()},
        "records": {
            key: [
                {
                    "position": r["position"],
                    "record_id": r["record_id"],
                    "sha256": sha256(canonical(r)),
                }
                for r in records
            ]
            for key, records in (("proxy_attempts", proxy), ("self_reported", reported))
        },
        "control_trace": None,
    }
    if edit is not None:
        edit(manifest)
    return sign({MANIFEST: canonical(manifest), **files}, name, supersedes, reason)


def normal() -> dict[str, bytes]:
    start = datetime(2026, 1, 12, 9, tzinfo=UTC)
    ledger = Ledger()
    proxy = [
        attempt(ledger, seq, start + timedelta(minutes=5 * seq), "sealed") for seq in (1, 2, 3)
    ]
    reported = [self_reported(ledger, 1, start + timedelta(minutes=30), sealed=True)]
    return package("normal", start, proxy, reported, (1, 3))


def two_gaps(
    name: str = "two-gaps",
    drop: str | None = None,
    edit: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, bytes]:
    """Every outcome, two of them gaps, and a correction naming a predecessor.

    Attempt 105 belongs to another agent, so it is counted and not listed.
    ``drop`` leaves out the records with one outcome, as a dishonest issuer might.
    """
    start = datetime(2026, 1, 13, 9, tzinfo=UTC)
    ledger = Ledger()
    plan: list[tuple[int, str, str | None]] = [
        (101, "sealed", None),
        (102, "denied", "example_check"),
        (103, "sealed", None),
        (104, "seal_failed", "seal_not_recorded"),
        (106, "provider_error", "provider_rejected"),
        (107, "abandoned", None),
        (108, "sealed", None),
    ]
    proxy = [
        attempt(ledger, seq, start + timedelta(minutes=3 * (seq - 100)), outcome, reason)
        for seq, outcome, reason in plan
    ]
    reported = [
        self_reported(ledger, 2, start + timedelta(minutes=40), sealed=True),
        self_reported(ledger, 3, start + timedelta(minutes=45), sealed=False),
    ]
    return package(
        name,
        start,
        [r for r in proxy if r["outcome"] != drop],
        reported,
        (101, 108),
        supersedes=ident("package replaced by two-gaps"),
        reason="Replaces a package built before the last outcome of the period was recorded.",
        edit=edit,
    )


def zero() -> dict[str, bytes]:
    return package("zero", datetime(2026, 1, 14, 9, tzinfo=UTC), [], [], None)


def policy_check() -> dict[str, bytes]:
    """The three cases the policy check limitation describes, each on a sealed request."""
    start = datetime(2026, 1, 15, 9, tzinfo=UTC)
    ledger = Ledger()
    results: list[dict[str, Any] | None] = [
        None,
        {"result": "error", "mode": "record_only", "reason": "evaluation_failed"},
        {"result": "violation_recorded", "mode": "record_only", "event_write": "not_confirmed"},
    ]
    proxy = []
    for seq, result in enumerate(results, start=201):
        record = attempt(ledger, seq, start + timedelta(minutes=5 * (seq - 200)), "sealed")
        if result is not None:
            record["authorization"]["checks"].append({"name": "governance_policy_record", **result})
        proxy.append(record)
    return package(
        "policy-check", start, proxy, [], (201, 203), more_limitations=(POLICY_CHECK_LIMITATION,)
    )


def _replace_once(data: bytes, old: bytes, new: bytes) -> bytes:
    if data.count(old) != 1:
        raise SystemExit(f"expected exactly one {old!r}")
    return data.replace(old, new)


def tampered() -> dict[str, dict[str, bytes]]:
    good = two_gaps()
    lines = good[PROXY].splitlines(keepends=True)

    counts = json.loads(good[MANIFEST])
    counts["counts"]["proxy_attempts"]["denied"] = 0
    counted = canonical(counts)
    envelope = json.loads(good[SIGNATURE])
    envelope["manifest_sha256"] = sha256(counted)

    def one_gap_fewer(manifest: dict[str, Any]) -> None:
        manifest["counts"]["proxy_attempts"]["gaps"] = 1

    def old_sequence(manifest: dict[str, Any]) -> None:
        manifest["sequence"]["in_scope_rows"] = 7
        manifest["sequence"]["out_of_scope_rows"] = 1

    return {
        "altered-record": {
            **good,
            PROXY: _replace_once(good[PROXY], b'"input_tokens":106', b'"input_tokens":206'),
        },
        "removed-record": {**good, PROXY: b"".join(lines[:3] + lines[4:])},
        "added-record": {**good, PROXY: good[PROXY] + lines[-1]},
        "reordered-records": {
            **good,
            PROXY: b"".join([lines[1], lines[0], *lines[2:]]),
        },
        "altered-counts": {**good, MANIFEST: counted, SIGNATURE: canonical(envelope)},
        "altered-manifest": {
            **good,
            MANIFEST: _replace_once(good[MANIFEST], b'"provider_log":0', b'"provider_log":1'),
        },
        "missing-signature": {k: v for k, v in good.items() if k != SIGNATURE},
        "control-trace-present": {**good, "control_trace.json": b"{}"},
        "resigned-false-count": two_gaps("resigned-false-count", edit=one_gap_fewer),
        "resigned-hidden-gap": two_gaps("resigned-hidden-gap", drop="abandoned", edit=old_sequence),
    }


# Where each tampered package fails: step, code, and what was changed.
TAMPERED: dict[str, tuple[int, str, str]] = {
    "altered-record": (7, "file_hash_mismatch", "one digit of a token count changed"),
    "removed-record": (7, "file_length_mismatch", "one proxy attempt record deleted"),
    "added-record": (7, "file_length_mismatch", "one proxy attempt record added"),
    "reordered-records": (7, "file_hash_mismatch", "two proxy attempt records swapped"),
    "altered-counts": (
        4,
        "signature_invalid",
        "a count changed in the manifest and the manifest hash updated, without signing again",
    ),
    "altered-manifest": (5, "manifest_hash_mismatch", "one value in the manifest changed"),
    "missing-signature": (1, "missing_entry", "signature.json removed"),
    "control-trace-present": (1, "reserved_entry", "an extra control_trace.json"),
    "resigned-false-count": (
        11,
        "count_mismatch",
        "signed with the test key, but the manifest states one gap and the records show two",
    ),
    "resigned-hidden-gap": (
        12,
        "sequence_mismatch",
        "signed with the test key, with the abandoned record left out and the counts changed "
        "to match, but not the attempt numbering",
    ),
}


def archive(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            zf.writestr(info, files[name])
    return buffer.getvalue()


def public_key(seed: bytes) -> tuple[bytes, str]:
    key = private_key(seed).public_key()
    pem = key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    return pem, sha256(key.public_bytes(Encoding.Raw, PublicFormat.Raw))


def expected(valid: dict[str, dict[str, bytes]], fingerprint: str, wrong: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "note": "Synthetic data. The keys are TEST keys with published seeds; never trust them.",
        "key_id": TEST_KEY_ID,
        "key_fingerprint_sha256": fingerprint,
        "wrong_key_id": WRONG_KEY_ID,
        "wrong_key_fingerprint_sha256": wrong,
        "valid": {},
        "tampered": {},
    }
    for name, files in valid.items():
        manifest = json.loads(files[MANIFEST])
        out["valid"][name] = {
            "proxy_attempts": manifest["counts"]["proxy_attempts"],
            "self_reported": manifest["counts"]["self_reported"],
            "population_statement": manifest["population"]["statement"],
            "supersedes_package_id": json.loads(files[SIGNATURE])["supersedes_package_id"],
        }
    for name, (step, code, change) in TAMPERED.items():
        out["tampered"][name] = {"step": step, "code": code, "change": change}
    return out


def build() -> dict[str, bytes]:
    valid = {
        "normal": normal(),
        "policy-check": policy_check(),
        "two-gaps": two_gaps(),
        "zero": zero(),
    }
    pem, fingerprint = public_key(TEST_KEY_SEED)
    wrong_pem, wrong = public_key(WRONG_KEY_SEED)
    changed = tampered()
    if set(changed) != set(TAMPERED):
        raise SystemExit("TAMPERED does not list the packages tampered() builds")
    return {
        "keys/test-signing-key.pub.pem": pem,
        "keys/wrong-key.pub.pem": wrong_pem,
        "expected.json": (
            json.dumps(expected(valid, fingerprint, wrong), indent=2) + "\n"
        ).encode(),
        **{f"valid/{n}.zip": archive(f) for n, f in valid.items()},
        **{f"tampered/{n}.zip": archive(f) for n, f in changed.items()},
    }


def committed_bytes(path: Path) -> bytes:
    """A vector file's bytes; a text file may have CRLF in a Windows checkout."""
    data = path.read_bytes()
    return data if path.suffix == ".zip" else data.replace(b"\r\n", b"\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the evidence package vectors.")
    parser.add_argument("--check", action="store_true", help="compare, write nothing")
    args = parser.parse_args()
    differs = []
    for name, data in build().items():
        path = OUT / name
        if args.check:
            if not path.is_file() or committed_bytes(path) != data:
                differs.append(name)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    if differs:
        print("differs from the committed vectors: " + ", ".join(differs), file=sys.stderr)
        return 1
    print("vectors match" if args.check else f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
