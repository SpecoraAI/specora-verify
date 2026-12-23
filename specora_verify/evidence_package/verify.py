"""The check of an evidence package, format version 1, step by step.

Every step either passes or raises ``PackageCheckError`` naming the step, and
the first failure ends the check. Step and section numbers are those of
``docs/evidence-package-v1.md`` (section 9 is the procedure). Only the package
and the public key the caller passes in are read; nothing is sent anywhere.

``VERIFIED`` means the package is intact and was signed with the given key.
It does not mean that every request was captured or that any control works;
``report.NOT_PROVEN`` lists the limits, and every report shows them together
with the limitations the package itself states.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from specora_verify.verdict import FAILED, VERIFIED

from .archive import (
    DEFAULT_MAX_UNCOMPRESSED_BYTES,
    FILE_LIMITATIONS,
    FILE_MANIFEST,
    FILE_PROXY_ATTEMPTS,
    FILE_SELF_REPORTED,
    FILE_SIGNATURE,
    PACKAGE_SCHEMA,
    read_entries,
)
from .canonical import canonical_bytes, same_value
from .checks import (
    _canonical,
    _is_count,
    _is_hash,
    _is_identifier,
    _is_int,
    _is_nonempty_str,
    _is_seconds_timestamp,
    _is_timestamp,
    _object,
    _require,
    _sha256,
)
from .errors import PackageCheckError
from .text import quoted

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SIGNATURE_SCHEMA = "specora.evidence-package-signature/v1"
LIMITATIONS_SCHEMA = "specora.evidence-package-limitations/v1"
ALGORITHM = "ed25519"

SIGNATURE_KEYS = frozenset(
    {
        "schema",
        "package_id",
        "org_id",
        "manifest_sha256",
        "supersedes_package_id",
        "supersede_reason",
        "key_id",
        "algorithm",
        "signed_at",
        "signature",
    }
)
MANIFEST_KEYS = frozenset(
    {
        "schema",
        "scope",
        "population",
        "counts",
        "executions_by_origin",
        "balance",
        "sequence",
        "request_hash_schemes",
        "gap_rule",
        "signing",
        "files",
        "records",
        "control_trace",
    }
)
SCOPE_KEYS = frozenset(
    {
        "org_id",
        "agent_name",
        "agent_name_source",
        "provider",
        "period_start",
        "period_end",
        "period_rule",
    }
)
POPULATION_KEYS = frozenset({"kind", "statement", "proxy_attempt_count", "self_reported_count"})
OUTCOMES = ("sealed", "denied", "provider_error", "seal_failed", "abandoned")
GAP_OUTCOMES = ("seal_failed", "abandoned")
PROXY_COUNT_KEYS = frozenset(
    {
        "total",
        *OUTCOMES,
        "gaps",
        "denied_by_reason",
        "provider_error_by_reason",
        "gaps_by_reason",
    }
)
ORIGIN_KEYS = frozenset(
    {
        "proxy_observed_with_attempt_record",
        "self_reported",
        "proxy_observed_without_attempt_record",
        "provider_log",
    }
)
BALANCE_RULE = "total == sealed + denied + provider_error + seal_failed + abandoned"
SEQUENCE_KEYS = frozenset(
    {
        "scheme",
        "org_window_first",
        "org_window_last",
        "org_window_size",
        "in_scope_rows",
        "out_of_scope_rows",
        "org_sequence_complete",
    }
)
LISTED_FILES = frozenset({FILE_LIMITATIONS, FILE_PROXY_ATTEMPTS, FILE_SELF_REPORTED})
RECORD_FILES = (("proxy_attempts", FILE_PROXY_ATTEMPTS), ("self_reported", FILE_SELF_REPORTED))
INDEX_KEYS = frozenset({"position", "record_id", "sha256"})
PROXY_RECORD_KEYS = frozenset(
    {
        "record_kind",
        "position",
        "record_id",
        "seq",
        "attempted_at",
        "path",
        "provider",
        "model",
        "agent_name",
        "actor",
        "decision_id",
        "request_hash",
        "request_hash_scheme",
        "outcome",
        "outcome_recorded",
        "outcome_reason",
        "outcome_at",
        "authorization",
        "execution",
        "ledger_entry",
    }
)
SELF_RECORD_KEYS = frozenset(
    {
        "record_kind",
        "position",
        "record_id",
        "execution",
        "actor",
        "authorization",
        "field_sources",
        "ledger_entry",
    }
)
EXECUTION_KEYS = frozenset(
    {
        "execution_id",
        "origin",
        "provider",
        "model",
        "input_tokens",
        "output_tokens",
        "reasoning_tokens",
        "success",
        "created_at",
    }
)
EXECUTION_ORIGINS = frozenset({"proxy_observed", "self_reported", "provider_log"})
LEDGER_KEYS = frozenset(
    {
        "evidence_id",
        "org_id",
        "ledger_position",
        "artifact_type",
        "governance_domain",
        "source_artifact_id",
        "artifact_reference",
        "artifact_sha256",
        "previous_evidence_hash",
        "chain_hash",
        "chain_timestamp",
        "recorded_at",
        "sealed_sha256",
    }
)
SEAL_KEYS = (
    "artifact_reference",
    "artifact_sha256",
    "artifact_type",
    "chain_hash",
    "evidence_id",
    "governance_domain",
    "ledger_position",
    "org_id",
    "previous_evidence_hash",
    "recorded_at",
    "source_artifact_id",
)
LIMITATION_CODES_V1 = frozenset(
    {
        "population_is_requests_received_by_proxy",
        "paths_without_attempt_records",
        "agent_name_caller_declared",
        "request_hash_scheme",
        "abandoned_gap_rule",
        "sealed_payload_not_included",
        "sequence_window_rows_out_of_scope_not_listed",
        "self_reported_not_observed",
        "executions_without_context_not_matched",
        "no_control_assessment",
        "policy_check_error_did_not_stop_request",
    }
)

# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------


@dataclass
class VerifiedPackage:
    """What a successful check found. Every value here passed every step."""

    signature: dict[str, Any]
    manifest: dict[str, Any]
    proxy_records: list[dict[str, Any]]
    self_records: list[dict[str, Any]]
    limitations: dict[str, Any]
    unknown_limitation_codes: list[str] = field(default_factory=list)

    @property
    def gaps(self) -> list[dict[str, Any]]:
        return [
            {
                "position": r["position"],
                "record_id": r["record_id"],
                "seq": r["seq"],
                "outcome": r["outcome"],
                "reason": r["outcome_reason"],
                "attempted_at": r["attempted_at"],
            }
            for r in self.proxy_records
            if r["outcome"] in GAP_OUTCOMES
        ]


# ---------------------------------------------------------------------------
# Steps
# ---------------------------------------------------------------------------


def _step2_signature_document(data: bytes) -> dict[str, Any]:
    step = 2
    sig = _object(step, "signature.json", _canonical(step, "signature.json", data), SIGNATURE_KEYS)
    _require(
        step,
        sig["schema"] == SIGNATURE_SCHEMA,
        "unsupported_schema",
        f"signature.json has schema {quoted(sig['schema'])}; this tool reads "
        f"{SIGNATURE_SCHEMA} only.",
    )
    _require(
        step,
        sig["algorithm"] == ALGORITHM,
        "unsupported_algorithm",
        f"signature.json names algorithm {quoted(sig['algorithm'])}; version 1 uses ed25519.",
    )
    _require(
        step, _is_identifier(sig["package_id"]), "bad_field", "package_id is not an identifier."
    )
    _require(step, _is_identifier(sig["org_id"]), "bad_field", "org_id is not an identifier.")
    _require(step, _is_hash(sig["manifest_sha256"]), "bad_field", "manifest_sha256 is not a hash.")
    _require(
        step, _is_nonempty_str(sig["key_id"]), "bad_field", "key_id is not a non-empty string."
    )
    _require(
        step,
        _is_seconds_timestamp(sig["signed_at"]),
        "bad_field",
        "signed_at is not a seconds timestamp (YYYY-MM-DDTHH:MM:SSZ).",
    )
    _require(step, type(sig["signature"]) is str, "bad_field", "signature is not a string.")
    predecessor, reason = sig["supersedes_package_id"], sig["supersede_reason"]
    _require(
        step,
        (predecessor is None) == (reason is None),
        "bad_correction_fields",
        "supersedes_package_id and supersede_reason must both be set or both be null.",
    )
    if predecessor is not None:
        _require(
            step,
            _is_identifier(predecessor),
            "bad_field",
            "supersedes_package_id is not an identifier.",
        )
        _require(
            step,
            _is_nonempty_str(reason),
            "bad_field",
            "supersede_reason is not a non-empty string.",
        )
    return sig


def _step3_key_id(sig: dict[str, Any], key_id: str) -> None:
    _require(
        3,
        sig["key_id"] == key_id,
        "key_id_mismatch",
        f"The package names signing key {quoted(sig['key_id'])}, but the key id you gave is "
        f"{quoted(key_id)}.",
    )


def _step4_signature(sig: dict[str, Any], public_key: Ed25519PublicKey) -> None:
    from cryptography.exceptions import InvalidSignature

    step = 4
    text = sig["signature"]
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise PackageCheckError(
            step, "bad_signature_encoding", "The signature is not valid base64."
        ) from None
    _require(
        step,
        base64.b64encode(raw).decode("ascii") == text,
        "bad_signature_encoding",
        "The signature is not standard padded base64.",
    )
    _require(
        step,
        len(raw) == 64,
        "bad_signature_length",
        f"The signature decodes to {len(raw)} bytes; an Ed25519 signature is 64 bytes.",
    )
    signed = canonical_bytes({k: v for k, v in sig.items() if k != "signature"})
    try:
        public_key.verify(raw, signed)
    except InvalidSignature:
        raise PackageCheckError(
            step,
            "signature_invalid",
            "The signature does not verify under the key you gave. Either the signed "
            "envelope was changed or a different key signed it.",
        ) from None


def _step5_manifest_binding(sig: dict[str, Any], manifest_bytes: bytes) -> None:
    _require(
        5,
        _sha256(manifest_bytes) == sig["manifest_sha256"],
        "manifest_hash_mismatch",
        "manifest.json is not the manifest the signature covers (its SHA-256 differs).",
    )


def _step6_manifest_document(data: bytes, sig: dict[str, Any]) -> dict[str, Any]:
    step = 6
    manifest = _canonical(step, "manifest.json", data)
    manifest = _object(step, "manifest.json", manifest, MANIFEST_KEYS)
    _require(
        step,
        manifest["schema"] == PACKAGE_SCHEMA,
        "unsupported_schema",
        f"manifest.json has schema {quoted(manifest['schema'])}; this tool reads "
        f"{PACKAGE_SCHEMA} only.",
    )
    _require(
        step,
        manifest["control_trace"] is None,
        "reserved_control_trace",
        "manifest.control_trace is set; it is reserved and must be null in version 1.",
    )
    signing = _object(
        step, "manifest.signing", manifest["signing"], frozenset({"key_id", "algorithm"})
    )
    _require(
        step,
        same_value(signing["key_id"], sig["key_id"])
        and same_value(signing["algorithm"], sig["algorithm"]),
        "signing_mismatch",
        "manifest.signing does not name the same key id and algorithm as signature.json.",
    )
    scope = _object(step, "manifest.scope", manifest["scope"], SCOPE_KEYS)
    _require(
        step, _is_identifier(scope["org_id"]), "bad_field", "scope.org_id is not an identifier."
    )
    _require(
        step,
        scope["org_id"] == sig["org_id"],
        "org_mismatch",
        "scope.org_id differs from the org_id in signature.json.",
    )
    _require(
        step,
        _is_nonempty_str(scope["agent_name"]),
        "bad_field",
        "scope.agent_name is not a non-empty string.",
    )
    _require(
        step,
        scope["agent_name_source"] == "caller_declared",
        "bad_field",
        'scope.agent_name_source is not "caller_declared".',
    )
    _require(
        step,
        _is_nonempty_str(scope["provider"]),
        "bad_field",
        "scope.provider is not a non-empty string.",
    )
    _require(
        step,
        _is_timestamp(scope["period_start"]) and _is_timestamp(scope["period_end"]),
        "bad_field",
        "scope.period_start or scope.period_end is not a timestamp (YYYY-MM-DDTHH:MM:SS.ffffffZ).",
    )
    _require(
        step,
        scope["period_rule"] == "start_inclusive_end_exclusive_utc",
        "bad_field",
        'scope.period_rule is not "start_inclusive_end_exclusive_utc".',
    )
    _require(
        step,
        scope["period_start"] < scope["period_end"],
        "empty_period",
        "scope.period_start is not before scope.period_end.",
    )
    gap_rule = _object(
        step,
        "manifest.gap_rule",
        manifest["gap_rule"],
        frozenset({"abandoned_after_seconds", "rule"}),
    )
    _require(
        step,
        _is_count(gap_rule["abandoned_after_seconds"]) and type(gap_rule["rule"]) is str,
        "bad_field",
        "manifest.gap_rule needs a non-negative integer abandoned_after_seconds and a text rule.",
    )
    return manifest


def _step7_file_hashes(manifest: dict[str, Any], entries: dict[str, bytes]) -> None:
    step = 7
    listed = LISTED_FILES
    files = _object(step, "manifest.files", manifest["files"], listed)
    for name in sorted(listed):
        entry = _object(
            step, f"manifest.files[{name}]", files[name], frozenset({"bytes", "sha256"})
        )
        data = entries[name]
        _require(
            step,
            _is_int(entry["bytes"]) and entry["bytes"] == len(data),
            "file_length_mismatch",
            f"{name} is {len(data)} bytes, but the manifest says {quoted(entry['bytes'])}.",
        )
        _require(
            step,
            entry["sha256"] == _sha256(data),
            "file_hash_mismatch",
            f"{name} is not the file the manifest names (its SHA-256 differs).",
        )


def _split_lines(step: int, name: str, data: bytes) -> list[bytes]:
    if not data:
        return []
    _require(
        step, data.endswith(b"\n"), "bad_record_file", f"{name} does not end with a line feed."
    )
    _require(step, b"\r" not in data, "bad_record_file", f"{name} contains a carriage return.")
    lines = data[:-1].split(b"\n")
    for i, line in enumerate(lines, start=1):
        _require(step, line != b"", "bad_record_file", f"{name} has an empty line at line {i}.")
    return lines


def _step8_record_lines(
    manifest: dict[str, Any], entries: dict[str, bytes]
) -> dict[str, list[dict[str, Any]]]:
    step = 8
    index = _object(
        step, "manifest.records", manifest["records"], frozenset(key for key, _ in RECORD_FILES)
    )
    parsed: dict[str, list[dict[str, Any]]] = {}
    for key, name in RECORD_FILES:
        listed = index[key]
        _require(
            step, type(listed) is list, "wrong_type", f"manifest.records.{key} is not an array."
        )
        lines = _split_lines(step, name, entries[name])
        _require(
            step,
            len(lines) == len(listed),
            "record_count_mismatch",
            f"{name} has {len(lines)} lines, but manifest.records.{key} lists {len(listed)}.",
        )
        records: list[dict[str, Any]] = []
        for i, line in enumerate(lines, start=1):
            where = f"{name} line {i}"
            record = _canonical(step, where, line)
            _require(step, type(record) is dict, "wrong_type", f"{where} is not a JSON object.")
            entry = _object(step, f"manifest.records.{key}[{i}]", listed[i - 1], INDEX_KEYS)
            _require(
                step,
                same_value(entry["position"], i),
                "record_position_mismatch",
                f"manifest.records.{key} entry {i} has position {quoted(entry['position'])}.",
            )
            _require(
                step,
                entry["sha256"] == _sha256(line),
                "record_hash_mismatch",
                f"{where} is not the record the manifest lists at that position "
                "(its hash differs).",
            )
            _require(
                step,
                "record_id" in record and same_value(entry["record_id"], record["record_id"]),
                "record_id_mismatch",
                f"{where} has a record_id different from manifest.records.{key} entry {i}.",
            )
            _require(
                step,
                "position" in record and same_value(record["position"], i),
                "record_position_mismatch",
                f"{where} does not carry position {i}.",
            )
            records.append(record)
        parsed[key] = records
    return parsed


def _check_execution(step: int, where: str, execution: Any) -> dict[str, Any]:
    ex = _object(step, f"{where} execution", execution, EXECUTION_KEYS)
    _require(
        step,
        _is_identifier(ex["execution_id"]),
        "bad_field",
        f"{where}: execution.execution_id is not an identifier.",
    )
    _require(
        step,
        type(ex["origin"]) is str and ex["origin"] in EXECUTION_ORIGINS,
        "bad_field",
        f"{where}: execution.origin {quoted(ex['origin'])} is not proxy_observed, "
        "self_reported or provider_log.",
    )
    _require(
        step,
        type(ex["provider"]) is str and type(ex["model"]) is str,
        "bad_field",
        f"{where}: execution.provider and execution.model must be strings.",
    )
    for key in ("input_tokens", "output_tokens", "reasoning_tokens"):
        _require(
            step, _is_int(ex[key]), "bad_field", f"{where}: execution.{key} is not an integer."
        )
    _require(
        step,
        type(ex["success"]) is bool,
        "bad_field",
        f"{where}: execution.success is not true or false.",
    )
    _require(
        step,
        _is_timestamp(ex["created_at"]),
        "bad_field",
        f"{where}: execution.created_at is not a timestamp.",
    )
    return ex


def _check_ledger_entry(step: int, where: str, entry: Any, org_id: str, execution_id: str) -> None:
    """Section 7.4, every rule, for one entry on its own."""
    le = _object(step, f"{where} ledger_entry", entry, LEDGER_KEYS)
    w = f"{where}: ledger_entry"
    _require(
        step,
        _is_identifier(le["evidence_id"]),
        "bad_ledger_entry",
        f"{w}.evidence_id is not an identifier.",
    )
    _require(
        step,
        le["org_id"] == org_id,
        "ledger_org_mismatch",
        f"{w}.org_id is not the scope's organization.",
    )
    _require(
        step,
        _is_int(le["ledger_position"]),
        "bad_ledger_entry",
        f"{w}.ledger_position is not an integer.",
    )
    _require(
        step,
        le["artifact_type"] == "llm_execution",
        "ledger_artifact_type_mismatch",
        f'{w}.artifact_type is not "llm_execution".',
    )
    _require(
        step,
        type(le["governance_domain"]) is str,
        "bad_ledger_entry",
        f"{w}.governance_domain is not a string.",
    )
    _require(
        step,
        le["source_artifact_id"] == execution_id,
        "ledger_source_mismatch",
        f"{w}.source_artifact_id is not the record's execution id.",
    )
    _require(
        step,
        _is_hash(le["artifact_sha256"]),
        "bad_ledger_entry",
        f"{w}.artifact_sha256 is not a hash.",
    )
    ref = le["artifact_reference"]
    _require(
        step,
        type(ref) is dict and all(type(v) is str for v in ref.values()),
        "ledger_reference_mismatch",
        f"{w}.artifact_reference is not an object of strings.",
    )
    _require(
        step,
        ref.get("artifact_id") == le["source_artifact_id"]
        and ref.get("artifact_sha256") == le["artifact_sha256"],
        "ledger_reference_mismatch",
        f"{w}.artifact_reference does not name the same artifact id and hash as the entry.",
    )
    _require(
        step,
        le["previous_evidence_hash"] is None or _is_hash(le["previous_evidence_hash"]),
        "bad_ledger_entry",
        f"{w}.previous_evidence_hash is neither a hash nor null.",
    )
    _require(step, _is_hash(le["chain_hash"]), "bad_ledger_entry", f"{w}.chain_hash is not a hash.")
    _require(
        step, _is_hash(le["sealed_sha256"]), "bad_ledger_entry", f"{w}.sealed_sha256 is not a hash."
    )
    _require(
        step,
        _is_seconds_timestamp(le["chain_timestamp"]),
        "bad_ledger_entry",
        f"{w}.chain_timestamp is not a seconds timestamp.",
    )
    _require(
        step,
        _is_timestamp(le["recorded_at"]) and le["recorded_at"][:19] == le["chain_timestamp"][:19],
        "bad_ledger_entry",
        f"{w}.recorded_at is not a timestamp of the same second as chain_timestamp.",
    )
    chain_input = {
        "artifact_sha256": le["artifact_sha256"],
        "artifact_type": le["artifact_type"],
        "governance_domain": le["governance_domain"],
        "ledger_position": le["ledger_position"],
        "previous_evidence_hash": le["previous_evidence_hash"]
        if le["previous_evidence_hash"] is not None
        else "GENESIS",
        "timestamp_iso": le["chain_timestamp"],
    }
    _require(
        step,
        _sha256(canonical_bytes(chain_input)) == le["chain_hash"],
        "ledger_chain_hash_mismatch",
        f"{w}.chain_hash does not match the entry's own fields.",
    )
    seal_input = {key: le[key] for key in SEAL_KEYS}
    seal_input["recorded_at"] = le["chain_timestamp"]
    seal_input = {k: v for k, v in seal_input.items() if v is not None}
    _require(
        step,
        _sha256(canonical_bytes(seal_input)) == le["sealed_sha256"],
        "ledger_seal_mismatch",
        f"{w}.sealed_sha256 does not match the entry's own fields.",
    )


def _step9_proxy_records(manifest: dict[str, Any], records: list[dict[str, Any]]) -> None:
    step = 9
    scope = manifest["scope"]
    sequence = manifest["sequence"]
    _require(step, type(sequence) is dict, "wrong_type", "manifest.sequence is not a JSON object.")
    first, last = sequence.get("org_window_first"), sequence.get("org_window_last")
    previous_seq: int | None = None
    for r in records:
        where = f"proxy attempt record {r.get('position')}"
        _object(step, where, r, PROXY_RECORD_KEYS)
        _require(
            step,
            r["record_kind"] == "proxy_attempt",
            "bad_record_kind",
            f'{where}: record_kind is not "proxy_attempt".',
        )
        _require(
            step,
            _is_identifier(r["record_id"]),
            "bad_field",
            f"{where}: record_id is not an identifier.",
        )
        seq = r["seq"]
        _require(
            step, _is_int(seq) and seq >= 1, "bad_field", f"{where}: seq is not a positive integer."
        )
        _require(
            step,
            previous_seq is None or seq > previous_seq,
            "seq_not_increasing",
            f"{where}: seq {seq} does not follow {previous_seq}; records must be in strictly "
            "increasing seq order.",
        )
        previous_seq = seq
        _require(
            step,
            _is_int(first) and _is_int(last) and first <= seq <= last,
            "seq_outside_window",
            f"{where}: seq {seq} is outside the organization's window "
            f"[{quoted(first)}, {quoted(last)}].",
        )
        _require(
            step,
            _is_timestamp(r["attempted_at"])
            and scope["period_start"] <= r["attempted_at"] < scope["period_end"],
            "outside_period",
            f"{where}: attempted_at is not a timestamp inside the period.",
        )
        _require(
            step,
            _is_nonempty_str(r["path"]),
            "bad_field",
            f"{where}: path is not a non-empty string.",
        )
        _require(
            step,
            r["provider"] == scope["provider"],
            "scope_mismatch",
            f"{where}: provider differs from the scope's.",
        )
        _require(step, type(r["model"]) is str, "bad_field", f"{where}: model is not a string.")
        _require(
            step,
            r["agent_name"] == scope["agent_name"],
            "scope_mismatch",
            f"{where}: agent_name differs from the scope's.",
        )
        _require(step, type(r["actor"]) is dict, "bad_field", f"{where}: actor is not an object.")
        _require(
            step,
            _is_identifier(r["decision_id"]),
            "bad_field",
            f"{where}: decision_id is not an identifier.",
        )
        h, scheme = r["request_hash"], r["request_hash_scheme"]
        _require(
            step,
            (h is None and scheme is None) or (_is_hash(h) and _is_nonempty_str(scheme)),
            "bad_field",
            f"{where}: request_hash and request_hash_scheme must both be null, or a hash and a "
            "scheme name.",
        )

        outcome = r["outcome"]
        _require(
            step,
            outcome in OUTCOMES,
            "bad_outcome",
            f"{where}: outcome {quoted(outcome)} is not one of " + ", ".join(OUTCOMES) + ".",
        )
        abandoned = outcome == "abandoned"
        _require(
            step,
            r["outcome_recorded"] is (not abandoned),
            "outcome_rule",
            f"{where}: outcome_recorded must be false exactly when the outcome is abandoned.",
        )
        reason = r["outcome_reason"]
        if abandoned:
            _require(
                step,
                reason == "abandoned",
                "outcome_rule",
                f'{where}: an abandoned record must have outcome_reason "abandoned".',
            )
        elif outcome != "sealed":
            _require(
                step,
                _is_nonempty_str(reason),
                "outcome_rule",
                f"{where}: a {outcome} record needs an outcome_reason.",
            )
        else:
            _require(
                step,
                reason is None or _is_nonempty_str(reason),
                "outcome_rule",
                f"{where}: outcome_reason is not a string or null.",
            )
        if abandoned:
            _require(
                step,
                r["outcome_at"] is None,
                "outcome_rule",
                f"{where}: an abandoned record must have outcome_at null.",
            )
            _require(
                step,
                r["authorization"] is None,
                "outcome_rule",
                f"{where}: an abandoned record must have authorization null.",
            )
        else:
            _require(
                step,
                _is_timestamp(r["outcome_at"]),
                "outcome_rule",
                f"{where}: outcome_at is not a timestamp.",
            )
            _require(
                step,
                type(r["authorization"]) is dict,
                "outcome_rule",
                f"{where}: authorization is not an object.",
            )

        execution = r["execution"]
        if execution is not None:
            execution = _check_execution(step, where, execution)
        if outcome == "sealed":
            _require(
                step,
                execution is not None,
                "outcome_rule",
                f"{where}: a sealed record must carry its execution.",
            )
            assert execution is not None
            _require(
                step,
                execution["origin"] == "proxy_observed",
                "outcome_rule",
                f'{where}: a sealed record\'s execution.origin must be "proxy_observed".',
            )
            _require(
                step,
                r["ledger_entry"] is not None,
                "outcome_rule",
                f"{where}: a sealed record must carry its ledger entry.",
            )
            _check_ledger_entry(
                step, where, r["ledger_entry"], scope["org_id"], execution["execution_id"]
            )
        else:
            _require(
                step,
                r["ledger_entry"] is None,
                "outcome_rule",
                f"{where}: only a sealed record carries a ledger entry.",
            )


def _step10_self_reported(manifest: dict[str, Any], records: list[dict[str, Any]]) -> None:
    step = 10
    scope = manifest["scope"]
    previous: tuple[str, str] | None = None
    for r in records:
        where = f"self-reported record {r.get('position')}"
        _object(step, where, r, SELF_RECORD_KEYS)
        _require(
            step,
            r["record_kind"] == "self_reported_execution",
            "bad_record_kind",
            f'{where}: record_kind is not "self_reported_execution".',
        )
        execution = _check_execution(step, where, r["execution"])
        _require(
            step,
            r["record_id"] == execution["execution_id"],
            "bad_field",
            f"{where}: record_id is not the execution id.",
        )
        _require(
            step,
            execution["origin"] == "self_reported",
            "bad_field",
            f'{where}: execution.origin is not "self_reported".',
        )
        _require(
            step,
            execution["provider"] == scope["provider"],
            "scope_mismatch",
            f"{where}: execution.provider differs from the scope's.",
        )
        _require(
            step,
            scope["period_start"] <= execution["created_at"] < scope["period_end"],
            "outside_period",
            f"{where}: execution.created_at is outside the period.",
        )
        actor = r["actor"]
        _require(step, type(actor) is dict, "bad_field", f"{where}: actor is not an object.")
        _require(
            step,
            actor.get("agent_name") == scope["agent_name"],
            "scope_mismatch",
            f"{where}: actor.agent_name differs from the scope's.",
        )
        _require(
            step,
            type(r["authorization"]) is dict,
            "bad_field",
            f"{where}: authorization is not an object.",
        )
        _require(
            step,
            type(r["field_sources"]) is dict,
            "bad_field",
            f"{where}: field_sources is not an object.",
        )
        key = (execution["created_at"], r["record_id"])
        _require(
            step,
            previous is None or key > previous,
            "order_violation",
            f"{where} is out of order; self-reported records are ordered by "
            "execution.created_at, then record_id.",
        )
        previous = key
        if r["ledger_entry"] is not None:
            _check_ledger_entry(
                step, where, r["ledger_entry"], scope["org_id"], execution["execution_id"]
            )


def _tally(values: list[str]) -> dict[str, int]:
    out: dict[str, int] = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return out


def _step11_counts(
    manifest: dict[str, Any], proxy: list[dict[str, Any]], self_reported: list[dict[str, Any]]
) -> None:
    step = 11
    by_outcome = {o: sum(1 for r in proxy if r["outcome"] == o) for o in OUTCOMES}
    expected_proxy: dict[str, Any] = {
        "total": len(proxy),
        **by_outcome,
        "gaps": by_outcome["seal_failed"] + by_outcome["abandoned"],
        "denied_by_reason": _tally(
            [r["outcome_reason"] for r in proxy if r["outcome"] == "denied"]
        ),
        "provider_error_by_reason": _tally(
            [r["outcome_reason"] for r in proxy if r["outcome"] == "provider_error"]
        ),
        "gaps_by_reason": _tally(
            [r["outcome_reason"] for r in proxy if r["outcome"] in GAP_OUTCOMES]
        ),
    }
    counts = _object(
        step, "manifest.counts", manifest["counts"], frozenset({"proxy_attempts", "self_reported"})
    )
    stated = _object(
        step, "manifest.counts.proxy_attempts", counts["proxy_attempts"], PROXY_COUNT_KEYS
    )
    for key in sorted(PROXY_COUNT_KEYS):
        _require(
            step,
            same_value(stated[key], expected_proxy[key]),
            "count_mismatch",
            f"manifest.counts.proxy_attempts.{key} does not match the records "
            f"(the records give {canonical_bytes(expected_proxy[key]).decode()}).",
        )
    _require(
        step,
        same_value(counts["self_reported"], len(self_reported)),
        "count_mismatch",
        "manifest.counts.self_reported does not match the "
        f"{len(self_reported)} self-reported records.",
    )

    population = _object(step, "manifest.population", manifest["population"], POPULATION_KEYS)
    _require(
        step,
        population["kind"] == "requests_received_by_specora_proxy",
        "bad_field",
        'manifest.population.kind is not "requests_received_by_specora_proxy".',
    )
    _require(
        step,
        same_value(population["proxy_attempt_count"], len(proxy))
        and same_value(population["self_reported_count"], len(self_reported)),
        "count_mismatch",
        "manifest.population counts do not match the records.",
    )
    statement = "requests_received" if proxy else "zero_requests_received"
    _require(
        step,
        population["statement"] == statement,
        "count_mismatch",
        f'manifest.population.statement should be "{statement}" for {len(proxy)} proxy '
        "attempt records.",
    )

    origins = _object(
        step, "manifest.executions_by_origin", manifest["executions_by_origin"], ORIGIN_KEYS
    )
    for key in sorted(ORIGIN_KEYS):
        _require(
            step,
            _is_count(origins[key]),
            "bad_field",
            f"manifest.executions_by_origin.{key} is not a count.",
        )
    with_record = len({r["execution"]["execution_id"] for r in proxy if r["execution"] is not None})
    _require(
        step,
        origins["proxy_observed_with_attempt_record"] == with_record,
        "count_mismatch",
        "manifest.executions_by_origin.proxy_observed_with_attempt_record does not match "
        f"the {with_record} distinct executions in the proxy attempt records.",
    )
    _require(
        step,
        origins["self_reported"] == len(self_reported),
        "count_mismatch",
        "manifest.executions_by_origin.self_reported does not match the self-reported records.",
    )

    schemes = sorted(
        {r["request_hash_scheme"] for r in proxy if r["request_hash_scheme"] is not None}
    )
    _require(
        step,
        same_value(manifest["request_hash_schemes"], schemes),
        "count_mismatch",
        "manifest.request_hash_schemes is not the sorted list of schemes in the records.",
    )

    balance = _object(
        step, "manifest.balance", manifest["balance"], frozenset({"rule", "in_flight", "balanced"})
    )
    _require(
        step,
        balance["rule"] == BALANCE_RULE,
        "balance_mismatch",
        "manifest.balance.rule is not the version 1 rule.",
    )
    _require(
        step,
        same_value(balance["in_flight"], 0),
        "balance_mismatch",
        "manifest.balance.in_flight is not 0.",
    )
    _require(
        step,
        balance["balanced"] is True,
        "balance_mismatch",
        "manifest.balance.balanced is not true.",
    )
    _require(
        step,
        stated["total"] == sum(stated[o] for o in OUTCOMES),
        "balance_mismatch",
        "The stated total is not the sum of the stated outcomes.",
    )


def _step12_sequence(manifest: dict[str, Any], proxy: list[dict[str, Any]]) -> None:
    step = 12
    seq = _object(step, "manifest.sequence", manifest["sequence"], SEQUENCE_KEYS)
    _require(
        step,
        seq["scheme"] == "per_org_gapless_v1",
        "bad_field",
        'manifest.sequence.scheme is not "per_org_gapless_v1".',
    )
    for key in ("org_window_size", "in_scope_rows", "out_of_scope_rows"):
        _require(step, _is_count(seq[key]), "bad_field", f"manifest.sequence.{key} is not a count.")
    _require(
        step,
        seq["in_scope_rows"] == len(proxy),
        "sequence_mismatch",
        f"manifest.sequence.in_scope_rows is not the {len(proxy)} proxy attempt records.",
    )
    _require(
        step,
        seq["org_sequence_complete"] is True,
        "sequence_incomplete",
        "manifest.sequence.org_sequence_complete is not true.",
    )
    first, last = seq["org_window_first"], seq["org_window_last"]
    if first is None or last is None:
        _require(
            step,
            first is None and last is None,
            "sequence_mismatch",
            "Only one end of the sequence window is null.",
        )
        _require(
            step,
            not proxy,
            "sequence_mismatch",
            "The sequence window is null but there are proxy attempt records.",
        )
        _require(
            step,
            seq["org_window_size"] == 0,
            "sequence_mismatch",
            "The sequence window is null but org_window_size is not 0.",
        )
        _require(
            step,
            seq["out_of_scope_rows"] == 0,
            "sequence_mismatch",
            "The sequence window is null but out_of_scope_rows is not 0.",
        )
    else:
        _require(
            step,
            _is_int(first) and _is_int(last) and 1 <= first <= last,
            "sequence_mismatch",
            "The sequence window is not two positive integers in order.",
        )
        size = last - first + 1
        _require(
            step,
            seq["org_window_size"] == size,
            "sequence_mismatch",
            f"manifest.sequence.org_window_size is not {size} (last - first + 1).",
        )
        _require(
            step,
            seq["in_scope_rows"] + seq["out_of_scope_rows"] == size,
            "sequence_mismatch",
            "in_scope_rows + out_of_scope_rows is not the window size.",
        )


def _step13_limitations(data: bytes) -> tuple[dict[str, Any], list[str]]:
    step = 13
    lim = _object(
        step,
        "limitations.json",
        _canonical(step, "limitations.json", data),
        frozenset({"schema", "items"}),
    )
    _require(
        step,
        lim["schema"] == LIMITATIONS_SCHEMA,
        "unsupported_schema",
        f"limitations.json has schema {quoted(lim['schema'])}; this tool reads "
        f"{LIMITATIONS_SCHEMA} only.",
    )
    _require(step, type(lim["items"]) is list, "wrong_type", "limitations.items is not an array.")
    unknown: list[str] = []
    for i, item in enumerate(lim["items"], start=1):
        _require(step, type(item) is dict, "wrong_type", f"limitation {i} is not an object.")
        _require(
            step,
            type(item.get("code")) is str,
            "bad_limitation",
            f"limitation {i} has no string code.",
        )
        _require(
            step,
            type(item.get("text")) is str,
            "bad_limitation",
            f"limitation {i} has no string text.",
        )
        if item["code"] not in LIMITATION_CODES_V1:
            unknown.append(item["code"])
    return lim, unknown


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------


@dataclass
class EvidencePackageResult:
    """Result of ``verify_evidence_package``: a verified package, or the step that failed."""

    package: VerifiedPackage | None = None
    failure: PackageCheckError | None = None

    @property
    def valid(self) -> bool:
        return self.package is not None and self.failure is None

    @property
    def verdict(self) -> str:
        """``VERIFIED`` or ``FAILED``. The command line adds the key pin rule."""
        return VERIFIED if self.valid else FAILED

    @property
    def limitations(self) -> list[str]:
        """Limits on the verdict (none here). The package's own are in ``package.limitations``."""
        return []

    def to_dict(self) -> dict[str, Any]:
        from .report import result_document

        return result_document(self)


def verify_entries(
    entries: dict[str, bytes], public_key: Ed25519PublicKey, key_id: str
) -> VerifiedPackage:
    """Steps 2 to 13 over the five files (step 1 is ``archive.read_entries``)."""
    sig = _step2_signature_document(entries[FILE_SIGNATURE])
    _step3_key_id(sig, key_id)
    _step4_signature(sig, public_key)
    _step5_manifest_binding(sig, entries[FILE_MANIFEST])
    manifest = _step6_manifest_document(entries[FILE_MANIFEST], sig)
    _step7_file_hashes(manifest, entries)
    records = _step8_record_lines(manifest, entries)
    _step9_proxy_records(manifest, records["proxy_attempts"])
    _step10_self_reported(manifest, records["self_reported"])
    _step11_counts(manifest, records["proxy_attempts"], records["self_reported"])
    _step12_sequence(manifest, records["proxy_attempts"])
    limitations, unknown = _step13_limitations(entries[FILE_LIMITATIONS])
    return VerifiedPackage(
        signature=sig,
        manifest=manifest,
        proxy_records=records["proxy_attempts"],
        self_records=records["self_reported"],
        limitations=limitations,
        unknown_limitation_codes=unknown,
    )


def verify_evidence_package(
    package: Path | str | bytes,
    *,
    public_key: str | bytes,
    key_id: str,
    max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
) -> EvidencePackageResult:
    """Check an evidence package (format version 1) against one public key.

    Args:
        package: Path of the package, or its bytes
        public_key: The issuer's Ed25519 public key as PEM, base64 or hex
            text, or 32 raw bytes, obtained separately from the package
        key_id: The key id that was given with that key
        max_uncompressed_bytes: Limit on the archive's size and on the total
            size of its entries

    The function does not pin the key: compare its fingerprint yourself, or
    use the command line's ``--expect-fingerprint``.

    Raises:
        CryptoUnavailableError: ``cryptography`` is not installed
        VerificationError: the key or the key id cannot be used
        OSError: the package file cannot be read
    """
    from specora_verify.errors import VerificationError
    from specora_verify.key_source import raw_ed25519_public_key
    from specora_verify.signature import ERR_KEY_LOAD, load_public_key, require_crypto

    require_crypto()
    if not key_id:
        raise VerificationError("KEY_ID_MISSING", "the key id is empty")
    raw_key = raw_ed25519_public_key(public_key)
    if raw_key is None:
        raise VerificationError(
            ERR_KEY_LOAD, "it is not an Ed25519 public key (PEM, base64 or hex)"
        )
    key = load_public_key(raw_key, "raw")
    if isinstance(package, bytes):
        raw = package
    else:
        with open(package, "rb") as handle:
            raw = handle.read(max_uncompressed_bytes + 1)
    try:
        entries = read_entries(raw, max_uncompressed_bytes)
        return EvidencePackageResult(package=verify_entries(entries, key, key_id))
    except PackageCheckError as failure:
        return EvidencePackageResult(failure=failure)
