"""OpenAI audit log reader.

Reads two forms of record:

* Organization audit log entries, the form in OpenAI's API reference. They state
  no model, no decision and no content hash, so they are counted in
  ``ReadResult.not_mapped``.
* Decision events with a model, an outcome and a content hash. They are mapped
  onto the Specora wire-spec evidence-bundle shape. A ``moderation`` block is
  copied as it is into ``upstream_moderation``.

The reader never talks to the provider: it reads a file the customer has already
exported. It has been tested with synthetic records only.

See ``docs/readers/openai-compliance.md``.

Upstream integrity model. An event carries no signature of its own. The reader sets
``upstream_signature`` on each mapped record to the "absent-per-record"
descriptor:

    {
        "absent_per_record": true,
        "integrity_mechanism": "openai-compliance-api-tls-attested",
    }

which matches the CloudTrail and Azure CL conventions. The Specora
outer signature tier is what the verifier actually checks offline.

Schema mapping (upstream → Specora wire spec):

    id                           → records[].id
    effective_at                 → records[].timestamp
                                     (RFC 3339 UTC "Z", also accepts
                                      unix seconds and ISO with
                                      "+00:00")
    request_id                   → records[].upstream_request_id
    type                         → records[].upstream_event_type
    project_id                   → records[].upstream_project_id
    model                        → records[].model.{name,version}
                                     (split on the last "-YYYY-MM"
                                      suffix OpenAI uses)
    decision.outcome             → records[].decision.outcome
    decision.policy_ids          → records[].decision.policy_refs
    content_hash                 → records[].context.hash
    moderation.*                 → records[].upstream_moderation
    (reader-derived)             → metadata.upstream_schema_version =
                                    "openai-compliance-v1-preview"
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from specora_verify.canonical import canonical_json_bytes
from specora_verify.errors import ReaderSchemaError
from specora_verify.hash import sha256_hex
from specora_verify.jsonload import loads_strict
from specora_verify.readers import ReadResult, reader
from specora_verify.readers.not_mapped import (
    REASON_DUPLICATE,
    REASON_FIELDS_NOT_IN_RECORD,
    NotMappedCounter,
    RecordOutcome,
    json_lines,
    read_input,
    value_errors_named,
)

_PROVIDER = "openai"
_SUPPORTED_VERSIONS: tuple[str, ...] = ("openai-compliance-v1-preview",)
_VALID_WIRE_DECISIONS = frozenset({"approved", "rejected", "deferred", "escalated"})
_REQUIRED_EVENT_FIELDS: tuple[str, ...] = (
    "id",
    "type",
    "effective_at",
    "model",
    "decision",
    "content_hash",
)
# OpenAI uses model IDs like "gpt-4o-2024-08-06" or "gpt-4o-mini-2024-07-18".
# Split the trailing "-YYYY-MM-DD" (or "-YYYY-MM") into the version field.
_MODEL_ID_DATE_RE = re.compile(r"^(?P<name>.+?)-(?P<version>\d{4}-\d{2}(?:-\d{2})?)$")


def _map_outcome(raw: Any) -> str:
    """Collapse OpenAI compliance outcomes into the wire-spec enum.

    OpenAI's moderation surface uses terms like ``allowed`` /
    ``blocked`` / ``flagged`` / ``needs_review`` across the public
    Moderations API and the enterprise compliance admin console; the
    decision event this reader maps uses the same words.
    """
    if not isinstance(raw, str):
        raise ReaderSchemaError(
            _PROVIDER,
            f"decision.outcome must be a string (got {type(raw).__name__})",
        )
    normalized = raw.strip().lower()
    if normalized in _VALID_WIRE_DECISIONS:
        return normalized
    if normalized in {"allowed", "pass", "passed", "allow", "ok"}:
        return "approved"
    if normalized in {"blocked", "denied", "deny", "reject", "block"}:
        return "rejected"
    if normalized in {"flagged", "needs_review", "review", "pending"}:
        return "deferred"
    if normalized in {"escalate", "manual_review"}:
        return "escalated"
    raise ReaderSchemaError(
        _PROVIDER,
        f"could not map OpenAI decision outcome {raw!r} to wire-spec enum "
        f"(expected one of {sorted(_VALID_WIRE_DECISIONS)} or a known alias)",
    )


def _is_audit_log(event: dict[str, Any]) -> bool:
    """True for an entry of the organization audit log.

    Such an entry says who changed what in the organization and when. It holds
    no model, no decision and no context hash.
    """
    return not any(name in event for name in ("model", "decision", "content_hash")) and all(
        name in event for name in ("id", "type", "effective_at")
    )


def _check_audit_log(event: dict[str, Any]) -> None:
    for name in ("id", "type"):
        if not isinstance(event[name], str) or not event[name]:
            raise ReaderSchemaError(_PROVIDER, f"audit log {name} must be a non-empty string")
    if type(event["effective_at"]) is not int:
        raise ReaderSchemaError(_PROVIDER, "audit log effective_at must be unix seconds")


def _split_model_id(model_id: str) -> tuple[str, str]:
    """Split an OpenAI model ID into (name, version)."""
    if not isinstance(model_id, str) or not model_id:
        raise ReaderSchemaError(_PROVIDER, f"model must be a non-empty string (got {model_id!r})")
    match = _MODEL_ID_DATE_RE.match(model_id)
    if match:
        return match.group("name"), match.group("version")
    # Aliases like "gpt-4o" with no date suffix — keep whole string as name.
    return model_id, ""


def _normalize_timestamp(value: Any) -> str:
    """Accept RFC 3339 ``Z`` / ``+00:00`` strings and unix seconds ints."""
    if isinstance(value, (int, float)):
        dt = datetime.fromtimestamp(float(value), tz=UTC)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, str):
        if value.endswith("Z"):
            # Reject fractional seconds — canonical schema forbids them.
            if "." in value:
                raise ReaderSchemaError(
                    _PROVIDER,
                    f"timestamp must not include fractional seconds (got {value!r})",
                )
            return value
        if value.endswith("+00:00"):
            stripped = value[: -len("+00:00")]
            if "." in stripped:
                raise ReaderSchemaError(
                    _PROVIDER,
                    f"timestamp must not include fractional seconds (got {value!r})",
                )
            return stripped + "Z"
    raise ReaderSchemaError(
        _PROVIDER,
        f"timestamp must be RFC 3339 UTC ('Z' or '+00:00') or unix seconds (got {value!r})",
    )


@reader(_PROVIDER)
class OpenAIComplianceReader:
    """Reader for OpenAI decision events and organization audit log entries."""

    provider_name: str = _PROVIDER
    provider_description: str = (
        "OpenAI audit log reader. Ingests decision events and organization "
        "audit log entries ({'object': 'list', 'data': [...]} "
        "envelope or JSONL) and produces a Specora wire-spec evidence "
        "bundle. A moderation block is copied into "
        "records[].upstream_moderation. Offline, no "
        "network calls. Tested with synthetic records."
    )
    supported_schema_versions: tuple[str, ...] = _SUPPORTED_VERSIONS
    # Tested with synthetic records, not with an export taken from the provider.
    preview: bool = True

    def read(
        self,
        input_path: Path,
        *,
        key_id: str,
        public_key_path: Path | None = None,
        public_key_data: bytes | None = None,
        schema_version: str | None = None,
        strict: bool = True,
    ) -> ReadResult:
        """Ingest a file of OpenAI decision events or audit log entries.

        Args:
            input_path: Path to the export file. Accepts either the
                standard OpenAI list envelope
                (``{"object": "list", "data": [...], "has_more": bool}``)
                as a single JSON document, or JSON Lines with one event
                per line. A bare top-level JSON array is also accepted.
            key_id: Specora signing key ID to associate with the bundle.
            public_key_path: Accepted for interface symmetry with other
                readers but ignored: an event carries no signature of
                its own. When provided, a loud
                warning is surfaced in ``ReadResult.warnings`` matching
                the CloudTrail / Azure-CL pattern.
            schema_version: Optional override. If set, must be in
                ``supported_schema_versions``.
            strict: If True, the first malformed event fails the read.
                If False, malformed events are dropped with warnings.

        Returns:
            ReadResult with a canonical wire-spec bundle payload.

        Raises:
            ReaderIOError: input file missing or unreadable.
            ReaderSchemaError: schema mismatch (strict mode only).
        """
        public_key_notice: str | None = None
        if public_key_path is not None:
            public_key_notice = (
                f"--public-key {public_key_path!s} was provided but is ignored: "
                "an OpenAI event carries no signature of its own. "
                "The Specora signature of the bundle is what the verifier checks. "
                "See 'Integrity model' in docs/readers/openai-compliance.md."
            )

        input_path = Path(input_path)
        raw = read_input(input_path)

        effective_schema_version = schema_version or _SUPPORTED_VERSIONS[-1]
        if effective_schema_version not in _SUPPORTED_VERSIONS:
            raise ReaderSchemaError(
                _PROVIDER,
                f"unsupported schema_version {effective_schema_version!r} "
                f"(supported: {_SUPPORTED_VERSIONS})",
            )

        mapped_records: list[dict[str, Any]] = []
        warnings: list[str] = []
        events_in = self._extract_events(raw, strict=strict, warnings=warnings)
        counter = NotMappedCounter()
        seen_ids: set[Any] = set()

        for index, event in enumerate(events_in):
            outcome = self._map_event(event, index=index, strict=strict, seen_ids=seen_ids)
            counter.add_outcome(outcome)
            if outcome.warning is not None:
                warnings.append(outcome.warning)
            if outcome.mapped is not None:
                mapped_records.append(outcome.mapped)

        warnings.extend(counter.warnings())
        if public_key_notice is not None:
            warnings.append(public_key_notice)

        bundle_payload = self._build_bundle_payload(
            records=mapped_records,
            key_id=key_id,
            schema_version=effective_schema_version,
        )

        return ReadResult(
            provider=_PROVIDER,
            schema_version=effective_schema_version,
            record_count=len(mapped_records),
            bundle_payload=bundle_payload,
            upstream_key_id=None,
            warnings=tuple(warnings),
            not_mapped=counter.result(),
        )

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _extract_events(
        self, raw: str, *, strict: bool, warnings: list[str]
    ) -> list[dict[str, Any]]:
        stripped = raw.strip()
        if not stripped:
            return []
        # JSONL detection: multi-line where every non-empty line parses
        # as a JSON object. Fall through to single-document parsing if
        # the first non-empty line starts with '{' or '[' suggesting a
        # pretty-printed list envelope.
        if "\n" in stripped and not stripped.lstrip().startswith(("[", "{")):
            return self._parse_jsonl(raw, strict=strict)
        if "\n" in stripped:
            first_nonspace = stripped.lstrip()[0]
            if first_nonspace == "{":
                # Disambiguate: JSONL of objects vs a single JSON object.
                # If the raw text parses cleanly as one JSON document,
                # treat it as the list envelope.
                try:
                    parsed = loads_strict(stripped)
                except json.JSONDecodeError:
                    return self._parse_jsonl(raw, strict=strict)
                return self._extract_from_parsed(parsed, warnings)
        try:
            parsed = loads_strict(stripped)
        except json.JSONDecodeError as exc:
            raise ReaderSchemaError(_PROVIDER, f"input is not valid JSON: {exc.msg}") from exc
        return self._extract_from_parsed(parsed, warnings)

    @staticmethod
    def _extract_from_parsed(parsed: Any, warnings: list[str]) -> list[dict[str, Any]]:
        if isinstance(parsed, list):
            return parsed
        if isinstance(parsed, dict):
            if "data" in parsed:
                data = parsed["data"]
                if not isinstance(data, list):
                    raise ReaderSchemaError(_PROVIDER, "'data' must be a JSON array")
                if parsed.get("has_more") is True:
                    warnings.append(
                        "has_more is true, so the provider holds further entries that "
                        "this page does not contain"
                    )
                return data
            if "events" in parsed:
                events = parsed["events"]
                if not isinstance(events, list):
                    raise ReaderSchemaError(_PROVIDER, "'events' must be a JSON array")
                return events
            # A single bare event dict — treat as a one-element archive.
            if "id" in parsed and "type" in parsed:
                return [parsed]
        raise ReaderSchemaError(
            _PROVIDER,
            "input must be an OpenAI list envelope "
            "({'object': 'list', 'data': [...]}), a bare JSON array of "
            "events, a JSONL file, or a single event object with 'id' "
            "and 'type' fields",
        )

    def _parse_jsonl(self, raw: str, *, strict: bool) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        for lineno, value in json_lines(raw):
            if not isinstance(value, json.JSONDecodeError):
                events.append(value)
            else:
                if strict:
                    raise ReaderSchemaError(
                        _PROVIDER,
                        f"invalid JSON in JSONL line: {value.msg}",
                        line=lineno,
                    ) from value
                # Non-strict: surface malformed lines as sentinels that
                # _map_event will turn into warnings.
                events.append({"__malformed__": True, "__lineno__": lineno})
        return events

    def _map_event(
        self,
        event: Any,
        *,
        index: int,
        strict: bool,
        seen_ids: set[Any],
    ) -> RecordOutcome:
        location = f"event[{index}]"
        if isinstance(event, dict) and event.get("__malformed__") is True:
            lineno = event.get("__lineno__", index)
            return RecordOutcome(
                mapped=None,
                warning=f"{location}: malformed JSONL at line {lineno}",
            )
        if not isinstance(event, dict):
            if strict:
                raise ReaderSchemaError(_PROVIDER, f"{location} is not a JSON object")
            return RecordOutcome(mapped=None, warning=f"{location}: not a JSON object")

        mapped: dict[str, Any] | None = None
        try:
            with value_errors_named(_PROVIDER):
                if _is_audit_log(event):
                    _check_audit_log(event)
                else:
                    mapped = self._map_event_strict(event)
        except ReaderSchemaError as exc:
            if strict:
                raise
            return RecordOutcome(mapped=None, warning=f"{location}: {exc.detail}")

        record_id = mapped["id"] if mapped is not None else event["id"]
        # A pair is never equal to an id, so a counted record never stands in the
        # way of one that can be mapped.
        seen_key = record_id if mapped is not None else ("counted", record_id)
        if seen_key in seen_ids:
            return RecordOutcome(
                mapped=None,
                warning=(f"{location}: duplicate event id {record_id!r} (first occurrence wins)"),
                reason=REASON_DUPLICATE,
            )
        seen_ids.add(seen_key)
        if mapped is None:
            return RecordOutcome(
                mapped=None,
                reason=REASON_FIELDS_NOT_IN_RECORD,
                kind=event["type"],
                missing=("model", "decision", "context.hash"),
            )
        return RecordOutcome(mapped=mapped, warning=None)

    def _map_event_strict(self, event: dict[str, Any]) -> dict[str, Any]:
        for field_name in _REQUIRED_EVENT_FIELDS:
            if field_name not in event:
                raise ReaderSchemaError(_PROVIDER, f"missing required field {field_name!r}")
        decision = event["decision"]
        if not isinstance(decision, dict):
            raise ReaderSchemaError(_PROVIDER, "decision must be a JSON object")
        if "outcome" not in decision:
            raise ReaderSchemaError(_PROVIDER, "decision.outcome missing")
        policy_refs_raw = decision.get("policy_ids", decision.get("policy_refs", []))
        if not isinstance(policy_refs_raw, list):
            raise ReaderSchemaError(_PROVIDER, "decision.policy_ids must be a JSON array")

        outcome = _map_outcome(decision["outcome"])

        context_hash = event["content_hash"]
        if (
            not isinstance(context_hash, str)
            or not context_hash.startswith("sha256:")
            or len(context_hash) != len("sha256:") + 64
        ):
            raise ReaderSchemaError(
                _PROVIDER,
                f"content_hash must be 'sha256:<64-hex>' (got {context_hash!r})",
            )

        timestamp = _normalize_timestamp(event["effective_at"])
        model_name, model_version = _split_model_id(event["model"])

        event_id = event["id"]
        if not isinstance(event_id, str) or not event_id:
            raise ReaderSchemaError(
                _PROVIDER, f"event id must be a non-empty string (got {event_id!r})"
            )

        mapped: dict[str, Any] = {
            "id": event_id,
            "timestamp": timestamp,
            "upstream_event_type": str(event["type"]),
            "model": {"name": model_name, "version": model_version},
            "decision": {
                "outcome": outcome,
                "policy_refs": [str(p) for p in policy_refs_raw],
            },
            "context": {"hash": context_hash},
            "upstream_signature": {
                "absent_per_record": True,
                "integrity_mechanism": "openai-compliance-api-tls-attested",
            },
        }

        request_id = event.get("request_id")
        if isinstance(request_id, str) and request_id:
            mapped["upstream_request_id"] = request_id

        project_id = event.get("project_id")
        if isinstance(project_id, str) and project_id:
            mapped["upstream_project_id"] = project_id

        moderation = event.get("moderation")
        if isinstance(moderation, dict) and moderation:
            mapped["upstream_moderation"] = self._normalize_moderation(moderation)

        return mapped

    @staticmethod
    def _normalize_moderation(moderation: dict[str, Any]) -> dict[str, Any]:
        """Preserve the OpenAI moderation block verbatim, sorted keys only.

        Canonicalization is handled by canonical_json_bytes at bundle
        serialization time; we just make sure nested dict keys are
        deterministically ordered in our own structure for clarity.
        """
        normalized: dict[str, Any] = {}
        for key in sorted(moderation):
            normalized[key] = moderation[key]
        return normalized

    @staticmethod
    def _build_bundle_payload(
        *, records: list[dict[str, Any]], key_id: str, schema_version: str
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "metadata": {
                "provider": _PROVIDER,
                "reader": "specora_verify.readers.openai_compliance",
                "reader_version": "1.0.0",
                "key_id": key_id,
                "upstream_schema_version": schema_version,
                "record_count": len(records),
            },
            "records": records,
        }
        payload["metadata"]["content_hash"] = "sha256:" + sha256_hex(
            canonical_json_bytes({"records": records})
        )
        return payload


__all__ = ["OpenAIComplianceReader"]
