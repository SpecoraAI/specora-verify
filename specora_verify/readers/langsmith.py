"""LangSmith run reader.

Reads two forms of run:

* Runs as the run API returns them, the form in LangSmith's documentation. They
  state no evaluation outcome and no content hash, so they are counted in
  ``ReadResult.not_mapped``.
* Runs with an evaluation outcome and a content hash. They are mapped onto the
  Specora wire-spec evidence-bundle shape. Feedback entries, token usage and cost
  are copied when present.

The reader never talks to the provider: it reads a file the customer has already
exported. It has been tested with synthetic records only.

See ``docs/readers/langsmith.md``.

Upstream integrity model. A run carries no signature of its own. The reader sets
``upstream_signature`` on each mapped record to the "absent-per-record"
descriptor:

    {
        "absent_per_record": true,
        "integrity_mechanism": "langsmith-fleet-api-tls-attested",
    }

which matches the CloudTrail, Azure CL, and OpenAI conventions.

Schema mapping (upstream → Specora wire spec):

    id                        → records[].id
    start_time                → records[].timestamp       (RFC 3339 UTC "Z")
    name                      → records[].upstream_run_name
    run_type                  → records[].upstream_run_type
    session_id                → records[].upstream_session_id
    extra.invocation_params
        .model_name           → records[].model.name
    model_version (or split)  → records[].model.version
    evaluation.outcome        → records[].decision.outcome (enum-mapped)
    evaluation.rule_ids       → records[].decision.policy_refs
    content_hash              → records[].context.hash     ("sha256:...")
    feedback[]                → records[].upstream_feedback
    token_usage               → records[].upstream_token_usage
    total_cost                → records[].upstream_cost
    (absent)                  → records[].upstream_signature (absent descriptor)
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
    is_iso_time,
    json_lines,
    read_input,
    stand_in_warning,
    value_errors_named,
)

_PROVIDER = "langsmith"
_SUPPORTED_VERSIONS: tuple[str, ...] = ("langsmith-fleet-v1",)
_VALID_WIRE_DECISIONS = frozenset({"approved", "rejected", "deferred", "escalated"})
_REQUIRED_RUN_FIELDS: tuple[str, ...] = (
    "id",
    "run_type",
    "start_time",
    "status",
    "evaluation",
    "content_hash",
)
_RUN_TYPE_ALLOWLIST = frozenset(
    {"chain", "llm", "tool", "retriever", "prompt", "parser", "embedding"}
)
# LangSmith model names may carry a date suffix like "claude-3-5-sonnet-20241022"
# or "gpt-4o-2024-08-06". Split it off as version.
_MODEL_NAME_DATE_RE = re.compile(r"^(?P<name>.+?)-(?P<version>\d{4}(?:-?\d{2}){1,2}(?:-.*)?)$")


def _stated_model(run: dict[str, Any]) -> str:
    """The model a run names, in its own field or nested in ``extra`` or ``serialized``."""
    stated = run.get("model_name", "")
    extra = run.get("extra")
    if not stated and isinstance(extra, dict):
        invocation_params = extra.get("invocation_params")
        if isinstance(invocation_params, dict):
            stated = invocation_params.get("model_name", "") or invocation_params.get("model", "")
    if not stated and isinstance(run.get("serialized"), dict):
        stated = run["serialized"].get("kwargs", {}).get("model_name", "")
    return str(stated) if stated else ""


def _map_outcome(raw: Any) -> str:
    """Collapse LangSmith evaluation outcomes into the wire-spec enum.

    LangSmith evaluation rules produce verdicts like ``pass``,
    ``fail``, ``needs_review``, etc. Map them to the canonical set.
    """
    if not isinstance(raw, str):
        raise ReaderSchemaError(
            _PROVIDER,
            f"evaluation.outcome must be a string (got {type(raw).__name__})",
        )
    normalized = raw.strip().lower()
    if normalized in _VALID_WIRE_DECISIONS:
        return normalized
    if normalized in {"pass", "passed", "correct", "ok", "success", "allow", "allowed"}:
        return "approved"
    if normalized in {"fail", "failed", "incorrect", "block", "blocked", "error", "reject"}:
        return "rejected"
    if normalized in {"pending", "needs_review", "review", "flagged", "unknown"}:
        return "deferred"
    if normalized in {"escalate", "escalated", "manual_review"}:
        return "escalated"
    raise ReaderSchemaError(
        _PROVIDER,
        f"could not map LangSmith evaluation outcome {raw!r} to wire-spec enum "
        f"(expected one of {sorted(_VALID_WIRE_DECISIONS)} or a known alias)",
    )


def _is_api_run(run: dict[str, Any]) -> bool:
    """True for a run as the run API returns it.

    Such a run holds inputs, outputs, times and feedback statistics. It holds no
    evaluation outcome and no content hash. A feedback score is a measurement
    and is not read as an approval or a rejection.
    """
    return not any(name in run for name in ("evaluation", "content_hash")) and all(
        name in run for name in ("id", "run_type")
    )


def _check_api_run(run: dict[str, Any]) -> None:
    for name in ("id", "run_type"):
        if not isinstance(run[name], str) or not run[name]:
            raise ReaderSchemaError(_PROVIDER, f"run {name} must be a non-empty string")
    if "start_time" in run and not is_iso_time(run["start_time"], zone_required=False):
        raise ReaderSchemaError(_PROVIDER, "run start_time must be an ISO 8601 date and time")


def _api_run_names_model(run: dict[str, Any]) -> bool:
    extra = run.get("extra")
    metadata = extra.get("metadata") if isinstance(extra, dict) else None
    name = metadata.get("ls_model_name") if isinstance(metadata, dict) else None
    return isinstance(name, str) and bool(name)


def _split_model_name(model_name: str) -> tuple[str, str]:
    """Split a model name into (name, version)."""
    if not isinstance(model_name, str) or not model_name:
        return "", ""
    match = _MODEL_NAME_DATE_RE.match(model_name)
    if match:
        return match.group("name"), match.group("version")
    return model_name, ""


def _normalize_timestamp(value: Any) -> str:
    """Accept RFC 3339 Z / +00:00 strings and ISO strings."""
    if isinstance(value, (int, float)):
        dt = datetime.fromtimestamp(float(value), tz=UTC)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, str):
        if value.endswith("Z"):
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
class LangSmithReader:
    """Reader for LangSmith runs."""

    provider_name: str = _PROVIDER
    provider_description: str = (
        "LangSmith run reader. Ingests "
        "runs ({'runs': [...]} envelope, bare JSON array, or JSONL) "
        "and produces a Specora wire-spec evidence bundle. Feedback scores "
        "and human annotations are copied into "
        "records[].upstream_feedback. Offline, no network calls. "
        "Tested with synthetic records."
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
        """Ingest LangSmith runs.

        Args:
            input_path: Path to the export file. Accepts:
                - ``{"runs": [...]}`` envelope
                - Bare JSON array of run objects
                - JSON Lines (one run per line)
                - A single run object with ``id`` and ``run_type``
            key_id: Specora signing key ID to associate with the bundle.
            public_key_path: Accepted for interface symmetry with other
                readers but ignored: a run carries no signature of its own.
            schema_version: Optional override. If set, must be in
                ``supported_schema_versions``.
            strict: If True, the first malformed run fails the read.
                If False, malformed runs are dropped with warnings.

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
                "a LangSmith run carries no signature of its own. "
                "The Specora signature of the bundle is what the verifier checks. "
                "See 'Integrity model' in docs/readers/langsmith.md."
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
        runs_in = self._extract_runs(raw, strict=strict, warnings=warnings)
        counter = NotMappedCounter()
        seen_ids: set[Any] = set()

        for index, run in enumerate(runs_in):
            outcome = self._map_run(run, index=index, strict=strict, seen_ids=seen_ids)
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

    def _extract_runs(self, raw: str, *, strict: bool, warnings: list[str]) -> list[dict[str, Any]]:
        stripped = raw.strip()
        if not stripped:
            return []
        # JSONL detection: multi-line where first non-empty char is not
        # '[' or '{' suggesting a pretty-printed single document.
        if "\n" in stripped and not stripped.lstrip().startswith(("[", "{")):
            return self._parse_jsonl(raw, strict=strict)
        if "\n" in stripped:
            first_nonspace = stripped.lstrip()[0]
            if first_nonspace == "{":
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
            if "runs" in parsed:
                runs = parsed["runs"]
                if not isinstance(runs, list):
                    raise ReaderSchemaError(_PROVIDER, "'runs' must be a JSON array")
                cursors = parsed.get("cursors")
                if isinstance(cursors, dict) and cursors.get("next"):
                    warnings.append(
                        "the response names a next page, so the provider holds further "
                        "runs that this page does not contain"
                    )
                return runs
            if "data" in parsed:
                data = parsed["data"]
                if not isinstance(data, list):
                    raise ReaderSchemaError(_PROVIDER, "'data' must be a JSON array")
                return data
            # A single bare run object.
            if "id" in parsed and "run_type" in parsed:
                return [parsed]
        raise ReaderSchemaError(
            _PROVIDER,
            "input must be a LangSmith run envelope "
            "({'runs': [...]}), a bare JSON array of runs, "
            "a JSONL file, or a single run object with 'id' "
            "and 'run_type' fields",
        )

    def _parse_jsonl(self, raw: str, *, strict: bool) -> list[dict[str, Any]]:
        runs: list[dict[str, Any]] = []
        for lineno, value in json_lines(raw):
            if not isinstance(value, json.JSONDecodeError):
                runs.append(value)
            else:
                if strict:
                    raise ReaderSchemaError(
                        _PROVIDER,
                        f"invalid JSON in JSONL line: {value.msg}",
                        line=lineno,
                    ) from value
                runs.append({"__malformed__": True, "__lineno__": lineno})
        return runs

    def _map_run(
        self,
        run: Any,
        *,
        index: int,
        strict: bool,
        seen_ids: set[Any],
    ) -> RecordOutcome:
        location = f"run[{index}]"
        if isinstance(run, dict) and run.get("__malformed__") is True:
            lineno = run.get("__lineno__", index)
            return RecordOutcome(
                mapped=None,
                warning=f"{location}: malformed JSONL at line {lineno}",
            )
        if not isinstance(run, dict):
            if strict:
                raise ReaderSchemaError(_PROVIDER, f"{location} is not a JSON object")
            return RecordOutcome(mapped=None, warning=f"{location}: not a JSON object")

        mapped: dict[str, Any] | None = None
        try:
            with value_errors_named(_PROVIDER):
                if _is_api_run(run):
                    _check_api_run(run)
                else:
                    mapped = self._map_run_strict(run)
        except ReaderSchemaError as exc:
            if strict:
                raise
            return RecordOutcome(mapped=None, warning=f"{location}: {exc.detail}")

        record_id = mapped["id"] if mapped is not None else run["id"]
        # A pair is never equal to an id, so a counted record never stands in the
        # way of one that can be mapped.
        seen_key = record_id if mapped is not None else ("counted", record_id)
        if seen_key in seen_ids:
            return RecordOutcome(
                mapped=None,
                warning=(f"{location}: duplicate run id {record_id!r} (first occurrence wins)"),
                reason=REASON_DUPLICATE,
            )
        seen_ids.add(seen_key)
        if mapped is None:
            missing = ("decision", "context.hash")
            return RecordOutcome(
                mapped=None,
                reason=REASON_FIELDS_NOT_IN_RECORD,
                kind=run["run_type"],
                missing=missing if _api_run_names_model(run) else ("model", *missing),
            )
        return RecordOutcome(
            mapped=mapped,
            warning=stand_in_warning(
                location, ("model", _stated_model(run), mapped["model"]["name"])
            ),
        )

    def _map_run_strict(self, run: dict[str, Any]) -> dict[str, Any]:
        for field_name in _REQUIRED_RUN_FIELDS:
            if field_name not in run:
                raise ReaderSchemaError(_PROVIDER, f"missing required field {field_name!r}")

        evaluation = run["evaluation"]
        if not isinstance(evaluation, dict):
            raise ReaderSchemaError(_PROVIDER, "evaluation must be a JSON object")
        if "outcome" not in evaluation:
            raise ReaderSchemaError(_PROVIDER, "evaluation.outcome missing")
        policy_refs_raw = evaluation.get("rule_ids", evaluation.get("policy_refs", []))
        if not isinstance(policy_refs_raw, list):
            raise ReaderSchemaError(_PROVIDER, "evaluation.rule_ids must be a JSON array")

        outcome = _map_outcome(evaluation["outcome"])

        content_hash = run["content_hash"]
        if (
            not isinstance(content_hash, str)
            or not content_hash.startswith("sha256:")
            or len(content_hash) != len("sha256:") + 64
        ):
            raise ReaderSchemaError(
                _PROVIDER,
                f"content_hash must be 'sha256:<64-hex>' (got {content_hash!r})",
            )

        timestamp = _normalize_timestamp(run["start_time"])

        run_id = run["id"]
        if not isinstance(run_id, str) or not run_id:
            raise ReaderSchemaError(
                _PROVIDER, f"run id must be a non-empty string (got {run_id!r})"
            )

        run_type = run["run_type"]
        if not isinstance(run_type, str) or run_type not in _RUN_TYPE_ALLOWLIST:
            raise ReaderSchemaError(
                _PROVIDER,
                f"run_type must be one of {sorted(_RUN_TYPE_ALLOWLIST)} (got {run_type!r})",
            )

        model_name, model_version = _split_model_name(_stated_model(run))
        # Allow explicit model_version override.
        explicit_version = run.get("model_version")
        if isinstance(explicit_version, str) and explicit_version:
            model_version = explicit_version

        # If no model name found at all, use run_type as fallback so the
        # model.name field is never empty (schema requires minLength 1).
        if not model_name:
            model_name = f"langsmith-{run_type}"

        mapped: dict[str, Any] = {
            "id": run_id,
            "timestamp": timestamp,
            "upstream_run_name": str(run.get("name", "")),
            "upstream_run_type": run_type,
            "model": {"name": model_name, "version": model_version},
            "decision": {
                "outcome": outcome,
                "policy_refs": [str(p) for p in policy_refs_raw],
            },
            "context": {"hash": content_hash},
            "upstream_signature": {
                "absent_per_record": True,
                "integrity_mechanism": "langsmith-fleet-api-tls-attested",
            },
        }

        # Optional session ID.
        session_id = run.get("session_id")
        if isinstance(session_id, str) and session_id:
            mapped["upstream_session_id"] = session_id

        # First-class field: feedback scores / human annotations.
        feedback = run.get("feedback")
        if isinstance(feedback, list) and feedback:
            mapped["upstream_feedback"] = self._normalize_feedback(feedback)

        # Token usage.
        token_usage = run.get("token_usage")
        if isinstance(token_usage, dict) and token_usage:
            mapped["upstream_token_usage"] = {k: v for k, v in sorted(token_usage.items())}

        # Cost.
        total_cost = run.get("total_cost")
        if total_cost is not None and isinstance(total_cost, (int, float)):
            mapped["upstream_cost"] = float(total_cost)

        return mapped

    @staticmethod
    def _normalize_feedback(feedback: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Preserve LangSmith feedback entries, sorted for determinism."""
        normalized: list[dict[str, Any]] = []
        for entry in feedback:
            if not isinstance(entry, dict):
                continue
            item: dict[str, Any] = {}
            for key in sorted(entry):
                item[key] = entry[key]
            normalized.append(item)
        # Sort by (key, score) for deterministic ordering.
        normalized.sort(key=lambda e: (e.get("key", ""), e.get("score", 0)))
        return normalized

    @staticmethod
    def _build_bundle_payload(
        *, records: list[dict[str, Any]], key_id: str, schema_version: str
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "metadata": {
                "provider": _PROVIDER,
                "reader": "specora_verify.readers.langsmith",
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


__all__ = ["LangSmithReader"]
