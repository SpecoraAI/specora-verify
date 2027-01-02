"""Anthropic Compliance API reader.

Reads two forms of record:

* Activity Feed entries, the form Anthropic documents. They say who did what and
  hold no context hash, so they are counted in ``ReadResult.not_mapped``.
* Signed decision records, one JSON object per line, schema version "1.0". They
  are mapped onto the Specora wire-spec evidence-bundle shape.

The reader never talks to the provider: it reads a file the customer has already
exported. It has been tested with synthetic records only.

See ``docs/readers/anthropic.md``.

Mapping of a signed decision record (upstream → Specora wire spec):

    record_id         → bundle.records[].id
    timestamp         → bundle.records[].timestamp          (RFC 3339 UTC "Z")
    request_id        → bundle.records[].upstream_request_id
    model             → bundle.records[].model.name
    model_version     → bundle.records[].model.version
    decision          → bundle.records[].decision.outcome   (enum-validated)
    policy_refs       → bundle.records[].decision.policy_refs
    context_hash      → bundle.records[].context.hash       ("sha256:..." validated)
    signature.*       → bundle.records[].upstream_signature.*
    schema_version    → bundle.metadata.upstream_schema_version
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from functools import partial
from pathlib import Path
from typing import Any

from specora_verify.canonical import canonical_json_bytes
from specora_verify.errors import (
    CryptoUnavailableError,
    ReaderCryptoError,
    ReaderIOError,
    ReaderSchemaError,
)
from specora_verify.hash import sha256_hex
from specora_verify.jsonload import loads_strict
from specora_verify.readers import ReadResult, reader
from specora_verify.readers.not_mapped import (
    REASON_DUPLICATE,
    REASON_FIELDS_NOT_IN_RECORD,
    REASON_OTHER_SUBJECT,
    NotMappedCounter,
    RecordOutcome,
    is_iso_time,
    json_lines,
    read_input,
    stand_in_warning,
    value_errors_named,
)

_SUPPORTED_VERSIONS: tuple[str, ...] = ("1.0",)
_VALID_DECISIONS = frozenset({"approved", "rejected", "deferred", "escalated"})
_REQUIRED_RECORD_FIELDS = (
    "record_id",
    "timestamp",
    "request_id",
    "model",
    "model_version",
    "decision",
    "policy_refs",
    "context_hash",
    "schema_version",
)
_PROVIDER = "anthropic"
# Fields every entry of the Activity Feed has, whatever its type.
_ACTIVITY_FIELDS = ("id", "created_at", "type", "actor")
# The type of an activity that reports a refused model request. Its name states
# the decision, so the decision is not named as missing.
_REFUSED_REQUEST_TYPE = "inference_hooks_request_denied"


def _is_activity(record: dict[str, Any]) -> bool:
    """True for an Activity Feed entry, False for the signed decision record."""
    return "record_id" not in record and all(name in record for name in _ACTIVITY_FIELDS)


def _is_activity_page(value: Any) -> bool:
    """True for one response page of the Activity Feed."""
    return (
        isinstance(value, dict)
        and isinstance(value.get("data"), list)
        and "id" not in value
        and "record_id" not in value
    )


def _single_document(raw: str) -> Any:
    """The JSON value when the whole input is one value over several lines, or one array.

    ``None`` when the input is read line by line: JSON Lines, a page or record on one
    line, and a file whose lines hold more decision records than the document does.
    """
    values = [value for _, value in json_lines(raw)]
    first = values[0] if values else None
    if len(values) == 1 and isinstance(first, list):
        return first
    if not isinstance(first, json.JSONDecodeError):
        return None
    try:
        document = loads_strict(raw)
    except json.JSONDecodeError:
        return None  # Not one document either: the line reader names the line.
    if _is_activity_page(document):
        in_document = document["data"]
    else:
        in_document = document if isinstance(document, list) else [document]
    if _count_decision_records(in_document) < _count_decision_records(values):
        return None
    return document


def _count_decision_records(values: list[Any]) -> int:
    return sum(isinstance(value, dict) and "record_id" in value for value in values)


def _ed25519_verify(public_key_bytes: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature with whichever backend is installed.

    Raises CryptoUnavailableError when no backend is available. A small-order
    or malformed public key never verifies.
    """
    from specora_verify.weak_keys import weak_ed25519_key_reason

    if weak_ed25519_key_reason(public_key_bytes) is not None:
        _require_any_backend()
        return False
    try:
        from nacl.exceptions import BadSignatureError
        from nacl.signing import VerifyKey
    except ImportError:
        pass
    else:
        try:
            VerifyKey(public_key_bytes).verify(message, signature)
            return True
        except (BadSignatureError, ValueError):
            return False

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise CryptoUnavailableError("Upstream signature verification") from exc
    try:
        Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def _require_any_backend() -> None:
    """Raise CryptoUnavailableError unless PyNaCl or cryptography is importable."""
    import importlib.util

    if (
        importlib.util.find_spec("nacl") is None
        and importlib.util.find_spec("cryptography") is None
    ):
        raise CryptoUnavailableError("Upstream signature verification")


@reader(_PROVIDER)
class AnthropicReader:
    """Reader for signed decision records and Activity Feed entries."""

    provider_name: str = _PROVIDER
    provider_description: str = (
        "Anthropic Compliance API reader. Ingests signed decision records "
        "(JSONL) and Activity Feed pages, and produces a Specora "
        "wire-spec evidence bundle. Offline, no network calls."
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
        """Ingest signed decision records or Activity Feed entries.

        Args:
            input_path: Path to a file with one record or page per line, or
                with one JSON document: a record, a page, or an array of records.
            key_id: Specora signing key ID to associate with the bundle.
            public_key_path: Optional Ed25519 public key for verifying the
                upstream per-record signatures. If provided, every record's
                `signature.value` is verified against it; a failure raises
                ReaderCryptoError in strict mode or emits a warning and
                drops the record in non-strict mode.
            schema_version: Optional override for the expected upstream
                schema version. If None, each record's declared
                `schema_version` is used directly.
            strict: If True, the first malformed record fails the whole
                read. If False, malformed records are dropped and recorded
                in ReadResult.warnings.

        Returns:
            ReadResult with a canonical wire-spec bundle payload.

        Raises:
            ReaderIOError: input file missing or unreadable.
            ReaderSchemaError: schema mismatch (strict mode only).
            ReaderCryptoError: upstream signature verification failed
                (strict mode only, and only when public_key_path is set).
        """
        input_path = Path(input_path)
        raw = read_input(input_path)

        # A caller that pinned the key by fingerprint passes the bytes it
        # hashed, so the key checked against the pin is the key used.
        if public_key_data is not None:
            public_key_bytes: bytes | None = self._parse_public_key(
                public_key_data, public_key_path or "--public-key"
            )
        elif public_key_path:
            public_key_bytes = self._load_public_key(public_key_path)
        else:
            public_key_bytes = None

        mapped_records: list[dict[str, Any]] = []
        warnings: list[str] = []
        counter = NotMappedCounter()
        seen_ids: set[Any] = set()
        upstream_key_id: str | None = None
        observed_schema_version: str | None = None

        outcomes = self._outcomes(
            raw,
            strict=strict,
            seen_ids=seen_ids,
            public_key_bytes=public_key_bytes,
            forced_schema_version=schema_version,
            warnings=warnings,
        )
        for outcome in outcomes:
            counter.add_outcome(outcome)
            if outcome.warning is not None:
                warnings.append(outcome.warning)
            if outcome.mapped is not None:
                record = outcome.mapped
                mapped_records.append(record)
                if observed_schema_version is None:
                    observed_schema_version = record["_schema_version"]
                if upstream_key_id is None:
                    sig = record.get("upstream_signature")
                    if isinstance(sig, dict):
                        upstream_key_id = sig.get("key_id")

        warnings.extend(counter.warnings())

        # Strip internal bookkeeping fields before emission.
        for record in mapped_records:
            record.pop("_schema_version", None)

        effective_schema_version = observed_schema_version or (
            schema_version or _SUPPORTED_VERSIONS[-1]
        )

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
            upstream_key_id=upstream_key_id,
            warnings=tuple(warnings),
            not_mapped=counter.result(),
        )

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _outcomes(
        self,
        raw: str,
        *,
        strict: bool,
        seen_ids: set[Any],
        public_key_bytes: bytes | None,
        forced_schema_version: str | None,
        warnings: list[str],
    ) -> Iterator[RecordOutcome]:
        """Yield one outcome per record of the input, in input order.

        The input is JSON Lines (one record, one activity or one page per
        line), or one Activity Feed page or activity written over several lines.
        """
        map_record = partial(
            self._map_line,
            strict=strict,
            seen_ids=seen_ids,
            public_key_bytes=public_key_bytes,
            forced_schema_version=forced_schema_version,
        )
        document = _single_document(raw)
        values: Iterator[tuple[str, int | None, Any]]
        if isinstance(document, list):
            values = ((f"record[{i}]", None, value) for i, value in enumerate(document))
        elif document is not None:
            values = iter([("record", None, document)])
        else:
            values = self._values(raw, strict=strict)
        for where, lineno, value, of_page in self._entries(values, warnings=warnings):
            if isinstance(value, RecordOutcome):
                yield value
            elif isinstance(value, dict) and "record_id" in value:
                yield map_record(value, where=where, lineno=lineno)
            elif of_page or (isinstance(value, dict) and _is_activity(value)):
                yield self._map_activity(value, where=where, strict=strict, seen_ids=seen_ids)
            else:
                yield map_record(value, where=where, lineno=lineno)

    @staticmethod
    def _entries(
        values: Iterator[tuple[str, int | None, Any]], *, warnings: list[str]
    ) -> Iterator[tuple[str, int | None, Any, bool]]:
        """The values one by one, with the entries of a page in place of the page."""
        for where, lineno, value in values:
            if not _is_activity_page(value):
                yield where, lineno, value, False
                continue
            for index, entry in enumerate(value["data"]):
                yield f"{where} data[{index}]", lineno, entry, True
            if value.get("has_more") is True:
                warnings.append(
                    f"{where}: has_more is true, so the provider holds further entries that "
                    "this page does not contain"
                )

    @staticmethod
    def _values(raw: str, *, strict: bool) -> Iterator[tuple[str, int | None, Any]]:
        """The value of each line, or the outcome for a line that is not JSON."""
        for lineno, value in json_lines(raw):
            where = f"line {lineno}"
            if isinstance(value, json.JSONDecodeError):
                if strict:
                    raise ReaderSchemaError(
                        _PROVIDER, f"invalid JSON: {value.msg}", line=lineno
                    ) from value
                value = RecordOutcome(mapped=None, warning=f"{where}: invalid JSON ({value.msg})")
            yield where, lineno, value

    @staticmethod
    def _map_activity(entry: Any, *, where: str, strict: bool, seen_ids: set[Any]) -> RecordOutcome:
        """Count one Activity Feed entry.

        An activity says who did what and when. It holds no context hash, and
        for most types no model and no decision about a model request, so it is
        not turned into a bundle record, and nothing is filled in for it.
        """
        problem = None
        if not isinstance(entry, dict):
            problem = "not a JSON object"
        elif absent := [name for name in _ACTIVITY_FIELDS if name not in entry]:
            problem = f"activity missing required field {absent[0]!r}"
        elif not isinstance(entry["id"], str) or not entry["id"]:
            problem = "activity id must be a non-empty string"
        elif not isinstance(entry["type"], str) or not entry["type"]:
            problem = "activity type must be a non-empty string"
        elif not is_iso_time(entry["created_at"]):
            problem = "activity created_at must be an RFC 3339 time with a zone"
        elif not isinstance(entry["actor"], dict):
            problem = "activity actor must be a JSON object"
        if problem is not None:
            if strict:
                raise ReaderSchemaError(_PROVIDER, f"{where}: {problem}")
            return RecordOutcome(mapped=None, warning=f"{where}: {problem}")

        # A pair is never equal to an id, so a counted activity never stands in
        # the way of a record that can be mapped.
        seen_key = ("counted", entry["id"])
        if seen_key in seen_ids:
            return RecordOutcome(
                mapped=None,
                warning=f"{where}: duplicate activity id {entry['id']!r} (first occurrence wins)",
                reason=REASON_DUPLICATE,
            )
        seen_ids.add(seen_key)
        if "decision" in entry:
            # An administrator's answer, or an abuse check at sign-in: a decision,
            # and not one about a model request.
            return RecordOutcome(mapped=None, reason=REASON_OTHER_SUBJECT, kind=entry["type"])
        missing: tuple[str, ...] = ("context.hash",)
        if entry["type"] != _REFUSED_REQUEST_TYPE:
            missing = ("decision", *missing)
        if not isinstance(entry.get("model"), str):
            missing = ("model", *missing)
        return RecordOutcome(
            mapped=None,
            reason=REASON_FIELDS_NOT_IN_RECORD,
            kind=entry["type"],
            missing=missing,
        )

    def _map_line(
        self,
        record: Any,
        *,
        where: str,
        lineno: int | None,
        strict: bool,
        seen_ids: set[Any],
        public_key_bytes: bytes | None,
        forced_schema_version: str | None,
    ) -> RecordOutcome:
        if not isinstance(record, dict):
            if strict:
                raise ReaderSchemaError(_PROVIDER, "record is not a JSON object", line=lineno)
            return RecordOutcome(mapped=None, warning=f"{where}: record is not a JSON object")

        try:
            self._validate_record_shape(record, lineno=lineno)
        except ReaderSchemaError as exc:
            if strict:
                raise
            return RecordOutcome(mapped=None, warning=f"{where}: {exc.detail}")

        try:
            with value_errors_named(_PROVIDER):
                return self._map_checked(
                    record,
                    where=where,
                    lineno=lineno,
                    strict=strict,
                    seen_ids=seen_ids,
                    public_key_bytes=public_key_bytes,
                    forced_schema_version=forced_schema_version,
                )
        except ReaderSchemaError as exc:
            if strict:
                raise
            return RecordOutcome(mapped=None, warning=f"{where}: {exc.detail}")

    def _map_checked(
        self,
        record: dict[str, Any],
        *,
        where: str,
        lineno: int | None,
        strict: bool,
        seen_ids: set[Any],
        public_key_bytes: bytes | None,
        forced_schema_version: str | None,
    ) -> RecordOutcome:
        version = forced_schema_version or record["schema_version"]
        if version not in _SUPPORTED_VERSIONS:
            if strict:
                raise ReaderSchemaError(
                    _PROVIDER,
                    f"unsupported schema_version {version!r} (supported: {_SUPPORTED_VERSIONS})",
                    line=lineno,
                )
            return RecordOutcome(
                mapped=None,
                warning=f"{where}: unsupported schema_version {version!r}",
            )

        record_id = record["record_id"]
        if record_id in seen_ids:
            return RecordOutcome(
                mapped=None,
                warning=f"{where}: duplicate record_id {record_id!r} (first occurrence wins)",
                reason=REASON_DUPLICATE,
            )
        seen_ids.add(record_id)

        try:
            mapped = self._map_record(record)
        except ReaderSchemaError as exc:
            if strict:
                exc.line = lineno
                raise
            return RecordOutcome(mapped=None, warning=f"{where}: {exc.detail}")

        signature = record.get("signature")
        if signature is None:
            if strict:
                raise ReaderSchemaError(_PROVIDER, "missing upstream signature", line=lineno)
            return RecordOutcome(mapped=None, warning=f"{where}: missing upstream signature")

        if public_key_bytes is not None:
            try:
                self._verify_upstream_signature(record, signature, public_key_bytes)
            except ReaderCryptoError as exc:
                if strict:
                    raise
                return RecordOutcome(mapped=None, warning=f"{where}: {exc.detail}")

        mapped["_schema_version"] = version
        name = mapped["model"]["name"]
        return RecordOutcome(
            mapped=mapped,
            warning=stand_in_warning(
                where, ("record_id", mapped["id"], mapped["id"]), ("model", name, name)
            ),
        )

    def _validate_record_shape(self, record: dict[str, Any], *, lineno: int | None) -> None:
        for field_name in _REQUIRED_RECORD_FIELDS:
            if field_name not in record:
                raise ReaderSchemaError(
                    _PROVIDER, f"missing required field {field_name!r}", line=lineno
                )
        if not isinstance(record["policy_refs"], list):
            raise ReaderSchemaError(_PROVIDER, "policy_refs must be a JSON array", line=lineno)

    def _map_record(self, record: dict[str, Any]) -> dict[str, Any]:
        decision = record["decision"]
        if decision not in _VALID_DECISIONS:
            raise ReaderSchemaError(
                _PROVIDER,
                f"invalid decision outcome {decision!r} "
                f"(expected one of {sorted(_VALID_DECISIONS)})",
            )

        context_hash = record["context_hash"]
        if not isinstance(context_hash, str) or not context_hash.startswith("sha256:"):
            raise ReaderSchemaError(
                _PROVIDER,
                f"context_hash must start with 'sha256:' (got {context_hash!r})",
            )

        timestamp = self._normalize_timestamp(record["timestamp"])

        signature = record.get("signature") or {}
        upstream_signature: dict[str, Any] = {}
        if signature:
            alg = signature.get("alg", "")
            if alg and alg != "ed25519":
                raise ReaderSchemaError(
                    _PROVIDER,
                    f"upstream signature alg must be ed25519 (got {alg!r})",
                )
            upstream_signature = {
                "alg": alg or "ed25519",
                "key_id": signature.get("key_id", ""),
                "value": signature.get("value", ""),
            }

        mapped: dict[str, Any] = {
            "id": record["record_id"],
            "timestamp": timestamp,
            "upstream_request_id": record["request_id"],
            "model": {
                "name": record["model"],
                "version": record["model_version"],
            },
            "decision": {
                "outcome": decision,
                "policy_refs": list(record["policy_refs"]),
            },
            "context": {"hash": context_hash},
            "upstream_signature": upstream_signature,
        }
        tool_invocations = record.get("tool_invocations")
        if isinstance(tool_invocations, list) and tool_invocations:
            mapped["tool_invocations"] = tool_invocations

        # Agent identity pass-through (Wire Spec v1.1).
        # A signed decision record can carry the Specora agent-identity
        # claim under either:
        #   * record["agent_identity"] — direct embedding by the
        #     SDK-instrumented agent runtime
        #   * record["request_metadata"]["x-specora-agent-identity"] —
        #     header-style propagation via the request envelope
        # The reader lifts whichever is present without inspection
        # (validation is the verifier's job, not the reader's). Absent
        # claims pass through silently — the v1.1 envelope is OPTIONAL.
        # Doctrine: this reader NEVER fabricates an identity claim. If
        # the upstream record has no claim, the bundle has no claim.
        identity = self._extract_agent_identity(record)
        if identity is not None:
            mapped["agent_identity"] = identity

        return mapped

    @staticmethod
    def _extract_agent_identity(record: dict[str, Any]) -> dict[str, Any] | None:
        """Lift any embedded Specora agent_identity envelope.

        Two sources are accepted, in priority order:

        1. ``record["agent_identity"]`` — the SDK-direct path. When the
           agent uses :func:`specora.agent_identity.sign_action` the
           software that writes the decision record puts the cert
           envelope here.
        2. ``record["request_metadata"]["x-specora-agent-identity"]`` —
           the header-propagated path. Used by agents that prefer to
           keep the body untouched and inject the envelope as a
           propagated header instead.

        The reader returns the envelope as-is — no validation, no
        normalization — so that the verifier's validate_bundle_v1_1
        sees byte-identical input to what the agent runtime signed.
        """
        direct = record.get("agent_identity")
        if isinstance(direct, dict):
            return direct
        request_metadata = record.get("request_metadata")
        if isinstance(request_metadata, dict):
            header_identity = request_metadata.get("x-specora-agent-identity")
            if isinstance(header_identity, dict):
                return header_identity
        return None

    @staticmethod
    def _normalize_timestamp(value: Any) -> str:
        if not isinstance(value, str):
            raise ReaderSchemaError(
                _PROVIDER, f"timestamp must be a string (got {type(value).__name__})"
            )
        if value.endswith("Z"):
            return value
        if value.endswith("+00:00"):
            return value[: -len("+00:00")] + "Z"
        raise ReaderSchemaError(
            _PROVIDER,
            f"timestamp must be RFC 3339 UTC with 'Z' or '+00:00' suffix (got {value!r})",
        )

    def _verify_upstream_signature(
        self, record: dict[str, Any], signature: dict[str, Any], public_key_bytes: bytes
    ) -> None:
        """Upstream Ed25519 signature check, run when a public key is supplied.

        Uses PyNaCl when installed, otherwise ``cryptography``. If neither is
        installed the check cannot run, so it raises
        :class:`~specora_verify.errors.CryptoUnavailableError` instead of
        letting the record through as if it had been verified.
        """
        sig_value = signature.get("value")
        if not isinstance(sig_value, str) or not sig_value:
            raise ReaderCryptoError(_PROVIDER, "upstream signature value is empty")

        payload_copy = {k: v for k, v in record.items() if k != "signature"}
        message = canonical_json_bytes(payload_copy)

        try:
            import base64

            sig_bytes = base64.b64decode(sig_value, validate=True)
        except (ValueError, TypeError) as exc:
            raise ReaderCryptoError(
                _PROVIDER, f"upstream signature is not valid base64: {exc}"
            ) from exc

        if not _ed25519_verify(public_key_bytes, message, sig_bytes):
            raise ReaderCryptoError(
                _PROVIDER,
                f"upstream signature did not verify against the provided public key "
                f"(record_id={record.get('record_id')!r})",
            )

    @staticmethod
    def _load_public_key(path: Path) -> bytes:
        try:
            raw = Path(path).read_bytes()
        except OSError as exc:
            raise ReaderIOError(str(path), f"public key read failed: {exc}") from exc
        return AnthropicReader._parse_public_key(raw, path)

    @staticmethod
    def _parse_public_key(raw: bytes, path: Path | str) -> bytes:
        # Accept either raw 32-byte Ed25519 keys or hex-encoded 64-char strings.
        if len(raw) == 32:
            return raw
        stripped = raw.strip()
        try:
            decoded = bytes.fromhex(stripped.decode("ascii"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ReaderCryptoError(
                _PROVIDER,
                f"public key at {path} is neither 32 raw bytes nor hex-encoded",
            ) from exc
        if len(decoded) != 32:
            raise ReaderCryptoError(
                _PROVIDER,
                f"public key at {path} decoded to {len(decoded)} bytes (expected 32)",
            )
        return decoded

    @staticmethod
    def _build_bundle_payload(
        *, records: list[dict[str, Any]], key_id: str, schema_version: str
    ) -> dict[str, Any]:
        """Assemble the canonical wire-spec bundle payload.

        The returned dict is round-tripped through canonical_json_bytes
        below to compute a stable content hash; that hash is the anchor
        the outer signature covers.
        """
        payload: dict[str, Any] = {
            "metadata": {
                "provider": _PROVIDER,
                "reader": "specora_verify.readers.anthropic",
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
