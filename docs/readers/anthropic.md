# Anthropic Compliance API reader `[preview]`

Reads two forms of record:

- **Activity Feed entries**, the form Anthropic documents for its Compliance
  API. They are only counted, because they hold no context hash, and most state no
  model and no decision about a model request (section 2.1).
- **Signed decision records**, one JSON object per line. They are mapped onto
  the Specora bundle (section 2.2).

So an export of the Activity Feed alone gives counts and no bundle.

The reader has been tested with synthetic records only. Neither form below was
checked against an export taken from Anthropic. The `read` command says so when it
runs.

- **CLI:** `specora-verify read anthropic`
- **Module:** [`specora_verify/readers/anthropic.py`](../../specora_verify/readers/anthropic.py)
- **Tests:** [`tests/readers/test_anthropic.py`](../../tests/readers/test_anthropic.py) + [`tests/test_cli_read.py`](../../tests/test_cli_read.py)
- **Fixtures:** [`tests/fixtures/anthropic/`](../../tests/fixtures/anthropic/)
- **Example:** [`examples/anthropic-quickstart.sh`](../../examples/anthropic-quickstart.sh)
- **Schema version supported:** `1.0` (decision records)

## 1. How to get the upstream export

The customer calls the Compliance API with their own credentials and stores the
responses. The reader takes one response page as it came, several pages with one
per line, single activities with one per line, or a JSON array of them. It never fetches the file
itself. When a page says `has_more: true`, the reader warns that further entries
exist.

## 2. Record forms

### 2.1 Activity Feed entry

Field list:
[Activity Feed guide](https://platform.claude.com/docs/en/manage-claude/compliance-activity-feed)
and
[API reference](https://platform.claude.com/docs/en/api/compliance/activities/list),
both read on 2027-01-01.

An activity says who did what and when. It has an `id`, a `created_at` time, a
`type`, an `actor`, and fields that depend on the type. No documented type holds
a context hash, so no activity becomes a bundle record. The reader checks the
four common fields and counts the entry, grouped by `type`:

- Most types are counted as `fields_not_in_record`. `missing` names `decision`
  and `context.hash`, and `model` unless the entry has a `model` field.
- `inference_hooks_request_denied` reports a model request that was refused. It
  is counted in the same way, and `decision` is not among the missing fields.
- A type with a `decision` field, such as an administrator's answer to a request
  (`admin_request_resolved`), is counted as `other_subject`. Its decision is not
  about a model request.

A `type` the reader has not seen before is counted by the same rules.

See [What a reader does not map](README.md#what-a-reader-does-not-map).

### 2.2 Signed decision record

One JSON object per line. The pages named in 2.1 do not describe this form. It
is the input this reader maps, for example when your own software writes one
signed record per request:

```json
{
  "record_id": "rec-000001",
  "timestamp": "2026-06-10T14:22:17Z",
  "request_id": "req-a1b2c3d4",
  "model": "claude-opus-4-6",
  "model_version": "20260320",
  "input_token_count": 1843,
  "output_token_count": 412,
  "decision": "approved",
  "policy_refs": ["p-42", "p-55"],
  "context_hash": "sha256:a7f3b2...",
  "tool_invocations": [],
  "signature": {
    "alg": "ed25519",
    "key_id": "anthropic-compliance-key-2026-q1",
    "value": "MEQCIG...base64..."
  },
  "schema_version": "1.0"
}
```

## 3. Schema mapping of the signed decision record

| Upstream field | Specora wire spec field | Transformation |
|---|---|---|
| `record_id` | `bundle.records[].id` | Copy as-is |
| `timestamp` | `bundle.records[].timestamp` | Normalize to RFC 3339 UTC with explicit `Z` suffix (`+00:00` is rewritten to `Z`) |
| `request_id` | `bundle.records[].upstream_request_id` | Copy as-is |
| `model` | `bundle.records[].model.name` | Copy as-is |
| `model_version` | `bundle.records[].model.version` | Copy as-is |
| `decision` | `bundle.records[].decision.outcome` | Copy; enum-validated against `{approved, rejected, deferred, escalated}` |
| `policy_refs` | `bundle.records[].decision.policy_refs` | Copy as-is (must be JSON array) |
| `context_hash` | `bundle.records[].context.hash` | Copy; must start with `sha256:` |
| `signature.alg` | `bundle.records[].upstream_signature.alg` | Copy; must be `ed25519` |
| `signature.key_id` | `bundle.records[].upstream_signature.key_id` | Copy |
| `signature.value` | `bundle.records[].upstream_signature.value` | Copy as base64 |
| `tool_invocations` | `bundle.records[].tool_invocations` | Preserved verbatim when non-empty; elided when empty |
| `schema_version` | `bundle.metadata.upstream_schema_version` | Must be in `supported_schema_versions` (currently `("1.0",)`) |
| `input_token_count`, `output_token_count` | *(discarded)* | Operational telemetry — not audit evidence |

The reader also computes a content hash over the canonical JSON of
the records array and stores it in
`bundle.metadata.content_hash` (e.g. `"sha256:…"`). This is the
anchor the outer Specora signature covers when the bundle is signed.

### Values that are absent or null

The table is for a strict read without `--schema-version` and `--public-key`, of a
record that holds every other value. `refused` means that the read stops with a
schema error; with `--non-strict` the record is counted as `malformed` instead.
`counted` gives the reason. `left out` means that the bundle record does not have the
field. `not used` means that the bundle record is the same without the value. The
last column is about a mapped record. Counted records are always named in a warning.

`agent_identity` can stand in the record or in `request_metadata`. When a record has
both, the one in the record is used, and the other takes its place when that one is
absent or `null`. The rows are for a record with one of them.

<!-- values: anthropic -->
| Field | Absent | `null` | Warning |
| --- | --- | --- | --- |
| `context_hash` | refused | refused | No |
| `decision` | refused | refused | No |
| `input_token_count` | not used | not used | No |
| `model` | refused | `model.name`: `null` | When `null` |
| `model_version` | refused | `model.version`: `null` | No |
| `output_token_count` | not used | not used | No |
| `policy_refs` | refused | refused | No |
| `record_id` | refused | `id`: `null` | When `null` |
| `request_id` | refused | `upstream_request_id`: `null` | No |
| `request_metadata` | `agent_identity` left out | `agent_identity` left out | No |
| `request_metadata.x-specora-agent-identity` | `agent_identity` left out | `agent_identity` left out | No |
| every field inside `request_metadata.x-specora-agent-identity` | the same field left out | the same field: `null` | No |
| `schema_version` | refused | refused | No |
| `signature` | refused | refused | No |
| `signature.alg` | `upstream_signature.alg`: `"ed25519"` | `upstream_signature.alg`: `"ed25519"` | No |
| `signature.key_id` | `upstream_signature.key_id`: `""` | `upstream_signature.key_id`: `null` | No |
| `signature.value` | `upstream_signature.value`: `""` | `upstream_signature.value`: `null` | No |
| `timestamp` | refused | refused | No |
| `tool_invocations` | `tool_invocations` left out | `tool_invocations` left out | No |
| every field inside `tool_invocations` | the same field left out | the same field: `null` | No |
| `agent_identity` | `agent_identity` left out | `agent_identity` left out | No |
| every field inside `agent_identity` | the same field left out | the same field: `null` | No |
<!-- end of values -->

## 4. Example invocation

```bash
specora-verify read anthropic \
    --input compliance.jsonl \
    --key-id spk-abcd1234 \
    --out bundle.json
```

The output file is canonical JSON (sorted keys, compact separators,
UTF-8, no trailing newline besides the final one the CLI adds). Two
runs against the same input produce byte-identical output.

### Optional: verify the signatures of the records offline

```bash
specora-verify read anthropic \
    --input compliance.jsonl \
    --key-id spk-abcd1234 \
    --public-key anthropic-compliance-key.hex \
    --out bundle.json
```

If `--public-key` is provided, the reader verifies every record's
`signature.value` against the supplied Ed25519 public key. A failure
raises `READER_CRYPTO_ERROR` in strict mode, or drops the record
with a warning in `--non-strict` mode.

The public key format is either raw 32 bytes or 64-character hex.

#### Verified vs unverified signatures

When you omit `--public-key`, the reader still ingests the signed
records, but it does **not** check the upstream signatures. So you do
not mistake passed-through signatures for verified ones, the CLI:

- prints a `warning: ... carries per-record upstream signatures that
  were NOT verified` line to stderr, and
- records the status in the bundle under `metadata.upstream_signatures`.

`metadata.upstream_signatures` is one of:

| Value | Meaning |
| --- | --- |
| `verified` | Records carried upstream signatures and `--public-key` checked them. |
| `present_unverified` | Records carried upstream signatures but no `--public-key` was supplied, so they were passed through unchecked. |
| `absent` | No record carried an upstream signature (the case for readers whose upstream has no per-record signing). |

Pass `--public-key <path>` to move a bundle from `present_unverified` to
`verified`.

### Non-strict mode

```bash
specora-verify read anthropic \
    --input compliance.jsonl \
    --key-id spk-abcd1234 \
    --non-strict \
    --out bundle.json
```

`--non-strict` drops malformed records with a warning instead of
failing the whole read. Use this for bulk ingestion of realistic-messy
provider exports where the customer has asked you to extract what's
recoverable.

## 5. Common errors

| Error code | Meaning | What to do |
|---|---|---|
| `READER_SCHEMA_ERROR: invalid JSON at line N` | One line is not valid JSON | Inspect the line, fix the export, or re-run with `--non-strict` |
| `READER_SCHEMA_ERROR: missing required field 'X'` | A record is missing a required field | Compare the record with section 2 |
| `READER_SCHEMA_ERROR: invalid decision outcome 'X'` | The `decision` field is outside the enum | Write one of the four outcomes |
| `READER_SCHEMA_ERROR: context_hash must start with 'sha256:'` | An upstream record's context hash is not prefixed | Write the hash as `sha256:` and 64 hex digits |
| `READER_SCHEMA_ERROR: unsupported schema_version 'X'` | The record states another version | Upgrade `specora-verify`, or pass `--schema-version 1.0` if the record has the form of section 2.2 |
| `READER_CRYPTO_ERROR: upstream signature did not verify` | `--public-key` was provided and a record's signature failed to verify | Check that the public key belongs to the party that signed the records |
| `EMPTY_INPUT: ... none can be mapped to a bundle record` | The file holds activities only | Nothing is wrong with the file. No activity holds everything a bundle record needs, see section 2.1 |
| `READER_IO_ERROR: file not found` | Input path does not exist | Check the path |

## 6. References

- Anthropic Compliance API: the two pages in section 2.1.
- Specora wire spec: the normative bundle shape every reader targets.
