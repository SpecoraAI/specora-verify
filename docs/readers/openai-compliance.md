# OpenAI audit log reader `[preview]`

Reads two forms of record:

- **Organization audit log entries**, the form in OpenAI's API reference. They
  are only counted, because they state no model, no decision about a model request
  and no content hash. So an export of this log alone gives counts and no bundle.
- **Decision events** with a model, an outcome and a content hash. They are
  mapped onto the Specora bundle.

The reader has been tested with synthetic records only. Neither form below was
checked against an export taken from OpenAI. The `read` command says so when it
runs.

The reader is offline: it reads a file the customer has already exported.

## Authentication model

The reader itself requires no credentials. It reads a pre-exported file.

It accepts the list response of the API, a bare JSON array of entries, and JSON
Lines with one entry per line:

```json
{"object": "list", "data": [...entries...], "has_more": false}
```

When the response says `has_more: true`, the reader warns that further entries
exist.

## Organization audit log entry

Field list:
[audit log reference](https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/audit_logs),
read on 2027-01-01.

An entry says who changed what in the organization and when. It has an `id`, a
`type`, an `effective_at` time in unix seconds, in most cases an actor, and
details that depend on the type. It states no model, no decision about a model request
and no content hash, so it is counted as `fields_not_in_record`, grouped by `type`. See
[What a reader does not map](README.md#what-a-reader-does-not-map).

The log files of OpenAI's compliance platform for ChatGPT workspaces are another
form. This reader does not read them.

## Decision event

OpenAI's audit log reference does not describe this form. It is the input this
reader maps. Each event needs:

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Unique event identifier (e.g. `evt_abc123`) |
| `type` | string | Event type (`policy_check`, `moderation`, etc.) |
| `effective_at` | string or int | RFC 3339 UTC timestamp or unix seconds |
| `model` | string | Model ID (e.g. `gpt-4o-2024-08-06`) |
| `decision.outcome` | string | `allowed`, `blocked`, `flagged`, `escalated`, etc. |
| `decision.policy_ids` | array | Policy references that applied |
| `content_hash` | string | `sha256:` prefixed hash of redacted content |

Optional fields preserved when present:

| Field | Maps to |
|-------|---------|
| `request_id` | `records[].upstream_request_id` |
| `project_id` | `records[].upstream_project_id` |
| `moderation.*` | `records[].upstream_moderation` (verbatim) |

## Values that are absent or null

The table is for a strict read without `--schema-version` and `--public-key`, of a
record that holds every other value. `refused` means that the read stops with a
schema error; with `--non-strict` the record is counted as `malformed` instead.
`counted` gives the reason. `left out` means that the bundle record does not have the
field. `not used` means that the bundle record is the same without the value. The
last column is about a mapped record. Counted records are always named in a warning.

`decision.policy_refs` is used when `decision.policy_ids` is absent, and the rows of
both are for an event that holds one of them.

<!-- values: openai -->
| Field | Absent | `null` | Warning |
| --- | --- | --- | --- |
| `id` | refused | refused | No |
| `object` | not used | not used | No |
| `type` | refused | `upstream_event_type`: `"None"` | No |
| `effective_at` | refused | refused | No |
| `request_id` | `upstream_request_id` left out | `upstream_request_id` left out | No |
| `project_id` | `upstream_project_id` left out | `upstream_project_id` left out | No |
| `model` | refused | refused | No |
| `decision` | refused | refused | No |
| `decision.outcome` | refused | refused | No |
| `decision.policy_ids` | `decision.policy_refs`: `[]` | refused | No |
| `moderation` | `upstream_moderation` left out | `upstream_moderation` left out | No |
| every field inside `moderation` | the same field left out | the same field: `null` | No |
| `content_hash` | refused | refused | No |
| `decision.policy_refs` | `decision.policy_refs`: `[]` | refused | No |
<!-- end of values -->

## Outcome mapping

The reader maps OpenAI-native outcomes to the Specora wire-spec
decision enum:

| OpenAI outcome | Wire-spec outcome |
|----------------|-------------------|
| `allowed`, `pass`, `ok` | `approved` |
| `blocked`, `denied` | `rejected` |
| `flagged`, `needs_review`, `pending` | `deferred` |
| `escalated`, `escalate`, `manual_review` | `escalated` |

## Integrity model

An event carries no signature of its own. Nothing in the file shows that OpenAI
produced it. Each mapped record carries:

```json
{
  "upstream_signature": {
    "absent_per_record": true,
    "integrity_mechanism": "openai-compliance-api-tls-attested"
  }
}
```

The Specora outer signature tier (Ed25519, applied by `specora-verify
run`) is what the verifier checks offline.

## How to export

Call `GET /v1/organization/audit_logs` with an admin key of your organization and
store each response as a file. The reference named above describes the filters
and the paging.

## How to feed into specora-verify

```bash
# Ingest and produce a canonical bundle payload
specora-verify read openai \
    --input compliance-export.json \
    --key-id spk-your-key-id \
    --out bundle-payload.json

# Full end-to-end pipeline (read + sign + write verifiable bundle)
specora-verify run \
    --provider openai \
    --input compliance-export.json \
    --key-id spk-your-key-id \
    --private-key /path/to/ed25519.key \
    --out ./my-bundle/
```

## Module reference

- Reader: `specora_verify/readers/openai_compliance.py`
- CLI subcommand: `specora-verify read openai`
- Canonical bundle schema: `docs/schemas/canonical-bundle-v1.0.json`
- Test fixtures: `tests/fixtures/openai_compliance/`
