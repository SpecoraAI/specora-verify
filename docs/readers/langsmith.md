# LangSmith run reader `[preview]`

Reads two forms of run:

- **Runs of the run API**, the form in LangSmith's documentation. They are
  only counted, because they state no decision and no content hash. So an export of
  these runs alone gives counts and no bundle.
- **Runs with an evaluation outcome** and a content hash. They are mapped onto
  the Specora bundle.

The reader has been tested with synthetic records only. Neither form below was
checked against an export taken from LangSmith. The `read` command says so when it
runs.

The reader is offline: it reads a file the customer has already exported.

## Authentication model

The reader itself requires no credentials. It reads a pre-exported file.

It accepts the response of the run query, a bare JSON array of runs, and JSON
Lines with one run per line:

```json
{"runs": [...runs...], "cursors": {"next": null}}
```

When the response names a next page, the reader warns that further runs exist.

## Run of the run API

Field lists:
[run data format](https://docs.langchain.com/langsmith/run-data-format) and
[query runs](https://docs.langchain.com/langsmith/smith-api/run/query-runs),
both read on 2027-01-01. On that date the second page marked the query endpoint as
deprecated.

A run holds its inputs and outputs, its times, token counts and feedback
statistics. It states no evaluation outcome and no content hash, so it is counted
as `fields_not_in_record`, grouped by `run_type`. `model` is named as missing too
unless `extra.metadata.ls_model_name` is set. A feedback score is a measurement,
and the reader does not turn it into an approval or a rejection. See
[What a reader does not map](README.md#what-a-reader-does-not-map).

## Run with an evaluation outcome

The pages above do not describe `evaluation` or `content_hash`. This is the
input the reader maps, for example when your own export adds both. Each run
needs:

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Unique run identifier (UUID) |
| `name` | string | Run name (chain, agent, or tool name) |
| `run_type` | string | `chain`, `llm`, `tool`, `retriever`, `prompt`, `parser`, `embedding` |
| `start_time` | string or int | RFC 3339 UTC timestamp or unix seconds |
| `status` | string | `success`, `error`, or `pending` (streaming) |
| `evaluation.outcome` | string | Result of your evaluation (`pass`, `fail`, `pending`, etc.) |
| `evaluation.rule_ids` | array | Guardrail / evaluation rule references |
| `content_hash` | string | `sha256:` prefixed hash of trace content |

Optional fields preserved when present:

| Field | Maps to |
|-------|---------|
| `model_name` (or `extra.invocation_params.model_name`) | `records[].model.{name, version}` |
| `feedback[]` | `records[].upstream_feedback` |
| `token_usage` | `records[].upstream_token_usage` |
| `total_cost` | `records[].upstream_cost` |
| `session_id` | `records[].upstream_session_id` |

When a run names no model, the bundle record states `langsmith-<run_type>` as
`model.name`, for example `langsmith-tool`. This is a stand-in and not a model.
The reader warns about each such run.

## Optional fields

### Feedback scores

Feedback entries are copied as they are:

```json
{
  "upstream_feedback": [
    {"key": "correctness", "score": 1.0, "comment": "Output matches expected", "source": "human"},
    {"key": "helpfulness", "score": 0.9, "source": "automated"}
  ]
}
```

### Token usage and cost

When present, token counts and cost are preserved verbatim:

```json
{
  "upstream_token_usage": {"prompt_tokens": 245, "completion_tokens": 89, "total_tokens": 334},
  "upstream_cost": 0.00512
}
```

### Model identification

The reader resolves model identity from three locations (in order):
1. Top-level `model_name` field
2. `extra.invocation_params.model_name` (or `.model`)
3. `serialized.kwargs.model_name`

Model names with date suffixes (e.g. `claude-3-5-sonnet-20241022`) are
split into name + version automatically.

## Values that are absent or null

The table is for a strict read without `--schema-version` and `--public-key`, of a
record that holds every other value. `refused` means that the read stops with a
schema error; with `--non-strict` the record is counted as `malformed` instead.
`counted` gives the reason. `left out` means that the bundle record does not have the
field. `not used` means that the bundle record is the same without the value. The
last column is about a mapped record. Counted records are always named in a warning.

Where a cell holds two effects:

- `feedback[].key` and `feedback[].score`: the reader sorts the entries by key and
  then by score, and refuses a run whose entries cannot be compared. So the effect
  depends on the other entries.

Some fields stand in for each other:

- A model is looked for in the places listed above. The rows of these places are for
  a run that names the model in one place only.
- `model.version` is the value of `model_version`. Without one it is the date in the
  model name, or empty.
- `evaluation.policy_refs` is used when `evaluation.rule_ids` is absent. The rows of
  both are for a run that holds one of them.

<!-- values: langsmith -->
| Field | Absent | `null` | Warning |
| --- | --- | --- | --- |
| `id` | refused | refused | No |
| `name` | `upstream_run_name`: `""` | `upstream_run_name`: `"None"` | No |
| `run_type` | refused | refused | No |
| `start_time` | refused | refused | No |
| `end_time` | not used | not used | No |
| `status` | refused | not used | No |
| `model_name` | `model.name`: `"langsmith-<run_type>"` | `model.name`: `"langsmith-<run_type>"` | Yes |
| `evaluation` | refused | refused | No |
| `evaluation.outcome` | refused | refused | No |
| `evaluation.rule_ids` | `decision.policy_refs`: `[]` | refused | No |
| `feedback` | `upstream_feedback` left out | `upstream_feedback` left out | No |
| `feedback[].key` | `upstream_feedback[].key` left out | `upstream_feedback[].key`: `null` or refused | No |
| `feedback[].score` | `upstream_feedback[].score` left out | `upstream_feedback[].score`: `null` or refused | No |
| `feedback[].comment` | `upstream_feedback[].comment` left out | `upstream_feedback[].comment`: `null` | No |
| `feedback[].source` | `upstream_feedback[].source` left out | `upstream_feedback[].source`: `null` | No |
| `token_usage` | `upstream_token_usage` left out | `upstream_token_usage` left out | No |
| every field inside `token_usage` | the same field left out | the same field: `null` | No |
| `total_cost` | `upstream_cost` left out | `upstream_cost` left out | No |
| `session_id` | `upstream_session_id` left out | `upstream_session_id` left out | No |
| `tags` | not used | not used | No |
| `content_hash` | refused | refused | No |
| `child_runs` | not used | not used | No |
| every field inside `child_runs` | not used | not used | No |
| `extra` | `model.name`: `"langsmith-<run_type>"` | `model.name`: `"langsmith-<run_type>"` | Yes |
| `extra.invocation_params` | `model.name`: `"langsmith-<run_type>"` | `model.name`: `"langsmith-<run_type>"` | Yes |
| `extra.invocation_params.model_name` | `model.name`: `"langsmith-<run_type>"` | `model.name`: `"langsmith-<run_type>"` | Yes |
| `extra.runtime` | not used | not used | No |
| every field inside `extra.runtime` | not used | not used | No |
| `serialized` | `model.name`: `"langsmith-<run_type>"` | `model.name`: `"langsmith-<run_type>"` | Yes |
| `serialized.kwargs` | `model.name`: `"langsmith-<run_type>"` | refused | When absent |
| `serialized.kwargs.model_name` | `model.name`: `"langsmith-<run_type>"` | `model.name`: `"langsmith-<run_type>"` | Yes |
| `evaluation.policy_refs` | `decision.policy_refs`: `[]` | refused | No |
| `model_version` | `model.version`: from the model name, or empty | `model.version`: from the model name, or empty | No |
| `extra.invocation_params.model` | `model.name`: `"langsmith-<run_type>"` | `model.name`: `"langsmith-<run_type>"` | Yes |
<!-- end of values -->

## Outcome mapping

The reader maps LangSmith evaluation outcomes to the Specora wire-spec
decision enum:

| LangSmith outcome | Wire-spec outcome |
|-------------------|-------------------|
| `pass`, `correct`, `ok`, `success`, `allowed` | `approved` |
| `fail`, `incorrect`, `block`, `error`, `reject` | `rejected` |
| `pending`, `needs_review`, `flagged`, `unknown` | `deferred` |
| `escalated`, `escalate`, `manual_review` | `escalated` |

## Integrity model

A run carries no signature of its own. Nothing in the file shows that LangSmith
produced it. Each mapped record carries:

```json
{
  "upstream_signature": {
    "absent_per_record": true,
    "integrity_mechanism": "langsmith-fleet-api-tls-attested"
  }
}
```

The Specora outer signature tier (Ed25519, applied by `specora-verify
run`) is what the verifier checks offline.

## How to export

Call `POST /api/v1/runs/query` with your own API key and store each response as a
file. The query page named above describes the filters and the cursors.

## How to feed into specora-verify

```bash
# Ingest and produce a canonical bundle payload
specora-verify read langsmith \
    --input langsmith-export.json \
    --key-id spk-your-key-id \
    --out bundle-payload.json

# Full end-to-end pipeline (read + sign + write verifiable bundle)
specora-verify run \
    --provider langsmith \
    --input langsmith-export.json \
    --key-id spk-your-key-id \
    --private-key /path/to/ed25519.key \
    --out ./my-bundle/
```

## Module reference

- Reader: `specora_verify/readers/langsmith.py`
- CLI subcommand: `specora-verify read langsmith`
- Canonical bundle schema: `docs/schemas/canonical-bundle-v1.0.json`
- Test fixtures: `tests/fixtures/langsmith/`
