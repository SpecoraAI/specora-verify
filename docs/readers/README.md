# Provider audit-log readers

`specora-verify` ships with **readers** for provider audit logs. A reader takes
a file the customer has already exported and maps the records that hold a decision
about a model request, in the form its guide describes, onto the Specora wire-spec
evidence-bundle shape. It counts the records
of an ordinary log with the reason. It never talks to the provider's API.

This directory is the user-facing documentation for each shipped
reader. One file per provider, same structure everywhere:

1. Upstream schema summary (what the provider exports)
2. Schema mapping table (how each field lands in the Specora bundle)
3. Example invocation (copy-pasteable CLI command)
4. Common errors (and what to do about them)

## Readers

Every reader is marked `[preview]`: it has been tested with synthetic records,
not with an export taken from the provider. "Documented form" is the form on the
provider's public pages;
[`tests/fixtures/documented/`](../../tests/fixtures/documented/README.md) names
each page and the date it was read.

| Reader | Docs | Forms it was tested with | Becomes a bundle record |
|---|---|---|---|
| `anthropic` | [anthropic.md](anthropic.md) | Signed decision record | Yes |
| | | Documented form: Activity Feed entry | No, counted |
| `cloudtrail` | [cloudtrail.md](cloudtrail.md) | Event with a reasoning-check result | Yes |
| | | Documented form: Bedrock events | No, counted |
| `azure-cl` | [azure_cl.md](azure_cl.md) | Entry with `nodeCerts` in the receipt | Yes |
| | | Documented form: entry, and receipt with `cert` | Yes, if the customer wrote a decision record into the entry |
| `openai` | [openai-compliance.md](openai-compliance.md) | Decision event | Yes |
| | | Documented form: organization audit log | No, counted |
| `langsmith` | [langsmith.md](langsmith.md) | Run with an evaluation outcome | Yes |
| | | Documented form: run of the run API | No, counted |

## What a reader does not map

The [canonical bundle schema](../canonical-bundle-schema-v1.0.md) asks for a model, a
decision and a context hash in every bundle record. In the form that Anthropic, AWS,
OpenAI and LangSmith document, a record lacks at least one of them. The reader counts
such a record, in strict and in non-strict mode, and leaves it out of the bundle. A
decision is taken only from values of the record; each guide has the mapping.

`ReadResult.not_mapped`, the JSON summary of `read` and `run`, and the
`metadata.json` that `run` writes list the counted records in groups:

```json
{
  "reason": "fields_not_in_record",
  "count": 4,
  "missing": ["decision"],
  "kinds": {"Converse": 3, "InvokeModel": 1}
}
```

| Reason | Meaning |
|---|---|
| `fields_not_in_record` | The record lacks the fields listed in `missing`. |
| `other_subject` | The record states a decision about something other than a model request, for example an administrator's answer. |
| `follow_up_event` | The record reports on a request that has a record of its own. |
| `other_source` | The record comes from a service this reader does not cover. |
| `no_receipt` | The ledger entry has no receipt, or its receipt is not issued yet. |
| `duplicate` | The id was read before in the same input. The first record counts. |
| `malformed` | The record could not be read. A strict read stops instead. |

`kinds` holds the export's own name for what was recorded: an event name, an
activity type, a run type, for `azure-cl` the collection id, and for
`other_source` the name of the service. The number of bundle records plus all
counts equals the number of records in the input.

What a bundle record states when a value is absent or `null` differs by reader. Each
guide has a table of it:
[anthropic](anthropic.md#values-that-are-absent-or-null),
[cloudtrail](cloudtrail.md#values-that-are-absent-or-null),
[azure-cl](azure_cl.md#values-that-are-absent-or-null),
[openai](openai-compliance.md#values-that-are-absent-or-null),
[langsmith](langsmith.md#values-that-are-absent-or-null).

The bundle itself does not carry these counts, and `metadata.json` is not
covered by the signature. If you hand a bundle to someone else, tell them how
many records of the export are not in it.

When no record can be mapped, `read` and `run` write nothing and exit `2`. The
message gives the counts and the reasons.

Each reader is implemented behind the same `ReaderProtocol` interface
and registered via the `@reader("<name>")` decorator in
`specora_verify/readers/`. Adding a reader is one module plus one
fixture directory plus one doc file here — see [anthropic.md](anthropic.md)
and [`specora_verify/readers/anthropic.py`](../../specora_verify/readers/anthropic.py)
for the canonical worked example.

The reader pattern is defined by `ReaderProtocol` and the `@reader`
registry in `specora_verify/readers/__init__.py`.

## CLI dispatch layer — `_dispatch_read`

Every `specora-verify read <provider>` subcommand goes through a
single shared helper, `_dispatch_read` in
[`specora_verify/cli.py`](../../specora_verify/cli.py). The helper is
the architectural contract that ties every reader's CLI ergonomics
together: it pulls the registered reader out of `READERS`, calls its
`read()` method with the standard argument set, emits the canonical
JSON bundle payload (stdout or `--out`), surfaces every
`ReadResult.warnings` entry to stderr, and returns the right exit
code. The result is that adding a new reader is three mechanical
steps — implement `ReaderProtocol`, decorate with `@reader("<name>")`,
add a subparser and a one-line `cmd_read_<name>` wrapper that delegates
to `_dispatch_read` — and every new reader inherits identical CLI
behavior without re-implementing the output path.

A reader that needs to bypass `_dispatch_read` (different argument
shape, non-canonical output, or a custom exit-code contract) needs a
design note reviewed by the maintainers first. Silent forks of the dispatch layer are
the exact failure mode this contract exists to prevent.

## Offline, no network calls

Every reader is offline by construction. No reader talks to the
upstream provider's API, fetches credentials, or depends on DNS. This
is load-bearing for the trust-bootstrap posture of `specora-verify`:
an auditor can run the reader on an air-gapped laptop and get the
same result as CI, by design.

## Determinism invariant

Given an identical upstream export and identical input parameters,
every reader produces a **byte-identical** canonical bundle payload
across runs. This invariant is enforced per-reader by a hypothesis
property test — see the respective test module under
`tests/readers/`.
