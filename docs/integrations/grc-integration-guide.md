# Evidence Source API: a draft contract for GRC platform vendors

> **Status: draft, not served.** Specora does not serve the Evidence Source
> API yet. No API keys are issued for it, no webhooks are delivered, no rate
> limit is enforced, and no GRC platform connector is available. The contract
> described here may change before it is served. If you want to plan or build
> an integration against it, open an
> [issue on this repository](https://github.com/SpecoraAI/specora-verify/issues)
> or write to partnerships@specora.ai.

Your customers are starting to rely on AI systems that take actions for them,
and their auditors are starting to ask for records of what those systems did.
If you build a GRC platform, you may want to plan how those records could reach
the evidence library your customers already use. This guide walks through the
draft contract Specora has published for that purpose, so you can judge
whether it fits your product and tell us what should change before it is
served.

## What an evidence bundle is

A Specora evidence bundle is a signed record of AI activity taken from an AI
provider's audit log. Each record notes when the activity happened, which
model was used, the decision outcome, and the policies it referenced. Anyone
can run the open-source verifier in this repository to check that a bundle has
not changed since it was signed, without trusting Specora or the AI provider.

The verifier works today without the API. The [quickstart](../quickstart.md)
shows how to produce and verify a bundle on your own machine with no account
and no network call.

## The draft contract

The contract is an OpenAPI 3.1 specification:

- **Spec (draft):** [evidence-source-v1.yaml](../openapi/evidence-source-v1.yaml)
- **Example payloads:** [examples/](../openapi/examples/)
- **Wire Spec (normative):** [wire-spec-v1.0.md](../wire-spec-v1.0.md)
- **Bundle schema:** [canonical-bundle-v1.0.json](../schemas/canonical-bundle-v1.0.json)

### Endpoints in the draft

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/v1/evidence/bundles` | List evidence bundles (paginated) |
| GET | `/v1/evidence/bundles/{id}` | Retrieve a complete bundle |
| GET | `/v1/evidence/bundles/{id}/verification` | Retrieve the verification result |
| POST | `/v1/evidence/webhooks` | Register for bundle events |
| DELETE | `/v1/evidence/webhooks/{id}` | Unregister a webhook |
| GET | `/v1/evidence/schemas` | List available schemas |

## Authentication in the draft

The draft specifies Bearer token authentication with an API key issued per
organization. Keys would be limited to reading evidence by default, and
managing webhooks would need a key with the `webhooks:write` scope. No keys
exist yet, and the draft does not define how they would be issued.

```
Authorization: Bearer <key>
```

## How a platform could receive bundles

The draft defines two ways for a platform to learn about new bundles.

### Polling

A platform would call `GET /v1/evidence/bundles` with a `created_after` filter
set to the time of the last bundle it took in. Results come back in pages,
using an opaque `cursor` and a `page_size` of up to 100.

### Webhooks

A platform would register an HTTPS URL with `POST /v1/evidence/webhooks`.
Under the draft, Specora would then send a POST to that URL when a bundle is
created or its verification result changes. Each delivery would carry an
`X-Specora-Signature` header holding the HMAC-SHA256 of the raw request body,
keyed with the shared secret returned at registration. A receiver should check
that signature before it processes the delivery.

The draft names three event types:

- `bundle.created`: a new bundle is available.
- `bundle.verified`: verification finished with a `VERIFIED` or
  `VERIFIED_LIMITED` verdict.
- `bundle.verification_failed`: verification finished with a `FAILED` or
  `ERROR` verdict.

The next section explains the verdicts.

## Showing verification results

Under the draft, each bundle would have a verification result at
`GET /v1/evidence/bundles/{id}/verification`, produced by running
`specora-verify` against the bundle and its signature. The result would
include:

- **status**: the outcome of verification.
- **checks**: each individual check, such as schema conformance, canonical
  hash, signature, and timestamp ordering.
- **verifier_version**: the `specora-verify` version that ran the checks.

The draft uses the verifier's verdict names in the `status` field of a
verification result and in the `verification_status` field of bundle
summaries. The draft carries four of the verifier's six verdicts: `VERIFIED`,
`VERIFIED_LIMITED`, `FAILED` and `ERROR`. `verification_status` also allows
`PENDING`, which means the bundle has not been verified yet. The individual
check results in `checks` stay `pass`, `fail` or `skipped`. The full set of
verifier verdicts is:

| Verdict | What it means |
|---------|---------------|
| `VERIFIED` | Every check ran and passed, over at least one item. |
| `VERIFIED_LIMITED` | The checks that ran passed, but at least one check did not run. The result names each one, for example `signatures_not_checked`. |
| `FAILED` | A check ran and the input did not pass it. |
| `NO_EVIDENCE` | There was nothing to check, for example a bundle with zero records. Zero items checked is never a pass. |
| `NOT_VERIFIED` | A required check could not run, so no verdict about the input was reached. |
| `ERROR` | Bad arguments, an unreadable input, or an internal error. No verdict about the input was reached. |

If your platform shows these results, show the verdict and any limitation it
names, not only a green or red mark. A `VERIFIED_LIMITED` result is not the
same as `VERIFIED`, and your customers' auditors will want to see the
difference. A verdict is about the bundle itself, such as whether it is
unchanged and whether its signature checks out. It does not say that the AI
system behaved well or that any control is met. The
[trust model](../trust-model.md) explains what a result does and does not
prove, and the [verdict table in the API reference](../api.md#verdicts) gives
the exit code for each verdict.

## Suggested evidence for common frameworks

A bundle can be one piece of evidence an auditor may consider. It does not
show that any control is met. The auditor decides what a record supports and
how much weight to give it.

The tables below suggest where bundle fields may be relevant. The control
descriptions are our own short summaries, not text from the frameworks.

### SOC 2

| Criterion | Our summary | Suggested evidence |
|-----------|-------------|--------------------|
| CC7.2 | Watching systems for signs of problems | Timestamped records showing that AI activity was logged |
| CC8.1 | Managing changes to systems | `model.name` and `model.version`, showing which model version was in use for each record |

### ISO/IEC 42001

| Clause | Our summary | Suggested evidence |
|--------|-------------|--------------------|
| 9.1 | Tracking and reviewing how the AI management system performs | A series of bundles over time, with their verification results, as input to the organization's own reviews |

### ISO/IEC 27001

| Control | Our summary | Suggested evidence |
|---------|-------------|--------------------|
| A.8.16 | Watching systems for unusual behavior | Records of AI activity taken from provider audit logs |
| A.5.23 | Oversight of the cloud services an organization relies on | `metadata.provider`, showing which cloud AI provider's audit log a bundle came from |

## Bundle payload shape

The canonical bundle follows the schema at
[canonical-bundle-v1.0.json](../schemas/canonical-bundle-v1.0.json).
The fields most useful to a GRC platform are:

- `metadata.provider`: which AI provider's audit log the records came from.
- `metadata.content_hash`: the SHA-256 hash of the canonical records, so any
  change to them can be detected.
- `records[].timestamp`: when the activity happened, in UTC.
- `records[].decision.outcome`: one of `approved`, `rejected`, `deferred`, or
  `escalated`.
- `records[].decision.policy_refs`: the policies the decision referenced.
- `records[].model`: the AI model name and version.
- `records[].upstream_signature`: the provider's Ed25519 signature on the
  record, or a note that the provider does not sign each record, naming the
  integrity mechanism it uses instead.

See [examples/get-bundle-response.json](../openapi/examples/get-bundle-response.json)
for a complete example.

## Versioning

Under the draft, every response would carry an `X-Specora-Wire-Spec` header
naming the wire spec version of its payloads. The draft's payloads follow
wire spec v1.0. Under the [versioning policy](../versioning-policy.md), a
minor version may add optional fields, and a major version may change
anything but must provide a migration path. An integration should read the
header and ignore fields it does not recognize.

## Rate limits

The draft specifies a limit of 100 requests per minute per API key. A request
over the limit would get a `429` response with a `Retry-After` header. Nothing
is enforced today because the API is not served. Webhooks would reduce the
need to poll.

## Questions and feedback

- **Technical questions or proposed changes to the contract:** open an issue at
  [github.com/SpecoraAI/specora-verify](https://github.com/SpecoraAI/specora-verify/issues)
- **Partnership inquiries:** partnerships@specora.ai
- **Security disclosures:** see [SECURITY.md](../../SECURITY.md)
