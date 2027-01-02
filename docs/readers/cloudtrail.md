# AWS CloudTrail reader (Amazon Bedrock events) `[preview]`

Reads a CloudTrail JSON file with a top-level `Records` array, the form of the
log files CloudTrail delivers to S3. Events with one of three event names
(section 2) that carry the result of a Bedrock reasoning check are mapped onto the
Specora bundle. Ordinary model calls are only counted, because CloudTrail records
that a call was made, not whether it was approved (section 4). So a log that holds
nothing else gives counts and no bundle. What happens when a value is missing is in
the table in section 3.

The reader has been tested with synthetic records only. None of the forms below
was checked against an export taken from AWS. The `read` command says so when it
runs.

- **CLI:** `specora-verify read cloudtrail`
- **Module:** [`specora_verify/readers/cloudtrail.py`](../../specora_verify/readers/cloudtrail.py)
- **Tests:** [`tests/readers/test_cloudtrail.py`](../../tests/readers/test_cloudtrail.py) + [`tests/test_cli_read.py`](../../tests/test_cli_read.py)
- **Fixtures:** [`tests/fixtures/cloudtrail/`](../../tests/fixtures/cloudtrail/)
- **Example:** [`examples/cloudtrail-quickstart.sh`](../../examples/cloudtrail-quickstart.sh)
- **Schema versions supported:** CloudTrail `eventVersion` `1.08` to `1.11`

## 1. How to get the upstream export

CloudTrail delivers events to an S3 bucket (or to CloudTrail Lake). To
get the export this reader ingests, run one of:

```bash
# Option A — CloudTrail archive format from S3 delivery
aws s3 cp s3://my-cloudtrail-bucket/AWSLogs/.../file.json.gz - | gunzip > ct.json

# Option B: CloudTrail Lake query (here for the events that are mapped)
aws cloudtrail start-query --query-statement \
  "SELECT * FROM <event-data-store-id> \
   WHERE eventSource = 'bedrock.amazonaws.com' \
     AND eventName IN ('InvokeModelWithAutomatedReasoning', \
                       'InvokeModelWithResponseStreamWithAutomatedReasoning', \
                       'ApplyAutomatedReasoningPolicy')" \
  --event-data-store <event-data-store-id>
# Then poll get-query-results and aggregate into {"Records": [...]}.
```

The reader needs one JSON document with a top-level `Records` array of event
objects. A log file from S3 already has that form. The result of a CloudTrail
Lake query and the output of `aws cloudtrail lookup-events` do not: put the
event objects into a `Records` array first.

The reader **never talks to AWS directly** — it only reads a file the
customer has already exported with their own AWS credentials. This
preserves the offline-verifier posture of `specora-verify`.

### Upstream integrity model — no per-event signatures

CloudTrail has **no per-event signatures**. Integrity is anchored at
the **log file validation** level: CloudTrail periodically emits a
signed digest file covering a batch of log files, and an auditor
confirms the batch with
[`aws cloudtrail validate-logs`](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html).

The reader therefore marks each mapped record's `upstream_signature`
as a descriptor:

```json
{
  "absent_per_record": true,
  "integrity_mechanism": "cloudtrail-log-file-validation"
}
```

Run `aws cloudtrail validate-logs` against the source log files
**before** handing them to the reader — that is how auditor-side trust
is established for CloudTrail inputs. This pre-processing step is
deliberately out of scope for the reader itself.

## 2. Event with the result of a reasoning check

This is the form the reader maps. AWS's page on
[logging Bedrock calls](https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html),
read on 2027-01-01, does not list these event names or the
`automatedReasoningResult` element. Section 4 covers the events that page
documents.

```json
{
  "eventVersion": "1.09",
  "eventTime": "2026-06-10T14:22:17Z",
  "eventSource": "bedrock.amazonaws.com",
  "eventName": "InvokeModelWithAutomatedReasoning",
  "awsRegion": "us-east-1",
  "eventID": "ct-event-000001",
  "userIdentity": { "...": "..." },
  "requestParameters": {
    "modelId": "anthropic.claude-3-5-sonnet-20240620-v1:0",
    "automatedReasoningPolicyId": "arp-abc123",
    "inputTokens": 1543,
    "maxTokens": 2048
  },
  "responseElements": {
    "requestId": "req-bedrock-00000001",
    "modelInvocationResult": "approved",
    "automatedReasoningResult": {
      "verdict": "valid",
      "proofHash": "sha256:...",
      "logicalConstraints": ["constraint-1", "constraint-3"],
      "escalationRequired": false
    },
    "outputTokens": 389
  }
}
```

## 3. Schema mapping (upstream → Specora wire spec)

| Upstream field | Specora wire spec field | Transformation |
|---|---|---|
| `eventID` | `bundle.records[].id` | Copy as-is |
| `eventTime` | `bundle.records[].timestamp` | Normalize to RFC 3339 UTC with explicit `Z` suffix (`+00:00` rewritten) |
| `eventName` | `bundle.records[].upstream_event_name` | Copy; must be in AR-event allowlist |
| `awsRegion` | `bundle.records[].aws_region` | Copy as-is (non-empty string) |
| `responseElements.requestId`, or `requestID` when it is absent | `bundle.records[].upstream_request_id` | Copy as-is |
| `requestParameters.modelId` | `bundle.records[].model.{name, version}` | Split on `-YYYYMMDD...` boundary. `anthropic.claude-3-5-sonnet-20240620-v1:0` → `{name: "anthropic.claude-3-5-sonnet", version: "20240620-v1:0"}` |
| `requestParameters.automatedReasoningPolicyId` | `bundle.records[].decision.policy_refs[0]` | Wrapped in a single-element array |
| `responseElements.modelInvocationResult` | — *(input to enum-mapper)* | Combined with AR verdict to derive `decision.outcome` |
| `responseElements.automatedReasoningResult.verdict` | `bundle.records[].decision.formal_verdict` | Preserved verbatim (`valid` / `invalid` / `unknown`) |
| `responseElements.automatedReasoningResult.proofHash` | `bundle.records[].decision.proof_hash` | Copy; must start with `sha256:` |
| `responseElements.automatedReasoningResult.logicalConstraints` | `bundle.records[].decision.constraints` | Preserved verbatim as a JSON array |
| `responseElements.automatedReasoningResult.escalationRequired` | — *(input to enum-mapper)* | Triggers `decision.outcome = "escalated"` when true |
| *(derived)* | `bundle.records[].decision.outcome` | Mapped to enum `{approved, rejected, deferred, escalated}` — precedence: explicit escalation > AR verdict > invocation result |
| *(derived)* | `bundle.records[].context.hash` | `"sha256:" + sha256(canonical_json({requestParameters, responseElements}))` |
| *(derived)* | `bundle.records[].upstream_signature` | `{"absent_per_record": true, "integrity_mechanism": "cloudtrail-log-file-validation"}` |
| `eventVersion` | `bundle.metadata.upstream_schema_version` | Must be in `supported_schema_versions` (currently `1.08` to `1.11`) |
| `userIdentity`, `inputTokens`, `outputTokens` | *(discarded)* | Operational telemetry — not audit evidence |

### Values that are absent or null

The table is for a strict read without `--schema-version` and `--public-key`, of a
record that holds every other value. `refused` means that the read stops with a
schema error; with `--non-strict` the record is counted as `malformed` instead.
`counted` gives the reason. `left out` means that the bundle record does not have the
field. `not used` means that the bundle record is the same without the value. The
last column is about a mapped record. Counted records are always named in a warning.

The event states no context hash. The reader computes `context.hash` from
`requestParameters` and `responseElements`, so each change of them changes it.

Where a cell holds more than one effect:

- `responseElements.automatedReasoningResult.escalationRequired`: an absent or `null`
  value counts as `false`. Where it was `true`, the outcome is then the one that the
  outcome table below gives for `false`, and the event is refused when the table gives
  none. Where it was `false`, only `context.hash` changes.
- `responseElements.modelInvocationResult`: the event is refused when the outcome
  depends on this field, which is when `verdict` is not `valid`, `invalid` or `unknown`
  and no escalation is required.

`requestID` of the event is used when `responseElements.requestId` is absent. The rows
of both are for an event that holds one of them.

<!-- values: cloudtrail -->
| Field | Absent | `null` | Warning |
| --- | --- | --- | --- |
| `awsRegion` | refused | refused | No |
| `eventID` | refused | `id`: `"None"` | When `null` |
| `eventName` | counted: `fields_not_in_record` | counted: `fields_not_in_record` | No |
| `eventSource` | counted: `other_source` | counted: `other_source` | No |
| `eventTime` | refused | refused | No |
| `eventVersion` | refused | refused | No |
| `requestParameters` | refused | refused | No |
| `requestParameters.automatedReasoningPolicyId` | refused | refused | No |
| `requestParameters.inputTokens` | only `context.hash` changes | only `context.hash` changes | No |
| `requestParameters.maxTokens` | only `context.hash` changes | only `context.hash` changes | No |
| `requestParameters.modelId` | refused | refused | No |
| `responseElements` | refused | refused | No |
| `responseElements.automatedReasoningResult` | refused | refused | No |
| `responseElements.automatedReasoningResult.escalationRequired` | `decision.outcome`: `"approved"` or `decision.outcome`: `"deferred"` or `decision.outcome`: `"rejected"` or refused | `decision.outcome`: `"approved"` or `decision.outcome`: `"deferred"` or `decision.outcome`: `"rejected"` or refused | No |
| `responseElements.automatedReasoningResult.logicalConstraints` | `decision.constraints`: `[]` | refused | No |
| `responseElements.automatedReasoningResult.proofHash` | refused | refused | No |
| `responseElements.automatedReasoningResult.verdict` | refused | refused | No |
| `responseElements.modelInvocationResult` | only `context.hash` changes or refused | only `context.hash` changes or refused | No |
| `responseElements.outputTokens` | only `context.hash` changes | only `context.hash` changes | No |
| `responseElements.requestId` | `upstream_request_id`: `""` | refused | When absent |
| `userIdentity` | not used | not used | No |
| every field inside `userIdentity` | not used | not used | No |
| `requestID` | `upstream_request_id`: `""` | refused | When absent |
<!-- end of values -->

### Decision outcome mapping

| AR verdict | `escalationRequired` | `modelInvocationResult` | → wire-spec outcome |
|---|---|---|---|
| `valid` | `false` | `approved` | `approved` |
| `invalid` | `false` | `blocked` | `rejected` |
| `unknown` | `false` | `pending` | `deferred` |
| `valid` | `true` | *(any)* | `escalated` |
| any other text | `false` | `approved` / `blocked` / … | taken from the invocation result |

## 4. Events that are counted

CloudTrail records that a call was made, not whether it was approved. These
events are read and counted in strict and in non-strict mode, and none becomes a
bundle record:

| Event | Reason | Fields named as missing |
|---|---|---|
| Bedrock call that names a model, such as `InvokeModel` or `Converse` | `fields_not_in_record` | `decision` |
| Bedrock call that names no model, such as `ApplyGuardrail` | `fields_not_in_record` | `model`, `decision` |
| Call on the second Bedrock endpoint (`bedrock-mantle.amazonaws.com`) | `fields_not_in_record` | as above |
| Token counts of a finished stream (`eventType` is `AwsServiceEvent`) | `follow_up_event` | |
| Event of another AWS service | `other_source` | |

A guardrail event states what the guardrail did. That is AWS's own value for one
check, so the reader does not turn it into an approval or a rejection.

The event names are listed under `kinds`, and for `other_source` the name of the
service. See
[What a reader does not map](README.md#what-a-reader-does-not-map).

## 5. Example invocation

```bash
specora-verify read cloudtrail \
    --input cloudtrail-export.json \
    --key-id spk-abcd1234 \
    --out bundle.json
```

Output is canonical JSON (sorted keys, compact separators, UTF-8).
Two runs against the same input produce byte-identical output — the
determinism invariant, enforced by a hypothesis property test.

### Non-strict mode — drop broken records with warnings

```bash
specora-verify read cloudtrail \
    --input cloudtrail-export.json \
    --key-id spk-abcd1234 \
    --non-strict \
    --out bundle.json
```

`--non-strict` drops malformed records (missing `eventID`, invalid
`proofHash`, etc.) with a warning instead of failing the whole read.

### `--public-key` is refused

CloudTrail events carry no per-event signatures, so this reader has no key
to check. If you pass `--public-key`, the command stops with `USAGE_ERROR`
(exit 3) and reads nothing, so it can never look as if a key was checked.
Leave the option out. Integrity of the export comes from running
`aws cloudtrail validate-logs` on it before you read it.

## 6. Common errors

| Error code | Meaning | What to do |
|---|---|---|
| `READER_SCHEMA_ERROR: input is not valid JSON` | File is not JSON | Check the export — did you forget to `gunzip`? |
| `READER_SCHEMA_ERROR: input must be a JSON object with a top-level 'Records' array` | Wrong envelope shape | Confirm the export is a CloudTrail archive file or Lake export — some CLI output formats lack the `Records` wrapper |
| `READER_SCHEMA_ERROR: missing required field 'eventID'` | CloudTrail record missing a mandatory envelope field | Likely a truncated or hand-edited export — regenerate from the source |
| `READER_SCHEMA_ERROR: requestParameters.automatedReasoningPolicyId must be a non-empty string` | A Bedrock AR event is missing its policy ID | Confirm the event is genuinely AR-gated; other Bedrock calls are counted, see section 4 |
| `READER_SCHEMA_ERROR: automatedReasoningResult.proofHash must start with 'sha256:'` | Proof hash has the wrong form | Check against AWS's current AR Checks event schema |
| `READER_SCHEMA_ERROR: unsupported eventVersion 'X'` | CloudTrail released a new `eventVersion` | Upgrade `specora-verify`, or pass `--schema-version 1.11` if the event still has the form of section 2 |
| `EMPTY_INPUT: ... none can be mapped to a bundle record` | No event carries the result of a reasoning check | Nothing is wrong with the file, see section 4 |
| `READER_IO_ERROR: file not found` | Input path does not exist | Check the path |

## 7. References

- AWS CloudTrail event reference — [CloudTrail Event Reference](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) and [CloudTrail Lake](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-lake.html).
- Amazon Bedrock Automated Reasoning Checks — refer to AWS's current Bedrock Guardrails documentation for the AR Checks event shape.
- CloudTrail log file validation — [Validating CloudTrail log file integrity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html).
- Specora wire spec v1.0 — [`docs/wire-spec-v1.0.md`](../wire-spec-v1.0.md).
