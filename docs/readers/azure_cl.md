# Azure Confidential Ledger reader `[preview]`

Ingests an **Azure Confidential Ledger entries-with-receipts export** —
a JSON document with a top-level `{"entries": [<entry>, …]}` array —
and produces a Specora wire-spec evidence-bundle payload. Each entry
carries the customer ledger payload plus the Confidential Ledger
`receipt` block (Merkle inclusion proof + consortium signature +
optional SGX/TDX enclave quote).

An entry gets into the bundle when your application wrote a decision record into it
(section 2 has its fields) and its receipt is present. The ledger itself states no
decision. What happens when something is missing is in the tables in section 3.

When a receipt holds an enclave quote, the reader copies it into a record-level
`tee_attestation` field.

The reader has been tested with synthetic records only. Neither form below was
checked against an export taken from Azure. The `read` command says so when it
runs.

- **CLI:** `specora-verify read azure-cl`
- **Module:** [`specora_verify/readers/azure_cl.py`](../../specora_verify/readers/azure_cl.py)
- **Tests:** [`tests/readers/test_azure_cl.py`](../../tests/readers/test_azure_cl.py) + [`tests/test_cli_read.py`](../../tests/test_cli_read.py)
- **Fixtures:** [`tests/fixtures/azure_cl/`](../../tests/fixtures/azure_cl/)
- **Example:** [`examples/azure-cl-quickstart.sh`](../../examples/azure-cl-quickstart.sh)
- **Schema version supported:** `1.0`

## 1. How to get the upstream export

Azure Confidential Ledger is a CCF-backed, tamper-evident ledger
service that returns a signed **receipt** per write. To get the export
this reader ingests, aggregate the transaction entry + its receipt for
each decision record written to your ledger collection:

```bash
# Pseudocode — replace with your preferred Azure CLI / SDK + ledger client.
for tx in $(az confidentialledger list-transactions ...); do
  entry=$(az confidentialledger get-transaction  --transaction-id "$tx" ...)
  receipt=$(az confidentialledger get-receipt    --transaction-id "$tx" ...)
  jq -n --argjson e "$entry" --argjson r "$receipt" \
    '{collectionId: $e.collectionId, transactionId: $e.transactionId,
      contents: $e.contents, receipt: $r}'
done | jq -s '{entries: .}' > azure-cl-export.json
```

Each entry needs `contents` (what the customer wrote) and `receipt`. Put the
response of the receipt call there as it came. The reader checks that the
receipt names the same transaction as the entry. An entry in the documented form
whose receipt is absent or still `Loading` is counted as `no_receipt`. So is the
answer to a request for one entry (`{"state": ..., "entry": {...}}`), which holds
no receipt. When a page of entries has a `nextLink`, the reader warns that
further entries exist.

The reader **never talks to Azure directly** — it only reads a file
the customer has already exported with their own Azure credentials.
This preserves the offline-verifier posture of `specora-verify`.

### Upstream integrity model — consortium-signed receipts, not per-record ed25519

Azure Confidential Ledger receipts are signed by the **consortium
service identity** on a CCF network (ECDSA P-384 by default), not by
an ed25519 per-record content key. The reader therefore marks each
mapped record's `upstream_signature` as a descriptor:

```json
{
  "absent_per_record": true,
  "integrity_mechanism": "azure-confidential-ledger-receipt"
}
```

The full cryptographic proof — Merkle leaf components, node
certificates, inclusion path, and signature — is preserved verbatim
in a sibling `upstream_inclusion_proof` field on the same record, so
an auditor re-walking the ledger proof has everything they need. The
reader does **not** re-verify the receipt offline; that is the
auditor's job, deliberately out of scope here.

## 2. Entry forms

### 2.1 Documented form

Field lists:
[write transaction receipts](https://learn.microsoft.com/en-us/azure/confidential-ledger/write-transaction-receipts)
and the REST reference of version 2022-05-13, both read on 2027-01-01.

```json
{
  "collectionId": "subledger-ai-audit-2026",
  "transactionId": "2.101",
  "contents": "{\"record_id\": \"azcl-rec-000001\", \"decision\": \"approved\", ...}",
  "receipt": {
    "state": "Ready",
    "transactionId": "2.101",
    "receipt": {
      "cert": "-----BEGIN CERTIFICATE-----\n...",
      "leafComponents": { "claimsDigest": "...", "commitEvidence": "...", "writeSetDigest": "..." },
      "nodeId": "...",
      "proof": [{"left": "..."}, {"right": "..."}],
      "serviceEndorsements": [],
      "signature": "..."
    }
  }
}
```

`contents` is a string the customer wrote. If it is the JSON text of a decision
record, or of an object with such a record under `record`, the entry is mapped.
The fields a decision record needs are listed below. Otherwise the entry is
counted as `fields_not_in_record` with the names of the fields that are not
there, grouped by `collectionId`.

`applicationClaims` in a receipt response is not copied into the bundle.

The REST reference of 2022-05-13 shows a receipt with a hash under `leaf`, and
without `leafComponents` and `cert`. An entry with such a receipt is counted as
`fields_not_in_record`, and `missing` names `receipt.leafComponents` and
`receipt.cert`.

### 2.2 Older form

The record is a JSON object under `contents.record`, the receipt fields sit
directly under `receipt`, and the certificates are in `nodeCerts`. The pages
named in 2.1 do not describe `nodeCerts` or `enclaveQuote`. In this form
`nodeCerts` is required, and the reader copies only the receipt fields shown
here. Other fields in the receipt are left out.

```json
{
  "collectionId": "subledger-ai-audit-2026",
  "transactionId": "2.101",
  "contents": {
    "record": {
      "record_id": "azcl-rec-000001",
      "timestamp": "2026-06-11T09:00:00Z",
      "request_id": "req-azcl-00000001",
      "model": "gpt-4o",
      "model_version": "2024-08",
      "decision": "approved",
      "policy_refs": ["pol-1", "pol-7"],
      "context_hash": "sha256:..."
    }
  },
  "receipt": {
    "leafComponents": { "claimsDigest": "...", "commitEvidence": "...", "writeSetDigest": "..." },
    "nodeCerts": ["-----BEGIN CERTIFICATE-----\n..."],
    "proof": [{"left": "..."}, {"right": "..."}],
    "signature": "MEUCIQ...",
    "serviceId": "contoso-ccf-service",
    "enclaveQuote": "...",
    "mrenclave": "...",
    "mrsigner": "...",
    "reportData": "..."
  }
}
```

The `contents.record` shape is customer-defined — the reader
enforces the minimum required subset (`record_id`, `timestamp`,
`model`, `model_version`, `decision`, `policy_refs`, `context_hash`)
and ignores everything else so customers can include their own
metadata without breaking the bundle.

## 3. Schema mapping (upstream → Specora wire spec)

| Upstream field | Specora wire spec field | Transformation |
|---|---|---|
| `transactionId` | `records[].upstream_tx_id` | Copy verbatim (compound `view.seqno`) |
| `collectionId` | `records[].upstream_collection_id` | Copy verbatim |
| `contents.record.record_id` | `records[].id` | Copy as-is (stringified) |
| `contents.record.timestamp` | `records[].timestamp` | Normalize to RFC 3339 UTC with explicit `Z` suffix |
| `contents.record.request_id` | `records[].upstream_request_id` | Copy if present |
| `contents.record.model` | `records[].model.name` | Copy as-is |
| `contents.record.model_version` | `records[].model.version` | Copy as-is |
| `contents.record.decision` | `records[].decision.outcome` | Enum-validated `{approved, rejected, deferred, escalated}` |
| `contents.record.policy_refs` | `records[].decision.policy_refs` | Copy as an array |
| `contents.record.context_hash` | `records[].context.hash` | Copy; must start with `sha256:` |
| `receipt.leafComponents` | `records[].upstream_inclusion_proof.leafComponents` | Preserved verbatim |
| `receipt.cert` | `records[].upstream_inclusion_proof.cert` | Copied in the documented form |
| `receipt.nodeCerts` | `records[].upstream_inclusion_proof.nodeCerts` | Copied (array); required in the older form |
| `receipt.nodeId`, `receipt.serviceEndorsements` | `records[].upstream_inclusion_proof.{nodeId, serviceEndorsements}` | Copied in the documented form, if present |
| `receipt.proof` | `records[].upstream_inclusion_proof.proof` | Preserved verbatim (Merkle path array) |
| `receipt.signature` | `records[].upstream_inclusion_proof.signature` | Preserved verbatim |
| `receipt.serviceId` | `records[].upstream_inclusion_proof.serviceId` | Preserved if present |
| `receipt.enclaveQuote` | `records[].tee_attestation.enclaveQuote` | Copied if present |
| `receipt.mrenclave` / `mrsigner` / `reportData` | `records[].tee_attestation.{mrenclave, mrsigner, reportData}` | Preserved alongside the quote when present |
| *(derived)* | `records[].upstream_signature` | `{"absent_per_record": true, "integrity_mechanism": "azure-confidential-ledger-receipt"}` |
| *(fixed)* | `metadata.upstream_schema_version` | `"1.0"` — the reader-side Azure-CL shape version |

The additive `upstream_inclusion_proof`, `tee_attestation`, and
`upstream_collection_id` record fields ride on
`additionalProperties: true` in the canonical-bundle-v1.0 schema — no
wire-spec extension is required.

### Values that are absent or null

The table is for a strict read without `--schema-version` and `--public-key`, of a
record that holds every other value. `refused` means that the read stops with a
schema error; with `--non-strict` the record is counted as `malformed` instead.
`counted` gives the reason. `left out` means that the bundle record does not have the
field. `not used` means that the bundle record is the same without the value. The
last column is about a mapped record. Counted records are always named in a warning.

Documented form. `contents` is a string of JSON; its fields are shown with dots.
`receipt.receipt.cert` can be absent when the receipt holds `nodeCerts`; without both,
the entry is refused. The fields next to `enclaveQuote` are used only together with it.

<!-- values: azure-cl, documented form -->
| Field | Absent | `null` | Warning |
| --- | --- | --- | --- |
| `collectionId` | `upstream_collection_id` left out | `upstream_collection_id` left out | No |
| `transactionId` | refused | refused | No |
| `contents` | refused | refused | No |
| `contents.record` | counted: `fields_not_in_record` | counted: `fields_not_in_record` | No |
| `contents.record.record_id` | counted: `fields_not_in_record` | `id`: `"None"` | When `null` |
| `contents.record.timestamp` | counted: `fields_not_in_record` | refused | No |
| `contents.record.model` | counted: `fields_not_in_record` | `model.name`: `null` | When `null` |
| `contents.record.model_version` | counted: `fields_not_in_record` | `model.version`: `null` | No |
| `contents.record.decision` | counted: `fields_not_in_record` | refused | No |
| `contents.record.policy_refs` | counted: `fields_not_in_record` | refused | No |
| `contents.record.context_hash` | counted: `fields_not_in_record` | refused | No |
| `receipt` | counted: `no_receipt` | counted: `no_receipt` | No |
| `receipt.state` | not used | not used | No |
| `receipt.transactionId` | not used | refused | No |
| `receipt.receipt` | counted: `no_receipt` | counted: `no_receipt` | No |
| `receipt.receipt.cert` | `upstream_inclusion_proof.cert` left out or refused | refused | No |
| `receipt.receipt.leafComponents` | refused | `upstream_inclusion_proof.leafComponents`: `null` | No |
| every field inside `receipt.receipt.leafComponents` | the same field left out | the same field: `null` | No |
| `receipt.receipt.nodeId` | `upstream_inclusion_proof.nodeId` left out | `upstream_inclusion_proof.nodeId`: `null` | No |
| `receipt.receipt.proof` | refused | refused | No |
| every field inside `receipt.receipt.proof` | the same field left out | the same field: `null` | No |
| `receipt.receipt.serviceEndorsements` | `upstream_inclusion_proof.serviceEndorsements` left out | `upstream_inclusion_proof.serviceEndorsements`: `null` | No |
| `receipt.receipt.signature` | refused | `upstream_inclusion_proof.signature`: `null` | No |
| `contents.record_id` | counted: `fields_not_in_record` | `id`: `"None"` | When `null` |
| `contents.timestamp` | counted: `fields_not_in_record` | refused | No |
| `contents.model` | counted: `fields_not_in_record` | `model.name`: `null` | When `null` |
| `contents.model_version` | counted: `fields_not_in_record` | `model.version`: `null` | No |
| `contents.decision` | counted: `fields_not_in_record` | refused | No |
| `contents.policy_refs` | counted: `fields_not_in_record` | refused | No |
| `contents.context_hash` | counted: `fields_not_in_record` | refused | No |
| `contents.record.request_id` | `upstream_request_id` left out | `upstream_request_id` left out | No |
| `receipt.receipt.nodeCerts` | `upstream_inclusion_proof.nodeCerts` left out | refused | No |
| `receipt.receipt.serviceId` | `upstream_inclusion_proof.serviceId` left out | `upstream_inclusion_proof.serviceId`: `null` | No |
| `receipt.receipt.enclaveQuote` | `tee_attestation` left out | refused | No |
| `receipt.receipt.mrenclave` | `tee_attestation.mrenclave` left out | `tee_attestation.mrenclave`: `null` | No |
| `receipt.receipt.mrsigner` | `tee_attestation.mrsigner` left out | `tee_attestation.mrsigner`: `null` | No |
| `receipt.receipt.reportData` | `tee_attestation.reportData` left out | `tee_attestation.reportData`: `null` | No |
<!-- end of values -->

Older form. The fields next to `enclaveQuote` are used only together with it.

<!-- values: azure-cl, older form -->
| Field | Absent | `null` | Warning |
| --- | --- | --- | --- |
| `collectionId` | `upstream_collection_id` left out | `upstream_collection_id` left out | No |
| `contents` | refused | refused | No |
| `contents.record` | refused | refused | No |
| `contents.record.context_hash` | refused | refused | No |
| `contents.record.decision` | refused | refused | No |
| `contents.record.model` | refused | `model.name`: `null` | When `null` |
| `contents.record.model_version` | refused | `model.version`: `null` | No |
| `contents.record.policy_refs` | refused | refused | No |
| `contents.record.record_id` | refused | `id`: `"None"` | When `null` |
| `contents.record.request_id` | `upstream_request_id` left out | `upstream_request_id` left out | No |
| `contents.record.timestamp` | refused | refused | No |
| `receipt` | refused | refused | No |
| `receipt.enclaveQuote` | `tee_attestation` left out | refused | No |
| `receipt.leafComponents` | refused | `upstream_inclusion_proof.leafComponents`: `null` | No |
| every field inside `receipt.leafComponents` | the same field left out | the same field: `null` | No |
| `receipt.mrenclave` | `tee_attestation.mrenclave` left out | `tee_attestation.mrenclave`: `null` | No |
| `receipt.mrsigner` | `tee_attestation.mrsigner` left out | `tee_attestation.mrsigner`: `null` | No |
| `receipt.nodeCerts` | refused | refused | No |
| `receipt.proof` | refused | refused | No |
| every field inside `receipt.proof` | the same field left out | the same field: `null` | No |
| `receipt.reportData` | `tee_attestation.reportData` left out | `tee_attestation.reportData`: `null` | No |
| `receipt.serviceId` | `upstream_inclusion_proof.serviceId` left out | `upstream_inclusion_proof.serviceId`: `null` | No |
| `receipt.signature` | refused | `upstream_inclusion_proof.signature`: `null` | No |
| `transactionId` | refused | refused | No |
<!-- end of values -->

## 4. Example invocation

```bash
specora-verify read azure-cl \
    --input azure-cl-export.json \
    --key-id spk-abcd1234 \
    --out bundle.json
```

Output is canonical JSON (sorted keys, compact separators, UTF-8).
Two runs against the same input produce byte-identical output — the
determinism invariant, enforced by a hypothesis property test.

### Non-strict mode — drop broken entries with warnings

```bash
specora-verify read azure-cl \
    --input azure-cl-export.json \
    --key-id spk-abcd1234 \
    --non-strict \
    --out bundle.json
```

`--non-strict` drops malformed entries (missing `receipt`, missing
`contents.record` fields, bad `context_hash`, etc.) with a warning
instead of failing the whole read.

### `--public-key` is refused

Azure Confidential Ledger receipts are signed by the ledger's consortium
(ECDSA P-384), not with a per-record Ed25519 key, so this reader has no key
to check. If you pass `--public-key`, the command stops with `USAGE_ERROR`
(exit 3) and reads nothing, so it can never look as if a key was checked.
Leave the option out. The full inclusion proof from each receipt is kept in
the bundle.

## 5. Common errors

| Error code | Meaning | What to do |
|---|---|---|
| `READER_SCHEMA_ERROR: input is not valid JSON` | File is not JSON | Check the export |
| `READER_SCHEMA_ERROR: input must be a JSON object with a top-level 'entries' array …` | Wrong envelope shape | Aggregate per-transaction responses into `{"entries": [...]}`, or hand the reader a single-entry dict with `contents` and `receipt` |
| `READER_SCHEMA_ERROR: transactionId must be a non-empty string` | Entry missing the compound transaction ID | Re-export — `GET /app/transactions/...` should return `transactionId` |
| `READER_SCHEMA_ERROR: contents.record missing required field 'context_hash'` | Customer payload incomplete | Add the field on the writer side; the reader enforces the minimum required subset |
| `READER_SCHEMA_ERROR: receipt must be a JSON object …` | Entry has no receipt | The whole point of Confidential Ledger is the receipt — re-export and attach `GET /app/transactions/{tx}/receipt` to each entry |
| `READER_SCHEMA_ERROR: receipt missing required field 'proof'` | Receipt truncated | Regenerate the receipt from the ledger |
| `READER_SCHEMA_ERROR: contents.record.context_hash must start with 'sha256:' …` | Wrong hash form | Fix the writer to emit `sha256:<hex>` |
| `READER_SCHEMA_ERROR: unsupported schema_version …` | `--schema-version` override is not in the supported set | Drop the override or pass `--schema-version 1.0` |
| `READER_SCHEMA_ERROR: receipt missing required field 'cert'` (older form: `'nodeCerts'`) | The receipt holds no certificate of the node | Get the receipt again |
| `READER_SCHEMA_ERROR: the receipt is for transaction …` | Entry and receipt were put together wrongly | Attach the receipt of the same transaction |
| `READER_IO_ERROR: file not found` | Input path does not exist | Check the path |

## 6. References

- Azure Confidential Ledger overview — [Azure Confidential Ledger documentation](https://learn.microsoft.com/en-us/azure/confidential-ledger/).
- CCF (Confidential Consortium Framework) receipts — [CCF receipts and transactions](https://microsoft.github.io/CCF/main/use_apps/verify_tx.html).
- Specora wire spec v1.0 — [`docs/wire-spec-v1.0.md`](../wire-spec-v1.0.md).
- Canonical bundle schema v1.0 — [`docs/canonical-bundle-schema-v1.0.md`](../canonical-bundle-schema-v1.0.md).
