# Verifying a regulatory compliance export

You have received a regulatory compliance export from a team that uses Specora. For each control in a framework such as HIPAA or SOC 2, it lists the evidence fields that control relies on and which of them the team's AI decision records actually captured during the reporting period. Before you cite it in an audit, you need to know two things: that nobody changed the report after it was produced, and that Specora really signed it. You should not have to take the sender's word for either.

`specora-verify` answers both questions on your own machine. It rebuilds the export's fingerprint from the report's own contents, then checks Specora's signature over that fingerprint with a public key you obtained yourself. If someone edits which fields a control shows as captured, the reporting period, or the list of source evidence, the check fails.

The export tells you what data was recorded. It does not say whether a control is designed or operating effectively, and it carries no compliance score or count of satisfied controls. That judgment stays with you, working from the records themselves.

## Check an export in one command

You need two files: the export, and Specora's published public keys.

```bash
pip install "specora-verify[crypto]"

specora-verify regulatory-export verify export.json --public-keys-json keys.json
```

A passing export prints:

```text
verification: PASS
  export_id:     00000000-0000-4000-8000-0000000000e1
  org_id:        00000000-0000-4000-8000-0000000000aa
  export_sha256: 252e27146c2fe67ca27909b40f6ab2e3efc8e7e6707d7c226541d9cee5e457f5 (recomputed from the export)
  key_id:        synthetic-test-key-1
  signed_at:     2026-02-02T09:15:00Z
```

The command exits `0` on PASS, `2` on FAIL, and `3` when it cannot run (for example, no usable key). Add `--format json` before the subcommand for machine-readable output. To try it before you have a real export, run `./examples/verify-regulatory-export.sh`, which checks the synthetic export shipped in this repository and shows an edited copy being rejected.

## Where the two files come from

The team that produced the export can send you both files, or you can fetch them with their API token:

```bash
curl -fsS -H "Authorization: Bearer $SPECORA_API_TOKEN" \
  "https://api.specora.ai/api/v1/decision-accountability/regulatory-exports/$EXPORT_ID" \
  -o export.json

curl -fsS "https://api.specora.ai/api/v1/authority/public-keys" -o keys.json
```

The export file is the unmodified JSON response for one export. The keys file is the unmodified JSON response of the public-keys endpoint. The verifier picks the key whose `public_key_id` matches the export's `attestation_key_id` and refuses keys marked `revoked`.

If you already hold the key as a file, pass it directly with `--public-key-file`. The file can be a PEM public key or the base64 encoding of the raw 32-byte Ed25519 key.

## Pin the key before you rely on a PASS

A PASS proves that the export matches what the holder of the key signed. It does not prove that the key belongs to Specora. Downloading the key from the same place as the export would let anyone who controls that channel sign a forgery, so confirm the key through a separate channel: compare it with the value your Specora contact gave you in writing, or with a copy you saved earlier.

## What a PASS covers

| Covered by a PASS | How |
|---|---|
| Export id and organization id | Signed in the attestation |
| Industry, framework and framework version | Recomputed into the seal |
| Reporting period start and end | Recomputed into the seal |
| Every control in the control mapping, with the evidence fields it lists as present and missing | Recomputed into the seal |
| The list of source evidence bundles | Recomputed into the seal |
| Which key signed it, and when | Signed in the attestation |

A PASS does **not** cover fields outside the seal, such as `created_at`, `created_by`, or `storage_path`. It also does not check the source evidence bundles themselves; verify those separately with `specora-verify bundle verify`. And it is not a finding that any control is met: it proves the field-coverage record is the one Specora signed.

An export that has not been attested is a FAIL, never a PASS. So is an export that carries a `compliance_score`, `controls_satisfied`, `controls_partial` or `controls_gaps` field: the format defines none of them, and because they would sit outside the seal, a signature could not vouch for them.

## Why a check can fail

| Reason printed | What it means |
|---|---|
| `export is not attested` | The export has no signature yet. Ask the team to attest it. |
| `export carries fields that are not part of the v1 format: ...` | The export has a score or control-count field. A v1 export never does. |
| `export content does not match its seal` | A sealed field was changed after the export was produced. |
| `signature does not verify` | The seal, ids, key id or time were changed, or the key you supplied did not sign this export. |
| `... must include a UTC offset`, `... is not a UUID`, and similar | The file is not an unmodified export response. |

## The exact format, for implementers

This section is for anyone writing their own verifier. The reference implementation is [`specora_verify/regulatory_export.py`](../specora_verify/regulatory_export.py), and the golden vector is in [`specora_verify/vectors/regulatory-export/`](../specora_verify/vectors/regulatory-export/).

### Seal (`export_sha256`)

1. Take these fields from the export, skipping any whose value is `null`: `export_id`, `org_id`, `industry`, `framework`, `framework_version`, `period_start`, `period_end`, `control_mapping`, `source_bundle_ids`.
2. Render `period_start` and `period_end` in UTC with exactly six fractional digits and a `+00:00` offset, for example `2026-01-31T23:59:59.999999+00:00`. Reject timestamps without an offset.
3. Wherever a list contains only strings, at any depth, sort it.
4. Serialize with canonical JSON ([Wire Spec v1.0 §4](wire-spec-v1.0.md)) and take the lowercase hex SHA-256.

Before sealing, reject the export if it has any of these top-level keys, even with a `null` value: `compliance_score`, `controls_satisfied`, `controls_partial`, `controls_gaps`.

`control_mapping` is sealed as an opaque JSON object. The platform writes it as `{"basis": "field_presence", "note": ..., "framework": ..., "controls": {"<control id>": {"description", "applies_to_industry", "evidence_fields", "fields_present", "fields_missing"}}}` (a multi-framework export nests one such object per framework under `frameworks`), but a verifier does not need to parse it to check the seal.

### Attestation envelope

The signature is Ed25519 over the canonical JSON of this object, rebuilt from the export:

```json
{
  "schema": "specora.regulatory-export-attestation/v1",
  "export_id": "<export_id>",
  "org_id": "<org_id>",
  "export_sha256": "<export_sha256>",
  "key_id": "<attestation_key_id>",
  "algorithm": "ed25519",
  "signed_at": "<attested_at in UTC as YYYY-MM-DDTHH:MM:SSZ>"
}
```

`attestation_signature` is the base64 encoding of the 64-byte signature. `attested_at` is always whole seconds; a value with fractional seconds is malformed.
