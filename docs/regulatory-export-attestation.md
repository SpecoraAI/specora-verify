# Verifying a regulatory compliance export

You have received a regulatory compliance export from a team that uses Specora. For each control in a framework such as HIPAA, it lists the evidence fields that control relies on and which of them the team's AI decision records actually captured during the reporting period. Before you cite it in an audit, you need to know two things: that nobody changed the report after it was produced, and that Specora really signed it. You should not have to take the sender's word for either.

`specora-verify` answers both questions on your own machine, with no network access. It rebuilds the export's fingerprint (its seal) from the report's own contents, then checks Specora's signature over that seal with a public key you obtained yourself. If someone edits which fields a control shows as captured, the reporting period, or the list of source evidence, the check fails.

The export tells you what data was recorded. It does not say whether a control works as intended, and it carries no compliance score or count of satisfied controls. That judgment stays with you, working from the records themselves.

## Check an export in one command

You need two files, the export and Specora's published public keys, plus the fingerprint of the Specora key you expect, which you get separately (see "Pin the key" below).

```bash
pip install "specora-verify[crypto]"

specora-verify regulatory-export verify export.json \
    --public-keys-json keys.json \
    --expect-fingerprint <SHA-256 fingerprint of the key you expect>
```

An export that passes every check ends with `Verdict: VERIFIED` and exits `0`. For the synthetic export shipped in this repository, the report reads:

```text
============================================================
SPECORA REGULATORY EXPORT VERIFICATION
============================================================
File:           export.json
Export ID:      00000000-0000-4000-8000-0000000000e1
Org ID:         00000000-0000-4000-8000-0000000000aa
Seal:           42eb4704f84cdc22f5f04a59ad349acde1c2c92d7ee1dd37c2642f41029b70b3 (recomputed from the export)
Key ID:         synthetic-test-key-1
Key Status:     active (as stated in the public-keys document)
Signed At:      2026-02-02T09:15:00Z
Status:         PASS
Note:           This proves the export is the record the key holder signed. It is not a finding that any control is met.

Key Source:     supplied by the caller (--public-keys-json), fingerprint 6b7e767041dc90bf226fe24be3c384cf437027084c0d9c11d75659c45252f643
                Pinned: the key matches the fingerprint given with --expect-fingerprint.
                Key 'synthetic-test-key-1' was taken from the public-keys document as given; the document is not a pin.
============================================================
Verdict: VERIFIED
```

Add `--format json` before the subcommand for one machine-readable JSON document instead. To try the command before you have a real export, run `./examples/verify-regulatory-export.sh`. It checks the synthetic export with its key pinned, then shows an edited copy being rejected.

## What the verdict means

The command reports one of the verdicts every `specora-verify` command uses (see [the API reference](api.md#verdicts)):

| Verdict | Exit code | When |
|---|---|---|
| `VERIFIED` | `0` | The export is attested, carries no score or count field, matches its seal, and the signature verifies under the key you pinned with `--expect-fingerprint`. With `--public-keys-json`, the document also marks that key `active`. |
| `VERIFIED_LIMITED` | `1` (`2` with `--ci`) | Every check passed, but the key was not pinned (`key_not_pinned`), or the public-keys document marks it `retired` (`key_retired`). The result names each reason. |
| `FAILED` | `2` | A check ran and the export did not pass it: it is unattested, carries a score or count field, has a malformed field, does not match its seal, or its signature does not verify. Also when the document marks the key `revoked`, when the attestation time falls outside the key's `not_before` or `not_after`, when the key does not match `--expect-fingerprint`, or when a file repeats a JSON key. |
| `NOT_VERIFIED` | `3` | The `crypto` extra is not installed, so the signature cannot be checked. |
| `ERROR` | `3` | No verdict was reached: no key option, both key options, an unreadable or unusable key, a key the document does not list, a status the document gives that is not `active`, `retired` or `revoked`, or a file that is not JSON. |

Once both files are read, the checks that need no key run first: an export that is unattested or edited is `FAILED` whatever key you supplied. A problem with the key never turns into a pass.

## Where the two files come from

The team that produced the export can send you both files. The export file is the unmodified JSON response of `GET /api/v1/decision-accountability/regulatory-exports/{export_id}` for one export, which needs the team's API token. The keys file is the unmodified JSON response of `GET /api/v1/authority/public-keys`, which needs no token.

The verifier picks the key whose `public_key_id` matches the export's `attestation_key_id`. If you already hold the key as a file, pass it with `--public-key-file` instead of `--public-keys-json`. The file can be a PEM public key, the base64 encoding of the raw 32-byte Ed25519 key, or the same 32 bytes as 64 hex characters. A key file carries no status, so `--public-key-file` cannot tell you whether the key was later retired or revoked.

## Pin the key before you rely on the result

The signature check proves that the export matches what the holder of the key signed. It does not prove that the key belongs to Specora. Anyone who can change both the export and the keys file you downloaded could sign a forgery with a key of their own. That is why the command reports `VERIFIED` only when you pin the key with `--expect-fingerprint`, using a fingerprint you obtained through a separate channel: for example, the value your Specora contact gave you in writing, or a copy you saved earlier.

The fingerprint is the SHA-256 of the raw 32-byte public key, as 64 hex characters. `specora-verify key-info --public-key key.pem` prints it for a key file. Without the pin, an export that passes every other check is `VERIFIED_LIMITED` with `key_not_pinned`.

## What VERIFIED covers

| Covered | How |
|---|---|
| Export id and organization id | Signed in the attestation |
| Industry, framework and framework version | Recomputed into the seal |
| Reporting period start and end | Recomputed into the seal |
| Every control in the control mapping, with the evidence fields it lists as present and missing | Recomputed into the seal |
| The list of source evidence bundles | Recomputed into the seal |
| Which key signed it, and when | Signed in the attestation |
| That the key is the one you expected | `--expect-fingerprint` |

`VERIFIED` does **not** cover fields outside the seal, such as `created_at`, `created_by`, `storage_path`, `anchor_id` or `anchor_method`; an export may carry other top-level fields, and they are not checked. It does not check the source evidence bundles themselves, only their ids; verify each bundle separately with `specora-verify bundle verify`. It does not check that `control_mapping` has the shape described below, only that it is the object that was signed. And it is not a finding that any control is met: it proves the field-coverage record is the one the key holder signed. See [known limitations](known-limitations.md#regulatory-export-checks).

An export that has not been attested is `FAILED`, never a pass. So is an export that carries a `compliance_score`, `controls_satisfied`, `controls_partial` or `controls_gaps` field, even with a `null` value: the format defines none of them, and because they would sit outside the seal, a signature could not vouch for them.

## Why a check can fail

| Reason printed | What it means |
|---|---|
| `export is not attested` | The export has no signature yet. Ask the team to attest it. |
| `export carries fields that are not part of the v1 format: ...` | The export has a score or control-count field. A v1 export never does. |
| `export content does not match its seal` | A sealed field was changed after the export was produced. |
| `signature does not verify` | The seal, ids, key id or time were changed, or the key you supplied did not sign this export. |
| `the signing key ... is revoked in the public-keys document` | Specora marked the key revoked. Do not rely on the export. |
| `the export was attested at ..., before the signing key's not_before` (or `after ... not_after`) | The signing time is outside the period the document gives for the key. |
| `... must include a UTC offset`, `... is not an RFC 3339 timestamp`, `... is not a UUID`, and similar | The file is not an unmodified export response. |

## The exact format, for implementers

This section is for anyone writing their own verifier. The reference implementation is [`specora_verify/regulatory_export.py`](../specora_verify/regulatory_export.py), and the golden vector is in [`specora_verify/vectors/regulatory-export/`](../specora_verify/vectors/regulatory-export/).

### Seal (`export_sha256`)

1. Take these fields from the export, skipping any whose value is `null`: `export_id`, `org_id`, `industry`, `framework`, `framework_version`, `period_start`, `period_end`, `control_mapping`, `source_bundle_ids`.
2. Render `period_start` and `period_end` in UTC with exactly six fractional digits and a `+00:00` offset, for example `2026-01-31T23:59:59.999999+00:00`. The input must be an RFC 3339 timestamp with seconds, at most six fractional digits and an explicit offset (`Z` or `+hh:mm`); reject anything else.
3. Wherever a list contains only strings, at any depth, sort it.
4. Serialize with canonical JSON ([Wire Spec v1.0 §4](wire-spec-v1.0.md)) and take the lowercase hex SHA-256.

Before sealing, reject the export if it has any of these top-level keys, even with a `null` value: `compliance_score`, `controls_satisfied`, `controls_partial`, `controls_gaps`.

`control_mapping` is sealed as an opaque JSON object. The producer writes it as `{"basis": "field_presence", "note": ..., "framework": ..., "controls": {"<control id>": {"description", "applies_to_industry", "evidence_fields", "fields_present", "fields_missing"}}}` (a multi-framework export nests one such object per framework under `frameworks`), but a verifier does not need to parse it to check the seal.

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

`export_id` and `org_id` must be lowercase hyphenated UUIDs and `export_sha256` 64 lowercase hex characters, exactly as written in the export. `attestation_signature` is the base64 encoding of the 64-byte signature. `attested_at` is always whole seconds; a value with a fractional part, even `.000`, is malformed.

### Choosing the key from a public-keys document

The document must be a JSON object with a `keys` list of objects, each with a distinct, non-empty `public_key_id`. The entry whose `public_key_id` equals `attestation_key_id` must have `algorithm` `ed25519`, a non-empty `public_key`, a `status` of `active`, `retired` or `revoked`, and `not_before` and `not_after` that are absent, `null`, or RFC 3339 timestamps with an offset. A `revoked` key fails the export; a `retired` key limits the verdict to `VERIFIED_LIMITED` (`key_retired`); an attestation time before `not_before` or after `not_after` fails the export. Any other document is refused before the signature is checked.
