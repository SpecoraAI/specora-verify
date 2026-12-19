# Regulatory export attestation vector

Synthetic test material for `specora-verify regulatory-export verify`. Nothing here was issued by Specora, and the private half of the key was discarded after signing.

| File | Contents |
|---|---|
| `export.json` | The JSON response of `GET /api/v1/decision-accountability/regulatory-exports/{export_id}` for one synthetic export, exactly as a verifier receives it. |
| `expected.json` | The expected verdict (`VERIFIED`), the seal, the canonical signed bytes, and the public key in base64. |
| `public-keys.json` | A `GET /api/v1/authority/public-keys` response with the active key and a revoked key. |
| `public-key.pem` | The active key as PEM. |

The export was sealed and signed by the Specora platform reference implementation, so this verifier passing it shows the two agree byte for byte. Some details are there on purpose: `source_bundle_ids` and every `evidence_fields` list are out of order (the seal sorts lists made only of strings), and `period_end` has microseconds (the seal renders six fractional digits).

`control_mapping` is the platform's field-coverage record for a synthetic HIPAA export built from two synthetic decision records. It keeps three of the mapped controls, one with every field captured, one with some and one with none, and for each lists the fields the mapping refers to and which of them occur in those records. The seal treats `control_mapping` as an opaque object, so a longer list would test nothing more. It carries no status or score, and neither does any other field of the export.

`VERIFIED` is the verdict the library gives with this key, and the verdict the command gives when the key is pinned:

```bash
specora-verify regulatory-export verify export.json --public-keys-json public-keys.json \
    --expect-fingerprint 6b7e767041dc90bf226fe24be3c384cf437027084c0d9c11d75659c45252f643
```

Without `--expect-fingerprint` the command reports `VERIFIED_LIMITED` with `key_not_pinned` (exit 1).

Tamper cases are built in `tests/test_regulatory_export.py` and `tests/test_cli_regulatory_export.py` by mutating `export.json`. See `docs/regulatory-export-attestation.md` for the format.
