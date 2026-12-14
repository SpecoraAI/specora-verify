# Regulatory export attestation vector

Synthetic test material for `specora-verify regulatory-export verify`. Nothing here was issued by Specora, and the private half of the key was discarded after signing.

| File | Contents |
|---|---|
| `export.json` | The JSON response of `GET /api/v1/decision-accountability/regulatory-exports/{export_id}` for one synthetic export, exactly as a verifier receives it. |
| `expected.json` | The expected verdict (`PASS`), the seal, the canonical signed bytes, and the public key in base64. |
| `public-keys.json` | A `GET /api/v1/authority/public-keys` response with the active key and a revoked key. |
| `public-key.pem` | The active key as PEM. |

The export was sealed and signed by the Specora platform reference implementation, so this verifier passing it shows the two agree byte for byte. Some details are there on purpose: `source_bundle_ids` and one `evidence_refs` list are out of order (the seal sorts string lists), and `period_end` has microseconds (the seal renders six fractional digits).

Tamper cases are built in `tests/test_regulatory_export.py` by mutating `export.json`. See `docs/regulatory-export-attestation.md` for the format.
