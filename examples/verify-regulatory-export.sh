#!/usr/bin/env bash
# examples/verify-regulatory-export.sh
#
# Check a Specora regulatory compliance export yourself. The verifier
# recomputes the export's seal from its own contents (field-coverage control
# mapping, period, source bundles) and checks the Ed25519 attestation over that seal
# with the governance public key you supply. Nothing is sent anywhere.
#
# Run from the repo root:
#
#     ./examples/verify-regulatory-export.sh                       # bundled synthetic export
#     ./examples/verify-regulatory-export.sh export.json keys.json # your own files
#
# To verify your own export, save the two API responses first:
#
#     curl -fsS -H "Authorization: Bearer $SPECORA_API_TOKEN" \
#       "https://api.specora.ai/api/v1/decision-accountability/regulatory-exports/$EXPORT_ID" \
#       -o export.json
#     curl -fsS "https://api.specora.ai/api/v1/authority/public-keys" -o keys.json
#
# Pin the public key out of band before you rely on a PASS: compare the key in
# keys.json with the value your Specora contact gave you. A PASS proves the
# export matches what the holder of that key signed, nothing more.
#
# The bundled export and key are synthetic test material, not issued by
# Specora (see specora_verify/vectors/regulatory-export/).
#
# Requires the crypto extra: pip install "specora-verify[crypto]"

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VECTORS="specora_verify/vectors/regulatory-export"
EXPORT="${1:-$VECTORS/export.json}"
KEYS="${2:-$VECTORS/public-keys.json}"

echo "==> Specora: verify a regulatory compliance export offline"
echo "    export: $EXPORT"
echo "    keys:   $KEYS"
echo

if [[ "$EXPORT" == "$VECTORS/export.json" ]]; then
    echo "==> Step 1: the untouched synthetic export must PASS"
    python3 -m specora_verify regulatory-export verify "$EXPORT" --public-keys-json "$KEYS"
    echo

    echo "==> Step 2: the same export, edited to claim a missing field was captured, must FAIL"
    WORK="$(mktemp -d)"
    trap 'rm -rf "$WORK"' EXIT
    python3 - "$EXPORT" "$WORK/tampered.json" <<'PY'
import json
import sys

export = json.load(open(sys.argv[1]))
# Move one missing evidence field into fields_present.
control = next(
    c for c in export["control_mapping"]["controls"].values() if c["fields_missing"]
)
control["fields_present"].append(control["fields_missing"].pop())
json.dump(export, open(sys.argv[2], "w"))
PY
    if python3 -m specora_verify regulatory-export verify "$WORK/tampered.json" \
        --public-keys-json "$KEYS"; then
        echo "    UNEXPECTED: an edited export passed. Do not trust this installation."
        exit 1
    fi
    echo "    edited export rejected, as it should be"
    echo
    echo "==> PASS: untouched export verified, edited export rejected"
else
    python3 -m specora_verify regulatory-export verify "$EXPORT" --public-keys-json "$KEYS"
fi
