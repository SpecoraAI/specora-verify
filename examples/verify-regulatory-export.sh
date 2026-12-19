#!/usr/bin/env bash
# examples/verify-regulatory-export.sh
#
# Check a Specora regulatory compliance export yourself. The verifier
# recomputes the export's seal from its own contents (field-coverage control
# mapping, period, source bundles) and checks the Ed25519 attestation over
# that seal with the governance public key you supply. Nothing is sent
# anywhere.
#
# Run from the repo root:
#
#     ./examples/verify-regulatory-export.sh                                  # bundled synthetic export
#     ./examples/verify-regulatory-export.sh export.json keys.json [SHA256]  # your own files
#
# For your own export, save the two API responses first: the export from
# GET /api/v1/decision-accountability/regulatory-exports/{export_id} and the
# keys from GET /api/v1/authority/public-keys. SHA256 is the fingerprint of
# the key you expect, obtained out of band (for example from your Specora
# contact in writing). With it, an export that passes every check is
# VERIFIED (exit 0). Without it the result is VERIFIED_LIMITED with
# key_not_pinned (exit 1): the export matches what the holder of that key
# signed, but nothing tied the key to Specora.
#
# The bundled export and key are synthetic test material, not issued by
# Specora (see specora_verify/vectors/regulatory-export/).
#
# Requires the crypto extra: pip install "specora-verify[crypto]"

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VECTORS="specora_verify/vectors/regulatory-export"
# Fingerprint of the synthetic vector key (SHA-256 of its raw 32 bytes).
SYNTHETIC_KEY_FINGERPRINT="6b7e767041dc90bf226fe24be3c384cf437027084c0d9c11d75659c45252f643"

if [[ $# -eq 0 ]]; then
    EXPORT="$VECTORS/export.json"
    KEYS="$VECTORS/public-keys.json"

    echo "==> Specora: verify a regulatory compliance export offline"
    echo "    export: $EXPORT"
    echo "    keys:   $KEYS"
    echo

    echo "==> Step 1: the untouched synthetic export, with its key pinned, must be VERIFIED"
    python3 -m specora_verify regulatory-export verify "$EXPORT" \
        --public-keys-json "$KEYS" --expect-fingerprint "$SYNTHETIC_KEY_FINGERPRINT"
    echo

    echo "==> Step 2: the same export, edited to claim a missing field was captured, must be FAILED"
    WORK="$(mktemp -d)"
    trap 'rm -rf "$WORK"' EXIT
    python3 - "$EXPORT" "$WORK/tampered.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    export = json.load(source)
# Move one missing evidence field into fields_present.
control = next(c for c in export["control_mapping"]["controls"].values() if c["fields_missing"])
control["fields_present"].append(control["fields_missing"].pop())
with open(sys.argv[2], "w", encoding="utf-8") as target:
    json.dump(export, target)
PY
    status=0
    python3 -m specora_verify regulatory-export verify "$WORK/tampered.json" \
        --public-keys-json "$KEYS" --expect-fingerprint "$SYNTHETIC_KEY_FINGERPRINT" || status=$?
    if [[ "$status" -ne 2 ]]; then
        echo "    UNEXPECTED: the edited export exited $status, not 2 (FAILED)."
        echo "    Do not trust this installation."
        exit 1
    fi
    echo
    echo "==> Done: untouched export VERIFIED, edited export FAILED"
elif [[ $# -eq 2 ]]; then
    python3 -m specora_verify regulatory-export verify "$1" --public-keys-json "$2"
elif [[ $# -eq 3 ]]; then
    python3 -m specora_verify regulatory-export verify "$1" --public-keys-json "$2" \
        --expect-fingerprint "$3"
else
    echo "usage: $0 [export.json keys.json [SHA256]]" >&2
    exit 3
fi
