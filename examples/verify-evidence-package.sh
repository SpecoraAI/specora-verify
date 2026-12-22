#!/usr/bin/env bash
# examples/verify-evidence-package.sh
#
# Check a Specora evidence package yourself, with the package file and
# Specora's public key and nothing else. Nothing is sent anywhere.
#
# Run from the repo root:
#
#     ./examples/verify-evidence-package.sh                                    # bundled synthetic package
#     ./examples/verify-evidence-package.sh package.zip key.pem KEY_ID [SHA256]  # your own files
#
# Get the public key, its key id and its SHA-256 fingerprint from Specora
# directly, not from the package or from the person who sent it to you. With
# the fingerprint, a package that passes every check is VERIFIED (exit 0).
# Without it the result is VERIFIED_LIMITED with key_not_pinned (exit 1).
#
# VERIFIED means the package is intact and was signed with that key. It does
# not mean that every request was captured or that any control works; the
# report lists what the check does not show.
#
# The bundled package and key are synthetic test material (see
# specora_verify/vectors/evidence-package/).
#
# Requires the crypto extra: pip install "specora-verify[crypto]"

set -euo pipefail

usage() {
    echo "usage: $0 [package.zip key.pem KEY_ID [SHA256]]" >&2
    exit 3
}

if [[ $# -eq 3 ]]; then
    exec python3 -m specora_verify package verify "$1" --public-key "$2" --key-id "$3"
elif [[ $# -eq 4 ]]; then
    exec python3 -m specora_verify package verify "$1" --public-key "$2" --key-id "$3" \
        --expect-fingerprint "$4"
elif [[ $# -ne 0 ]]; then
    usage
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VECTORS="specora_verify/vectors/evidence-package"
KEY="$VECTORS/keys/test-signing-key.pub.pem"
KEY_ID="evidence-package-vector-test-key"
# Fingerprint of the synthetic vector key (SHA-256 of its raw 32 bytes).
SYNTHETIC_KEY_FINGERPRINT="6f45ecf9b081d7b03623274f650e763a756dc48684596d210dfa3ca1887292e6"

echo "==> Step 1: a synthetic package with two gaps, with its key pinned, must be VERIFIED"
python3 -m specora_verify package verify "$VECTORS/valid/two-gaps.zip" \
    --public-key "$KEY" --key-id "$KEY_ID" --expect-fingerprint "$SYNTHETIC_KEY_FINGERPRINT"
echo

echo "==> Step 2: the same package with one record removed must be FAILED"
status=0
python3 -m specora_verify package verify "$VECTORS/tampered/removed-record.zip" \
    --public-key "$KEY" --key-id "$KEY_ID" \
    --expect-fingerprint "$SYNTHETIC_KEY_FINGERPRINT" || status=$?
if [[ "$status" -ne 2 ]]; then
    echo "    UNEXPECTED: the changed package exited $status, not 2 (FAILED)."
    echo "    Do not trust this installation."
    exit 1
fi
echo
echo "==> Done: untouched package VERIFIED, changed package FAILED"
