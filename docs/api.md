# API reference — `specora_verify` (Python library)

`specora-verify` is built around a stable command-line interface, but
every CLI subcommand is a thin wrapper over a small, public Python API
that you can import and call directly. This page is the reference for
that library surface.

If you only need to verify bundles in CI or at an auditor's desk,
prefer the CLI — see [quickstart.md](quickstart.md). Reach for this
page when you want to embed verification in another tool, build a
custom reader, or call canonicalization from non-CLI code.

## Stability contract

- **Public modules** documented on this page follow [Wire Spec
  v1.0](wire-spec-v1.0.md) versioning rules. A breaking change requires
  a major version of this package. When it changes the wire format, it also
  requires a major version of the wire spec.
- **Underscore-prefixed names** (e.g. `_compute_key_fingerprint`) are
  internal. Do not import them; they may change in any release.
- **The `specora_verify.cli` module** is private to the CLI entry
  point. Treat it as an implementation detail. If a program calls
  `cli.main` anyway, its own output streams are used as they are, and it
  gets its own signal handlers and signal mask back when `main` returns.
  The first signal stops the run as on the command line (or, once the
  result is decided, is held and then dropped); any later signal ends the
  process at once by that signal.

The byte-level guarantees of canonical JSON output, hashing, and
signature verification are normative and match the wire spec exactly.
A divergence between this library and the spec is a bug in the
library, not the spec — open an issue.

## Installation

```bash
pip install specora-verify              # core (stdlib only)
pip install "specora-verify[crypto]"    # adds Ed25519 verification
pip install "specora-verify[fetchers]"  # adds S3, GitHub, DNS fetchers
pip install "specora-verify[sigstore]"  # adds Sigstore bundle support
pip install "specora-verify[all]"       # everything
```

Requires Python 3.11 or newer. Full installation matrix:
[installation.md](installation.md).

## Module map

| Module | Purpose |
|---|---|
| `specora_verify.canonical` | Canonical JSON serialization (Wire Spec v1.0 §3) |
| `specora_verify.hash` | SHA-256 hashing of canonical bytes |
| `specora_verify.signature` | Ed25519 signature verification (Wire Spec v1.0 §4) |
| `specora_verify.weak_keys` | Refusal of small-order and malformed Ed25519 public keys |
| `specora_verify.wire_spec` | Wire Spec v1.1 bundle check: agent identity and outer signature |
| `specora_verify.regulatory_export` | Regulatory compliance export check: seal and Ed25519 attestation |
| `specora_verify.evidence_package` | Evidence package check, format version 1 |
| `specora_verify.fingerprint` | Key fingerprint and key-id derivation |
| `specora_verify.revocation` | Offline revocation-list parsing and trust checks |
| `specora_verify.key_source` | Caller-supplied key labelling and `--expect-fingerprint` |
| `specora_verify.jsonload` | JSON parsing that rejects repeated keys, `NaN` and `Infinity` |
| `specora_verify.receipt` | Verification receipt generation (archivable proof) |
| `specora_verify.errors` | Exception hierarchy and CI-aware exit codes |
| `specora_verify.contracts` | Spec-id contract registry |
| `specora_verify.validators.manifest` | Manifest payload validation |
| `specora_verify.validators.bundle` | ZIP bundle structural verification |
| `specora_verify.validators.zipscan` | Accepts only a canonical ZIP subset (see docs/migration-2.0.md) and returns the SHA-256 of each entry's decompressed bytes |
| `specora_verify.validators.deflate_check` | An independent reading of a deflate stream; refuses streams some inflaters reject |
| `specora_verify.validators.extract` | `extract_scanned(raw, scan, target)`: creates the new folder `target` and writes exactly the bytes an accepted scan hashed; on failure removes what it created |
| `specora_verify.validators.anchor` | External-anchor payload validation |
| `specora_verify.validators.certification` | Certification attestation lifecycle |
| `specora_verify.validators.chain` | Transparency-chain verification |
| `specora_verify.validators.external_anchor` | External-anchor chain verification |
| `specora_verify.readers` | Provider audit-log readers (Anthropic, CloudTrail, Azure CL, …) |
| `specora_verify.output` | Result formatters (`text` and `json`) — used by the CLI |

## Canonicalization — `specora_verify.canonical`

Canonical JSON is the foundation of every guarantee in this library.
The same input must always produce the same bytes; if it doesn't,
nothing else this library says can be trusted.

```python
from specora_verify.canonical import canonical_json_bytes, canonical_json_str

# Canonical bytes — what you hash and sign
canonical_json_bytes({"b": 2, "a": 1})
# b'{"a":1,"b":2}'

# Canonical string — for display / comparison
canonical_json_str([3, 1, 2])
# '[3,1,2]'
```

Rules (Wire Spec v1.0 §3):

- `sort_keys=True` — keys sorted lexicographically by Unicode code
  point.
- `separators=(",", ":")` — no whitespace.
- `ensure_ascii=True` — non-ASCII escaped as `\uXXXX`.
- `allow_nan=False` — `NaN`, `+Infinity`, `-Infinity` are rejected.
- UTF-8, no trailing newline.

Floats are canonicalized but their use in normative payloads is
discouraged — see [`validators.manifest._check_no_floats`](#manifest-validation--specora_verifyvalidatorsmanifest)
for the guard the manifest validator applies.

## Hashing — `specora_verify.hash`

```python
from specora_verify.hash import sha256_hex, compute_manifest_hash

sha256_hex(b'{"a":1,"b":2}')
# 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'

compute_manifest_hash({"manifest": {...}})
# Equivalent to sha256_hex(canonical_json_bytes(payload))
```

## Signature verification — `specora_verify.signature`

Requires the `[crypto]` extra. Without it, `verify_signature` raises
`VerificationError(code=CRYPTO_MISSING)` — call `is_crypto_available()`
first if you need to gate behavior.

```python
from specora_verify.signature import (
    is_crypto_available,
    load_public_key,
    get_key_info,
    verify_signature,
    verify_artifact_signature,
)

if not is_crypto_available():
    raise RuntimeError("install specora-verify[crypto]")

# Load a key in any supported format (auto-detected)
pubkey = load_public_key(open("pubkey.pem").read())

# Verify a signature over a manifest hash (the canonical workflow)
result = verify_signature(
    manifest_hash="abcd...",  # hex string
    signature_b64="MEQCIQ...==",  # base64 Ed25519 signature
    public_key=pubkey,
)
assert result.verified
```

Key fields on `SignatureVerificationResult`:

- `verified: bool` — whether the signature is valid.
- `error_code: str | None` — `KEY_LOAD_FAILED`, `SIGNATURE_INVALID`,
  `SIGNATURE_FORMAT`, or `CRYPTO_MISSING`.
- `key_fingerprint: str | None` — SHA-256 fingerprint of the public
  key bytes.

The signature is verified over the **UTF-8 encoded manifest hash
hex string**, not the binary hash bytes. This matches the server-side
signing path; do not pre-decode the hex.

`load_public_key` and `verify_signature` refuse an Ed25519 public key that
is a point of small order, is not on the curve, or is not canonically
encoded (`specora_verify.weak_keys.weak_ed25519_key_reason`). With such a
key some fixed signatures verify for every message, so a pass would not
identify a signer.

### Agent identity in v1.1 bundles: `specora_verify.wire_spec`

```python
from specora_verify.wire_spec import validate_bundle_v1_1

result = validate_bundle_v1_1(
    bundle,
    issuer_public_key_hex=issuer_hex,  # pinned out of band
    signature_b64=signature,  # detached signature over the bundle (wire spec 2.8)
    producer_public_key=producer_pem,  # pinned out of band
)
```

`result.valid` is true only when the bundle has at least one record, every
`agent_identity` certificate verifies, and the outer signature verifies.
`result.identities_valid` reports the certificate checks alone, and
`result.signature_checked` whether a signature was verified. A certificate
does not bind the record it sits on, so without the outer signature
`valid` is false.

### Regulatory compliance exports: `specora_verify.regulatory_export`

```python
import json

from specora_verify.regulatory_export import select_public_key, verify_regulatory_export

export = json.load(open("export.json", encoding="utf-8"))
keys = json.load(open("keys.json", encoding="utf-8"))
key = select_public_key(keys, export["attestation_key_id"])  # ValueError if not listed or malformed
result = verify_regulatory_export(export, public_key=key)
print(result.verdict, result.limitations, result.reason)
```

`verify_regulatory_export` recomputes the export's seal (`export_sha256`)
from its sealed fields and verifies the Ed25519 signature over the
`specora.regulatory-export-attestation/v1` envelope. `result.verdict` is
`VERIFIED`, `VERIFIED_LIMITED` (only for a key the document marks
`retired`, with `key_retired` in `result.limitations`) or `FAILED` (with
`result.reason`). An unattested export, an export carrying
`compliance_score`, `controls_satisfied`, `controls_partial` or
`controls_gaps` (even `null`), a malformed field, a seal mismatch, a bad
signature, a `revoked` key and an attestation time outside the key's
`not_before` and `not_after` are all `FAILED`. `public_key` may also be a
PEM, base64 or hex string or raw bytes; the function does not pin the key,
so check its fingerprint yourself (the CLI does this with
`--expect-fingerprint`). A key that cannot be loaded, or is a small-order
key, raises `VerificationError`; a missing `crypto` extra raises
`CryptoUnavailableError`. `check_export_contents(export)` runs only the
checks that need no key and returns a `FAILED` result or `None`.
`VERIFIED` proves the export is the record the key holder signed, not that
any control is met. The format is in
[regulatory-export-attestation.md](regulatory-export-attestation.md).

### Evidence packages: `specora_verify.evidence_package`

```python
from pathlib import Path

from specora_verify.evidence_package import verify_evidence_package

result = verify_evidence_package(
    "package.zip",
    public_key=Path("specora-key.pem").read_bytes(),
    key_id="the key id Specora gave you",
)
print(result.verdict, result.failure)
if result.package is not None:
    print(result.package.manifest["counts"], len(result.package.gaps))
    print(result.package.limitations["items"])
```

`verify_evidence_package` runs the 13 steps of
[evidence-package-v1.md](evidence-package-v1.md) section 9 on a path or on
the package's bytes. `result.verdict` is `VERIFIED` or `FAILED`. On
`FAILED`, `result.failure` has the `step`, `code` and `message` of the first
step that failed, and `result.package` is `None`, because nothing in a
package that fails has been verified. On `VERIFIED`, `result.package` holds
the parsed manifest, records, limitations and signature envelope. Show the
limitations to whoever relies on the result.

`public_key` may be PEM, base64 or hex, or the raw 32 bytes. The function
does not pin the key, so check its fingerprint yourself (the CLI does this
with `--expect-fingerprint`). A key that cannot be used, or an empty
`key_id`, raises `VerificationError`; a missing `crypto` extra raises
`CryptoUnavailableError`; a file that cannot be read raises `OSError`.
`max_uncompressed_bytes` sets the size limit (default 1 GiB).

`VERIFIED` means the package is intact and was signed by the holder of the
key given. It does not mean that every request was captured or that any
control works. See the [reviewer guide](evidence-package-review.md).

## Key fingerprints — `specora_verify.fingerprint`

```python
from specora_verify.fingerprint import (
    compute_key_fingerprint,
    derive_key_id,
    compute_key_fingerprint_and_id,
)

fp = compute_key_fingerprint(raw_public_key_bytes)  # hex SHA-256 fingerprint
key_id = derive_key_id(fp)  # short canonical key id
fp, key_id = compute_key_fingerprint_and_id(raw_public_key_bytes)
```

The key-id format matches the wire spec; downstream consumers can
treat it as opaque.

## Revocation and trust — `specora_verify.revocation`

```python
from specora_verify.revocation import (
    load_revocation_list,
    check_key_trust,
)

rl = load_revocation_list("revocation.json")
result = check_key_trust(
    revocation_list=rl,
    key_fingerprint="abcd...",
    require_trusted=True,  # fail if key is not explicitly active
)
assert result.trusted
```

`load_revocation_list` validates the schema and returns a
`RevocationList`. When the list names one key more than once with
different statuses, the most restrictive status applies whatever the
order (revoked, then retired, then active), and `RevocationList.conflicts`
describes each such key. `check_key_trust` returns a `TrustCheckResult` with
`trusted: bool`, `status: str` (`"active"`, `"revoked"`, `"unknown"`),
and an optional `revoked_at` timestamp.

## Verification receipts — `specora_verify.receipt`

Receipts are the archivable, auditor-friendly output of a verification
run — the thing you hand to a regulator months later to demonstrate
that a verification happened and what it concluded.

```python
from specora_verify.receipt import (
    generate_artifact_receipt,
    generate_bundle_receipt,
)

receipt = generate_artifact_receipt(
    artifact_path="claim.json",
    signature_path="claim.sig",
    public_key_path="pubkey.pem",
)
print(receipt.to_json(indent=2))
```

Every receipt's `verification` block states `result` (`PASS`, `WARN` or
`FAIL`), the matching `verdict` (`VERIFIED`, `VERIFIED_LIMITED` or
`FAILED`) and `limitations`. A signed artifact checked without a revocation
list, or with a list that does not name the key, is `WARN` with
`key_trust_unknown`; a key the list marks retired is `WARN` with
`key_retired`; a hash-only receipt is `WARN` with `signatures_not_checked`.
`VERIFIED_LIMITED` always comes with at least one limitation. In the
`trust` block, `trusted` is true only for a key the revocation list names
as active, and `rejected` is true for a key that was refused (revoked, or
refused by `--require-trusted-key`); a rejected key makes the receipt
`FAIL`.

The receipt schema is normative and matches
[`docs/schemas/governance-attestation-v1.0.json`](schemas/) where
applicable.

## Manifest validation — `specora_verify.validators.manifest`

```python
from specora_verify.validators.manifest import validate_manifest

result = validate_manifest(payload, contract=None)  # contract auto-detected
if not result.valid:
    for err in result.errors:
        print(err)
```

`ManifestValidationResult.errors` is a list of human-readable strings;
each error is an explicit, fixable claim about a field, not a stack
trace.

Beyond field types and enums, `validate_manifest` checks consistency
between fields and lists those failures in `consistency_errors` (they are
also in `errors`): timestamps must be real calendar dates; `period_end`
must not precede `period_start`; a proof or attestation manifest's
`created_at` must not precede `period_start`; in an anchor payload,
`first_seq` and `last_seq` must both be set or both be null, `last_seq`
must not be less than `first_seq`, and `leaf_count` must be at least 1 and
at most `last_seq - first_seq + 1` when a range is set. Anchor payloads and
anchor receipts must declare the schema versions and hash algorithm this
tool implements (`1.0.0`, `sha256`), and an anchor receipt must carry
`transparency_log_index`. `manifest verify` also rejects a file that
repeats a JSON key (`DUPLICATE_KEY`) or is not a JSON object
(`NOT_AN_OBJECT`).

## Bundle verification — `specora_verify.validators.bundle`

```python
from specora_verify.validators.bundle import verify_bundle

result = verify_bundle("evidence.zip")
for art in result.artifacts:
    print(art.name, art.verified, art.error)
```

`verify_bundle` walks a Specora-format ZIP, verifies the manifest and
each artifact's hash and size. The manifest's `schema_version` must be one
of `SUPPORTED_BUNDLE_SCHEMA_VERSIONS` (currently `("1.1.0",)`); a missing,
non-string or unknown version fails before any artifact is checked, and
`schema_version_supported` reports the outcome. A `manifest.json` that
repeats a JSON key fails.

`verify_bundle(path, extract_to=folder, allow_unauthenticated=True)`
writes the verified files into a new `folder` when the verdict is a full
pass (`VERIFIED`, or `VERIFIED_LIMITED` with only `not_authenticated` when
`allow_unauthenticated` is true), and nothing otherwise. Files get mode
0644 and folders 0755, less the process umask. `folder` must not exist;
the path rule, the order of steps and the threat model are in
docs/migration-2.0.md under "Extracting a bundle". In short, another program
running as the same user and changing files in the folder during the run is
outside what extraction protects against. On Windows nothing is extracted:
`result.extraction_error` says extraction is not available on this platform.
`result.extracted_to` names the folder; `result.extraction_error` says why
nothing was written. Use this, not another unzip tool, to get the bytes the
result speaks for.

## Anchor and chain validation

```python
from specora_verify.validators.anchor import validate_anchor_payload, verify_anchor_vectors
from specora_verify.validators.chain import verify_chain  # see source for full signature
from specora_verify.validators.external_anchor import (
    verify_external_anchor,
    verify_external_anchor_chain,
)
```

These cover the transparency-chain primitives in the wire spec. They
are stable but rarely needed by end users — the CLI subcommands
`anchor`, `verify-log`, `verify-external-anchor`, and `mirror` are the
usual interface.

## Certification — `specora_verify.validators.certification`

The certification module generates and validates the attestations
that a producer issues alongside a bundle.

```python
from specora_verify.validators.certification import (
    check_certification_bundle,
    generate_attestation,
    validate_attestation,
)
```

`check_certification_bundle` (and `check_stp_certification_bundle`)
check that the required artifacts exist and that their contents pass
structural checks: each manifest validates, the anchor payload references
the proof manifest's hash and root, the receipt references the anchor
payload's hash, and the tier in `meta.json` matches. They do not test any
certification requirement. `requirements_met` is therefore always empty;
a bundle that passes reports its requirements in
`requirements_not_verified` and the verdict `VERIFIED_LIMITED` with the
limitation `requirements_not_verified`. `certify check` and
`stp certify check` exit `1` in that case, or `0` with
`--allow-unverified-requirements`. Attestations generated from such a
bundle list every requirement as missing.

Signatures on attestations follow the same Ed25519-over-canonical-hash
contract as everything else.

## Caller-supplied keys: `specora_verify.key_source`

This tool ships no pinned trust anchor. Every command that verifies with a
public key the caller supplies reports where the key came from: JSON output
carries a `key_source` object (`key_source: "caller_supplied"`,
`supplied_via`, `key_fingerprint_sha256`, `derived_key_id`,
`pinned_trust_anchor_checked`, `expected_fingerprint`,
`expected_fingerprint_match`), and text output adds a `Key Source:` line
stating whether the key was pinned. `pinned_trust_anchor_checked` is true
only when `--expect-fingerprint` matched the key.
`emit-receipt` records the same object under
`verification.public_key.key_source`. Witness commands, whose keys come
from the `--registry` file, report that file's SHA-256 instead of a single
fingerprint (`key_file_sha256`), and are pinned with
`--expect-registry-sha256 <sha256>` (`expected_key_file_sha256`): a
passing result without that pin is `VERIFIED_LIMITED` with
`key_not_pinned`, and a file with another SHA-256 fails with
`REGISTRY_SHA256_MISMATCH`, exit `2`.

Each such command accepts `--expect-fingerprint <sha256>` (64 hex
characters; an optional `sha256:` prefix and colons are accepted). A
different key fails with `KEY_FINGERPRINT_MISMATCH` and exit `2`; a
malformed value, or the flag without a key, exits `3`. The fingerprint is
the SHA-256 of the raw 32-byte Ed25519 public key, as in
`specora_verify.fingerprint`; `key-info --public-key KEY` prints it.

A valid signature under an unpinned key is not `VERIFIED`. In
`certify verify`, `verify-log`, `verify-external-anchor`,
`verify-external-anchor-chain`, `mirror verify-latest`,
`mirror verify-anchors`, `registry verify`, `registry verify-chain`,
`agent-identity verify`, `regulatory-export verify` and `package verify`,
such a result is `VERIFIED_LIMITED` with
`key_not_pinned`: exit `1`, and exit `2` with `--ci`. JSON output sets
`verdict` and `limitations` accordingly (commands whose JSON has no
`verdict` field gain one), and a `Verdict:` line is printed on stderr. A
matching `--expect-fingerprint` gives `VERIFIED`, exit `0`, and JSON states
`verdict` `VERIFIED` with empty `limitations`. A receipt written with
`--emit-receipt` states the same final `verdict`, `limitations` and
`key_source` as the run, so it always matches the exit code. `verify` and
`emit-receipt` decide key trust from `--revocation-list` instead
(`key_trust_unknown`, `key_retired`); a list entry applies only when its
`fingerprint_sha256` equals the key's full fingerprint.

## Spec-id contracts — `specora_verify.contracts`

Each known `spec_id` (manifest type) is registered with required and
optional fields. The CLI uses this registry to dispatch validation;
library users normally don't need to call it directly, but it's useful
for introspecting what manifests are supported.

```python
from specora_verify.contracts import get_contract, list_contracts
from specora_verify.contracts.registry import detect_spec_id

print(list_contracts())  # [(spec_id, schema_version), ...]
contract = get_contract("specora.proof.v1", "1.0")
sid = detect_spec_id(payload)  # may return None if unknown
```

## Provider readers — `specora_verify.readers`

Readers ingest provider audit-log exports and emit canonical Specora
bundle payloads.

```python
from specora_verify.readers import get_reader, available_readers

print(available_readers())
# ['anthropic', 'azure-cl', 'cloudtrail', 'langsmith', 'openai']

reader = get_reader("anthropic")
result = reader.read(input_path="export.jsonl", key_id="spk-abcd1234")
print(result.bundle_payload)  # canonical bundle dict
for group in result.not_mapped:  # records that are not in the bundle, by reason
    print(group.reason, group.count, group.missing, group.kinds)
print(result.warnings)  # non-fatal advisory messages
```

Every reader satisfies `ReaderProtocol` (see `readers/__init__.py`)
and is registered via the `@reader("<name>")` decorator. Adding a new
reader is documented at [`docs/readers/README.md`](readers/README.md).

The `ReadResult` dataclass exposes:

- `bundle_payload: dict`: the canonical bundle payload (already in Wire Spec
  v1.0 shape).
- `record_count: int`: number of records in the bundle.
- `not_mapped: tuple[NotMapped, ...]`: the records of the input that are not in
  the bundle, grouped by reason. `record_count` plus their counts is the number
  of records in the input. See
  [What a reader does not map](readers/README.md#what-a-reader-does-not-map).
- `warnings: tuple[str, ...]`: what the CLI prints on stderr.
- `provider`, `schema_version`, `upstream_key_id`: what was read.

## Errors and exit codes — `specora_verify.errors`

```python
from specora_verify.errors import (
    VerificationError,
    HashMismatchError,
    ParseError,
    MissingFieldError,
    TypeValidationError,
    UnknownContractError,
    ZipMalformedError,
    ReaderError,
    ReaderSchemaError,
    ReaderCryptoError,
    ReaderIOError,
    CryptoUnavailableError,
    map_exit_code_for_ci,
    exit_code_name,
)

try:
    verify_bundle("evidence.zip")
except VerificationError as e:
    print(e.code, e.message)
```

CI-aware exit-code mapping: `map_exit_code_for_ci(exit_code, ci_mode)`
collapses `WARN` (exit 1) to `FAIL` (exit 2) when `--ci` is set, so
CI pipelines fail loudly on what would otherwise be advisory output.

| Exit code | Meaning |
|---|---|
| `0` | `PASS`: every check the command performs ran and passed, over at least one item. |
| `1` | `WARN`: the checks that ran passed, but a check did not run (for example no key was supplied) or key trust is unknown. In CI mode this maps to `2`. |
| `2` | `FAIL`: a check ran and the input did not pass it, or there was nothing to check. |
| `3` | `ERROR`: no verdict was reached. Causes: bad arguments, an unreadable file, a missing optional dependency, or an internal error in the tool. |

### Verdicts

Commands that report a verdict use one of these names. With `--format json`,
every verification command prints exactly one JSON document on stdout, in
every outcome, with the verdict in `verdict` and any checks that did not run
listed in `limitations`. Both are set from the final exit code, so they
always agree with it. Error messages are carried in the document's `error`
field rather than as separate JSON on stderr; `exit_code` is the code the
process exits with, and `ci_mode` records a `--ci` mapping.

In text output, the last line every verification command prints on stdout is
`Verdict: ` followed by the same verdict, and for `VERIFIED_LIMITED` the
reasons, as the JSON document would give for the same input; a usage error
ends with `Verdict: ERROR`. When the verdict is not `VERIFIED`, a report's
`Status:` line that says PASS also names the verdict. Before a result is
decided, the first SIGINT (Ctrl-C), SIGTERM or SIGHUP stops the run. A
verification command then prints, under `--format json`, one document with
verdict `ERROR` and code `INTERRUPTED`, and in text ends with `Verdict:
ERROR`; a command without a verdict (such as `canonicalize` or `read`)
prints only the `INTERRUPTED` error on stderr (under `--format json` an
error object with no `verdict` field). Either way it exits 3. A signal
inherited as ignored (as `nohup` does for SIGHUP) stays ignored. On Windows
only Ctrl-C (SIGINT) applies, and a second one ends the run with exit code
130 rather than by the signal. Once a
result is decided (the checks are done, an extraction finished, a receipt or
bundle is about to be written, a usage error is about to be printed, or a
command without a verdict has printed its first text), signals are held
until the result is fully written with ordinary blocking writes, however
slowly the reader reads, and the run then exits with the result's own code.
After the first signal, the next one ends the run at once by that signal,
wherever it lands until the result is fully written, so a reader that never
reads cannot keep the run alive;
the only wait is for a short protected step already under way (one file
operation, or removing what an interrupted extraction created), which
finishes first. Output that cannot be written (a closed pipe such as `| head
-c 100` or `| true`, a closed terminal, a full disk) never changes the exit
code and prints no traceback: the rest is discarded and the run exits with
the result's own code, `--ci` included. A stdout that another program left
non-blocking is waited on; its mode is not changed. See [known
limitations](known-limitations.md) for what these rules do not cover.

| Verdict | Exit code | Meaning |
|---|---|---|
| `VERIFIED` | `0` | Every check ran and passed, over at least one item. |
| `VERIFIED_LIMITED` | `1` | The checks that ran passed, and the result names each check that did not run: `not_authenticated` (no signature over the input was verified), `signatures_not_checked` (no key was supplied), `requirements_not_verified` (certification requirements were not tested), `evidence_not_checked` (an attestation's evidence hashes were not compared with a bundle), `key_not_pinned` (a signature verified under a caller-supplied key that `--expect-fingerprint` did not pin), `key_trust_unknown` (no revocation list names the key as active), `key_retired`, or `witnesses_not_all_valid` (a witness quorum was met but at least one statement did not pass). An explicit opt-in flag, where a command offers one, makes this exit `0`; the verdict text still names the limitation. |
| `FAILED` | `2` | A check ran and the input did not pass it. |
| `NO_EVIDENCE` | `2` | There was nothing to check, for example a bundle manifest that lists zero artifacts, a log with zero entries, or a provider export with zero records. Zero items checked is never a pass. |
| `NOT_VERIFIED` | `3` | A required check could not run. The usual cause is a signature check on an install without the `crypto` extra: the tool stops with `CRYPTO_MISSING` instead of skipping the check. |
| `ERROR` | `3` | Bad arguments, an unreadable input, or an internal error (`INTERNAL_ERROR`). An internal error is never reported as `WARN` or `FAIL`, with or without `--ci`. |

What each command counts as an item, and which opt-in flags exist:

| Command | Items counted | Without a key or signature | Opt-in flag |
|---|---|---|---|
| `bundle verify` | Artifacts listed in `manifest.json` (`artifacts_checked`). `schema_version` must be supported (`1.1.0`). Every listed file must be in the archive with the listed hash and size, and every file in the archive must be listed. The archive must be in the canonical ZIP subset listed in docs/migration-2.0.md (one end record at the end, no comment, ZIP64 only where needed and agreeing, entries back to back from offset 0, each local header equal to its central record, limited flags and extra fields, stored or deflated, unencrypted, deflate streams a second reading also accepts, regular files and empty directories, safe NFC names of at most 512 bytes and 32 levels, 1 to 100,000 entries with the UTF-8 flag and a Unix, macOS or NTFS host when not ASCII, no collisions); any other archive fails with a reason. The tool parses the archive itself, decompresses each entry and hashes those bytes. `--extract-to DIR` writes exactly those bytes to a new folder, which must not exist, only when the run exits 0, which for a bundle needs `--allow-unauthenticated`; that is the supported extraction. The test suite also checks accepted archives with Python `zipfile`, Info-ZIP `unzip`, `bsdtar` and macOS `ditto` and `tar`, as a second line of defence. An archive over `--max-uncompressed-bytes` (default 1073741824, 1 GiB), counting the file size and the entries' declared uncompressed size, fails. | The bundle format carries no signature this tool verifies, so a bundle that passes is always `VERIFIED_LIMITED` with `not_authenticated`. | `--allow-unauthenticated` |
| `verify-log` | Log entries; `signatures_checked` counts entry signatures verified. | `VERIFIED_LIMITED` with `signatures_not_checked`. | `--skip-signatures` (refused with `--ci`) |
| `registry verify`, `registry verify-chain` | Snapshots. In a chain, a witness or key revoked in any earlier snapshot must stay revoked, even if a snapshot in between leaves it out. With `--public-key`, each snapshot's `registry_key_id` must be the id of the supplied key. | Exit `1`. With `--dangerously-skip-signature`, `VERIFIED_LIMITED` with `signatures_not_checked`, exit `0`. | `--dangerously-skip-signature` (refused with `--ci`; cannot be combined with `--public-key`) |
| `witness verify` | One statement. A witness that is `revoked` or `suspended` in the registry fails it. | Without `--registry`, exit `1`. With `--registry` but no `--expect-registry-sha256`, `VERIFIED_LIMITED` with `key_not_pinned`, exit `1`. | `--dangerously-skip-signature` (refused with `--ci`) |
| `witness verify-network` | Statements; `--min-witnesses` must be at least `1`. Quorum counts each registered witness once, and only statements reporting `pass`. A statement from a witness that is `revoked` or `suspended` in the registry is not accepted and not counted. A statement reporting `fail` fails the run. A file that cannot be loaded fails the run. | Without `--expect-registry-sha256`, `VERIFIED_LIMITED` with `key_not_pinned`, exit `1`. | `--dangerously-skip-signature` (refused with `--ci`) |
| `verify-external-anchor`, `verify-external-anchor-chain` | Anchors; `signatures_checked` counts anchor signatures verified. `anchor_key_id` is outside `anchor_hash` and the signature, so it is reported as not authenticated (`anchor_key_id_check`); `--expect-anchor-key-id KEY_ID` fails any other value. `chain_head_signature` and `chain_head_key_id` are inside `anchor_hash` but are never checked against a key, and the output says so (`chain_head_signature_check` in JSON, a `Chain head sig:` line in text). | Exit `1`. | `--skip-signature` / `--skip-signatures` (cannot be combined with `--public-key`; `--skip-signatures` is refused with `--ci`) |
| `emit-receipt --manifest` | One manifest. | Receipt result `WARN` (exit `1`) unless the manifest signature was verified. A key that is revoked, or refused by `--require-trusted-key`, gives `FAIL` (exit `2`) even when the manifest has no signature. | |
| `emit-receipt --artifact` | One artifact. With `--signature` and `--public-key`, the same checks as `verify`; the receipt states `result`, `verdict` and `limitations`. | Without `--revocation-list`, key trust is unknown: receipt result `WARN`, exit `1`, as `verify`. Hash-only (`--allow-hash-only`): result `WARN`, `VERIFIED_LIMITED`, `signatures_not_checked`, exit `0` because the flag accepts it. | `--allow-hash-only` |
| `emit-receipt` with `--revocation-list` and `--public-key` | One artifact or manifest. | If the revocation check cannot run, `NOT_VERIFIED` with `REVOCATION_CHECK_ERROR`, exit `3`, and no receipt is written. A revoked key, or a key refused by `--require-trusted-key`, gives receipt result `FAIL`, exit `2`. A retired key gives `WARN` with `key_retired`; a key the list does not name gives `WARN` with `key_trust_unknown`. | |
| `certify check`, `stp certify check` | Required artifacts. Contents must pass structural checks. | No requirement is tested, so a bundle that passes is `VERIFIED_LIMITED` with `requirements_not_verified`. | `--allow-unverified-requirements` |
| `mirror verify-latest`, `mirror verify-anchors` | Sources (latest) or anchors (history). Each full anchor's `anchor_hash` is recomputed from its body in every mode, with or without a key. `signatures_checked` counts published anchors whose signature was verified with `--public-key`. A DNS TXT record holds only a hash prefix and is never counted. Anchor files that cannot be loaded fail the run. `anchor_key_id` is reported as not authenticated, and `--expect-anchor-key-id KEY_ID` fails any other value, as for `verify-external-anchor`. | `VERIFIED_LIMITED` with `signatures_not_checked`. With `--public-key` but no full anchor to check, `NOT_VERIFIED`, exit `3`. | `--skip-signatures` (cannot be combined with `--public-key`; refused with `--ci`) |
| `certify verify` | One attestation. Every field of Wire Spec v1.0 section 2.6, its type and form; no other field allowed. `--bundle` recomputes each evidence hash from the bundle's files. `--signature` with `--public-key` verifies a detached Ed25519 signature over the attestation's canonical hash (section 2.8 layout). `VERIFIED` needs all three. It means the attestation is unchanged since the key holder signed it and the evidence files match; the requirement lists remain the signer's claim. | Without a verified signature, `VERIFIED_LIMITED` with `signatures_not_checked`; without `--bundle`, also `evidence_not_checked`. | |
| `certify attest` | Writes a draft attestation for one bundle; exit code from the bundle check. Only `--tier enterprise` is accepted, the one tier Wire Spec v1.0 section 2.6 defines for an attestation; `basic` and `regulated` are refused as a usage error (exit `3`), and `generate_attestation` raises `ValueError` for them. The tool tests no requirement, so the draft lists every requirement as missing and has no `verified_by.node_verifier_commit`. `certify verify` reports the draft `FAILED` until the issuer completes and signs it. | | |
| `receipt verify` | One anchor receipt: structure and payload hash. The `receipt_signature` is not verified. | `VERIFIED_LIMITED` with `signatures_not_checked`. | |
| `stp certify verify` | One STP certification attestation: structure only. | `VERIFIED_LIMITED` with `evidence_not_checked`. | |
| `stp verify` | One message. It must name a known `message_type`. `--check-seal` requires `--expected-seal`; `--expected-seal` alone implies the seal check. | Without `--expected-seal`, `VERIFIED_LIMITED` with `not_authenticated`, exit `1`. | `--allow-unauthenticated` |
| `manifest verify` | One manifest. Field types, enums and the consistency rules above. | Without `--expected-hash`, `VERIFIED_LIMITED` with `not_authenticated`, exit `1`. | `--allow-unauthenticated` |
| `anchor verify` | One anchor payload: structure and hash. | Without `--expected`, `VERIFIED_LIMITED` with `not_authenticated`, exit `1`. | `--allow-unauthenticated` |
| Any command with `--expected`, `--expected-hash` or `--expected-seal` | The value must be 64 lowercase hex characters; an empty or malformed value is a usage error (exit `3`), never skipped. | | |
| `read <provider>`, `run` | Records in the export. Only the `anthropic` reader verifies upstream per-record signatures with `--public-key`; for `cloudtrail`, `azure-cl`, `openai` and `langsmith`, `--public-key` is a usage error (exit `3`) and nothing is read. | A zero-record export is refused with `NO_EVIDENCE` and no output is written. | `--allow-empty` |
| `verify` | One artifact. An evidence bundle (`metadata` plus `records`) with zero records is refused with `NO_EVIDENCE`. | | |
| `regulatory-export verify` | One export. It must be attested, carry no `compliance_score`, `controls_satisfied`, `controls_partial` or `controls_gaps` field, match its seal, and its signature must verify. These checks need no key and run first. With `--public-keys-json`, the key whose `public_key_id` is the export's `attestation_key_id` is used: `revoked`, or an attestation time outside `not_before` and `not_after`, is `FAILED`; `retired` is `VERIFIED_LIMITED` with `key_retired`; a key not listed, or a status other than `active`, `retired` or `revoked`, is `ERROR` (`PUBLIC_KEYS_ERROR`). A key that cannot be used is `ERROR` (`KEY_LOAD_ERROR`). | A key is required (`--public-key-file` or `--public-keys-json`, not both): without one, exit `3`. Without `--expect-fingerprint`, a pass is `VERIFIED_LIMITED` with `key_not_pinned`. | |
| `package verify` | One evidence package: the 13 steps of [evidence-package-v1.md](evidence-package-v1.md) section 9. The first step that fails gives `FAILED`, with `failure.step` and `failure.code` in JSON and none of the package's contents. Another format version is `FAILED` with `unsupported_version`. JSON gives the package's own limitations in `package.limitations`; the top-level `limitations` are the verdict's. | `--public-key` and `--key-id` are required: without them, exit `3`. Without `--expect-fingerprint`, a pass is `VERIFIED_LIMITED` with `key_not_pinned`. | |

Every JSON input, in every command, is parsed strictly: an object that
repeats a key is refused (`DUPLICATE_KEY`), and so are `NaN`, `Infinity`
and `-Infinity`, which are not JSON. Commands that read a single
JSON file report this as `FAILED`, exit `2`. Inputs that must be a JSON
object are refused when they are not (`NOT_AN_OBJECT`, exit `2`).

Two options that cannot be combined are refused (`CONFLICTING_OPTIONS`,
exit `3`) even when one of them is given an empty value. A file option
(`--public-key`, `--signature`, `--issuer-key-file`, `--private-key`,
`--artifact`, `--manifest`, `--log`, `--public-key-file`,
`--public-keys-json`) that names a directory, including an empty value, is
a usage error (exit `3`).

Signature checks need the `crypto` extra (`pip install "specora-verify[crypto]"`).
Without it, any command asked to check a signature or certificate exits `3`
with `NOT_VERIFIED` and `CRYPTO_MISSING`. In the library, the same condition
raises `specora_verify.errors.CryptoUnavailableError`.

### Invariant codes in messages

Some error messages end with an invariant code in parentheses, for example
`Witness revoked (INV-ANCHOR-016): ...`. These codes are stable: a code keeps
its meaning in every 2.x and 3.x release, and a new check gets a new code. The
verdict and exit code are what a script should act on; the code says which rule
failed. These are every code the tool prints:

| Code | Printed by | Meaning |
|---|---|---|
| `INV-ANCHOR-009` | `mirror verify-latest` | The anchor hash is not the same on every publication surface. |
| `INV-ANCHOR-013` | `witness verify`, `witness verify-network` | The witness is not in the registry, or its signature does not verify against its registry key. |
| `INV-ANCHOR-014` | `witness verify`, `witness verify-network` | The witness statement's anchor hash is not the expected anchor hash. |
| `INV-ANCHOR-015` | `witness verify-network` | Fewer valid witnesses agree than the quorum requires. |
| `INV-ANCHOR-016` | `witness verify`, `witness verify-network` | The witness is revoked in the registry. |
| `INV-REG-001` | `registry verify`, `registry verify-chain` | The snapshot signature does not verify, or names a different key than the one supplied. |
| `INV-REG-002` | `registry verify-chain` | The chain is broken: `previous_registry_hash` does not link to the prior snapshot (all zeros for the first). |
| `INV-REG-003` | `registry verify-chain` | A witness or key revoked in an earlier snapshot is active again. |
| `INV-REG-004` | `registry verify`, `registry verify-chain`, `registry info` | A `public_key_id` does not match the fingerprint of its key. |
| `INV-REG-005` | `registry verify`, `registry verify-chain` | The `registry_hash` does not match the hash computed from the snapshot. |

Other `INV-` names in the source code are comments and are never printed.

## Output formatters — `specora_verify.output`

The `output` module is the boundary between result objects and the
two supported wire formats: `text` (human) and `json` (machine).
Library users almost never need this — call the validators directly
and shape the output yourself — but if you're embedding verification
in a tool that reuses the CLI's `--format json` schema, the
`format_*` helpers are reusable.

## Versioning

The library version and the wire spec version are separate numbers.

- The library follows Semantic Versioning for its own behaviour: a change
  to a command's exit code or output, or to a public function, is a major
  version. Versions 2.0.0 and 3.0.0 are such releases; see
  [`migration-2.0.md`](migration-2.0.md) and
  [`migration-3.0.md`](migration-3.0.md).
- There is one exception, from 3.1.0 on. A minor version may accept an input
  that an earlier release refused as a whole only because it did not know the
  input's format version. This means a version that is stated once for the whole
  input. It does not mean a version that each record states, such as
  `eventVersion` in CloudTrail. An input that was refused for another reason is
  not covered either.
- The library reads Wire Spec v1.0 (and the v1.1 additions). A wire-spec
  major bump would also be a library major version.

See [`versioning-policy.md`](versioning-policy.md) for the wire-spec rules.
