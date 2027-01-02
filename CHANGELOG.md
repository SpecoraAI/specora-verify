# Changelog

All notable changes to `specora-verify` are documented here.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning: [SemVer](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

## [3.0.0] - RELEASE-DATE-TBD

You still need the signer's public key to check a real evidence package. The
note at the start of 2.2.0 applies to this release too.

**Why this is a major version.** For some inputs, `read` and `run` give another
exit code or another bundle than 2.3.0. An export page whose records cannot be
mapped now gives `NO_EVIDENCE` (exit 2) with the counts and reasons, where
2.3.0 gave `ERROR` (exit 3). With `--non-strict`, a bundle can hold records
that 2.3.0 left out. The command that checks a downloaded release file also has
other options and output. What to look at in your scripts is in
[`docs/migration-3.0.md`](docs/migration-3.0.md).

**What stays the same.** This release changes no wire specification, schema,
canonical form or signature check. The formats of the bundles, manifests,
anchors and evidence packages it checks are the same. `GOVERNANCE.md` describes
a major release as one that breaks the wire specification. This one does not.

### Added

- The readers read records in the form each provider documents: Anthropic
  Activity Feed entries and pages, CloudTrail events of both Bedrock endpoints,
  Azure ledger entries with the receipt response of the service, OpenAI
  organization audit log pages, and LangSmith runs. A record that states no
  decision, model or context hash does not become a bundle record. It is counted,
  and the missing fields are named.
- `ReadResult.not_mapped` lists every record that is not in the bundle, grouped
  by reason. The JSON summary of `read` and `run` and the `metadata.json` of
  `run` carry the same list. Bundle records plus counts equal the records of the
  input.
- `azure-cl` accepts a receipt with `cert` in place of `nodeCerts`, and
  `contents` as a string. It checks that a receipt names the transaction of its
  entry. An entry with `contents.record` and `nodeCerts` is read as before.
- `cloudtrail` accepts `eventVersion` 1.10 and 1.11.
- `anthropic`, `openai`, `langsmith` and `azure-cl` warn when a page says that
  more records follow.
- `anthropic` also reads a JSON document over several lines, a JSON array of
  records, and signed decision records in the `data` list of a page.
- A value of an unexpected type or size in a record is reported as an error of
  that record. With `--non-strict` the read goes on with the next one. A file
  that is not UTF-8 text is reported as an I/O error.
- `langsmith` warns when a run names no model and the bundle record states
  `langsmith-<run_type>` in its place. `anthropic` and `azure-cl` warn when the
  model or the id of a record is `null` or empty. `cloudtrail` warns when an event
  has no request id or an `eventID` of `null`.
- Each reader guide has a table of what a bundle record states when a field is
  absent or `null`. A test compares the table with the reader.
- Vectors `evidence-package/odd-packages/`: 48 packages. A few are good evidence
  packages in an unusual form; the others have an archive, key or signature that
  a verifier must refuse. `expected.json` holds the hash, result, step and code
  of each, and the tests run `package verify` on all of them. Five are
  not stored, because Python's `zipfile` cannot read every file in them, and
  what is stored should be open to a check of its content:
  `tests/make_odd_packages.py` makes them.

### Changed

- The versioning rule in `docs/api.md` has an exception from 3.1.0 on. A minor
  version may accept an input that an earlier release refused as a whole only
  because it did not know the input's format version. Until now the rule made
  that a major version. No result of this release depends on the change.
- `docs/api.md` says that a breaking change of a public module needs a new major
  version of the wire specification only when it changes the wire format. It
  always needs a major version of this package.
- Every reader is marked `[preview]`, and `read` prints the warning for each.
  All of them have been tested with synthetic records, not with an export taken
  from the provider. README and the reader guides say which forms were tested.
- `cloudtrail` counts the events it does not map in strict mode too.
- When an export holds records and none can be mapped, `read` and `run` still
  write nothing and exit 2, and the message gives the counts and reasons. A
  page in a form the reader did not know before, which gave exit 3, now ends
  the same way. With `--allow-empty` it gives exit 0 and a bundle with no
  records. From Python, `read()` returns a result for it with `record_count` 0
  where it raised `ReaderSchemaError`.
- An input whose records were all mapped before gives the same bundle, byte for
  byte. With `--non-strict`, a file can now give more or other bundle records than
  before, because records that were left out are read.
- The evidence package format, version 1, now requires what it left to the
  verifier: it says which archives and keys a verifier must refuse, and which
  forms of a good archive it must accept. It lists the failure codes of step 1.
  If you wrote a checker of your own, run it on `odd-packages/`. The format of a
  package, the packages that Specora writes and the results of `package verify`
  do not change.
- The format also says that a later package for the same period can show an
  outcome for a request that an earlier one lists as `abandoned`. The text
  report of `package verify` explains such a gap in the same way: no outcome had
  been recorded when the package was built.
- `python -m specora_verify.release [version] --artifact FILE` checks a
  downloaded release file against its published Sigstore bundle, which it reads
  from beside the file or fetches from the GitHub release. A pass shows that
  the release workflow of this repository signed the file at the tag of that
  version. It does not show that the code is free of faults. `--artifact` is now
  required, and a `checksums.txt` is no longer used. Exit code 2 means that the
  check could not run. The JSON output has `artifact`, `sha256` and
  `bundle_source` in place of `checksum_valid` and `signature_valid`.
- The `sigstore`, `all` and `dev` extras need `sigstore` 4.0 or newer, which
  reads the bundles that this project publishes.
- The release workflow checks every published file with this command, and opens
  an issue if that check does not end green.
- The installation guide describes the command and uses the published name of
  the bundles, `<file name>.sigstore.json`.
- The installation guide and the README point Intel Macs to `pip` or Homebrew.
  Standalone macOS binaries are published for Apple Silicon only.

### Removed

- From `specora_verify.release`: `fetch_release_checksums`,
  `verify_file_checksum` and `verify_current_installation`.

## [2.3.0] - 2026-12-24

You still need the signer's public key to check a real evidence package. The
note at the start of 2.2.0 applies to this release too.

### Added

- Evidence package limitation code `policy_check_error_did_not_stop_request`:
  `package verify` now lists it as a code that version 1 defines. It says how
  to read the policy check in a request's record. The format version does not
  change. Version 2.2.0 also accepts a package with this code, shows its text
  in full and marks the code as one it does not know.
- Vector `evidence-package/valid/policy-check.zip`: three sealed requests,
  one without the policy check, one where it has the result `error`, and one
  with a violation whose separate event is not confirmed.

## [2.2.0] - 2026-12-22

**Before you check a real evidence package:** you need the signer's public
key, and you must get it separately from the package. Specora has not yet
published where its production key will be found. Until it does, this release
can check the bundled test packages, and any package whose public key you
have obtained separately.

### Added

- `specora-verify package verify` checks a Specora evidence package (format
  version 1) offline, with the package file, the public key and the key id
  and nothing else. It checks the archive, the canonical form of every file,
  the signature, every file and record hash, the counts, the attempt
  numbering and the scope of every record, and stops at the first step that
  fails. Verdicts follow the 2.0 rules: `VERIFIED` (exit 0) needs
  `--expect-fingerprint`; without it a pass is `VERIFIED_LIMITED` with
  `key_not_pinned` (exit 1, 2 with `--ci`); a failed check is `FAILED`
  (exit 2); a missing or unusable key or file is `ERROR`, and without the
  `crypto` extra the result is `NOT_VERIFIED` (both exit 3). The report shows
  the gaps, the package's own limitations and what the check does not show. A
  pass means the package is intact and was signed with the key given, not
  that every request was captured or that any control works. Library:
  `specora_verify.evidence_package`. Guide: `docs/evidence-package-review.md`.
  Runnable example: `examples/verify-evidence-package.sh`.
- The evidence package format, version 1, is published in
  `docs/evidence-package-v1.md`.
- Synthetic evidence package vectors, signed with a published test key, in
  `specora_verify/vectors/evidence-package/`: three packages that pass and ten
  that must fail. `tools/build_evidence_package_vectors.py` builds them.

### Changed

- `bundle verify` given an evidence package now ends with `ERROR` (exit 3)
  and names `specora-verify package verify`. It was `FAILED` (exit 2) with a
  manifest error.

- `GOVERNANCE.md` sections 4.1, 6.3 and 6.4 keep their two-maintainer rules as
  the target and now say what happens today: the project has one maintainer, so
  review and security sign-off are by that maintainer alone, the release pause
  in 6.3 is not being applied, and the CI checks and Sigstore-signed releases
  that cover the gap are named. No other section changed.
- The draft Evidence Source API (`docs/openapi/evidence-source-v1.yaml`) now
  uses the verifier's verdict names. `VerificationResult.status` is one of
  the six verdicts (`VERIFIED`, `VERIFIED_LIMITED`, `FAILED`, `NO_EVIDENCE`,
  `NOT_VERIFIED`, `ERROR`), and the bundle summary's `verification_status` is
  one of those or `PENDING` (not verified yet). `bundle.verified` fires on
  `VERIFIED` or `VERIFIED_LIMITED`; `bundle.verification_failed` fires on
  every other final verdict. Per-check results stay `pass`, `fail` or `skipped`. The examples and
  the GRC integration guide match. The spec is still a draft that no server
  implements.

### Removed

- The README's list of planned GRC platform connectors. None is available.

## [2.1.0] - 2026-12-19

### Added

- `specora-verify regulatory-export verify` checks a Specora regulatory
  compliance export offline. It recomputes the export's seal
  (`export_sha256`) from the export's own sealed fields (ids, industry,
  framework and version, reporting period, field-coverage control mapping,
  source bundle ids) and verifies the Ed25519 signature over the
  `specora.regulatory-export-attestation/v1` envelope. The key comes from
  `--public-key-file` (PEM, base64 or hex) or `--public-keys-json` (a saved
  public-keys response, where the key matching `attestation_key_id` is
  used), and is pinned with `--expect-fingerprint`. Verdicts follow the 2.0
  rules: `VERIFIED` (exit 0) needs a pinned key; an unpinned key gives
  `VERIFIED_LIMITED` with `key_not_pinned`, and a key the document marks
  retired gives `key_retired` (exit 1, 2 with `--ci`). An unattested export,
  an export carrying `compliance_score`, `controls_satisfied`,
  `controls_partial` or `controls_gaps` (even `null`), a malformed field, a
  seal mismatch, a bad signature, a revoked key, or an attestation time
  outside the key's `not_before` and `not_after` is `FAILED` (exit 2). No
  key, an unusable key, or a key the document does not list is `ERROR`;
  without the `crypto` extra the result is `NOT_VERIFIED` (both exit 3). A
  `VERIFIED` result proves the export is the record the key holder signed,
  not that any control is met. Library: `specora_verify.regulatory_export`.
  Guide: `docs/regulatory-export-attestation.md`. Synthetic golden vector:
  `specora_verify/vectors/regulatory-export/`. Runnable example:
  `examples/verify-regulatory-export.sh`. What the check does not cover is
  listed in `docs/known-limitations.md`.

### Changed

- The README no longer says GRC platform connectors are available. It lists
  Drata, Vanta, Splunk and AuditBoard as planned, and says Specora does not
  serve the Evidence Source API yet.
- The Evidence Source API documents now describe a draft contract. The GRC
  integration guide opens with a status note (not served, no keys, no
  connector), frames control mappings as suggested evidence an auditor
  weighs, and uses the verifier's verdicts. The spec's server address is
  labelled as planned, and the webhook examples use a neutral example
  address.
- The release checklist no longer names a specific version as the one live
  on PyPI.
- A bundle test that measured elapsed time now counts the decoding steps
  instead, so its result no longer depends on how fast the machine is. The
  verifier itself is unchanged.
- `CONTRIBUTING.md` points to `MAINTAINERS.md` for the maintainer list and
  states that the two-maintainer review rule is not met while the project
  has one maintainer.
- The release checklist's placeholder search no longer matches its own line.

## [2.0.0] - 2026-12-17

This release changes exit codes and output in many commands. Read
[`docs/migration-2.0.md`](docs/migration-2.0.md) before upgrading.

The rule behind the release: a command reports success only when it checked
at least one item, every check it was asked to make ran, and every key it
relied on is trusted by the caller. When a check did not run, the result
names it. The evidence formats (Wire Spec v1.0) are unchanged.

The cases where 2.0.0 behaves in a way you might not expect, none of which can
turn a failed check into a pass, are listed in
[`docs/known-limitations.md`](docs/known-limitations.md).

### Verdicts and exit codes

- Every result has a verdict: `VERIFIED` (exit 0), `VERIFIED_LIMITED`
  (exit 1), `FAILED` and `NO_EVIDENCE` (exit 2), `NOT_VERIFIED` and `ERROR`
  (exit 3). `--ci` turns exit 1 into exit 2. See `docs/api.md` (Verdicts).
- `VERIFIED_LIMITED` always names at least one limitation:
  `not_authenticated`, `signatures_not_checked`, `requirements_not_verified`,
  `evidence_not_checked`, `key_not_pinned`, `key_trust_unknown`,
  `key_retired` or `witnesses_not_all_valid`. An explicit accept flag, where a command offers one, gives
  exit 0 and the verdict still names the limitation.
- Zero items checked is `NO_EVIDENCE`, exit 2: an empty log, a bundle
  manifest with no artifacts, a directory with no anchors, a zero-record
  export. `witness verify-network` and `registry verify-chain` with no input
  files, and `stp vectors verify` with no vectors directory, exit 3.
- Usage errors exit 3. An unexpected error exits 3 with `INTERNAL_ERROR`
  (pass `-v` for the traceback), with or without `--ci`. Options cannot be
  abbreviated (`--fo json` is a usage error), and a command group given no
  subcommand (`bundle` alone, or no command at all) is a usage error.
- With `--format json`, every verification command prints exactly one JSON
  document on stdout, in every outcome, and no JSON on stderr. Its `verdict`
  and `limitations` are set from the final exit code, so they agree with it
  (and with any receipt the run writes); error messages go in its `error`
  field, and `exit_code` and `ci_mode` state the exit code and any `--ci`
  mapping. A usage error, including an incomplete command, prints one JSON
  document with verdict `ERROR`. JSON output also carries item counts
  (`artifacts_checked`, `signatures_checked`, `signature_checked`,
  `evidence_checked`). Unchecked `verify-log` entries report
  `signature_valid: null`.

### Signatures and keys

- Signature checks need the `crypto` extra. Without it, a command asked to
  check a signature or certificate stops with `NOT_VERIFIED`, code
  `CRYPTO_MISSING`, exit 3; the library raises
  `specora_verify.errors.CryptoUnavailableError`. `read anthropic` uses
  `cryptography` when PyNaCl is absent.
- A command that verifies signatures, given no key, reports
  `VERIFIED_LIMITED` with `signatures_not_checked` (exit 1): `verify-log`,
  `verify-external-anchor`, `verify-external-anchor-chain`,
  `mirror verify-latest`, `mirror verify-anchors`, `registry verify`,
  `registry verify-chain`, `witness verify` without `--registry`,
  `receipt verify`. The skip flags (`--skip-signature(s)`,
  `--dangerously-skip-signature`) give exit 0 and name the limitation; they
  are refused together with a key and under `--ci` (exit 3).
- Every result that relied on a caller-supplied key carries `key_source`:
  the key's fingerprint and whether it was pinned. `--expect-fingerprint
  <sha256>` pins the key on every command that takes one; a different key
  gives `KEY_FINGERPRINT_MISMATCH`, exit 2.
- A valid signature under an unpinned key is `VERIFIED_LIMITED` with
  `key_not_pinned`, exit 1 (2 under `--ci`), in `certify verify`,
  `verify-log`, `verify-external-anchor`, `verify-external-anchor-chain`,
  `mirror verify-latest`, `mirror verify-anchors`, `registry verify`,
  `registry verify-chain` and `agent-identity verify`. With a matching
  `--expect-fingerprint` the result is `VERIFIED`, exit 0.
- `witness verify` and `witness verify-network` take the witness keys from
  the `--registry` file the caller supplies, so the registry is pinned like
  a key: `--expect-registry-sha256 <sha256>` gives `VERIFIED`, exit 0, when
  the file has that SHA-256, and `REGISTRY_SHA256_MISMATCH`, exit 2, when it
  does not. Without it, a passing result is `VERIFIED_LIMITED` with
  `key_not_pinned`, exit 1 (2 under `--ci`).
- Every key and registry file (`--public-key`, `--registry`,
  `--issuer-key-file`) is read exactly once: the bytes checked against a pin
  are the bytes used, also when the file is a pipe or changes during the
  run, so `--registry <(cat reg.json)` works with a pin. A key or registry
  file that is empty or holds only white space is a usage error, exit 3.
- `verify` JSON gains `signature_valid`, the signature check alone; `valid`
  is false when the revocation list rejects the key, so a revoked key never
  shows `valid: true` next to `FAILED`.
- A log entry (`verify-log`) or external anchor (`verify-external-anchor`,
  `verify-external-anchor-chain`, the `mirror` commands) with a field
  outside the set its hash covers fails, exit 2, since its signature does
  not cover that field. A log entry's optional `schema_version` must be 1.
  An external anchor's required `anchor_key_id` is the one exception: it is
  a label that neither the hash nor the signature covers. Every anchor
  command (the two above and both `mirror` commands) says in its text and
  JSON output (`anchor_key_id_check`) that it is not authenticated, and
  compares it only with `--expect-anchor-key-id KEY_ID`, under which any
  other value fails, exit 2. The anchor hash is unchanged.
- `verify` and `emit-receipt` decide key trust with `--revocation-list`: a key
  the list names as active gives `VERIFIED`; no list, or a list that does not
  name the key, gives `VERIFIED_LIMITED` with `key_trust_unknown`; a retired
  key gives `key_retired`; a revoked key, or one `--require-trusted-key`
  refuses, gives `FAILED`, exit 2. A list that names a key more than once
  with different statuses applies the most restrictive one and says so. A
  revocation check that cannot run is `NOT_VERIFIED`, exit 3.
  `--revocation-list` and `--require-trusted-key` are accepted only by these
  two commands.
- A revocation list entry applies to a key only when its
  `fingerprint_sha256` equals the key's full SHA-256 fingerprint. The 64-bit
  `derived_key_id` alone never makes a key trusted, since two keys can share
  it.
- Ed25519 public keys that are small-order points, off the curve or not
  canonically encoded are refused by every signature check
  (`specora_verify.weak_keys`).
- `mirror verify-latest` and `mirror verify-anchors` recompute every
  published anchor's hash and, with `--public-key`, verify its signature. A
  key with no full anchor to check gives `NOT_VERIFIED`, exit 3.
- `certify verify` reports `VERIFIED` only when the attestation meets Wire
  Spec v1.0 section 2.6 in full, `--bundle` matches every evidence hash, and
  `--signature` verifies under a pinned `--public-key`. Otherwise it names
  `signatures_not_checked`, `evidence_not_checked` or `key_not_pinned`.
  `stp certify verify` reports `evidence_not_checked`.
- `agent-identity verify` accepts one issuer key option; `--issuer-url` must
  be `http` or `https`. A malformed signature is `FAILED`, a malformed issuer
  key exits 3.

### Input parsing and options

- Every JSON input is parsed strictly: a repeated object key
  (`DUPLICATE_KEY`) and `NaN`, `Infinity` or `-Infinity` are refused, and
  so are a number too large to hold (such as `1e999999`), a number with a
  fraction or exponent that does not round-trip through a double, an
  integer longer than Python converts, and arrays and objects nested more
  than 100 deep (`PARSE_ERROR`, exit 3). A JSON
  value that is not an object where one is required is `FAILED`,
  `NOT_AN_OBJECT`, exit 2.
- Key and registry files (`--public-key`, `--issuer-key-file`,
  `--registry`) larger than 4 MiB are refused as a usage error (exit 3)
  without being read in full, so an unpinned registry cannot use much
  memory.
- The number rule: write the double a literal is read as with as many
  significant digits as the literal has (trailing zeros aside); the literal
  is accepted when that gives back its own digits. Every spelling a correct
  printer writes is accepted, including padded ones (`1.50`, `2e3`) and
  17-digit ones such as C's `%.17g` (`0.10000000000000001`) or Java's
  `4.9E-324`. Refused: a literal that underflows to zero (`1e-999999`,
  which would be read as 0.0), one with more than 17 significant digits
  (`0.10000000000000000555`, which a double cannot carry), and one whose
  last digits a double cannot carry (a 17-digit subnormal). 1.x read these
  silently as a different number, so two readers of the same file could
  hash different values. Integers are not affected.
- `--expected`, `--expected-hash` and `--expected-seal` take 64 lowercase hex
  characters; an empty or malformed value is a usage error, exit 3.
- Two options that cannot be combined are refused (`CONFLICTING_OPTIONS`,
  exit 3), also when one is given an empty value. A file option that names a
  directory is a usage error. Options a command would not use are refused.
- `manifest verify` applies consistency rules (real dates, period order,
  anchor sequence ranges); anchor payloads and receipts must declare the
  versions and hash algorithm this tool implements.
- `stp verify` requires a string `message_type`; `--check-seal` requires
  `--expected-seal`, and `--expected-seal` implies the seal check.
  `stp simulate` with an unreadable policy file exits 3.
- A file that cannot be loaded inside a directory a command reads fails the
  run (`ANCHOR_LOAD_ERROR`, `SNAPSHOT_LOAD_ERROR`, `STATEMENT_LOAD_ERROR`).

### Registry and witnesses

- `registry_hash` is computed over the snapshot as read.
- In a chain, a witness or key revoked in any earlier snapshot must stay
  revoked.
- With `--public-key`, each snapshot's `registry_key_id` must be the id of
  the supplied key.
- Witness statements must name one registered witness by org ID and key ID.
  Quorum counts each registered witness once, and only statements that
  report `pass`; a statement reporting `fail` fails the run.
- A statement from a witness whose registry status is `suspended` or
  `revoked` is not accepted and does not count toward quorum.
- `--anchor` must name a readable anchor with an `anchor_hash`.
  `witness verify-network --min-witnesses 0` and the mirror commands'
  `--quorum 0` are usage errors.
- Registry and witness fields with a fixed set of values must be strings
  from that set.

### Bundles and archives

- `bundle verify` reports a bundle that passes every integrity check as
  `VERIFIED_LIMITED` with `not_authenticated` (the format carries no
  signature this tool verifies); `--allow-unauthenticated` gives exit 0.
- `manifest verify`, `anchor verify` and `stp verify` check structure only
  unless given the value to compare (`--expected-hash`, `--expected`,
  `--expected-seal`). Without it, a passing input is `VERIFIED_LIMITED` with
  `not_authenticated`, exit 1, as for `bundle verify`;
  `--allow-unauthenticated` gives exit 0. The text report ends with that
  verdict line on stdout.
- `bundle verify` requires a supported `schema_version` (`1.1.0`), every
  listed artifact with its hash and size, no unlisted file, no duplicate
  entry or listing.
- `bundle verify --extract-to DIR` writes exactly the bytes it checked into
  a new folder when the run passes in full (exit 0, which for a bundle needs
  `--allow-unauthenticated`), and nothing on any other exit code: regular
  files and folders only, under the checked names, modes 0644 and 0755 less
  the umask. `DIR` must not exist: it is created with mode 0700, every
  entry is created inside it through folder descriptors with exclusive
  creation, every file is read back and checked, and only then are the
  final modes set. The path is not normalised: the folder that holds `DIR`
  is found as `mkdir DIR` would find it, symbolic links included, and is
  used through one open descriptor from then on, as is `DIR` itself. A
  umask that removes the owner's own access does not stop extraction.
  Success is reported only if `DIR`, as given, still leads to the folder
  created. On any failure, or on SIGINT, SIGTERM or SIGHUP, the run removes
  what it created; a second signal does not cut that short, and ends the
  run by that signal once the cleanup is done. Once every file
  is checked the files stay, even if the result then cannot be printed
  (for example because stdout is a closed pipe). Decoding holds
  at most 1 MiB of output in memory at a time. A target that exists or
  cannot be created is a usage error found before verification, exit 3.
  Another program running as the same user and changing files in the
  target during the run is outside the threat model. This is the supported
  way to unpack a verified bundle. Not available on Windows, where
  `--extract-to` is a usage error (exit 3) and nothing is created.
- Signals and output. Before a result is decided, the first SIGINT (Ctrl-C),
  SIGTERM or SIGHUP stops the run. A verification command then prints, under
  `--format json`, one document with verdict `ERROR` and code `INTERRUPTED`,
  and in text ends with `Verdict: ERROR`; a command without a verdict (such
  as `canonicalize` or `read`) prints only the `INTERRUPTED` error on stderr
  (under `--format json` an error object with no `verdict` field). Either
  way it exits 3. A signal inherited as ignored (as `nohup` does for SIGHUP)
  stays ignored. Once a result is decided (the checks are done, an
  extraction finished, a receipt or bundle is about to be written, a usage
  error is about to be printed, or a command without a verdict has printed
  its first text), signals are held until the result is fully written with
  ordinary blocking writes, however slowly the reader reads, and the run
  then exits with the result's own code. After the first signal, the next
  one ends the run at once by that signal, wherever it lands until the
  result is fully written, so a reader that never reads cannot keep the run
  alive; the only wait is for a short
  protected step already under way (one file operation, or removing what an
  interrupted extraction created), which finishes first. Output that cannot
  be written (a closed pipe such as `| head -c 100` or `| true`, a closed
  terminal, a full disk) never changes the exit code and prints no
  traceback: the rest is discarded and the run exits with the result's own
  code, `--ci` included. A stdout that another program left non-blocking is
  waited on; its mode is not changed. See [known
  limitations](docs/known-limitations.md) for what these rules do not cover.
  These rules hold from the moment the package's own code starts. While the
  Python interpreter itself starts (a few to a few dozen milliseconds),
  SIGTERM and SIGHUP end the process with no output; so does SIGINT in the
  first moments, and a little later SIGINT prints a Python traceback ending
  in `KeyboardInterrupt` and exits with status 1, or ends the process by the
  signal. On Windows only Ctrl-C (SIGINT) applies, and a second one ends the
  run with exit code 130 rather than by the signal.
- The text report of every verification command ends with a `Verdict:`
  line stating the run's final verdict, with its limitations when it is
  `VERIFIED_LIMITED`; it always agrees with the exit code and the JSON
  verdict. A `Status:` or `verification:` line never says PASS on its own
  when the verdict is not `VERIFIED`. `emit-receipt --out` ends its text
  report the same way; without `--out` its output is the receipt itself. A
  usage error of a verification command prints `Verdict: ERROR`; other
  commands print only the usage message.
- `bundle verify` accepts only a canonical subset of the ZIP format and
  refuses any other archive with a reason (exit 2): one end record at the
  very end and no comment; a ZIP64 end record only when a field needs it,
  agreeing with the ordinary one; entries back to back from offset 0 and the
  central directory right after them; each local header equal to its central
  record; flags limited to UTF-8 names, compression level and data
  descriptors; stored or deflated, unencrypted; deflate streams that a
  second, independent reading of the stream also accepts (streams that some
  inflaters refuse, such as length codes without distance codes, are
  refused); only extra fields that carry times, owner ids, the Java marker
  or ZIP64 sizes; regular files and empty directories only; between 1 and
  100,000 entries; a deflated entry at most twice its size plus 1024 bytes
  long; and deflate streams that need no more decoding work for their
  blocks and code tables than their own entry's budget allows (4,096 units
  plus the smaller of six per declared byte and 20 per compressed byte, per
  entry, never shared between entries, so a large declared size buys no
  more work than the stream's length allows; zlib output without flushes
  needs at most 4.42 per declared byte and 16.9 per compressed byte). It parses the
  archive itself, decompresses each entry and hashes those bytes. As a
  second line of defence, the test suite checks that the archives it
  accepts in its corpus unpack to those bytes with Python `zipfile`,
  Info-ZIP `unzip`, `bsdtar` and macOS `ditto` and `tar`; other tools are
  not checked.
- `bundle verify` refuses unsafe entry names: absolute, `..`, `.`, parts
  starting with `..`, backslash, drive letter, control, format, private-use
  and other invisible characters, names Windows cannot hold (including
  `COM¹` style device names), Windows short-name forms and NTFS metadata
  names, parts ending in `;` and digits, names over 512 bytes or 32 levels,
  parts over 255 bytes, names not in Unicode NFC, non-ASCII names without
  the UTF-8 flag or from an archive that records DOS as its system, macOS
  metadata entries (`._*`, `__MACOSX/`), names that collide when case or
  Unicode normalization is ignored, and a file used as a directory.
- `bundle verify --max-uncompressed-bytes N` limits the archive size and its
  declared uncompressed size; the default is 1073741824 (1 GiB).
- Known cost: a bundle built to be slow to decompress can take 4.6 to 5.2
  times as long per byte as an ordinary one (about 0.85 to 0.97 against
  0.19 microseconds per archive byte in our measurements); the worst case at the
  default limit is about 6.5 minutes of CPU time. It scales with
  `--max-uncompressed-bytes`. There is no built-in time limit; run the
  verifier under one (for example `timeout`) to bound it.
- `validate_bundle_v1_1` reports `valid` only for a bundle with at least one
  record whose outer signature (wire spec section 2.8) verifies with a
  producer key the caller supplies. `identities_valid` gives the certificate
  checks alone.
- `read <provider>` and `run` refuse a zero-record export unless
  `--allow-empty`. `--public-key` is accepted only by the `anthropic` reader.

### Receipts and certification

- Every receipt states `result`, `verdict` and `limitations`; its `trust`
  block states `trusted` (the list names the key as active) and `rejected`.
  A hash-only receipt (`--allow-hash-only`) is `WARN` with
  `signatures_not_checked` and exits 0. A manifest receipt without a verified
  signature is `WARN` with `not_authenticated`. An evidence bundle with zero
  records is `NO_EVIDENCE` and no receipt is written.
- Receipts written with `--emit-receipt` (`mirror verify-latest`,
  `mirror verify-anchors`, `registry verify`, `registry verify-chain`,
  `witness verify-network`) state the run's final `verdict` and
  `limitations`, after the key pin rule, so they always match the exit code,
  and carry `key_source` when a caller-supplied key was used.
- `manifest verify`, `anchor verify` and the other commands that check a
  proof manifest, attestation manifest, anchor payload or anchor receipt
  accept exactly what the published JSON Schemas under `docs/schemas/`
  accept: `root_type` only `daily`, `snapshot_type` only `window`,
  `first_seq` and `last_seq` integers (no `null`), `org_id` required in an
  anchor payload, and no field the schema does not list. Inputs that used
  the other values pass no longer (exit 2). An anchor payload with no
  leaves cannot be written in the published format.
- The external anchor commands and the `mirror` commands state that
  `chain_head_signature` and `chain_head_key_id` are not checked
  (`chain_head_signature_check` in JSON, a `Chain head sig:` line in text):
  they are covered by `anchor_hash`, but no key for the chain head
  signature is defined.
- JSON from `verify-external-anchor`, `verify-external-anchor-chain`,
  `registry verify` and `registry verify-chain` states `verdict` and
  `limitations` on a pass with a pinned key, as other commands do.
- `certify check` and `stp certify check` report `requirements_not_verified`
  (exit 1, or 0 with `--allow-unverified-requirements`) and fail bundles
  whose artifacts are present but invalid.
- `certify attest` and `stp certify attest` write drafts that list every
  requirement as missing; their exit code comes from the bundle check.
- `certify attest` accepts only `--tier enterprise`, the one tier Wire Spec
  v1.0 section 2.6 defines for an attestation; `basic` and `regulated` are
  a usage error (exit 3), and `generate_attestation` raises `ValueError`.
  `certify scaffold` and `certify check` still accept all three tiers.
- `certify scaffold` and `stp certify scaffold` templates satisfy the
  published schemas; `templates/ci-workflow.yml` passes
  `--allow-unverified-requirements`.

### Library

- `verify_bundle(..., max_uncompressed_bytes=)`,
  `DEFAULT_MAX_UNCOMPRESSED_BYTES`, `specora_verify.validators.zipscan`.
- `validate_bundle_v1_1(..., signature_b64=, producer_public_key=)`.
- `specora_verify.jsonload.loads_strict` and `load_path_strict`;
  `DuplicateKeyError` and `NonStandardNumberError` are
  `json.JSONDecodeError` subclasses.
- `specora_verify.weak_keys.weak_ed25519_key_reason`;
  `load_public_key` and `verify_signature` refuse weak keys.
- `specora_verify.readers.READERS_THAT_USE_PUBLIC_KEY`.
- `RevocationList.conflicts`, `conflict_for`; `lookup` returns the most
  restrictive entry. `check_anchor_hashes` in the mirror validator.
- `verify_chain([])` and `verify_external_anchor_chain([])` return
  `valid=False`. Result objects gain `verdict`, `limitations` and item
  counts.

### Packaging and tooling

- `specora_verify/py.typed`; the `templates/` files are package data.
- The dev extra pins `ruff==0.17.7`. The `fetchers` extra requires
  `defusedxml`.
- CI: dependency audit, static analysis and secret scanning jobs; a release
  rollback runbook (`docs/release-rollback.md`).
- `sbom.spdx.json` names version 2.0.0, the license and the location.
- Files the verifier writes (`--out` files, receipts, scaffolds,
  transparency entries) and its standard output use `\n` line endings on
  every platform. Before 2.0.0, on Windows they used `\r\n`, so the bytes
  differed from macOS and Linux. The test suite and type check also run on
  Linux and Windows in CI.

### Documentation

- `docs/migration-2.0.md`: what to change when upgrading.
- `docs/api.md`: every verdict, exit code and per-command rule above.
- Wire spec v1.0 text revised to 1.0.1 (no format change); wire spec v1.1
  section 3.3 and `docs/trust-model.md` section 5.1 describe the outer
  signature check; `docs/trust-model.md` states what the verifier does and
  what the proofs state.
- README, quickstart, installation, tutorial and reader guides match the
  commands as they run, including key pinning in CI.
- Links to sources outside this repository that are not public were removed.

---

## [1.1.0] — 2026-06-12

### Added

- **`specora-verify agent-identity verify`** subcommand — verify a Specora agent-identity
  certificate end-to-end from the command line. Fetches the issuer's published root,
  checks the cert chain, and exits non-zero on any failure. Sends an explicit
  `User-Agent: specora-verify/1.1.0` header so the published-root endpoint does not
  reject the request. ([#35])
- **Upstream-signature metadata** in bundle output — when ingesting signed records
  from providers that embed upstream signatures (currently Anthropic), readers now
  flag whether those signatures were verified (`verified`), present but not checked
  (`present_unverified`), or absent (`absent`). Unverified-but-present signatures
  emit a `stderr` warning and require `--public-key` to promote to `verified`. ([#33])
- **Internal-hostname CI guard** — `tests/test_no_internal_hostnames.py` blocks
  accidental commits of private lab hostnames and loopback references outside
  the `tests/` directory, mirroring the monorepo `test_no_*` pattern. ([#34])

### Changed

- `.gitignore` now covers local CA cert files (`*.crt`) so home-lab trust-store
  overrides used during development are never accidentally staged.

---

## [1.0.0] — 2026-05-20

Initial public release.

- Core verifier (`specora-verify verify`) for Specora Evidence Bundles.
- Readers: Anthropic (GA), OpenAI (preview), LangSmith (preview).
- Golden test vectors aligned with Wire Spec v1.0.
- Sigstore-signed release artifacts (PyPI + GitHub Releases).
- Published-root endpoint monitoring (`api.specora.ai`, `spec.specora.ai`).

[1.1.0]: https://github.com/SpecoraAI/specora-verify/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/SpecoraAI/specora-verify/releases/tag/v1.0.0
[#33]: https://github.com/SpecoraAI/specora-verify/pull/33
[#34]: https://github.com/SpecoraAI/specora-verify/pull/34
[#35]: https://github.com/SpecoraAI/specora-verify/pull/35
