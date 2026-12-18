# Upgrading from 1.x to 2.0

Version 2.0 changes what many commands report and which exit code they
return. The rule behind every change is the same: a command reports success
only when it checked at least one item and every check it was asked to make
actually ran. When a check was skipped, the result says so and the exit code
is no longer 0 unless you asked for that skip explicitly.

The evidence formats (Wire Spec v1.0) are unchanged. Bundles, manifests,
anchors and attestations that were valid under the wire spec are still read
the same way. What changes is how the verifier reports on them.

The full list of changes is in [`CHANGELOG.md`](../CHANGELOG.md) under
2.0.0. This page covers what you are most likely to need to change.

## Exit codes

The scheme is unchanged: 0 verified, 1 verified with a stated limitation, 2
failed or no evidence, 3 could not verify or error. `--ci` turns exit 1 into
exit 2. Two things differ from 1.x:

- More results now land on exit 1 because a check did not run (see below).
  If your CI treated anything other than 0 as a failure, it will now fail in
  those cases. That is intended: supply the missing input, or pass the
  command's explicit accept flag if skipping the check is a deliberate choice.
- Usage errors exit 3, not 2. Unexpected errors exit 3, not 1.

## Commands that need a key or a bundle to give exit 0

| Command | 1.x | 2.0 | To get exit 0 |
|---|---|---|---|
| `bundle verify` | 0 | 1 (not authenticated) | `--allow-unauthenticated`, a deliberate choice |
| `verify-log` | 0 without a key | 1 | `--public-key`, or `--skip-signatures` |
| `verify-external-anchor`, `verify-external-anchor-chain` | 0 without a key | 1 | `--public-key`, or `--skip-signature(s)` |
| `mirror verify-latest`, `mirror verify-anchors` | 0 without a key | 1 | `--public-key`, or `--skip-signatures` |
| `registry verify`, `registry verify-chain` | 0 without a key | 1 | `--public-key`, or `--dangerously-skip-signature` |
| `witness verify` | 0 without `--registry` | 1 | `--registry` |
| `witness verify --registry`, `witness verify-network` | 0 | 1 (registry not pinned) | `--expect-registry-sha256` with the registry file's SHA-256 |
| `manifest verify`, `anchor verify`, `stp verify` | 0 | 1 (not authenticated) | `--expected-hash`, `--expected` or `--expected-seal` with a value you trust, or `--allow-unauthenticated` |
| `certify verify` | 0 | 1 (signature and evidence not checked) | `--signature` and `--public-key` for the issuer's signature, and `--bundle <dir>` |
| `stp certify verify` | 0 | 1 (evidence not checked) | none; the result states the limitation |
| `receipt verify` | 0 | 1 (receipt signature not checked) | none; the result states the limitation |
| `certify check`, `stp certify check` | 0 | 1 (requirements not verified) | `--allow-unverified-requirements` |
| `emit-receipt --artifact --signature --public-key` | 0, receipt `PASS` | 1, receipt `WARN` (key trust unknown), as `verify` | `--revocation-list` naming the key as active |

## A key alone is not enough: pin it

A valid signature shows only that the holder of the key you supplied signed
the input. 2.0 reports `VERIFIED` (exit 0) only when you also say which key
you expect, so a key taken from the same place as the evidence cannot vouch
for it.

- `certify verify`, `verify-log`, `verify-external-anchor`,
  `verify-external-anchor-chain`, `mirror verify-latest`,
  `mirror verify-anchors`, `registry verify`, `registry verify-chain` and
  `agent-identity verify`: pass `--expect-fingerprint <sha256>` with the
  key's fingerprint (`specora-verify key-info --public-key KEY` prints it).
  Without it, a valid signature gives `VERIFIED_LIMITED` with
  `key_not_pinned`, exit 1, and exit 2 under `--ci`. A fingerprint that does
  not match gives `KEY_FINGERPRINT_MISMATCH`, exit 2.
- `witness verify --registry` and `witness verify-network`: the registry
  file chooses the witness keys, so pin the file with
  `--expect-registry-sha256 <sha256>` (`shasum -a 256 registry.json` prints
  it). Without it, a passing result is `VERIFIED_LIMITED` with
  `key_not_pinned`, exit 1. A file with another SHA-256 gives
  `REGISTRY_SHA256_MISMATCH`, exit 2.
- `verify` and `emit-receipt`: pass `--revocation-list` naming the key as
  active. Without it, the result is `VERIFIED_LIMITED` with
  `key_trust_unknown`, exit 1.

Keep the fingerprint or the revocation list somewhere the evidence's
producer cannot change, such as your CI configuration.

## Inputs that are now refused

- **Repeated JSON keys.** A JSON object that names the same key twice is
  refused by every command. Producers following the wire spec never emit
  one. If your files contain repeated keys, fix the producer.
- **A JSON value that is not an object** where an object is expected:
  `FAILED`, exit 2.
- **Empty input.** Commands given nothing to check (an empty log, a bundle
  with no artifacts, a directory with no anchors, a zero-record export)
  report `NO_EVIDENCE`, exit 2. Exceptions: `witness verify-network` and
  `registry verify-chain` on a directory with no statements or snapshots
  report `NO_STATEMENTS` or `NO_SNAPSHOTS`, exit 3, and `stp vectors verify`
  without a vectors directory reports `NO_VECTORS`, exit 3. Every one of
  these is non-zero.
- **Files that cannot be loaded** inside a directory the command reads
  (`mirror verify-anchors`, `registry verify-chain`) fail the run instead of
  being skipped.
- **`stp verify`** requires a string `message_type`. `--check-seal` requires
  `--expected-seal`.
- **Key and signature options that a command would not use.**
  `--revocation-list` and `--require-trusted-key` apply only to `verify` and
  `emit-receipt`; elsewhere they are a usage error. `emit-receipt` refuses a
  `--signature` or `--public-key` it cannot use.
- **Witness statements** must name one registered witness by both org ID
  and key ID. Quorum counts each registered witness once, and only
  statements that report `pass`.
- **`certify verify`** applies every rule of Wire Spec v1.0 section 2.6,
  including `tier: enterprise` and the `notes` field. An attestation counts
  as verified only when its issuer's detached signature verifies (section
  2.8 layout: base64 Ed25519 signature over the canonical SHA-256 hash) and
  its evidence hashes match the bundle. Ask the issuer for the signature
  file.
- **Mirror anchors** whose body does not hash to their `anchor_hash` fail,
  with or without `--skip-signatures`.
- **Fields a signature does not cover.** A `verify-log` entry or an external
  anchor (`verify-external-anchor`, `verify-external-anchor-chain`, the
  `mirror` commands) with a field outside the set its hash covers fails,
  exit 2: a field its signature does not cover could be changed without
  the signature showing it. A log entry may carry `schema_version` only as
  1. The one exception is an external anchor's required `anchor_key_id`,
  which Wire Spec v1.0 leaves outside `anchor_hash`: it is a label, not
  authenticated, and the output says so (`anchor_key_id_check` in JSON, an
  `Anchor key id:` line in text). If your anchors carry a known label, pass
  `--expect-anchor-key-id KEY_ID` to all four anchor commands; any other
  value then fails, exit 2. Even a match is a label check: the key itself
  is pinned with `--expect-fingerprint`.
- **Chain head signature not checked.** An external anchor's
  `chain_head_signature` and `chain_head_key_id` are covered by
  `anchor_hash`, but no command checks the chain head signature, because
  the format does not define the key for it. The output of the anchor
  commands says so (`chain_head_signature_check` in JSON, a
  `Chain head sig:` line in text); do not read a passing anchor as a
  checked chain head signature.
- **Abbreviated options.** `--fo json` and other shortened option names are
  a usage error, exit 3; write each option in full.
- **Revocation lists** that name a key more than once with different
  statuses: the most restrictive status applies, and the repeat is reported.
  A key listed as both active and revoked is treated as revoked.
- **Revocation list matching.** An entry applies to a key only when its
  `fingerprint_sha256` equals the key's full fingerprint; an entry whose
  `derived_key_id` matches but whose fingerprint differs is ignored. If your
  lists were written by hand, check that every fingerprint is complete.
- **Contradictory options** are refused (exit 3): more than one issuer key
  option for `agent-identity verify`; a key together with a skip flag for
  `verify-external-anchor`, `verify-external-anchor-chain`, `verify-log`,
  `registry verify` and `registry verify-chain`.
- **Empty or malformed expected hashes.** `--expected`, `--expected-hash` and
  `--expected-seal` must be 64 lowercase hex characters. An empty value (for
  example a CI variable that came out empty) is a usage error, exit 3.
  Check that your scripts set the variable.
- **Suspended witnesses.** A statement from a witness whose registry status
  is `suspended` is not accepted and does not count toward quorum.
- **Weak Ed25519 public keys** (small-order points, points off the curve,
  non-canonical encodings) are refused by every signature check.
- **Registry chains**: a witness or key revoked in one snapshot must stay
  revoked in every later snapshot.
- **Extracting a bundle.** `bundle verify --extract-to DIR` writes exactly
  the bytes it checked into a new folder `DIR` when the run exits 0 (for a
  bundle, with `--allow-unauthenticated`), and nothing on any other exit
  code, `--ci` included (regular files and folders only, modes 0644 and 0755
  less the umask). `DIR` must not exist; nothing extracts into an existing
  folder. The path rule: the path is used as given, never normalised. Its
  last part must be a plain name (not empty, `.` or `..`). The rest of the
  path, or `.` when there is none, names the folder that holds `DIR`. The
  system finds that folder exactly as `mkdir DIR` would, symbolic links
  included: `lnk/out`, `lnk/./out` and `/tmp/out` on macOS (where `/tmp` is
  a link) all work, and `lnk/../out` lands where `mkdir lnk/../out` would
  put it. The holding folder is opened once and used by descriptor from
  then on, so a link in its path cannot redirect anything later. `DIR` is created inside it, opened once without
  following a link, checked to be an empty folder owned by you, and set to
  mode 0700; every folder and file is created inside `DIR` relative to that
  descriptor, files with `O_CREAT | O_EXCL | O_NOFOLLOW`, folders 0700 and
  files 0600 whatever the umask. When all are written, each file is opened
  again, checked to be the one created and hashed again; only then are
  modes 0644 and 0755 (less the umask) set, and success is reported only
  if `DIR`, as given, still leads to the folder created. On any failure,
  or SIGINT, SIGTERM or SIGHUP, the run removes what it created, newest
  first, `DIR` included; a second signal does not cut that short, and ends
  the run by that signal once the cleanup is done. Once the files are
  checked the result is decided (see the signal rule below). A run killed
  with SIGKILL can leave `DIR` behind, still mode 0700. A target that
  exists or cannot be created is a usage error (exit
  3) reported before verification. Threat model: another program running
  as the same user can change any file that user owns, including the files
  being written, and that is outside what extraction protects against.
  Extraction is not available on Windows: there `--extract-to` is a usage
  error (exit 3) and nothing is created.
  Against anyone else, it writes only inside the folder it created, never
  follows a symbolic link inside it, and reports success only when `DIR`
  leads to that folder and every file in it was checked. Extract with
  the verifier: the subset below, and the test suite's comparison with other
  unzip tools, are a second line of defence, not the guarantee.
- **Bundle archives** must be in a canonical subset of the ZIP format.
  Anything else fails with a reason (exit 2), with or without
  `--allow-unauthenticated`. The subset:
  - Layout: entries back to back from offset 0, then the central directory,
    then the end record, with no byte outside them, no archive or file
    comment and one disk. A ZIP64 end record and locator appear only when a
    32-bit field is saturated, and then agree with the ordinary end record.
    At least one entry and at most 100,000; an archive of exactly 65,535
    entries may store that count without a ZIP64 record.
  - Each local header has the same name, flags, method, time, date, CRC-32
    and sizes as its central record (with flag bit 3 the local CRC and sizes
    may be zero, and a signed data descriptor must match).
  - Flags: only bit 11 (UTF-8 names), bits 1 and 2 (compression level) and
    bit 3 (data descriptor). A stored entry with a data descriptor must not
    contain the descriptor signature in its data. Methods: stored and
    deflated. No encryption.
  - Deflated data is read twice: by zlib, which produces the bytes that are
    hashed, and by the verifier's own reading of the stream, which must
    agree on the length. Streams that some inflaters refuse are refused:
    a block that declares length codes but no distance codes, incomplete or
    over-subscribed code sets (except the single one-bit code the format
    allows), code-length repeats with nothing to repeat or past the end,
    blocks without an end-of-block code, reserved block types and symbols,
    distances further back than the output so far, and bytes after the last
    block. Each deflated entry has its own decoding work budget of 4,096
    units plus the smaller of six per byte of its declared size and 20 per
    byte of the compressed stream, never shared with or carried over from
    another entry, so a large declared size cannot buy more work than the
    stream's own length allows. Every block costs units, and so does every
    code set the stream has not used before (one it already used costs 8,
    whatever the process decoded earlier, so the verdict does not depend on
    what was checked before); an entry whose stream needs more is refused.
    4,096 units is more than one dynamic block of any shape needs, so an
    empty or short file in one block always fits, and an archive of
    empty files or folder entries (as Python `zipfile` and `jar` write
    them) is accepted up to the 100,000-entry limit. zlib output with no
    flushes needs at most 4.42 units per declared byte and 16.9 per
    compressed byte at every level, strategy, memory level and window size
    the test suite tries, and a stream flushed every 16, 32 or 256 bytes
    needed at most 2.6 per declared byte and 7 per compressed byte in our
    measurements.
  - Extra fields: only 0x5455 (times), 0x7875 and 0x5855 (owner ids and
    times), 0x000a (NTFS times), 0xcafe (Java marker) and 0x0001 (ZIP64
    sizes, only where needed), each with its exact layout. None of these can
    change an entry's path, type or content. Any other field, such as
    0x7075 (Unicode path), is refused.
  - Entries are regular files, or directories whose names end in `/` and
    hold no data (stored, or deflated as an empty stream as `jar` writes
    them). No symbolic links, devices, setuid, setgid or sticky bits.
    Permission bits are otherwise not checked; `--extract-to` ignores them.
  - Names: relative, in Unicode NFC, UTF-8 with flag bit 11 set or plain
    ASCII. A non-ASCII name is accepted only from an archive that records
    Unix, macOS or NTFS as the system it was written on: for DOS, Info-ZIP
    `unzip` converts the name from a DOS code page whatever the flag says.
    At most 512 bytes and 32 levels in all, each part at most 255 bytes
    (512 bytes leaves room for the folder a tool unpacks into: macOS refuses
    paths longer than 1024 bytes).
    No control, format, private-use, unassigned or other invisible
    characters (default-ignorable code points such as variation selectors,
    Hangul fillers and the combining grapheme joiner, and the blank Braille
    pattern). No empty, `.` or `..` part and no part that starts with `..`
    (such as macOS `..namedfork`), no Windows device names (including
    `COM¹` forms), Windows short-name forms (`PROGRA~1`), NTFS metadata
    names (`$MFT`, `$Extend` and the others), parts that end in a dot or
    space or in `;` and digits (a version suffix `unzip` removes), no macOS
    metadata entries (`._*`, `__MACOSX/`), no two names that collide when
    case or Unicode normalization is ignored, and no file used as a folder.

  The test suite checks that every archive it accepts in its corpus unpacks
  to the bytes it hashed with `--extract-to` and with Python `zipfile`,
  Info-ZIP `unzip`, `bsdtar` and, on macOS, `ditto` and `tar`, under a UTF-8
  locale. Other tools and versions are not checked, and `bsdtar` under the C
  locale cannot write non-ASCII names at all.

  Producing an archive that passes:
  - Python's `zipfile` and `shutil.make_archive` on macOS or Linux pass for
    any names. On Windows they record DOS, so non-ASCII names are refused
    there; build the archive on macOS or Linux, or set
    `ZipInfo.create_system = 3` for each entry.
  - `zip -r -X`, `bsdtar --format zip` (listing the files),
    `ditto -c -k --norsrc` and `jar cfM` pass when every name is ASCII.
    `zip`, `bsdtar` and `ditto` on macOS store non-ASCII names without the
    UTF-8 flag, and `jar` records DOS, so their archives with non-ASCII
    names are refused with a reason.
  - Plain `ditto -c -k` adds `._` metadata entries for files with extended
    attributes; use `--norsrc`. `bsdtar` names entries `./name` when given
    `.`; list the files instead. Plain `jar cf` adds `META-INF/MANIFEST.MF`,
    which the manifest would have to list; use `jar cfM`.
  - Emoji sequences joined with U+200D in a name are refused, like every
    other invisible character.
- **Archive size limit.** `bundle verify` refuses an archive larger than
  1 GiB, or whose entries declare more than 1 GiB uncompressed. Raise the
  limit with `--max-uncompressed-bytes N`.
- **`--ci` and skip flags.** Under `--ci`, `--skip-signatures` is refused
  (exit 3) by `verify-log`, `verify-external-anchor-chain`,
  `mirror verify-latest` and `mirror verify-anchors`, and `--skip-signature`
  by `verify-external-anchor`, as `--dangerously-skip-signature` already was
  for `registry` and `witness`.
- **Reader keys.** `read` and `run` refuse `--public-key` (exit 3) for the
  `cloudtrail`, `azure-cl`, `openai` and `langsmith` readers, whose exports
  carry no per-record signatures. Remove the option from those calls.
- **Registry key ids.** With `--public-key`, a registry snapshot whose
  `registry_key_id` names another key than the supplied one fails.
- **Revoked keys in receipts.** `emit-receipt` with a revoked key fails
  (exit 2) in both modes.
- **Empty or directory values.** A file option such as `--public-key ""`
  is a usage error (exit 3), and an empty value counts as given when two
  options cannot be combined. A key or registry file that is empty or holds
  only white space is a usage error too. JSON inputs with `NaN` or
  `Infinity`, a number too large to hold, or nesting deeper than 100 are
  refused as not JSON (`PARSE_ERROR`, exit 3).
- **JSON numbers must round-trip through a double.** A number with a
  fraction or exponent is accepted when the double it is read as, written
  with the literal's own number of significant digits (trailing zeros
  aside), gives back the literal's digits. `0.1`, `1.50`, `2e3`,
  `0.10000000000000001` (C `%.17g`) and `4.9E-324` (Java) are accepted.
  `1e-999999` (1.x read it as 0.0), `0.10000000000000000555` (more than 17
  significant digits) and a 17-digit subnormal are refused (`PARSE_ERROR`,
  exit 3). Fix: write the number as your JSON library prints a double, or
  with at most 17 significant digits.
- **Signals and a closed output.** Before a result is decided, SIGINT,
  SIGTERM or SIGHUP stops the run with the `INTERRUPTED` error, exit 3; a
  signal inherited as ignored stays ignored. On Windows only Ctrl-C (SIGINT)
  applies, and a second one ends the run with exit code 130 rather than by
  the signal. Once a result is decided (or a
  command without a verdict has printed its first text), signals are held
  until the result is fully written with ordinary blocking writes, however
  slowly the reader reads, and the run exits with the result's own code.
  After the first signal, the next one ends the run at once by that signal
  if the result is not yet fully written (after a short protected step
  already under way). Output that cannot be
  written (closed pipe, closed terminal, full disk) never changes the exit
  code and prints no traceback; 1.x printed a traceback and exited 1 or 120.
  Details and limits: [known limitations](known-limitations.md).
- **Key and registry files are read once.** The pin is checked on the same
  bytes that are used, so a pipe or process substitution such as
  `--registry <(cat reg.json)` works, and a file that changes during the run
  cannot pass a pin with one content and be used with another. A key or
  registry file larger than 4 MiB is refused as a usage error (exit 3)
  without being read in full; real keys and registries are a few
  kilobytes.
- **`stp vectors verify`** needs `--vectors-dir`; this release ships no STP
  message vectors. Do not use it as an install check. The vector checks that
  ship are listed in the README.

- **Manifests and anchor payloads outside the published schemas.** The
  checks for proof manifests, attestation manifests, anchor payloads and
  anchor receipts now accept exactly what `docs/schemas/*-v1.0.json`
  accept. 1.x also accepted `root_type` `monthly`, `window` or `hourly`,
  `snapshot_type` `calibration`, `region`, `drift` or `anomaly`, `null`
  for `first_seq` and `last_seq`, an anchor payload without `org_id`, and
  fields the schema does not list. Such inputs now fail, exit 2. A producer
  that needs those values needs a new version of the format; until then,
  emit only what the schemas list.
- **`certify attest --tier basic` and `--tier regulated`** are a usage
  error (exit 3). Wire Spec v1.0 section 2.6 defines an attestation for the
  `enterprise` tier only. `certify scaffold` and `certify check` still
  accept all three tiers.

## CI workflows generated by 1.x

`certify scaffold` in 1.x wrote a `templates/ci-workflow.yml` that installs
`specora-verify` without a version pin and runs `certify check` without
`--allow-unverified-requirements`. Under 2.0 that step exits 1, which fails
the job. Pin `specora-verify` to the version you have tested, and add
`--allow-unverified-requirements` if a bundle-presence check is all you
want from that step.

## Output fields you may parse

With `--format json`, every verification command prints exactly one JSON
document on stdout, whatever the outcome, and no JSON on stderr. The
document's `verdict` and `limitations` are set from the run's final exit
code (before `--ci` mapping), so they always agree with it; `exit_code` is
the code the process exits with, and `ci_mode` records a `--ci` mapping. An
error message that the text output prints on stderr is carried in the
document's `error` field instead, and a usage error also gives one document
with verdict `ERROR`. The commands are `verify`, `verify-log`,
`bundle verify`, `manifest verify`, `anchor verify`, `receipt verify`,
`certify check`, `certify verify`, `stp verify`, `stp certify check`,
`stp certify verify`, `agent-identity verify`, `verify-external-anchor`,
`verify-external-anchor-chain`, `mirror verify-latest`,
`mirror verify-anchors`, `witness verify`, `witness verify-network`,
`registry verify`, `registry verify-chain` and the `vectors verify`
commands. `verify` names `key_trust_unknown` or `key_retired` when the key
limits the result, and `witness verify-network` names
`witnesses_not_all_valid` when the quorum was met but a statement did not
pass. JSON output also gains item counts (`artifacts_checked`,
`signatures_checked`, `evidence_checked`).
Verification receipts (`emit-receipt`) gain `verdict` and `limitations`, and
a hash-only receipt's `result` is `WARN`, not `PASS`. In a receipt's `trust`
block, `trusted` is true only for a key a revocation list names as active,
and the new `rejected` field is true for a refused key. A receipt limited by key trust
lists `key_trust_unknown` or `key_retired`.
Receipts written with `--emit-receipt` by `mirror`, `registry` and
`witness verify-network` gain top-level `verdict`, `limitations` and, when a
caller-supplied key was used, `key_source`; the verdict is the run's final
one and matches the exit code.
Results that used a caller-supplied key gain `key_source`, whose
`pinned_trust_anchor_checked` is true when `--expect-fingerprint` matched (for a
witness registry, `--expect-registry-sha256`; the record then also carries
`expected_key_file_sha256`). Existing fields keep their names, with two
exceptions: unchecked `verify-log` entries report `signature_valid: null`
instead of `true`, and `verify` reports `valid: false` for a good signature
by a key the revocation list rejects, with the signature check alone in the
new `signature_valid`. In a receipt, `verification.signature.valid` is the
signature check alone; read the receipt's `verdict` and `result`.

## Library users

- `specora_verify.jsonload.DuplicateKeyError` is a subclass of
  `json.JSONDecodeError`, so existing `except json.JSONDecodeError` handlers
  catch it.
- Signature checks raise `specora_verify.errors.CryptoUnavailableError` when
  `cryptography` is not installed, instead of returning a result.
- `verify_bundle`, `verify_chain([])`, `verify_external_anchor_chain([])` and
  `validate_attestation` are stricter, as described in the changelog.
- `validate_bundle_v1_1` reports `valid` only when the bundle has at least
  one record and its outer signature verifies: pass `signature_b64` and
  `producer_public_key`. For the certificate checks alone, read
  `identities_valid`.
- Validators given `expected_hash=""` compare it instead of skipping the
  comparison.
- `verify_bundle` takes `max_uncompressed_bytes` (default
  `DEFAULT_MAX_UNCOMPRESSED_BYTES`, 1 GiB) and hashes entries through
  `specora_verify.validators.zipscan.scan_archive`. With `extract_to` it
  writes the verified files through
  `specora_verify.validators.extract.extract_scanned` and reports
  `extracted_to` or `extraction_error`, only when the verdict is
  `VERIFIED`, or `VERIFIED_LIMITED` with only `not_authenticated` and
  `allow_unauthenticated=True`.
- `loads_strict` raises `NonStandardNumberError` (a `json.JSONDecodeError`)
  for `NaN`, `Infinity` and `-Infinity`, and `InputShapeError` (also a
  `json.JSONDecodeError`) for a number too large to hold, a number that
  does not round-trip through a double, an over-long integer, or nesting
  deeper than `MAX_NESTING` (100).
- Functions that take a key or registry path also take its content, so a
  caller can read the file once: `load_witness_registry_data(content)`, and
  `public_key_data=` on `verify_chain_file`, `verify_external_anchor_file`,
  `verify_external_anchor_chain_dir`, each reader's `read()` and
  `run_pipeline`. When both are given, the content is used and the path is
  only named in messages.
- `verify_external_anchor`, `verify_external_anchor_chain`, the two file
  functions and `mirror.check_anchor_hashes` take `expected_anchor_key_id`.
  Anchor results gain `anchor_key_id`, `anchor_key_id_matched` and
  `anchor_key_id_authenticated` (always false), and
  `chain_head_signature_checked` (always false);
  `external_anchor.ANCHOR_KEY_ID_NOTE` and `external_anchor.CHAIN_HEAD_NOTE`
  hold the wording.
- `extract_scanned(raw, scan, target)` only creates a new folder, as
  described under "Extracting a bundle" above, and removes what it created
  on failure; `check_target(target)` is public and raises `ExtractionError`
  for a target that exists or cannot be created.
- `load_public_key` and `verify_signature` refuse weak Ed25519 keys with a
  key load error.
