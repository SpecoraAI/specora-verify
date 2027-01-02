<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/specora-logo-dark.svg">
    <img src="docs/assets/specora-logo-light.svg" alt="Specora" width="320">
  </picture>
</p>

# specora-verify

> **`specora-verify` is the independent verifier for AI systems.**
>
> Point it at an evidence bundle and it will tell you, offline, with no vendor account and no network calls, whether the bundle is unchanged since it was signed with the key you name.
>
> It can also make a bundle from decision records: a model, a decision and a hash of the context. The ordinary logs of Anthropic, OpenAI, Amazon Bedrock and LangSmith lack at least one of these. Their records are counted, with the reason, and no decision is made up for them.
>
> No dashboard to log into. No SaaS subscription. No phone-home. Just a command-line tool, a public wire spec, and a set of golden test vectors you can reproduce yourself.

[![Apache 2.0 License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![CI](https://github.com/SpecoraAI/specora-verify/actions/workflows/ci.yml/badge.svg)](https://github.com/SpecoraAI/specora-verify/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/specora-verify.svg)](https://pypi.org/project/specora-verify/)
[![Homebrew tap](https://img.shields.io/badge/homebrew-specora%2Ftap-orange)](https://github.com/SpecoraAI/homebrew-tap)
[![Wire Spec v1.0](https://img.shields.io/badge/wire%20spec-v1.0-green)](https://spec.specora.ai/v1.0)

> **Availability:** `specora-verify` is live. Install from [PyPI](https://pypi.org/project/specora-verify/) (`pip install specora-verify`) or the [Homebrew tap](https://github.com/SpecoraAI/homebrew-tap) (`brew tap SpecoraAI/tap && brew install specora-verify`). The wire spec is published at [spec.specora.ai/v1.0](https://spec.specora.ai/v1.0), and this repository is public. The `1.0.0` line shipped ahead of the original 2026-06-14 target. Remaining post-launch hardening is tracked in [docs/release-checklist.md](docs/release-checklist.md).

---

## Why this exists

When an AI system takes an action on behalf of a human — approves a loan, writes a pull request, files a regulatory form, moves money — somebody eventually has to verify that the action happened the way the operator says it did. Today, that verification is a promise. You trust the vendor's dashboard, the vendor's logs, and the vendor's incident reports. If the vendor is wrong, mistaken, or compromised, you find out after the fact, if at all.

`specora-verify` replaces the promise with a proof.

**The principle:** an auditor, a regulator, a customer, or a skeptical engineer should be able to verify a claim about an AI system without trusting the party that produced the claim. That is the same principle behind `cosign` for software supply chains, Certificate Transparency for the Web PKI, and Sigstore for open-source signing. `specora-verify` brings that principle to AI evidence.

**The approach:**

- **Offline by default.** No network access is required for the core verification path. An auditor with no internet access at a client site can still verify a bundle.
- **Standard library only (for the core).** The default verifier uses Python's standard library — no proprietary blobs, no hidden dependencies, no service calls.
- **Wire spec is public.** The evidence bundle format is documented at https://spec.specora.ai/v1.0 under a permissive license. Third parties can implement alternate verifiers against the same spec.
- **Golden vectors are public.** Every claim this tool makes can be reproduced against the published test vectors. If you don't trust the CLI, verify the vectors yourself in another language.

## Install

### pip (recommended for most users)

```bash
# Core verification (stdlib only, no external deps)
pip install specora-verify

# With cryptographic signature verification
pip install "specora-verify[crypto]"

# With network fetchers (S3, GitHub, DNS)
pip install "specora-verify[fetchers]"

# With Sigstore bundle support
pip install "specora-verify[sigstore]"

# Everything
pip install "specora-verify[all]"
```

Requires Python 3.11 or newer.

### Homebrew (macOS / Linuxbrew)

```bash
brew tap SpecoraAI/tap
brew install specora-verify
```

The Homebrew formula installs the full `[all]` feature set.

### Standalone binary

Platform-specific binaries are published on every release. Each binary is Sigstore-signed; verify before running.

```bash
# Linux x86_64
curl -LO https://github.com/SpecoraAI/specora-verify/releases/latest/download/specora-verify-linux-x86_64
curl -LO https://github.com/SpecoraAI/specora-verify/releases/latest/download/specora-verify-linux-x86_64.sigstore.json
cosign verify-blob \
    --certificate-identity-regexp "^https://github.com/SpecoraAI/specora-verify/" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    --bundle specora-verify-linux-x86_64.sigstore.json \
    specora-verify-linux-x86_64
chmod +x specora-verify-linux-x86_64
./specora-verify-linux-x86_64 --version
```

Builds for macOS on Apple Silicon (`darwin-arm64`) and for Windows (`windows-x86_64.exe`) are on the same release page. On a Mac with an Intel processor, install with `pip` or Homebrew instead.

### From source

```bash
git clone https://github.com/SpecoraAI/specora-verify.git
cd specora-verify
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
specora-verify --version
```

## 60-second quickstart

Every install ships with a self-test that runs the verifier against the published golden vectors:

```bash
$ specora-verify vectors verify
============================================================
SPECORA GOLDEN VECTOR VERIFICATION
============================================================
Vectors Dir:    .../specora_verify/vectors/manifest
Total:          2
Passed:         2
Failed:         0
Status:         PASS

Results:
  [PASS] proof-manifest v1.0.0
  [PASS] attestation-manifest v1.0.0
============================================================
Verdict: VERIFIED
```

If this ends with `Verdict: VERIFIED`, your install canonicalizes and hashes the manifest vectors exactly as the reference implementation does. Each bundled vector set has its own command: `vectors verify`, `anchor vectors verify`, `receipt vectors verify`, `certify vectors verify` and `stp certify vectors verify`. If any prints `FAIL`, something is wrong with either the install or the vectors. Stop and investigate before relying on the tool. (This release ships no STP message vectors, so `stp vectors verify` needs `--vectors-dir` pointing at a directory of them.)

## Verify a Specora-issued credential without a Specora account

The point of this tool is that you verify what Specora signs without trusting Specora at verification time. You can see that in one command. This repository ships a pre-built agent-identity credential that Specora issued. The script below fetches Specora's published issuer key, checks that key's fingerprint against the value pinned in [docs/issuer-key-pinning.md](docs/issuer-key-pinning.md), and then verifies the credential against it:

```bash
pip install "specora-verify[crypto]"
./examples/verify-sample-bundle.sh            # fetches the published issuer key
# or, with no network:
./examples/verify-sample-bundle.sh --offline  # uses the pinned key only
```

A `PASS` means a credential Specora signed verified on your machine, against a key you pinned, with no Specora service in the verification path. The shipped sample is signed by the prelaunch **DEMO-ROOT** key, a pre-production demo issuer marked `for-demo-only-not-production`. It is not a production root. Issuers are kept apart by the pinned fingerprint, never by the credential format string. See [docs/issuer-key-pinning.md](docs/issuer-key-pinning.md) for the full pinning and rotation contract.

## Verify an evidence bundle

```bash
# Check a bundle ZIP produced by any Specora-compatible producer
specora-verify bundle verify my-evidence-bundle.zip

# Verify an Ed25519 signature over a canonical artifact
specora-verify verify \
    --artifact artifact.json \
    --signature signature.b64 \
    --public-key pubkey.pem

# Check a regulatory compliance export: seal recomputed, attestation verified,
# key pinned to the fingerprint you obtained out of band
specora-verify regulatory-export verify export.json \
    --public-keys-json keys.json \
    --expect-fingerprint <sha256>

# Check an evidence package: every file and record, the counts, and the signature,
# with the key id and fingerprint Specora gave you separately
specora-verify package verify package.zip \
    --public-key specora-key.pem \
    --key-id <key id> \
    --expect-fingerprint <sha256>

# Produce an archival verification receipt for an auditor
specora-verify emit-receipt \
    --artifact artifact.json \
    --signature signature.b64 \
    --public-key pubkey.pem \
    --out receipt.json
```

Without `--revocation-list`, the signing key's trust is unknown, so `verify`
prints `WARN` and exits `1`, and `emit-receipt` writes a receipt whose
`result` is `WARN` (verdict `VERIFIED_LIMITED`) and also exits `1`. Every
receipt states its `verdict` and the `limitations` that apply.

An evidence package accounts for the requests Specora's proxy recorded for one
AI agent in one period, gaps included. `package verify` shows those gaps and
the package's own list of limitations. A pass means the package is intact and
was signed with the key you gave. It does not mean that every request was
captured or that any control works. The
[reviewer guide](docs/evidence-package-review.md) says how to get the key and
what to check yourself.

`bundle verify` checks that every file the manifest lists is in the archive
with the listed hash and size, and that the archive holds no file the manifest
does not list. It decompresses each entry itself and hashes those bytes. It
also refuses archives over 1 GiB unless `--max-uncompressed-bytes` raises the
limit.

Time to check an archive grows with its size. Ordinary bundles take about
0.2 microseconds per byte of archive on our test machine. A bundle built to be
slow to decompress can take 4.6 to 5.2 times as long per byte (about 0.85
to 0.97 microseconds, depending on its shape), so the worst case at the default 1 GiB limit is about 6.5
minutes of CPU time (we measured 6.1 minutes for a 432 MB archive of that
kind). Lowering `--max-uncompressed-bytes` lowers the worst case in
proportion. The verifier has no time limit of its own; to bound the time, run
it under one, for example `timeout 120 specora-verify bundle verify ...`.
SIGTERM, SIGINT or SIGHUP during the checks stops the run with `ERROR`, exit
`3`, and nothing extracted. Once the result is decided, a signal is held until
the result is fully written, however slowly it is read, and the run exits with
the result's code; after the first signal, the next one ends the run at once by
that signal if the result is not yet fully written. Output that cannot be
written (for example `| head -c 100`, or a closed terminal) never changes the
exit code. On Windows only Ctrl-C applies, and a second Ctrl-C ends the run
with exit code 130 rather than by the signal. See
[known limitations](docs/known-limitations.md).

`bundle verify` verifies no signature, so its verdict is `VERIFIED_LIMITED`
(not authenticated) and it exits `1`; pass `--allow-unauthenticated` to accept
that explicitly. A manifest that lists zero artifacts is `NO_EVIDENCE` (exit
`2`). Signature checks need the `crypto` extra; without it, a command asked to
check a signature exits `3` with `NOT_VERIFIED` rather than skipping the check.
See [docs/api.md](docs/api.md#verdicts) for every verdict and exit code.

### Getting the verified files out

Extract a bundle with the verifier itself:

```bash
specora-verify bundle verify bundle.zip --allow-unauthenticated --extract-to bundle-files
```

When the run passes in full (exit 0), this creates the folder
`bundle-files` and writes into it exactly the bytes that were checked:
regular files and folders only, under the names that were checked, with
modes 0644 and 0755 less your umask. On any other exit code, `--ci`
included, nothing is written; a bundle carries no signature, so exit 0 needs
`--allow-unauthenticated`. The folder must not exist yet; there is no way
to extract into an existing folder. The path is used as you typed it: the
folder that holds the new one must exist, and is found as `mkdir` would
find it, symbolic links included (`lnk/../out` is created where
`mkdir lnk/../out` would create it).
Extraction is not available on Windows: there `--extract-to` is a usage
error (exit 3), reported before any work, and nothing is created.
The new folder stays private (mode 0700) until every file is written and
checked again, and only then gets its final modes. If the run fails or is
stopped with Ctrl-C, SIGTERM or SIGHUP, it removes what it created. Once
every file is checked the files stay, even if the result then cannot be
printed (for example because stdout is a closed pipe).
Another program running as the same user and changing files in the target during the run is outside what this protects against. This is the extraction the verdict speaks for.

Other unzip tools do not always read an archive the way the verifier does, so
`bundle verify` also accepts only a strict subset of the ZIP format (listed in
[docs/migration-2.0.md](docs/migration-2.0.md)) and refuses any other archive
with a reason. The test suite checks that the archives it accepts in its
corpus unpack to the same files with Python `zipfile`, Info-ZIP `unzip`,
`bsdtar` and macOS `ditto` and `tar`. That check is a second line of defence,
not the guarantee: other tools and other versions are not checked.

### Building an archive that `bundle verify` accepts

Run these from inside the bundle folder (the one holding `manifest.json`):

```bash
# Any file names, including non-ASCII ones, on macOS or Linux: Python
python3 -c "import shutil; shutil.make_archive('../bundle', 'zip', '.')"

# ASCII file names only
zip -r -X ../bundle.zip .
bsdtar --format zip -cf ../bundle.zip manifest.json ledger   # list the files, not "."
ditto -c -k --norsrc . ../bundle.zip
jar cfM ../bundle.zip .
```

A file name that is not plain ASCII must meet three conditions:
- it is in Unicode NFC;
- the archive's UTF-8 flag is set for it;
- the archive records that it was written on Unix, macOS or NTFS, not DOS.

Python's `zipfile` and `shutil.make_archive` meet all three on macOS and
Linux. Other tools fall short:
- On Windows, Python records DOS, so `unzip` would convert such a name from a
  DOS code page and write a different one.
- `jar` always records DOS, so use it for ASCII names only.
- On macOS, `zip`, `ditto` and `bsdtar` store non-ASCII names without the
  flag.

`bundle verify` refuses those archives and says why. Use Python on macOS or
Linux for them, or rename the files to ASCII.

Plain `jar cf` (without `M`) adds `META-INF/MANIFEST.MF`, which the bundle
manifest would also have to list; use `jar cfM`.

Other ways an archive is refused:
- `bsdtar ... .` stores every name as `./name`.
- `ditto -c -k` without `--norsrc` adds `._name` entries for files that have
  extended attributes.
- Names longer than 512 bytes, deeper than 32 folders, or with a part longer
  than 255 bytes.
- Archives with no entries or with more than 100,000 entries.
- Name parts that end in `;` and digits (`notes.txt;1`), start with `..`,
  look like Windows short names (`PROGRA~1`), or are NTFS metadata names
  (`$MFT`).
- Invisible characters in names, including the joiner inside emoji
  sequences.
- Encryption, archive comments, symbolic links and compression methods other
  than stored and deflated are not accepted.

The full list of rules is in
[docs/migration-2.0.md](docs/migration-2.0.md).

This tool ships no pinned trust anchor. When a result relies on a public key
you supply, it says so: the output names the key's SHA-256 fingerprint and
states that it was supplied by the caller and not checked against a pinned
anchor (JSON output carries a `key_source` object). To pin the key you expect,
pass `--expect-fingerprint <sha256>`; the command fails if the supplied key has
a different fingerprint. The witness commands take their keys from a
`--registry` file; pin that file with `--expect-registry-sha256 <sha256>`.

## Out-of-band verification for existing AI providers

You don't have to be a Specora customer to use this tool. `specora-verify` ships with readers for provider audit logs. A reader turns decision records, in the form its guide describes, into a bundle you can sign and check. It counts the records of an ordinary log and says why they are not in the bundle.

```bash
# Anthropic signed decision records -> canonical bundle JSON
# (Activity Feed entries of the Compliance API are only counted)
specora-verify read anthropic \
    --input compliance.jsonl \
    --key-id spk-abcd1234 \
    --out bundle.json

# Read, sign with your own Ed25519 key, and write a bundle directory
specora-verify run --provider anthropic \
    --input compliance.jsonl \
    --key-id spk-abcd1234 \
    --private-key signing-key.pem \
    --out bundle-dir

# Verify the signed bundle
specora-verify verify \
    --artifact bundle-dir/payload.json \
    --signature bundle-dir/payload.sig \
    --public-key bundle-dir/signing-key.pub
```

`read` writes the canonical bundle as a single JSON file. It is not signed and
it is not a ZIP, so `bundle verify` does not apply to it. `run` signs the same
bundle with the private key you give it and writes `payload.json`,
`payload.sig`, `signing-key.pub` and `metadata.json`; `verify` then checks the
signature. That key is yours, so a pass shows that the bundle has not changed
since you signed it. It does not show that the provider produced the export.
Without `--revocation-list`, `verify` reports `WARN` and exits `1`.

Every reader is marked **`[preview]`**: it has been tested with synthetic
records, not with an export taken from the provider. `read` prints that when it
runs.

- Anthropic Compliance API: [docs](docs/readers/anthropic.md), [module](specora_verify/readers/anthropic.py)
- AWS CloudTrail, Amazon Bedrock events: [docs](docs/readers/cloudtrail.md), [module](specora_verify/readers/cloudtrail.py)
- Azure Confidential Ledger, entries with receipts: [docs](docs/readers/azure_cl.md), [module](specora_verify/readers/azure_cl.py)
- OpenAI audit logs: [docs](docs/readers/openai-compliance.md), [module](specora_verify/readers/openai_compliance.py)
- LangSmith runs: [docs](docs/readers/langsmith.md), [module](specora_verify/readers/langsmith.py)

A bundle record states a model, a decision and a context hash.
In the form Anthropic, AWS, OpenAI and LangSmith document, a record lacks at
least one of these, most often the decision. Such a record is read and counted,
and it does not become a bundle record. The reader names the fields that are not
in it.
[What a reader does not map](docs/readers/README.md#what-a-reader-does-not-map)
lists the reasons.

A reader is one Python module and one schema-mapping document. Contributions for additional providers are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Trust model

`specora-verify` proves cryptographic validity. It does **not** prove institutional authority. Specifically:

**What a `PASS` means:**

1. The evidence bundle was signed by the holder of the private key corresponding to the public key you provided
2. The canonical JSON hash of the bundle matches what the signature covers
3. No bytes have been altered since signing
4. If a revocation list is provided, the signing key is not on it at the time of verification

**What a `PASS` does not mean:**

1. The public key actually belongs to the party you think it does — you must obtain the key through a trusted channel
2. The AI system actually did what the bundle claims — the verifier verifies the evidence chain, not the underlying operation
3. The evidence is fresh — `specora-verify` does not check timestamps against wall-clock time
4. Nothing has been revoked on the signer's side after you fetched their public key

For production deployments, pair `specora-verify` with a key-transparency log or a published root key ceremony. See [docs/trust-model.md](docs/trust-model.md) for the full discussion.

## Reproducing the golden vectors

Every hash and signature this tool emits is deterministic. You can verify them in a language of your choice by implementing [Wire Spec v1.0](docs/wire-spec-v1.0.md) directly. The spec is short, the cryptography is Ed25519 (RFC 8032), and the canonical JSON rules are written out explicitly.

```bash
# The vectors directory
ls specora_verify/vectors/manifest/
ls specora_verify/vectors/signature/
ls specora_verify/vectors/anchor/

# Cross-check a single vector by hand (canonicalize prints a trailing newline,
# which is not part of the canonical bytes). On macOS use `shasum -a 256`.
specora-verify canonicalize specora_verify/vectors/manifest/proof-manifest-1.0.0.json \
    | tr -d '\n' | sha256sum
cat specora_verify/vectors/manifest/proof-manifest-1.0.0.sha256.txt
```

If your independent implementation disagrees with `specora-verify`, we want to know. Open an issue and include your implementation — either `specora-verify` has a bug, or the spec is ambiguous. Both are worth fixing.

## Integrations

The [Evidence Source API](docs/openapi/evidence-source-v1.yaml) (OpenAPI 3.1) describes how a GRC platform could read Specora evidence bundles as compliance evidence. Specora does not serve this API yet, so no GRC platform can connect to it today.

- **OpenAPI spec:** [docs/openapi/evidence-source-v1.yaml](docs/openapi/evidence-source-v1.yaml)
- **Example payloads:** [docs/openapi/examples/](docs/openapi/examples/)
- **GRC integration guide (for platform vendors):** [docs/integrations/grc-integration-guide.md](docs/integrations/grc-integration-guide.md)

## Documentation

- **Wire Spec v1.0 (canonical):** [docs/wire-spec-v1.0.md](docs/wire-spec-v1.0.md) — normative contract, also rendered at [spec.specora.ai/v1.0](https://spec.specora.ai/v1.0). The in-repo document is the authoritative source; the hosted page mirrors it.
- **Versioning policy:** [docs/versioning-policy.md](docs/versioning-policy.md)
- **Quickstart tutorial:** [docs/quickstart.md](docs/quickstart.md)
- **Trust model:** [docs/trust-model.md](docs/trust-model.md)
- **Golden vectors guide:** [docs/vectors.md](docs/vectors.md)
- **Verifying a regulatory compliance export:** [docs/regulatory-export-attestation.md](docs/regulatory-export-attestation.md)
- **Checking an evidence package (reviewer guide):** [docs/evidence-package-review.md](docs/evidence-package-review.md)
- **Evidence package format, version 1:** [docs/evidence-package-v1.md](docs/evidence-package-v1.md)
- **Reader reference:** [docs/readers/](docs/readers/)
- **Known limitations:** [docs/known-limitations.md](docs/known-limitations.md)
- **Evidence Source API (not served yet):** [docs/openapi/evidence-source-v1.yaml](docs/openapi/evidence-source-v1.yaml)
- **Installation guide:** [docs/installation.md](docs/installation.md)
- **API reference (for library users):** [docs/api.md](docs/api.md)

## Contributing

We welcome contributions. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Bug reports, reader implementations for new providers, documentation improvements, and spec clarifications are all in scope.

## Security

Found a vulnerability? Do not open a public issue. See [SECURITY.md](SECURITY.md) for private disclosure channels.

## Governance

This project is currently stewarded by Specora, Inc. A move to a neutral foundation (CNCF, LF or OpenSSF) is planned; no foundation has been chosen and no date is set. See [GOVERNANCE.md](GOVERNANCE.md) for the full structure, maintainer roster, and future-state plan.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

---

*Why is it called `specora-verify` and not something cooler?*
Because the verifier's job is to verify. Naming it anything else would suggest it does more than that — and it doesn't. The independent verifier is the entire point.
