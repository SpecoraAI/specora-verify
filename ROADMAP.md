# Roadmap

This is the public roadmap for `specora-verify`. It is 6-month granularity and covers only the verifier project: the CLI, the wire spec, the readers, the golden vectors, and the trust-bootstrap milestones that belong to the open-source project.

**This roadmap is intentionally scoped to the OSS verifier.** Commercial product plans, revenue targets, customer pipelines, and internal business strategy are not part of this document. If you are looking for those, they belong in a different repository and are not public.

Last updated: 2026-12-17.

## Horizon 1: 2026-H1 (past)

### Shipped

- **v1.0.0 release**: initial Apache 2.0 release (tagged 2026-06-05), followed by v1.1.0 (tagged 2026-06-12). The repository is public.
- **Wire spec v1.0** — `docs/wire-spec-v1.0.md` with 8 JSON Schemas in `docs/schemas/`.
- **Schema conformance tests** — `tests/test_wire_spec_schemas.py` executes every golden vector against every schema.
- **Versioning policy** — `docs/versioning-policy.md` describing the SemVer contract and Frozen Canonicalizer lock-step rule.
- **Trust model** — `docs/trust-model.md` describing what the verifier does and does not assume.
- **Quickstart** — `docs/quickstart.md` with end-to-end verification walkthrough.
- **Reader #1: AWS CloudTrail Lake** — `specora_verify/readers/cloudtrail.py`, `docs/readers/cloudtrail.md`, end-to-end CLI subcommand, integration tests.
- **Reader #2: Anthropic Compliance API** — `specora_verify/readers/anthropic.py`, `docs/readers/anthropic.md`, end-to-end CLI subcommand, integration tests.
- **Governance v2** — expanded [GOVERNANCE.md](GOVERNANCE.md) and [MAINTAINERS.md](MAINTAINERS.md) for CNCF Sandbox application readiness.
- **Installation guide**: [docs/installation.md](docs/installation.md) covers pip, Homebrew, standalone binaries, air-gapped install and install from source.
- **API reference**: [docs/api.md](docs/api.md), the library reference for programmatic use.

### Not yet done

- **`pipx` install instructions**: not yet written, and not yet scheduled.

## Horizon 2: 2026-H2 (current, through 2026-12-31)

### Release 2.0.0 (in preparation)

`specora-verify` 2.0.0 changes exit codes and output across many commands and
tightens what it accepts; see [CHANGELOG.md](CHANGELOG.md) and
[docs/migration-2.0.md](docs/migration-2.0.md). No release date is set.

### Reader suite completion (DONE)

The full reader suite is five providers — all shipped:

| Reader | Status | Target |
|---|---|---|
| AWS CloudTrail Lake | **shipped** | 2026-H1 |
| Anthropic Compliance API | **shipped** | 2026-H1 |
| Azure Confidential Ledger | **shipped** | 2026-H1 |
| OpenAI Compliance Platform | **shipped** | 2026-H1 |
| LangSmith runs | **shipped** | 2026-H1 |

All five readers are shipped as of 2026-04-18. Each is marked `[preview]`: it has been tested with synthetic records, not with an export taken from the provider. [docs/readers/](docs/readers/README.md) lists which forms each one was tested with. Each reader has a library module, a CLI provider, schema-mapping docs under [docs/readers/](docs/readers/), integration tests against synthetic fixtures, and an example script under [examples/](examples/). The step-by-step [quickstart](docs/quickstart.md) walks through the Anthropic reader only.

### Wire spec maintenance

- **v1.0 → v1.0.x** — bug-fix amendments that preserve bundle compatibility. Expected: clarifications to reserved fields, test-vector corrections, schema comments.
- **Wire spec v1.1**: [docs/wire-spec-v1.1.md](docs/wire-spec-v1.1.md) adds the optional agent identity claim; v1.0 remains the only spec ratified for production. Further v1.x scope (candidates: multi-signature attestations, longer-lived anchor witness lists, additional reader normalization rules) is not yet scheduled. No breaking changes in v1.x.
- **RFC process** — RFCs that affect v1.1 land under `docs/rfcs/` per [GOVERNANCE.md §5](GOVERNANCE.md).

### Trust bootstrap (§8 of GOVERNANCE.md)

- **CNCF Sandbox application submission**: not yet submitted, and no new date is set. Pre-submission review by an external OSS advisor.
- **External security audit**: no engagement has been announced, and no dates are set. The engagement target (signed 2026-Q3) has passed, so the first-report target that followed it (2027-Q1) no longer holds. When it happens, the audit is to cover the verifier CLI, wire spec, canonicalization, and release pipeline.

## Horizon 3: later goals (not yet scheduled)

These goals stand, but none of them has a date.

### Public root-signing ceremony

A public, witnessed, reproducible ceremony to generate the Specora signing key used for golden vectors and canonical evidence bundles. Video-recorded, multi-party, hardware-secured, publishable as a transparency artifact. Aligns with the Let's Encrypt / Sigstore pattern. Not yet scheduled.

### Reproducible builds

Every release must be rebuildable byte-for-byte from source by an independent auditor. Not yet scheduled; verification instructions will be published with the pipeline.

### Formal verification walkthrough

Earlier versions of this roadmap said that Lean and TLA+ proofs covered the canonicalization and transparency-chain properties. No machine-checked proof covers canonicalization today (see [wire spec §3.5](docs/wire-spec-v1.0.md#35-formal-proof-status)). Any future formal-verification work will be described here only once its proofs and the link between each model and the code are public.

### CNCF Sandbox acceptance

Not yet scheduled: the application has not been submitted (see Horizon 2), so no review or acceptance date is set.

## Beyond Horizon 3

This part is deliberately sparse because the failure modes cluster in the next 12 months and we do not want to over-promise on post-trust-bootstrap plans. Likely directions:

- **Wire spec v1.1 ratification** (non-breaking): the v1.1 draft (see Horizon 2) is ratified for production once real-world gaps have been collected. Not yet scheduled.
- **Additional readers** contributed by external operators (the reader framework is documented in `docs/readers/README.md` to make this feasible without maintainer intervention on every new reader).
- **CNCF Incubation application** (requires significant external adoption, external maintainers, and demonstrated governance track record — this is not a guaranteed path).
- **v2.0 wire-spec planning** only when there is compelling evidence that the v1.x line cannot accommodate a use case without breaking.

## How this roadmap gets updated

This roadmap is a living document. It is updated:

- After every minor release
- After every maintainer vote that affects scope (see [GOVERNANCE.md §4.2](GOVERNANCE.md))
- After every community call where a new direction is proposed
- At each quarter boundary, whether or not anything has changed

Proposed changes land via pull request. Material changes to horizon or scope require a 2/3 maintainer vote per [GOVERNANCE.md](GOVERNANCE.md).

## What this roadmap will never contain

- Commercial product plans (those are internal to Specora, Inc.)
- Revenue targets, customer names, or sales pipeline
- Competitive positioning against commercial products
- Features that entangle the verifier with a specific vendor's infrastructure
- Features that break offline verification
- Features that add telemetry or "phone-home" behaviour

If a future contributor proposes any of these, the correct response is "that does not belong in this project" — not "we'll think about it."
