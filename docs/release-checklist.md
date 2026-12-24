# Release Checklist

This is the gate between a private working repo and the public-trust posture
the product promises. The whole thesis of `specora-verify` is that an
independent third party can **obtain and verify the tool without trusting
the producer**. That promise is only real once every public distribution and
out-of-band verification anchor resolves.

> Status as of last edit: **flipped.** `specora-verify 1.0.0` is published on
> PyPI, this repository is public, the Homebrew tap carries the formula, and
> the wire-spec mirror at `spec.specora.ai/v1.0` resolves. The flip landed
> 2026-06-10, ahead of the original 2026-06-14 target. The remaining open
> items below are verification an operator runs against the published
> artifacts (Sigstore signature checks), not pending publish work.

## L0: In-repo correctness (must be green before a release)

These are fully verifiable from the repo with no network and no publish step.

- [ ] `grep -rn --exclude=release-checklist.md RELEASE-DATE-TBD CHANGELOG.md docs/`
      prints nothing: every release date placeholder is replaced with the
      real date. (This file is left out because the line you are reading
      contains the placeholder.)
- [ ] `pytest -q` — full suite green.
- [ ] `python -m specora_verify vectors verify`: every vector passes and the last line is `Verdict: VERIFIED`.
- [ ] `ruff check . && ruff format --check .`
- [ ] `mypy --strict specora_verify`
- [ ] `python tools/qa/run_all.py` — the independent QA harnesses (L2 byte-parity,
      L3 adversarial, L4 schema-rigor) all pass. See [tools/qa/README.md](../tools/qa/README.md).
- [x] **Release-pipeline identity wiring** — `specora_verify/release.py`'s
      Sigstore identity constants (`GITHUB_OWNER`/`GITHUB_REPO`,
      `SIGSTORE_WORKFLOW_PATH`, tag scheme) describe *this* repo and *this*
      repo's release job, so published signed artifacts verify. Guarded by
      `tests/test_release_identity.py` (asserts constants match pyproject's
      Repository URL, the pinned workflow exists, and the tag scheme is
      consistent). Tag scheme is `v{version}`; the release job lives in
      `ci.yml` (gated on `v*` tags), and identity is pinned via the
      `@refs/tags/v{version}` ref.

## L1 — Distribution & verification anchors (the cold-install gate)

Each item is what a stranger needs in order to obtain and independently verify
the tool. **All must be GREEN before a release.** Verify with:

```bash
# every anchor MUST resolve or the gate fails
python tools/qa/check_l1_distribution.py
```

| Anchor | What it unlocks | Status |
|---|---|---|
| **PyPI package** `specora-verify` | `pip install specora-verify` | **Live.** The release job publishes each `v*` tag through trusted publishing. Which versions are live is listed at `pypi.org/project/specora-verify`, not in this file. |
| **GitHub repo public** `SpecoraAI/specora-verify` | source review, signed commits, issues | **Live.** Repository is public (`gh repo view` reports `PUBLIC`). |
| **GitHub release + Sigstore bundles** | signed sdist/wheel + standalone binaries; `cosign verify-blob` / `sigstore verify` before running | Release job uploads artifacts + `.sigstore.json` bundles. Operator verifies per L1 post-publish checklist below. |
| **Homebrew tap** `SpecoraAI/homebrew-tap` | `brew install specora-verify` | **Live.** Tap repository carries the `specora-verify` formula. |
| **Wire-spec mirror** `spec.specora.ai` | the canonical spec URL cited throughout the docs | **Live.** `spec.specora.ai/v1.0` serves the rendered wire spec (mirror of `docs/wire-spec-v1.0.md`). |

### Post-publish verification a third party should be able to do

- [ ] Before you announce the release: the job `check published files` in the
      tag run is green. It downloads the release files and checks all five with
      `python -m specora_verify.release`.
      It shows that this repository's release workflow signed each file at
      this tag. It does not show that the code is free of faults: the tests
      and vectors above are for that.
      If the job is not green, the run opens an issue and assigns the person
      who pushed the tag. Go to
      [When the tag run is not green](#when-the-tag-run-is-not-green).
- [ ] `pip download specora-verify --no-deps` succeeds and the wheel installs.
- [ ] `sigstore verify identity` (or `cosign verify-blob`) succeeds against the
      published `.sigstore.json` bundle for each binary, using the GitHub Actions
      OIDC identity — **before** executing the binary.
- [ ] The installed package's `canonical.py` / `signature.py` / `hash.py`
      match the tagged source (no supply-chain drift).
- [ ] `specora-verify vectors verify`, run from the installed artifact, prints
      `Status: PASS` and ends with `Verdict: VERIFIED`.

### When the tag run is not green

First find out whether a file is bad. Open the job `check published files`:

- **It has no steps.** It was skipped or cancelled, so no file was checked. A
  job before it did not finish, often because no macOS runner was free. This
  says nothing about the files.
- **The log says `Could not check`.** A download or the Sigstore service failed.
  This says nothing about the files either.
- **The log says `Verified:  NO`.** Do not run anything again. The file is
  already public: follow [release-rollback.md](release-rollback.md), and keep
  the cause out of the public issue.
- **The log ends with fewer than `5 files checked`.** A file is missing from the
  GitHub release. Look at the job that builds it.

Unless a file is bad, the next step is **Re-run failed jobs** on the tag run
(`gh run rerun RUN_ID --failed`). It runs the jobs that failed or were cancelled
and every job that depends on them. Jobs that were green do not run again. Do
not run the check job alone: a binary that was never built would still be
missing.

**This button can publish.** Look at the job `release` and its step
`Publish to PyPI` before you press it:

| Job `release` | What is public now | What **Re-run failed jobs** does |
|---|---|---|
| Green | PyPI and the GitHub release | Publishes nothing on PyPI, because `release` does not run again. A binary that was missing is built, signed and added to the GitHub release. Then the files are checked. |
| Skipped, or stopped before `Publish to PyPI` | Nothing on PyPI | **Publishes the release.** Once `test` and `security` are green, `release` uploads to PyPI and creates the GitHub release. Nobody is asked again. Press it only if you want the release out now. |
| Red, with `Publish to PyPI` green | The version on PyPI. The wheel and the source archive may be missing from the GitHub release | Do not press it. The job would build the two files again, and they would differ from the published ones. PyPI refuses a second file of the same name, so the job stops there. Publish the next patch version instead ([release-rollback.md](release-rollback.md), step 3). |
| Red in `Publish to PyPI` itself | Look at `pypi.org/project/specora-verify` | If any file of this version is there, use the row above. If none is there, use the row "Skipped, or stopped before". |

Do not use **Re-run all jobs** once a release is public. PyPI refuses the upload,
but the macOS and Windows jobs would replace their published binaries with new
builds.

Close the issue once `check published files` is green.

## L2 — Claim-accuracy (docs must match availability)

- [x] README "Availability" note reflects the real flip date and is removed or
      updated once anchors are live. (Updated 2026-06-11, after the repository
      became public.)
- [x] No present-tense install/verification claim resolves to a 404 for a
      public reader. (`check_l1_distribution.py` is the objective test;
      endpoint reachability re-verified 2026-06-11.)
- [ ] `pyproject.toml` `Development Status` matches reality at publish time.

---

**Day-one definition of done:** `python tools/qa/check_l1_distribution.py`
exits 0 with every anchor GREEN, and a clean machine can
`pip install specora-verify`, verify its Sigstore signature, and run
`specora-verify vectors verify` to `Verdict: VERIFIED`, without any access this
project's maintainers control.

## L3 — When a release goes bad

Publishing is immutable: PyPI versions and Sigstore signatures cannot be
deleted, only superseded. The procedure for yanking a bad release, rolling
forward with a fix, and — critically for a verifier — notifying anyone who may
have already produced an audit opinion with the bad build is documented in
**[release-rollback.md](release-rollback.md)**. Know it *before* you need it.
