# Maintainer checklist

What a maintainer checks before merging a change to `specora-verify`, and
before a release. Every item names the command, test or file that backs it.
If an item cannot be checked for a change, the change waits.

## Every change

1. **CI is green.** `.github/workflows/ci.yml` runs on every push and pull
   request to `main` and `staging`, on Python 3.11, 3.12 and 3.13 on Linux,
   macOS and Windows:
   - `ruff check .` and `ruff format --check .`
   - `mypy --strict specora_verify`
   - `pytest tests/`
   - `python -m specora_verify vectors verify`
2. **Golden vectors still pass, unchanged.** The vectors under
   `specora_verify/vectors/` are the fixed points of the wire spec. A change
   must not edit or remove an existing vector file; new cases are added as
   new files. These must all pass and end with `Verdict: VERIFIED`:
   - `specora-verify vectors verify`
   - `specora-verify anchor vectors verify`
   - `specora-verify receipt vectors verify`
   - `specora-verify certify vectors verify`
   - `specora-verify stp certify vectors verify`

   The test suite checks the same vectors (for example
   `tests/test_vectors.py`, `tests/test_signature_vectors.py`,
   `tests/test_anchor_vectors.py`). `tests/test_vector_files_unchanged.py`
   fails if any vector file changes, or is added or removed, without the
   same change updating its hash in `tests/vector-hashes.sha256`; a diff to
   that list is the signal to look closely. `.github/CODEOWNERS` requests a
   code-owner review for both.
3. **Canonicalization, hashing and signing.** `.github/CODEOWNERS` requests
   a code-owner review for `specora_verify/canonical.py`, `hash.py` and
   `signature.py`. For a diff that touches one of them, or section 3
   (canonicalization) or section 4 (signatures) of a wire spec, the reviewer
   confirms that:
   - every existing golden vector still passes (item 2), so the bytes the
     verifier canonicalizes, hashes and checks are unchanged for every
     existing payload; and
   - any change to those bytes comes with the wire-spec version change that
     [versioning-policy.md](versioning-policy.md) requires, and with new
     vectors for it, in the same pull request. A wire-spec change to section
     3 or 4 likewise comes with the matching verifier change and vectors.
4. **Schemas.** A change under `docs/schemas/` follows section 4 of
   [versioning-policy.md](versioning-policy.md) (the version is part of the
   file name; a published schema file is not edited in a way that changes
   what it accepts). `tests/test_wire_spec_schemas.py` and
   `TestPublishedSchemaParity` in `tests/test_input_rules.py` (the
   verifier's own manifest rules match the published schemas) must pass.
   `tests/test_wire_spec_schemas.py` needs the `jsonschema` package, which
   CI installs (`pip install -e ".[dev,all]"`); without it that file cannot
   be collected, so run it in an environment with the extras.
5. **Changelog and migration guide.** A change users can see (a new or
   changed command, option, verdict, exit code, message they may script
   against, or a newly refused input) has a `CHANGELOG.md` entry. A change
   that breaks something is also in the migration page of its major version,
   for example [migration-3.0.md](migration-3.0.md).
6. **Documented commands still run.** `tests/test_documented_commands.py`
   runs the command sequences shown in `README.md` and `docs/quickstart.md`;
   a change to those commands updates the documents in the same pull request.

## Before a release

Work through [release-checklist.md](release-checklist.md). Its in-repo
section repeats item 1 above and adds the release-date check and the
independent QA harnesses in `tools/qa/` (`python tools/qa/run_all.py`).
Run all five vector commands of item 2 as well.
