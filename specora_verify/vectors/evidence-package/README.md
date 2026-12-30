# Evidence package vectors

Synthetic packages for `specora-verify package verify`, format version 1. The organization, agent, provider, model, requests and ledger entries are made up. No package here describes real activity.

**The keys are test keys.** The seeds they come from are published in `tools/build_evidence_package_vectors.py`, so anyone can sign with them. Never trust them, and never pin them for a real package.

| Path | Contents |
|---|---|
| `valid/normal.zip` | Three sealed requests and one self-reported execution. |
| `valid/two-gaps.zip` | Seven requests with every outcome: three sealed, one denied, one provider error, and two gaps (one `seal_failed`, one `abandoned`). One attempt number in the window belongs to another agent. Two self-reported executions. It corrects an earlier package. |
| `valid/zero.zip` | A signed statement that no request was received. |
| `valid/policy-check.zip` | Three sealed requests: one without the check `governance_policy_record`, one where it has the result `error`, and one where it has `violation_recorded` with `event_write` set to `not_confirmed`. Its `limitations.json` has the item that explains them. |
| `tampered/*.zip` | Ten packages that must fail. Each is `two-gaps.zip` with one change; `expected.json` says which, and the step and code of the failure. |
| `keys/test-signing-key.pub.pem` | The public key that signed every package here. Key id `evidence-package-vector-test-key`. |
| `keys/wrong-key.pub.pem` | A second key that signed nothing, for the wrong-key case. Key id `evidence-package-vector-wrong-key`. |
| `odd-packages/` | Packages and keys for the rules on archives, keys and signatures: good packages in an unusual form, and others that must be refused. They have their own `expected.json`; see [their README](odd-packages/README.md). |
| `expected.json` | Expected counts for the valid packages, expected failures for the others, and both key fingerprints. |

The two `resigned-*` packages carry a valid signature from the test key over a false statement. They fail because the counts or the attempt numbering do not match the records, which a check of the signature alone would miss.

```bash
specora-verify package verify valid/two-gaps.zip \
    --public-key keys/test-signing-key.pub.pem \
    --key-id evidence-package-vector-test-key \
    --expect-fingerprint 6f45ecf9b081d7b03623274f650e763a756dc48684596d210dfa3ca1887292e6
```

This prints `VERIFIED` (exit 0). Without `--expect-fingerprint` it prints `VERIFIED_LIMITED` with `key_not_pinned` (exit 1).

The packages in `valid/` and `tampered/` are built by `tools/build_evidence_package_vectors.py`, which does not use the checker's code. Run it with `--check` to confirm that the committed files are the ones it builds. The format is in `docs/evidence-package-v1.md`.
