# Odd packages

Can your checker tell a good evidence package from one that two programs would read differently? These 48 packages
test that. Each one is made from `good-unchanged.zip`, which is `valid/normal.zip` of the folder above: a synthetic
package in format version 1. The organization, agent and requests in it are made up. A script wrote the other files
from it. No private key was used: they keep its signature, a changed form of it, or one that needs no key.

Five of the packages are not files here, because Python's `zipfile` cannot read every file in them, and what is
stored here should be open to a check of its content. In a clone of the repository, `python
tests/make_odd_packages.py FOLDER` writes them. It only changes the bytes that `expected.json` names, so you can
also make them yourself.

**The keys are test keys.** `keys/test-signing-key.pub.pem` signed the good packages. A verifier must
refuse every other key here. Never trust any of them.

`expected.json` has one item for each package:

| Field | Meaning |
|---|---|
| `what` | What is odd about the package, in one sentence. |
| `sha256` | The hash of the package. |
| `made_from`, `changes`, `why_made` | Only for the five: the package they are made from, the bytes to replace (at `offset`, counted in bytes from 0, `old` becomes `new`, both hexadecimal), and why. |
| `public_key`, `key_id` | The key file and the key id to check it with. |
| `result` | `verified`, `failed`, or `key_refused` when the verifier must refuse the key. |
| `step`, `code` | For `failed`: the step that fails and its reason code. |
| `specora_verify_exit_code` | The exit code of the command below. |

```bash
specora-verify package verify good-other-order.zip \
    --public-key keys/test-signing-key.pub.pem \
    --key-id evidence-package-vector-test-key
```

This prints `VERIFIED_LIMITED` (exit 1), because the command does not say which key fingerprint to expect. The
rules are in `docs/evidence-package-v1.md`, sections 2, 5 and 9.
