# Checking a Specora evidence package

Someone has handed you a Specora evidence package and asked you to rely on it. It covers one AI agent, one model provider and one period, and it lists each request Specora's proxy recorded for them: the ones with a sealed record, the ones refused, the ones that failed at the provider, and the gaps. Before you use it you need to know that nobody changed it, and that Specora signed it. You also need to know what it leaves out.

You can check all of this on your own computer, with the package file and Specora's public key. Nothing is sent anywhere, and you do not need a Specora account.

## 1. Get the key from Specora, not from the sender

Specora has not yet published where its production key will be found, so for now you have to ask for it.

Ask Specora directly for three things:

- the public key that signs evidence packages, as a file;
- its key id;
- its fingerprint, a string of 64 characters.

Do not take them from the package, or from the person who gave you the package. Anyone can build a package, sign it with a key of their own, and send you both. If you can, get the fingerprint by a second route, such as a phone call, and compare it.

## 2. Run the check

```bash
pip install "specora-verify[crypto]"

specora-verify package verify package.zip \
    --public-key specora-key.pem \
    --key-id <key id> \
    --expect-fingerprint <fingerprint>
```

The key file can be PEM, base64 or 64 hex characters. For JSON output, put `--format json` right after `specora-verify`.

To see a result before you have a real package, clone this repository and run `./examples/verify-evidence-package.sh`. It checks a made-up package, signed with a test key whose fingerprint is `6f45ecf9b081d7b03623274f650e763a756dc48684596d210dfa3ca1887292e6`. Never use that key for a real package.

## 3. Read the result

The last line gives the verdict.

| Verdict | Exit code | What it means |
|---|---|---|
| `VERIFIED` | 0 | The package is intact, and it was signed with the key whose fingerprint you gave. |
| `VERIFIED_LIMITED` | 1 (2 with `--ci`) | The same checks passed, but you gave no fingerprint, so the tool cannot tell whether you used the right key. |
| `FAILED` | 2 | A check failed. Do not rely on the package. The report gives the step and the reason and shows none of the contents. |
| `ERROR` | 3 | There is no result. For example, a file is missing or the key file cannot be used. |
| `NOT_VERIFIED` | 3 | There is no result. For example, the signature library is not installed. |

After a `FAILED` result, ask the sender for the original file and check that you used the key and key id Specora gave you. Some programs change a ZIP file when they unpack it and pack it again, and the tool may refuse the new archive even if the files inside are the same.

`unsupported_version` means the package uses a format version this tool does not check. That alone does not mean anyone changed it. Ask Specora which tool checks it.

## 4. Read what the package says

When the checks pass, look at these parts of the report:

- **Scope.** Check that the organization, agent name, provider and period are the ones you were asked about. The agent name is whatever the caller declared, and Specora cannot confirm it.
- **Gaps.** A gap is a request that may have reached the provider but has no sealed record. Each one is listed with its reason. Ask the organization about them.
- **Self-reported executions.** The caller reported these. Specora's proxy did not see them, so they are listed apart and not counted as requests.
- **Limitations stated in the package.** Every package lists what it does not cover, including the paths through the proxy that write no request record. Read all of them.
- **Correction.** If the package replaces an earlier one, it names it. A package cannot say that it has been replaced itself, so ask Specora whether a newer one exists.

## What a pass does not show

A pass means the package is intact and was signed with the key you gave. It does not show:

- that every request was captured. The package is Specora's own statement about the requests its proxy recorded, and it is not reconciled against the provider's logs. To test it without relying on Specora, ask the organization for the provider's usage records for the same period and compare them;
- what the missing attempt numbers were. Specora numbers requests across the whole organization, so another agent's requests leave holes in this agent's numbers. The package says how many there are, and that is Specora's statement;
- that the agent made no calls by other routes;
- that any control works, or that any AI output was correct.

The report repeats this list. For the cases that may surprise you, see [known limitations](known-limitations.md#evidence-package-checks).

## Write your own checker

You do not have to trust this tool either. The format is in [evidence-package-v1.md](evidence-package-v1.md), with every step of the check, and the [test packages](../specora_verify/vectors/evidence-package/README.md) show what must pass and what must fail.
