# Specora Evidence Package Format, version 1

Schema identifier: `specora.evidence-package/v1`.

An evidence package is one file that lets a reviewer check what an AI agent's requests came to in a period,
gaps included. This document defines the file and the check. A reader who has only this document, a package
file and the issuer's public key, obtained separately, can check a package without contacting the issuer. Words
in capitals (MUST, MUST NOT, SHOULD) are requirements on a verifier.

To check a package without writing any code, use `specora-verify package verify`; see
[evidence-package-review.md](evidence-package-review.md). The format is separate from the proof bundles of the
[wire spec](wire-spec-v1.0.md), and `bundle verify` does not read it.

## 1. What a package says

A package is a signed statement by the issuer about one **scope**:

- one organization (`org_id`),
- one agent name (`agent_name`, as the caller declared it),
- one provider (`provider`),
- one period (`period_start` inclusive, `period_end` exclusive, UTC).

The statement is: *these are all the requests the issuer's proxy received for this scope and period; here is
what happened to each; here is what could not be sealed and why.* It covers the proxy paths that write a record
for every request. `limitations.json` names the paths that do not (section 8), and requests on those are outside
the statement. Each request it covers is a **proxy attempt record**. Separately, the package lists executions
that a client reported itself (**self-reported records**). Those were not observed by the issuer, are never
counted as proxy attempts, and live in their own file.

A package does **not** say that the agent made no calls by other routes, that any control is effective, or that
any output was correct. It carries no score, verdict or control identifier. Section 12 lists what a successful
verification proves and what it does not.

## 2. Container

A package is a ZIP archive. The archive container is not covered by any hash: a verifier checks the files it
contains, not the archive bytes. The issuer writes entries uncompressed with fixed timestamps, so the same files
give the same archive bytes, but a verifier MUST NOT rely on that.

ZIP allows structures that different programs read differently, so two readers could see different files in one
archive. A verifier MUST refuse an archive when any of these holds:

- Bytes stand before the first entry, between entries, or after the end record, or the archive holds a file that
  the central directory does not list. The number of entries in the end record differs from the central directory.
- The archive or an entry has a comment.
- The local header of an entry and its record in the central directory differ in name, flags, compression method,
  checksum or size. An entry with a data descriptor MAY have zero for checksum and sizes in its local header; the
  descriptor then has the values of the central directory.
- The checksum or the size of an entry does not fit its data, or bytes follow the end of a deflate stream.
- An entry is encrypted, or uses a compression method other than stored and deflate.
- An entry is marked as something other than a regular file, for example as a symbolic link or a device. Only an
  entry for a directory, whose name ends in a slash, fails as an unknown entry instead.
- An extra field gives an entry a second name.
- An entry name is absolute, holds a backslash, or has a `..` part.

A verifier MUST accept the entries in any order, stored or deflated, with or without data descriptors, and with
a ZIP64 end record to which the end record points with its marker values (65535 or 4294967295). It SHOULD limit
how much it decompresses. It MAY refuse other unusual structures, for example a central directory in another
order than the entries, a data descriptor without its signature, a ZIP64 end record that no marker value points
to, or two names that differ only in upper and lower case. Archives written by the issuer have none of the
structures named here as refused.

The archive MUST contain exactly these five entries, each once, with these exact names (forward slash, no
leading slash, no directory entries):

| Name | Content |
|---|---|
| `manifest.json` | The statement: scope, counts, record hash lists, file hashes. Canonical JSON. |
| `records/proxy_attempts.jsonl` | Proxy attempt records, one per line. |
| `records/self_reported.jsonl` | Self-reported records, one per line. |
| `limitations.json` | Structured limitations. Canonical JSON. |
| `signature.json` | The signed envelope and the signature. Canonical JSON. |

Any other entry, a missing entry, or a duplicate name MUST fail verification. The name `control_trace.json` is
reserved; in version 1 its presence MUST fail verification.

**Failure codes of step 1.** A verifier that reports codes SHOULD use these, so that results can be compared. When
several fit, it SHOULD use the one that stands first. When a name occurs more than once and the archive is also
refused for its structure, either of the first two codes is right.

| Code | Meaning |
|---|---|
| `duplicate_entry` | One name occurs more than once. |
| `archive_refused` | The archive is not a ZIP file, or is refused for its structure by the rules above. |
| `unsupported_version` | `manifest.json` is canonical JSON and names another version of this format (section 13). |
| `reserved_entry` | `control_trace.json` is present. |
| `unknown_entry` | A name that is not in the table of entries, an entry for a directory included. |
| `missing_entry` | A name of the table of entries is missing. |

An archive over a size limit of the verifier gives `archive_refused` or a code of the verifier's own.

## 3. Canonical JSON

Every JSON document and every record line in a package is **canonical JSON**. A verifier MUST check that each
one is canonical by parsing it and serializing it again by these rules; the result MUST equal the original bytes.

Value domain. Only these JSON values occur: strings, integers, `true`, `false`, `null`, arrays, objects. There
are no floating point numbers, no exponents and no fractions anywhere in a package. Integers are in the range
-(2^53 - 1) to 2^53 - 1. Object keys are strings and unique within an object.

Serialization:

1. Objects: members sorted by key in ascending order of Unicode code points (for the ASCII keys used in this
   format, plain byte order). Written as `{`, members separated by `,`, each member `"key":value`, then `}`.
2. Arrays: elements in their given order, written as `[`, elements separated by `,`, then `]`.
3. No whitespace anywhere outside strings. No byte order mark. No trailing newline (record files add their own
   line feed, see section 7).
4. Integers: decimal digits, a leading `-` for negatives, no leading zeros, no `+`, `0` for zero.
5. `true`, `false`, `null` in lower case.
6. Strings: a `"`, the characters, a `"`. Inside, characters are written as follows:
   - `"` as `\"`, `\` as `\\`,
   - U+0008 as `\b`, U+0009 as `\t`, U+000A as `\n`, U+000C as `\f`, U+000D as `\r`,
   - every other character below U+0020, and U+007F, as `\u` followed by four lower case hex digits,
   - every character above U+007F as `\u` with four lower case hex digits of its UTF-16 code unit; characters
     above U+FFFF as two such escapes (a surrogate pair),
   - every other character (U+0020 to U+007E except `"` and `\`) as itself. `/` is not escaped.
7. The output is therefore pure ASCII; its bytes are its UTF-8 encoding.

Example. The object `{"b":1,"a":["é",null,true]}` serializes to the 32 bytes
`{"a":["\u00e9",null,true],"b":1}`.

## 4. Field formats

| Kind | Format |
|---|---|
| Timestamp | `YYYY-MM-DDTHH:MM:SS.ffffffZ`, UTC, always exactly six fraction digits. Example `2026-12-01T09:00:00.000000Z`. Fixed width, so string order equals time order. |
| Seconds timestamp | `YYYY-MM-DDTHH:MM:SSZ`, UTC, no fraction. Used only inside ledger entries and the signature. |
| Identifier | Lower case UUID text, `8-4-4-4-12` hex digits with hyphens. |
| Hash | SHA-256 as 64 lower case hex characters. |
| Signature | Standard base64 (RFC 4648 section 4, with `=` padding) of the 64 signature bytes. |

`SHA256(x)` below means the SHA-256 digest of the byte string `x`, as 64 lower case hex characters.
`C(v)` means the canonical JSON bytes of the value `v`.

## 5. `signature.json`

An object with exactly these keys:

| Key | Value |
|---|---|
| `schema` | `"specora.evidence-package-signature/v1"` |
| `package_id` | Identifier of this package. Every package has a new one, including a correction. |
| `org_id` | Identifier of the organization. Equals `manifest.scope.org_id`. |
| `manifest_sha256` | `SHA256` of the exact bytes of `manifest.json`. |
| `supersedes_package_id` | Identifier of the package this one corrects, or `null`. |
| `supersede_reason` | Non-empty string saying why, when `supersedes_package_id` is set; otherwise `null`. Both set or both `null`. |
| `key_id` | Identifier of the signing key. Equals `manifest.signing.key_id`. |
| `algorithm` | `"ed25519"`. Equals `manifest.signing.algorithm`. |
| `signed_at` | Seconds timestamp of signing. |
| `signature` | The signature, base64. |

**Signature input.** Remove the key `signature` from the object. The signature input is `C` of the remaining
object (nine keys). The signature is Ed25519 (RFC 8032, pure Ed25519, no prehash, no context) over those bytes.
Ed25519 is deterministic: the same input and key always give the same signature.

**Keys.** A package never contains a public key. The verifier obtains the issuer's Ed25519 public key and its
key id through a separate channel it trusts. `key_id` in the package only says which key the issuer used; it
never makes a key trustworthy. A verifier MUST fail when `key_id` does not equal the id of the key it was given.

A verifier MUST refuse a public key that is not the canonical encoding of a point on the curve (RFC 8032 section
5.1.3), and one that is a point of small order (8 times the point is the neutral element). For such a point there
are signatures that anyone can make, so a valid signature would not show who signed. This is a refusal of the key
and not a failed package: nothing was verified. The key of the issuer is never such a key.

**Corrections.** A package is never changed after signing. A correction is a new package with its own
`package_id` whose `supersedes_package_id` names the package it replaces and whose `supersede_reason` says why.
A verifier SHOULD report the predecessor. Whether the predecessor has been superseded cannot be learned from
the predecessor itself; the issuer allows at most one correction per package.

## 6. `manifest.json`

An object with exactly these keys:

| Key | Value |
|---|---|
| `schema` | `"specora.evidence-package/v1"` |
| `scope` | Object, section 6.1. |
| `population` | Object, section 6.2. |
| `counts` | Object, section 6.3. |
| `executions_by_origin` | Object, section 6.4. |
| `balance` | Object, section 6.5. |
| `sequence` | Object, section 6.6. |
| `request_hash_schemes` | Sorted array of the distinct non-null `request_hash_scheme` values among proxy attempt records. |
| `gap_rule` | `{"abandoned_after_seconds": N, "rule": text}`. See section 7.1, outcome `abandoned`. |
| `signing` | `{"key_id": text, "algorithm": "ed25519"}`. |
| `files` | Object, section 6.7. |
| `records` | Object, section 6.8. |
| `control_trace` | `null`. Reserved; any other value MUST fail verification in version 1. |

### 6.1 `scope`

| Key | Value |
|---|---|
| `org_id` | Identifier. |
| `agent_name` | Non-empty string, exactly as the caller declared it. Matching is exact and case-sensitive. |
| `agent_name_source` | `"caller_declared"`. The issuer cannot confirm which agent sent a request. |
| `provider` | Non-empty string. |
| `period_start` | Timestamp, inclusive. |
| `period_end` | Timestamp, exclusive. `period_start` < `period_end`. |
| `period_rule` | `"start_inclusive_end_exclusive_utc"`. |

### 6.2 `population`

| Key | Value |
|---|---|
| `kind` | `"requests_received_by_specora_proxy"`. |
| `statement` | `"requests_received"` when there is at least one proxy attempt record; `"zero_requests_received"` when there are none. A zero package is a signed statement that the proxy received no request for the scope and period on the paths that write attempt records. |
| `proxy_attempt_count` | Number of lines in `records/proxy_attempts.jsonl`. |
| `self_reported_count` | Number of lines in `records/self_reported.jsonl`. |

### 6.3 `counts`

`counts.self_reported` is the number of self-reported records. `counts.proxy_attempts` is an object:

| Key | Value |
|---|---|
| `total` | Number of proxy attempt records. |
| `sealed`, `denied`, `provider_error`, `seal_failed`, `abandoned` | Number of records with that `outcome`. |
| `gaps` | `seal_failed + abandoned`. |
| `denied_by_reason` | Object: for each distinct `outcome_reason` among `denied` records, how many. Keys sorted (canonical JSON does that). Empty object when none. |
| `provider_error_by_reason` | Same, for `provider_error` records. |
| `gaps_by_reason` | Same, for `seal_failed` and `abandoned` records together. |

### 6.4 `executions_by_origin`

Counts of execution records in the scope, by who produced them:

| Key | Meaning | Checkable from the package |
|---|---|---|
| `proxy_observed_with_attempt_record` | Distinct `execution.execution_id` values among proxy attempt records. | Yes |
| `self_reported` | Number of self-reported records. | Yes |
| `proxy_observed_without_attempt_record` | Executions the proxy observed on paths that write no attempt record (see `limitations.json`). Counted, not listed. | No |
| `provider_log` | Executions built from a provider's own log. Counted, not listed. | No |

### 6.5 `balance`

`{"rule": "total == sealed + denied + provider_error + seal_failed + abandoned", "in_flight": 0, "balanced": true}`.
The issuer does not sign while any attempt in scope is still in progress, so `in_flight` is always `0` and
`balanced` always `true` in a valid package.

### 6.6 `sequence`

The issuer numbers attempts per organization, 1, 2, 3 and so on with no gaps, across all agents and providers.
The **window** is the smallest and largest attempt number among all of the organization's attempts in the
period, whatever their agent or provider.

A package lists only the attempts of its own scope, so the numbers of its records can have holes. The holes are
counted in `out_of_scope_rows`. That those attempts belong to other agents or providers, and that the
organization's own numbering has no gap, are statements of the issuer. A verifier can check only that the numbers
in the package increase, lie inside the window, and add up with the count of the others.

| Key | Value |
|---|---|
| `scheme` | `"per_org_gapless_v1"`. |
| `org_window_first`, `org_window_last` | Integers, or both `null` when the organization had no attempt in the period. |
| `org_window_size` | `org_window_last - org_window_first + 1`, or `0`. |
| `in_scope_rows` | Number of proxy attempt records. |
| `out_of_scope_rows` | `org_window_size - in_scope_rows`: attempts in the window that belong to other agents or providers (or whose start time fell just outside the period). Counted, not listed. |
| `org_sequence_complete` | `true`: when the package was built, the organization's attempt numbers had no gap. |

### 6.7 `files`

An object with exactly the keys `limitations.json`, `records/proxy_attempts.jsonl` and
`records/self_reported.jsonl`. Each value is `{"bytes": n, "sha256": h}`: the exact length of that file in bytes
and `SHA256` of its bytes.

### 6.8 `records`

`{"proxy_attempts": [...], "self_reported": [...]}`. Each array has one entry per line of the matching record
file, in file order: `{"position": p, "record_id": id, "sha256": h}` where `p` counts from 1, `id` is the record's
`record_id` and `h` is the **record hash** (section 7).

## 7. Record files

A record file is empty (zero bytes) or a sequence of lines. Each line is the canonical JSON of one record object
followed by a single line feed (byte `0x0A`). There are no empty lines, no carriage returns and nothing after the
last line feed. The **record hash** is `SHA256` of the line's bytes without its line feed.

Every record has `record_kind`, `position` (equal to its 1-based line number) and `record_id`.

### 7.1 Proxy attempt record (`records/proxy_attempts.jsonl`)

Ordered by `seq`, strictly increasing. Keys:

| Key | Value |
|---|---|
| `record_kind` | `"proxy_attempt"` |
| `position` | Line number. |
| `record_id` | Identifier of the attempt. |
| `seq` | The organization's attempt number. |
| `attempted_at` | Timestamp the attempt was recorded, before any check or provider call. Within the period. |
| `path` | Which proxy endpoint received it. |
| `provider`, `model` | As requested. `provider` equals `scope.provider`. |
| `agent_name` | Equals `scope.agent_name`. |
| `actor` | Object: who authenticated (organization, method, key id, actor id, service account) and the agent name as declared, with `agent_name_source`. |
| `decision_id` | Identifier of the issuer's access decision for this request. |
| `request_hash`, `request_hash_scheme` | Hash of the canonical request and the name of the scheme that produced it, or both `null`. A reader who holds the request and the definition of the scheme can recompute it. This document does not define the schemes. |
| `outcome` | One of `sealed`, `denied`, `provider_error`, `seal_failed`, `abandoned`. |
| `outcome_recorded` | `false` only when `outcome` is `abandoned`. |
| `outcome_reason` | Machine-readable reason. `null` only for `sealed`. `"abandoned"` for `abandoned`. |
| `outcome_at` | Timestamp the outcome was recorded, or `null` for `abandoned`. |
| `authorization` | Object: the access checks that ran, in order, with their results, the outcome and a hash of the configuration they read; or `null` for `abandoned`. |
| `execution` | Execution summary (section 7.3) or `null`. Not `null` when `sealed`. |
| `ledger_entry` | Ledger entry (section 7.4) or `null`. Not `null` exactly when `sealed`. |

Outcomes:

- `sealed`: the request was sent to the provider, recorded, and sealed into the issuer's ledger.
  `execution.origin` is `"proxy_observed"`.
- `denied`: an access check refused the request; it was not sent. `outcome_reason` names the check.
- `provider_error`: the request was sent and the provider call failed.
- `seal_failed`: a **gap**. The request may have reached the provider, but no sealed record exists for it.
  `outcome_reason` says why.
- `abandoned`: a **gap**. No outcome had been recorded when the package was built, and the attempt was then
  older than `gap_rule.abandoned_after_seconds`. An outcome can still be recorded later, so a later package for
  the same period can show one. Whether the request reached the provider is unknown.

### 7.2 Self-reported record (`records/self_reported.jsonl`)

Ordered by `execution.created_at`, then by `record_id`, both ascending as strings, strictly increasing. Keys:

| Key | Value |
|---|---|
| `record_kind` | `"self_reported_execution"` |
| `position` | Line number. |
| `record_id` | Equals `execution.execution_id`. |
| `execution` | Execution summary (section 7.3). `origin` is `"self_reported"`, `provider` equals `scope.provider`, `created_at` within the period. |
| `actor` | As in 7.1. `actor.agent_name` equals `scope.agent_name`. |
| `authorization` | Object; for self-reported records it states the issuer authorized nothing. |
| `field_sources` | Object: for each recorded field, whether it was observed, computed or reported by the caller. |
| `ledger_entry` | Ledger entry (section 7.4) or `null`. |

### 7.3 Execution summary

`execution_id` (identifier), `origin` (`proxy_observed`, `self_reported` or `provider_log`), `provider`, `model`,
`input_tokens`, `output_tokens`, `reasoning_tokens` (integers), `success` (boolean), `created_at` (timestamp).

### 7.4 Ledger entry

The issuer's ledger is an append-only, hash-chained list per organization. A ledger entry in a package is a copy
of one ledger row:

| Key | Value |
|---|---|
| `evidence_id` | Identifier of the ledger entry. |
| `org_id` | Equals `scope.org_id`. |
| `ledger_position` | Integer, the entry's position in the organization's ledger. |
| `artifact_type` | `"llm_execution"`. |
| `governance_domain` | String. |
| `source_artifact_id` | Equals the record's `execution.execution_id`. |
| `artifact_reference` | Object with string values; `artifact_reference.artifact_id` equals `source_artifact_id` and `artifact_reference.artifact_sha256` equals `artifact_sha256`. |
| `artifact_sha256` | Hash of the sealed payload. The payload itself is not in the package (see limitations). |
| `previous_evidence_hash` | `chain_hash` of the previous ledger entry, or `null` for the first. |
| `chain_hash` | Hash, see below. |
| `chain_timestamp` | Seconds timestamp of the ledger write. |
| `recorded_at` | Timestamp of the ledger write (same instant, with fraction). |
| `sealed_sha256` | Hash, see below. |

**Chain hash.** `chain_hash` MUST equal `SHA256(C(o))` where `o` is the object

```
{"artifact_sha256": artifact_sha256,
 "artifact_type": artifact_type,
 "governance_domain": governance_domain,
 "ledger_position": ledger_position,
 "previous_evidence_hash": previous_evidence_hash, or the string "GENESIS" when it is null,
 "timestamp_iso": chain_timestamp}
```

**Entry seal.** `sealed_sha256` MUST equal `SHA256(C(s))` where `s` is the object with keys `artifact_reference`,
`artifact_sha256`, `artifact_type`, `chain_hash`, `evidence_id`, `governance_domain`, `ledger_position`,
`org_id`, `previous_evidence_hash`, `recorded_at`, `source_artifact_id`, taking each value from the entry,
except that `recorded_at` takes the value of `chain_timestamp`, and leaving out any key whose value is `null`.

The previous ledger entry is not in the package, so a verifier checks each entry on its own, not the links
between entries.

## 8. `limitations.json`

`{"schema": "specora.evidence-package-limitations/v1", "items": [...]}`. Each item is an object with a `code`
(string), a `text` (one plain sentence) and sometimes fields the limitation depends on. Version 1 codes:

| Code | Extra fields | Meaning |
|---|---|---|
| `population_is_requests_received_by_proxy` | | Only requests the issuer's proxy received. Nothing about other routes. |
| `paths_without_attempt_records` | `paths` | Proxy paths that record no attempt. Their requests are outside the population. |
| `agent_name_caller_declared` | | The agent name is the caller's declaration. |
| `request_hash_scheme` | `scheme`, `keyed` | The request hash scheme in force and whether it is keyed. An unkeyed hash of a short request can be confirmed by guessing. |
| `abandoned_gap_rule` | `abandoned_after_seconds` | The abandoned rule of section 7.1. |
| `sealed_payload_not_included` | | The sealed payload is not in the package; its hash can be compared, not recomputed. |
| `sequence_window_rows_out_of_scope_not_listed` | | Window attempts of other agents or providers are counted, not listed. |
| `self_reported_not_observed` | | Self-reported executions were not observed by the issuer. |
| `executions_without_context_not_matched` | | Older execution records without a declared agent cannot be matched to a scope and are not counted. |
| `no_control_assessment` | | No control mapping, score or verdict. |
| `policy_check_error_did_not_stop_request` | | How to read the check `governance_policy_record` in a record's `authorization`. A record with the outcome `abandoned` carries no checks, so it does not show whether the request was compared with the organization's governance policies. Any other record without the check was not compared with them. The check never stops a request. Result `error`: whether the request met the policies is not known. Result `violation_recorded` with `event_write` set to `not_confirmed`: the violation was found, but the separate policy event may be missing. |

A verifier MUST check that the file is canonical, has this schema and that every item has a string `code`. A
verifier SHOULD show every item to its user.

## 9. Verification procedure

A verifier is given the package and, separately, an Ed25519 public key with its key id. It MUST perform every
step and fail on the first violation. Any parse error is a failure. Passing means every step held.

1. **Files.** Section 2: exactly the five entries.
2. **Signature document.** `signature.json` is canonical JSON with exactly the keys of section 5, `schema` and
   `algorithm` as given there, and `supersedes_package_id` and `supersede_reason` both set or both `null`.
3. **Key.** `signature.key_id` equals the given key id.
4. **Signature.** The base64 decodes to 64 bytes and verifies under the given key over the signature input of
   section 5. A signature whose number S is not below the group order MUST fail (RFC 8032 section 5.1.7). The
   code for a signature that does not verify is `signature_invalid`.
5. **Manifest binding.** `SHA256(bytes of manifest.json)` equals `signature.manifest_sha256`.
6. **Manifest document.** `manifest.json` is canonical JSON with exactly the keys of section 6, `schema` as
   given, `control_trace` is `null`, `signing.key_id` and `signing.algorithm` equal the signature's,
   `scope.org_id` equals `signature.org_id`, and `period_start` < `period_end`.
7. **File hashes.** `manifest.files` has exactly the three keys of section 6.7, and each file's length and
   `SHA256` match.
8. **Record lines.** For each record file: the format of section 7 holds; every line is canonical JSON; the
   number of lines equals the length of the matching `manifest.records` array; for line `i` (from 1) the array
   entry has `position` `i`, its `sha256` equals the record hash of line `i`, its `record_id` equals the
   record's `record_id`, and the record's `position` is `i`.
9. **Proxy attempt records.** Each satisfies section 7.1, including: `record_kind`; `seq` strictly increasing;
   `seq` within `[org_window_first, org_window_last]`; `attempted_at` with `period_start <= attempted_at <
   period_end` (string comparison is correct for the fixed-width format); `agent_name` and `provider` equal the
   scope's; the outcome rules; and for every non-null `ledger_entry` the checks of section 7.4 (chain hash,
   entry seal, `org_id`, `artifact_type`, `source_artifact_id`, `artifact_reference`).
10. **Self-reported records.** Each satisfies section 7.2, including the order, the scope matches and the ledger
    checks of section 7.4 for every non-null `ledger_entry`.
11. **Counts.** Recompute from the records and compare with the manifest: every field of
    `counts.proxy_attempts`; `counts.self_reported`; `population` (both counts and the statement);
    `executions_by_origin.proxy_observed_with_attempt_record` and `.self_reported`;
    `request_hash_schemes`; `balance` (`in_flight` is `0`, `balanced` is `true`, and the rule's equation holds).
12. **Sequence.** `in_scope_rows` equals the number of proxy attempt records; `org_sequence_complete` is
    `true`; if the window is `null` there are no proxy attempt records and `org_window_size` is `0`; otherwise
    `org_window_size = org_window_last - org_window_first + 1 = in_scope_rows + out_of_scope_rows`.
13. **Limitations.** Section 8.

A verifier SHOULD print, on success: the scope, the counts per outcome, the number of self-reported records,
the population statement (and say plainly when it is zero), the gaps with their reasons, the predecessor if
any, and the limitations.

## 10. Hash and signature inputs at a glance

| Value | Input |
|---|---|
| Record hash | Bytes of one record line without its line feed. |
| `manifest.files[name].sha256` | Bytes of that file. |
| `signature.manifest_sha256` | Bytes of `manifest.json`. |
| Signature | `C(signature.json object without "signature")`. |
| `chain_hash` | Section 7.4. |
| `sealed_sha256` | Section 7.4. |

The signature covers the manifest by hash; the manifest covers every other file and every record by hash. So
the signature covers everything except the archive container.

## 11. Examples

The folder [`specora_verify/vectors/evidence-package/`](../specora_verify/vectors/evidence-package/README.md)
holds synthetic packages signed with a **test key that must never be trusted for anything else**: the seed it
comes from is published. Its public key is `keys/test-signing-key.pub.pem`, key id
`evidence-package-vector-test-key`. A second public key, `keys/wrong-key.pub.pem`, signed nothing and exists only
to show the key check failing.

Valid packages (MUST pass):

| File | What it shows |
|---|---|
| `valid/normal.zip` | Three sealed requests and one self-reported execution. |
| `valid/two-gaps.zip` | Three sealed requests, one denial, one provider error, one `seal_failed` gap, one `abandoned` gap, an attempt of another agent in the window, two self-reported executions, and a correction naming a predecessor. |
| `valid/zero.zip` | A signed statement that zero requests were received. |
| `valid/policy-check.zip` | Three sealed requests: one without the check `governance_policy_record`, one with its result `error`, and one with `violation_recorded` and `event_write` set to `not_confirmed`. |

Tampered packages (MUST fail; each is `two-gaps.zip` with one change):

| File | Change |
|---|---|
| `tampered/altered-record.zip` | One digit of a token count in a proxy attempt record changed. |
| `tampered/removed-record.zip` | One proxy attempt record line deleted. |
| `tampered/added-record.zip` | One extra proxy attempt record line appended. |
| `tampered/reordered-records.zip` | Two proxy attempt record lines swapped. |
| `tampered/altered-counts.zip` | `counts.proxy_attempts.denied` changed in the manifest and the manifest hash updated in the envelope, without a valid signature. |
| `tampered/altered-manifest.zip` | One value in the manifest changed; envelope untouched. |
| `tampered/missing-signature.zip` | `signature.json` removed. |
| `tampered/control-trace-present.zip` | An extra `control_trace.json` entry. |
| `tampered/resigned-false-count.zip` | Validly signed with the test key, but the manifest states one gap and the records show two. |
| `tampered/resigned-hidden-gap.zip` | Validly signed with the test key, with the `abandoned` record left out and the counts changed to match, but not the attempt numbering. |

`two-gaps.zip` checked against `wrong-key.pub.pem` with that key's id `evidence-package-vector-wrong-key`, or
against the test key under any other id, MUST fail.

`expected.json` lists, for each valid package, the counts a verifier should report, and for each tampered package
the step at which `specora-verify` stops. Another verifier may stop at a different step, but it must fail.

The folder `odd-packages/` holds packages for the rules of section 2 and for the key and signature rules of
section 5 and step 4. They are made from `valid/normal.zip`. Five of the 48 are not files there, because
Python's `zipfile` cannot read every file in them, and what is stored there should be open to a check of its
content; `tests/make_odd_packages.py` makes them from others of the set. `odd-packages/expected.json` gives for
each one what is odd about it, the public key and key id to use, and the `result` a verifier MUST reach. It
SHOULD also report the same `step` and `code`:

- `verified`: a good package in an unusual form.
- `failed`: the package fails. `step` and `code` say where and why.
- `key_refused`: the verifier refuses the public key.

`sha256` is the hash of the package. Where `made_from` is given, the package is that other one with the bytes in
`changes` replaced: at `offset`, counted in bytes from 0, `old` becomes `new` (both hexadecimal).

`specora_verify_exit_code` is the exit code of `specora-verify package verify` when it is given the package, the key
and the key id and nothing else. It is 1 for a good package, because the tool was not told which key to expect.

## 12. What verification proves

A pass shows: the holder of the given key signed this manifest; every file and record in the package is the one
the manifest names, in that order, with nothing added or removed; the counts in the manifest are the counts of
the records; the records stay inside the scope; and each ledger entry is internally consistent.

A pass does not show: that the issuer's proxy really received no other request for the scope (the package is the
issuer's statement, and it is not reconciled against the provider's logs); that the agent made no calls by other
routes; who the agent really was (the name is declared); that the sealed payloads hash to `artifact_sha256` (the
payloads are not included); that the ledger entries are linked to each other; that any control is effective; or
that any output was correct.

A pass under a key says nothing about whose key it is. That rests on how the verifier's user obtained it
(section 5).

## 13. Versioning

The schema strings name the version. A version 1 verifier MUST fail on any other schema value. Another
version has other schema strings.
