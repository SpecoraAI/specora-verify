# Mirror Verification Test Fixtures

Each JSON file is an external anchor in the wire format (`schema_version` 1).
Its `anchor_hash` is the SHA-256 of its canonical body, so the hash check that
the mirror commands always run passes. The signatures are placeholders: these
fixtures are used only with `--skip-signatures`. Tests that check signatures
build anchors signed with a key generated in the test.

## Fixtures

### valid-github.json
GitHub release anchor, index 42.

### valid-s3.json
The same anchor as `valid-github.json` (sources agree).

### valid-dns.txt
DNS TXT record value with the first 32 characters of the anchor hash.
Format: `v=sa1;i={index};h={hash[:32]};t={unix_timestamp}`

### mismatch-s3.json
A different well-formed anchor with the same index (sources disagree).

### chain/
Three anchors, indexes 1 to 3, each linked to the previous one's `anchor_hash`.

## Test Scenarios

| Scenario | GitHub | S3 | DNS | Quorum | Expected Status |
|----------|--------|-----|-----|--------|-----------------|
| valid-multi-surface | valid-github.json | valid-s3.json | valid-dns.txt | 2 | PASS |
| hash-mismatch | valid-github.json | mismatch-s3.json | - | 2 | FAIL |
| partial-reachable | valid-github.json | valid-s3.json | (missing) | 2 | WARN |
| quorum-failure | valid-github.json | (missing) | (missing) | 2 | ERROR |
| dns-truncation | valid-github.json | (missing) | valid-dns.txt | 2 | PASS |

## Exit Codes

- 0: PASS - Quorum met, all sources agree
- 1: WARN - Quorum met, some sources unreachable
- 2: FAIL - Sources disagree, or an anchor does not hash to its `anchor_hash`
- 3: ERROR - Unable to reach quorum
