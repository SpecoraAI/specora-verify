# Specora transparency log format

**Status:** The format below is what this repository's library and tests implement. No hosted log is published.

An append-only, Merkle-tree-backed log of agent identity issuance, rotation and revocation events. The model is Sigstore Rekor; this is a filesystem-only variant.

---

## 1. Why a transparency log

An identity claim signed by an issuer is only that issuer's word unless there is an append-only record of every identity it issued and revoked. A relying party who pins an issuer public key out of band can confirm, without contacting the issuer, that an identity claim matches an issuance event that was logged before the relying party saw the evidence bundle.

The format identifier `specora-aid-tlog-v1-demo` is part of the format and is kept exactly as written. A later format would use a new identifier.

---

## 2. Wire layout

The log lives under `transparency/<epoch_id>/`. Two files per epoch:

```
transparency/<epoch_id>/
├── entries.ndjson    # newline-delimited JSON, one entry per line, append-only
└── root.json         # Merkle root over entries.ndjson, refreshed on every append
```

### 2.1 entries.ndjson

Each line is a JSON object with this shape:

```jsonc
{
  "format": "specora-aid-tlog-v1-demo",
  "epoch_id": "2026-05-08",
  "seq": 0,
  "event_type": "issued",
  "identity_id": "00000000-0000-0000-0000-000000000001",
  "org_id": "00000000-0000-0000-0000-0000000000aa",
  "public_key_at_event": "...64-char hex Ed25519 pubkey...",
  "timestamp": "2026-05-08T12:00:00Z",
  "leaf_hash": "...sha256 hex over canonical-JSON of the entry minus this field..."
}
```

`seq` is per epoch and starts at 0. The log is append-only at the application layer; [`assert_monotonic_no_gaps`](../specora_verify/transparency.py) walks the file on disk and checks that every `seq` from 0 to N-1 is present.

### 2.2 root.json

```jsonc
{
  "format": "specora-aid-tlog-v1-demo",
  "epoch_id": "2026-05-08",
  "entry_count": 4,
  "merkle_root_hash": "...sha256 hex Merkle root over leaf hashes in seq order..."
}
```

Refreshed atomically on every append (write to `.tmp`, then `os.replace`).

---

## 3. How a relying party uses the log

### 3.1 Get the log

Copy the two files for the epoch from wherever the issuer publishes them. No authentication and no contact with the issuer is needed at validation time.

### 3.2 Verify an inclusion proof

For an evidence bundle that carries an issued identity certificate, the relying party:

1. Walks `entries.ndjson` for the relevant epoch and finds the issuance event whose `identity_id` and `public_key_at_event` match the certificate's subject.
2. Takes the entry's `seq` and uses [`TransparencyLog.inclusion_proof`](../specora_verify/transparency.py) (or the equivalent in any other language) to compute an audit path.
3. Recomputes the Merkle root from the audit path and the entry's `leaf_hash`.
4. Checks that the recomputed root equals `root.json:merkle_root_hash`.

If the recomputed root matches, the entry is included in the epoch's log. [`specora_verify.transparency.verify_inclusion_proof`](../specora_verify/transparency.py) does this end to end.

### 3.3 What a tampered or missing entry looks like

* **Entry missing**: no `entries.ndjson` line has the certificate's `(identity_id, public_key_at_event)`. Treat the certificate as a forgery.
* **Entry changed after it was written**: the `leaf_hash` in the entry no longer matches the SHA-256 of the canonical JSON of the entry minus that field. The inclusion-proof check detects it.
* **Root changed**: the recomputed root does not match `root.json:merkle_root_hash`. The inclusion-proof check detects it.

---

## 4. Operational model

The issuer's log writer publishes each event in the same transaction that records the lifecycle event, so the log entry is written before the lifecycle event commits. The writer is not part of this repository.

---

## 5. Tests

The `tests/test_transparency.py` suite covers:

- Append assigns zero-indexed `seq` per epoch
- Format marker is `specora-aid-tlog-v1-demo`
- `assert_monotonic_no_gaps` passes on a clean log and fails on a synthetic gap
- Stored Merkle root recomputes byte-equal from the on-disk leaf hashes
- Inclusion proofs verify for every entry (including odd-count edges)
- A changed leaf hash breaks the proof verification

The root of an empty epoch is the SHA-256 of an empty input (Sigstore Rekor's empty-tree convention).

---

## 6. What this is not

- **Not a federated log.** It has one writer and no witness gossip.
- **No witness signatures.** Entries are not signed one by one, and this repository does not check any signature over the epoch root.
