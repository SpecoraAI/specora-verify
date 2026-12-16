# Transparency log root (AID-980, demo lane)

Append-only Merkle-tree-backed log of agent-identity issuance, rotation and revocation events (demonstration).

* Format: see [`docs/transparency-log.md`](../docs/transparency-log.md)
* Library: [`specora_verify/transparency.py`](../specora_verify/transparency.py)
* Tests: [`tests/test_transparency.py`](../tests/test_transparency.py)

Per-epoch entries land under `<epoch_id>/entries.ndjson` and `<epoch_id>/root.json`. Demo deployment serves these files as static assets at `demo.specora.ai/transparency-log/`. Production deployment (`transparency.specora.ai`) is post-K14.
