# Transparency log root

Append-only Merkle-tree-backed log of agent-identity issuance, rotation and revocation events (demonstration).

* Format: see [`docs/transparency-log.md`](../docs/transparency-log.md)
* Library: [`specora_verify/transparency.py`](../specora_verify/transparency.py)
* Tests: [`tests/test_transparency.py`](../tests/test_transparency.py)

Per-epoch entries land under `<epoch_id>/entries.ndjson` and `<epoch_id>/root.json`. The library reads these files from a local path you give it; it fetches nothing.
