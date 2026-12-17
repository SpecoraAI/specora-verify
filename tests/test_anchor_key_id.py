"""anchor_key_id is an unauthenticated label, compared only with --expect-anchor-key-id.

Neither anchor_hash nor the anchor signature covers anchor_key_id, so the
wire format lets anyone change it. The verifier never presents it as
checked: text and JSON output say it is not authenticated, and a caller who
knows the expected label passes --expect-anchor-key-id, under which any
other value fails. The anchor hash payload is unchanged.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402

from specora_verify.cli import main  # noqa: E402
from specora_verify.validators.external_anchor import (  # noqa: E402
    ANCHOR_KEY_ID_NOTE,
    _build_anchor_payload_for_hash,
    verify_external_anchor,
    verify_external_anchor_chain,
)
from tests.test_fail_closed import GENESIS, _anchor, _write  # noqa: E402
from tests.test_json_sweep import World, _pinned  # noqa: E402


def _run(argv: list[str], capsys) -> tuple[int, str]:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    return int(exc.value.code or 0), capsys.readouterr().out


def test_the_hash_payload_does_not_include_anchor_key_id():
    anchor = _anchor(1, GENESIS, ed25519.Ed25519PrivateKey.generate())
    assert "anchor_key_id" not in _build_anchor_payload_for_hash(anchor)


@pytest.mark.parametrize(
    ("expected", "valid", "matched"),
    [(None, True, False), ("test-key", True, True), ("another-key", False, False)],
    ids=["absent", "match", "mismatch"],
)
def test_the_library_compares_the_label_only_when_asked(expected, valid, matched):
    key = ed25519.Ed25519PrivateKey.generate()
    anchor = _anchor(1, GENESIS, key)
    raw = key.public_key().public_bytes_raw()
    result = verify_external_anchor(anchor, raw, expected_anchor_key_id=expected)
    assert (result.valid, result.anchor_key_id_matched) == (valid, matched)
    assert result.to_dict()["anchor_key_id"] == "test-key"
    assert result.to_dict()["anchor_key_id_authenticated"] is False
    if not valid:
        assert "'test-key' is not the expected 'another-key'" in result.errors[0]


def test_one_relabelled_anchor_fails_the_chain_under_the_pin():
    key = ed25519.Ed25519PrivateKey.generate()
    first = _anchor(1, GENESIS, key)
    second = {**_anchor(2, first["anchor_hash"], key), "anchor_key_id": "other"}
    raw = key.public_key().public_bytes_raw()
    assert verify_external_anchor_chain([first, second], raw).valid
    pinned = verify_external_anchor_chain([first, second], raw, expected_anchor_key_id="test-key")
    assert not pinned.valid


def test_json_output_says_the_label_is_not_authenticated(tmp_path, capsys):
    world = World(tmp_path)
    path = _write(tmp_path / "a.json", _anchor(1, GENESIS, world.key))
    for extra, expected in (([], None), (["--expect-anchor-key-id", "test-key"], "test-key")):
        code, out = _run(
            ["--format", "json", "verify-external-anchor", str(path), *_pinned(world), *extra],
            capsys,
        )
        doc = json.loads(out)
        assert code == 0
        assert doc["anchor_key_id_check"] == {
            "authenticated": False,
            "expected": expected,
            "note": ANCHOR_KEY_ID_NOTE,
        }


@pytest.mark.parametrize("pin", [False, True], ids=["absent", "given"])
def test_text_output_says_the_label_is_not_authenticated(pin, tmp_path, capsys):
    world = World(tmp_path)
    path = _write(tmp_path / "a.json", _anchor(1, GENESIS, world.key))
    extra = ["--expect-anchor-key-id", "test-key"] if pin else []
    code, out = _run(["verify-external-anchor", str(path), *_pinned(world), *extra], capsys)
    assert code == 0
    line = next(x for x in out.splitlines() if x.startswith("Anchor key id:"))
    assert "NOT authenticated" in line
    assert ("'test-key'" in line) == pin


def test_a_mismatch_names_both_values(tmp_path, capsys):
    world = World(tmp_path)
    anchor = {**_anchor(1, GENESIS, world.key), "anchor_key_id": "attacker-key-0001"}
    path = _write(tmp_path / "a.json", anchor)
    code, out = _run(
        ["--format", "json", "verify-external-anchor", str(path), *_pinned(world),
         "--expect-anchor-key-id", "test-key"],
        capsys,
    )  # fmt: skip
    doc = json.loads(out)
    assert (code, doc["verdict"]) == (2, "FAILED")
    assert "'attacker-key-0001' is not the expected 'test-key'" in json.dumps(doc)


def test_the_documents_name_the_one_exception():
    root = Path(__file__).resolve().parent.parent
    for doc in ("CHANGELOG.md", "docs/migration-2.0.md", "docs/api.md"):
        text = (root / doc).read_text()
        assert "--expect-anchor-key-id" in text, doc
        assert "anchor_key_id" in text, doc


@pytest.mark.parametrize(
    "command",
    ["verify-external-anchor", "verify-external-anchor-chain"],
)
def test_output_says_the_chain_head_signature_is_not_checked(command, tmp_path, capsys):
    from specora_verify.validators.external_anchor import CHAIN_HEAD_NOTE

    world = World(tmp_path)
    anchor = _anchor(1, GENESIS, world.key)
    if command == "verify-external-anchor":
        target = _write(tmp_path / "a.json", anchor)
    else:
        folder = tmp_path / "chain"
        folder.mkdir()
        _write(folder / "anchor-1.json", anchor)
        target = folder
    code, out = _run(["--format", "json", command, str(target), *_pinned(world)], capsys)
    assert code == 0, out
    assert json.loads(out)["chain_head_signature_check"] == {
        "checked": False,
        "note": CHAIN_HEAD_NOTE,
    }
    code, out = _run([command, str(target), *_pinned(world)], capsys)
    assert code == 0, out
    line = next(x for x in out.splitlines() if x.startswith("Chain head sig:"))
    assert "NOT checked" in line


def test_anchor_results_say_the_chain_head_signature_is_not_checked(tmp_path):
    key = ed25519.Ed25519PrivateKey.generate()
    result = verify_external_anchor(_anchor(1, GENESIS, key), key.public_key().public_bytes_raw())
    assert result.valid
    assert result.to_dict()["chain_head_signature_checked"] is False
