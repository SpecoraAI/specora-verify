"""Revocation list entries match a key by its full SHA-256 fingerprint.

The 64-bit derived key id is a display label: two different keys can share
it, so an entry for one must never decide the status of the other.
"""

from __future__ import annotations

import hashlib

from specora_verify.fingerprint import derive_key_id
from specora_verify.revocation import (
    KEY_STATUS_ACTIVE,
    KEY_STATUS_REVOKED,
    KEY_STATUS_UNKNOWN,
    check_key_trust,
    parse_revocation_list,
)

MINE = hashlib.sha256(b"key one").hexdigest()
# Another key whose fingerprint shares the first 16 hex characters.
TWIN = MINE[:16] + hashlib.sha256(b"key two").hexdigest()[16:]


def _list(*entries: tuple[str, str]):
    return parse_revocation_list(
        {
            "version": 1,
            "generated_at": "2026-01-01T00:00:00Z",
            "authority": "example",
            "keys": [
                {"derived_key_id": derive_key_id(fp), "fingerprint_sha256": fp, "status": status}
                for fp, status in entries
            ],
        }
    )


def test_twin_shares_the_key_id():
    assert derive_key_id(MINE) == derive_key_id(TWIN)
    assert MINE != TWIN


def test_an_active_entry_for_another_key_does_not_make_this_key_trusted():
    result = check_key_trust(
        _list((TWIN, KEY_STATUS_ACTIVE)), key_id=derive_key_id(MINE), fingerprint=MINE
    )
    assert result.key_status == KEY_STATUS_UNKNOWN
    result = check_key_trust(
        _list((TWIN, KEY_STATUS_ACTIVE)),
        key_id=derive_key_id(MINE),
        fingerprint=MINE,
        require_trusted_key=True,
    )
    assert result.trusted is False


def test_a_revoked_entry_for_another_key_does_not_revoke_this_key():
    revocations = _list((TWIN, KEY_STATUS_REVOKED), (MINE, KEY_STATUS_ACTIVE))
    result = check_key_trust(revocations, key_id=derive_key_id(MINE), fingerprint=MINE)
    assert result.key_status == KEY_STATUS_ACTIVE
    assert not revocations.conflict_for(derive_key_id(MINE), MINE)


def test_the_entry_for_this_key_still_applies():
    result = check_key_trust(
        _list((MINE, KEY_STATUS_REVOKED)), key_id=derive_key_id(MINE), fingerprint=MINE
    )
    assert result.key_status == KEY_STATUS_REVOKED
    assert result.trusted is False


def test_a_key_id_alone_never_makes_a_key_trusted():
    # Without the fingerprint an active entry cannot be tied to this key.
    result = check_key_trust(
        _list((MINE, KEY_STATUS_ACTIVE)), key_id=derive_key_id(MINE), require_trusted_key=True
    )
    assert result.key_status == KEY_STATUS_UNKNOWN
    assert result.trusted is False
    # A revocation found by key id alone still refuses the key.
    result = check_key_trust(_list((MINE, KEY_STATUS_REVOKED)), key_id=derive_key_id(MINE))
    assert result.trusted is False
