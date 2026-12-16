"""bundle verify accepts only a canonical subset of ZIP and refuses the rest.

Every archive outside the subset fails with exit 2 and a reason, with or
without --allow-unauthenticated. Archives written by common tools stay
inside the subset (see test_archive_differential.py for the extractor check).
"""

from __future__ import annotations

import random
import stat
import struct
from pathlib import Path

import pytest

from specora_verify.cli import main
from specora_verify.validators.bundle import verify_bundle
from tests.zipbuild import (
    NOTES,
    ROWS,
    U16,
    U32,
    Member,
    build,
    bundle_of,
    extra,
    honest_members,
)

UNIX = 3


def _verify(tmp_path: Path, raw: bytes):
    path = tmp_path / "bundle.zip"
    path.write_bytes(raw)
    return verify_bundle(path)


def _refused(tmp_path: Path, raw: bytes, reason: str) -> None:
    result = _verify(tmp_path, raw)
    text = " ".join(result.errors)
    assert not result.valid, "archive was accepted"
    assert reason.lower() in text.lower(), text
    path = tmp_path / "bundle.zip"
    with pytest.raises(SystemExit) as exc:
        main(["bundle", "verify", str(path), "--allow-unauthenticated"])
    assert exc.value.code == 2


def _accepted(tmp_path: Path, raw: bytes) -> None:
    result = _verify(tmp_path, raw)
    assert result.valid, result.errors


def _with(index: int, **changes) -> list[Member]:
    members = honest_members()
    for key, value in changes.items():
        setattr(members[index], key, value)
    return members


# --- end records ---------------------------------------------------------


def test_zip64_locator_without_a_saturated_field_is_refused(tmp_path):
    _refused(tmp_path, build(honest_members(), zip64={}), "ZIP64")


def test_zip64_record_that_disagrees_with_the_end_record_is_refused(tmp_path):
    raw = build(honest_members(), zip64={"count": 2}, end={"cd_offset": U32})
    _refused(tmp_path, raw, "ZIP64")


def test_zip64_end_record_and_ordinary_count_must_agree(tmp_path):
    raw = build(honest_members(), zip64={}, end={"count": 0, "count_disk": 0, "cd_offset": U32})
    _refused(tmp_path, raw, "ZIP64")


def test_zip64_extensible_data_is_refused(tmp_path):
    raw = build(honest_members(), zip64={"ext": b"\x00" * 8}, end={"cd_offset": U32})
    _refused(tmp_path, raw, "ZIP64")


def test_saturated_end_record_matching_zip64_record_is_accepted(tmp_path):
    _accepted(tmp_path, build(honest_members(), zip64={}, end={"cd_offset": U32}))


def test_archive_comment_is_refused(tmp_path):
    _refused(tmp_path, build(honest_members(), comment=b"hello"), "comment")


def test_central_file_comment_is_refused(tmp_path):
    _refused(tmp_path, build(_with(2, comment=b"note")), "comment")


def test_end_record_count_saturated_without_zip64_is_refused(tmp_path):
    _refused(tmp_path, build(honest_members(), end={"count": U16}), "end record")


# --- extra fields --------------------------------------------------------


@pytest.mark.parametrize("header_id", [0x7075, 0x6375, 0x6C78, 0x000D, 0x7855, 0x9901, 0x4242])
def test_local_extra_field_outside_the_allowlist_is_refused(tmp_path, header_id):
    raw = build(_with(1, local_extra=extra(header_id, b"\x01" + b"x" * 8)))
    _refused(tmp_path, raw, "extra field")


@pytest.mark.parametrize("header_id", [0x7075, 0x6C78, 0x4242])
def test_central_extra_field_outside_the_allowlist_is_refused(tmp_path, header_id):
    raw = build(_with(1, central_extra=extra(header_id, b"\x01" + b"x" * 8)))
    _refused(tmp_path, raw, "extra field")


def test_malformed_central_extra_field_is_refused(tmp_path):
    _refused(tmp_path, build(_with(1, central_extra=b"\x55\x54\x09")), "extra field")


def test_repeated_extra_field_is_refused(tmp_path):
    ut = extra(0x5455, b"\x01" + b"\x00" * 4)
    _refused(tmp_path, build(_with(1, local_extra=ut + ut)), "extra field")


@pytest.mark.parametrize(
    "field",
    [
        extra(0x5455, b"\x01\x00\x00"),
        extra(0x5455, b"\xf1" + b"\x00" * 4),
        extra(0x7875, b"\x01\x04\x00\x00\x00"),
        extra(0x5855, b"\x00" * 10),
        extra(0xCAFE, b"\x00"),
        extra(0x000A, b"\x00" * 8),
        extra(0x0001, b"\x00" * 16),
    ],
)
def test_allowlisted_extra_field_with_wrong_layout_is_refused(tmp_path, field):
    _refused(tmp_path, build(_with(1, local_extra=field)), "extra field")


def test_allowlisted_extra_fields_written_by_common_tools_are_accepted(tmp_path):
    ut_local = extra(0x5455, b"\x03" + b"\x10\x20\x30\x40" * 2)
    ut_central = extra(0x5455, b"\x03" + b"\x10\x20\x30\x40")
    ux = extra(0x7875, b"\x01\x04\xf5\x01\x00\x00\x04\x14\x00\x00\x00")
    old_unix_local = extra(0x5855, b"\x10\x20\x30\x40" * 2 + b"\xf5\x01\x14\x00")
    old_unix_central = extra(0x5855, b"\x10\x20\x30\x40" * 2)
    ntfs = extra(0x000A, b"\x00" * 4 + struct.pack("<HH", 1, 24) + b"\x00" * 24)
    members = honest_members()
    members[0].local_extra = extra(0xCAFE, b"")
    members[0].central_extra = extra(0xCAFE, b"")
    members[1].local_extra = ut_local + ux + ntfs
    members[1].central_extra = ut_central + ux
    members[2].local_extra = old_unix_local
    members[2].central_extra = old_unix_central
    _accepted(tmp_path, build(members))


def test_zip64_extra_field_without_a_saturated_size_is_refused(tmp_path):
    z64 = extra(0x0001, struct.pack("<QQ", len(ROWS), 0))
    _refused(tmp_path, build(_with(1, local_extra=z64)), "ZIP64")


def test_local_zip64_sizes_matching_the_central_record_are_accepted(tmp_path):
    members = honest_members()
    m = members[1]
    data = m.data()
    m.local_extra = extra(0x0001, struct.pack("<QQ", len(ROWS), len(data)))
    m.local = {"csize": U32, "usize": U32, "version": 45}
    m.version_needed = 45
    _accepted(tmp_path, build(members))


# --- flags, methods, descriptors -----------------------------------------


@pytest.mark.parametrize("bit", [0x0010, 0x0020, 0x0080, 0x1000, 0x4000, 0x8000])
def test_flag_bits_outside_the_subset_are_refused(tmp_path, bit):
    _refused(tmp_path, build(_with(1, flags=bit)), "flag")


@pytest.mark.parametrize("bit", [0x0020, 0x0040, 0x2000])
def test_flag_bits_on_the_manifest_never_end_in_internal_error(tmp_path, bit):
    _refused(tmp_path, build(_with(0, flags=bit)), "")


def test_deflate_level_bits_are_accepted(tmp_path):
    _accepted(tmp_path, build(honest_members(flags=0x0002)))


def test_unsigned_data_descriptor_is_refused(tmp_path):
    _refused(tmp_path, build(_with(1, descriptor="unsigned")), "descriptor")


def test_signed_data_descriptor_on_deflated_entries_is_accepted(tmp_path):
    _accepted(tmp_path, build(honest_members(descriptor="signed")))


def test_data_descriptor_on_a_stored_entry_is_accepted(tmp_path):
    # Python zipfile writing to a stream and bsdtar with store do this; the
    # data must not contain the descriptor signature (see
    # test_archive_names_and_streams.py).
    _accepted(tmp_path, build(_with(1, method=0, descriptor="signed")))


def test_zip64_descriptor_without_a_zip64_local_field_is_refused(tmp_path):
    _refused(tmp_path, build(_with(1, descriptor="signed64")), "descriptor")


def test_different_times_in_the_two_headers_are_refused(tmp_path):
    _refused(tmp_path, build(_with(1, local={"time": 0x6001})), "time")


# --- attributes ----------------------------------------------------------


def test_file_with_directory_mode_is_refused(tmp_path):
    _refused(tmp_path, build(_with(1, mode=stat.S_IFDIR | 0o755)), "regular file")


def test_file_with_the_dos_directory_bit_is_refused(tmp_path):
    _refused(tmp_path, build(_with(1, dos=0x10)), "regular file")


def test_file_with_the_dos_volume_label_bit_is_refused(tmp_path):
    _refused(tmp_path, build(_with(1, dos=0x08)), "regular file")


@pytest.mark.parametrize("mode", [stat.S_IFLNK | 0o777, stat.S_IFIFO | 0o644, 0o104755, 0o102755])
def test_special_or_setid_modes_are_refused(tmp_path, mode):
    result = _verify(tmp_path, build(_with(1, mode=mode)))
    assert not result.valid


@pytest.mark.parametrize("system", [0, 3, 10, 19])
def test_common_host_systems_are_accepted(tmp_path, system):
    _accepted(tmp_path, build(honest_members(system=system)))


def test_uncommon_host_system_is_refused(tmp_path):
    _refused(tmp_path, build(_with(1, system=15)), "host system")


def test_directory_entry_must_be_empty(tmp_path):
    files = {"notes.txt": NOTES}
    members = bundle_of(files)
    members.append(Member("docs/", b"x", method=0))
    _refused(tmp_path, build(members), "directory")


def test_mode_type_zero_is_a_regular_file(tmp_path):
    _accepted(tmp_path, build(honest_members(mode=0o644)))


# --- names ---------------------------------------------------------------


def test_non_ascii_name_without_the_utf8_flag_is_refused(tmp_path):
    files = {"café.txt": NOTES}
    members = bundle_of(files)
    members[1].name = "café.txt".encode()  # bytes: written without the flag
    _refused(tmp_path, build(members), "UTF-8 flag")


def test_nfc_name_with_the_utf8_flag_is_accepted(tmp_path):
    _accepted(tmp_path, build(bundle_of({"café.txt": NOTES})))


def test_nfd_name_is_refused(tmp_path):
    _refused(tmp_path, build(bundle_of({"café.txt": NOTES})), "NFC")


def test_name_component_longer_than_255_bytes_is_refused(tmp_path):
    _refused(tmp_path, build(bundle_of({"a" * 256 + ".txt": NOTES})), "255")


def test_folders_differing_only_in_case_are_refused(tmp_path):
    raw = build(bundle_of({"Dir/a.txt": NOTES, "dir/b.txt": ROWS}))
    _refused(tmp_path, raw, "collide")


@pytest.mark.parametrize(
    "name",
    ["COM¹", "LPT².txt", "com¹", "COM0", "LPT0.log", "CONIN$", "CONOUT$", "CLOCK$"],
)
def test_names_reserved_on_windows_are_refused(tmp_path, name):
    _refused(tmp_path, build(bundle_of({name: NOTES})), "reserved")


@pytest.mark.parametrize(
    "name",
    ["a​b.txt", "a b.txt", "a b.txt", "a­b.txt", " lead.txt", ".txt"],
)
def test_invisible_or_unusual_characters_are_refused(tmp_path, name):
    _refused(tmp_path, build(bundle_of({name: NOTES})), "name")


def test_invalid_utf8_with_the_flag_is_refused(tmp_path):
    members = bundle_of({"notes.txt": NOTES})
    members[1].name = b"no\xfftes.txt"
    members[1].flags = 0x0800
    _refused(tmp_path, build(members), "UTF-8")


# --- robustness ----------------------------------------------------------


def test_no_mutation_of_a_valid_archive_ends_in_an_internal_error(tmp_path, capsys):
    base = build(honest_members(descriptor="signed"))
    rng = random.Random(20261215)
    path = tmp_path / "m.zip"
    for _ in range(400):
        raw = bytearray(base)
        for _ in range(rng.randint(1, 3)):
            pos = rng.randrange(len(raw))
            raw[pos] = rng.randrange(256)
        if rng.random() < 0.2:
            cut = rng.randrange(len(raw))
            raw = raw[:cut]
        path.write_bytes(bytes(raw))
        with pytest.raises(SystemExit) as exc:
            main(["bundle", "verify", str(path), "--allow-unauthenticated"])
        out = capsys.readouterr()
        assert exc.value.code in (0, 2), out.out + out.err
        assert "INTERNAL_ERROR" not in out.out + out.err


def test_directory_entry_with_the_name_of_a_file_is_refused(tmp_path):
    members = honest_members()
    members.append(Member("notes.txt/", b"", method=0))
    _refused(tmp_path, build(members), "file and also a directory")


def test_level_bits_on_a_stored_entry_are_accepted(tmp_path):
    # Info-ZIP zip -9 sets them on entries it stores.
    _accepted(tmp_path, build(honest_members(method=0, flags=0x0002)))


def test_empty_stored_entry_with_a_data_descriptor_is_accepted(tmp_path):
    # libarchive writes empty files this way.
    files = {"notes.txt": NOTES, "empty.txt": b""}
    members = bundle_of(files)
    members[2].method = 0
    members[2].descriptor = "signed"
    _accepted(tmp_path, build(members))


@pytest.mark.parametrize("name", ["._notes.txt", "ledger/._rows.ndjson", "__MACOSX/notes.txt"])
def test_macos_metadata_entries_are_refused(tmp_path, name):
    # ditto -x -k turns these into file metadata; other tools write them as files.
    _refused(tmp_path, build(bundle_of({"notes.txt": NOTES, name: ROWS})), "macOS metadata")
