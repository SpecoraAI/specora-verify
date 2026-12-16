"""The second deflate reading costs work in proportion to its input.

A dynamic Huffman block can declare codes up to 15 bits long in a few dozen
bytes. Its decoding table is built in two levels (a first level of at most
512 entries and small second-level tables), and a code set seen before is
not built again, so a stream of such blocks costs about as much per byte to
walk as an ordinary stream. Separately, a deflated entry may be at most twice
its size plus ``MAX_DEFLATE_OVERHEAD`` bytes long, so an entry that holds no
bytes, a folder entry included, cannot carry a long stream at all.
"""

from __future__ import annotations

import random
import time
import zlib
from collections.abc import Iterator
from pathlib import Path

import pytest

from specora_verify.validators import deflate_check
from specora_verify.validators.bundle import verify_bundle
from specora_verify.validators.deflate_check import check_deflate
from specora_verify.validators.zipscan import MAX_DEFLATE_OVERHEAD
from tests.zipbuild import Member, build, bundle_of


class _Bits:
    """Least-significant-bit-first writer."""

    def __init__(self) -> None:
        self.out = bytearray()
        self.acc = 0
        self.n = 0

    def put(self, value: int, n: int) -> None:
        self.acc |= value << self.n
        self.n += n
        while self.n >= 8:
            self.out.append(self.acc & 0xFF)
            self.acc >>= 8
            self.n -= 8

    def code(self, code: int, n: int) -> None:
        """A Huffman code, which is sent most significant bit first."""
        self.put(int(format(code, f"0{n}b")[::-1], 2), n)

    def bytes(self) -> bytes:
        if self.n:
            self.out.append(self.acc & 0xFF)
            self.acc = self.n = 0
        return bytes(self.out)


def _codes(lengths: list[int]) -> dict[int, tuple[int, int]]:
    count = [0] * 16
    for n in lengths:
        if n:
            count[n] += 1
    first, code = [0] * 16, 0
    for bits in range(1, 16):
        code = (code + count[bits - 1]) << 1
        first[bits] = code
    out = {}
    for symbol, n in enumerate(lengths):
        if n:
            out[symbol] = (first[n], n)
            first[n] += 1
    return out


_ORDER = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15)
_CL = [0] * 19
for _i, _s in enumerate([*range(16), 17, 18]):
    _CL[_s] = 4 if _i < 14 else 5
_CL_CODES = _codes(_CL)


def _empty_dynamic_block(w: _Bits, final: int, lit: list[int], dist: list[int]) -> None:
    """A dynamic block whose only symbol is end-of-block, with the given code sets."""
    w.put(final, 1)
    w.put(2, 2)
    w.put(len(lit) - 257, 5)
    w.put(len(dist) - 1, 5)
    w.put(15, 4)
    for symbol in _ORDER:
        w.put(_CL[symbol], 3)
    seq = lit + dist
    i = 0
    while i < len(seq):
        if seq[i] == 0:
            run = 0
            while i + run < len(seq) and seq[i + run] == 0 and run < 138:
                run += 1
            if run >= 11:
                w.code(*_CL_CODES[18])
                w.put(run - 11, 7)
                i += run
                continue
            if run >= 3:
                w.code(*_CL_CODES[17])
                w.put(run - 3, 3)
                i += run
                continue
        w.code(*_CL_CODES[seq[i]])
        i += 1
    w.code(*_codes(lit)[256])


def _code_sets(varying: bool) -> Iterator[tuple[list[int], list[int]]]:
    """Literal codes of lengths 1 to 15 and distance codes of 1 to 15 bits.

    With ``varying``, the long codes go to different symbols in each block,
    so no two blocks share a code set.
    """
    k = 0
    while True:
        symbols = [(k * 7 + j * 13) % 256 for j in range(15)] if varying else list(range(15))
        k += 1
        if len(set(symbols)) < 15:
            continue
        lit = [0] * 257
        for j, symbol in enumerate(symbols):
            lit[symbol] = j + 1
        lit[256] = 15
        yield lit, [j + 1 for j in range(15)] + [15]


def _costly_stream(size: int, varying: bool) -> bytes:
    w = _Bits()
    sets = _code_sets(varying)
    while len(w.out) < size:
        _empty_dynamic_block(w, 0, *next(sets))
    _empty_dynamic_block(w, 1, *next(sets))
    data = w.bytes()
    d = zlib.decompressobj(-15)
    assert d.decompress(data) == b"" and d.eof and not d.unused_data
    return data


def _empty_fixed_blocks(count: int) -> bytes:
    """``count`` empty fixed-code blocks, the last one final: 10 bits each."""
    w = _Bits()
    for i in range(count):
        w.put(1 if i == count - 1 else 0, 1)
        w.put(1, 2)
        w.code(0, 7)
    return w.bytes()


@pytest.fixture
def table_work(monkeypatch):
    """Count the decoding tables built and their total number of entries."""
    deflate_check._CACHE.clear()
    work = {"tables": 0, "entries": 0}
    build_table = deflate_check._build_table

    def counting(lengths, kind):
        table, root = build_table(lengths, kind)
        work["tables"] += 1
        work["entries"] += len(table)
        return table, root

    monkeypatch.setattr(deflate_check, "_build_table", counting)
    yield work
    deflate_check._CACHE.clear()


def test_a_repeated_code_set_is_built_once(table_work):
    data = _costly_stream(200_000, varying=False)
    assert check_deflate(data, 0) == 0
    # The code-length, literal and distance tables, once each.
    assert table_work["tables"] == 3


def test_table_work_is_bounded_per_input_byte(table_work):
    data = _costly_stream(200_000, varying=True)
    assert check_deflate(data, 0) == 0
    # A new literal table for every block; the others are shared.
    assert table_work["tables"] > 3000
    # One-level tables of 1 << 15 entries cost about 1,900 entries per byte
    # of this stream; two-level tables cost under 40.
    assert table_work["entries"] <= 40 * len(data), table_work


def test_codes_longer_than_the_first_level_decode_correctly():
    # Literal codes up to 15 bits long, used for real: every byte value once.
    rnd = random.Random(7)
    data = bytes(range(256)) * 4 + bytes(rnd.randrange(4) for _ in range(200_000))
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    stream = c.compress(data) + c.flush()
    deflate_check._CACHE.clear()
    assert check_deflate(stream, len(data)) == len(data)


def test_walking_a_costly_stream_takes_about_as_long_as_an_ordinary_one():
    costly = _costly_stream(1_000_000, varying=True)
    text = b" ".join(b"%d" % (i * 7919 % 100_003) for i in range(1_200_000))
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    ordinary = c.compress(text) + c.flush()

    def per_byte(stream: bytes, limit: int) -> float:
        deflate_check._CACHE.clear()
        start = time.perf_counter()
        check_deflate(stream, limit)
        return (time.perf_counter() - start) / len(stream)

    ratio = per_byte(costly, 0) / per_byte(ordinary, len(text))
    # One-level tables made this about 30 times slower per byte.
    assert ratio < 10, ratio


# --- the size bound in the archive scan ------------------------------------


def _bundle_with_stream(tmp_path: Path, stream: bytes, *, folder: bool) -> list[str]:
    members = bundle_of({"empty.txt": b""})
    if folder:
        members.append(Member("d/", b"", method=8, payload=stream))
    else:
        members[1].payload = stream
    path = tmp_path / "bundle.zip"
    path.write_bytes(build(members))
    return verify_bundle(path).errors


@pytest.mark.parametrize("folder", [False, True], ids=["file", "folder"])
def test_a_long_stream_for_an_empty_entry_is_refused_before_it_is_walked(
    tmp_path, folder, monkeypatch
):
    walk = deflate_check.check_deflate

    def never(data, limit):
        assert len(data) < 2000, "the long stream was walked"
        return walk(data, limit)

    monkeypatch.setattr("specora_verify.validators.zipscan.check_deflate", never)
    errors = _bundle_with_stream(tmp_path, _costly_stream(100_000, varying=False), folder=folder)
    assert any("longer than twice its size plus 1024 bytes" in e for e in errors), errors


@pytest.mark.parametrize("folder", [False, True], ids=["file", "folder"])
def test_the_size_bound_is_exact(tmp_path, folder):
    fits = max(n for n in range(1, 900) if len(_empty_fixed_blocks(n)) <= MAX_DEFLATE_OVERHEAD)
    at_limit = _empty_fixed_blocks(fits)
    over = _empty_fixed_blocks(fits + 1)
    assert len(at_limit) <= MAX_DEFLATE_OVERHEAD < len(over)
    assert _bundle_with_stream(tmp_path, at_limit, folder=folder) == []
    errors = _bundle_with_stream(tmp_path, over, folder=folder)
    assert any("longer than twice its size" in e for e in errors), errors


def test_ordinary_compressors_stay_far_below_the_size_bound():
    rnd = random.Random(3)
    for data in (b"", b"x", rnd.randbytes(100), rnd.randbytes(70_000), b"a" * 100_000):
        for level in (0, 1, 6, 9):
            c = zlib.compressobj(level, zlib.DEFLATED, -15)
            stream = c.compress(data) + c.flush()
            assert len(stream) <= len(data) + 64 + len(data) // 1000, (level, len(data))
