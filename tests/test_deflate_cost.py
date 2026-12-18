"""The second deflate reading costs work in proportion to the archive's size.

A dynamic Huffman block can declare codes up to 15 bits long in a few dozen
bytes. Its decoding table is built in two levels (a first level of at most
512 entries and small second-level tables), and a code set seen before is
not built again. A deflated entry may be at most twice its size plus
``MAX_DEFLATE_OVERHEAD`` bytes long, so an entry that holds no bytes, a
folder entry included, cannot carry a long stream at all. And the decoding
work for each stream is budgeted from that stream's own declared size, never
shared between entries and never cheaper for a table built earlier, so a
large entry cannot carry a stream of costly empty blocks either, while every
zlib setting stays within the budget.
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
from specora_verify.validators.deflate_check import (
    ENTRY_FLOOR,
    WORK_PER_BYTE,
    WORK_PER_INPUT_BYTE,
    check_deflate,
    walk,
    work_allowed,
)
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


def _unbudgeted(data: bytes, limit: int) -> int:
    """Walk with no work limit, to measure the walker itself."""
    return walk(data, limit, 10**15)[0]


def _work(data: bytes, limit: int) -> int:
    """The work units walking ``data`` takes."""
    return walk(data, limit, 10**15)[1]


def _wide_lengths(rnd: random.Random) -> list[int]:
    """A complete literal code with 39 groups of codes 10 to 15 bits long.

    Each group fills one first-level slot, so the table has 39 second-level
    tables; the rest of the code space goes to short codes. Symbols are
    shuffled, so no two blocks share a code set.
    """
    long_codes = [10, 11, 12, 13, 14, 15, 15] * 39
    short, room = [], 512 - 39
    for n in range(1, 10):
        if room & (1 << (9 - n)):
            short.append(n)
    lengths = short + long_codes
    symbols = [s for s in range(286) if s != 256]
    rnd.shuffle(symbols)
    lit = [0] * 286
    for symbol, n in zip([256, *symbols], lengths, strict=False):
        lit[symbol] = n
    return lit


def _wide_stream(content: bytes, size: int) -> bytes:
    """``content`` deflated, followed by empty wide blocks up to ``size`` bytes."""
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    head = c.compress(content) + c.flush(zlib.Z_SYNC_FLUSH)
    w = _Bits()
    w.out += head
    rnd = random.Random(5)
    dist = [j + 1 for j in range(15)] + [15]
    while len(w.out) < size - 400:
        _empty_dynamic_block(w, 0, _wide_lengths(rnd), dist)
    _empty_dynamic_block(w, 1, _wide_lengths(rnd), dist)
    data = w.bytes()
    d = zlib.decompressobj(-15)
    assert d.decompress(data) == content and d.eof and not d.unused_data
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
    assert _unbudgeted(data, 0) == 0
    # The code-length, literal and distance tables, once each.
    assert table_work["tables"] == 3


def test_table_work_is_bounded_per_input_byte(table_work):
    data = _costly_stream(200_000, varying=True)
    assert _unbudgeted(data, 0) == 0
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
        _unbudgeted(stream, limit)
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
    check = deflate_check.check_deflate

    def never(data, limit):
        assert len(data) < 2000, "the long stream was walked"
        return check(data, limit)

    monkeypatch.setattr("specora_verify.validators.zipscan.check_deflate", never)
    errors = _bundle_with_stream(tmp_path, _costly_stream(100_000, varying=False), folder=folder)
    assert any("longer than the limit of twice its size plus 1024 bytes" in e for e in errors), (
        errors
    )


@pytest.mark.parametrize("folder", [False, True], ids=["file", "folder"])
def test_the_size_bound_is_exact(tmp_path, folder, monkeypatch):
    # Only the size bound is under test: lift the work budget.
    monkeypatch.setattr(deflate_check, "ENTRY_FLOOR", 10**9)
    fits = max(n for n in range(1, 900) if len(_empty_fixed_blocks(n)) <= MAX_DEFLATE_OVERHEAD)
    at_limit = _empty_fixed_blocks(fits)
    over = _empty_fixed_blocks(fits + 1)
    assert len(at_limit) <= MAX_DEFLATE_OVERHEAD < len(over)
    assert _bundle_with_stream(tmp_path, at_limit, folder=folder) == []
    errors = _bundle_with_stream(tmp_path, over, folder=folder)
    assert any("longer than the limit of twice its size" in e for e in errors), errors


def test_ordinary_compressors_stay_far_below_the_size_bound():
    rnd = random.Random(3)
    for data in (b"", b"x", rnd.randbytes(100), rnd.randbytes(70_000), b"a" * 100_000):
        for level in (0, 1, 6, 9):
            c = zlib.compressobj(level, zlib.DEFLATED, -15)
            stream = c.compress(data) + c.flush()
            assert len(stream) <= len(data) + 64 + len(data) // 1000, (level, len(data))


# --- the work budget ---------------------------------------------------------


def _wide_bundle(tmp_path: Path, size: int) -> Path:
    """One file of ``size`` zeros whose stream is padded with empty wide blocks."""
    content = bytes(size)
    members = bundle_of({"zeros.bin": content})
    members[1].payload = _wide_stream(content, 2 * size + MAX_DEFLATE_OVERHEAD)
    path = tmp_path / "wide.zip"
    path.write_bytes(build(members))
    return path


def test_a_large_entry_padded_with_costly_blocks_is_refused_early(tmp_path, monkeypatch):
    """The budget stops the walk long before the end of the padded stream.

    This counts dynamic block headers rather than measuring time, so the
    result does not depend on how fast the machine is.
    """
    size = 300_000
    headers = 0
    read_header = deflate_check._code_lengths

    def counting(bits, seen):
        nonlocal headers
        headers += 1
        return read_header(bits, seen)

    result = verify_bundle(_wide_bundle(tmp_path, size), allow_unauthenticated=True)
    assert any("needs more decoding work" in e for e in result.errors), result.errors

    stream = _wide_stream(bytes(size), 2 * size + MAX_DEFLATE_OVERHEAD)
    monkeypatch.setattr(deflate_check, "_code_lengths", counting)
    with pytest.raises(deflate_check.DeflateRefusedError, match="needs more decoding work"):
        check_deflate(stream, size)
    budgeted, headers = headers, 0
    assert _unbudgeted(stream, size) == size
    whole = headers
    # Without the budget every block is read; with it, under a quarter are.
    assert budgeted * 4 < whole, (budgeted, whole)
    # The walk stops once its allowance is spent: the blocks it read cost no
    # more than the allowance plus about one block.
    per_block = _work(stream, size) / whole
    assert budgeted <= work_allowed(size, len(stream)) / per_block + 2, (budgeted, per_block)


def test_the_wide_shape_costs_more_than_the_budget_allows_per_byte():
    stream = _wide_stream(bytes(100_000), 2 * 100_000 + MAX_DEFLATE_OVERHEAD)
    assert _work(stream, 100_000) > 4 * WORK_PER_BYTE * 100_000


def _donor_bundle(tmp_path: Path, wide_size: int, donor_size: int) -> Path:
    """A wide entry, after an entry of ``donor_size`` zeros when that is not 0."""
    files = {"zeros.bin": bytes(wide_size)}
    if donor_size:
        files = {"donor.bin": bytes(donor_size), **files}
    members = bundle_of(files)
    members[-1].payload = _wide_stream(bytes(wide_size), 2 * wide_size + MAX_DEFLATE_OVERHEAD)
    path = tmp_path / f"donor-{donor_size}.zip"
    path.write_bytes(build(members))
    return path


def test_a_compressible_entry_does_not_pay_for_a_costly_one(tmp_path):
    """Each entry has its own budget; an earlier entry's allowance is not carried over."""
    alone = verify_bundle(_donor_bundle(tmp_path, 200_000, 0), allow_unauthenticated=True)
    donor_size = 50_000_000  # 6 * 50 MB of allowance, were it shared
    with_donor = verify_bundle(
        _donor_bundle(tmp_path, 200_000, donor_size), allow_unauthenticated=True
    )
    for result in (alone, with_donor):
        assert any("'zeros.bin'" in e and "needs more decoding work" in e
                   for e in result.errors), result.errors  # fmt: skip


def test_the_verdict_does_not_depend_on_earlier_scans(tmp_path):
    """A cached table costs as much as a new one, so a repeat call gives the same verdict."""
    rnd = random.Random(11)
    lit = _wide_lengths(rnd)
    dist = [j + 1 for j in range(15)] + [15]
    w = _Bits()
    blocks = 0
    while _work_of(w, lit, dist, blocks + 1) <= work_allowed(0):
        blocks += 1
    stream = _repeat_blocks(lit, dist, blocks + 1)
    assert _work(stream, 0) > work_allowed(0)
    deflate_check._CACHE.clear()
    first = _verdict(stream)
    second = _verdict(stream)  # every table is now in the cache
    assert first == second == "refused"
    deflate_check._CACHE.clear()
    fits = _repeat_blocks(lit, dist, blocks)
    assert _verdict(fits) == _verdict(fits) == "accepted"


def _repeat_blocks(lit: list[int], dist: list[int], count: int) -> bytes:
    w = _Bits()
    for i in range(count):
        _empty_dynamic_block(w, 1 if i == count - 1 else 0, lit, dist)
    return w.bytes()


def _work_of(w: _Bits, lit: list[int], dist: list[int], count: int) -> int:
    return _work(_repeat_blocks(lit, dist, count), 0)


def _verdict(stream: bytes) -> str:
    try:
        check_deflate(stream, 0)
    except deflate_check.DeflateRefusedError:
        return "refused"
    return "accepted"


def test_one_dynamic_block_of_any_shape_fits_the_floor():
    rnd = random.Random(2)
    for _ in range(20):
        stream = _repeat_blocks(_wide_lengths(rnd), [j + 1 for j in range(15)] + [15], 1)
        assert _work(stream, 0) <= ENTRY_FLOOR
        assert check_deflate(stream, 0) == 0


def test_every_zlib_setting_stays_within_the_budget():
    """Both limits hold with a margin: per declared byte and per compressed byte."""
    rnd = random.Random(3)
    sparse = random.Random(7)
    datas = [
        b"".join(b'{"id":%d,"v":%f,"name":"user%d"}\n' % (i, rnd.random(), i * 31 % 977)
                 for i in range(4000)),
        b" ".join(b"%d" % (i * 7919 % 100_003) for i in range(40_000)),
        rnd.randbytes(150_000),
        bytes(150_000),
        bytes(sparse.randrange(256) if sparse.random() < 0.02 else 0 for _ in range(150_000)),
    ]  # fmt: skip
    per_output = per_input = 0.0
    for data in datas:
        for level in (1, 6, 9):
            for strategy in range(5):
                for mem_level in (1, 8):
                    for wbits in (-9, -15):
                        c = zlib.compressobj(level, zlib.DEFLATED, wbits, mem_level, strategy)
                        stream = c.compress(data) + c.flush()
                        used = _work(stream, len(data))
                        per_output = max(per_output, used / len(data))
                        per_input = max(per_input, max(0, used - ENTRY_FLOOR) / len(stream))
                        assert check_deflate(stream, len(data)) == len(data)
    assert per_output < 0.8 * WORK_PER_BYTE, per_output
    assert per_input < 0.9 * WORK_PER_INPUT_BYTE, per_input


def test_a_large_declared_size_does_not_buy_work_beyond_the_stream_length(monkeypatch):
    """Blocks that each declare a new wide code set: the work allowed is set by
    the stream's own length, however large the declared size. The shape needs
    about 13 units per compressed byte, as much as honest zlib output may
    (16.9), so it fits the cap of 20; with a cap below its cost it is refused."""
    rnd = random.Random(5)
    dist = [j + 1 for j in range(15)] + [15]
    count = 400
    w = _Bits()
    for i in range(count):
        _empty_dynamic_block(w, 1 if i == count - 1 else 0, _wide_lengths(rnd), dist)
    stream = w.bytes()
    used = _work(stream, 0)
    assert work_allowed(10**9, len(stream)) == ENTRY_FLOOR + WORK_PER_INPUT_BYTE * len(stream)
    assert used <= work_allowed(10**9, len(stream)) < work_allowed(10**9) // 1000
    monkeypatch.setattr(deflate_check, "WORK_PER_INPUT_BYTE", (used - ENTRY_FLOOR) // len(stream))
    with pytest.raises(deflate_check.DeflateRefusedError):
        check_deflate(stream, 10**9)


@pytest.mark.parametrize("step", [16, 32, 256])
@pytest.mark.parametrize("strategy", [0, 1, 2])
def test_flushed_zlib_output_is_accepted(step, strategy):
    rnd = random.Random(1)
    data = b"".join(b'{"id":%d,"v":%f}\n' % (i, rnd.random()) for i in range(3000))
    c = zlib.compressobj(6, zlib.DEFLATED, -15, 8, strategy)
    stream = b"".join(
        c.compress(data[k : k + step]) + c.flush(zlib.Z_SYNC_FLUSH)
        for k in range(0, len(data), step)
    )
    stream += c.flush()
    assert check_deflate(stream, len(data)) == len(data)


def test_memory_does_not_grow_with_the_number_of_code_sets():
    """A stream of many distinct code sets keeps only the last _SEEN_LIMIT."""
    import tracemalloc

    def peak(blocks: int) -> int:
        rnd = random.Random(5)
        dist = [j + 1 for j in range(15)] + [15]
        w = _Bits()
        for i in range(blocks):
            _empty_dynamic_block(w, 1 if i == blocks - 1 else 0, _wide_lengths(rnd), dist)
        stream = w.bytes()
        deflate_check._CACHE.clear()
        tracemalloc.start()
        try:
            walk(stream, 0, 10**15)
            return tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

    small, large = peak(1000), peak(4000)
    assert large < small * 1.5, (small, large)
