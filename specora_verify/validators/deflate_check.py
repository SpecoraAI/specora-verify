"""Walk a raw deflate stream (RFC 1951) and refuse what any common inflater refuses.

``zlib`` decompresses the bytes the verifier hashes. This module is a second,
independent reading of the same stream: it decodes every block header and
every symbol, counts the output length without producing the output, and
refuses a stream that zlib accepts but another inflater may not. In
particular it refuses:

- a dynamic block that declares length codes (more than 257 literal/length
  codes) but no distance codes, which Info-ZIP ``unzip`` treats as invalid;
- incomplete or over-subscribed code sets, except the single one-bit code
  RFC 1951 allows for literal/length and distance codes;
- a code-length repeat with no previous length, a repeat past the declared
  code count, or a block with no end-of-block code;
- reserved block types, literal/length symbols 286 and 287, distance symbols
  30 and 31, and distances further back than the output so far;
- stored blocks whose length and its complement disagree, and bytes after
  the final block.

The caller compares the length returned here with what zlib produced.

Decoding work is budgeted per stream. Work is counted in units of about
0.05 to 0.07 microseconds each (measured on the shapes that cost most):
``BLOCK_WORK`` for each block, one per code length a dynamic block header
declares, and, for each code set the stream has not used before, one per
code length plus ``LONG_CODE_WORK`` for each code longer than the first
table level; a code set among the last ``_SEEN_LIMIT`` the stream used
costs ``REPEAT_TABLE_WORK``, so memory stays bounded however many blocks
the stream has. The charge depends only on the stream itself, never
on the process cache of tables already built, so the result never depends
on what the process decoded before. Each stream may use ``ENTRY_FLOOR``
units plus the smaller of ``WORK_PER_BYTE`` units per byte of its declared
size and ``WORK_PER_INPUT_BYTE`` units per byte of the stream itself;
nothing is shared or carried between streams. A stream that needs more is
refused. ``ENTRY_FLOOR`` is more than one dynamic block of any shape needs,
so a short file in a single block of any kind passes. The test suite checks
that zlib output at every level, strategy and memory level stays within the
budget. So the time spent on block and table work is bounded by both the
stream's own length and its declared size, never by how many blocks or
code tables it declares. It is not bounded to what ordinary input costs:
streams built to be slow can take about five times as long per compressed
byte as ordinary text (the README gives measured figures).
"""

from __future__ import annotations

from collections import OrderedDict

_LEN_BASE = (3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99,
             115, 131, 163, 195, 227, 258)  # fmt: skip
_LEN_EXTRA = (0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
              0)  # fmt: skip
_DIST_BASE = (1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025,
              1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577)  # fmt: skip
_DIST_EXTRA = (0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12,
               12, 13, 13)  # fmt: skip
_CL_ORDER = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15)

_CODES, _LITERALS, _DISTANCES = "code length", "literal/length", "distance"


class DeflateRefusedError(Exception):
    """The deflate stream is outside what every common inflater accepts."""


BLOCK_WORK = 12
LONG_CODE_WORK = 6
# A code set this stream already used costs this much again (the header that
# declares it was read and charged separately).
REPEAT_TABLE_WORK = 8
# Work per compressed byte: honest zlib output needs at most 16.9 (Huffman-only
# strategy, memLevel 1, on sparse data), so 20 leaves a margin.
WORK_PER_INPUT_BYTE = 20
WORK_PER_BYTE = 6
# One dynamic block costs at most BLOCK_WORK + 19 + 316 (its header) plus
# 19 + 286 * (1 + LONG_CODE_WORK) + 30 * (1 + LONG_CODE_WORK) (its tables):
# 2,578 units.
ENTRY_FLOOR = 4096


def work_allowed(declared_size: int, compressed_size: int | None = None) -> int:
    """Decoding work one stream may use.

    ``ENTRY_FLOOR`` plus the smaller of ``WORK_PER_BYTE`` per declared output
    byte and ``WORK_PER_INPUT_BYTE`` per compressed byte, so a large declared
    size never buys more work than the stream's own length allows.
    """
    per_output = WORK_PER_BYTE * declared_size
    if compressed_size is None:
        return ENTRY_FLOOR + per_output
    return ENTRY_FLOOR + min(per_output, WORK_PER_INPUT_BYTE * compressed_size)


# Bit reversal of one byte; a code of up to 15 bits is reversed two bytes at a time.
_REV8 = tuple(int(f"{i:08b}"[::-1], 2) for i in range(256))


def _reverse(code: int, length: int) -> int:
    return ((_REV8[code & 0xFF] << 8) | _REV8[code >> 8]) >> (16 - length)


# Decoding tables are two-level. The first level is indexed by the next
# ``_ROOT_BITS`` bits; a longer code is found in a small second-level table
# reached from its first ``_ROOT_BITS`` bits. So a table costs at most a few
# hundred entries to build, whatever the longest code length, and a stream
# cannot make each block cost tens of thousands of entries.
_ROOT_BITS = 9

# Tables already built, by code lengths. A stream that repeats the same code
# set in many blocks reuses one table. Cleared when it grows past the limit.
_CACHE: dict[tuple[bool, tuple[int, ...]], tuple[list[int], int]] = {}
_CACHE_LIMIT = 256
# Code sets a stream remembers for the repeat price: the most recently used
# ones only, so memory does not grow with the number of blocks. A set the
# stream used longer ago is charged in full again, which only ever charges
# more, and the charge still depends only on the stream.
_SEEN_LIMIT = 256
_Key = tuple[bool, tuple[int, ...]]


def _table(
    lengths: list[int] | tuple[int, ...], kind: str, seen: OrderedDict[_Key, None]
) -> tuple[tuple[list[int], int], int]:
    """Decoding table for a code set with the bits its first level uses, and its work.

    The work depends only on the stream: a code set this stream already used
    among its last ``_SEEN_LIMIT`` code sets (recorded in ``seen``) costs
    ``REPEAT_TABLE_WORK``, any other its full cost, whether or not the
    process cache already holds it.

    A first-level entry is ``(symbol << 4) | code_length`` for a code no longer
    than the first level, 0 for a bit pattern no code starts with, or
    ``-((offset << 4) | bits)`` for a second-level table of ``1 << bits``
    entries at ``offset`` in the same list, indexed by the bits that follow.
    """
    key = (kind == _CODES, tuple(lengths))
    built = _CACHE.get(key)
    if built is None:
        built = _build_table(key[1], kind)
        if len(_CACHE) >= _CACHE_LIMIT:
            _CACHE.clear()
        _CACHE[key] = built
    if key in seen:
        seen.move_to_end(key)
        return built, REPEAT_TABLE_WORK
    seen[key] = None
    if len(seen) > _SEEN_LIMIT:
        seen.popitem(last=False)
    root = built[1]
    work = len(lengths) + LONG_CODE_WORK * sum(map(root.__lt__, lengths))
    return built, work


def _build_table(lengths: tuple[int, ...], kind: str) -> tuple[list[int], int]:
    counts = [0] * 16
    for n in lengths:
        counts[n] += 1
    maxbits = max(lengths)
    if maxbits == 0:
        raise DeflateRefusedError(f"has a {kind} code set with no codes")
    left = 1
    for bits in range(1, 16):
        left = (left << 1) - counts[bits]
        if left < 0:
            raise DeflateRefusedError(f"has an over-subscribed {kind} code set")
    if left > 0 and (kind == _CODES or maxbits != 1):
        raise DeflateRefusedError(f"has an incomplete {kind} code set")
    counts[0] = 0  # unused symbols take no code space
    next_code = [0] * 16
    code = 0
    for bits in range(1, 16):
        code = (code + counts[bits - 1]) << 1
        next_code[bits] = code
    root = min(maxbits, _ROOT_BITS)
    size = 1 << root
    table = [0] * size
    longer: dict[int, list[tuple[int, int, int]]] = {}
    for symbol, n in enumerate(lengths):
        if not n:
            continue
        rev = _reverse(next_code[n], n)
        next_code[n] += 1
        if n <= root:
            table[rev :: 1 << n] = [(symbol << 4) | n] * (size >> n)
        else:
            longer.setdefault(rev & (size - 1), []).append((rev >> root, n, symbol))
    for low, codes in longer.items():
        sub = max(n for _, n, _ in codes) - root
        offset = len(table)
        table.extend([0] * (1 << sub))
        for high, n, symbol in codes:
            step = 1 << (n - root)
            table[offset + high : offset + (1 << sub) : step] = [(symbol << 4) | n] * (
                (1 << sub) >> (n - root)
            )
        table[low] = -((offset << 4) | sub)
    return table, root


_FIXED_LIT = _table([8] * 144 + [9] * 112 + [7] * 24 + [8] * 8, "fixed", OrderedDict())[0]
_FIXED_DIST = _table([5] * 32, "fixed", OrderedDict())[0]


class _Bits:
    """Least-significant-bit-first reader that pads with zero bits past the end."""

    __slots__ = ("buf", "count", "data", "pad", "pos")

    def __init__(self, data: bytes | memoryview) -> None:
        self.data = data
        self.pos = 0
        self.buf = 0
        self.count = 0
        self.pad = 0

    def fill(self) -> None:
        chunk = self.data[self.pos : self.pos + 8]
        if chunk:
            self.buf |= int.from_bytes(chunk, "little") << self.count
            self.count += 8 * len(chunk)
            self.pos += len(chunk)
        else:
            self.count += 64
            self.pad += 64
            if self.pad > 256:
                raise DeflateRefusedError("ends before its final block does")

    def take(self, n: int) -> int:
        while self.count < n:
            self.fill()
        value = self.buf & ((1 << n) - 1)
        self.buf >>= n
        self.count -= n
        return value

    def consumed(self) -> int:
        """Bits consumed so far; more than the input holds means it was truncated."""
        return self.pos * 8 + self.pad - self.count

    def align(self) -> int:
        """Skip to the next byte boundary and return the byte offset there."""
        consumed = self.consumed()
        offset = (consumed + 7) // 8
        if offset > len(self.data):
            raise DeflateRefusedError("ends before its final block does")
        self.pos = offset
        self.buf = 0
        self.count = 0
        self.pad = 0
        return offset


def _code_lengths(
    bits: _Bits, seen: OrderedDict[_Key, None]
) -> tuple[tuple[list[int], int], tuple[list[int], int] | None, int]:
    """Read a dynamic block header: its two decoding tables and the work it took."""
    hlit = bits.take(5) + 257
    hdist = bits.take(5) + 1
    hclen = bits.take(4) + 4
    if hlit > 286 or hdist > 30:
        raise DeflateRefusedError("declares more literal/length or distance codes than exist")
    cl = [0] * 19
    for i in range(hclen):
        cl[_CL_ORDER[i]] = bits.take(3)
    (table, maxbits), work = _table(cl, _CODES, seen)
    mask = (1 << maxbits) - 1
    total = hlit + hdist
    work += hclen + total
    lengths: list[int] = []
    while len(lengths) < total:
        while bits.count < 16:
            bits.fill()
        entry = table[bits.buf & mask]
        if not entry:
            raise DeflateRefusedError("has an invalid code length code")
        n = entry & 15
        bits.buf >>= n
        bits.count -= n
        symbol = entry >> 4
        if symbol < 16:
            lengths.append(symbol)
            continue
        if symbol == 16:
            if not lengths:
                raise DeflateRefusedError("repeats a code length before any was given")
            repeat, value = 3 + bits.take(2), lengths[-1]
        elif symbol == 17:
            repeat, value = 3 + bits.take(3), 0
        else:
            repeat, value = 11 + bits.take(7), 0
        if len(lengths) + repeat > total:
            raise DeflateRefusedError("repeats a code length past the declared codes")
        lengths.extend([value] * repeat)
    lit = lengths[:hlit]
    dist = lengths[hlit:]
    if lit[256] == 0:
        raise DeflateRefusedError("has a block with no end-of-block code")
    lit_table, lit_work = _table(lit, _LITERALS, seen)
    work += lit_work
    if not any(dist):
        if hlit > 257:
            raise DeflateRefusedError(
                "has a block that declares length codes but no distance codes, which "
                "some inflaters refuse"
            )
        return lit_table, None, work
    dist_table, dist_work = _table(dist, _DISTANCES, seen)
    return lit_table, dist_table, work + dist_work


def _codes(
    bits: _Bits,
    lit: tuple[list[int], int],
    dist: tuple[list[int], int] | None,
    produced: int,
    limit: int,
) -> int:
    ltab, lbits = lit
    lmask = (1 << lbits) - 1
    dtab, dbits = dist if dist is not None else (None, 0)
    dmask = (1 << dbits) - 1
    len_base, len_extra, dist_base, dist_extra = _LEN_BASE, _LEN_EXTRA, _DIST_BASE, _DIST_EXTRA
    buf, count = bits.buf, bits.count
    try:
        while True:
            if count < 48:
                bits.buf, bits.count = buf, count
                while bits.count < 48:
                    bits.fill()
                buf, count = bits.buf, bits.count
            entry = ltab[buf & lmask]
            if entry < 0:
                entry = -entry
                entry = ltab[(entry >> 4) + ((buf >> lbits) & ((1 << (entry & 15)) - 1))]
            if not entry:
                raise DeflateRefusedError("has an invalid literal/length code")
            n = entry & 15
            buf >>= n
            count -= n
            symbol = entry >> 4
            if symbol < 256:
                produced += 1
                continue
            if symbol == 256:
                break
            symbol -= 257
            if symbol >= 29:
                raise DeflateRefusedError("uses a reserved literal/length symbol")
            extra = len_extra[symbol]
            length = len_base[symbol] + (buf & ((1 << extra) - 1))
            buf >>= extra
            count -= extra
            if dtab is None:
                raise DeflateRefusedError("uses a length code in a block with no distance codes")
            entry = dtab[buf & dmask]
            if entry < 0:
                entry = -entry
                entry = dtab[(entry >> 4) + ((buf >> dbits) & ((1 << (entry & 15)) - 1))]
            if not entry:
                raise DeflateRefusedError("has an invalid distance code")
            n = entry & 15
            buf >>= n
            count -= n
            symbol = entry >> 4
            if symbol >= 30:
                raise DeflateRefusedError("uses a reserved distance symbol")
            extra = dist_extra[symbol]
            distance = dist_base[symbol] + (buf & ((1 << extra) - 1))
            buf >>= extra
            count -= extra
            if distance > produced:
                raise DeflateRefusedError("refers further back than its output so far")
            produced += length
            if produced > limit:
                raise DeflateRefusedError("decompresses to more bytes than its declared size")
    finally:
        bits.buf, bits.count = buf, count
    return produced


def check_deflate(data: bytes | memoryview, limit: int) -> int:
    """Walk ``data`` as one raw deflate stream; return the number of bytes it decodes to.

    ``limit`` is the stream's declared size. Raises DeflateRefusedError for a
    stream outside the accepted forms, for output longer than ``limit``, for
    bytes after the final block, or for a stream that needs more decoding
    work than ``work_allowed(limit, len(data))``.
    """
    return walk(data, limit, work_allowed(limit, len(data)))[0]


def walk(data: bytes | memoryview, limit: int, allowed: int) -> tuple[int, int]:
    """``check_deflate`` with a work limit of ``allowed`` units.

    Returns the decoded length and the work units the walk used.
    """
    remaining = allowed
    seen: OrderedDict[_Key, None] = OrderedDict()
    bits = _Bits(data)
    produced = 0
    final = 0
    while not final:
        remaining -= BLOCK_WORK
        final = bits.take(1)
        kind = bits.take(2)
        if kind == 0:
            offset = bits.align()
            header = bytes(data[offset : offset + 4])
            if len(header) < 4:
                raise DeflateRefusedError("ends inside a stored block header")
            length = int.from_bytes(header[:2], "little")
            if length ^ int.from_bytes(header[2:], "little") != 0xFFFF:
                raise DeflateRefusedError("has a stored block whose length check fails")
            end = offset + 4 + length
            if end > len(data):
                raise DeflateRefusedError("ends inside a stored block")
            bits.pos = end
            produced += length
            if produced > limit:
                raise DeflateRefusedError("decompresses to more bytes than its declared size")
        elif kind == 1:
            produced = _codes(bits, _FIXED_LIT, _FIXED_DIST, produced, limit)
        elif kind == 2:
            lit, dist, work = _code_lengths(bits, seen)
            remaining -= work
            produced = _codes(bits, lit, dist, produced, limit)
        else:
            raise DeflateRefusedError("uses the reserved block type")
        if remaining < 0:
            raise DeflateRefusedError(
                "needs more decoding work for its blocks and code tables than its "
                f"declared size of {limit} bytes allows ({allowed} units)"
            )
        if bits.consumed() > len(data) * 8:
            raise DeflateRefusedError("ends before its final block does")
    if (bits.consumed() + 7) // 8 != len(data):
        raise DeflateRefusedError("has bytes after its final block")
    return produced, allowed - remaining
