"""Strings a function decodes from constant data with a constant key.

A function that keeps a string encrypted in its image and decodes it before use
leaves nothing for a section scan to read. This module finds the code that does
that (a loop, or the unrolled and vectorised form a compiler makes of one) that
loads bytes, transforms them and stores the result, and evaluates it over the
operand model. Nothing is executed and no real memory is touched: the evaluator
reads bytes only through ``memory.read_memory`` and keeps every write in a
dictionary of its own.

The evaluation is concrete and partial. It runs the blocks that dominate the
candidate, forgets what the other blocks on the way may have changed, and then
follows the code from the candidate for as long as every branch condition and
every stored byte is known. Registers the caller set hold an opaque pointer each,
so a decoder that writes through an argument is still evaluated, while one that
reads or counts through an argument stops.

A string is reported when its bytes read as text under the stack-string policy,
each byte comes from one image byte at a matching position, at least half of the
units differ from that source, an xor, add, sub, not, neg or rotate was applied,
and the source did not already spell the same text.

x86-64, i386 and AArch64 are evaluated. An instruction outside the supported set
ends the evaluation.
"""

from __future__ import annotations

from typing import NamedTuple

from blint.lib.absint import _decode_run
from blint.lib.flow_graph import FlowGraph
from blint.lib.memsafe.isa.model import (
    Instruction,
    InstructionKind,
    MemoryAccess,
    MemoryDirection,
    WritebackMode,
)

# The shortest decoded value worth reporting.
MIN_DECODED_LEN = 5
# Iterations of one loop, instructions evaluated per function and per binary.
MAX_LOOP_ITERATIONS = 4096
MAX_STEPS_PER_FUNCTION = 100_000
MAX_STEPS_PER_BINARY = 1_000_000
# Candidate loops or straight-line blocks evaluated in one function.
MAX_CANDIDATES_PER_FUNCTION = 8
# A decoding loop is short, and the code that sets it up is near the entry: a
# larger loop, or one behind a longer chain of dominators, is not evaluated.
MAX_LOOP_BODY_INSTRUCTIONS = 512
MAX_PREFIX_INSTRUCTIONS = 800
# Functions larger than this are not searched.
MAX_FUNCTION_RECORDS = 20_000
MAX_FUNCTION_BLOCKS = 4_000
MAX_WRITTEN_BYTES = 0x10000
# A byte that depends on more image bytes than this is not a one to one
# transformation of any of them.
MAX_SOURCES_PER_BYTE = 8
MAX_STRINGS_PER_FUNCTION = 64
MAX_DECODED_STRINGS = 1024

_ARCHITECTURES = frozenset({"x86_64", "i386", "aarch64"})
_TRANSFORM_OPS = ("xor", "add", "sub", "not", "neg", "rol", "ror", "rotate")
_EMPTY: frozenset = frozenset()
_MANY: frozenset = frozenset({-1})
_PAGE = 64


class _Stop(Exception):
    """The evaluation cannot continue. ``reason`` decides what survives."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _Ptr(NamedTuple):
    region: str
    offset: int


# A byte of a value is ``(value, sources, operations)``. ``value`` is an int,
# None when unknown, or ``(pointer, byte index)`` for a byte of an opaque pointer.
_UNKNOWN = (None, _EMPTY, _EMPTY)
_BYTES = tuple((n, _EMPTY, _EMPTY) for n in range(256))


def _const(value: int, width: int) -> list:
    return [_BYTES[(value >> (8 * i)) & 0xFF] for i in range(width)]


def _pointer(ptr: _Ptr, width: int) -> list:
    return [((ptr, i), _EMPTY, _EMPTY) for i in range(width)]


def _number(cells: list) -> int | None:
    result = 0
    for shift, cell in enumerate(cells):
        if not isinstance(cell[0], int):
            return None
        result |= cell[0] << (8 * shift)
    return result


def _value(cells: list):
    """The int or pointer the cells hold, or None."""
    number = _number(cells)
    if number is not None:
        return number
    first = cells[0][0]
    if type(first) is tuple and first[1] == 0:
        ptr = first[0]
        if all(cell[0] == (ptr, i) for i, cell in enumerate(cells)):
            return ptr
    return None


def _union(left: frozenset, right: frozenset) -> frozenset:
    if not right:
        return left
    if not left:
        return right
    merged = left | right
    return _MANY if -1 in merged or len(merged) > MAX_SOURCES_PER_BYTE else merged


def _tainted(cells: list) -> bool:
    return any(cell[1] for cell in cells)


def _mask(width: int) -> int:
    return (1 << (8 * width)) - 1


def _signed(value: int, width: int) -> int:
    bits = 8 * width
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def _extend(cells: list, width: int, signed: bool = False) -> list:
    if len(cells) >= width:
        return cells[:width]
    fill = _BYTES[0]
    if signed:
        top = cells[-1]
        if not isinstance(top[0], int):
            fill = _UNKNOWN
        elif top[0] & 0x80:
            fill = (0xFF, top[1], top[2])
    return cells + [fill] * (width - len(cells))


def _bitwise(kind: str, a: list, b: list) -> list:
    out = []
    for (av, asrc, aops), (bv, bsrc, bops) in zip(a, b, strict=True):
        if kind == "and" and (av == 0 or bv == 0):
            out.append(_BYTES[0])
            continue
        if kind == "or" and (av == 0xFF or bv == 0xFF):
            out.append(_BYTES[0xFF])
            continue
        if isinstance(av, int) and isinstance(bv, int):
            value = av & bv if kind == "and" else av | bv if kind == "or" else av ^ bv
        else:
            value = None
        sources = _union(asrc, bsrc)
        ops = aops | bops
        if kind == "xor" and sources:
            ops |= {"xor"}
        elif kind == "or" and sources:
            # Two opposite shifts of the same data joined by an or are a rotation.
            right = {"shr", "sar"}
            if ("shl" in aops and right & bops) or ("shl" in bops and right & aops):
                ops |= {"rotate"}
        out.append((value, sources, ops))
    return out


def _invert(a: list) -> list:
    out = []
    for value, sources, ops in a:
        value = value ^ 0xFF if isinstance(value, int) else None
        out.append((value, sources, ops | {"not"} if sources else ops))
    return out


def _arith(a: list, b: list, subtract: bool) -> list:
    width = len(a)
    left, right = _value(a), _value(b)
    if isinstance(left, _Ptr) or isinstance(right, _Ptr):
        if isinstance(left, _Ptr) and isinstance(right, int):
            delta = _signed(right, width)
            return _pointer(
                _Ptr(left.region, left.offset + (-delta if subtract else delta)), width
            )
        if isinstance(right, _Ptr) and isinstance(left, int) and not subtract:
            return _pointer(_Ptr(right.region, right.offset + _signed(left, width)), width)
        if subtract and isinstance(left, _Ptr) and isinstance(right, _Ptr):
            if left.region == right.region:
                return _const(left.offset - right.offset, width)
        return [_UNKNOWN] * width
    result = None
    if left is not None and right is not None:
        result = (left - right if subtract else left + right) & _mask(width)
    name = "sub" if subtract else "add"
    out = []
    for i, (acell, bcell) in enumerate(zip(a, b, strict=True)):
        sources = _union(acell[1], bcell[1])
        ops = acell[2] | bcell[2]
        if sources:
            ops |= {name}
        out.append((None if result is None else (result >> (8 * i)) & 0xFF, sources, ops))
    return out


def _mixed(a: list, b: list, result: int | None, width: int) -> list:
    """A result every byte of which depends on every operand byte."""
    sources, ops = _EMPTY, _EMPTY
    for cell in a + b:
        sources = _union(sources, cell[1])
        ops |= cell[2]
    return [
        (None if result is None else (result >> (8 * i)) & 0xFF, sources, ops)
        for i in range(width)
    ]


def _shift(a: list, amount: int, kind: str) -> list:
    """``shl``, ``shr``, ``sar``, ``rol`` or ``ror`` of one value by a constant."""
    width = len(a)
    bits = 8 * width
    if kind in ("rol", "ror"):
        amount %= bits
    if not amount:
        return list(a)
    value = _number(a)
    result = None
    if value is not None:
        if kind == "shl":
            result = value << amount
        elif kind == "shr":
            result = value >> amount
        elif kind == "sar":
            result = _signed(value, width) >> min(amount, bits - 1)
        elif kind == "rol":
            result = (value << amount) | (value >> (bits - amount))
        else:
            result = (value >> amount) | (value << (bits - amount))
        result &= _mask(width)
    left = kind in ("shl", "rol")
    out = []
    for i in range(width):
        low = (8 * i - amount) if left else (8 * i + amount)
        sources, ops = _EMPTY, _EMPTY
        for j in {low // 8, (low + 7) // 8}:
            if kind in ("rol", "ror"):
                j %= width
            elif kind == "sar":
                j = min(j, width - 1)
            if 0 <= j < width:
                sources = _union(sources, a[j][1])
                ops |= a[j][2]
        if sources and amount % 8:
            ops |= {kind}
        out.append((None if result is None else (result >> (8 * i)) & 0xFF, sources, ops))
    return out


def _negate(a: list) -> list:
    out = _arith(_const(0, len(a)), a, True)
    return [
        (cell[0], source[1], source[2] | {"neg"} if source[1] else source[2])
        for cell, source in zip(out, a, strict=True)
    ]


def _flags_of(a: list, b: list, kind: str):
    """``(negative, zero, borrow or carry, overflow)`` of a flag-setting operation."""
    width = len(a)
    left, right = _value(a), _value(b) if b else 0
    if isinstance(left, _Ptr) or isinstance(right, _Ptr):
        # The address of a local is not null.
        if kind == "sub" and isinstance(left, _Ptr) and left.region == "sp" and right == 0:
            return False, False, False, False
        if not (isinstance(left, _Ptr) and isinstance(right, _Ptr)):
            return None
        if kind != "sub" or left.region != right.region:
            return None
        left, right = (1 << 24) + left.offset, (1 << 24) + right.offset
    if left is None or right is None:
        return None
    mask = _mask(width)
    sign = 1 << (8 * width - 1)
    if kind == "sub":
        result = (left - right) & mask
        borrow = left < right
        overflow = bool((left ^ right) & (left ^ result) & sign)
    elif kind == "add":
        result = (left + right) & mask
        borrow = left + right > mask
        overflow = bool(~(left ^ right) & (left ^ result) & sign)
    else:
        result = left & mask
        borrow, overflow = False, False
    return bool(result & sign), result == 0, borrow, overflow


_CONDITIONS = {
    "eq": lambda n, z, c, v: z,
    "ne": lambda n, z, c, v: not z,
    "lo": lambda n, z, c, v: c,
    "hs": lambda n, z, c, v: not c,
    "ls": lambda n, z, c, v: c or z,
    "hi": lambda n, z, c, v: not (c or z),
    "lt": lambda n, z, c, v: n != v,
    "ge": lambda n, z, c, v: n == v,
    "le": lambda n, z, c, v: z or n != v,
    "gt": lambda n, z, c, v: not z and n == v,
    "mi": lambda n, z, c, v: n,
    "pl": lambda n, z, c, v: not n,
    "vs": lambda n, z, c, v: v,
    "vc": lambda n, z, c, v: not v,
}

_X86_CONDITIONS = {
    "e": "eq", "z": "eq", "ne": "ne", "nz": "ne", "b": "lo", "c": "lo", "nae": "lo",
    "ae": "hs", "nb": "hs", "nc": "hs", "be": "ls", "na": "ls", "a": "hi", "nbe": "hi",
    "l": "lt", "nge": "lt", "ge": "ge", "nl": "ge", "le": "le", "ng": "le",
    "g": "gt", "nle": "gt", "s": "mi", "ns": "pl", "o": "vs", "no": "vc",
}  # fmt: skip


class _State:
    """Registers, written memory and flags of one evaluation."""

    def __init__(self, arch: str, memory, pages: dict) -> None:
        self.arch = arch
        self.memory = memory
        self.pages = pages
        self.word = 4 if arch == "i386" else 8
        self.registers: dict[str, list] = {}
        # (region, offset) -> (cell, writer index); region None is the image.
        self.written: dict[tuple, tuple] = {}
        self.flags = None
        self.sources_loaded = 0
        stack = {"x86_64": "rsp", "i386": "esp", "aarch64": "sp"}[arch]
        self.registers[stack] = _pointer(_Ptr("sp", 0), self.word)

    # Registers -----------------------------------------------------------

    def family(self, family: str) -> list:
        cells = self.registers.get(family)
        if cells is None:
            if family.startswith(("xmm", "v")):
                size = 32 if self.arch != "aarch64" else 16
                cells = [_UNKNOWN] * size
            else:
                # A register the caller set: an opaque pointer of its own.
                cells = _pointer(_Ptr(family, 0), self.word)
            self.registers[family] = cells
        return cells

    def read(self, reg) -> list:
        if reg.family in ("xzr", "wzr") or reg.name in ("xzr", "wzr"):
            return _const(0, max(reg.width // 8, 4))
        width = reg.width // 8
        if not width:
            raise _Stop("unsupported")
        cells = self.family(_family(reg))
        if reg.high_byte:
            return cells[1:2]
        if "[" in reg.name:
            size = _lane_size(reg.name)
            index = int(reg.name.split("[", 1)[1].split("]", 1)[0])
            return cells[index * size : (index + 1) * size]
        return cells[:width]

    def write(self, reg, value: list, zero: bool | None = None) -> None:
        if reg.family in ("xzr", "wzr") or reg.name in ("xzr", "wzr"):
            return
        family = _family(reg)
        cells = list(self.family(family))
        if reg.high_byte:
            cells[1] = value[0]
        elif "[" in reg.name:
            raise _Stop("unsupported")
        else:
            width = reg.width // 8
            value = _extend(value, width)
            cells[:width] = value
            if reg.zero_extends if zero is None else zero:
                cells[width:] = [_BYTES[0]] * (len(cells) - width)
        self.registers[family] = cells

    def clobber(self, families) -> None:
        for family in families:
            cells = self.family(family)
            self.registers[family] = [_UNKNOWN] * len(cells)

    # Memory --------------------------------------------------------------

    def image(self, address: int) -> int | None:
        page = address - (address % _PAGE)
        data = self.pages.get(page, False)
        if data is False:
            data = self.memory.read_memory(page, _PAGE)
            self.pages[page] = data
        if data is not None:
            return data[address - page]
        single = self.memory.read_memory(address, 1)
        return single[0] if single else None

    def load_byte(self, region, offset: int) -> tuple:
        entry = self.written.get((region, offset))
        if entry is not None:
            return entry[0]
        if region is not None:
            return _UNKNOWN
        value = self.image(offset)
        if value is None:
            return _UNKNOWN
        return (value, frozenset((offset,)), _EMPTY)

    def load(self, address: tuple, width: int) -> list:
        region, offset = address
        cells = [self.load_byte(region, offset + i) for i in range(width)]
        if _tainted(cells):
            self.sources_loaded += 1
        return cells

    def store(self, address: tuple, cells: list, writer: int) -> None:
        region, offset = address
        for i, cell in enumerate(cells):
            self.written[(region, offset + i)] = (cell, writer)
        if len(self.written) > MAX_WRITTEN_BYTES:
            raise _Stop("limit")

    def forget_memory(self) -> None:
        self.written.clear()


def _family(reg) -> str:
    """The register file entry a register aliases (xmm, ymm and zmm share one)."""
    family = reg.family
    if family.startswith(("ymm", "zmm")):
        return "xmm" + family[3:]
    return family


def _lane_size(name: str) -> int:
    """The element size in bytes of an arrangement such as ``v0.4s``."""
    suffix = name.split(".", 1)[1].split("[", 1)[0] if "." in name else ""
    letter = suffix.lstrip("0123456789")[:1]
    size = {"b": 1, "h": 2, "s": 4, "d": 8}.get(letter)
    if size is None:
        raise _Stop("unsupported")
    return size


def _lanes(cells: list, size: int) -> list[list]:
    return [cells[i : i + size] for i in range(0, len(cells), size)]


def _join(lanes) -> list:
    return [cell for lane in lanes for cell in lane]


def _address(state: _State, record: Instruction, access: MemoryAccess) -> tuple:
    """The ``(region, offset)`` one memory operand names."""
    if access.segment in ("fs", "gs") or access.address_unknown or access.vl_scaled:
        raise _Stop("unknown")
    word = state.word
    if access.pc_relative_address is not None:
        return None, access.pc_relative_address
    total = _const(access.displacement, word)
    if access.base is not None:
        total = _arith(_extend(state.read(access.base), word), total, False)
    if access.index is not None:
        index = state.read(access.index)
        index = _extend(index, word, signed=(access.shift_op or "").startswith("sx"))
        scale = access.scale or 1
        number = _number(index)
        if scale != 1:
            if number is None:
                raise _Stop("unknown")
            index = _mixed(index, [], (number * scale) & _mask(word), word)
        total = _arith(total, index, False)
    value = _value(total)
    if value is None:
        raise _Stop("unknown")
    if isinstance(value, _Ptr):
        return value.region, value.offset
    # A low byte that carries image data under high bytes that carry none is an
    # index computed from data, so what the load returns is a table lookup.
    if total[0][1] and not total[word - 1][1]:
        raise _Stop("lookup")
    return None, value


# ---------------------------------------------------------------------------
# x86


_X86_JUMP_PREFIX = "j"
_X86_VOLATILE = {
    "x86_64": ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"),
    "i386": ("eax", "ecx", "edx"),
}
_X86_NOPS = frozenset({"nop", "endbr64", "endbr32", "pause", "mfence", "lfence", "sfence"})
_VECTOR_MOVES = {
    "movd": 4, "movq": 8, "movss": 4, "movsd": 8, "movlps": 8, "movlpd": 8, "movaps": 16,
    "movups": 16, "movdqa": 16, "movdqu": 16, "movapd": 16, "movupd": 16, "lddqu": 16,
    "movhps": 8, "movhpd": 8,
}  # fmt: skip
_VECTOR_BITWISE = {
    "pxor": "xor", "xorps": "xor", "xorpd": "xor", "por": "or", "orps": "or", "orpd": "or",
    "pand": "and", "andps": "and", "andpd": "and", "pandn": "andn", "andnps": "andn",
    "andnpd": "andn",
}  # fmt: skip
_LANE = {"b": 1, "w": 2, "d": 4, "q": 8}


def _is_vector(reg) -> bool:
    return reg.family.startswith(("xmm", "ymm", "zmm"))


def _general(record: Instruction, writes: bool = False) -> list:
    regs = record.regs_written if writes else record.regs_read
    return [r for r in regs if r.width and r.family not in ("rip", "eip")]


def _data_reads(record: Instruction) -> list:
    """Registers read for their value, not only to form an address."""
    addressing = set()
    for access in record.memory:
        for reg in (access.base, access.index, access.count_register):
            if reg is not None:
                addressing.add((reg.name, reg.width))
    return [r for r in _general(record) if (r.name, r.width) not in addressing and not r.implicit]


def _memory_operand(record: Instruction) -> MemoryAccess | None:
    for access in record.memory:
        if access.direction is not MemoryDirection.PREFETCH:
            return access
    return None


def _immediate(record: Instruction, width: int) -> list | None:
    if not record.immediates:
        return None
    return _const(record.immediates[-1].value & _mask(width), width)


def _x86_stored_register(record: Instruction, access: MemoryAccess):
    reads = _data_reads(record)
    if reads:
        return reads[0]
    # The stored register is also the address register.
    for reg in (access.base, access.index):
        if reg is not None and reg.width // 8 == access.width:
            return reg
    raise _Stop("unsupported")


def _x86_push(state: _State, cells: list, index: int) -> None:
    sp = "rsp" if state.word == 8 else "esp"
    top = _arith(state.family(sp), _const(state.word, state.word), True)
    state.registers[sp] = top
    value = _value(top)
    if not isinstance(value, _Ptr):
        raise _Stop("unknown")
    state.store((value.region, value.offset), _extend(cells, state.word), index)


def _x86_pop(state: _State) -> list:
    sp = "rsp" if state.word == 8 else "esp"
    value = _value(state.family(sp))
    if not isinstance(value, _Ptr):
        raise _Stop("unknown")
    cells = state.load((value.region, value.offset), state.word)
    state.registers[sp] = _arith(state.family(sp), _const(state.word, state.word), False)
    return cells


def _x86_source(state: _State, record: Instruction, width: int, index: int) -> list:
    """The second operand of a two-operand form whose destination is a register."""
    access = _memory_operand(record)
    if access is not None:
        return state.load(_address(state, record, access), access.width)
    if record.immediates:
        return _immediate(record, width)
    dest = _general(record, True)[0]
    others = [r for r in _data_reads(record) if (r.name, r.width) != (dest.name, dest.width)]
    return state.read(others[0] if others else dest)


def _x86_vector(state: _State, record: Instruction, name: str, index: int) -> bool:
    """Evaluate an SSE or AVX instruction. False when ``name`` is not one."""
    vex = name.startswith("v") and name[1:].startswith(("p", "mov", "xor", "and", "or"))
    base = name[1:] if vex else name
    access = _memory_operand(record)
    writes = _general(record, True)

    if base in _VECTOR_MOVES:
        if access is not None and access.direction is MemoryDirection.WRITE:
            source = _x86_stored_register(record, access)
            cells = state.read(source)
            start = 8 if base.startswith("movh") else 0
            state.store(
                _address(state, record, access), cells[start : start + access.width], index
            )
            return True
        if access is not None:
            cells = state.load(_address(state, record, access), access.width)
        else:
            reads = _data_reads(record)
            if not reads:
                return False
            cells = state.read(reads[-1])[: _VECTOR_MOVES[base]]
        if not writes:
            raise _Stop("unsupported")
        dest = writes[0]
        if not _is_vector(dest):
            state.write(dest, cells)
            return True
        current = state.read(dest)
        if base.startswith("movh"):
            state.write(dest, current[:8] + cells[:8])
        elif base in ("movlps", "movlpd") or (access is None and base in ("movss", "movsd")):
            state.write(dest, cells + current[len(cells) :])
        else:
            state.write(dest, _extend(cells, len(current)), zero=dest.zero_extends)
        return True

    if not writes or not _is_vector(writes[0]):
        return False
    dest = writes[0]
    width = dest.width // 8

    def operands() -> tuple[list, list]:
        regs = [state.read(r) for r in _data_reads(record) if _is_vector(r)]
        if access is not None:
            loaded = state.load(_address(state, record, access), access.width)
            first = regs[0] if vex and regs else state.read(dest)
            return first, _extend(loaded, width)
        if vex:
            if not regs:
                return state.read(dest), state.read(dest)
            return regs[0], regs[-1]
        current = state.read(dest)
        others = [
            state.read(r) for r in _data_reads(record) if r.family != dest.family and _is_vector(r)
        ]
        return current, others[0] if others else current

    zeroing = not _data_reads(record) and access is None and not record.immediates
    if zeroing and (base in _VECTOR_BITWISE or base.startswith(("psub", "pcmpgt"))):
        state.write(dest, [_BYTES[0]] * width)
        return True
    if base.startswith("pcmpeq") and zeroing:
        state.write(dest, [_BYTES[0xFF]] * width)
        return True
    if base in _VECTOR_BITWISE:
        a, b = operands()
        kind = _VECTOR_BITWISE[base]
        if kind == "andn":
            state.write(dest, _bitwise("and", _invert(a), b))
        else:
            state.write(dest, _bitwise(kind, a, b))
        return True
    if base in ("paddb", "paddw", "paddd", "paddq", "psubb", "psubw", "psubd", "psubq"):
        a, b = operands()
        size = _LANE[base[-1]]
        lanes = zip(_lanes(a, size), _lanes(b, size), strict=True)
        state.write(dest, _join(_arith(x, y, base[1] == "s") for x, y in lanes))
        return True
    if base in ("psllw", "pslld", "psllq", "psrlw", "psrld", "psrlq"):
        if not record.immediates:
            return False
        reads = [r for r in _data_reads(record) if _is_vector(r)]
        source = state.read(reads[0] if vex and reads else dest)
        amount = record.immediates[-1].value & 0xFF
        size = _LANE[base[-1]]
        kind = "shl" if base[2] == "l" else "shr"
        state.write(
            dest, _join(_shift(lane, min(amount, 8 * size), kind) for lane in _lanes(source, size))
        )
        return True
    if base in ("pshufd", "pshuflw", "pshufhw"):
        if width != 16 or not record.immediates:
            return False
        if access is not None:
            source = state.load(_address(state, record, access), access.width)
        else:
            reads = _data_reads(record)
            source = state.read(reads[0] if reads else dest)
        order = record.immediates[-1].value & 0xFF
        picks = [(order >> (2 * i)) & 3 for i in range(4)]
        if base == "pshufd":
            lanes = _lanes(source, 4)
            state.write(dest, _join(lanes[p] for p in picks))
        else:
            start = 0 if base == "pshuflw" else 8
            lanes = _lanes(source[start : start + 8], 2)
            shuffled = _join(lanes[p] for p in picks)
            state.write(dest, source[:start] + shuffled + source[start + 8 :])
        return True
    if base.startswith(("punpckl", "punpckh")):
        a, b = operands()
        suffix = base[len("punpckl") :]
        size = {"bw": 1, "wd": 2, "dq": 4, "qdq": 8}.get(suffix)
        if size is None or width != 16:
            return False
        start = 0 if base.startswith("punpckl") else 8
        pairs = zip(
            _lanes(a[start : start + 8], size), _lanes(b[start : start + 8], size), strict=True
        )
        state.write(dest, _join(x + y for x, y in pairs))
        return True
    if base.startswith("pbroadcast") or base == "broadcasti128":
        size = _LANE.get(base[-1], 16)
        if access is not None:
            source = state.load(_address(state, record, access), access.width)
        else:
            source = state.read(_data_reads(record)[0])
        state.write(dest, source[:size] * (width // size))
        return True
    return False


def _x86_step(state: _State, record: Instruction, index: int) -> None:
    """Evaluate one x86 instruction that is not a branch or a call."""
    name = record.mnemonic
    if name in _X86_NOPS:
        return
    if name.startswith("rep") and " " in name:
        _x86_string(state, record, index, name.split()[-1])
        return
    access = _memory_operand(record)
    writes = _general(record, True)
    reads = _data_reads(record)
    if any(_is_vector(r) for r in writes) or any(_is_vector(r) for r in reads):
        if _x86_vector(state, record, name, index):
            return
        raise _Stop("unsupported")
    to_memory = access is not None and access.direction is not MemoryDirection.READ
    word = state.word

    if name in ("mov", "movabs"):
        if to_memory:
            address = _address(state, record, access)
            if record.immediates:
                cells = _immediate(record, access.width)
            else:
                cells = state.read(_x86_stored_register(record, access))
            state.store(address, cells[: access.width], index)
            return
        dest = writes[0]
        if access is not None:
            cells = state.load(_address(state, record, access), access.width)
        elif record.immediates:
            cells = _immediate(record, dest.width // 8)
        else:
            cells = state.read(reads[0] if reads else dest)
        state.write(dest, cells)
        return
    if name in ("movzx", "movsx", "movsxd"):
        dest = writes[0]
        if access is not None:
            cells = state.load(_address(state, record, access), access.width)
        else:
            cells = state.read(reads[0] if reads else dest)
        state.write(dest, _extend(cells, dest.width // 8, signed=name != "movzx"))
        return
    if name == "lea":
        operand = record.address_operand
        if operand is None:
            raise _Stop("unsupported")
        dest = writes[0]
        if operand.pc_relative_address is not None:
            state.write(dest, _const(operand.pc_relative_address, dest.width // 8))
            return
        total = _const(operand.displacement, word)
        if operand.base is not None:
            total = _arith(_extend(state.read(operand.base), word), total, False)
        if operand.index is not None:
            scaled = _extend(state.read(operand.index), word)
            if operand.scale not in (0, 1):
                number = _number(scaled)
                result = None if number is None else (number * operand.scale) & _mask(word)
                scaled = _mixed(scaled, [], result, word)
            total = _arith(total, scaled, False)
        state.write(dest, total[: dest.width // 8])
        return
    if name == "push":
        if access is not None and access.direction is MemoryDirection.READ:
            raise _Stop("unsupported")
        if record.immediates:
            cells = _immediate(record, word)
        else:
            explicit = [r for r in record.regs_read if not r.implicit and r.family[1:] != "sp"]
            if not explicit:
                raise _Stop("unsupported")
            cells = state.read(explicit[0])
        _x86_push(state, cells, index)
        return
    if name == "pop":
        explicit = [r for r in writes if r.family[1:] != "sp" and not r.implicit]
        if not explicit:
            raise _Stop("unsupported")
        state.write(explicit[0], _x86_pop(state))
        return
    if name == "leave":
        frame = "rbp" if word == 8 else "ebp"
        state.registers["rsp" if word == 8 else "esp"] = list(state.family(frame))
        state.registers[frame] = _x86_pop(state)
        return

    if name in ("cmp", "test"):
        _x86_compare(state, record, name)
        return
    if name in ("add", "sub", "and", "or", "xor", "adc", "sbb"):
        if name in ("adc", "sbb"):
            raise _Stop("unsupported")
        if to_memory:
            address = _address(state, record, access)
            a = state.load(address, access.width)
            if record.immediates:
                b = _immediate(record, access.width)
            else:
                b = state.read(_x86_stored_register(record, access))
            dest = None
        else:
            dest = writes[0]
            if not reads and access is None and not record.immediates:
                # ``xor eax, eax`` and ``sub eax, eax`` read no value.
                state.write(dest, [_BYTES[0]] * (dest.width // 8))
                state.flags = (False, True, False, False)
                return
            a = state.read(dest)
            b = _x86_source(state, record, len(a), index)
        if len(a) != len(b):
            raise _Stop("unsupported")
        if name == "add":
            out, state.flags = _arith(a, b, False), _flags_of(a, b, "add")
        elif name == "sub":
            out, state.flags = _arith(a, b, True), _flags_of(a, b, "sub")
        else:
            out = _bitwise(name, a, b)
            aligned = _value(a)
            if name == "and" and isinstance(aligned, _Ptr) and len(a) == word:
                mask = _number(b)
                if mask is not None and _signed(mask, word) < 0:
                    out = _pointer(
                        _Ptr(aligned.region, aligned.offset & _signed(mask, word)), word
                    )
            state.flags = _flags_of(out, [], "logic")
        if dest is None:
            state.store(address, out, index)
        else:
            state.write(dest, out)
        return
    if name in ("inc", "dec", "neg", "not"):
        if to_memory:
            address = _address(state, record, access)
            a = state.load(address, access.width)
        else:
            a = state.read(writes[0])
        one = _const(1, len(a))
        if name in ("inc", "dec"):
            # ``inc`` and ``dec`` leave the carry flag as it was.
            carry = None if state.flags is None else state.flags[2]
            out = _arith(a, one, name == "dec")
            flags = _flags_of(a, one, "add" if name == "inc" else "sub")
            state.flags = None if flags is None else (flags[0], flags[1], carry, flags[3])
        elif name == "neg":
            out = _negate(a)
            state.flags = _flags_of(_const(0, len(a)), a, "sub")
        else:
            out = _invert(a)
        if to_memory:
            state.store(address, out, index)
        else:
            state.write(writes[0], out)
        return
    if name in ("shl", "sal", "shr", "sar", "rol", "ror"):
        if to_memory:
            address = _address(state, record, access)
            a = state.load(address, access.width)
        else:
            a = state.read(writes[0])
        if record.immediates:
            amount = record.immediates[-1].value
        else:
            counts = [r for r in reads if r.name == "cl"]
            amount = _number(state.read(counts[0])) if counts else 1
        if amount is None:
            raise _Stop("unknown")
        amount &= 63 if len(a) == 8 else 31
        out = _shift(a, amount, "shl" if name == "sal" else name)
        state.flags = None
        if name in ("shl", "shr", "sar") and amount:
            flags = _flags_of(out, [], "logic")
            # Only the zero and sign flags of a shift are modelled.
            state.flags = None if flags is None else (flags[0], flags[1], None, None)
        if to_memory:
            state.store(address, out, index)
        else:
            state.write(writes[0], out)
        return
    if name in ("imul", "mul", "div", "idiv"):
        _x86_multiply(state, record, name)
        return
    if name in ("cdqe", "cwde", "cbw"):
        dest = writes[0]
        source = state.family(dest.family)[: dest.width // 16]
        state.write(dest, _extend(source, dest.width // 8, signed=True))
        return
    if name in ("cdq", "cqo", "cwd"):
        dest = writes[0]
        size = dest.width // 8
        source = state.family("rax" if word == 8 else "eax")[:size]
        number = _number(source)
        state.write(dest, [_UNKNOWN] * size if number is None else
                    _const(_signed(number, size) >> (8 * size - 1), size))  # fmt: skip
        return
    if name.startswith("cmov"):
        condition = _condition(state, name[4:])
        dest = writes[0]
        source = (
            state.load(_address(state, record, access), access.width)
            if access is not None
            else _x86_source(state, record, dest.width // 8, index)
        )
        state.write(dest, source if condition else state.read(dest))
        return
    if name.startswith("set"):
        value = _const(int(_condition(state, name[3:])), 1)
        if to_memory:
            state.store(_address(state, record, access), value, index)
        else:
            state.write(writes[0], value)
        return
    if name == "bswap":
        state.write(writes[0], state.read(writes[0])[::-1])
        return
    if name in ("stosb", "stosw", "stosd", "stosq", "movsb", "movsw", "movsq"):
        _x86_string(state, record, index, name, count=1)
        return
    raise _Stop("unsupported")


def _x86_compare(state: _State, record: Instruction, name: str) -> None:
    access = _memory_operand(record)
    reads = _data_reads(record)
    if access is None:
        first = state.read(reads[0])
        if record.immediates:
            second = _immediate(record, len(first))
        else:
            second = state.read(reads[1]) if len(reads) > 1 else first
    else:
        memory = state.load(_address(state, record, access), access.width)
        if record.immediates:
            first, second = memory, _immediate(record, access.width)
        else:
            register = state.read(_x86_stored_register(record, access))
            # Opcodes 0x3a and 0x3b name the register first.
            opcode = next(
                (b for b in record.bytes if b not in _X86_PREFIX_BYTES and not 0x40 <= b <= 0x4F),
                0,
            )
            if opcode in (0x3A, 0x3B):
                first, second = register, memory
            else:
                first, second = memory, register
    if len(first) != len(second):
        raise _Stop("unsupported")
    if name == "cmp":
        state.flags = _flags_of(first, second, "sub")
    elif first == second and isinstance(_value(first), _Ptr):
        state.flags = _flags_of(first, _const(0, len(first)), "sub")
    else:
        state.flags = _flags_of(_bitwise("and", first, second), [], "logic")


_X86_PREFIX_BYTES = frozenset({0x66, 0x67, 0x2E, 0x3E, 0x26, 0x36, 0x64, 0x65, 0xF2, 0xF3})


def _x86_multiply(state: _State, record: Instruction, name: str) -> None:
    access = _memory_operand(record)
    writes = _general(record, True)
    reads = _data_reads(record)
    state.flags = None
    two_or_three = name == "imul" and len(writes) == 1
    if two_or_three:
        dest = writes[0]
        width = dest.width // 8
        if record.immediates:
            if access is not None:
                a = state.load(_address(state, record, access), access.width)
            else:
                a = state.read(reads[0] if reads else dest)
            b = _immediate(record, width)
        else:
            a = state.read(dest)
            b = _x86_source(state, record, width, 0)
        x, y = _number(a), _number(b)
        result = None if x is None or y is None else (x * y) & _mask(width)
        state.write(dest, _mixed(a, b, result, width))
        return
    if access is not None:
        operand = state.load(_address(state, record, access), access.width)
    else:
        if not reads:
            raise _Stop("unsupported")
        operand = state.read(reads[0])
    width = len(operand)
    if width < 2:
        raise _Stop("unsupported")
    low_family, high_family = ("rax", "rdx") if state.word == 8 else ("eax", "edx")
    low = state.family(low_family)[:width]
    high = state.family(high_family)[:width]
    x, y = _number(low), _number(operand)
    if name in ("mul", "imul"):
        if x is not None and y is not None:
            product = x * y if name == "mul" else _signed(x, width) * _signed(y, width)
            results = (product & _mask(width), (product >> (8 * width)) & _mask(width))
        else:
            results = (None, None)
    else:
        upper = _number(high)
        results = (None, None)
        if x is not None and y and upper is not None:
            dividend = (upper << (8 * width)) | x
            if name == "div":
                quotient, remainder = dividend // y, dividend % y
            else:
                dividend = _signed(dividend, 2 * width)
                divisor = _signed(y, width)
                quotient = abs(dividend) // abs(divisor)
                if (dividend < 0) != (divisor < 0):
                    quotient = -quotient
                remainder = dividend - quotient * divisor
            results = (quotient & _mask(width), remainder & _mask(width))
    for family, result in zip((low_family, high_family), results, strict=True):
        cells = _mixed(low, operand, result, width)
        full = list(state.family(family))
        full[:width] = cells
        if width == 4:
            full[4:] = [_BYTES[0]] * (len(full) - 4)
        state.registers[family] = full


def _x86_string(state: _State, record: Instruction, index: int, name: str, count=None) -> None:
    """``stos`` and ``movs``, repeated or once, with the direction flag clear."""
    if not name.startswith(("stos", "movs")):
        raise _Stop("unsupported")
    word = state.word
    di, si, cx = ("rdi", "rsi", "rcx") if word == 8 else ("edi", "esi", "ecx")
    if count is None:
        count = _number(state.family(cx))
    size = {"b": 1, "w": 2, "d": 4, "q": 8}.get(name[-1])
    if count is None or size is None or count * size > MAX_LOOP_ITERATIONS * 8:
        raise _Stop("unknown")
    for _ in range(count):
        target = _value(state.family(di))
        if target is None:
            raise _Stop("unknown")
        address = (target.region, target.offset) if isinstance(target, _Ptr) else (None, target)
        if name.startswith("movs"):
            source = _value(state.family(si))
            if source is None:
                raise _Stop("unknown")
            origin = (source.region, source.offset) if isinstance(source, _Ptr) else (None, source)
            cells = state.load(origin, size)
            state.registers[si] = _arith(state.family(si), _const(size, word), False)
        else:
            cells = state.family("rax" if word == 8 else "eax")[:size]
        state.store(address, cells, index)
        state.registers[di] = _arith(state.family(di), _const(size, word), False)
    if record.mnemonic.startswith("rep"):
        state.registers[cx] = _const(0, word)


def _condition(state: _State, suffix: str) -> bool:
    if state.arch == "aarch64":
        name = {"cs": "hs", "cc": "lo"}.get(suffix, suffix)
    else:
        name = _X86_CONDITIONS.get(suffix)
    if name not in _CONDITIONS or state.flags is None:
        raise _Stop("branch")
    flags = state.flags
    # A shift leaves the carry and overflow flags unmodelled.
    if flags[2] is None and name not in ("eq", "ne", "mi", "pl"):
        raise _Stop("branch")
    return bool(_CONDITIONS[name](*flags))


# ---------------------------------------------------------------------------
# AArch64


def _a64_shifted(cells: list, record: Instruction, width: int) -> list:
    """Apply the shift or extension of the last source operand."""
    if not record.extras.operand_shift:
        return _extend(cells, width)
    op, amount = record.extras.operand_shift
    if op in ("lsl", "lsr", "asr", "ror"):
        kind = {"lsl": "shl", "lsr": "shr", "asr": "sar", "ror": "ror"}[op]
        return _shift(_extend(cells, width), amount, kind)
    sizes = {"b": 1, "h": 2, "w": 4, "x": 8}
    if op[1:3] != "xt" or op[-1] not in sizes:
        raise _Stop("unsupported")
    extended = _extend(cells[: sizes[op[-1]]], width, signed=op[0] == "s")
    return _shift(extended, amount, "shl") if amount else extended


def _a64_sources(state: _State, record: Instruction, width: int, count: int) -> list[list]:
    """The source operands in order, the immediate standing last."""
    regs = [r for r in record.regs_read if r.width and not r.implicit]
    values = [state.read(r) for r in regs]
    if record.immediates:
        values.append(_const(record.immediates[-1].value & _mask(width), width))
    if len(values) < count:
        # The model lists a register that appears twice once.
        if count != 2 or len(values) != 1:
            raise _Stop("unsupported")
        values.append(values[0])
    values = [_extend(v, width) for v in values[: count - 1]] + [
        _a64_shifted(values[count - 1], record, width)
    ]
    return values


def _a64_vector(state: _State, record: Instruction, index: int) -> None:
    name = record.mnemonic
    writes = [r for r in record.regs_written if r.width and not r.implicit]
    reads = [r for r in record.regs_read if r.width and not r.implicit]
    dest = writes[0]
    width = dest.width // 8
    if "[" in dest.name:
        raise _Stop("unsupported")
    if name == "movi":
        value = record.immediates[-1].value
        if record.extras.operand_shift:
            value <<= record.extras.operand_shift[1]
        size = _lane_size(dest.name) if "." in dest.name else 8
        state.write(dest, _const(value & _mask(size), size) * (width // size))
        return
    values = [state.read(r) for r in reads]
    if name == "dup":
        size = _lane_size(dest.name)
        state.write(dest, values[0][:size] * (width // size))
        return
    if name in ("fmov", "mov", "umov"):
        state.write(dest, _extend(values[0], width))
        return
    if not values:
        raise _Stop("unsupported")
    a, b = values[0], values[-1]
    if name in ("eor", "and", "orr", "bic", "orn"):
        if record.immediates:
            raise _Stop("unsupported")
        if name in ("bic", "orn"):
            b = _invert(b)
        kind = {"eor": "xor", "orr": "or", "orn": "or"}.get(name, "and")
        state.write(dest, _bitwise(kind, a, b))
    elif name in ("mvn", "not"):
        state.write(dest, _invert(a))
    elif name in ("add", "sub", "neg"):
        size = _lane_size(dest.name)
        if name == "neg":
            lanes = [_negate(lane) for lane in _lanes(a, size)]
        else:
            pairs = zip(_lanes(a, size), _lanes(b, size), strict=True)
            lanes = [_arith(x, y, name == "sub") for x, y in pairs]
        state.write(dest, _join(lanes))
    elif name in ("shl", "ushr", "sshr"):
        size = _lane_size(dest.name)
        kind = {"shl": "shl", "ushr": "shr", "sshr": "sar"}[name]
        amount = record.immediates[-1].value
        state.write(dest, _join(_shift(lane, amount, kind) for lane in _lanes(a, size)))
    elif name in ("zip1", "zip2", "uzp1", "uzp2"):
        size = _lane_size(dest.name)
        left, right = _lanes(a[:width], size), _lanes(b[:width], size)
        half = len(left) // 2
        if name.startswith("zip"):
            start = 0 if name == "zip1" else half
            pairs = zip(left[start : start + half], right[start : start + half], strict=True)
            state.write(dest, _join(x + y for x, y in pairs))
        else:
            state.write(dest, _join((left + right)[int(name == "uzp2") :: 2]))
    else:
        raise _Stop("unsupported")


def _a64_memory(state: _State, record: Instruction, access: MemoryAccess, index: int) -> None:
    name = record.mnemonic
    if access.base is None or (access.width or 0) <= 0:
        raise _Stop("unsupported")
    if access.base.family == "pc" and access.pc_relative_address is None:
        raise _Stop("unsupported")
    address = _address(state, record, access)
    pair = name.startswith(("ldp", "stp", "ldnp", "stnp"))
    size = access.width // 2 if pair else access.width
    if name.startswith(("ldr", "ldur", "ldp", "ldnp")):
        regs = [r for r in record.regs_written if r.width and not r.implicit]
        if access.writeback is not WritebackMode.NONE:
            regs = [r for r in regs if r.family != access.base.family]
        if len(regs) != (2 if pair else 1):
            raise _Stop("unsupported")
        loaded = [state.load((address[0], address[1] + i * size), size) for i in range(len(regs))]
        for reg, cells in zip(regs, loaded, strict=True):
            vector = reg.family.startswith("v")
            state.write(
                reg,
                _extend(cells, reg.width // 8, signed=access.signed),
                zero=True if vector or reg.width == 32 else reg.zero_extends,
            )
    elif name.startswith(("str", "stur", "stp", "stnp")):
        addressing = {r.family for r in (access.base, access.index) if r is not None}
        reads = [r for r in record.regs_read if r.width and not r.implicit]
        data = [r for r in reads if r.family not in addressing]
        if not data and reads:
            data = [reads[0]]
        if pair and len(data) == 1:
            data = data * 2
        if len(data) != (2 if pair else 1):
            raise _Stop("unsupported")
        for i, reg in enumerate(data):
            cells = _extend(state.read(reg), size)
            state.store((address[0], address[1] + i * size), cells, index)
    else:
        raise _Stop("unsupported")
    if access.writeback is not WritebackMode.NONE:
        if access.writeback_offset is None:
            raise _Stop("unsupported")
        family = access.base.family
        state.registers[family] = _arith(
            state.family(family), _const(access.writeback_offset, 8), False
        )


def _a64_step(state: _State, record: Instruction, index: int) -> None:
    """Evaluate one AArch64 instruction that is not a branch or a call."""
    name = record.mnemonic
    if name in ("nop", "bti", "hint", "paciasp", "pacibsp", "autiasp", "autibsp", "prfm", "dmb"):
        return
    access = _memory_operand(record)
    if access is not None:
        _a64_memory(state, record, access, index)
        return
    writes = [r for r in record.regs_written if r.width and not r.implicit]
    reads = [r for r in record.regs_read if r.width and not r.implicit]
    if any(r.family.startswith("v") for r in writes):
        _a64_vector(state, record, index)
        return
    if any(r.family.startswith("v") for r in reads):
        if name not in ("fmov", "umov", "mov", "smov") or not writes:
            raise _Stop("unsupported")
        dest = writes[0]
        state.write(dest, _extend(state.read(reads[0]), dest.width // 8, signed=name == "smov"))
        return
    if name in ("cmp", "cmn", "tst"):
        width = max((r.width for r in reads), default=64) // 8
        a, b = _a64_sources(state, record, width, 2)
        if name == "tst":
            state.flags = _flags_of(_bitwise("and", a, b), [], "logic")
        else:
            state.flags = _flags_of(a, b, "sub" if name == "cmp" else "add")
        return
    if not writes:
        raise _Stop("unsupported")
    dest = writes[0]
    width = dest.width // 8
    if name in ("adr", "adrp"):
        if record.pc_relative_target is None:
            raise _Stop("unsupported")
        state.write(dest, _const(record.pc_relative_target, width))
        return
    if name in ("mov", "movz", "movn"):
        if reads:
            value = _extend(state.read(reads[0]), width)
        else:
            number = record.immediates[-1].value
            if record.extras.operand_shift:
                number <<= record.extras.operand_shift[1]
            if name == "movn":
                number = ~number
            value = _const(number & _mask(width), width)
        state.write(dest, value)
        return
    if name == "movk":
        shift = record.extras.operand_shift[1] // 8 if record.extras.operand_shift else 0
        value = _extend(state.read(dest), width)
        value[shift : shift + 2] = _const(record.immediates[-1].value & 0xFFFF, 2)
        state.write(dest, value)
        return
    if name in ("add", "adds", "sub", "subs", "and", "ands", "orr", "eor", "bic", "orn", "eon"):
        a, b = _a64_sources(state, record, width, 2)
        if name in ("bic", "orn", "eon"):
            b = _invert(b)
        if name.startswith(("add", "sub")):
            subtract = name.startswith("sub")
            out = _arith(a, b, subtract)
            if name.endswith("s"):
                state.flags = _flags_of(a, b, "sub" if subtract else "add")
        else:
            kind = {"orr": "or", "orn": "or", "eor": "xor", "eon": "xor"}.get(name, "and")
            out = _bitwise(kind, a, b)
            if name == "ands":
                state.flags = _flags_of(out, [], "logic")
        state.write(dest, out)
        return
    if name in ("mvn", "neg"):
        a = _a64_shifted(
            state.read(reads[0]) if reads else _const(record.immediates[-1].value, width),
            record,
            width,
        )
        state.write(dest, _invert(a) if name == "mvn" else _negate(a))
        return
    if name in ("lsl", "lsr", "asr", "ror"):
        a, b = _a64_sources(state, record, width, 2)
        amount = _number(b)
        if amount is None:
            raise _Stop("unknown")
        kind = {"lsl": "shl", "lsr": "shr", "asr": "sar", "ror": "ror"}[name]
        state.write(dest, _shift(a, amount % (8 * width), kind))
        return
    if name in ("uxtb", "uxth", "uxtw", "sxtb", "sxth", "sxtw"):
        size = {"b": 1, "h": 2, "w": 4}[name[-1]]
        cells = state.read(reads[0])[:size]
        state.write(dest, _extend(cells, width, signed=name[0] == "s"))
        return
    if name in ("ubfx", "sbfx", "ubfiz"):
        if len(record.immediates) != 2 or not reads:
            raise _Stop("unsupported")
        low, length = (i.value for i in record.immediates)
        source = _extend(state.read(reads[0]), width)
        bits = 8 * width
        if name == "ubfiz":
            out = _shift(_shift(source, bits - length, "shl"), bits - length - low, "shr")
        else:
            kind = "sar" if name == "sbfx" else "shr"
            out = _shift(_shift(source, bits - low - length, "shl"), bits - length, kind)
        state.write(dest, out)
        return
    if name in ("mul", "madd", "msub", "mneg", "umull", "smull", "udiv", "sdiv", "umulh", "smulh"):
        values = [state.read(r) for r in reads]
        arity = 3 if name in ("madd", "msub") else 2
        if len(values) < arity:
            if arity != 2 or len(values) != 1:
                raise _Stop("unsupported")
            values *= 2
        size = 4 if name in ("umull", "smull") else 8 if name.endswith("mulh") else width
        x, y = _number(values[0][:size]), _number(values[1][:size])
        result = None
        if x is not None and y is not None:
            if name in ("smull", "smulh", "sdiv"):
                x, y = _signed(x, size), _signed(y, size)
            if name in ("udiv", "sdiv"):
                result = 0 if not y else abs(x) // abs(y)
                if y and (x < 0) != (y < 0):
                    result = -result
            elif name in ("umulh", "smulh"):
                result = (x * y) >> 64
            else:
                result = x * y
                if name == "mneg":
                    result = -result
                if arity == 3:
                    z = _number(values[2])
                    result = None if z is None else z + (result if name == "madd" else -result)
        if result is not None:
            result &= _mask(width)
        state.write(dest, _mixed(values[0], values[1], result, width))
        return
    if name in ("csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg"):
        condition = _condition(state, record.extras.condition or "")
        values = [_extend(state.read(r), width) for r in reads]
        if name in ("cset", "csetm"):
            value = _const((1 if name == "cset" else -1) if condition else 0, width)
        elif not values:
            raise _Stop("unsupported")
        else:
            first, second = values[0], values[-1]
            if name in ("csel", "csinc", "csinv", "csneg"):
                taken, other = first, second
            else:
                taken, other = None, first
            if name in ("csel", "csinc", "csinv", "csneg") and condition:
                value = taken
            elif name == "csel":
                value = other
            elif name in ("cinc", "cinv", "cneg") and not condition:
                value = first
            elif name in ("csinc", "cinc"):
                value = _arith(other, _const(1, width), False)
            elif name in ("csinv", "cinv"):
                value = _invert(other)
            else:
                value = _arith(_const(0, width), other, True)
        state.write(dest, value)
        return
    raise _Stop("unsupported")


# ---------------------------------------------------------------------------
# Control flow


def _branch(state: _State, record: Instruction) -> bool:
    """Whether a conditional branch is taken."""
    name = record.mnemonic
    if state.arch != "aarch64":
        counter = "rcx" if state.word == 8 else "ecx"
        if name == "loop":
            state.registers[counter] = _arith(state.family(counter), _const(1, state.word), True)
        if name in ("loop", "jrcxz", "jecxz"):
            value = _number(state.family(counter))
            if value is None:
                raise _Stop("branch")
            return (value != 0) == (name == "loop")
        if not name.startswith(_X86_JUMP_PREFIX):
            raise _Stop("unsupported")
        return _condition(state, name[1:])
    if name.startswith("b."):
        return _condition(state, name[2:])
    reads = [r for r in record.regs_read if r.width and not r.implicit]
    value = _value(state.read(reads[0])) if reads else 0
    if isinstance(value, _Ptr) and value.region == "sp" and name in ("cbz", "cbnz"):
        value = 1
    if not isinstance(value, int):
        raise _Stop("branch")
    if name in ("cbz", "cbnz"):
        return (value == 0) == (name == "cbz")
    if name in ("tbz", "tbnz") and len(record.immediates) == 2:
        bit = (value >> record.immediates[0].value) & 1
        return (bit == 0) == (name == "tbz")
    raise _Stop("unsupported")


def _call(state: _State, record: Instruction, index: int) -> None:
    """Account for a call on the way to a candidate: the callee may change much."""
    arch = state.arch
    if arch == "i386" and record.target is not None:
        following = record.address + record.size
        if record.target == following:
            _x86_push(state, _const(following, 4), index)
            return
        # ``mov reg, [esp]; ret`` is the thunk that loads the program counter.
        code = state.memory.read_memory(record.target, 4)
        if code and code[0] == 0x8B and code[2:4] == b"\x24\xc3" and code[1] & 0xC7 == 0x04:
            names = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
            state.registers[names[(code[1] >> 3) & 7]] = _const(following, 4)
            return
    if arch == "aarch64":
        arguments = [f"x{i}" for i in range(8)]
        volatile = [f"x{i}" for i in range(18)] + ["x30"]
        vectors = [f"v{i}" for i in range(32)]
    else:
        arguments = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"] if arch == "x86_64" else []
        volatile = _X86_VOLATILE[arch]
        vectors = [f"xmm{i}" for i in range(16 if arch == "x86_64" else 8)]
    # A callee handed the address of a local may rewrite it and what follows.
    lowest = None
    for family in arguments:
        value = _value(state.registers[family]) if family in state.registers else None
        if isinstance(value, _Ptr) and value.region == "sp":
            lowest = value.offset if lowest is None else min(lowest, value.offset)
    if arch == "i386" or lowest is not None:
        floor = lowest if lowest is not None else 0
        if arch == "i386":
            state.forget_memory()
        else:
            for key in [k for k in state.written if k[0] == "sp" and k[1] >= floor]:
                del state.written[key]
    state.clobber(volatile)
    state.clobber(f for f in vectors if f in state.registers)
    state.flags = None


def _execute(state: _State, record: Instruction, index: int) -> None:
    if not record.parsed:
        raise _Stop("unsupported")
    if state.arch == "aarch64":
        _a64_step(state, record, index)
    else:
        _x86_step(state, record, index)


class _Graph(FlowGraph):
    """The block graph with its natural loops."""

    def __init__(self, records: list, cfg: dict) -> None:
        if len(cfg["blocks"]) > MAX_FUNCTION_BLOCKS:
            raise ValueError("too many blocks")
        super().__init__(records, cfg)
        self.block_at = {records[b].address: i for i, (b, _e) in enumerate(self.bounds)}
        self.effects: dict[int, tuple] = {}
        self._loops()

    def _reaching(self, starts: list[int], stop: int) -> set[int]:
        """Blocks that reach ``starts`` without passing through ``stop``."""
        found: set[int] = set()
        work = [s for s in starts if s != stop]
        while work:
            node = work.pop()
            if node in found:
                continue
            found.add(node)
            work.extend(p for p in self.predecessors[node] if p != stop)
        return found

    def _loops(self) -> None:
        latches: dict[int, list[int]] = {}
        for node in self.idom:
            for child in self.successors[node]:
                if self.number[child] <= self.number[node] and self.dominates(child, node):
                    latches.setdefault(child, []).append(node)
        self.loops: dict[int, set[int]] = {}
        budget = 4 * MAX_FUNCTION_BLOCKS
        for header in sorted(latches):
            body = self._reaching(latches[header], header)
            body.add(header)
            budget -= len(body)
            if budget < 0:
                break
            self.loops[header] = body
        # The smallest loop holding each block.
        self.innermost: dict[int, int] = {}
        for header in sorted(self.loops, key=lambda h: (-len(self.loops[h]), h)):
            for node in self.loops[header]:
                self.innermost[node] = header

    def chain(self, target: int) -> list[int]:
        chain = [target]
        while chain[-1] != 0:
            chain.append(self.idom[chain[-1]])
        return chain[::-1]


_KEPT = frozenset({"rsp", "esp", "sp", "xzr", "rip"})
_FRAME = frozenset({"rsp", "esp", "sp", "rbp", "ebp", "x29"})


def _effects(records: list, graph: _Graph, block: int) -> tuple[frozenset, bool, bool]:
    """The registers one block writes, and whether it stores or calls."""
    found = graph.effects.get(block)
    if found is None:
        written: set = set()
        stores = calls = False
        for index in range(*graph.bounds[block]):
            record = records[index]
            if not record.parsed or record.kind in (
                InstructionKind.CALL,
                InstructionKind.INDIRECT_CALL,
            ):
                calls = True
            if any(a.direction is not MemoryDirection.READ for a in record.memory):
                stores = True
            written.update(_family(r) for r in record.regs_written if r.width)
        found = graph.effects[block] = (frozenset(written - _KEPT), stores or calls, calls)
    return found


def _forget(state: _State, records: list, graph: _Graph, region: set[int]) -> None:
    """Make unknown whatever the blocks of ``region`` may change."""
    written: set = set()
    memory = calls = False
    for block in region:
        changed, stores, calling = _effects(records, graph, block)
        written |= changed
        memory = memory or stores
        calls = calls or calling
    if calls:
        written |= state.registers.keys() - _FRAME
    state.clobber(written)
    if region:
        state.flags = None
    if memory:
        state.forget_memory()


def _enter(state: _State, records: list, graph: _Graph, target: int, budget: list) -> None:
    """Bring ``state`` to the entry of ``target`` along its dominators."""
    chain = graph.chain(target)
    on_chain = set(chain)
    for position, block in enumerate(chain):
        if position:
            above = chain[position - 1]
            between = graph._reaching(
                [p for p in graph.predecessors[block] if not graph.dominates(block, p)],
                above,
            )
            _forget(state, records, graph, between - {above})
        if block == target:
            return
        # A block that heads a loop is entered with what the loop changes
        # unknown, unless that loop is the one being left for the target.
        body = graph.loops.get(block)
        if body is not None and chain[position + 1] not in body:
            _forget(state, records, graph, body)
        elif body is not None:
            _forget(state, records, graph, body - on_chain)
        begin, end = graph.bounds[block]
        for index in range(begin, end):
            budget[0] -= 1
            if budget[0] < 0:
                raise _Stop("limit")
            record = records[index]
            if record.parsed and record.kind in (
                InstructionKind.COND_BRANCH,
                InstructionKind.JUMP,
                InstructionKind.INDIRECT_JUMP,
                InstructionKind.RETURN,
                InstructionKind.TRAP,
            ):
                continue
            if record.parsed and record.kind in (
                InstructionKind.CALL,
                InstructionKind.INDIRECT_CALL,
            ):
                _call(state, record, index)
                continue
            try:
                _execute(state, record, index)
            except _Stop as stop:
                if stop.reason == "limit":
                    raise
                state.clobber(
                    {_family(r) for r in record.regs_written if r.width and r.family != "rip"}
                )
                state.flags = None
                if any(a.direction is not MemoryDirection.READ for a in record.memory):
                    state.forget_memory()


def _run(state: _State, records: list, graph: _Graph, start: int, budget: list, visited: set):
    """Follow the code from ``start``. Returns the stop reason and the block."""
    block = start
    iterations: dict[int, int] = {}
    loaded_before = state.sources_loaded
    try:
        while True:
            visited.add(block)
            begin, end = graph.bounds[block]
            following = block + 1
            for index in range(begin, end):
                budget[0] -= 1
                if budget[0] < 0:
                    raise _Stop("limit")
                record = records[index]
                kind = record.kind
                if not record.parsed:
                    raise _Stop("unsupported")
                if kind is InstructionKind.OTHER:
                    _execute(state, record, index)
                elif kind is InstructionKind.COND_BRANCH:
                    if _branch(state, record):
                        following = graph.block_at.get(record.target)
                elif kind is InstructionKind.JUMP:
                    following = graph.block_at.get(record.target)
                elif kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL):
                    if state.arch == "i386" and record.target == record.address + record.size:
                        _call(state, record, index)
                    else:
                        raise _Stop("call")
                else:
                    raise _Stop("exit")
            if following is None or following >= len(graph.bounds):
                raise _Stop("exit")
            if following not in graph.successors[block]:
                raise _Stop("exit")
            if following in graph.loops and block in graph.loops[following]:
                iterations[following] = iterations.get(following, 0) + 1
                if iterations[following] > MAX_LOOP_ITERATIONS:
                    raise _Stop("limit")
                if iterations[following] == 2 and state.sources_loaded == loaded_before:
                    raise _Stop("nothing loaded")
            elif following in graph.loops:
                iterations[following] = 0
            block = following
    except _Stop as stop:
        return stop.reason, block


# ---------------------------------------------------------------------------
# Reading the result


def _segments(state: _State, graph: _Graph, stop_block: int):
    """Runs of adjacent written bytes that carry image data.

    Each run comes with the instruction that wrote its first byte, the innermost
    loop holding it and whether every writer had left its loop when the
    evaluation stopped.
    """
    block_of = {}
    for block, (begin, end) in enumerate(graph.bounds):
        for index in range(begin, end):
            block_of[index] = block

    def complete(writer: int) -> bool:
        header = graph.innermost.get(block_of[writer])
        return header is None or stop_block not in graph.loops[header]

    keys = sorted(state.written, key=lambda k: (k[0] is not None, k[0] or "", k[1]))
    run: list = []
    previous = None
    for key in [*keys, None]:
        entry = state.written[key] if key is not None else None
        adjacent = previous is not None and key == (previous[0], previous[1] + 1)
        usable = entry is not None and isinstance(entry[0][0], int)
        # The zero high byte of a widened character carries no source.
        data = usable and bool(entry[0][1])
        wide_zero = (
            usable and not data and entry[0][0] == 0 and adjacent and run and bool(run[-1][3][1])
        )
        if run and not (adjacent and (data or wide_zero)):
            writers = {item[2] for item in run}
            clipped = any(
                neighbour is not None
                and neighbour[1] in writers
                and not isinstance(neighbour[0][0], int)
                for neighbour in (
                    state.written.get((run[0][0], run[0][1] - 1)),
                    state.written.get((previous[0], previous[1] + 1)),
                )
            )
            if not clipped:
                finished = all(complete(writer) for writer in writers)
                header = graph.innermost.get(block_of[run[0][2]])
                yield [item[3] for item in run], run[0][2], header, finished
            run = []
        if data or wide_zero:
            run.append((key[0], key[1], entry[1], entry[0]))
        previous = key


def _pieces(cells: list):
    """Split a segment at its terminators into ``(start, end, wide, ended)``."""
    data = [cell[0] for cell in cells]
    size = len(data)
    wide = size >= 2 * MIN_DECODED_LEN and sum(1 for b in data[1::2] if b == 0) >= size // 4
    step = 2 if wide else 1
    start = 0
    for i in range(0, size - step + 1, step):
        if not any(data[i : i + step]):
            yield start, i, wide, True
            start = i + step
    if start < size:
        yield start, size - (size - start) % step, wide, False


def _source_of(cells: list, stride: int) -> list[int]:
    """Image addresses that advance with the output, one for every ``stride`` bytes."""
    found = []
    for first in sorted(cells[0][1]):
        if first < 0:
            continue
        if all(first + i // stride in cells[i][1] for i in range(0, len(cells), stride)):
            found.append(first)
    return found


def _describe(state: _State, cells: list, wide: bool, ended: bool) -> dict | None:
    """The report entry for one decoded piece, or None when it does not qualify."""
    data = bytes(cell[0] for cell in cells)
    decoded = _decode_run(("", 0, data))
    if decoded is None or len(decoded["value"]) < MIN_DECODED_LEN:
        return None
    value, encoding = decoded["value"], decoded["encoding"]
    if not ended and len(value) * (2 if encoding == "utf-16le" else 1) < len(data) - 1:
        return None
    operations = frozenset().union(*(cell[2] for cell in cells))
    if not operations.intersection(_TRANSFORM_OPS):
        return None
    unit = 2 if encoding == "utf-16le" else 1
    for stride in (1, 2) if unit == 2 else (1,):
        for source in _source_of(cells, stride):
            length = len(data) // stride
            raw = [state.image(source + i) for i in range(length)]
            if None in raw:
                continue
            raw = bytes(raw)
            readings = (raw.decode("latin-1"), raw.decode("utf-16-le", errors="replace"))
            if any(value.casefold() in reading.casefold() for reading in readings):
                continue
            output = data[::stride]
            step = unit // stride or 1
            units = range(0, length, step)
            changed = sum(1 for i in units if output[i : i + step] != raw[i : i + step])
            if 2 * changed < len(units):
                continue
            return _entry(state, value, encoding, source, raw, output, operations)
    return None


def _entry(state, value, encoding, source, raw, output, operations) -> dict:
    names = [op for op in _TRANSFORM_OPS if op in operations]
    if "not" in names and "xor" in names:
        names.remove("not")
    # A compiler writes one subtraction as an addition of the complement, and one
    # rotation as two shifts, sometimes both forms in one function.
    if "add" in names and "sub" in names:
        names.remove("sub")
    if "rotate" in names:
        names = [n for n in names if n not in ("rol", "ror")]
    entry = {
        "value": value,
        "encoding": encoding,
        "source": hex(source),
        "length": len(raw),
        "operation": "+".join(names),
    }
    if len(names) == 1 and names[0] in ("xor", "add", "sub"):
        if key := _repeating_key(raw, output, names[0]):
            entry["key"] = key
    if not state.memory.is_read_only(source, len(raw)):
        entry["source_writable"] = True
    return entry


def _repeating_key(raw: bytes, output: bytes, operation: str) -> str | None:
    """The shortest repeating key, at most half the data, that maps one to the other."""
    pairs = zip(raw, output, strict=True)
    if operation == "xor":
        stream = bytes(a ^ b for a, b in pairs)
    elif operation == "add":
        stream = bytes((b - a) & 0xFF for a, b in pairs)
    else:
        stream = bytes((a - b) & 0xFF for a, b in pairs)
    for period in range(1, min(32, len(stream) // 2) + 1):
        if stream[period:] == stream[:-period]:
            return stream[:period].hex()
    return None


# ---------------------------------------------------------------------------
# Finding candidates


_X86_TRANSFORMS = frozenset(
    {"xor", "add", "sub", "not", "neg", "rol", "ror", "inc", "dec", "lea", "pxor", "xorps",
     "xorpd", "vpxor", "vxorps", "paddb", "psubb", "paddw", "psubw", "vpaddb", "vpsubb",
     "vpaddw", "vpsubw", "shl", "shr"}
)  # fmt: skip
_A64_TRANSFORMS = frozenset({"eor", "add", "sub", "mvn", "neg", "ror", "eon", "orr", "lsr"})
# Transforms rare enough to look for outside a loop.
_STRAIGHT_TRANSFORMS = frozenset(
    {"xor", "not", "pxor", "xorps", "vpxor", "vxorps", "paddb", "psubb", "vpaddb", "vpsubb",
     "eor", "mvn", "eon", "rol", "ror"}
)  # fmt: skip
_STRAIGHT_VECTOR_ONLY = frozenset({"add", "sub"})

_LOADS, _STORES, _CHANGES, _UNUSUAL = 1, 2, 4, 8


def _traits(record: Instruction) -> int:
    traits = 0
    for access in record.memory:
        if access.direction is MemoryDirection.READ:
            # The pops and returns of an epilogue load nothing of interest.
            if access.writeback is WritebackMode.NONE or record.arch == "aarch64":
                traits |= _LOADS
        elif access.direction is MemoryDirection.WRITE:
            traits |= _STORES
        elif access.direction is MemoryDirection.READ_WRITE:
            traits |= _LOADS | _STORES
    name = record.mnemonic
    if name in _X86_TRANSFORMS or name in _A64_TRANSFORMS:
        zeroing = not record.regs_read or all(r.family in ("rsp", "esp", "sp")
                                              for r in record.regs_read)  # fmt: skip
        if not zeroing:
            traits |= _CHANGES
            if name in _STRAIGHT_TRANSFORMS or (
                name in _STRAIGHT_VECTOR_ONLY
                and record.regs_written
                and record.regs_written[0].family.startswith("v")
                and record.regs_written[0].name[:1] == "v"
            ):
                traits |= _UNUSUAL
    return traits


def _names_image(record: Instruction) -> bool:
    """Whether the instruction can put an image address in the function's hands."""
    if record.pc_relative_target is not None or record.mnemonic in ("adr", "adrp"):
        return True
    for access in (*record.memory, record.address_operand):
        if access is None:
            continue
        if access.pc_relative_address is not None:
            return True
        # An absolute or position independent data reference.
        if record.arch != "aarch64" and abs(access.displacement) >= 0x1000:
            return True
    if record.arch == "aarch64":
        return False
    return any(immediate.value >= 0x1000 for immediate in record.immediates)


def _candidates(records: list, graph: _Graph, traits: list[int]) -> list[int]:
    """Blocks to evaluate from: loop headers first, then straight-line blocks."""

    def combined(block: int) -> int:
        begin, end = graph.bounds[block]
        result = 0
        for index in range(begin, end):
            result |= traits[index]
        return result

    per_block = {block: combined(block) for block in graph.idom}

    def size(block: int) -> int:
        begin, end = graph.bounds[block]
        return end - begin

    # Instructions on the way from the entry to each block.
    prefix = {0: 0}
    for block in sorted(graph.idom, key=lambda b: graph.number[b])[1:]:
        above = graph.idom[block]
        prefix[block] = prefix[above] + size(above)
    calling = {
        block
        for block in graph.idom
        if any(
            records[i].kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL)
            for i in range(*graph.bounds[block])
        )
    }
    needed = _LOADS | _STORES | _CHANGES
    found = []
    # Outer loops first: an evaluation that passes through an inner one covers it.
    for header in sorted(graph.loops, key=lambda h: graph.number[h]):
        body = graph.loops[header]
        if prefix[header] > MAX_PREFIX_INSTRUCTIONS:
            continue
        if sum(size(block) for block in body) > MAX_LOOP_BODY_INSTRUCTIONS:
            continue
        total = 0
        for block in body:
            total |= per_block[block]
        if total & needed != needed:
            continue
        # A call every iteration makes ends the evaluation in the first one.
        latches = [p for p in graph.predecessors[header] if p in body]
        if any(all(graph.dominates(block, p) for p in latches) for block in body & calling):
            continue
        found.append(header)
    in_loop = set().union(*graph.loops.values()) if graph.loops else set()
    straight = _LOADS | _STORES | _UNUSUAL
    for block in sorted(graph.idom, key=lambda b: graph.number[b]):
        if block in in_loop or prefix[block] > MAX_PREFIX_INSTRUCTIONS:
            continue
        if per_block[block] & straight == straight:
            found.append(block)
    return found


def recover_decoded_strings(records: list[Instruction], cfg: dict, memory=None) -> list[dict]:
    """Return the strings one function's decoding loops produce."""
    if memory is None or not records or len(records) > MAX_FUNCTION_RECORDS:
        return []
    arch = records[0].arch
    if arch not in _ARCHITECTURES or not isinstance(cfg, dict):
        return []
    loops = cfg.get("loop_count")
    present = 0
    # Cheap facts first: the source is image data, so the function must name an
    # image address, and a decoder loads, transforms and stores.
    needed = _LOADS | _STORES | (_CHANGES if loops else _UNUSUAL)
    image = False
    for record in records:
        present |= _traits(record)
        image = image or _names_image(record)
        if image and present & needed == needed:
            break
    else:
        return []
    spent = getattr(memory, "decoded_string_steps", 0)
    if spent >= MAX_STEPS_PER_BINARY:
        return []
    try:
        graph = _Graph(records, cfg)
    except (KeyError, IndexError, TypeError, ValueError):
        return []
    traits = [_traits(record) for record in records]
    allowance = min(MAX_STEPS_PER_FUNCTION, MAX_STEPS_PER_BINARY - spent)
    budget = [allowance]
    pages: dict = {}
    visited: set[int] = set()
    found: dict[tuple, dict] = {}
    evaluated = 0
    for start in _candidates(records, graph, traits):
        if start in visited or budget[0] <= 0:
            continue
        evaluated += 1
        if evaluated > MAX_CANDIDATES_PER_FUNCTION:
            break
        state = _State(arch, memory, pages)
        try:
            _enter(state, records, graph, start, budget)
        except _Stop:
            continue
        reason, stop_block = _run(state, records, graph, start, budget, visited)
        _collect(state, records, graph, reason, stop_block, found)
    memory.decoded_string_steps = spent + allowance - max(budget[0], 0)
    results = sorted(found.values(), key=lambda e: (int(e["at"], 16), int(e["source"], 16)))
    return results[:MAX_STRINGS_PER_FUNCTION]


def _collect(state, records, graph, reason, stop_block, found) -> None:
    for cells, writer, header, finished in _segments(state, graph, stop_block):
        at = records[graph.bounds[header][0]].address if header is not None else None
        for start, end, wide, ended in _pieces(cells):
            # A loop still running keeps nothing, unless it stopped at a call
            # after writing a terminated string, as a loop over many strings does.
            if not finished and not (reason == "call" and ended):
                continue
            # An evaluation cut short by an instruction it cannot read keeps only
            # the strings that reached their terminator.
            if reason in ("unsupported", "unknown", "lookup", "limit") and not ended:
                continue
            if end - start < MIN_DECODED_LEN:
                continue
            entry = _describe(state, cells[start:end], wide, ended)
            if entry is None:
                continue
            entry["at"] = hex(at if at is not None else records[writer].address)
            key = (entry["source"], entry["encoding"])
            if key not in found or len(entry["value"]) > len(found[key]["value"]):
                found[key] = entry


def built_or_decoded_strings(metadata: dict) -> list:
    """The strings an image only has at run time, built on the stack or decoded.

    Neither kind appears in a section scan, so a review that reads one as
    string evidence reads both. A value one function yields both ways is listed
    once.
    """
    entries: list = []
    seen: set = set()
    for key in ("stack_strings", "decoded_strings"):
        for entry in metadata.get(key) or []:
            if isinstance(entry, dict):
                identity = (entry.get("value"), entry.get("function"))
                if key == "decoded_strings" and identity in seen:
                    continue
                seen.add(identity)
            entries.append(entry)
    return entries


def summarize_decoded_strings(disassembled_functions: dict) -> list[dict]:
    """Return the decoded strings of every function, by address."""
    collected = []
    for key, function in (disassembled_functions or {}).items():
        if not isinstance(function, dict):
            continue
        entries = function.get("decoded_strings")
        if not entries:
            continue
        address = str(function.get("address") or "0x0")
        try:
            order = int(address, 16)
        except ValueError:
            continue
        for entry in entries:
            collected.append(
                (
                    order,
                    int(entry.get("at", "0x0"), 16),
                    str(key),
                    {**entry, "function": function.get("name", ""), "address": address},
                )
            )
    summary = []
    seen = set()
    for *_order, entry in sorted(collected, key=lambda item: item[:3]):
        identity = (entry.get("value"), entry.get("source"), entry.get("encoding"))
        if identity in seen:
            continue
        seen.add(identity)
        summary.append(entry)
        if len(summary) >= MAX_DECODED_STRINGS:
            break
    return summary
