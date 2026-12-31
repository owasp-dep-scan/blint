# SPDX-License-Identifier: Apache-2.0
"""Lays a COFF object out as an in-memory PE so that its code can be decoded.

The functions of an object cannot be read in place. Each function usually has
a section of its own that starts at offset zero, and every reference to
another section or to an undefined symbol is a relocation whose bytes are
still a placeholder. This module does the part of a linker's work that the
decoding needs, on copies of the section bytes:

1. The loaded sections get addresses, in file order and grouped by permission.
2. Every undefined symbol the code or data refers to gets a pointer-sized slot
   in an import table.
3. The relocations are applied with the addends stored in the section bytes.

The result is written as PE bytes and parsed by LIEF, so the disassembler, the
call naming and the string recovery read it through the same code as any PE.
Nothing is written to disk, and nothing is added to the object's code: a
direct call to an undefined symbol lands on the symbol's slot, where a linker
would have placed a jump thunk.

The addresses are an invention of this module. They are the same on every run,
they never overlap, and they are not where the code is loaded when it runs.
"""

import bisect
import contextlib
import re
import struct
from collections import Counter
from collections.abc import Callable, Iterator
from enum import Enum
from itertools import accumulate, pairwise
from typing import Any, BinaryIO, NamedTuple

import lief

from blint.lib.binary_coff import (
    IMPORT_PREFIX,
    CoffSymbol,
    SectionHeader,
    SymbolTableReader,
    import_entry,
    read_coff_header,
    read_section_headers,
)
from blint.lib.disassembler import CodeRange, disassemble_functions
from blint.lib.funcdisc.complete import MAX_PROLOGUE_CANDIDATES, find_pe_gap_candidates
from blint.lib.import_attribution import UNATTRIBUTED_LIBRARY
from blint.lib.memsafe.model import SectionPlace
from blint.logger import LOG

# Reasons recorded in ``disassembly_skipped`` for an object that was not laid
# out, which analysis_coverage.degradations repeats.
MACHINE_NOT_SUPPORTED = "coff_machine_not_supported"
LAYOUT_FAILED = "coff_layout_failed"

# Below 4 GiB, so that a 32-bit absolute relocation of an x86-64 object has a
# value, and with the whole layout below 2 GiB, so that no address is negative
# as a signed 32-bit number. A round number would collide with common flag
# constants such as GENERIC_ALL.
IMAGE_BASE = 0x2B000000
_LAYOUT_LIMIT = 0x40000000
_SECTION_ALIGNMENT = 0x1000
_FILE_ALIGNMENT = 0x200
# The addresses are not real, so a larger alignment would only add padding.
_MAX_ALIGNMENT = 64
_COMMON_ALIGNMENT = 16
_RELOCATION_SIZE = 10

_MACHINE_I386 = 0x014C
_MACHINE_AMD64 = 0x8664
MACHINE_ARM64 = 0xAA64

_SCN_CODE = 0x00000020
_SCN_INITIALIZED_DATA = 0x00000040
_SCN_UNINITIALIZED_DATA = 0x00000080
_SCN_LNK_INFO = 0x00000200
_SCN_LNK_REMOVE = 0x00000800
_SCN_DISCARDABLE = 0x02000000
_SCN_EXECUTE = 0x20000000
_SCN_READ = 0x40000000
_SCN_WRITE = 0x80000000

# PE32+ marks an import by ordinal with the highest bit of its entry.
_ORDINAL = (1 << 63).to_bytes(8, "little")
# The Itanium names of operator new and delete with an unsigned long long size.
_SIZE_T_OPERATOR_RE = re.compile(r"_Z(?:nw|na|dlPv|daPv)y")
_REL_SECREL = {_MACHINE_I386: 0x0B, _MACHINE_AMD64: 0x0B, MACHINE_ARM64: 0x08}
# Types of x86-64.
REL_ADDR64, REL_ADDR32, REL_ADDR32NB, REL_SECTION, REL_SECREL = 0x01, 0x02, 0x03, 0x0A, 0x0B
_RELATIVE_KINDS = range(0x04, 0x0A)  # REL32, and REL32_1 to REL32_5
_I386_REL32 = 0x14
_ARM64_BRANCH26 = 0x03
_ARM64_PAGEOFFSET_12A = 0x06
_ARM64_PAGEOFFSET_12L = 0x07


class FieldForm(str, Enum):
    """What a relocated field holds. The value is how a trace marks it."""

    ADDRESS = ""
    # The distance from the end of the instruction or of the field.
    RELATIVE = "relative"
    IMAGE_RELATIVE = "imagerel"
    SECTION = "section"
    SECTION_RELATIVE = "secrel"
    # AArch64 only: the distance of a branch, the distance in an ``adr``, the
    # 4 KiB page in an ``adrp``, the low 12 bits of an address, and the low
    # and high 12 bits of an offset into the linked section.
    BRANCH = "branch"
    ADR = "adr"
    PAGE = "page"
    PAGE_OFFSET = "pageoffset"
    SECTION_RELATIVE_LOW = "secrel_low"
    SECTION_RELATIVE_HIGH = "secrel_high"


_NOTED_FORMS = {
    FieldForm.IMAGE_RELATIVE,
    FieldForm.SECTION,
    FieldForm.SECTION_RELATIVE,
    FieldForm.PAGE,
    FieldForm.PAGE_OFFSET,
    FieldForm.SECTION_RELATIVE_LOW,
    FieldForm.SECTION_RELATIVE_HIGH,
}
_FIELD_FORMS = {
    # Only those that ``fields`` has without ``for_analysis``.
    _MACHINE_I386: {
        0x06: FieldForm.ADDRESS,
        0x07: FieldForm.IMAGE_RELATIVE,
    },
    _MACHINE_AMD64: {
        REL_ADDR64: FieldForm.ADDRESS,
        REL_ADDR32: FieldForm.ADDRESS,
        REL_ADDR32NB: FieldForm.IMAGE_RELATIVE,
        **dict.fromkeys(_RELATIVE_KINDS, FieldForm.RELATIVE),
        REL_SECTION: FieldForm.SECTION,
        REL_SECREL: FieldForm.SECTION_RELATIVE,
    },
    MACHINE_ARM64: {
        0x01: FieldForm.ADDRESS,
        0x02: FieldForm.IMAGE_RELATIVE,
        _ARM64_BRANCH26: FieldForm.BRANCH,
        0x04: FieldForm.PAGE,
        0x05: FieldForm.ADR,
        _ARM64_PAGEOFFSET_12A: FieldForm.PAGE_OFFSET,
        _ARM64_PAGEOFFSET_12L: FieldForm.PAGE_OFFSET,
        0x08: FieldForm.SECTION_RELATIVE,
        0x09: FieldForm.SECTION_RELATIVE_LOW,
        0x0A: FieldForm.SECTION_RELATIVE_HIGH,
        0x0B: FieldForm.SECTION_RELATIVE_LOW,
        0x0D: FieldForm.SECTION,
        0x0E: FieldForm.ADDRESS,
        0x0F: FieldForm.BRANCH,
        0x10: FieldForm.BRANCH,
        0x11: FieldForm.RELATIVE,
    },
}
# The machines whose layout data-flow analysis can use.
_ANALYSIS_MACHINES = frozenset({_MACHINE_AMD64, MACHINE_ARM64})
# The forms that put a number of the layout itself into an instruction. In the
# others the number is a distance, a part of an address or a place in a section.
LAYOUT_NUMBER_FORMS = frozenset({FieldForm.ADDRESS, FieldForm.IMAGE_RELATIVE})
_OPCODE_LEA = 0x8D

_SYM_ABSOLUTE = -1
_CLASS_EXTERNAL = 2
_UNWIND_SECTION = ".pdata"
_UNWIND_ENTRY_SIZE = 12
_CLASS_WEAK_EXTERNAL = 105
# Where the definitions of weak external symbols are said to be, relative to
# the image base, when the layout is for analysis: behind every section.
_WEAK_START = _LAYOUT_LIMIT + 0x1000000
_WEAK_ROOM = 16
_IMAGE_BASE_SYMBOL = "__ImageBase"

# Three pointer relocations in a row, with no byte between them, cannot be
# operands: no instruction holds more than two adjacent 32-bit fields.
_MIN_POINTER_TABLE_ENTRIES = 3

_ACTIVE_RANGE = "code"
_TRIPLES = {
    _MACHINE_I386: "i686-pc-windows-msvc",
    _MACHINE_AMD64: "x86_64-pc-windows-msvc",
    MACHINE_ARM64: "aarch64-pc-windows-msvc",
}

# The three 32-bit x86 decorations that state an argument size: stdcall
# ``_name@8``, fastcall ``@name@8`` and vectorcall ``name@@8``.
_I386_DECORATION_RE = re.compile(r"(?P<kind>[_@]?)[^@?]+(?P<at>@{1,2})(?P<count>\d{1,5})")


# An AArch64 operand in brackets is always a memory read, and starts with x.
_CALLEE_OPERAND_RE = re.compile(r"#?-?\d|\[(?!x\d|sp)")


# A number in a listing. The minus sign of a displacement is an operator.
_LISTED_NUMBER_RE = re.compile(r"(?<![\w.])(?:- ?)?\d+(?![\w.])")


class RelocationError(Exception):
    """A relocation that cannot be applied. The message is the counted reason."""


class _Target(NamedTuple):
    """Where a relocation's symbol was placed."""

    address: int
    # The one-based section number and the offset in it, None for a symbol
    # that is not in a section of the object.
    section_index: int | None = None
    section_offset: int | None = None


class RelocatedField(NamedTuple):
    """A field that holds what a relocation put there."""

    kind: int
    size: int
    symbol: int
    target: _Target
    # How far from the symbol the field refers to, None for a section number.
    offset: int | None
    # Whether that is still inside what the symbol names.
    inside: bool
    # Whether the symbol is a number, which no layout or linker changes.
    constant: bool
    form: FieldForm

    @property
    def is_address(self) -> bool:
        return self.form is FieldForm.ADDRESS

    @property
    def is_relative(self) -> bool:
        return self.form is FieldForm.RELATIVE


class _Site(NamedTuple):
    """One relocation being applied to a copy of its section's bytes."""

    data: bytearray
    offset: int
    address: int
    target: _Target


# Relocation arithmetic. The rules are those of Microsoft's "PE Format"
# specification, section "COFF Relocations (Object Only)".


def _field(site: _Site, size: int) -> int:
    return int.from_bytes(site.data[site.offset : site.offset + size], "little")


def _store(site: _Site, size: int, value: int, signed: bool = False) -> None:
    low, high = (-(1 << (size * 8 - 1)), 1 << (size * 8 - 1)) if signed else (0, 1 << (size * 8))
    if not low <= value < high:
        raise RelocationError("out_of_range")
    site.data[site.offset : site.offset + size] = (value & ((1 << (size * 8)) - 1)).to_bytes(
        size, "little"
    )


def _sign_extend(value: int, bits: int) -> int:
    return value - (1 << bits) if value >> (bits - 1) & 1 else value


def _absolute(size: int, base: int = 0, wraps: bool = False) -> Callable[[_Site], None]:
    """The target's address, or its distance from the image base.

    ``wraps`` is for DIR32 of 32-bit x86, where addresses are computed modulo
    2**32: ``table[i - 0x40000000]`` is encoded with an addend that takes the
    sum below zero, and linkers accept it.
    """

    def apply(site: _Site) -> None:
        addend = _sign_extend(_field(site, size), size * 8)
        value = site.target.address - base + addend
        _store(site, size, value & ((1 << (size * 8)) - 1) if wraps else value)

    return apply


def _relative(trailing: int) -> Callable[[_Site], None]:
    """A 32-bit distance from the end of the field plus ``trailing`` bytes."""

    def apply(site: _Site) -> None:
        addend = _sign_extend(_field(site, 4), 32)
        _store(site, 4, site.target.address + addend - (site.address + 4 + trailing), signed=True)

    return apply


def _section_place(site: _Site) -> tuple[int, int]:
    if site.target.section_index is None or site.target.section_offset is None:
        raise RelocationError("target_unavailable")
    return site.target.section_index, site.target.section_offset


def _section_number(site: _Site) -> None:
    _store(site, 2, _section_place(site)[0] + _field(site, 2))


def _section_relative(site: _Site) -> None:
    _store(site, 4, _section_place(site)[1] + _sign_extend(_field(site, 4), 32))


def _branch(bits: int, shift: int) -> Callable[[_Site], None]:
    """An AArch64 branch: a word distance in ``bits`` bits at ``shift``."""

    def apply(site: _Site) -> None:
        word = _field(site, 4)
        mask = (1 << bits) - 1
        addend = _sign_extend(word >> shift & mask, bits) * 4
        distance = site.target.address + addend - site.address
        if distance % 4 or not -(1 << (bits + 1)) <= distance < 1 << (bits + 1):
            raise RelocationError("out_of_range")
        _store(site, 4, word & ~(mask << shift) | (distance >> 2 & mask) << shift)

    return apply


def _adr(page_bits: int) -> Callable[[_Site], None]:
    """An AArch64 ``adr`` (0 page bits) or ``adrp`` (12). The addend is in bytes."""

    def apply(site: _Site) -> None:
        word = _field(site, 4)
        addend = _sign_extend((word >> 29 & 0x3) | (word >> 3 & 0x1FFFFC), 21)
        value = (site.target.address + addend >> page_bits) - (site.address >> page_bits)
        if not -(1 << 20) <= value < 1 << 20:
            raise RelocationError("out_of_range")
        word &= ~(0x3 << 29 | 0x7FFFF << 5)
        _store(site, 4, word | (value & 0x3) << 29 | (value >> 2 & 0x7FFFF) << 5)

    return apply


def _access_scale(word: int) -> int:
    """The bits by which an AArch64 load or store shifts its 12-bit immediate.

    The top two bits of the instruction give them, and a 128-bit vector
    register adds four.
    """
    return (word >> 30) + (4 if word & 0x04800000 == 0x04800000 else 0)


def _low_12(place: Callable[[_Site], int], load: bool = False) -> Callable[[_Site], None]:
    """The 12-bit immediate of an AArch64 ``add``, or of a load or store."""

    def apply(site: _Site) -> None:
        word = _field(site, 4)
        scale = _access_scale(word) if load else 0
        value = place(site) + ((word >> 10 & 0xFFF) << scale) & 0xFFF
        if value & ((1 << scale) - 1):
            raise RelocationError("out_of_range")
        _store(site, 4, word & ~(0xFFF << 10) | (value >> scale) << 10)

    return apply


def _section_relative_high_12(site: _Site) -> None:
    """Bits 12 to 23 of the section offset, in the immediate of an ``add``."""
    word = _field(site, 4)
    value = (_section_place(site)[1] >> 12) + (word >> 10 & 0xFFF)
    if value > 0xFFF:
        raise RelocationError("out_of_range")
    _store(site, 4, word & ~(0xFFF << 10) | value << 10)


def _address(site: _Site) -> int:
    return site.target.address


def _offset(site: _Site) -> int:
    return _section_place(site)[1]


# Relocation type to the function that applies it and the size of its field.
# Type zero (IMAGE_REL_*_ABSOLUTE) is defined to do nothing on every machine.
_Rule = tuple[Callable[[_Site], None], int]
_RELOCATIONS: dict[int, dict[int, _Rule]] = {
    _MACHINE_AMD64: {
        0x01: (_absolute(8), 8),  # ADDR64
        0x02: (_absolute(4), 4),  # ADDR32
        0x03: (_absolute(4, IMAGE_BASE), 4),  # ADDR32NB
        **{0x04 + n: (_relative(n), 4) for n in range(6)},  # REL32, REL32_1 to REL32_5
        0x0A: (_section_number, 2),  # SECTION
        0x0B: (_section_relative, 4),  # SECREL
    },
    _MACHINE_I386: {
        0x06: (_absolute(4, wraps=True), 4),  # DIR32
        0x07: (_absolute(4, IMAGE_BASE), 4),  # DIR32NB
        0x0A: (_section_number, 2),  # SECTION
        0x0B: (_section_relative, 4),  # SECREL
        0x14: (_relative(0), 4),  # REL32
    },
    MACHINE_ARM64: {
        0x01: (_absolute(4), 4),  # ADDR32
        0x02: (_absolute(4, IMAGE_BASE), 4),  # ADDR32NB
        0x03: (_branch(26, 0), 4),  # BRANCH26
        0x04: (_adr(12), 4),  # PAGEBASE_REL21
        0x05: (_adr(0), 4),  # REL21
        0x06: (_low_12(_address), 4),  # PAGEOFFSET_12A
        0x07: (_low_12(_address, load=True), 4),  # PAGEOFFSET_12L
        0x08: (_section_relative, 4),  # SECREL
        0x09: (_low_12(_offset), 4),  # SECREL_LOW12A
        0x0A: (_section_relative_high_12, 4),  # SECREL_HIGH12A
        0x0B: (_low_12(_offset, load=True), 4),  # SECREL_LOW12L
        0x0D: (_section_number, 2),  # SECTION
        0x0E: (_absolute(8), 8),  # ADDR64
        0x0F: (_branch(19, 5), 4),  # BRANCH19
        0x10: (_branch(14, 5), 4),  # BRANCH14
        0x11: (_relative(0), 4),  # REL32
    },
}
# The types whose field is a whole pointer, with the size of the field. A
# compiler's jump table is a run of these.
_POINTER_TYPES = {
    _MACHINE_AMD64: {0x01: 8, 0x02: 4, 0x03: 4},
    _MACHINE_I386: {0x06: 4, 0x07: 4},
    MACHINE_ARM64: {0x01: 4, 0x02: 4, 0x0E: 8},
}


def _arm64_addend(kind: int, data: bytearray, offset: int) -> int:
    """The addend that an ARM64 relocation finds in its field, in bytes.

    Those of the 12-bit fields are the low bits of the distance only.
    """
    form = _FIELD_FORMS[MACHINE_ARM64].get(kind)
    if form is None:
        return 0
    size = _RELOCATIONS[MACHINE_ARM64][kind][1]
    if not 0 <= offset <= len(data) - size:
        return 0
    word = int.from_bytes(data[offset : offset + size], "little")
    if form is FieldForm.BRANCH:
        bits, shift = {_ARM64_BRANCH26: (26, 0), 0x0F: (19, 5), 0x10: (14, 5)}[kind]
        return _sign_extend(word >> shift & (1 << bits) - 1, bits) * 4
    if form in (FieldForm.PAGE, FieldForm.ADR):
        return _sign_extend((word >> 29 & 0x3) | (word >> 3 & 0x1FFFFC), 21)
    if form is FieldForm.SECTION_RELATIVE_HIGH:
        return (word >> 10 & 0xFFF) << 12
    if form in (FieldForm.PAGE_OFFSET, FieldForm.SECTION_RELATIVE_LOW):
        is_add = kind in (_ARM64_PAGEOFFSET_12A, 0x09)
        return (word >> 10 & 0xFFF) << (0 if is_add else _access_scale(word)) & 0xFFF
    return _sign_extend(word, size * 8)


# How many instructions behind an ``add`` of a symbol's address are looked at.
_ACCESS_WINDOW = 16


def _general_destinations(word: int) -> tuple[int, ...]:
    """The general registers that an AArch64 instruction may write.

    A base register that a load or store updates is left out, because such an
    instruction is an access through that register. A register that only some
    instructions of a group write counts for the whole group.
    """
    first, second, status = word & 0x1F, word >> 10 & 0x1F, word >> 16 & 0x1F
    is_vector = word >> 26 & 1
    if word & 0x0A000000 == 0x08000000:  # Loads and stores.
        if is_vector:
            return ()
        group, loads = word >> 27 & 0x7, word >> 22 & 0x3
        if group == 0b001:
            # Exclusive accesses write a status, and a compare and swap writes
            # the register, or the pair, that it compares with. Every unused
            # field holds 31, which is no register that could hold an address.
            found = (status, status | 1)
            return (*found, first, second) if loads & 1 else found
        if group == 0b101:
            return (first, second) if loads & 1 else ()
        if group == 0b011 and not word >> 24 & 1:
            return () if word >> 30 == 3 else (first,)  # A literal, or prfm.
        if group == 0b111:
            has_offset = word >> 24 & 1 or not word >> 21 & 1 or second & 0x3 == 0b10
            if not has_offset:
                return (first,)  # An atomic operation or an authenticated load.
            if word >> 30 == 3 and loads == 2:
                return ()  # prfm, whose field says what to fetch.
        return (first,) if loads else ()
    if word & 0x0E000000 == 0x0E000000:
        # Vector and floating-point instructions. Only conversions to an
        # integer and moves out of a vector register write a general one.
        converts = word & 0x5F20FC00 == 0x1E200000 or word & 0x5F200000 == 0x1E000000
        moves = word & 0xBFE0FC00 in (0x0E002C00, 0x0E003C00)
        return (first,) if moves or converts and word >> 16 & 0x7 in (0, 1, 4, 5, 6) else ()
    if word >> 24 == 0xD5:
        return (first,) if word >> 21 & 1 else ()  # Of these, mrs has a result.
    if word & 0x1FE00000 == 0x1A400000:
        return ()  # A conditional compare has condition flags in that field.
    return (first,)


def _is_accessed(data: bytearray, offset: int) -> bool:
    """Whether AArch64 code accesses the memory at an address it just computed.

    The instruction at ``offset`` writes the address of a symbol to a register.
    A load or store with that register as its base, before the register is
    written again and before the code branches, accesses the symbol itself.
    """
    if not 0 <= offset < len(data):
        return False
    register = data[offset] & 0x1F
    end = min(len(data) - 3, offset + 4 * (_ACCESS_WINDOW + 1))
    for position in range(offset + 4, end, 4):
        word = int.from_bytes(data[position : position + 4], "little")
        # A load from a literal pool has a distance where others have the base.
        is_literal = word & 0x3B000000 == 0x18000000
        if word & 0x0A000000 == 0x08000000 and not is_literal and word >> 5 & 0x1F == register:
            return True
        is_branch = word & 0x1C000000 == 0x14000000 and word >> 24 != 0xD5
        if is_branch or register in _general_destinations(word):
            return False
    return False


def apply_relocation(
    machine: int, kind: int, data: bytearray, offset: int, address: int, target: _Target
) -> None:
    """Apply one relocation to ``data``, whose byte at ``offset`` is at ``address``.

    Raises RelocationError, leaving the bytes as they are, when the type is
    not one of those above, the field does not lie in ``data``, or the result
    does not fit the field.
    """
    if kind == 0:
        return
    rule = _RELOCATIONS[machine].get(kind)
    if rule is None:
        raise RelocationError("unknown_type")
    apply, size = rule
    if not 0 <= offset <= len(data) - size:
        raise RelocationError("site_outside_section")
    apply(_Site(data, offset, address, target))


class _Section:
    """A loaded section of the object and the copy of its bytes."""

    def __init__(self, header: SectionHeader, handle: BinaryIO):
        self.index = header.index
        self.flags = header.flags
        self.declared_size = header.raw_size
        self.size = header.raw_size
        self.data = bytearray()
        if self.group != ".bss":
            self.size = header.available_size
            if self.size:
                handle.seek(header.raw_offset)
                self.data = bytearray(handle.read(self.size))
        # Relocation offsets are relative to this. Compilers write zero.
        self.virtual_address = header.virtual_address
        handle.seek(header.relocation_offset)
        self._relocations = handle.read(header.available_relocations * _RELOCATION_SIZE)
        alignment = self.flags >> 20 & 0xF
        self.alignment = min(1 << max(alignment - 1, 0), _MAX_ALIGNMENT)
        # Relative to the image base.
        self.address = 0

    def relocations(self) -> Iterator[tuple[int, int, int]]:
        """The ``(offset, symbol index, type)`` records of the section.

        They are read from the file because LIEF reports every type it does
        not list as the same value.
        """
        for address, index, kind in struct.iter_unpack("<IIH", self._relocations):
            yield address - self.virtual_address, index, kind

    @property
    def is_code(self) -> bool:
        return bool(self.flags & (_SCN_CODE | _SCN_EXECUTE))

    @property
    def group(self) -> str:
        if self.is_code:
            return ".text"
        if self.flags & _SCN_UNINITIALIZED_DATA:
            return ".bss"
        return ".data" if self.flags & _SCN_WRITE else ".rdata"


_GROUP_FLAGS = {
    ".idata": _SCN_INITIALIZED_DATA | _SCN_READ | _SCN_WRITE,
    ".text": _SCN_CODE | _SCN_EXECUTE | _SCN_READ,
    ".rdata": _SCN_INITIALIZED_DATA | _SCN_READ,
    ".data": _SCN_INITIALIZED_DATA | _SCN_READ | _SCN_WRITE,
    ".bss": _SCN_UNINITIALIZED_DATA | _SCN_READ | _SCN_WRITE,
    _UNWIND_SECTION: _SCN_INITIALIZED_DATA | _SCN_READ,
}


class _Import(NamedTuple):
    """An undefined symbol with a slot."""

    name: str
    module: str
    function: str
    slot: int
    # What a 32-bit x86 symbol states about its calls, by direct_call_targets
    # field.
    convention: dict[str, Any]
    # Whether the symbol names the slot (``__imp_name``) or the function.
    # Only a slot holds the function's address. A pointer variable is an
    # undefined symbol of the second kind too, and a call through it goes to
    # whatever the variable holds.
    names_slot: bool


def _is_loaded(header: SectionHeader, defines_functions: bool) -> bool:
    """Whether the layout needs a section.

    Directives, address-significance tables and debug information are read by
    the linker and debugger only. Code that defines functions is laid out
    whatever its flags tell the linker, because a loader need not heed them.
    """
    if defines_functions and header.flags & (_SCN_CODE | _SCN_EXECUTE):
        return True
    return not header.flags & (_SCN_LNK_INFO | _SCN_LNK_REMOVE | _SCN_DISCARDABLE)


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def stated_convention(raw_name: str) -> dict[str, Any]:
    """What a 32-bit x86 function name states about a call to it.

    ``decorated_name`` is the name when its decoration states an argument
    size, and ``callee_pop_bytes`` the bytes the callee removes from the stack.
    A stdcall callee pops all its arguments. A fastcall or vectorcall name
    counts the arguments in registers as well, and does not say which those
    are: a fastcall callee pops nothing for one int and four bytes for one
    float, and both names end in ``@4``. The bytes popped are therefore stated
    only when there are no arguments. A cdecl name has nothing but the leading
    underscore, and its caller pops. Other names state nothing.
    """
    name = raw_name.removeprefix(IMPORT_PREFIX)
    match = _I386_DECORATION_RE.fullmatch(name)
    if match is None or (match["at"] == "@" and not match["kind"]):
        return {"callee_pop_bytes": 0} if name.startswith("_") and "@" not in name else {}
    stated: dict[str, Any] = {"decorated_name": name}
    count = int(match["count"])
    if not count or (match["kind"] == "_" and match["at"] == "@"):
        stated["callee_pop_bytes"] = count
    return stated


def _line_starts(record: dict) -> list[int]:
    """The address of every line of a listing, and the one behind the last."""
    return list(accumulate(record["instruction_lengths"], initial=int(record["address"], 16)))


class CoffImage:
    """An object laid out as an in-memory PE.

    With ``for_analysis``, the PE also states two things that data-flow analysis
    needs, at the same addresses. The x86-64 unwind records of all ``.pdata``
    sections form one table behind everything else, which the exception
    directory names. ARM64 records are left out, because the analysis does not
    read those of a linked image either. The import table names functions only,
    in the spelling the API summaries know (``_names_for_analysis``), so that a
    call through a variable is not a call to a library function of that name.
    ``fields`` then has every relocated field by its address, and a weak
    external symbol is at a place of its own, because a linker may take another
    definition than the default one that the object names. Without
    ``for_analysis``, ``fields`` has the fields in x86 code whose number is an
    address of the layout or a distance from its start. No AArch64 instruction
    holds such a number. ``_code_sources`` has what each relocated field in
    code makes of its number then, on all three machines.
    """

    def __init__(self, exe_file: str, metadata: dict, for_analysis: bool = False):
        header = read_coff_header(exe_file)
        if header is None or header.machine not in _RELOCATIONS:
            raise ValueError("not an object of a supported machine")
        self.machine = header.machine
        self._pointer_size = 4 if self.machine == _MACHINE_I386 else 8
        self._reader = SymbolTableReader(exe_file, header)
        self._functions = metadata.get("functions") or []
        self._file = exe_file
        self._section_names = [
            str(section.get("name") or "") for section in metadata.get("sections") or []
        ]
        self.skipped: Counter[str] = Counter()
        # The address of every field whose relocation was not applied. One that
        # lies outside its own section is no field of the object.
        self.skipped_sites: list[int] = []
        self.for_analysis = for_analysis and self.machine in _ANALYSIS_MACHINES
        self.fields: dict[int, RelocatedField] = {}
        self._code_sources: dict[int, tuple[str | None, dict[int, str]]] = {}
        self._stray: dict[int, frozenset[int]] = {}
        self._weak: dict[int, int] = {}
        self.applied = 0
        self.unplaced_sections = 0
        self.short_sections = 0
        self.functions_not_decoded = 0
        self.code_sections_not_searched = 0
        self.imports: dict[int, _Import] = {}
        self._commons: dict[int, int] = {}
        self._targets: dict[int, _Target | None] = {}
        self._pointer_sites: dict[int, dict[int, int]] = {}
        loaded = []
        defining = {function["section_index"] for function in self._functions}
        with open(exe_file, "rb") as handle:
            for section_header in read_section_headers(exe_file):
                if _is_loaded(section_header, section_header.index in defining):
                    entry = _Section(section_header, handle)
                    self.short_sections += entry.size < entry.declared_size
                    loaded.append(entry)
        self._groups: dict[str, int] = {}
        import_table = self._place_imports(loaded)
        self._sections = self._place_sections(loaded, len(import_table))
        self._code_sections = sorted(
            (s for s in self._sections.values() if s.is_code and s.size), key=lambda s: s.address
        )
        self._code_starts = [section.address for section in self._code_sections]
        self._relocate()
        unwind_table = b""
        if self.for_analysis:
            import_table = self._names_for_analysis(import_table)
            if self.machine == _MACHINE_AMD64:
                unwind_table = self._unwind_table()
        if unwind_table:
            self._groups[_UNWIND_SECTION] = _align(self._end, _SECTION_ALIGNMENT)
            self._end = self._groups[_UNWIND_SECTION] + len(unwind_table)
        self.binary = self._parse(self._write(import_table, unwind_table), bool(unwind_table))
        self._index_places()

    def _index_places(self) -> None:
        """Sort what is laid out, so that an address can be looked up."""
        self._by_address = sorted(
            (s for s in self._sections.values() if s.size), key=lambda s: s.address
        )
        self._starts = [section.address for section in self._by_address]
        self._slots = {entry.slot: entry for entry in self.imports.values()}
        self._common_places = sorted(
            (target.address, index)
            for index in self._commons
            if (target := self._targets.get(index)) is not None
        )
        self._field_sites = sorted(self.fields)
        self._code_source_sites = sorted(self._code_sources)

    # Layout

    def _symbols_in_use(self, sections: list[_Section]) -> list[tuple[int, CoffSymbol]]:
        """The symbols without a section that a relocation names, by index."""
        indexes = {index for section in sections for _, index, _ in section.relocations()}
        return [
            (index, symbol)
            for index in sorted(indexes)
            if (symbol := self._reader.symbol(index))
            and symbol.section_index == 0
            and self._reader.weak_definition(index) is None
        ]

    def _place_imports(self, sections: list[_Section]) -> bytes:
        """Give every undefined symbol a slot. Returns the import table bytes.

        The table starts at the first page after the image base. Its
        descriptors come first, then one lookup table and one address table
        for each module, then the names.
        """
        i386 = self.machine == _MACHINE_I386
        by_module: dict[str, list[tuple[int, dict]]] = {}
        for index, symbol in self._symbols_in_use(sections):
            weak = symbol.storage_class == _CLASS_WEAK_EXTERNAL
            if symbol.value and not weak:
                self._commons[index] = symbol.value
            elif (weak or symbol.storage_class == _CLASS_EXTERNAL) and (
                name := self._reader.name(symbol)
            ):
                entry = import_entry(name, i386)
                module = entry.get("module") or f"{UNATTRIBUTED_LIBRARY}.dll"
                by_module.setdefault(module, []).append((index, entry))
        if not by_module:
            return b""
        size = self._pointer_size
        table_sizes = [(len(entries) + 1) * size for entries in by_module.values()]
        lookup = _SECTION_ALIGNMENT + _align(20 * (len(by_module) + 1), size)
        address_table = lookup + sum(table_sizes)
        names_start = address_table + sum(table_sizes)
        descriptors, thunks, names = bytearray(), bytearray(), bytearray()
        for (module, entries), table_size in zip(by_module.items(), table_sizes, strict=True):
            module_name = names_start + len(names)
            names += module.encode() + b"\0"
            descriptors += struct.pack("<IIIII", lookup, 0, 0, module_name, address_table)
            for position, (index, entry) in enumerate(entries):
                slot = address_table + position * size
                raw_name = entry["raw_name"]
                self.imports[index] = _Import(
                    entry["name"],
                    entry.get("module", ""),
                    entry["short_name"] if "module" in entry else entry["name"],
                    slot,
                    stated_convention(raw_name) if i386 else {},
                    raw_name.startswith(IMPORT_PREFIX),
                )
                names += b"\0" * (len(names) % 2)
                thunks += (names_start + len(names)).to_bytes(size, "little")
                names += b"\0\0" + self.imports[index].function.encode() + b"\0"
            thunks += b"\0" * size
            lookup += table_size
            address_table += table_size
        descriptors += b"\0" * 20
        descriptors += b"\0" * (_align(len(descriptors), size) - len(descriptors))
        # The address table on disk is a second copy of the lookup tables, so
        # an entry has its copy this many bytes in front of it.
        self._lookup_distance = len(thunks)
        return bytes(descriptors + thunks + thunks + names)

    def _place_sections(self, loaded: list[_Section], import_size: int) -> dict[int, _Section]:
        """Assign addresses. Returns the placed sections by their number."""
        placed: dict[int, _Section] = {}
        cursor = _SECTION_ALIGNMENT
        if import_size:
            self._groups[".idata"] = cursor
            cursor += import_size
        for group in (".text", ".rdata", ".data", ".bss"):
            members = [section for section in loaded if section.group == group]
            commons = self._commons if group == ".bss" else {}
            if not members and not commons:
                continue
            cursor = _align(cursor, _SECTION_ALIGNMENT)
            self._groups[group] = cursor
            for section in members:
                start = _align(cursor, section.alignment)
                if start + section.size > _LAYOUT_LIMIT:
                    self.unplaced_sections += 1
                    continue
                section.address = start
                cursor = start + section.size
                placed[section.index] = section
            for index, size in commons.items():
                start = _align(cursor, _COMMON_ALIGNMENT)
                if start + size <= _LAYOUT_LIMIT:
                    self._targets[index] = _Target(IMAGE_BASE + start)
                    cursor = start + size
        self._end = cursor
        return placed

    # Relocations

    def _target(self, index: int) -> _Target | None:
        if index not in self._targets:
            self._targets[index] = self._resolve(index)
        return self._targets[index]

    def _resolve(self, index: int) -> _Target | None:
        if imported := self.imports.get(index):
            # Every linker defines this one, as the start of the image. A jump
            # table of image-relative addresses is read through it.
            if imported.name == _IMAGE_BASE_SYMBOL and not imported.names_slot:
                return _Target(IMAGE_BASE)
            return _Target(IMAGE_BASE + imported.slot)
        definition = self._reader.weak_definition(index)
        if self.for_analysis and definition not in (None, index):
            self._weak[index] = _WEAK_START + len(self._weak) * _WEAK_ROOM
            return _Target(IMAGE_BASE + self._weak[index])
        symbol = self._reader.symbol(index if definition is None else definition)
        if symbol is None:
            return None
        if symbol.section_index == _SYM_ABSOLUTE:
            return _Target(symbol.value)
        section = self._sections.get(symbol.section_index)
        # A symbol may mark the end of its section, but not lie beyond it.
        if section is None or symbol.value > section.size:
            return None
        return _Target(
            IMAGE_BASE + section.address + symbol.value, symbol.section_index, symbol.value
        )

    def _relocate(self) -> None:
        pointer_types = _POINTER_TYPES[self.machine]
        forms = _FIELD_FORMS[self.machine]
        for section in self._sections.values():
            pointers = {}
            for offset, index, kind in section.relocations():
                target = self._target(index)
                stored = 0
                if self.for_analysis and self.machine == MACHINE_ARM64:
                    stored = _arm64_addend(kind, section.data, offset)
                try:
                    if kind and target is None:
                        raise RelocationError("target_unavailable")
                    if target is not None:
                        apply_relocation(
                            self.machine,
                            kind,
                            section.data,
                            offset,
                            IMAGE_BASE + section.address + offset,
                            target,
                        )
                except RelocationError as reason:
                    self.skipped[str(reason)] += 1
                    if 0 <= offset < section.size:
                        self.skipped_sites.append(IMAGE_BASE + section.address + offset)
                    continue
                self.applied += 1
                is_field = self.for_analysis or (
                    section.is_code
                    and self.machine != MACHINE_ARM64
                    and forms.get(kind) in LAYOUT_NUMBER_FORMS
                )
                if is_field and kind and target is not None:
                    site = IMAGE_BASE + section.address + offset
                    self.fields[site] = self._field_of(
                        section, offset, site, index, kind, target, stored
                    )
                if section.is_code and not self.for_analysis and kind and target is not None:
                    site = IMAGE_BASE + section.address + offset
                    self._code_sources[site] = self._source_of(section, offset, index, kind, target)
                if section.is_code and kind in pointer_types:
                    pointers[offset] = pointer_types[kind]
            if pointers:
                self._pointer_sites[section.index] = pointers

    def _field_of(
        self,
        section: _Section,
        offset: int,
        site: int,
        index: int,
        kind: int,
        target: _Target,
        stored: int,
    ) -> RelocatedField:
        """What an applied relocation made of its field.

        ``stored`` is the addend that an ARM64 field had. Such a field keeps
        only some bits of the result, so the result does not give it back.
        """
        form = _FIELD_FORMS[self.machine][kind]
        size = _RELOCATIONS[self.machine][kind][1]
        value = int.from_bytes(section.data[offset : offset + size], "little")
        distance: int | None
        if form is FieldForm.SECTION:
            distance = None
        elif self.machine == MACHINE_ARM64:
            distance = stored
            room = self._sections[target.section_index].size if target.section_index else 0
            if form is FieldForm.PAGE_OFFSET and (target.section_offset or 0) + stored > room:
                # The field has 12 bits, so a negative addend wraps.
                wrapped = stored - 0x1000
                if target.section_index and (target.section_offset or 0) + wrapped >= 0:
                    distance = wrapped
        elif form is FieldForm.SECTION_RELATIVE:
            distance = value - (target.section_offset or 0)
        elif form is FieldForm.RELATIVE and self.machine == _MACHINE_AMD64:
            distance = _sign_extend(value, 32) + site + kind - target.address
        else:
            is_offset = form is FieldForm.IMAGE_RELATIVE
            distance = value - target.address + (IMAGE_BASE if is_offset else 0)
            if self.machine == _MACHINE_I386:
                # The sum was taken modulo 2**32.
                distance = _sign_extend(distance & 0xFFFFFFFF, 32)
        symbol = self._reader.symbol(index)
        constant = symbol is not None and symbol.section_index == _SYM_ABSOLUTE
        inside = constant or self._is_inside(index, target, distance)
        return RelocatedField(kind, size, index, target, distance, inside, constant, form)

    def _source_of(
        self, section: _Section, offset: int, index: int, kind: int, target: _Target
    ) -> tuple[str | None, dict[int, str]]:
        """What a relocated field in code makes of the number it is part of.

        The kinds are those of ``absint.PointerSources``: first the one of an
        address that the instruction computes, then the one of the number that
        the field states.
        """
        if (symbol := self._reader.symbol(index)) and symbol.section_index == _SYM_ABSOLUTE:
            return (None, {}) if self._states_number(kind) else ("", {})
        if target.section_index is not None:
            place = f"[{target.section_index}]"
        elif target.address == IMAGE_BASE:
            place = "image"
        else:
            place = f"#{index}"
        if not self._states_number(kind):
            is_page = _FIELD_FORMS[self.machine].get(kind) is FieldForm.PAGE
            return f"{'page' if is_page else 'ptr'}:{place}", {}
        size = _RELOCATIONS[self.machine][kind][1]
        form = _FIELD_FORMS[self.machine].get(kind)
        # A number of another form is a place in the linked section.
        name = ""
        if form is FieldForm.ADDRESS:
            name = f"{'ptr32' if size == 4 else 'ptr'}:{place}"
        elif form is FieldForm.IMAGE_RELATIVE:
            name = f"rva:{place}"
        value = int.from_bytes(section.data[offset : offset + size], "little")
        # The listing prints a number with its highest bit set as negative.
        return None, {value: name, value - (1 << 8 * size): name}

    def _states_number(self, kind: int) -> bool:
        """Whether a relocated field is a number that the instruction states."""
        if self.machine == _MACHINE_AMD64:
            return kind not in _RELATIVE_KINDS
        return self.machine == _MACHINE_I386 and kind != _I386_REL32

    def pointer_sources(self, record: dict) -> dict[int, tuple[str | None, dict[int, str]]]:
        """What the relocations say about the numbers of a listing, by line."""
        starts = _line_starts(record)
        found: dict[int, tuple[str | None, dict[int, str]]] = {}
        first = bisect.bisect_left(self._code_source_sites, starts[0])
        last = bisect.bisect_left(self._code_source_sites, starts[-1])
        for site in self._code_source_sites[first:last]:
            line = bisect.bisect_right(starts, site) - 1
            computed, numbers = self._code_sources[site]
            if line in found:
                computed = computed if computed is not None else found[line][0]
                numbers = found[line][1] | numbers
            found[line] = computed, numbers
        return found

    def locate_pointer(self, kind: str, address: int) -> tuple[SectionPlace | str, bool]:
        """What a pointer refers to, and whether that has a string terminator behind it.

        ``kind`` names the section or symbol of its relocation, and the result
        counts from there, also where the pointer lies outside of it.
        """
        place = kind.partition(":")[2]
        if place.startswith("["):
            index = int(place[1:-1])
            section = self._sections[index]
            offset = self._distance(address, IMAGE_BASE + section.address)
            readable = 0 <= offset < section.size and 0 in section.data[offset:]
            return SectionPlace(self.section_name(index), index, offset), readable
        if place == "image":
            name, start = _IMAGE_BASE_SYMBOL, IMAGE_BASE
        else:
            index = int(place[1:])
            target = self._target(index)
            entry, symbol = self.imports.get(index), self._reader.symbol(index)
            name = entry.name if entry else self._reader.name(symbol) if symbol else ""
            start = target.address if target else address
        offset = self._distance(address, start)
        return f"{name}{offset:+#x}" if offset else name, False

    def _distance(self, address: int, start: int) -> int:
        """How far an address is from another, which wraps with the width of a pointer."""
        bits = 8 * self._pointer_size
        return _sign_extend((address - start) & ((1 << bits) - 1), bits)

    def can_read(self, address: int, size: int) -> bool:
        """Whether one section has all bytes of a range of addresses."""
        found = self.place(address)
        return found is not None and found[1] + size <= len(self._sections[found[0]].data)

    def states_address(self, start: int, end: int) -> bool:
        """Whether a relocation put an address into the instruction from ``start`` to ``end``."""
        return any(field.is_address for _, field in self.fields_in(start, end))

    def stray_numbers(self, listing: list) -> frozenset[int]:
        """The numbers in a listing that look like an address of the layout but are not.

        No relocation wrote them. A number that is also a relocated one of
        the same function is left out.
        """
        if self.machine == MACHINE_ARM64:
            return frozenset()
        found: set[int] = set()
        stated: set[int] = set()
        for line in listing:
            numbers = {
                number
                for match in _LISTED_NUMBER_RE.finditer(line.assembly)
                if self.in_layout(number := int(match[0].replace(" ", "")))
            }
            if numbers:
                is_stated = self.states_address(line.address, line.address + len(line.bytes))
                (stated if is_stated else found).update(numbers)
        if stray := frozenset(found - stated):
            self._stray[listing[0].address] = stray
        return stray

    def is_stray(self, record: dict, number: int) -> bool:
        """Whether a function states a number that only looks like an address."""
        return number in self._stray.get(int(record["address"], 16), ())

    def _is_inside(self, index: int, target: _Target, distance: int | None) -> bool:
        """Whether a distance from a symbol is still in what the symbol names."""
        if distance is None:
            return True
        if target.section_index is not None:
            place = (target.section_offset or 0) + distance
            return 0 <= place <= self._sections[target.section_index].size
        room = _WEAK_ROOM if index in self._weak else self._commons.get(index, 0)
        return 0 <= distance < (room or self._pointer_size)

    def operand_fields(self, start: int, end: int) -> list[tuple[int, RelocatedField]]:
        """The relocated fields of the instruction from ``start`` to ``end``.

        A relative operand counts from the end of the instruction. When an
        immediate follows the field, some compilers say so with the type of the
        relocation and others make up for it in the number they store there.
        """
        fields = []
        for site, field in self.fields_in(start, end):
            is_operand = field.is_relative and self.machine == _MACHINE_AMD64
            if is_operand and field.offset is not None and not field.constant:
                offset = field.offset + end - (site + field.kind)
                inside = self._is_inside(field.symbol, field.target, offset)
                field = field._replace(offset=offset, inside=inside)
            fields.append((site, field))
        return fields

    def fields_in(self, start: int, end: int) -> list[tuple[int, RelocatedField]]:
        """The relocated fields with a byte in a range of addresses."""
        first = bisect.bisect_right(self._field_sites, start - 8)
        last = bisect.bisect_left(self._field_sites, end)
        found = ((site, self.fields[site]) for site in self._field_sites[first:last])
        return [(site, field) for site, field in found if site + field.size > start]

    def last_address_of(self, field: RelocatedField) -> int:
        """The last address in what the symbol of a field names.

        The end of a section counts, because code may name it.
        """
        target = field.target
        if target.section_index is not None:
            section = self._sections[target.section_index]
            return IMAGE_BASE + section.address + section.size
        room = _WEAK_ROOM if field.symbol in self._weak else self._commons.get(field.symbol, 0)
        return target.address + (room or self._pointer_size) - 1

    def describe_field(self, field: RelocatedField) -> str:
        """What a relocated field refers to, as the object states it."""
        target, offset = field.target, field.offset or 0
        if target.section_index is not None:
            place = (target.section_offset or 0) + offset
            sign = "-" if place < 0 else "+"
            name = self.section_name(target.section_index)
            text = f"{name}[{target.section_index}]{sign}{abs(place):#x}"
        else:
            entry = self.imports.get(field.symbol)
            symbol = self._reader.symbol(field.symbol)
            name = entry.name if entry else self._reader.name(symbol) if symbol else ""
            text = f"{name}{offset:+#x}" if offset else name
        return f"{field.form.value}({text})" if field.form in _NOTED_FORMS else text

    def section_name(self, index: int) -> str:
        """The name of a section by its number, empty when the list lacks it."""
        return self._section_names[index - 1] if index <= len(self._section_names) else ""

    def _unwind_table(self) -> bytes:
        """The RUNTIME_FUNCTION records of the object, sorted by address.

        A section with a relocation that was not applied is left out, because
        its records do not say which code they describe.
        """
        records = []
        skipped = sorted(self.skipped_sites)
        for section in self._sections.values():
            if not self.section_name(section.index).startswith(_UNWIND_SECTION):
                continue
            start = IMAGE_BASE + section.address
            following = bisect.bisect_left(skipped, start)
            if following < len(skipped) and skipped[following] < start + section.size:
                continue
            whole = len(section.data) // _UNWIND_ENTRY_SIZE * _UNWIND_ENTRY_SIZE
            records += struct.iter_unpack("<III", section.data[:whole])
        return b"".join(
            struct.pack("<III", *record)
            for record in sorted(records)
            if record[0] < record[1] and self.locate(IMAGE_BASE + record[0])
        )

    def debug_sections(self) -> dict[str, bytes]:
        """The DWARF sections by name, with their relocations applied.

        The code addresses in them are those of this layout. A field whose
        target was not laid out keeps the bytes the file has.
        """
        found: dict[str, bytes] = {}
        secrel = _REL_SECREL[self.machine]
        with open(self._file, "rb") as handle:
            for header in read_section_headers(self._file):
                name = self.section_name(header.index)
                if not name.startswith(".debug_") or name in found:
                    continue
                section = _Section(header, handle)
                for offset, index, kind in section.relocations():
                    target = self._target(index)
                    if target is None:
                        symbol = self._reader.symbol(index)
                        if symbol is None or symbol.section_index <= 0 or kind != secrel:
                            continue
                        # Only the offset is used, so the address is not.
                        target = _Target(0, symbol.section_index, symbol.value)
                    with contextlib.suppress(RelocationError):
                        apply_relocation(self.machine, kind, section.data, offset, 0, target)
                found[name] = bytes(section.data)
        return found

    def variable_slots(self) -> set[int]:
        """The slots of undefined symbols that code reads or writes as data.

        The slots are offsets from the image base.

        A symbol without the ``__imp_`` prefix names a function when it is
        called and a variable when an instruction accesses the memory at it.
        A RIP-relative operand is a ModRM byte with mod 0 and r/m 5 right in
        front of the relocated field, and only ``lea`` does not access it. An
        AArch64 load or store has a relocation type of its own, and code that
        first computes the address accesses the memory shortly after.
        A symbol that AArch64 code calls is a function whatever else it does
        with the address.
        """
        slots = {
            index: entry.slot for index, entry in self.imports.items() if not entry.names_slot
        }
        found = set()
        if self.machine == MACHINE_ARM64:
            called = set()
            for section in self._code_sections:
                for offset, index, kind in section.relocations():
                    if index not in slots:
                        continue
                    if kind == _ARM64_BRANCH26:
                        called.add(slots[index])
                    elif kind == _ARM64_PAGEOFFSET_12L or (
                        kind == _ARM64_PAGEOFFSET_12A and _is_accessed(section.data, offset)
                    ):
                        found.add(slots[index])
            return found - called
        if self.machine != _MACHINE_AMD64:
            return found
        for section in self._code_sections:
            for offset, index, kind in section.relocations():
                if (
                    index in slots
                    and 0x04 <= kind <= 0x09
                    and 2 <= offset <= section.size
                    and section.data[offset - 1] & 0xC7 == 0x05
                    and section.data[offset - 2] != _OPCODE_LEA
                ):
                    found.add(slots[index])
        return found

    def _names_for_analysis(self, import_table: bytes) -> bytes:
        """The import table with the names that the API summaries can use.

        A variable has an ordinal in place of its name. A C++ allocation
        operator has the spelling for a ``size_t`` of ``unsigned long``, which
        is the one the summaries list: ``_Znwm`` and not the ``_Znwy`` of
        mingw-w64, where ``size_t`` is ``unsigned long long``.
        """
        table = bytearray(import_table)
        start = self._groups.get(".idata", 0)
        variables = self.variable_slots()
        for entry in self.imports.values():
            at = entry.slot - start
            name = int.from_bytes(table[at : at + 8], "little") - start + 2
            if match := _SIZE_T_OPERATOR_RE.match(entry.function):
                table[name + match.end() - 1] = ord("m")
            if entry.slot in variables:
                for position in (at, at - self._lookup_distance):
                    table[position : position + 8] = _ORDINAL
        return bytes(table)

    def _write(self, import_table: bytes, unwind_table: bytes = b"") -> bytes:
        """The PE bytes: headers, the import table and the section groups."""
        is_pe32 = self._pointer_size == 4
        contents: list[tuple[str, int, bytes, int]] = []
        bounds = [*self._groups.items(), ("", self._end)]
        for (name, start), (_, following) in pairwise(bounds):
            if name == ".idata":
                contents.append((name, start, import_table, len(import_table)))
                continue
            if name == _UNWIND_SECTION:
                contents.append((name, start, unwind_table, len(unwind_table)))
                continue
            members = [s for s in self._sections.values() if s.group == name]
            size = max((s.address + s.size for s in members), default=start) - start
            if name == ".bss":
                contents.append((name, start, b"", following - start))
                continue
            # The x86 breakpoint instruction and the AArch64 ``udf #0``, which
            # is what linkers put between functions.
            fill = b"\xcc" if name == ".text" and self.machine != MACHINE_ARM64 else b"\0"
            # Zeros behind the last function would read as code after it.
            data = bytearray(fill * _align(size, _FILE_ALIGNMENT))
            for section in members:
                position = section.address - start
                data[position : position + section.size] = section.data
            contents.append((name, start, bytes(data), size))
        contents = [entry for entry in contents if entry[3]]
        optional_size = 0xE0 if is_pe32 else 0xF0
        headers_size = _align(0x40 + 24 + optional_size + 40 * len(contents), _FILE_ALIGNMENT)
        table, body = bytearray(), bytearray()
        for name, start, data, size in contents:
            data += b"\0" * (_align(len(data), _FILE_ALIGNMENT) - len(data))
            table += struct.pack(
                "<8sIIIIIIHHI",
                name.encode(),
                size,
                start,
                len(data),
                headers_size + len(body) if data else 0,
                0,
                0,
                0,
                0,
                _GROUP_FLAGS[name],
            )
            body += data
        dos = b"MZ" + b"\0" * 58 + struct.pack("<I", 0x40)
        coff = struct.pack(
            "<4sHHIIIHH",
            b"PE\0\0",
            self.machine,
            len(contents),
            0,
            0,
            0,
            optional_size,
            0x0102 if is_pe32 else 0x0022,
        )
        optional = struct.pack("<HBBIIIII", 0x10B if is_pe32 else 0x20B, 0, 0, 0, 0, 0, 0, 0)
        optional += struct.pack("<II", 0, IMAGE_BASE) if is_pe32 else struct.pack("<Q", IMAGE_BASE)
        optional += struct.pack(
            "<IIHHHHHHIIIIHH",
            _SECTION_ALIGNMENT,
            _FILE_ALIGNMENT,
            6,
            0,
            0,
            0,
            6,
            0,
            0,
            _align(self._end, _SECTION_ALIGNMENT),
            headers_size,
            0,
            3,
            0,
        )
        optional += struct.pack(
            "<IIII" if is_pe32 else "<QQQQ", 0x100000, 0x1000, 0x100000, 0x1000
        )
        optional += struct.pack("<II", 0, 16)
        directories = [(0, 0)] * 16
        if import_table:
            directories[1] = (self._groups[".idata"], len(import_table))
        if unwind_table:
            directories[3] = (self._groups[_UNWIND_SECTION], len(unwind_table))
        optional += b"".join(struct.pack("<II", *entry) for entry in directories)
        headers = (dos + coff + optional + bytes(table)).ljust(headers_size, b"\0")
        return headers + bytes(body)

    @staticmethod
    def _parse(data: bytes, unwind: bool = False) -> lief.PE.Binary:
        config = lief.PE.ParserConfig.all if unwind else lief.PE.ParserConfig()
        binary = lief.PE.parse(data, config)
        if not isinstance(binary, lief.PE.Binary):
            raise ValueError("the laid out object could not be parsed")
        return binary

    def relocated_operands(self, record: dict) -> list[dict]:
        """The lines of a listing that hold a number of the layout.

        Each has its ``line``, its ``operands`` as the object states them, and
        the ``instruction`` with these in place of the numbers. An operand that
        is an address has it as ``synthetic_address``, and a distance from the
        image base is a ``synthetic_offset``.
        """
        lines = record["assembly"].split("\n")
        starts = _line_starts(record)
        by_line: dict[int, list[tuple[re.Match[str], str, str, RelocatedField]]] = {}
        for site, field in self.fields_in(starts[0], starts[-1]):
            line = bisect.bisect_right(starts, site) - 1
            if field.constant or line >= len(lines) or site + field.size > starts[line + 1]:
                continue
            mask = (1 << field.size * 8) - 1
            value = field.target.address + (field.offset or 0)
            if not field.is_address:
                value -= IMAGE_BASE
            taken = {match.start() for match, *_ in by_line.get(line, ())}
            matches = [
                match
                for match in _LISTED_NUMBER_RE.finditer(lines[line])
                if int(match[0].replace(" ", "")) & mask == value & mask
                and match.start() not in taken
            ]
            if not matches:
                continue
            # An immediate is the last field of the bytes and the last number
            # of the text. A displacement comes before it in both.
            match = matches[-1 if site + field.size == starts[line + 1] else 0]
            key = "synthetic_address" if field.is_address else "synthetic_offset"
            by_line.setdefault(line, []).append((match, key, hex(value & mask), field))
        listed = []
        for line, found in sorted(by_line.items()):
            text = lines[line]
            for match, *_, field in sorted(found, key=lambda item: item[0].start(), reverse=True):
                sign = "+ " if match[0].startswith("- ") else ""
                text = (
                    f"{text[: match.start()]}{sign}{self.describe_field(field)}"
                    f"{text[match.end() :]}"
                )
            operands = [
                {"operand": self.describe_field(field), key: value}
                for _, key, value, field in found
            ]
            listed.append({"line": line, "operands": operands, "instruction": text})
        return listed

    # Functions

    def _place_functions(self) -> list[tuple[_Section, int, dict]]:
        """The defined functions that lie in a placed code section, by address.

        The others are counted, except for an empty function at the very end
        of its section, which has no code.
        """
        found = []
        for function in self._functions:
            section = self._sections.get(function["section_index"])
            offset = function["section_offset"]
            if section and section.is_code and offset < section.size:
                found.append((section, offset, function))
            elif section is None or not section.is_code or offset != section.declared_size:
                self.functions_not_decoded += 1
        found.sort(key=lambda item: item[0].address + item[1])
        return found

    def _pointer_tables(self, section: _Section) -> list[int]:
        """The offsets in a code section where a run of pointers starts."""
        sites = self._pointer_sites.get(section.index, {})
        starts = []
        for start in sorted(sites):
            size = sites[start]
            if sites.get(start - size) == size:
                continue
            if all(
                sites.get(start + position * size) == size
                for position in range(1, _MIN_POINTER_TABLE_ENTRIES)
            ):
                starts.append(start)
        return starts

    def function_entries(self) -> list[dict]:
        """The functions as the disassembler reads them from a PE's metadata.

        Each ends at the next function, at a table of pointers that follows
        its code, or at the end of its section.
        """
        placed = self._place_functions()
        starts: dict[int, set[int]] = {}
        for section, offset, _ in placed:
            starts.setdefault(section.index, set()).add(offset)
        bounds = {
            index: sorted(
                {
                    *offsets,
                    *self._pointer_tables(self._sections[index]),
                    self._sections[index].size,
                }
            )
            for index, offsets in starts.items()
        }
        entries = []
        for section, offset, function in placed:
            ends = bounds[section.index]
            end = ends[bisect.bisect_right(ends, offset)]
            address = section.address + offset
            entries.append(
                {
                    "name": function["name"],
                    "address": hex(address),
                    "size": end - offset,
                    # The address in the space call targets are printed in.
                    "value": IMAGE_BASE + address,
                }
            )
        return entries + self._section_starts(entries)

    def _section_starts(self, entries: list[dict]) -> list[dict]:
        """The first function of every code section that no symbol names one in.

        The disassembler looks for functions between the extents it knows, so
        the first extent has to come from here. It ends where the search finds
        the next function, at a table of pointers or with the section.
        """
        sizes = {int(entry["address"], 16): entry["size"] for entry in entries}
        starts = sorted(sizes)
        unnamed = []
        for section in self._code_sections:
            following = bisect.bisect_left(starts, section.address)
            end = section.address + section.size
            if following == len(starts) or starts[following] >= end:
                unnamed.append((section, end))
        self.code_sections_not_searched = max(len(unnamed) - MAX_PROLOGUE_CANDIDATES, 0)
        del unnamed[MAX_PROLOGUE_CANDIDATES:]
        if not unnamed:
            return []
        # The search needs a known extent to start from. Without a named
        # function that is the first instruction, which is no function start.
        extents = [(start, start + sizes[start]) for start in starts]
        second = None
        if not extents:
            first = self._groups[".text"]
            second = first + (4 if self.machine == MACHINE_ARM64 else 1)
            extents = [(first, second)]
        gaps = [
            start
            for start in find_pe_gap_candidates(
                self.binary, _TRIPLES[self.machine], extents, set(starts)
            )
            if start != second
        ]
        found = []
        for section, end in unnamed:
            bounds = [section.address + offset for offset in self._pointer_tables(section)]
            following = bisect.bisect_right(gaps, section.address)
            bounds += [*gaps[following : following + 1], end]
            if (end := min(bounds)) > section.address:
                found.append(
                    {
                        "name": f"sub_{section.address:x}",
                        "address": hex(section.address),
                        "size": end - section.address,
                        "discovered": "section-start",
                    }
                )
        return found

    start = IMAGE_BASE

    def address_of(self, section_index: int, offset: int) -> int | None:
        """The address of a byte of a section, None when it was not laid out."""
        section = self._sections.get(section_index)
        if section is None or not 0 <= offset < section.size:
            return None
        return IMAGE_BASE + section.address + offset

    def place(self, address: int) -> tuple[int, int] | None:
        """The section number and offset of any address in a laid out section."""
        relative = address - IMAGE_BASE
        position = bisect.bisect_right(self._starts, relative) - 1
        if position < 0:
            return None
        section = self._by_address[position]
        if relative >= section.address + section.size:
            return None
        return section.index, relative - section.address

    def section_place(self, address: int) -> SectionPlace | None:
        """The section and offset of an address, None outside every section."""
        found = self.place(address)
        return found and SectionPlace(self.section_name(found[0]), *found)

    def in_layout(self, address: int) -> bool:
        """Whether the layout has given an address of this range to something."""
        relative = address - IMAGE_BASE
        weak_end = _WEAK_START + len(self._weak) * _WEAK_ROOM
        return 0 <= relative < self._end or _WEAK_START <= relative < weak_end

    def describe_address(self, address: int) -> str | None:
        """What the object has at an address of the layout, None for any other number."""
        relative = address - IMAGE_BASE
        weak = (relative - _WEAK_START) // _WEAK_ROOM
        if 0 <= weak < len(self._weak):
            return self._reader.name(self._reader.symbol(list(self._weak)[weak]))
        if not 0 <= relative <= self._end:
            return None
        if place := self.section_place(address):
            return str(place)
        # The slots are aligned to their size.
        if entry := self._slots.get(relative - relative % self._pointer_size):
            return entry.name
        position = bisect.bisect_right(self._common_places, (address, float("inf"))) - 1
        if position >= 0:
            start, index = self._common_places[position]
            symbol = self._reader.symbol(index)
            if symbol and address < start + self._commons[index]:
                name = self._reader.name(symbol)
                return f"{name}+{address - start:#x}" if address > start else name
        return "outside every section"

    def code_ranges(self, entries: list[dict]) -> list[CodeRange]:
        """Where the disassembler may start a function, for its range filter.

        A symbol table lists the functions of an object, so nothing else is
        looked for between two of them. Code in front of the first function
        of a section, or in a section without one, is open to discovery.
        """
        starts = sorted(
            {int(entry["address"], 16) for entry in entries if "discovered" not in entry}
        )
        ranges = [(start, start + 1, _ACTIVE_RANGE) for start in starts]
        for section in self._code_sections:
            position = bisect.bisect_left(starts, section.address)
            end = section.address + section.size
            if position < len(starts):
                end = min(end, starts[position])
            if end > section.address:
                ranges.append((section.address, end, _ACTIVE_RANGE))
        return sorted(ranges)

    def locate(self, address: int) -> dict[str, int] | None:
        """The section number and offset of a code address of this layout."""
        relative = address - IMAGE_BASE
        position = bisect.bisect_right(self._code_starts, relative) - 1
        if position < 0:
            return None
        section = self._code_sections[position]
        if relative >= section.address + section.size:
            return None
        return {"section_index": section.index, "section_offset": relative - section.address}

    def describe(self) -> dict:
        """The ``coff_layout`` metadata block."""
        layout: dict[str, Any] = {
            "synthetic_addresses": True,
            "image_base": hex(IMAGE_BASE),
            "sections": [
                {
                    "section_index": section.index,
                    "address": hex(IMAGE_BASE + section.address),
                    "size": section.size,
                }
                for section in sorted(self._sections.values(), key=lambda s: s.index)
            ],
            "relocations_applied": self.applied,
            "relocations_skipped": dict(sorted(self.skipped.items())),
        }
        for name in (
            "unplaced_sections",
            "short_sections",
            "functions_not_decoded",
            "code_sections_not_searched",
        ):
            if count := getattr(self, name):
                layout[name] = count
        return layout


def build_coff_image(exe_file: str, metadata: dict) -> CoffImage | None:
    """Lay an object out, or record in ``disassembly_skipped`` why it was not."""
    if metadata.get("machine_type_value") not in _RELOCATIONS:
        metadata["disassembly_skipped"] = MACHINE_NOT_SUPPORTED
        return None
    try:
        return CoffImage(exe_file, metadata)
    except (AttributeError, MemoryError, OSError, TypeError, ValueError, struct.error) as e:
        LOG.debug(f"Unable to lay out {exe_file}: {type(e).__name__}: {e}")
        metadata["disassembly_skipped"] = LAYOUT_FAILED
        return None


def _named_operand(record: dict, target: dict) -> str:
    """The operand of a call target, with the numbers of the layout named.

    ``operand_address`` is the address of the line that the operand is from,
    which can be a load in front of the call.
    """
    raw = target["raw_operand"]
    address = target.pop("operand_address", None)
    if address is None or not raw:
        return raw
    starts = _line_starts(record)
    line = bisect.bisect_left(starts, address)
    for entry in record.get("relocated_operands") or []:
        if entry["line"] == line:
            text = record["assembly"].split("\n")[line]
            if (start := text.find(raw)) >= 0:
                behind = len(text) - start - len(raw)
                return entry["instruction"][start : len(entry["instruction"]) - behind]
    return raw


def _name_by_place(records: dict[str, dict]) -> dict[str, dict]:
    """Name the functions without a symbol after their section and offset.

    The disassembler makes such a name from an address, and in an object that
    is an address of the layout. ``sub_1_20`` is at offset 0x20 of section 1.
    """
    names = {}
    for record in records.values():
        if record.get("discovered") and "section_index" in record:
            name = f"sub_{record['section_index']}_{record['section_offset']:x}"
            names[record["address"]] = record["name"], name
            record["name"] = name
    if not names:
        return records
    for record in records.values():
        for target in record.get("direct_call_targets") or []:
            old, new = names.get(target.get("target_address"), (None, None))
            if old and target.get("target_name") == old:
                target["target_name"] = new
                record["direct_calls"] = [
                    new if name == old else name for name in record["direct_calls"]
                ]
    return {f"{record['address']}::{record['name']}": record for record in records.values()}


def _states_callee(operand: str) -> bool:
    """Whether a call target's operand is the callee's address.

    That is an immediate, or the bare brackets of the x86 ``lea`` that loaded
    the register. A read from memory has a size in front of its brackets on
    x86. A bare register, which can hold either, does not count.
    """
    return bool(_CALLEE_OPERAND_RE.match(operand))


def disassemble_coff_functions(image: CoffImage, metadata: dict) -> dict:
    """Disassemble a laid out object and describe the layout in the metadata.

    Every record says which section and offset its function is at, because the
    address it carries exists in this layout only.
    """
    entries = image.function_entries()
    # The callgraph reads these as calls that leave the file.
    imports = {IMAGE_BASE + entry.slot: entry for entry in image.imports.values()}
    if imports:
        metadata["import_call_addresses"] = {
            hex(address): entry.name for address, entry in imports.items()
        }
    view = {
        "llvm_target_tuple": metadata.get("llvm_target_tuple", ""),
        "functions": entries,
        "imports": [
            {"name": entry.name, "iat_address": address} for address, entry in imports.items()
        ],
    }
    ranges = image.code_ranges(entries)
    records = {}
    if ranges:
        records = disassemble_functions(
            image.binary, view, code_ranges=ranges, range_kind=_ACTIVE_RANGE, layout=image
        )
    if records:
        decoded = {int(record["address"], 16) - IMAGE_BASE for record in records.values()}
        image.functions_not_decoded += sum(
            "discovered" not in entry and int(entry["address"], 16) not in decoded
            for entry in entries
        )
    metadata["coff_layout"] = image.describe()
    # The section list of a damaged object can be shorter than its layout.
    section_names = dict(
        enumerate((section["name"] for section in metadata.get("sections") or []), start=1)
    )
    slots = {
        entry.name: address for address, entry in reversed(imports.items()) if entry.names_slot
    }
    functions = {entry.name for entry in imports.values()}
    i386 = image.machine == _MACHINE_I386
    for record in records.values():
        place = image.locate(int(record["address"], 16)) or {}
        if place:
            record["section"] = section_names.get(place["section_index"], "")
        record |= place
        record["rvaOrAddress"] = record["address"]
        if operands := image.relocated_operands(record):
            record["relocated_operands"] = operands
        for target in record.get("direct_call_targets") or []:
            states_callee = _states_callee(target["raw_operand"])
            target["raw_operand"] = _named_operand(record, target)
            name = target.get("target_name")
            if name not in functions:
                if i386 and name and "@" in name:
                    target |= stated_convention(name)
                continue
            address = target.get("target_address")
            slot = int(address, 16) if address else slots.get(name)
            entry = imports.get(slot)
            if not states_callee and not (entry and entry.names_slot):
                # The call goes through a pointer variable of that name.
                target |= {
                    "target_name": "",
                    "target_address": "",
                    "target_address_candidates": [],
                }
                continue
            if entry:
                # With the slot's address the callgraph names the edge as it
                # names a direct call.
                target |= {"target_address": hex(slot), **entry.convention}
            if name not in record["direct_calls"]:
                record["direct_calls"].append(name)
    records = _name_by_place(records)
    discovered = [
        {
            "name": record["name"],
            "section": record.get("section"),
            "section_index": record.get("section_index"),
            "section_offset": record.get("section_offset"),
            "source": record["discovered"],
        }
        for record in records.values()
        if record.get("discovered")
    ]
    if discovered:
        metadata["discovered_functions"] = discovered
    return records
