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
import re
import struct
from collections import Counter
from collections.abc import Callable, Iterator
from itertools import pairwise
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
_MACHINE_ARM64 = 0xAA64

_SCN_CODE = 0x00000020
_SCN_INITIALIZED_DATA = 0x00000040
_SCN_UNINITIALIZED_DATA = 0x00000080
_SCN_LNK_INFO = 0x00000200
_SCN_LNK_REMOVE = 0x00000800
_SCN_DISCARDABLE = 0x02000000
_SCN_EXECUTE = 0x20000000
_SCN_READ = 0x40000000
_SCN_WRITE = 0x80000000

_SYM_ABSOLUTE = -1
_CLASS_EXTERNAL = 2
_CLASS_WEAK_EXTERNAL = 105

# Three pointer relocations in a row, with no byte between them, cannot be
# operands: no instruction holds more than two adjacent 32-bit fields.
_MIN_POINTER_TABLE_ENTRIES = 3

_ACTIVE_RANGE = "code"
_TRIPLES = {
    _MACHINE_I386: "i686-pc-windows-msvc",
    _MACHINE_AMD64: "x86_64-pc-windows-msvc",
    _MACHINE_ARM64: "aarch64-pc-windows-msvc",
}

# The three 32-bit x86 decorations that state an argument size: stdcall
# ``_name@8``, fastcall ``@name@8`` and vectorcall ``name@@8``.
_I386_DECORATION_RE = re.compile(r"(?P<kind>[_@]?)[^@?]+(?P<at>@{1,2})(?P<count>\d{1,5})")


# An AArch64 operand in brackets is always a memory read, and starts with x.
_CALLEE_OPERAND_RE = re.compile(r"#?-?\d|\[(?!x\d|sp)")


class RelocationError(Exception):
    """A relocation that cannot be applied. The message is the counted reason."""


class _Target(NamedTuple):
    """Where a relocation's symbol was placed."""

    address: int
    # The one-based section number and the offset in it, None for a symbol
    # that is not in a section of the object.
    section_index: int | None = None
    section_offset: int | None = None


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


def _low_12(place: Callable[[_Site], int], load: bool = False) -> Callable[[_Site], None]:
    """The 12-bit immediate of an AArch64 ``add``, or of a load or store.

    A load or store scales the immediate by its access size, which its top two
    bits give, with one more bit set for a 128-bit vector register.
    """

    def apply(site: _Site) -> None:
        word = _field(site, 4)
        scale = 0
        if load:
            scale = word >> 30
            if word & 0x04800000 == 0x04800000:
                scale += 4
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
    _MACHINE_ARM64: {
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
    _MACHINE_ARM64: {0x01: 4, 0x02: 4, 0x0E: 8},
}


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


class CoffImage:
    """An object laid out as an in-memory PE."""

    def __init__(self, exe_file: str, metadata: dict):
        header = read_coff_header(exe_file)
        if header is None or header.machine not in _RELOCATIONS:
            raise ValueError("not an object of a supported machine")
        self.machine = header.machine
        self._pointer_size = 4 if self.machine == _MACHINE_I386 else 8
        self._reader = SymbolTableReader(exe_file, header)
        self._functions = metadata.get("functions") or []
        self.skipped: Counter[str] = Counter()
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
        self.binary = self._parse(self._write(import_table))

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
        # The address table on disk is a second copy of the lookup table.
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
            return _Target(IMAGE_BASE + imported.slot)
        definition = self._reader.weak_definition(index)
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
        for section in self._sections.values():
            pointers = {}
            for offset, index, kind in section.relocations():
                target = self._target(index)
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
                    continue
                self.applied += 1
                if section.is_code and kind in pointer_types:
                    pointers[offset] = pointer_types[kind]
            if pointers:
                self._pointer_sites[section.index] = pointers

    # The in-memory PE

    def _write(self, import_table: bytes) -> bytes:
        """The PE bytes: headers, the import table and the four section groups."""
        is_pe32 = self._pointer_size == 4
        contents: list[tuple[str, int, bytes, int]] = []
        bounds = [*self._groups.items(), ("", self._end)]
        for (name, start), (_, following) in pairwise(bounds):
            if name == ".idata":
                contents.append((name, start, import_table, len(import_table)))
                continue
            members = [s for s in self._sections.values() if s.group == name]
            size = max((s.address + s.size for s in members), default=start) - start
            if name == ".bss":
                contents.append((name, start, b"", following - start))
                continue
            # The x86 breakpoint instruction and the AArch64 ``udf #0``, which
            # is what linkers put between functions.
            fill = b"\xcc" if name == ".text" and self.machine != _MACHINE_ARM64 else b"\0"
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
        optional += b"".join(struct.pack("<II", *entry) for entry in directories)
        headers = (dos + coff + optional + bytes(table)).ljust(headers_size, b"\0")
        return headers + bytes(body)

    @staticmethod
    def _parse(data: bytes) -> lief.PE.Binary:
        binary = lief.PE.parse(data)
        if not isinstance(binary, lief.PE.Binary):
            raise ValueError("the laid out object could not be parsed")
        return binary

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
            second = first + (4 if self.machine == _MACHINE_ARM64 else 1)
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
            image.binary, view, code_ranges=ranges, range_kind=_ACTIVE_RANGE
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
    discovered = []
    for record in records.values():
        place = image.locate(int(record["address"], 16)) or {}
        if place:
            record["section"] = section_names.get(place["section_index"], "")
        record |= place
        record["rvaOrAddress"] = record["address"]
        if source := record.get("discovered"):
            discovered.append(
                {
                    "name": record["name"],
                    "section": record.get("section"),
                    **place,
                    "source": source,
                }
            )
        for target in record.get("direct_call_targets") or []:
            name = target.get("target_name")
            if name not in functions:
                if i386 and name and "@" in name:
                    target |= stated_convention(name)
                continue
            address = target.get("target_address")
            slot = int(address, 16) if address else slots.get(name)
            entry = imports.get(slot)
            if not _states_callee(target["raw_operand"]) and not (entry and entry.names_slot):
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
    if discovered:
        metadata["discovered_functions"] = discovered
    return records
