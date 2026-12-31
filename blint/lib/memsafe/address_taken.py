"""The functions of an ELF file whose address the file takes.

A function whose address is stored, passed or compared can be the target of
an indirect call, so a build with landing pads gives it one. The landing-pad
ratio counts these functions beside the exported ones. The address appears in
three places:

- relocations: the callback tables, vtables and initializer arrays of
  position-independent code, and global offset table entries;
- data: the same tables in a position-fixed executable, where the linker
  wrote the final address and left no relocation;
- instructions: ``lea reg, [rip + f]`` or, in position-fixed code,
  ``mov reg, f`` on x86; ``adrp`` with ``add``, or ``adr``, on AArch64; and
  ``auipc`` or ``lui`` with ``addi`` on RISC-V.

An address counts only when it is exactly the start of a known function.
Addresses inside a function are jump-table targets and labels. The target of
a direct call or jump is not counted, because such an instruction does not
put the address where an indirect branch could use it.

GCC moves unlikely ``case`` bodies into a ``.cold`` fragment, which a stripped
file shows as a function of its own, and the jump table of a position-fixed
executable then holds the start of that fragment. The words of a jump table
are therefore left out. A table is one when an indirect jump reads it and it
holds an address that starts no function. A table of functions that a tail
call jumps through holds function starts only.

In a position-fixed executable a plain number can equal the start of a
function. Numbers are therefore accepted only in the operands and widths that
compilers use for pointers, never in arithmetic. A constant that passes both
tests is counted, although the program means a number. This is the
one known source of a wrong entry, and it needs a number that hits one of the
function starts exactly.
"""

from __future__ import annotations

import contextlib
import struct
from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

import lief

from blint.lib.binary_elf import toolchain_functions
from blint.lib.memsafe.engine import fragment_base_name
from blint.lib.memsafe.isa.decode import parse_instructions
from blint.lib.memsafe.isa.model import Instruction, InstructionKind, MemoryAccess

# The relocations that store an address, by LIEF's name. The others hold
# offsets into thread-local storage, sizes, or symbols to copy.
_ADDRESS_RELOCATIONS = frozenset(
    {
        "X86_64_64", "X86_64_GLOB_DAT", "X86_64_JUMP_SLOT", "X86_64_RELATIVE",
        "X86_64_RELATIVE64", "X86_64_IRELATIVE",
        "X86_32", "X86_GLOB_DAT", "X86_JUMP_SLOT", "X86_RELATIVE", "X86_IRELATIVE",
        "AARCH64_ABS64", "AARCH64_GLOB_DAT", "AARCH64_JUMP_SLOT", "AARCH64_RELATIVE",
        "AARCH64_IRELATIVE",
        "RISCV_64", "RISCV_32", "RISCV_JUMP_SLOT", "RISCV_RELATIVE", "RISCV_IRELATIVE",
    }
)
# Sections that hold offsets, tables for the unwinder or text, no pointers.
_NO_POINTER_SECTIONS = (".eh_frame", ".gcc_except_table", ".note", ".interp")

# The segments that thread-local operands use. ``ds`` is the ``notrack`` prefix
# in front of an indirect jump.
_THREAD_SEGMENTS = frozenset({"fs", "gs"})

_ENDS_FLOW = frozenset({InstructionKind.JUMP, InstructionKind.INDIRECT_JUMP, InstructionKind.RETURN})
_CALLS = frozenset({InstructionKind.CALL, InstructionKind.INDIRECT_CALL})
# The registers a call leaves alone (AAPCS64 and the RISC-V psABI).
_CALLEE_SAVED = {
    "aarch64": frozenset(f"x{number}" for number in range(19, 30)),
    "riscv64": frozenset(f"s{number}" for number in range(12)),
}


@dataclass(frozen=True)
class AddressTaken:
    """The starts of the address-taken functions, by where the address was found."""

    relocations: frozenset[int] = frozenset()
    data: frozenset[int] = frozenset()
    instructions: frozenset[int] = frozenset()

    @property
    def addresses(self) -> frozenset[int]:
        return self.relocations | self.data | self.instructions

    def counts(self) -> dict[str, int]:
        """Functions per source. One found in two places counts in both."""
        return {
            "functions": len(self.addresses),
            "relocations": len(self.relocations),
            "data": len(self.data),
            "instructions": len(self.instructions),
        }


def address_taken_functions(
    parsed_obj: Any,
    arch: str,
    disassembled: Mapping[int, Mapping[str, Any]],
    analyses: Mapping[int, Any],
) -> AddressTaken:
    """The disassembled functions of an ELF file whose address it takes.

    ``analyses`` are the engine's results, whose decoded instructions are read
    where they exist. The other functions are read from their disassembly
    records. The PLT, the functions of the C runtime start files and the
    ``.cold`` fragments of functions are never in the result. An unlinked
    object has no addresses yet and gives an empty result.
    """
    if (
        not isinstance(parsed_obj, lief.ELF.Binary)
        or parsed_obj.header.file_type == lief.ELF.Header.FILE_TYPE.REL
    ):
        return AddressTaken()
    skipped = toolchain_functions(parsed_obj, disassembled)
    starts = {
        start
        for start, record in disassembled.items()
        if start and start not in skipped and not fragment_base_name(str(record.get("name") or ""))
    }
    fixed = parsed_obj.header.file_type == lief.ELF.Header.FILE_TYPE.EXEC
    got = _got_base(parsed_obj) if arch == "i386" else None
    tables = _TableScan() if fixed and arch in ("x86_64", "i386") else None
    found: set[int] = set()
    for start, record in disassembled.items():
        fixed_point = getattr(analyses.get(start), "fixed_point", None)
        instructions = (
            fixed_point.instructions if fixed_point is not None else _record_instructions(start, record, arch)
        )
        found.update(starts.intersection(_built_addresses(instructions, arch, fixed=fixed, got=got)))
        if tables is not None:
            tables.read(instructions)
    words = _data_words(parsed_obj) if fixed else {}
    if tables is not None:
        for slot in _jump_table_slots(parsed_obj, words, tables, disassembled.keys()):
            del words[slot]
    return AddressTaken(
        relocations=frozenset(starts.intersection(_relocated_addresses(parsed_obj))),
        data=frozenset(starts.intersection(words.values())),
        instructions=frozenset(found),
    )


def _word_format(parsed_obj: Any) -> tuple[int, str]:
    """The size of a pointer and its ``struct`` code."""
    if parsed_obj.header.identity_class == lief.ELF.Header.CLASS.ELF64:
        return 8, "Q"
    return 4, "I"


def _relocated_addresses(parsed_obj: Any) -> Iterator[int]:
    """The addresses that the dynamic relocations store.

    Only the relocations the loader applies are read. A file linked with
    ``--emit-relocs`` keeps the section relocations as well, among them those
    of its debug information, which names the start of every function.
    """
    width, code = _word_format(parsed_obj)
    for relocations in (parsed_obj.dynamic_relocations, parsed_obj.pltgot_relocations):
        for relocation in relocations:
            if str(relocation.type).rsplit(".", 1)[-1] not in _ADDRESS_RELOCATIONS:
                continue
            value = int(relocation.symbol.value) if relocation.has_symbol else 0
            if relocation.is_rela:
                value += int(relocation.addend)
            elif not value:
                # REL and RELR entries keep the addend in the word itself.
                with contextlib.suppress(struct.error):
                    content = parsed_obj.get_content_from_virtual_address(relocation.address, width)
                    value = struct.unpack(f"<{code}", bytes(content))[0]
            if value:
                yield value


def _data_words(parsed_obj: Any) -> dict[int, int]:
    """The aligned pointer-sized words of the data sections, by address."""
    words: dict[int, int] = {}
    width, code = _word_format(parsed_obj)
    flags = lief.ELF.Section.FLAGS
    kinds = lief.ELF.Section.TYPE
    for section in parsed_obj.sections:
        if (
            not section.has(flags.ALLOC)
            or section.has(flags.EXECINSTR)
            or section.type not in (kinds.PROGBITS, kinds.INIT_ARRAY, kinds.FINI_ARRAY)
            or str(section.name).startswith(_NO_POINTER_SECTIONS)
        ):
            continue
        skip = -int(section.virtual_address) % width
        content = bytes(section.content)[skip:]
        count = len(content) // width
        first = int(section.virtual_address) + skip
        values = struct.unpack_from(f"<{count}{code}", content)
        words.update(zip(range(first, first + count * width, width), values, strict=True))
    return words


class _TableScan:
    """The absolute addresses that x86 instructions name.

    ``jumped`` holds those of the tables an indirect jump reads its target
    from, either in its own operand or in the load of the register it uses.
    ``named`` holds all of them, which tells where the next object starts.
    """

    def __init__(self) -> None:
        self.jumped: set[int] = set()
        self.named: set[int] = set()

    def read(self, instructions: Iterable[Instruction]) -> None:
        loaded: dict[str, int] = {}
        for ins in instructions:
            table = None
            for access in ins.memory:
                if access.pc_relative_address is not None:
                    self.named.add(access.pc_relative_address)
                elif access.segment not in _THREAD_SEGMENTS:
                    self.named.add(access.displacement)
                    if access.base is None and access.index is not None:
                        table = access.displacement
            self.named.update(immediate.value for immediate in ins.immediates)
            if ins.address_operand is not None:
                self.named.add(
                    ins.address_operand.pc_relative_address or ins.address_operand.displacement
                )
            if ins.kind is InstructionKind.INDIRECT_JUMP:
                if table is not None:
                    self.jumped.add(table)
                elif not ins.memory:
                    self.jumped.update(
                        loaded[reg.family] for reg in ins.regs_read if reg.family in loaded
                    )
            for register in ins.regs_written:
                loaded.pop(register.family, None)
            if table is not None and ins.mnemonic == "mov" and ins.regs_written:
                loaded[ins.regs_written[0].family] = table


def _jump_table_slots(
    parsed_obj: Any, words: Mapping[int, int], tables: _TableScan, starts: Collection[int]
) -> set[int]:
    """The addresses of the words that belong to jump tables.

    A table ends at the first word that is no code address, or where another
    object starts: at an address that an instruction or a data word names.
    """
    width, _code = _word_format(parsed_obj)
    code = [
        (int(section.virtual_address), int(section.virtual_address) + int(section.size))
        for section in parsed_obj.sections
        if section.has(lief.ELF.Section.FLAGS.EXECINSTR)
    ]
    named = tables.named | words.keys() & set(words.values())
    slots: set[int] = set()
    for base in tables.jumped:
        table = []
        slot = base
        while (value := words.get(slot)) is not None:
            if slot != base and slot in named:
                break
            if not any(low <= value < high for low, high in code):
                break
            table.append(slot)
            slot += width
        if any(words[slot] not in starts for slot in table):
            slots.update(table)
    return slots


def _got_base(parsed_obj: Any) -> int | None:
    """What i386 position-independent code keeps in its PIC register."""
    sections = {str(section.name): int(section.virtual_address) for section in parsed_obj.sections}
    return sections.get(".got.plt") or sections.get(".got")


def _record_instructions(start: int, record: Mapping[str, Any], arch: str) -> list[Instruction]:
    """The operand model of one disassembly record."""
    lines = str(record.get("assembly") or "").split("\n")
    lengths = record.get("instruction_lengths") or []
    if len(lines) != len(lengths):
        return []
    items = []
    address = start
    for line, length in zip(lines, lengths, strict=True):
        items.append((line, address, length, b""))
        address += length
    return parse_instructions(items, arch=arch)


def _built_addresses(
    instructions: Iterable[Instruction], arch: str, *, fixed: bool, got: int | None
) -> Iterator[int]:
    """The addresses that a function's instructions put in a register or in memory."""
    if arch in ("x86_64", "i386"):
        for ins in instructions:
            yield from _x86_addresses(ins, arch, fixed=fixed, got=got)
    else:
        yield from _paired_addresses(instructions, _CALLEE_SAVED.get(arch, frozenset()))


def _x86_addresses(ins: Instruction, arch: str, *, fixed: bool, got: int | None) -> Iterator[int]:
    """The code addresses one x86 instruction may hold as an operand."""
    if ins.mnemonic == "lea":
        operand = ins.address_operand
        if operand is None or operand.index is not None:
            return
        if operand.pc_relative_address is not None:
            yield operand.pc_relative_address
        elif operand.base is None:
            yield operand.displacement
        elif got is not None:
            # i386 position-independent code adds the distance from the
            # global offset table to a register that holds its address.
            yield (got + operand.displacement) & 0xFFFFFFFF
        return
    if not fixed or not ins.immediates:
        return
    pointer = 64 if arch == "x86_64" else 32
    width = _operand_width(ins)
    if ins.mnemonic == "push":
        yield ins.immediates[-1].value
    elif ins.mnemonic in ("mov", "movabs"):
        # A 32-bit register write clears the upper half, so ``mov edi, f`` is
        # how position-fixed code loads an address. A 32-bit store writes a
        # 32-bit variable.
        if width == pointer or (width == 32 and not ins.memory):
            yield ins.immediates[-1].value
    elif ins.mnemonic == "cmp" and width == pointer:
        yield ins.immediates[-1].value


def _operand_width(ins: Instruction) -> int:
    """The width in bits of the operand an immediate is moved to or compared with."""
    if ins.memory:
        return 8 * _bytes_of(ins.memory[0])
    explicit = [reg for reg in (*ins.regs_written, *ins.regs_read) if not reg.implicit]
    return explicit[0].width if explicit else 0


def _bytes_of(access: MemoryAccess) -> int:
    return access.width or 0


def _paired_addresses(
    instructions: Iterable[Instruction], callee_saved: Collection[str]
) -> Iterator[int]:
    """The addresses that AArch64 and RISC-V code builds from two instructions.

    The first (``adrp``, ``auipc``, ``lui``) puts the upper part in a register
    and the second adds the lower part. The upper part is remembered until its
    register is written again. It is forgotten after an instruction that
    control does not pass, because the code behind it is reached from
    elsewhere.
    """
    upper: dict[str, int] = {}
    for ins in instructions:
        built: int | None = None
        partial: int | None = None
        if ins.mnemonic in ("adrp", "auipc"):
            partial = ins.pc_relative_target
        elif ins.mnemonic == "lui" and ins.immediates:
            partial = ins.immediates[0].value
        elif ins.mnemonic == "adr":
            built = ins.pc_relative_target
        elif ins.mnemonic in ("add", "addi", "addiw", "c.addi") and len(ins.immediates) == 1:
            sources = [reg.family for reg in ins.regs_read if not reg.implicit]
            if len(sources) == 1 and sources[0] in upper and ins.extras.operand_shift is None:
                built = upper[sources[0]] + ins.immediates[0].value
        if built is not None:
            yield built
        if ins.kind in _ENDS_FLOW and not ins.conditional:
            upper.clear()
        elif ins.kind in _CALLS:
            upper = {family: value for family, value in upper.items() if family in callee_saved}
        for register in ins.regs_written:
            upper.pop(register.family, None)
        if partial is not None and ins.regs_written:
            upper[ins.regs_written[0].family] = partial
