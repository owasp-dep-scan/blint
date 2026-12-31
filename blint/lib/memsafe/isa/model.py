"""Structured operand model over nyxstone's disassembly output.

Each disassembled instruction becomes one frozen ``Instruction`` record.
Instructions whose mnemonic is missing from the architecture's semantics table
or whose operands the tokenizer cannot read are recorded with ``parsed=False``
and ``not_parsed_reason = UNSUPPORTED_INSTRUCTION_REASON``; they are never
dropped and never given a partial model.

Registers carry both their operand spelling (``eax``, ``w0``, ``$a0``) and
their canonical architectural family (``rax``, ``x0``, ``a0``) plus bit width.
Implicit register reads and writes (flags, stack pointer, link register,
fixed multiply/divide registers) are marked ``implicit=True`` and come only
from the architecture's semantics table.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from blint.lib.memsafe.model import NotAssessedReason

UNSUPPORTED_INSTRUCTION_REASON: str = NotAssessedReason.UNSUPPORTED_INSTRUCTION.value


class InstructionKind(str, Enum):
    """Control-flow classification of a single instruction."""

    CALL = "call"
    RETURN = "return"
    JUMP = "jump"
    COND_BRANCH = "cond-branch"
    INDIRECT_JUMP = "indirect-jump"
    INDIRECT_CALL = "indirect-call"
    TRAP = "trap"
    OTHER = "other"


class MemoryDirection(str, Enum):
    """Whether a memory operand is read, written, or both."""

    READ = "read"
    WRITE = "write"
    READ_WRITE = "read-write"
    # A hint that names an address but never accesses it architecturally and
    # cannot fault (x86 prefetch*, AArch64 prfm, ARM pld). Detectors must not
    # treat it as a read.
    PREFETCH = "prefetch"


class WritebackMode(str, Enum):
    """Base-register writeback behaviour on an indexed memory operand."""

    NONE = "none"
    PRE = "pre"
    POST = "post"


@dataclass(frozen=True)
class RegisterUse:
    """One register read or written by an instruction.

    ``name`` is the canonical lowercase register name as written in the
    operand (or semantics table for implicit uses). ``family`` is the full
    architectural register it aliases (``eax``, ``ax``, ``al`` and ``ah`` all
    have family ``rax``; ``w0`` has family ``x0``). ``width`` is the register
    width in bits (0 for status/flag registers). ``high_byte`` is True for
    x86 high-byte sub-registers (``ah``, ``bh``, ``ch``, ``dh``).
    """

    name: str
    family: str
    width: int
    implicit: bool = False
    high_byte: bool = False
    # True on a write that also clears the rest of the family: x86 32-bit
    # general-purpose writes zero bits 63:32, AArch64 w-register writes zero
    # the upper half. A write with this False leaves the other bits as they
    # were.
    zero_extends: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "family": self.family,
            "width": self.width,
            "implicit": self.implicit,
            "high_byte": self.high_byte,
            "zero_extends": self.zero_extends,
        }


class LayoutAddress(int):
    """An address that an in-memory layout of an unlinked object made up.

    It says where something is in that layout and works as a pointer. It is
    not the number the program sees, so it is no length, size or index.
    """


@dataclass(frozen=True)
class LayoutPage:
    """What an AArch64 ``adrp`` of an unlinked object computes.

    That is the 4 KiB page of ``target``, an address of the layout. Which part
    of the page the symbol is in follows from the layout, so the value is no
    address until a ``LayoutPageOffset`` is added to it. ``symbol`` is the index
    of the relocation's symbol, None when the instruction has no relocation.
    """

    target: int
    symbol: int | None = None

    def address_with(self, part: LayoutPageOffset) -> int | None:
        """The address that the page and the low 12 bits make up, if any.

        Both must come from the same symbol. The two may differ in what they
        add to it, because one page serves accesses to several parts of a
        variable. These lie behind the place that the page was computed for: a
        sum in front of it means that the offset belongs to the next page.
        """
        address = (self.target & ~0xFFF) + part.offset
        is_pair = self.symbol is not None and self.symbol == part.symbol
        if is_pair and self.target <= address <= part.last:
            return address
        return None


@dataclass(frozen=True)
class LayoutPageOffset:
    """The low 12 bits of an address of the layout, as an operand holds them.

    ``symbol`` is the index of the relocation's symbol, and ``last`` is the last
    address in what it names. See ``LayoutPage.address_with``.
    """

    offset: int
    last: int
    symbol: int


@dataclass(frozen=True)
class MemoryAccess:
    """One memory access (or effective-address expression) on an instruction.

    ``width`` is the access width in bytes (``None`` only for pure address
    calculations such as ``lea`` where no memory is touched). ``segment``
    records x86 segment overrides such as ``"fs"`` or ``"gs"``. ``writeback``
    and ``writeback_offset`` describe pre- and post-indexed base updates
    (including stack-pointer updates on ``push``/``pop``/``ldm``/``stm``).
    ``pc_relative_address`` is the resolved absolute address when the base
    is the instruction pointer (``rip`` or ``pc``).
    """

    base: RegisterUse | None = None
    index: RegisterUse | None = None
    scale: int = 1
    displacement: int = 0
    width: int | None = None
    direction: MemoryDirection = MemoryDirection.READ
    segment: str | None = None
    writeback: WritebackMode = WritebackMode.NONE
    writeback_offset: int | None = None
    pc_relative_address: int | None = None
    shift_op: str | None = None
    # Post-indexed forms whose increment is a register (``[x0], x2``,
    # ``ldr r0, [r1], -r2``): the address is the base alone, and the base is
    # then updated by this register. ``index`` stays None for them.
    offset_register: RegisterUse | None = None
    offset_subtract: bool = False
    # The access repeats ``width`` bytes as many times as this register says
    # (x86 ``rep movs``/``stos``/``cmps``/``scas``).
    count_register: RegisterUse | None = None
    # Loads that sign-extend into the destination (``movsx``, ``ldrsb``,
    # ``lb``, ``lha``); False for zero-extending loads and for stores.
    signed: bool = False
    # MIPS ``lwl``/``lwr``/``ldl``/``ldr`` and their stores touch only part of
    # the naturally aligned ``width``-byte word holding the effective address:
    # ``"to-ea"`` from the word start up to and including the effective
    # address, ``"from-ea"`` from the effective address to the word end.
    partial_word: str | None = None
    # The effective address is not known from the operands alone, such as
    # ``bt`` with a register bit offset, which can reach far past ``[base]``.
    address_unknown: bool = False
    # Memory-tagging stores (``stg``, ``st2g``) change allocation tags only.
    tag_only: bool = False
    # SVE and SME accesses whose reach scales with the run-time vector
    # length. ``vl_scaled`` marks the contiguous loads, stores, fills and
    # spills (``ld1b``, ``st1d``, ``str z8, [sp, #1, mul vl]``): the byte
    # count is at most ``vl_unit_count`` units of ``VL / vl_unit_divisor``
    # bytes, fewer when the predicate's inactive lanes skip, so ``width``
    # stays None and the engine reads the access as a known-unknown
    # width, never a fixed one. ``displacement_in_vl_units`` says the
    # displacement counts vector lengths (the byte displacement is
    # ``displacement * VL / vl_unit_divisor``). ``element_addressed``
    # marks the gathers, scatters and prefetches (``ld1b z0.d, p0/z,
    # [x0, z1.d]``): each active element makes its own access at the
    # base plus the element index, where ``base_is_vector`` says the
    # base is an element of a vector register and ``index_is_vector``
    # that the index is, and the elements are ``element_container_bytes``
    # wide.
    vl_scaled: bool = False
    vl_unit_divisor: int = 1
    vl_unit_count: int = 1
    displacement_in_vl_units: bool = False
    # The immediate of a ``mul vl`` displacement, in those units (``#3``
    # of ``[x1, #3, mul vl]``); ``displacement`` stays 0 for such an access
    # because no byte count is known.
    vl_displacement: int = 0
    element_addressed: bool = False
    base_is_vector: bool = False
    index_is_vector: bool = False
    element_container_bytes: int = 0
    # The half of an address that the operand of an unlinked AArch64 object
    # holds. ``displacement`` is zero then.
    layout_part: LayoutPage | LayoutPageOffset | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "base": self.base.to_dict() if self.base else None,
            "index": self.index.to_dict() if self.index else None,
            "scale": self.scale,
            "displacement": self.displacement,
            "width": self.width,
            "direction": self.direction.value,
            "segment": self.segment,
            "writeback": self.writeback.value,
            "writeback_offset": self.writeback_offset,
            "pc_relative_address": (
                f"{self.pc_relative_address:#x}"
                if self.pc_relative_address is not None
                else None
            ),
            "shift_op": self.shift_op,
            "offset_register": self.offset_register.to_dict() if self.offset_register else None,
            "offset_subtract": self.offset_subtract,
            "count_register": self.count_register.to_dict() if self.count_register else None,
            "signed": self.signed,
            "partial_word": self.partial_word,
            "address_unknown": self.address_unknown,
            "tag_only": self.tag_only,
            "vl_scaled": self.vl_scaled,
            "vl_unit_divisor": self.vl_unit_divisor,
            "vl_unit_count": self.vl_unit_count,
            "displacement_in_vl_units": self.displacement_in_vl_units,
            "vl_displacement": self.vl_displacement,
            "element_addressed": self.element_addressed,
            "base_is_vector": self.base_is_vector,
            "index_is_vector": self.index_is_vector,
            "element_container_bytes": self.element_container_bytes,
        }


@dataclass(frozen=True)
class Immediate:
    """A signed immediate operand, with optional resolved absolute address."""

    value: int
    resolved_address: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "resolved_address": (
                f"{self.resolved_address:#x}" if self.resolved_address is not None else None
            ),
        }


@dataclass(frozen=True)
class ArchExtras:
    """Architecture-specific instruction metadata.

    - MIPS: ``has_delay_slot`` is True on branches and jumps with a delay slot,
      and ``annuls_delay_slot`` is True on the branch-likely forms, whose
      slot runs only when the branch is taken.
    - ARM32: ``condition`` names the condition guarding the instruction
      (``"eq"``, ``"ne"``, ...; ``None`` when unconditional), ``in_it_block``
      is True when guarded by an enclosing Thumb IT block, ``it_mask`` holds
      the IT block mask (``"t"``, ``"te"``, ...) on the ``it*`` instruction
      itself, and ``isa_mode`` records ``"arm"`` or ``"thumb"`` from blint's
      per-function mode decision.
    - ARM/AArch64: ``operand_shift`` records an explicit register shift or
      extend modifier ``(op, amount)`` when present on a non-memory operand.
    """

    has_delay_slot: bool = False
    annuls_delay_slot: bool = False
    condition: str | None = None
    in_it_block: bool = False
    it_mask: str | None = None
    isa_mode: str | None = None
    operand_shift: tuple[str, int] | None = None
    # x86: the instruction carries a ``lock`` prefix (nyxstone prints the
    # prefix as its own one-byte record; the parser folds it into the next).
    locked: bool = False
    # ARM32: the value an explicit ``pc`` source operand reads (address + 8
    # in ARM state, address + 4 in Thumb), for non-memory reads such as
    # ``add r0, pc, r0``.
    pc_value: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "has_delay_slot": self.has_delay_slot,
            "annuls_delay_slot": self.annuls_delay_slot,
            "condition": self.condition,
            "in_it_block": self.in_it_block,
            "it_mask": self.it_mask,
            "isa_mode": self.isa_mode,
            "operand_shift": list(self.operand_shift) if self.operand_shift else None,
            "locked": self.locked,
            "pc_value": f"{self.pc_value:#x}" if self.pc_value is not None else None,
        }


@dataclass(frozen=True)
class Instruction:
    """Structured operand model for a single disassembled instruction.

    When ``parsed`` is False, all semantic fields are empty/None and
    ``not_parsed_reason`` is ``UNSUPPORTED_INSTRUCTION_REASON``.
    ``noreturn`` is reserved for call-target resolution and left ``None``
    by the instruction parser.
    """

    address: int
    size: int
    bytes: bytes
    mnemonic: str
    operand_text: str
    arch: str
    parsed: bool
    # Which builder filled this record: ``"structured"`` when nyxstone's
    # structured disassembly result filled it, ``"text"`` when the text
    # parsers did. Every other field is identical whichever builder ran.
    source: str = "text"
    kind: InstructionKind = InstructionKind.OTHER
    regs_read: tuple[RegisterUse, ...] = ()
    regs_written: tuple[RegisterUse, ...] = ()
    memory: tuple[MemoryAccess, ...] = ()
    immediates: tuple[Immediate, ...] = ()
    target: int | None = None
    pc_relative_target: int | None = None
    noreturn: bool | None = None
    # True when the instruction may fall through to the next one although
    # its kind is call, return, jump, indirect-*, or trap: ARM conditional
    # forms, PowerPC ``beqlr``, MIPS ``bgezal``, ``teq``/``tw`` and x86
    # ``into``. A cond-branch is always conditional and leaves this False.
    conditional: bool = False
    address_operand: MemoryAccess | None = None
    extras: ArchExtras = field(default_factory=ArchExtras)
    not_parsed_reason: str | None = None
    not_parsed_detail: str | None = None

    def __post_init__(self) -> None:
        if not self.parsed:
            if (
                self.regs_read
                or self.regs_written
                or self.memory
                or self.immediates
                or self.target is not None
                or self.pc_relative_target is not None
                or self.address_operand is not None
                or self.conditional
            ):
                raise ValueError("a not-parsed Instruction must not carry a partial model")
            if self.not_parsed_reason != UNSUPPORTED_INSTRUCTION_REASON:
                object.__setattr__(self, "not_parsed_reason", UNSUPPORTED_INSTRUCTION_REASON)
            if self.kind != InstructionKind.OTHER:
                object.__setattr__(self, "kind", InstructionKind.OTHER)

    @classmethod
    def not_parsed(
        cls,
        *,
        address: int,
        size: int,
        raw_bytes: bytes,
        mnemonic: str,
        operand_text: str,
        arch: str,
        detail: str,
        isa_mode: str | None = None,
        source: str = "text",
    ) -> Instruction:
        """Build a not-parsed record with no partial model."""
        return cls(
            address=address,
            size=size,
            bytes=raw_bytes,
            mnemonic=mnemonic,
            operand_text=operand_text,
            arch=arch,
            parsed=False,
            source=source,
            kind=InstructionKind.OTHER,
            extras=ArchExtras(isa_mode=isa_mode),
            not_parsed_reason=UNSUPPORTED_INSTRUCTION_REASON,
            not_parsed_detail=detail,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": f"{self.address:#x}",
            "size": self.size,
            "bytes": self.bytes.hex(),
            "mnemonic": self.mnemonic,
            "operand_text": self.operand_text,
            "arch": self.arch,
            "parsed": self.parsed,
            "source": self.source,
            "kind": self.kind.value,
            "regs_read": [r.to_dict() for r in self.regs_read],
            "regs_written": [r.to_dict() for r in self.regs_written],
            "memory": [m.to_dict() for m in self.memory],
            "immediates": [im.to_dict() for im in self.immediates],
            "target": f"{self.target:#x}" if self.target is not None else None,
            "pc_relative_target": (
                f"{self.pc_relative_target:#x}" if self.pc_relative_target is not None else None
            ),
            "noreturn": self.noreturn,
            "conditional": self.conditional,
            "address_operand": self.address_operand.to_dict() if self.address_operand else None,
            "extras": self.extras.to_dict(),
            "not_parsed_reason": self.not_parsed_reason,
            "not_parsed_detail": self.not_parsed_detail,
        }
