"""Native control-flow graphs built from the operand model.

The operand model (:mod:`blint.lib.memsafe.isa.model`) is the one place
that knows, for every supported instruction set, whether an instruction
is a call, return, jump, conditional branch, indirect jump or call, or
trap, what its resolved target is, whether it may fall through, and
whether it has a delay slot. This module turns those records into the
block graph: it classifies no terminator from the printed mnemonic and
parses no operand text.

A block ends at every branch, return, trap and no-return call, at every
unparsed instruction (with a reason, never silently joined), and at every
branch or jump-table target inside the function. Other calls do not end
blocks: intra-function shape is what this graph describes, and call
evidence lives on the callgraph. A no-return call ends its block with no
fall-through edge, because control never comes back; a conditional
transfer (a guarded ``bxeq lr``, a PowerPC ``beqlr`` or ``bnectr``, a
conditional trap) keeps its fall-through edge. On MIPS the delay-slot
instruction belongs to its branch's block and the block's edges leave
after the slot. A branch-likely form runs its slot only when the branch
is taken, so its slot is a block of its own, entered only from the
branch and leaving to the branch target.

On x86, AArch64 and ARM32 an indirect jump also gets jump-table edges
when the dispatch is proven: the index value is bounded by a compare and
an out-of-range branch that dominate the jump, the table is a constant
address in read-only memory, and every entry lands on an instruction
start inside the function. The proof follows values, not register names:
each register write makes a new value, a bound applies to the value the
compare read, and a call forgets everything. A bound on an 8- or 16-bit
register covers the low bits only, and reaches the index through a zero
extension of the same bits (x86 ``movzx``, the ARM ``uxtb``, ``uxth`` and
``ubfx``, an ``and`` with a mask of low bits) or because the bits above
were zero already. A sign extension, a high-byte register such as ``ah``
and a write to any part of the register in between end it. How wide a value
is bounds nothing: an opcode byte that no compare tested stays unbounded.
On AArch64 a ``csel`` that
replaces an out-of-range value with zero (``csel x16, x16, xzr, ls``)
bounds its result without a branch. On i386, x86_64 and AArch64 a table
base loaded in one block that dominates the jump, such as before a loop,
stays known when no path from there writes the register; calls on the way
keep it only in the registers the ABI preserves.

Only an instruction that just loads its destination reads a table entry
or copies a frame slot. An x86 ``add`` of a table entry to a register
holding a proven constant is a dispatch relative to that constant. On
i386, when the chain itself overwrites the base register, as in
``add esi, [table+eax*4]; jmp esi``, the base holds at the start of the
chain if no path from a write leads back there, checked again along the
edges to the targets it yields. Anything short of a proof
stays an indirect jump with ``jump_table_unresolved``; entries are never
guessed.

The graph lists every indirect jump that got no jump-table edges in
``unresolved_indirect_jumps``, sorted by address. An entry is
``{"at", "kind", "reason"}``, with ``table``, ``entry_width``, ``bound``
(the number of cases a bound allows) and ``slot`` added when the scan
established them. ``kind`` says what the jump is:

``tail_call_slot``
    A jump to the pointer held in one constant memory slot, such as an
    import thunk's ``jmp [rip+x]``.
``table_dispatch``
    A jump that looked like a table read.
``computed``
    A register or memory target that is neither of the above.

``reason`` says why the graph has no edge for it:

``slot_target``
    The target is whatever the constant slot holds at run time.
``target_constant``
    The register holds a constant address, which gets no edge here.
``value_unknown``
    The target comes from a call, an argument, or memory or arithmetic
    the scan does not follow.
``table_not_constant``
    The table's address is not a known constant.
``target_base_not_constant``
    An entry is added to a register whose value is not proven.
``table_form_not_read``
    The read is indexed, or derived from an indexed read, in a form this
    module does not turn into targets.
``index_not_bounded``
    No compare and branch that dominate the jump bound the index.
``too_few_entries`` / ``too_many_entries``
    The bound is outside the accepted table sizes.
``table_writable``
    The table's bytes can be read, but the memory view does not report
    the range as read-only.
``table_unreadable``
    The memory view cannot read the table.
``target_outside_function``
    An entry leads outside the function.
``target_not_instruction_start``
    An entry lands inside the function on no instruction start.
``target_in_delay_slot``
    An entry lands on a delay slot.
``target_reenters_check``
    An entry leads back into the code that proves the bound.
``no_memory_view``
    No memory view was given, so no table was read.
``architecture_not_read``
    This module reads no table shapes for the architecture.

The list holds at most 256 entries. When it is cut,
``unresolved_indirect_jumps_truncated`` counts the entries left out.

Code that only the C++ exception unwinder enters has no edge here, because
no instruction transfers control to it. The disassembler adds the landing
pads of a function to the finished graph in fields of their own (see
:mod:`blint.lib.landing_pads`), and nothing this module computes reads them.
A table base loaded outside the dispatch chain counts as unknown when code
the entry does not reach, such as a landing pad, writes its register on the
way to the jump.

Architectures the operand model does not cover get no graph: the caller
records ``cfg_not_modelled`` through :func:`not_modelled_cfg` instead of
letting them run under another architecture's rules.

Leaders, blocks, edges and orders are sorted, so the same record list
yields byte-identical output.

The optional ``memory`` argument is the binary view the jump-table
readers use: ``read_memory(address, size) -> bytes | None`` for the
table bytes and ``is_read_only(address, size) -> bool`` for the
read-only check over the whole table. Without it no table is resolved.
"""

from __future__ import annotations

import struct
from collections.abc import Collection
from dataclasses import dataclass, replace
from itertools import pairwise

from blint.lib.abi import AAPCS64, I386_CDECL, SYSV_X86_64
from blint.lib.memsafe.isa.model import (
    Instruction,
    InstructionKind,
    MemoryAccess,
    MemoryDirection,
)

# A real switch table is smaller; a larger bound means the index was not
# usefully bounded.
_MAX_TABLE_ENTRIES = 4096
_MIN_TABLE_ENTRIES = 2

# How many unresolved indirect jumps one graph lists.
_MAX_UNRESOLVED_LISTED = 256

# The kinds of an unresolved indirect jump.
KIND_TAIL_CALL_SLOT = "tail_call_slot"
KIND_TABLE_DISPATCH = "table_dispatch"
KIND_COMPUTED = "computed"

# Why an indirect jump got no jump-table edges (see the module docstring).
REASON_SLOT_TARGET = "slot_target"
REASON_TARGET_CONSTANT = "target_constant"
REASON_VALUE_UNKNOWN = "value_unknown"
REASON_TABLE_NOT_CONSTANT = "table_not_constant"
REASON_TABLE_FORM_NOT_READ = "table_form_not_read"
REASON_TARGET_BASE_NOT_CONSTANT = "target_base_not_constant"
REASON_INDEX_NOT_BOUNDED = "index_not_bounded"
REASON_TOO_FEW_ENTRIES = "too_few_entries"
REASON_TOO_MANY_ENTRIES = "too_many_entries"
REASON_TABLE_WRITABLE = "table_writable"
REASON_TABLE_UNREADABLE = "table_unreadable"
REASON_TARGET_OUTSIDE_FUNCTION = "target_outside_function"
REASON_TARGET_NOT_INSTRUCTION_START = "target_not_instruction_start"
REASON_TARGET_IN_DELAY_SLOT = "target_in_delay_slot"
REASON_TARGET_REENTERS_CHECK = "target_reenters_check"
REASON_NO_MEMORY_VIEW = "no_memory_view"
REASON_ARCHITECTURE_NOT_READ = "architecture_not_read"

# Instructions that only load their destination from memory, per
# architecture. Anything else that reads memory computes a new value.
_PLAIN_LOADS = {
    arch: frozenset(names.split())
    for arch, names in (
        ("x86_64", "mov movzx movsx movsxd"),
        ("i386", "mov movzx movsx movsxd"),
        ("aarch64", "ldr ldrb ldrh ldrsb ldrsh ldrsw ldur ldurb ldurh ldursb ldursh ldursw"),
        ("arm32", "ldr ldrb ldrh ldrsb ldrsh"),
        ("riscv64", "lb lbu lh lhu lw lwu ld c.lw c.ld"),
        ("mips32", "lb lbu lh lhu lw"),
        ("mips64", "lb lbu lh lhu lw lwu ld"),
        ("ppc64le", "lbz lbzx lhz lhzx lha lhax lwz lwzx lwa lwax ld ldx"),
    )
}

# How often the jump-table leaders may change before the partition is
# taken as final. Real code settles in two rounds; the cap keeps a
# pathological input (tables whose targets cut each other's chains)
# bounded, and the graph then says it did not settle.
_MAX_PARTITION_ROUNDS = 8

_CONTROL_KINDS = frozenset(
    {
        InstructionKind.COND_BRANCH,
        InstructionKind.JUMP,
        InstructionKind.INDIRECT_JUMP,
        InstructionKind.RETURN,
        InstructionKind.TRAP,
    }
)
_CALL_KINDS = frozenset({InstructionKind.CALL, InstructionKind.INDIRECT_CALL})

# Unsigned out-of-range conditions. A branch that jumps away when the index
# is strictly above N leaves N + 1 cases on the fall-through path; one that
# jumps at or above N leaves N.
_ABOVE = "hi"
_AT_OR_ABOVE = "hs"
_X86_CONDITIONS = {"ja": _ABOVE, "jnbe": _ABOVE, "jae": _AT_OR_ABOVE, "jnb": _AT_OR_ABOVE, "jnc": _AT_OR_ABOVE}
# The in-range conditions a guarded ARM32 ``ldr pc`` dispatch executes under.
_IN_RANGE = {"ls": 1, "lo": 0, "cc": 0}

# Register families an x86 ``mov reg, [esp]; ret`` thunk can load, by the
# ModRM reg field, for the i386 position-independent base.
_I386_THUNK_REGS = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")

_NATIVE_BITS = {
    "x86_64": 64,
    "aarch64": 64,
    "i386": 32,
    "arm32": 32,
    "riscv64": 64,
    "mips32": 32,
    "mips64": 64,
    "ppc64le": 64,
}
# Architectures whose table shapes this module reads. The others still run
# the value scan, so an index-scaled dispatch is reported unresolved
# instead of passing as a complete graph.
_TABLE_READERS = frozenset({"x86_64", "i386", "aarch64", "arm32"})
_INDEX_SHIFTS = frozenset({None, "lsl", "uxtw", "sxtw", "uxtx", "sxtx"})
# Instructions that enter the kernel, which may change any register or memory.
_SYSTEM_CALLS = frozenset({"syscall", "sysenter", "int", "svc", "swi", "ecall", "sc"})
# How many low bits an ARM zero extension keeps.
_EXTENDED_BITS = {"uxtb": 8, "uxth": 16, "uxtw": 32}
# The segments whose base x86-64 takes as zero.
_FLAT_SEGMENTS = frozenset({"cs", "ds", "es", "ss"})
_SHIFT_LEFT = frozenset({"shl", "sal", "lsl", "slli", "sll", "dsll", "sldi", "slwi"})


def not_modelled_cfg(reason: str = "cfg_not_modelled") -> dict:
    """The reason-only record for a function that gets no block graph."""
    return {
        "block_count": 0,
        "edge_count": 0,
        "cyclomatic_complexity": 0,
        "loop_count": 0,
        "unreachable_block_count": 0,
        "indirect_branch_count": 0,
        "out_of_window_branch_count": 0,
        "max_block_instructions": 0,
        "tail_call_count": 0,
        "complete": False,
        "incomplete_reasons": [reason],
        "not_parsed_instructions": 0,
        "noreturn_call_count": 0,
        "jump_table_unresolved_count": 0,
        "jump_tables": [],
        "unresolved_indirect_jumps": [],
        "annulling_slot_branches": 0,
        "blocks": [],
        "edges": [],
    }


def _is_noreturn_call(record: Instruction) -> bool:
    return (
        record.parsed
        and record.kind in _CALL_KINDS
        and bool(record.noreturn)
        and not record.conditional
    )


def _ends_block(record: Instruction) -> bool:
    """True when this record terminates its block."""
    if not record.parsed:
        return True
    if record.kind in _CALL_KINDS:
        return _is_noreturn_call(record)
    return record.kind in _CONTROL_KINDS


def _is_decision(record: Instruction) -> bool:
    """True when a block-ending record chooses between two successors."""
    if not record.parsed:
        return False
    if record.kind == InstructionKind.COND_BRANCH:
        return True
    return record.conditional and (record.kind in _CONTROL_KINDS or record.kind in _CALL_KINDS)


def _falls_through(record: Instruction) -> bool:
    """True when a block-ending record may continue with the next instruction."""
    if not record.parsed:
        return False
    if record.kind == InstructionKind.COND_BRANCH or record.conditional:
        return True
    if record.kind in _CALL_KINDS:
        return not _is_noreturn_call(record)
    return record.kind not in _CONTROL_KINDS


def _signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value >= 1 << (bits - 1) else value


# --------------------------------------------------------------------------
# Jump-table proofs
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class _Entry:
    """A value read from a table: ``table + index * width``."""

    table: int
    width: int
    signed: bool
    index: int  # the value number of the index
    index_bits: int  # the width the index register was used at


@dataclass(frozen=True)
class _Dispatch:
    """A dispatch target value: an entry, optionally scaled and added to a base."""

    entry: _Entry
    base: int | None  # None: the entry itself is the absolute target
    shift: int = 0
    # The targets are ``base + (index << shift)`` with no table in memory:
    # ARM ``add pc, pc, rN, lsl #2`` into a run of branch instructions.
    computed: bool = False


class _Values:
    """Value numbering over one dominating chain of records.

    Every register write gives the register a new value number unless the
    write is a copy (the same value) or a known computation (a constant
    address, a scaled index, a table entry, an entry added to a base).
    Bounds attach to value numbers, so a bound proven for one value says
    nothing about whatever the register holds after it is written again.
    """

    def __init__(self, native_bits: int) -> None:
        self.native_bits = native_bits
        self.mask = (1 << native_bits) - 1
        self._next = 0
        self.reg: dict[str, int] = {}
        self.const: dict[int, int] = {}
        # (source, lowest bit, bits) -> the value that holds that field of the
        # source with zeros above it. Two copies of one field are one value.
        self.fields: dict[tuple[int, int, int], int] = {}
        # value -> (source, bits) for the fields that start at bit 0.
        self.zext: dict[int, tuple[int, int]] = {}
        # value -> bits: every bit from ``bits`` up is zero, so a bound on
        # the low ``bits`` bits covers the whole register.
        self.fits: dict[int, int] = {}
        self.scaled: dict[int, tuple[int, int, int]] = {}  # value -> (index, bits, scale)
        self.entry: dict[int, _Entry] = {}
        self.dispatch: dict[int, _Dispatch] = {}
        # Values read through an index register, or computed from one,
        # whose table the scan could not name: a jump through one has the
        # shape of a dispatch even when nothing about it is proven. The
        # value is the reason no table was named for it.
        self.indexed: dict[int, str] = {}
        # Values loaded from one constant memory slot, and the slot.
        self.from_slot: dict[int, int] = {}
        self.slots: dict[tuple[int, int, int], int] = {}  # (base value, disp, bits) -> value
        self.bounds: dict[int, list[tuple[int, int]]] = {}  # value -> [(count, bits)]
        self.pending: tuple[int, int, int] | None = None  # (value, bits, immediate)
        # The return address a ``call next`` just pushed, for the ``pop``
        # that follows it.
        self.pushed_return: int | None = None
        # Registers whose constants calls are known to preserve. Empty
        # unless the scan started from a base a dominating block loaded.
        self.preserved: tuple[str, ...] = ()

    def fresh(self) -> int:
        self._next += 1
        return self._next

    def forget(self) -> None:
        """Drop every register and memory fact (a call can change all of them)."""
        self.reg.clear()
        self.slots.clear()
        self.pending = None

    def get(self, family: str) -> int:
        value = self.reg.get(family)
        if value is None:
            value = self.fresh()
            self.reg[family] = value
        return value

    def value_bits(self, value: int) -> int:
        """How many low bits of ``value`` can be other than zero."""
        return self.fits.get(value, self.native_bits)

    def zero_extended(self, source: int, bits: int, lowest: int = 0) -> int:
        """The value that holds ``bits`` bits of ``source`` from ``lowest``, zeros above.

        A source with no bit set above its low ``bits`` already is its own
        zero extension.
        """
        if not lowest and self.value_bits(source) <= bits:
            return source
        value = self.fields.get((source, lowest, bits))
        if value is None:
            value = self.fields[source, lowest, bits] = self.fresh()
            self.fits[value] = bits
            if not lowest:
                self.zext[value] = (source, bits)
        return value

    def bound_of(self, value: int, bits: int) -> int | None:
        """The smallest number of cases a bound proves for ``value`` used at ``bits``.

        A bound proven for more bits than ``need`` holds for the low ones
        too, because dropping high bits never makes a number larger. It is
        left out when it allows more cases than ``need`` bits can count:
        it then says nothing about them.
        """
        need = min(bits, self.value_bits(value))
        counts = [count for count, width in self.bounds.get(value, ()) if width >= need]
        extended = self.zext.get(value)
        if extended is not None:
            source, source_bits = extended
            inner = self.bound_of(source, min(bits, source_bits))
            if inner is not None:
                counts.append(inner)
        count = min(counts, default=None)
        return None if count is None or count > 1 << need else count


def _mnemonic(record: Instruction) -> str:
    """The lower-case mnemonic without a Thumb ``.w``/``.n`` width qualifier."""
    mnemonic = record.mnemonic.lower()
    if record.arch == "arm32" and mnemonic.endswith((".w", ".n")):
        return mnemonic[:-2]
    return mnemonic


def _general_reads(record: Instruction) -> list:
    return [r for r in record.regs_read if r.width and r.family != "pc"]


def _general_writes(record: Instruction) -> list:
    return [r for r in record.regs_written if r.width]


def _writes_flags(record: Instruction) -> bool:
    return any(not r.width for r in record.regs_written)


def _branch_condition(record: Instruction) -> str | None:
    """The unsigned condition a conditional branch tests, from the model."""
    if record.extras.condition:
        return record.extras.condition
    mnemonic = _mnemonic(record)
    if mnemonic in _X86_CONDITIONS:
        return _X86_CONDITIONS[mnemonic]
    for prefix in ("b.", "b"):
        if mnemonic.startswith(prefix) and len(mnemonic) == len(prefix) + 2:
            return mnemonic[len(prefix):]
    return None


def _immediate(record: Instruction) -> int | None:
    """The value of the last immediate operand, after any ``lsl`` the operand carries.

    AArch64 prints ``cmp x0, #1, lsl #12`` with the immediate 1 and the
    shift beside it. Any other shift on an immediate form is not read.
    """
    if not record.immediates:
        return None
    value = record.immediates[-1].value
    shift = record.extras.operand_shift
    if shift:
        operation, amount = shift
        if operation != "lsl":
            return None
        value <<= amount
    return value


def _shift_amount(record: Instruction, arch: str) -> int | None:
    """The amount of a shift-left by an immediate.

    PowerPC ``sldi`` and ``slwi`` are rotate-and-mask aliases whose
    printed operands put the amount first and the mask after it.
    """
    if not record.immediates:
        return None
    if arch == "ppc64le":
        return record.immediates[0].value
    return record.immediates[-1].value


def _assign(values: _Values, write, source_value: int, source_bits: int) -> None:
    """Give a written register the value of a copied source."""
    bits = write.width
    if bits >= values.native_bits and source_bits >= values.native_bits:
        values.reg[write.family] = source_value
    elif bits == 32 and source_bits >= 32 and (write.zero_extends or values.native_bits == 32):
        if values.native_bits == 32:
            values.reg[write.family] = source_value
        else:
            values.reg[write.family] = values.zero_extended(source_value, 32)
    else:
        new = values.fresh()
        if bits == 32 and write.zero_extends and values.native_bits == 64:
            values.fits[new] = 32
        values.reg[write.family] = new


def _clears_upper_bits(values: _Values, write) -> bool:
    """True when a write leaves no old bits in its register."""
    return write.width == values.native_bits or (
        write.width < values.native_bits and write.zero_extends
    )


def _zero_extension(
    values: _Values, record: Instruction, mnemonic: str
) -> tuple[int, int, int] | None:
    """The value a zero extension reads, how many bits it keeps, and from which one.

    This covers x86 ``movzx``, the ARM ``uxtb``, ``uxth``, ``uxtw`` and
    ``ubfx``, and ``and`` with a mask of low bits. A high-byte register such
    as ``ah`` holds bits 15:8 of the numbered value. A rotated ``uxtb`` is
    not read.
    """
    reads = _general_reads(record)
    writes = _general_writes(record)
    if record.memory or len(reads) != 1 or len(writes) != 1:
        return None
    if record.extras.condition or not _clears_upper_bits(values, writes[0]):
        return None
    lowest = 8 if reads[0].high_byte else 0
    if mnemonic in ("and", "ands"):
        mask = _immediate(record)
        if mask is None or mask <= 0 or mask & (mask + 1):
            return None
        bits = mask.bit_length()
    elif mnemonic == "ubfx" and len(record.immediates) == 2:
        lowest, bits = (immediate.value for immediate in record.immediates)
    elif record.immediates or record.extras.operand_shift:
        return None
    elif mnemonic == "movzx":
        bits = reads[0].width
    elif mnemonic in _EXTENDED_BITS:
        bits = _EXTENDED_BITS[mnemonic]
    else:
        return None
    if bits > reads[0].width:
        return None
    return values.get(reads[0].family), bits, lowest


def _slot_key(values: _Values, access: MemoryAccess) -> tuple[int, int, int] | None:
    if access.base is None or access.index is not None or not access.width:
        return None
    # A segment override or an address the operands do not give (x86
    # ``bts [mem], reg`` reaches past the displacement) names no frame slot.
    if access.segment or access.address_unknown or access.offset_subtract:
        return None
    if access.base.family == "pc":
        return None
    return values.get(access.base.family), access.displacement, access.width * 8


def _memory_writes(values: _Values, record: Instruction) -> None:
    """Keep frame-slot facts only across stores that cannot touch them."""
    for access in record.memory:
        if access.direction not in (MemoryDirection.WRITE, MemoryDirection.READ_WRITE):
            continue
        key = _slot_key(values, access)
        sources = [r for r in _general_reads(record) if access.base is None or r.family != access.base.family]
        plain_store = (
            key is not None
            and access.direction == MemoryDirection.WRITE
            and record.kind == InstructionKind.OTHER
            and not record.immediates
            and len(sources) == 1
            and len(record.memory) == 1
            and sources[0].width >= key[2]
            # Neither stores the low bytes of its register in order.
            and not sources[0].high_byte
            and record.mnemonic.lower() != "movbe"
        )
        if key is None:
            values.slots.clear()
            continue
        base_value, displacement, bits = key
        for other in list(values.slots):
            other_base, other_displacement, other_bits = other
            if other_base != base_value or (
                other_displacement < displacement + bits // 8
                and displacement < other_displacement + other_bits // 8
            ):
                del values.slots[other]
        if plain_store:
            stored = values.get(sources[0].family)
            if sources[0].width < values.native_bits and bits == 32:
                stored = values.zero_extended(stored, 32)
            values.slots[key] = stored


def _moves_base(values: _Values, access: MemoryAccess) -> bool:
    """True when a segment override may add a base to the address.

    The byte that encodes a ``ds`` override is also the ``notrack`` prefix
    of an indirect jump in code built for control-flow enforcement. 64-bit
    mode takes the base of ``cs``, ``ds``, ``es`` and ``ss`` as zero, and
    ``ds`` is the segment an i386 table read uses with no override.
    """
    if not access.segment:
        return False
    return access.segment not in (_FLAT_SEGMENTS if values.native_bits == 64 else ("ds",))


def _entry_load(values: _Values, record: Instruction, access: MemoryAccess) -> _Entry | None:
    """The table entry a scaled-index load reads, or None."""
    if not access.width or access.width not in (1, 2, 4, 8):
        return None
    # ARM32 ``[rN, -rM]`` subtracts the index and ``asr``/``ror`` change
    # it; neither is ``table + index * width``. The AArch64 extends keep
    # the index value for the small non-negative indices a bound allows.
    if access.offset_subtract or _moves_base(values, access) or access.address_unknown:
        return None
    if access.shift_op not in _INDEX_SHIFTS:
        return None
    width = access.width
    signed = access.signed
    if access.index is not None and access.base is not None and access.base.family != "pc":
        base_value = values.get(access.base.family)
        index_value = values.get(access.index.family)
        if base_value in values.const and access.scale == width:
            table = values.const[base_value] + access.displacement
            return _Entry(table & values.mask, width, signed, index_value, access.index.width)
        # gcc -O0 on x86: the scale lives in its own ``lea`` and the load
        # adds the scaled index to the table base.
        if access.scale == 1:
            for scaled_value, constant_value in ((base_value, index_value), (index_value, base_value)):
                scaled = values.scaled.get(scaled_value)
                if scaled is not None and constant_value in values.const and scaled[2] == width:
                    table = values.const[constant_value] + access.displacement
                    return _Entry(table & values.mask, width, signed, scaled[0], scaled[1])
        return None
    if access.index is not None and access.base is None and access.scale == width:
        table = access.pc_relative_address
        if table is None:
            table = access.displacement
        return _Entry(
            table & values.mask, width, signed, values.get(access.index.family), access.index.width
        )
    return None


def _indexed_load_reason(values: _Values, access: MemoryAccess) -> str:
    """Why an indexed read named no table."""
    base = access.base
    if base is not None and base.family != "pc" and values.reg.get(base.family) not in values.const:
        return REASON_TABLE_NOT_CONSTANT
    return REASON_TABLE_FORM_NOT_READ


def _constant_slot(values: _Values, access: MemoryAccess) -> int | None:
    """The address of a pointer-sized read from one constant slot, or None."""
    if (
        access.direction != MemoryDirection.READ
        or access.index is not None
        or access.width != values.native_bits // 8
        or _moves_base(values, access)
        or access.address_unknown
        or access.offset_subtract
        or access.offset_register is not None
    ):
        return None
    if access.pc_relative_address is not None:
        return access.pc_relative_address & values.mask
    if access.base is None:
        return access.displacement & values.mask
    constant = values.const.get(values.reg.get(access.base.family, -1))
    if constant is None:
        return None
    return (constant + access.displacement) & values.mask


def _shifted_operand(record: Instruction) -> tuple[int, bool | None] | None:
    """The shift (and extend signedness) on an ``add``'s last register operand."""
    shift = record.extras.operand_shift
    if not shift:
        return 0, None
    operation, amount = shift
    if operation == "lsl":
        return amount, None
    if operation in ("sxtw", "sxth", "sxtb"):
        return amount, True
    if operation in ("uxtw", "uxth", "uxtb"):
        return amount, False
    return None


def _combine(values: _Values, record: Instruction, reads: list) -> _Dispatch | None:
    """An entry added to a constant base, from an ``add`` with two register sources."""
    if len(reads) != 2 or record.immediates:
        return None
    shifted = _shifted_operand(record)
    if shifted is None:
        return None
    shift, extend_signed = shifted
    first, second = (values.get(r.family) for r in reads)
    for base_value, entry_value, entry_position in ((first, second, 1), (second, first, 0)):
        if base_value not in values.const:
            continue
        entry = values.entry.get(entry_value)
        if entry is None:
            continue
        # Only the last operand carries the shift or extend.
        if entry_position == 0 and (shift or extend_signed is not None):
            return None
        if extend_signed is not None:
            entry = _Entry(entry.table, entry.width, extend_signed, entry.index, entry.index_bits)
        return _Dispatch(entry, values.const[base_value], shift)
    return None


def _thumb_pc_base(record: Instruction) -> int | None:
    mode = record.extras.isa_mode
    if mode == "thumb":
        return record.address + 4
    if mode == "arm":
        return record.address + 8
    return None


def _call_thunk_register(record: Instruction, memory) -> str | None:
    """The register an i386 ``mov reg, [esp]; ret`` thunk loads, or None."""
    if memory is None or record.kind != InstructionKind.CALL or record.target is None:
        return None
    code = memory.read_memory(record.target, 4)
    if not code or len(code) != 4:
        return None
    if code[0] != 0x8B or code[2] != 0x24 or code[3] != 0xC3 or (code[1] & 0xC7) != 0x04:
        return None
    return _I386_THUNK_REGS[(code[1] >> 3) & 7]


def _select_clamp(values: _Values, record: Instruction) -> int | None:
    """The number of cases an AArch64 ``csel`` clamp leaves in its result.

    After ``cmp x16, #N``, ``csel x16, x16, xzr, ls`` yields ``x16`` when
    it is at most N and zero otherwise, so the result never exceeds N
    whatever path reached it.
    """
    condition = record.extras.condition
    if _mnemonic(record) != "csel" or condition not in ("ls", "lo", "cc") or values.pending is None:
        return None
    operands = [part.strip() for part in record.operand_text.split(",")]
    writes = _general_writes(record)
    reads = [r for r in _general_reads(record) if r.name not in ("xzr", "wzr")]
    if len(operands) != 4 or operands[2] not in ("xzr", "wzr") or len(writes) != 1:
        return None
    if len(reads) != 1 or reads[0].name != operands[1]:
        return None
    value, bits, immediate = values.pending
    source = values.reg.get(reads[0].family)
    if source != value or bits < min(writes[0].width, values.value_bits(value)):
        return None
    return max(immediate + _IN_RANGE[condition], 1)


def _is_plain_load(record: Instruction, mnemonic: str) -> bool:
    condition = record.extras.condition if record.arch == "arm32" else None
    if condition:
        mnemonic = mnemonic.removesuffix(condition)
    return mnemonic in _PLAIN_LOADS.get(record.arch, ())


def _added_entry(values: _Values, record: Instruction) -> _Entry | None:
    """The table entry an x86 ``add reg, [table+index*width]`` adds to ``reg``.

    The entry and the register must be as wide as a pointer, so the sum
    wraps as the address does.
    """
    writes = _general_writes(record)
    if (
        record.arch not in ("x86_64", "i386")
        or _mnemonic(record) != "add"
        or record.immediates
        or len(record.memory) != 1
        or record.memory[0].direction != MemoryDirection.READ
        or record.memory[0].index is None
        or len(writes) != 1
        or writes[0].width != values.native_bits
    ):
        return None
    entry = _entry_load(values, record, record.memory[0])
    if entry is None or entry.width * 8 != values.native_bits:
        return None
    return entry


def _derived_reason(values: _Values, record: Instruction, reads: list) -> str:
    """Why a value computed from an indexed read has no named table."""
    if _added_entry(values, record) is not None:
        return REASON_TARGET_BASE_NOT_CONSTANT
    for access in record.memory:
        if access.direction != MemoryDirection.READ:
            continue
        if access.index is not None:
            return _indexed_load_reason(values, access)
        if access.base is not None:
            why = values.indexed.get(values.reg.get(access.base.family))
            if why is not None:
                return why
    for read in reads:
        why = values.indexed.get(values.reg.get(read.family))
        if why is not None:
            return why
    return REASON_TABLE_FORM_NOT_READ


def _step(values: _Values, record: Instruction, arch: str, memory) -> None:
    """Apply one non-terminating record of the chain to the value state."""
    mnemonic = _mnemonic(record)
    if not record.parsed or mnemonic in _SYSTEM_CALLS:
        values.forget()
        return
    pushed_return, values.pushed_return = values.pushed_return, None
    if record.kind in _CALL_KINDS:
        next_address = (record.address + record.size) & values.mask
        if arch == "i386" and record.kind == InstructionKind.CALL and record.target == next_address:
            # ``call next; pop reg``: clang's position-independent base.
            # Nothing runs between the call and its target.
            values.pushed_return = next_address
            return
        thunk = _call_thunk_register(record, memory) if arch == "i386" else None
        kept = {
            family: value
            for family in values.preserved
            if (value := values.reg.get(family)) in values.const
        }
        values.forget()
        values.reg.update(kept)
        if thunk is not None:
            constant = values.fresh()
            values.const[constant] = (record.address + record.size) & values.mask
            values.reg[thunk] = constant
        return
    if record.kind == InstructionKind.COND_BRANCH:
        if values.pending is not None:
            condition = _branch_condition(record)
            value, bits, immediate = values.pending
            if condition == _ABOVE:
                values.bounds.setdefault(value, []).append((immediate + 1, bits))
            elif condition in (_AT_OR_ABOVE, "cs"):
                values.bounds.setdefault(value, []).append((immediate, bits))
        return

    reads = _general_reads(record)
    writes = _general_writes(record)
    if pushed_return is not None and mnemonic == "pop":
        popped = [write for write in writes if write.family not in ("esp", "rsp")]
        if len(popped) == 1 and popped[0].width == 32:
            constant = values.fresh()
            values.const[constant] = pushed_return
            values.reg[popped[0].family] = constant
            return

    # A compare against an immediate: the next unsigned out-of-range branch
    # bounds the value it read. A subtraction tests the same value before
    # writing its result.
    compare = None
    immediate = _immediate(record)
    if mnemonic in ("cmp", "sub", "subs") and immediate is not None and immediate >= 0:
        if record.memory and record.memory[0].direction == MemoryDirection.READ and not reads[1:]:
            key = _slot_key(values, record.memory[0])
            if key is not None:
                slot_value = values.slots.get(key)
                if slot_value is None:
                    slot_value = values.fresh()
                    values.slots[key] = slot_value
                compare = (slot_value, key[2], immediate)
        elif not record.memory and reads and (mnemonic == "cmp" or len(reads) == 1):
            operand = reads[0] if mnemonic == "cmp" else reads[-1]
            # Bits 15:8, which ``ah`` names, are not the low bits that a
            # bound describes.
            if not operand.high_byte:
                compare = (values.get(operand.family), operand.width, immediate)
    clamped = _select_clamp(values, record) if arch == "aarch64" else None

    # Only a flag write replaces the compare the next branch tests: AArch64
    # ``sub`` without ``s`` leaves the flags of an earlier ``cmp`` intact.
    if _writes_flags(record):
        values.pending = compare

    _memory_writes(values, record)

    # Computations whose result the dispatch can name, read before the write.
    extension = _zero_extension(values, record, mnemonic)
    result = None  # ("const", address) | ("scaled", tuple) | ("entry", _Entry) | ("dispatch", _Dispatch) | ("value", value, bits) | ("extended", value, bits, lowest bit)
    loads = [a for a in record.memory if a.direction == MemoryDirection.READ]
    if len(writes) == 1 and loads and len(record.memory) == 1:
        access = loads[0]
        if _is_plain_load(record, mnemonic):
            entry = _entry_load(values, record, access)
            if entry is not None:
                result = ("entry", entry)
            else:
                key = _slot_key(values, access)
                if key is not None and key in values.slots:
                    result = ("value", values.slots[key], key[2])
                    if (
                        key[2] < 32
                        and not access.signed
                        and not record.extras.condition
                        and _clears_upper_bits(values, writes[0])
                    ):
                        result = ("extended", values.slots[key], key[2], 0)
        elif (added := _added_entry(values, record)) is not None:
            base = values.const.get(values.reg.get(writes[0].family, -1))
            if base is not None:
                result = ("dispatch", _Dispatch(added, base))
    elif len(writes) == 1 and not record.memory:
        write = writes[0]
        address = record.address_operand
        if mnemonic == "lea" and address is not None:
            if address.pc_relative_address is not None and address.index is None:
                result = ("const", address.pc_relative_address)
            elif (
                address.base is None
                and address.index is not None
                and address.pc_relative_address is None
                and address.displacement == 0
                and address.scale in (2, 4, 8)
            ):
                result = ("scaled", (values.get(address.index.family), address.index.width, address.scale))
        elif mnemonic in ("adr", "adrp") or (
            mnemonic == "add" and record.pc_relative_target is not None
        ):
            if mnemonic == "adrp" and record.immediates and record.immediates[-1].resolved_address is not None:
                result = ("const", record.immediates[-1].resolved_address)
            elif record.pc_relative_target is not None:
                result = ("const", record.pc_relative_target)
        elif mnemonic in ("and", "ands") and record.immediates and len(reads) == 1:
            mask = _immediate(record)
            if mask is not None and mask >= 0 and not writes[0].high_byte:
                result = ("masked", mask + 1)
        elif (
            mnemonic in _SHIFT_LEFT
            and record.immediates
            and len(reads) == 1
            and 1 <= (_shift_amount(record, arch) or 0) <= 3
        ):
            result = (
                "scaled",
                (values.get(reads[0].family), reads[0].width, 1 << (_shift_amount(record, arch) or 0)),
            )
        elif mnemonic in ("add", "sub") and record.immediates and len(reads) == 1:
            source = values.get(reads[0].family)
            delta = _immediate(record)
            if source in values.const and delta is not None:
                if mnemonic == "sub":
                    delta = -delta
                result = ("const", values.const[source] + delta)
        elif mnemonic == "add" and len(reads) == 2:
            dispatch = _combine(values, record, reads)
            if dispatch is not None:
                result = ("dispatch", dispatch)
        elif mnemonic in ("cdqe", "movsxd", "sxtw", "movsx") and len(reads) == 1 and not record.immediates:
            entry = values.entry.get(values.get(reads[0].family))
            if entry is not None and entry.width == 4 and reads[0].width == 32:
                result = ("entry", _Entry(entry.table, entry.width, True, entry.index, entry.index_bits))
        elif mnemonic in ("mov", "movz") and len(reads) == 1 and not record.immediates:
            result = ("value", values.get(reads[0].family), reads[0].width)
        elif extension is not None:
            result = ("extended", *extension)

    slot = None
    if loads and len(record.memory) == 1 and _is_plain_load(record, mnemonic):
        slot = _constant_slot(values, loads[0])

    derived_from_index = any(
        access.direction == MemoryDirection.READ
        and access.index is not None
        and (access.scale >= 2 or values.reg.get(access.index.family) in values.scaled
             or (access.base is not None and values.reg.get(access.base.family) in values.scaled))
        for access in record.memory
    ) or any(
        (value := values.reg.get(read.family)) is not None
        and (
            value in values.indexed
            or value in values.entry
            or value in values.dispatch
            or (value in values.scaled and mnemonic not in _SHIFT_LEFT)
        )
        for read in reads
    ) or any(
        access.direction == MemoryDirection.READ
        and access.base is not None
        and values.reg.get(access.base.family) in values.indexed
        for access in record.memory
    )
    why = None
    if derived_from_index and (result is None or result[0] == "extended"):
        why = _derived_reason(values, record, reads)
    # The low bits that can be other than zero in the one register the
    # instruction writes. A conditional ARM32 form may leave the old value.
    written_bits = values.native_bits
    if len(writes) == 1 and _clears_upper_bits(values, writes[0]):
        written_bits = writes[0].width
        if arch == "arm32" and record.extras.condition:
            pass
        elif loads and len(record.memory) == 1 and _is_plain_load(record, mnemonic):
            if loads[0].width and not loads[0].signed:
                written_bits = min(written_bits, loads[0].width * 8)
        elif extension is not None:
            written_bits = min(written_bits, extension[1])
    for write in writes:
        new = values.fresh()
        values.reg[write.family] = new
        if len(writes) == 1:
            values.fits[new] = written_bits
        elif write.width == 32 and write.zero_extends and values.native_bits == 64:
            values.fits[new] = 32
        if why is not None:
            values.indexed[values.reg[write.family]] = why
    if clamped is not None and len(writes) == 1:
        values.bounds.setdefault(values.reg[writes[0].family], []).append((clamped, writes[0].width))
    if slot is not None:
        # A pre- or post-indexed load also writes its base register.
        base = loads[0].base
        loaded = [w for w in writes if base is None or w.family != base.family]
        if len(loaded) == 1 and (result is None or result[0] != "value"):
            values.from_slot[values.reg[loaded[0].family]] = slot
    if result is None or len(writes) != 1:
        return
    write = writes[0]
    kind = result[0]
    if kind == "value":
        _assign(values, write, result[1], result[2])
        return
    if kind == "extended":
        new = values.zero_extended(*result[1:])
        values.reg[write.family] = new
        if why is not None and new != result[1]:
            values.indexed[new] = why
        return
    if write.width < 32 and kind != "masked":
        # An x86 write that keeps the old upper bits makes no address, no
        # scaled index and no entry out of the whole register.
        if kind in ("entry", "scaled"):
            values.indexed[values.reg[write.family]] = REASON_TABLE_FORM_NOT_READ
        return
    if kind == "masked" and extension is not None:
        # A mask of low bits also keeps what is known of the source.
        new = values.zero_extended(*extension)
    else:
        new = values.fresh()
        values.fits[new] = written_bits
    values.reg[write.family] = new
    if slot is not None:
        values.from_slot[new] = slot
    if kind == "masked":
        # The result is at most the mask; a write that keeps the upper bits
        # (an 8- or 16-bit x86 register) bounds only its own width.
        bits = values.native_bits if write.zero_extends or write.width >= values.native_bits else write.width
        values.bounds.setdefault(new, []).append((result[1], bits))
    elif kind == "const":
        values.const[new] = result[1] & values.mask
    elif kind == "scaled":
        values.scaled[new] = result[1]
    elif kind == "entry":
        values.entry[new] = result[1]
    elif kind == "dispatch":
        values.dispatch[new] = result[1]


def _guarded(
    values: _Values, record: Instruction, index_value: int, index_bits: int, count: int | None
) -> tuple[int | None, bool]:
    """Apply the bound an ARM32 conditional dispatch carries itself.

    ``ldrls pc, [pc, r0, lsl #2]`` after ``cmp r0, #N`` runs only for
    ``r0 <= N``. Returns the count and whether the jump may use it; any
    other condition on the jump leaves the dispatch unproven.
    """
    if not record.conditional:
        return count, True
    condition = record.extras.condition
    if condition not in _IN_RANGE or values.pending is None:
        return None, False
    value, bits, immediate = values.pending
    if value != index_value or bits < min(index_bits, values.value_bits(value)):
        return None, False
    guarded = immediate + _IN_RANGE[condition]
    return (guarded if count is None else min(count, guarded)), True


def _arm32_memory_dispatch(
    values: _Values, record: Instruction, mnemonic: str
) -> tuple[_Dispatch | None, int | None, bool]:
    """``tbb``, ``tbh`` and ``ldr pc, [base, index, lsl #2]`` on ARM32."""
    access = record.memory[0]
    if access.base is None or access.index is None:
        return None, None, False
    if access.offset_subtract or access.address_unknown or access.shift_op not in (None, "lsl"):
        return None, None, True
    pc_base = _thumb_pc_base(record)
    if pc_base is None:
        return None, None, True
    if access.base.family == "pc":
        table = pc_base
    else:
        base_value = values.get(access.base.family)
        if base_value not in values.const:
            return None, None, True
        table = (values.const[base_value] + access.displacement) & values.mask
    index_value = values.get(access.index.family)
    if mnemonic in ("tbb", "tbh"):
        width = 1 if mnemonic == "tbb" else 2
        if access.scale != width:
            return None, None, True
        # The branch is relative to the jump's own pc, wherever the table is.
        dispatch = _Dispatch(_Entry(table, width, False, index_value, access.index.width), pc_base, 1)
    elif access.width == 4 and access.scale == 4 and (
        access.base.family != "pc" or record.extras.isa_mode == "arm"
    ):
        dispatch = _Dispatch(_Entry(table, 4, False, index_value, access.index.width), None)
    else:
        return None, None, True
    count, usable = _guarded(
        values, record, index_value, access.index.width, values.bound_of(index_value, access.index.width)
    )
    if not usable:
        return dispatch, None, True
    return dispatch, count, True


def _arm32_computed_dispatch(
    values: _Values, record: Instruction
) -> tuple[_Dispatch | None, int | None, bool] | None:
    """ARM ``add pc, pc, rN, lsl #2``: a branch into a run of branch instructions.

    The jump lands on ``pc + 8 + 4 * rN``, where each slot holds a branch
    to one case, so its targets come from the index alone.
    """
    if not _mnemonic(record).startswith("add"):
        return None
    if not any(r.family == "pc" for r in record.regs_read) or record.immediates:
        return None
    reads = _general_reads(record)
    if len(reads) != 1 or record.extras.operand_shift != ("lsl", 2):
        return None
    index_value = values.get(reads[0].family)
    base = (record.address + 8) & values.mask
    dispatch = _Dispatch(_Entry(base, 4, False, index_value, reads[0].width), base, 2, computed=True)
    count, usable = _guarded(
        values, record, index_value, reads[0].width, values.bound_of(index_value, reads[0].width)
    )
    if not usable:
        return dispatch, None, True
    return dispatch, count, True


def _dispatch_at(
    values: _Values, record: Instruction, arch: str
) -> tuple[_Dispatch | None, int | None, bool]:
    """The table the terminating indirect jump reads, its index bound, and its shape.

    Returns ``(dispatch, count, shape)``: ``dispatch`` names the table and
    how its entries become targets, ``count`` is the proven number of
    cases (or None), and ``shape`` says whether the jump looked like a
    table dispatch at all.
    """
    mnemonic = _mnemonic(record)
    pointer = values.native_bits // 8
    if arch == "arm32" and record.memory:
        return _arm32_memory_dispatch(values, record, mnemonic)
    if arch == "arm32" and not record.memory and record.extras.isa_mode == "arm":
        computed = _arm32_computed_dispatch(values, record)
        if computed is not None:
            return computed
    if record.memory:
        # x86 ``jmp [table + index * pointer]``: absolute entries.
        access = record.memory[0]
        if arch not in ("x86_64", "i386") or access.direction != MemoryDirection.READ:
            return None, None, False
        if access.index is None:
            return None, None, False
        entry = _entry_load(values, record, access)
        if entry is None or entry.width != pointer:
            return None, None, True
        return _Dispatch(entry, None), values.bound_of(entry.index, entry.index_bits), True
    reads = _general_reads(record)
    dispatch = None
    if len(reads) == 1:
        value = values.get(reads[0].family)
        dispatch = values.dispatch.get(value)
        if dispatch is None and value in values.entry and values.entry[value].width == pointer:
            dispatch = _Dispatch(values.entry[value], None)
    elif len(reads) == 2 and arch == "arm32":
        # ``add pc, rbase, rentry`` combines and dispatches in one step.
        dispatch = _combine(values, record, reads)
    if dispatch is None:
        return None, None, any(
            (value := values.get(r.family)) in values.entry or value in values.indexed
            for r in reads
        )
    entry = dispatch.entry
    return dispatch, values.bound_of(entry.index, entry.index_bits), True


def _table_fault(memory, address: int, size: int) -> str:
    """Why a table that is not reported read-only is left unread."""
    raw = memory.read_memory(address, size)
    if raw and len(raw) == size:
        return REASON_TABLE_WRITABLE
    return REASON_TABLE_UNREADABLE


def _table_targets(dispatch: _Dispatch, count: int, memory, mask: int) -> list[int] | str:
    """The addresses a table's entries lead to, or the reason it cannot be read."""
    entry = dispatch.entry
    if dispatch.computed and dispatch.base is not None:
        return [(dispatch.base + (index << dispatch.shift)) & mask for index in range(count)]
    size = entry.width * count
    if not memory.is_read_only(entry.table, size):
        return _table_fault(memory, entry.table, size)
    raw = memory.read_memory(entry.table, size)
    if not raw or len(raw) != size:
        return REASON_TABLE_UNREADABLE
    form = {1: "B", 2: "H", 4: "I", 8: "Q"}[entry.width]
    raw_values = struct.unpack(f"<{count}{form}", raw)
    targets = []
    for value in raw_values:
        if entry.signed:
            value = _signed(value, entry.width * 8)
        if dispatch.base is None:
            targets.append(value & mask)
        else:
            targets.append((dispatch.base + (value << dispatch.shift)) & mask)
    return targets


@dataclass(frozen=True)
class _Unresolved:
    """An indirect jump that got no jump-table edges, and why."""

    kind: str
    reason: str
    shape: bool  # the graph counts it as ``jump_table_unresolved``
    table: int | None = None
    entry_width: int | None = None
    bound: int | None = None
    slot: int | None = None

    def to_dict(self, address: int) -> dict:
        record: dict = {"at": hex(address), "kind": self.kind, "reason": self.reason}
        if self.table is not None:
            record["table"] = hex(self.table)
        if self.entry_width is not None:
            record["entry_width"] = self.entry_width
        if self.bound is not None:
            record["bound"] = self.bound
        if self.slot is not None:
            record["slot"] = hex(self.slot)
        return record


@dataclass(frozen=True)
class _Table:
    """A proven dispatch: its targets and its jump-table record."""

    targets: list[int]
    record: dict
    bound: int


def _table_dispatch(
    dispatch: _Dispatch | None, reason: str, shape: bool, count: int | None = None
) -> _Unresolved:
    """An unresolved table dispatch, with what is known of its table."""
    if dispatch is None:
        return _Unresolved(KIND_TABLE_DISPATCH, reason, shape)
    entry = dispatch.entry
    return _Unresolved(
        KIND_TABLE_DISPATCH,
        reason,
        shape,
        # A computed dispatch branches into code and reads no table.
        table=None if dispatch.computed else entry.table,
        entry_width=None if dispatch.computed else entry.width,
        bound=count,
    )


def _not_a_table(values: _Values, record: Instruction) -> _Unresolved:
    """Classify a jump that does not look like a table read."""
    reads = _general_reads(record)
    slot = None
    if record.memory:
        slot = _constant_slot(values, record.memory[0])
    elif reads and (len(reads) == 1 or _mnemonic(record).startswith("bra")):
        # AArch64 ``braa x16, x17`` names the target first and the
        # authentication modifier second.
        value = values.reg.get(reads[0].family, -1)
        slot = values.from_slot.get(value)
        if slot is None and value in values.const:
            return _Unresolved(KIND_COMPUTED, REASON_TARGET_CONSTANT, False)
    if slot is not None:
        return _Unresolved(KIND_TAIL_CALL_SLOT, REASON_SLOT_TARGET, False, slot=slot)
    return _Unresolved(KIND_COMPUTED, REASON_VALUE_UNKNOWN, False)


def _shape_reason(values: _Values, record: Instruction) -> str:
    """Why a jump with the shape of a table read named no table."""
    if record.memory:
        return _indexed_load_reason(values, record.memory[0])
    for read in _general_reads(record):
        why = values.indexed.get(values.reg.get(read.family))
        if why is not None:
            return why
    return REASON_TABLE_FORM_NOT_READ


def _resolve_dispatch(
    records: list[Instruction],
    chain_start: int,
    term: int,
    arch: str,
    memory,
    seed: dict[str, int] | None = None,
    preserved: tuple[str, ...] = (),
) -> _Table | _Unresolved:
    """Resolve one indirect jump as a table dispatch.

    Returns the targets and table record when every rule holds, otherwise
    what the jump looked like and the first rule that did not hold.
    """
    native_bits = _NATIVE_BITS.get(arch)
    if native_bits is None:
        return _Unresolved(KIND_COMPUTED, REASON_ARCHITECTURE_NOT_READ, False)
    values = _Values(native_bits)
    values.preserved = preserved
    for family, address in (seed or {}).items():
        constant = values.fresh()
        values.const[constant] = address
        values.reg[family] = constant
    for index in range(chain_start, term):
        _step(values, records[index], arch, memory)
    record = records[term]
    dispatch, count, shape = _dispatch_at(values, record, arch)
    if arch not in _TABLE_READERS:
        if shape:
            return _table_dispatch(None, REASON_ARCHITECTURE_NOT_READ, True)
        return _not_a_table(values, record)
    if dispatch is not None and dispatch.base is None and memory is not None:
        # Absolute entries from writable memory are a function-pointer
        # array (a vtable or a callback slot): a tail call through it is
        # not a switch inside this function. A read-only table whose
        # entries leave the function stays an unresolved dispatch.
        entry = dispatch.entry
        if not memory.is_read_only(entry.table, entry.width):
            reason = _table_fault(memory, entry.table, entry.width)
            return _table_dispatch(dispatch, reason, False, count)
    if dispatch is None:
        if shape:
            return _table_dispatch(None, _shape_reason(values, record), True)
        return _not_a_table(values, record)
    if count is None:
        return _table_dispatch(dispatch, REASON_INDEX_NOT_BOUNDED, shape)
    if memory is None:
        return _table_dispatch(dispatch, REASON_NO_MEMORY_VIEW, shape, count)
    if count < _MIN_TABLE_ENTRIES:
        return _table_dispatch(dispatch, REASON_TOO_FEW_ENTRIES, shape, count)
    if count > _MAX_TABLE_ENTRIES:
        return _table_dispatch(dispatch, REASON_TOO_MANY_ENTRIES, shape, count)
    targets = _table_targets(dispatch, count, memory, values.mask)
    if isinstance(targets, str):
        return _table_dispatch(dispatch, targets, shape, count)
    table = {
        "at": record.address,
        "address": dispatch.entry.table,
        "entries": count,
        "width": dispatch.entry.width,
    }
    return _Table(targets, table, count)


# The i386 registers the ABI table says survive calls (the callee-saved
# general-purpose registers, stack pointer aside), which gcc and MSVC use
# to hold the position-independent base.
_I386_PRESERVED = tuple(sorted(I386_CDECL.callee_saved - {"esp"}))


def _reachable(successors: list[list[int]], start: list[int], avoid: int | None) -> set[int]:
    seen: set[int] = set()
    stack = [block for block in start if block != avoid]
    while stack:
        block = stack.pop()
        if block in seen:
            continue
        seen.add(block)
        stack.extend(child for child in successors[block] if child != avoid and child not in seen)
    return seen


_I386_SEED_FAMILIES = _I386_PRESERVED + ("eax", "ecx", "edx")

# The registers that survive calls under every ABI blint reads for the
# architecture, stack pointer aside.
_PRESERVED = {
    "i386": _I386_PRESERVED,
    "x86_64": tuple(sorted(SYSV_X86_64.callee_saved - {"rsp"})),
    "aarch64": tuple(sorted(AAPCS64.callee_saved - {"sp"})),
}
# Instructions that load a constant address, which may start a table base.
_ADDRESS_LOADS = frozenset({"lea", "adr", "adrp"})
# Bounds on the search for a table base outside the chain.
_MAX_BASE_BLOCKS = 4
_MAX_BASE_SEARCHES = 128


def _register_writers(
    records: list[Instruction], families: Collection[str]
) -> dict[str, list[int]]:
    """The records that may write each register.

    A record the model could not parse may write any of them.
    """
    writers: dict[str, list[int]] = {family: [] for family in families}
    for index, record in enumerate(records):
        written = {write.family for write in record.regs_written}
        for family, indices in writers.items():
            if not record.parsed or family in written:
                indices.append(index)
    return writers


def _predecessors(successors: list[list[int]]) -> list[list[int]]:
    predecessors: list[list[int]] = [[] for _ in successors]
    for src, children in enumerate(successors):
        for child in children:
            predecessors[child].append(src)
    return predecessors


def _dominating_constant(
    records: list[Instruction],
    block_bounds: list[tuple[int, int]],
    successors: list[list[int]],
    chain_block: int,
    memory,
    arch: str,
    family: str,
    writers: list[int],
    def_blocks: list[int],
    writer_blocks: list[int],
    to_chain: set[int],
    from_entry: set[int],
) -> int | None:
    """The constant a register holds when a dispatch chain starts, or None.

    One of ``def_blocks`` must compute it, dominate the chain (the chain
    is unreachable from the entry once the block is removed), and be the
    only block on a path to the chain that may write the register.
    """
    preserved = _PRESERVED[arch]
    for block in def_blocks:
        if block == chain_block or block not in to_chain or block >= len(block_bounds):
            continue
        if block != 0 and block not in from_entry:
            continue
        start, end = block_bounds[block]
        values = _Values(_NATIVE_BITS[arch])
        if arch != "i386":
            values.preserved = preserved
        for index in range(start, end):
            if records[index].kind in _CONTROL_KINDS:
                break
            _step(values, records[index], arch, memory)
        constant = values.const.get(values.reg.get(family, -1))
        if constant is None:
            continue
        if chain_block in _reachable(successors, [0], block):
            continue
        between = _reachable(successors, successors[block], block) & to_chain
        if any(other in between for other in writer_blocks if other != block):
            continue
        if family not in preserved:
            # A register calls may change holds its value only when no
            # call runs after the definition on the way to the chain.
            last_write = max(index for index in writers if start <= index < end)
            spans = [range(last_write + 1, end)] + [
                range(*block_bounds[other])
                for other in between | {chain_block}
                if other < len(block_bounds)
            ]
            if any(records[index].kind in _CALL_KINDS for span in spans for index in span):
                continue
        return constant
    return None


def _i386_pic_seed(
    records: list[Instruction],
    block_bounds: list[tuple[int, int]],
    block_of_instr: list[int],
    successors: list[list[int]],
    chain_block: int,
    memory,
    writers: dict[str, list[int]],
) -> dict[str, int]:
    """The i386 PIC base registers whose value is known when a dispatch chain starts.

    gcc loads the GOT address once, in the function's first blocks
    (``call __x86.get_pc_thunk.bx; add ebx, imm``), and keeps it in a
    preserved register across loops and calls.

    ``successors`` must over-approximate control flow: a block that ends
    in an unresolved indirect jump or an unparsed record may continue
    anywhere, so it needs an edge to a node that reaches every block.
    """
    seed: dict[str, int] = {}
    to_chain = _reachable(_predecessors(successors), [chain_block], None)
    from_entry = _reachable(successors, [0], None)
    for family in _I386_SEED_FAMILIES:
        writer_blocks = sorted({block_of_instr[index] for index in writers[family]})
        constant = _dominating_constant(
            records,
            block_bounds,
            successors,
            chain_block,
            memory,
            "i386",
            family,
            writers[family],
            writer_blocks,
            writer_blocks,
            to_chain,
            from_entry,
        )
        if constant is not None:
            seed[family] = constant
    return seed


def _chain_inputs(records: list[Instruction], chain_start: int, term: int) -> list[str]:
    """The registers a chain reads before writing them."""
    written: set[str] = set()
    inputs: set[str] = set()
    for record in records[chain_start : term + 1]:
        inputs.update(r.family for r in _general_reads(record) if r.family not in written)
        written.update(r.family for r in _general_writes(record))
    return sorted(inputs - {"rsp", "rip", "sp", "xzr"})


def _relative_base_dispatch(
    records: list[Instruction],
    block_bounds: list[tuple[int, int]],
    block_of_instr: list[int],
    successors: list[list[int]],
    chain_block: int,
    chain_start: int,
    term: int,
    memory,
    writers: dict[str, list[int]],
    seed: dict[str, int],
    index_of,
) -> _Table | None:
    """An i386 dispatch whose chain overwrites its own base register.

    The base holds at the start of the chain the first time the jump runs
    if no other path there may write it. It holds every later time if the
    jump's own targets lead to no write that returns there, so the claim
    is checked first without the jump's edges and then along them.
    """
    jump_block = block_of_instr[term]
    if any(not records[index].parsed for index in range(*block_bounds[jump_block])):
        return None
    families = sorted(
        {
            write.family
            for record in records[chain_start:term]
            if _mnemonic(record) == "add" and any(a.index is not None for a in record.memory)
            for write in _general_writes(record)
            if write.family in writers
        }
    )
    if not families:
        return None

    def constants(jump_edges: list[int]) -> dict[str, int]:
        graph = list(successors)
        graph[jump_block] = jump_edges
        from_entry = _reachable(graph, [0], None)
        if chain_block not in from_entry:
            return {}
        predecessors = _predecessors(graph)
        # Blocks with a path of at least one edge into the chain: a write
        # after the chain starts matters only if control comes back.
        to_chain = _reachable(predecessors, predecessors[chain_block], None)
        found = {}
        for family in families:
            writer_blocks = sorted({block_of_instr[index] for index in writers[family]})
            constant = _dominating_constant(
                records,
                block_bounds,
                graph,
                chain_block,
                memory,
                "i386",
                family,
                writers[family],
                writer_blocks,
                writer_blocks,
                to_chain,
                from_entry,
            )
            if constant is not None:
                found[family] = constant
        return found

    candidate = constants([])
    if not candidate:
        return None
    outcome = _resolve_dispatch(
        records, chain_start, term, "i386", memory, seed | candidate, _PRESERVED["i386"]
    )
    if not isinstance(outcome, _Table):
        return None
    indices = [index_of(target) for target in outcome.targets]
    if any(index is None for index in indices):
        # The first run already leaves the listing, so no edge is drawn
        # and the caller reports the entry that does.
        return outcome
    edges = sorted({block_of_instr[index] for index in indices if index is not None})
    return outcome if constants(edges) == candidate else None


class _BaseSearch:
    """Table bases that blocks outside a dispatch chain load, for one partition."""

    def __init__(self, records, block_bounds, block_of_instr, successors, memory, arch) -> None:
        self.records = records
        self.block_bounds = block_bounds
        self.block_of_instr = block_of_instr
        self.successors = successors
        self.memory = memory
        self.arch = arch
        self.from_entry = _reachable(successors, [0], None)
        self.predecessors = _predecessors(successors)
        self.writers: dict[str, list[int]] = {}
        self.found: dict[tuple[int, str], int | None] = {}

    def seed(self, chain_block: int, families: list[str]) -> dict[str, int]:
        # A chain only an unwinder or an unknown jump enters has no
        # dominator to take a value from.
        if chain_block not in self.from_entry:
            return {}
        missing = [family for family in families if family not in self.writers]
        if missing:
            self.writers.update(_register_writers(self.records, missing))
        seed: dict[str, int] = {}
        to_chain: set[int] | None = None
        for family in families:
            key = (chain_block, family)
            if key not in self.found:
                if len(self.found) >= _MAX_BASE_SEARCHES:
                    break
                writers = self.writers[family]
                def_blocks = sorted(
                    {
                        self.block_of_instr[index]
                        for index in writers
                        if _mnemonic(self.records[index]) in _ADDRESS_LOADS
                    }
                )
                constant = None
                if def_blocks and len(def_blocks) <= _MAX_BASE_BLOCKS:
                    if to_chain is None:
                        to_chain = _reachable(self.predecessors, [chain_block], None)
                    writer_blocks = sorted({self.block_of_instr[index] for index in writers})
                    # A write in code the entry does not reach, such as
                    # a landing pad, leaves the register unknown.
                    if not any(
                        block in to_chain and block not in self.from_entry
                        for block in writer_blocks
                    ):
                        constant = _dominating_constant(
                            self.records,
                            self.block_bounds,
                            self.successors,
                            chain_block,
                            self.memory,
                            self.arch,
                            family,
                            writers,
                            def_blocks,
                            writer_blocks,
                            to_chain,
                            self.from_entry,
                        )
                self.found[key] = constant
            constant = self.found[key]
            if constant is not None:
                seed[family] = constant
        return seed


# --------------------------------------------------------------------------
# Block graph
# --------------------------------------------------------------------------


def build_function_cfg(
    instructions: list[Instruction],
    func_start: int,
    memory=None,
    segment_starts: Collection[int] | None = None,
) -> dict:
    """Build the block graph and structural metrics from operand-model records.

    ``instructions`` is one operand-model record per instruction of the
    truncated listing, in listing order, starting at virtual address
    ``func_start``. ``memory`` is the optional binary view the jump-table
    readers use. The returned dict is additive metadata: it never changes
    existing instruction metrics, it only describes the shape around
    them.

    ``segment_starts`` is opt-in and None for the listings blint writes
    into its metadata. A caller that stitches a function's separately
    placed fragments (the ``.cold`` part GCC splits out) into one listing
    passes the list indexes where each further fragment begins. Every
    segment is then its own address range: a target inside any segment is
    inside the function, and the last instruction of a segment never
    falls through into the first of the next.
    """
    # A jump table is read with the numbers of the listing, which the memory
    # view of an unlinked object may have taken out of the records.
    as_listed = getattr(memory, "as_listed", None)
    if as_listed is not None:
        instructions = as_listed(instructions)
    count = len(instructions)
    if not count:
        return {}
    records = instructions
    addr_to_index = {record.address: index for index, record in enumerate(records)}
    last_record = records[-1]
    func_end = last_record.address + max(last_record.size, 1)
    segment_set = frozenset(index for index in (segment_starts or ()) if 0 < index < count)
    if segment_set:
        cuts = [0, *sorted(segment_set), count]
        windows = [
            (
                records[begin].address,
                records[end - 1].address + max(records[end - 1].size, 1),
            )
            for begin, end in pairwise(cuts)
        ]
    else:
        windows = [(func_start, func_end)]

    def in_window(target: int) -> bool:
        return any(low <= target < high for low, high in windows)

    def continues(after: int) -> bool:
        """True when the instruction at ``after`` follows in the same segment."""
        return after < count and after not in segment_set

    arch = records[0].arch
    thumb_parity = arch == "arm32"

    def index_of(target: int | None) -> int | None:
        """The instruction a target lands on; ARM32 may set the Thumb bit."""
        if target is None or not in_window(target):
            return None
        index = addr_to_index.get(target)
        if index is None and thumb_parity and target & 1:
            index = addr_to_index.get(target & ~1)
        return index

    reasons: set[str] = set()

    # Delay slots. ``slot_of`` maps a slot that runs on every path to its
    # branch; ``annulled_slot_of`` maps the slot of a branch-likely form,
    # which runs only when the branch is taken.
    slot_of: dict[int, int] = {}
    annulled_slot_of: dict[int, int] = {}
    for index, record in enumerate(records):
        if index in slot_of or index in annulled_slot_of:
            continue
        if not (record.parsed and record.extras.has_delay_slot):
            continue
        if index + 1 >= count:
            reasons.add("delay_slot_outside_window")
            continue
        slot = index + 1
        slot_record = records[slot]
        if not slot_record.parsed:
            reasons.add("not_parsed_delay_slot")
        elif slot_record.kind in _CONTROL_KINDS or slot_record.kind in _CALL_KINDS:
            reasons.add("terminator_in_delay_slot")
        if record.extras.annuls_delay_slot:
            annulled_slot_of[slot] = index
        else:
            slot_of[slot] = index

    def block_end(index: int) -> int:
        """The last instruction of the block a terminator at ``index`` ends."""
        return index + 1 if slot_of.get(index + 1) == index else index

    # Leaders that do not depend on jump tables.
    base_leaders = {0, *segment_set}
    branch_targets: set[int] = set()
    for index, record in enumerate(records):
        if index in slot_of:
            continue
        if index in annulled_slot_of:
            # The annulled slot is a block of its own.
            base_leaders.add(index)
            base_leaders.add(index + 1)
            continue
        if _ends_block(record) or (index + 1) in annulled_slot_of:
            base_leaders.add(block_end(index) + 1)
        if record.parsed and record.kind in (
            InstructionKind.JUMP,
            InstructionKind.COND_BRANCH,
            InstructionKind.CALL,
        ):
            # A call into the window (a local helper the listing runs
            # into) enters code there too. ``call next`` only pushes the
            # return address: its target is its own fall-through.
            if record.kind == InstructionKind.CALL and record.target == record.address + record.size:
                continue
            target_index = index_of(record.target)
            if target_index is None:
                continue
            if target_index in slot_of or target_index in annulled_slot_of:
                # A branch into a delay slot would split the slot from its
                # branch; the edge is left out and the graph says so.
                reasons.add("branch_into_delay_slot")
                continue
            base_leaders.add(target_index)
            branch_targets.add(target_index)

    def partition(leaders: set[int]) -> tuple[list[int], list[tuple[int, int]], list[int]]:
        leader_list = sorted(index for index in leaders if index < count)
        bounds = []
        block_of = [0] * count
        for block_index, leader in enumerate(leader_list):
            end = leader_list[block_index + 1] if block_index + 1 < len(leader_list) else count
            bounds.append((leader, end))
            for index in range(leader, end):
                block_of[index] = block_index
        return leader_list, bounds, block_of

    def terminator_of(end: int) -> int:
        last = end - 1
        return slot_of.get(last, last)

    def compute_edges(
        block_bounds: list[tuple[int, int]],
        block_of_instr: list[int],
        resolved: dict[int, tuple[list[int], dict]],
    ) -> tuple[set[tuple[int, int, str]], dict[str, int], set[str]]:
        """The edges each block's terminator makes, with the edge counters."""
        edge_set: set[tuple[int, int, str]] = set()
        stats = {
            "conditional": 0,
            "noreturn_calls": 0,
            "indirect": 0,
            "out_of_window": 0,
            "tail_calls": 0,
            "annulling": 0,
        }
        edge_reasons: set[str] = set()
        block_count = len(block_bounds)

        def add_edge(src: int, dst_index: int, kind: str) -> None:
            edge_set.add((src, block_of_instr[dst_index], kind))

        def target_edge(block_index: int, record: Instruction, kind: str) -> None:
            target_index = index_of(record.target)
            if target_index is not None:
                if target_index not in slot_of and target_index not in annulled_slot_of:
                    add_edge(block_index, target_index, kind)
                return
            if record.target is not None and in_window(record.target):
                # Inside the window but on no instruction start: an
                # overlapping decode the listing cannot represent.
                edge_reasons.add("target_not_instruction_start")
                return
            stats["out_of_window"] += 1
            if kind == "jump" and block_index == block_count - 1:
                stats["tail_calls"] += 1

        for block_index, (_start, end) in enumerate(block_bounds):
            last = end - 1
            if last in annulled_slot_of:
                # The slot of a branch-likely form runs only on the taken
                # path and then continues where the branch goes.
                branch = records[annulled_slot_of[last]]
                if branch.kind in _CALL_KINDS:
                    if continues(end):
                        add_edge(block_index, end, "fallthrough")
                else:
                    target_edge(block_index, branch, "jump")
                continue
            term = terminator_of(end)
            record = records[term]
            after = block_end(term) + 1
            if not record.parsed:
                continue
            if record.extras.annuls_delay_slot and term + 1 < count:
                stats["annulling"] += 1
                stats["conditional"] += 1
                add_edge(block_index, term + 1, "conditional")
                if term + 2 < count:
                    add_edge(block_index, term + 2, "fallthrough")
                continue
            kind = record.kind
            if _is_decision(record) and _ends_block(record):
                stats["conditional"] += 1
            if kind in _CALL_KINDS:
                if _is_noreturn_call(record):
                    stats["noreturn_calls"] += 1
                elif continues(after):
                    add_edge(block_index, after, "fallthrough")
                continue
            if kind == InstructionKind.JUMP:
                target_edge(block_index, record, "jump")
            elif kind == InstructionKind.COND_BRANCH:
                target_edge(block_index, record, "conditional")
            elif kind == InstructionKind.INDIRECT_JUMP:
                stats["indirect"] += 1
                if term in resolved:
                    for target_index in resolved[term][0]:
                        add_edge(block_index, target_index, "jump_table")
            elif kind not in _CONTROL_KINDS:
                # A block cut by the next leader continues into it.
                if continues(after):
                    add_edge(block_index, after, "fallthrough")
                continue
            if _falls_through(record) and continues(after):
                add_edge(block_index, after, "fallthrough")
        return edge_set, stats, edge_reasons

    # Jump tables add leaders at their targets; resolve, re-partition and
    # repeat until the resolved tables stop changing.
    table_leaders: set[int] = set()
    i386_writers: dict[str, list[int]] | None = None

    def _over_approximate(block_bounds, block_of_instr, edges_of) -> list[list[int]]:
        """Successors where an unresolved jump or unparsed end may reach any block.

        The extra node at index ``len(block_bounds)`` stands for "anywhere".
        """
        plain_edges, _stats, _reasons = edges_of(block_bounds, block_of_instr, {})
        anywhere = len(block_bounds)
        successors = [[] for _ in range(anywhere + 1)]
        for src, dst, _kind in sorted(plain_edges):
            successors[src].append(dst)
        for block_index, (_start, end) in enumerate(block_bounds):
            record = records[terminator_of(end)]
            if not record.parsed or record.kind == InstructionKind.INDIRECT_JUMP or any(
                not records[index].parsed for index in range(_start, end)
            ):
                successors[block_index].append(anywhere)
        successors[anywhere] = list(range(anywhere))
        return successors

    resolved: dict[int, tuple[list[int], dict]] = {}
    unresolved: dict[int, _Unresolved] = {}
    for _round in range(_MAX_PARTITION_ROUNDS):
        leader_list, block_bounds, block_of_instr = partition(base_leaders | table_leaders)
        entered_by_jump = branch_targets | table_leaders
        falls_into_next = [
            _falls_through(records[terminator_of(end)])
            and end not in segment_set
            and terminator_of(end) not in annulled_slot_of
            and not records[terminator_of(end)].extras.annuls_delay_slot
            for _start, end in block_bounds
        ]
        resolved = {}
        unresolved = {}
        plain_successors: list[list[int]] | None = None
        base_search: _BaseSearch | None = None
        seeds: dict[int, dict[str, int]] = {}
        for block_index, (_start, end) in enumerate(block_bounds):
            term = terminator_of(end)
            record = records[term]
            if not record.parsed or record.kind != InstructionKind.INDIRECT_JUMP:
                continue
            # The facts come from the chain of blocks entered only by
            # falling through from their predecessor, which dominates the
            # jump.
            cursor = block_index
            while (
                cursor > 0
                and leader_list[cursor] not in entered_by_jump
                and falls_into_next[cursor - 1]
            ):
                cursor -= 1
            chain_start = leader_list[cursor]
            seed: dict[str, int] = {}
            if arch == "i386" and memory is not None:
                if plain_successors is None:
                    plain_successors = _over_approximate(block_bounds, block_of_instr, compute_edges)
                if i386_writers is None:
                    i386_writers = _register_writers(records, _I386_SEED_FAMILIES)
                if cursor not in seeds:
                    seeds[cursor] = _i386_pic_seed(
                        records,
                        block_bounds,
                        block_of_instr,
                        plain_successors,
                        cursor,
                        memory,
                        i386_writers,
                    )
                seed = seeds[cursor]
            outcome = _resolve_dispatch(records, chain_start, term, arch, memory, seed)
            if (
                arch in ("x86_64", "aarch64")
                and memory is not None
                and isinstance(outcome, _Unresolved)
                and outcome.reason == REASON_TABLE_NOT_CONSTANT
            ):
                # The base may have been loaded before the chain, such as
                # ahead of the loop around a switch.
                if base_search is None:
                    if plain_successors is None:
                        plain_successors = _over_approximate(
                            block_bounds, block_of_instr, compute_edges
                        )
                    base_search = _BaseSearch(
                        records, block_bounds, block_of_instr, plain_successors, memory, arch
                    )
                seed = base_search.seed(cursor, _chain_inputs(records, chain_start, term))
                if seed:
                    outcome = _resolve_dispatch(
                        records, chain_start, term, arch, memory, seed, _PRESERVED[arch]
                    )
                    if isinstance(outcome, _Unresolved):
                        # The jump already read as a table dispatch.
                        outcome = replace(outcome, shape=True)
            if (
                arch == "i386"
                and memory is not None
                and isinstance(outcome, _Unresolved)
                and outcome.reason == REASON_TARGET_BASE_NOT_CONSTANT
            ):
                outcome = (
                    _relative_base_dispatch(
                        records,
                        block_bounds,
                        block_of_instr,
                        plain_successors,
                        cursor,
                        chain_start,
                        term,
                        memory,
                        i386_writers,
                        seed,
                        index_of,
                    )
                    or outcome
                )
            if isinstance(outcome, _Unresolved):
                unresolved[term] = outcome
                continue
            indices: list[int] = []
            for target in outcome.targets:
                index = index_of(target)
                if index is None:
                    fault = (
                        REASON_TARGET_NOT_INSTRUCTION_START
                        if in_window(target)
                        else REASON_TARGET_OUTSIDE_FUNCTION
                    )
                elif index in slot_of or index in annulled_slot_of:
                    fault = REASON_TARGET_IN_DELAY_SLOT
                elif chain_start < index <= term:
                    # A case that re-enters the chain after its first
                    # instruction would skip the facts that proved it.
                    fault = REASON_TARGET_REENTERS_CHECK
                else:
                    indices.append(index)
                    continue
                unresolved[term] = _Unresolved(
                    KIND_TABLE_DISPATCH,
                    fault,
                    True,
                    table=outcome.record["address"],
                    entry_width=outcome.record["width"],
                    bound=outcome.bound,
                )
                break
            else:
                resolved[term] = (indices, outcome.record)
        next_leaders = {
            index for indices, _table in resolved.values() for index in indices
        }
        if next_leaders == table_leaders:
            break
        table_leaders = next_leaders
    else:
        reasons.add("partition_not_settled")

    edge_set, stats, edge_reasons = compute_edges(block_bounds, block_of_instr, resolved)
    reasons |= edge_reasons
    block_count = len(block_bounds)
    conditional_count = stats["conditional"]
    noreturn_call_count = stats["noreturn_calls"]
    indirect_branch_count = stats["indirect"]
    out_of_window_branch_count = stats["out_of_window"]
    tail_call_count = stats["tail_calls"]
    annulling_slot_branches = stats["annulling"]

    not_parsed_count = sum(1 for record in records if not record.parsed)
    if not_parsed_count:
        reasons.add("unsupported_instruction")
    unresolved_count = sum(1 for outcome in unresolved.values() if outcome.shape)
    if unresolved_count:
        reasons.add("jump_table_unresolved")
    complete = not reasons

    successors: list[list[int]] = [[] for _ in block_bounds]
    for src, dst, _kind in sorted(edge_set):
        if dst not in successors[src]:
            successors[src].append(dst)

    # Back edges of a DFS from the entry block, in sorted successor order.
    state = [0] * block_count  # 0 = unseen, 1 = on stack, 2 = done
    back_edges = 0
    stack = [(0, iter(successors[0]))]
    state[0] = 1
    while stack:
        node, iterator = stack[-1]
        advanced = False
        for child in iterator:
            if state[child] == 1:
                back_edges += 1
            elif state[child] == 0:
                state[child] = 1
                stack.append((child, iter(successors[child])))
                advanced = True
                break
        if not advanced:
            state[node] = 2
            stack.pop()
    reachable = sum(1 for value in state if value)

    blocks = [
        {
            "start": hex(records[begin].address),
            "end": hex(records[end - 1].address + max(records[end - 1].size, 1)),
            "instructions": end - begin,
        }
        for begin, end in block_bounds
    ]
    edges = [{"src": src, "dst": dst, "kind": kind} for src, dst, kind in sorted(edge_set)]
    jump_tables = sorted(
        (
            {
                "at": hex(table["at"]),
                "address": hex(table["address"]),
                "entries": table["entries"],
                "width": table["width"],
            }
            for _indices, table in resolved.values()
        ),
        key=lambda entry: int(entry["at"], 16),
    )
    listed = sorted(unresolved, key=lambda term: records[term].address)
    result = {
        "block_count": block_count,
        "edge_count": len(edges),
        "cyclomatic_complexity": conditional_count + 1,
        "loop_count": back_edges,
        "unreachable_block_count": block_count - reachable,
        "indirect_branch_count": indirect_branch_count,
        "out_of_window_branch_count": out_of_window_branch_count,
        "max_block_instructions": max(end - start for start, end in block_bounds),
        "tail_call_count": tail_call_count,
        "complete": complete,
        "incomplete_reasons": sorted(reasons),
        "not_parsed_instructions": not_parsed_count,
        "noreturn_call_count": noreturn_call_count,
        "jump_table_unresolved_count": unresolved_count,
        "jump_tables": jump_tables,
        "unresolved_indirect_jumps": [
            unresolved[term].to_dict(records[term].address)
            for term in listed[:_MAX_UNRESOLVED_LISTED]
        ],
        "annulling_slot_branches": annulling_slot_branches,
        "blocks": blocks,
        "edges": edges,
    }
    if len(listed) > _MAX_UNRESOLVED_LISTED:
        result["unresolved_indirect_jumps_truncated"] = len(listed) - _MAX_UNRESOLVED_LISTED
    return result
