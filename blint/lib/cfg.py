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
compare read, and a call forgets everything. Anything short of a proof
stays an indirect jump with ``jump_table_unresolved``; entries are never
guessed.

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
from dataclasses import dataclass
from itertools import pairwise

from blint.lib.abi import I386_CDECL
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
        self.zext32: dict[int, int] = {}  # value -> value whose low 32 bits it holds
        # Values a zero-extending 32-bit write produced: their upper bits
        # are zero, so a 32-bit bound covers the whole register.
        self.narrow32: set[int] = set()
        self.scaled: dict[int, tuple[int, int, int]] = {}  # value -> (index, bits, scale)
        self.entry: dict[int, _Entry] = {}
        self.dispatch: dict[int, _Dispatch] = {}
        # Values read through an index register, or computed from one,
        # whose table the scan could not name: a jump through one has the
        # shape of a dispatch even when nothing about it is proven.
        self.indexed: set[int] = set()
        self.slots: dict[tuple[int, int, int], int] = {}  # (base value, disp, bits) -> value
        self.bounds: dict[int, list[tuple[int, int]]] = {}  # value -> [(count, bits)]
        self.pending: tuple[int, int, int] | None = None  # (value, bits, immediate)
        # The return address a ``call next`` just pushed, for the ``pop``
        # that follows it.
        self.pushed_return: int | None = None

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
        return 32 if value in self.zext32 or value in self.narrow32 else self.native_bits

    def bound_of(self, value: int, bits: int) -> int | None:
        """The smallest number of cases a bound proves for ``value`` used at ``bits``."""
        need = min(bits, self.value_bits(value))
        counts = [count for count, width in self.bounds.get(value, ()) if width >= need]
        source = self.zext32.get(value)
        if source is not None:
            inner = self.bound_of(source, 32)
            if inner is not None:
                counts.append(inner)
        return min(counts) if counts else None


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
            new = values.fresh()
            values.zext32[new] = source_value
            values.reg[write.family] = new
    else:
        new = values.fresh()
        if bits == 32 and write.zero_extends and values.native_bits == 64:
            values.narrow32.add(new)
        values.reg[write.family] = new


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
                stored_value = values.fresh()
                values.zext32[stored_value] = stored
                stored = stored_value
            values.slots[key] = stored


def _entry_load(values: _Values, record: Instruction, access: MemoryAccess) -> _Entry | None:
    """The table entry a scaled-index load reads, or None."""
    if not access.width or access.width not in (1, 2, 4, 8):
        return None
    # ARM32 ``[rN, -rM]`` subtracts the index and ``asr``/``ror`` change
    # it; neither is ``table + index * width``. The AArch64 extends keep
    # the index value for the small non-negative indices a bound allows.
    if access.offset_subtract or access.segment or access.address_unknown:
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
        values.forget()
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
            compare = (values.get(operand.family), operand.width, immediate)
    # Only a flag write replaces the compare the next branch tests: AArch64
    # ``sub`` without ``s`` leaves the flags of an earlier ``cmp`` intact.
    if _writes_flags(record):
        values.pending = compare

    _memory_writes(values, record)

    # Computations whose result the dispatch can name, read before the write.
    result = None  # ("const", address) | ("scaled", tuple) | ("entry", _Entry) | ("dispatch", _Dispatch) | ("value", value, bits)
    loads = [a for a in record.memory if a.direction == MemoryDirection.READ]
    if len(writes) == 1 and loads and len(record.memory) == 1:
        access = loads[0]
        entry = _entry_load(values, record, access)
        if entry is not None:
            result = ("entry", entry)
        else:
            key = _slot_key(values, access)
            if key is not None and key in values.slots:
                result = ("value", values.slots[key], key[2])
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
            if mask is not None and mask >= 0:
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
        elif mnemonic in ("mov", "movz", "uxtw") and len(reads) == 1 and not record.immediates:
            result = ("value", values.get(reads[0].family), reads[0].width)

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
    for write in writes:
        values.reg[write.family] = values.fresh()
        if write.width == 32 and write.zero_extends and values.native_bits == 64:
            values.narrow32.add(values.reg[write.family])
        if derived_from_index and result is None:
            values.indexed.add(values.reg[write.family])
    if result is None or len(writes) != 1:
        return
    write = writes[0]
    kind = result[0]
    if kind == "value":
        _assign(values, write, result[1], result[2])
        return
    new = values.fresh()
    values.reg[write.family] = new
    if write.width == 32 and write.zero_extends and values.native_bits == 64:
        values.narrow32.add(new)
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


def _table_targets(
    dispatch: _Dispatch, count: int, memory, mask: int
) -> list[int] | None:
    entry = dispatch.entry
    if dispatch.computed and dispatch.base is not None:
        return [(dispatch.base + (index << dispatch.shift)) & mask for index in range(count)]
    size = entry.width * count
    if not memory.is_read_only(entry.table, size):
        return None
    raw = memory.read_memory(entry.table, size)
    if not raw or len(raw) != size:
        return None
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


def _resolve_dispatch(
    records: list[Instruction],
    chain_start: int,
    term: int,
    arch: str,
    memory,
    seed: dict[str, int] | None = None,
) -> tuple[list[int] | None, dict | None, bool]:
    """Resolve one indirect jump as a table dispatch.

    Returns ``(targets, table, shape)``: the target addresses and the table
    record when every rule holds, otherwise ``(None, None, shape)`` where
    ``shape`` says whether the jump looked like a dispatch.
    """
    native_bits = _NATIVE_BITS.get(arch)
    if native_bits is None:
        return None, None, False
    values = _Values(native_bits)
    for family, address in (seed or {}).items():
        constant = values.fresh()
        values.const[constant] = address
        values.reg[family] = constant
    for index in range(chain_start, term):
        _step(values, records[index], arch, memory)
    record = records[term]
    dispatch, count, shape = _dispatch_at(values, record, arch)
    if arch not in _TABLE_READERS:
        return None, None, shape
    if dispatch is not None and dispatch.base is None and memory is not None:
        # Absolute entries from writable memory are a function-pointer
        # array (a vtable or a callback slot): a tail call through it is
        # not a switch inside this function. A read-only table whose
        # entries leave the function stays an unresolved dispatch.
        entry = dispatch.entry
        if not memory.is_read_only(entry.table, entry.width):
            return None, None, False
    if dispatch is None or count is None or memory is None:
        return None, None, shape
    if count < _MIN_TABLE_ENTRIES or count > _MAX_TABLE_ENTRIES:
        return None, None, shape
    targets = _table_targets(dispatch, count, memory, values.mask)
    if targets is None:
        return None, None, shape
    table = {
        "at": record.address,
        "address": dispatch.entry.table,
        "entries": count,
        "width": dispatch.entry.width,
    }
    return targets, table, shape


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


def _i386_writers(records: list[Instruction]) -> dict[str, list[int]]:
    """The records that may write each candidate PIC register.

    A record the model could not parse may write any of them.
    """
    writers: dict[str, list[int]] = {family: [] for family in _I386_SEED_FAMILIES}
    for index, record in enumerate(records):
        written = {write.family for write in record.regs_written}
        for family in _I386_SEED_FAMILIES:
            if not record.parsed or family in written:
                writers[family].append(index)
    return writers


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
    preserved register across loops and calls. A register qualifies when
    one block computes it as a constant, that block dominates the chain
    (the chain is unreachable from the entry once the block is removed),
    and no other block on a path from it to the chain may write the
    register.

    ``successors`` must over-approximate control flow: a block that ends
    in an unresolved indirect jump or an unparsed record may continue
    anywhere, so it needs an edge to a node that reaches every block.
    """
    seed: dict[str, int] = {}
    predecessors: list[list[int]] = [[] for _ in successors]
    for src, children in enumerate(successors):
        for child in children:
            predecessors[child].append(src)
    to_chain = _reachable(predecessors, [chain_block], None)
    from_entry = _reachable(successors, [0], None)
    for family in _I386_SEED_FAMILIES:
        writer_blocks = sorted({block_of_instr[index] for index in writers[family]})
        for block in writer_blocks:
            if block == chain_block or block not in to_chain or block >= len(block_bounds):
                continue
            if block != 0 and block not in from_entry:
                continue
            start, end = block_bounds[block]
            values = _Values(32)
            for index in range(start, end):
                if records[index].kind in _CONTROL_KINDS:
                    break
                _step(values, records[index], "i386", memory)
            constant = values.const.get(values.reg.get(family, -1))
            if constant is None:
                continue
            if chain_block in _reachable(successors, [0], block):
                continue
            between = _reachable(successors, successors[block], block) & to_chain
            if any(other in between for other in writer_blocks if other != block):
                continue
            if family not in _I386_PRESERVED:
                # A register calls may change holds its value only when no
                # call runs after the definition on the way to the chain.
                last_write = max(index for index in writers[family] if start <= index < end)
                spans = [range(last_write + 1, end)] + [
                    range(*block_bounds[other])
                    for other in between | {chain_block}
                    if other < len(block_bounds)
                ]
                if any(records[index].kind in _CALL_KINDS for span in spans for index in span):
                    continue
            seed[family] = constant
            break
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
    unresolved_shapes: set[int] = set()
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
        unresolved_shapes = set()
        plain_successors: list[list[int]] | None = None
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
                    i386_writers = _i386_writers(records)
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
            targets, table, shape = _resolve_dispatch(
                records, chain_start, term, arch, memory, seed
            )
            indices = [index_of(target) for target in targets] if targets is not None else None
            if (
                indices is None
                or table is None
                or any(
                    index is None
                    or index in slot_of
                    or index in annulled_slot_of
                    # A case that re-enters the chain after its first
                    # instruction would skip the facts that proved it.
                    or chain_start < index <= term
                    for index in indices
                )
            ):
                if shape:
                    unresolved_shapes.add(term)
                continue
            resolved[term] = ([index for index in indices if index is not None], table)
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
    if unresolved_shapes:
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
    return {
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
        "jump_table_unresolved_count": len(unresolved_shapes),
        "jump_tables": jump_tables,
        "annulling_slot_branches": annulling_slot_branches,
        "blocks": blocks,
        "edges": edges,
    }
