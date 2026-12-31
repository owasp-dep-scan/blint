"""The stack guard check, recognised from the instructions of a function.

A linked image without symbols names neither the guard nor the routine
that ends the process when the guard was overwritten, so the check is
read from what it does. Two shapes exist:

* Clang and GCC load the guard in the prologue, store it in the frame
  (combined with the frame address on some targets), load both again
  before returning, compare them, and call a routine that never returns
  when they differ. A program that saves a global of its own and stops
  when it changed compiles to the same instructions, so the value must
  be known to be the guard: by the name or the thread slot it is loaded
  from, or by its combination with the frame address, which no source
  code states.
* Microsoft's compiler loads the cookie the load configuration names,
  stores it combined with the stack pointer, and before returning hands
  the stored value to a routine that compares it with the cookie. On
  ARM64 both halves are small routines of their own.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from blint.lib.memsafe.isa.model import Instruction, InstructionKind, MemoryAccess, MemoryDirection
from blint.lib.memsafe.probes import PROBE_PAGE

_FRAME_FAMILIES = frozenset({"rsp", "rbp", "esp", "ebp", "sp", "x29"})
_CALLS = (InstructionKind.CALL, InstructionKind.INDIRECT_CALL)
_TRAPS = frozenset({"ud2", "int3", "brk", "hlt", "int"})
# How far past the comparison its branch, and past the branch the call to
# the failing routine, may stand.
_WINDOW = 4
# Microsoft's check routines are at most eleven instructions.
_ROUTINE_LIMIT = 16

# The thread-local slots of the stack guard: glibc and musl on x86-64 and
# i386, musl and Bionic on AArch64.
_GUARD_SLOTS = frozenset({("fs", 0x28), ("gs", 0x14), ("tpidr_el0", 0x28)})
# What a register holds, as far as the check needs it: an address, a word
# loaded from an address, a word loaded back from a frame slot, or one of
# these combined with the frame address ("mixed").
_Tag = tuple[str, Any]


def checks_stack_guard(
    instructions: list[Instruction],
    *,
    caller_saved: Iterable[str],
    never_returns: Callable[[int], bool],
    is_guard: Callable[[int], bool] = lambda _address: False,
    probe_calls: Iterable[int] = (),
) -> bool:
    """Whether the function verifies a guard its prologue stored in the frame.

    The value must be loaded from a fixed address and stored in the frame
    before the first branch or call, a stack probe apart. The later
    comparison must be between a new load of the same address and a load
    of the same slot, and one side of the branch after it must reach a
    trap or a call that ``never_returns`` answers True for. ``is_guard``
    answers whether an address is the guard's own or that of a table slot
    holding it.
    """
    clobbered = frozenset(caller_saved)
    probes = frozenset(probe_calls)
    registers: dict[str, _Tag] = {}
    slots: dict[tuple[str, int], _Tag] = {}
    in_prologue = True
    index_of = {ins.address: index for index, ins in enumerate(instructions)}
    for index, ins in enumerate(instructions):
        if not ins.parsed:
            return False
        if ins.kind in _CALLS:
            if ins.address not in probes:
                in_prologue = False
                registers = {family: tag for family, tag in registers.items() if family not in clobbered}
            continue
        if ins.kind in (InstructionKind.COND_BRANCH, InstructionKind.JUMP, InstructionKind.INDIRECT_JUMP):
            in_prologue = False
            continue
        if ins.mnemonic in ("cmp", "sub", "subs", "xor") and _compares_guard(ins, registers, slots, is_guard):
            if _failing_side(instructions, index, index_of, never_returns):
                return True
        if in_prologue:
            for mem in ins.memory:
                key = _slot(mem)
                if key is None or mem.direction is not MemoryDirection.WRITE:
                    continue
                source = [reg for reg in ins.regs_read if not reg.implicit and reg.family != key[0]]
                tag = registers.get(source[0].family) if len(source) == 1 else None
                if tag is not None and (tag[0] == "load" or (tag[0] == "mixed" and tag[1][0] == "load")):
                    slots[key] = tag
        _step(ins, registers, slots)
    return False


def is_cookie_check(instructions: list[Instruction], cookie: int) -> bool:
    """Whether a function is Microsoft's ``__security_check_cookie`` or its ARM64 twin.

    It is short, writes no memory, calls nothing before it returns, and
    its first comparison is with the cookie.
    """
    registers: dict[str, _Tag] = {}
    compared = False
    for ins in instructions[:_ROUTINE_LIMIT]:
        if not ins.parsed or ins.kind in _CALLS:
            return False
        if ins.kind is InstructionKind.RETURN:
            return compared
        if any(mem.direction not in (MemoryDirection.READ, MemoryDirection.PREFETCH) for mem in ins.memory):
            return False
        if ins.mnemonic == "cmp" and not compared:
            if ("load", cookie) not in _operand_tags(ins, registers, {}):
                return False
            compared = True
        _step(ins, registers, {})
    return False


def _step(ins: Instruction, registers: dict[str, _Tag], slots: dict[tuple[str, int], _Tag]) -> None:
    """Update what the registers hold after one instruction."""
    written = [reg.family for reg in ins.regs_written if not reg.implicit and reg.family != "flags"]
    if not written:
        return
    tag: _Tag | None = None
    if len(written) == 1:
        reads = [reg.family for reg in ins.regs_read if not reg.implicit]
        if ins.mnemonic == "mrs":
            # The thread pointer is the one system register code loads from.
            tag = ("thread", "tpidr_el0")
        elif ins.mnemonic in ("adrp", "adr") and ins.immediates:
            address = ins.immediates[-1].resolved_address
            tag = ("address", address) if address is not None else None
        elif ins.mnemonic == "lea" and ins.address_operand is not None:
            address = _address(ins.address_operand, registers)
            tag = ("address", address) if address is not None else None
        elif ins.mnemonic in ("mov", "ldr", "ldur") and len(ins.memory) == 1:
            tag = _loaded(ins.memory[0], registers, slots)
        elif ins.mnemonic == "mov" and not ins.memory and not ins.immediates and len(reads) == 1:
            tag = registers.get(reads[0])
        elif ins.mnemonic == "add" and len(reads) == 1 and len(ins.immediates) == 1:
            held = registers.get(reads[0])
            if held is not None and held[0] == "address" and ins.extras.operand_shift is None:
                tag = ("address", held[1] + ins.immediates[0].value)
        elif ins.mnemonic in ("xor", "eor") and not ins.memory and set(reads) & _FRAME_FAMILIES:
            # The guard is combined with the frame address on its way to
            # the slot, and once more on its way back.
            tag = next((("mixed", registers[name]) for name in reads if name in registers), None)
    for family in written:
        registers.pop(family, None)
    if tag is not None:
        registers[written[0]] = tag


def _slot(mem: MemoryAccess) -> tuple[str, int] | None:
    """The frame slot an operand names, as its base register and displacement."""
    if mem.base is None or mem.base.implicit or mem.index is not None or mem.base.family not in _FRAME_FAMILIES:
        return None
    if mem.segment is not None and mem.segment not in ("ss", "ds"):
        return None
    return mem.base.family, mem.displacement


def _address(mem: MemoryAccess, registers: dict[str, _Tag]) -> Any | None:
    """The fixed address an operand names: absolute, or one held in a loaded word."""
    if mem.index is not None:
        return None
    if mem.segment in ("fs", "gs") and mem.base is None:
        return (mem.segment, mem.displacement)
    if mem.pc_relative_address is not None:
        return mem.pc_relative_address
    if mem.base is None:
        return mem.displacement if mem.displacement >= PROBE_PAGE else None
    held = registers.get(mem.base.family)
    if held is None:
        return None
    if held[0] == "address" and isinstance(held[1], int):
        return held[1] + mem.displacement
    if held[0] == "thread":
        return held[1], mem.displacement
    if held[0] == "load" and mem.displacement == 0:
        return held
    return None


def _loaded(
    mem: MemoryAccess, registers: dict[str, _Tag], slots: dict[tuple[str, int], _Tag]
) -> _Tag | None:
    """What one load puts in its register."""
    if mem.direction is not MemoryDirection.READ:
        return None
    key = _slot(mem)
    if key is not None:
        return ("slot", slots[key]) if key in slots else None
    address = _address(mem, registers)
    return ("load", address) if address is not None else None


def _operand_tags(
    ins: Instruction, registers: dict[str, _Tag], slots: dict[tuple[str, int], _Tag]
) -> list[_Tag]:
    """What the register and memory operands of a comparison hold."""
    bases = {mem.base.family for mem in ins.memory if mem.base is not None}
    tags = [
        registers[reg.family]
        for reg in ins.regs_read
        if not reg.implicit and reg.family in registers and reg.family not in bases
    ]
    for mem in ins.memory:
        tag = _loaded(mem, registers, slots)
        if tag is not None:
            tags.append(tag)
    return tags


def _compares_guard(
    ins: Instruction,
    registers: dict[str, _Tag],
    slots: dict[tuple[str, int], _Tag],
    is_guard: Callable[[int], bool],
) -> bool:
    """Whether an instruction compares a stored guard with a new load of it."""
    tags = _operand_tags(ins, registers, slots)
    for tag in tags:
        if tag[0] == "mixed" and tag[1][0] == "slot":
            # The frame address went in before the store and comes out here.
            stored = tag[1][1]
            if stored[0] == "mixed" and stored[1] in tags:
                return True
        elif tag[0] == "slot" and tag[1] in tags and _loads_guard(tag[1], is_guard):
            return True
        elif tag[0] == "slot" and tag[1][0] == "mixed" and tag[1] in tags:
            # The frame address went into both.
            return True
    return False


def _loads_guard(tag: _Tag, is_guard: Callable[[int], bool]) -> bool:
    """Whether a loaded word came from a known place of the stack guard."""
    source = tag[1]
    while isinstance(source, tuple) and source[0] == "load":
        source = source[1]
    return is_guard(source) if isinstance(source, int) else source in _GUARD_SLOTS


def _failing_side(
    instructions: list[Instruction],
    index: int,
    index_of: dict[int, int],
    never_returns: Callable[[int], bool],
) -> bool:
    """Whether the branch after a comparison leads to a call or trap that ends the process."""
    branch = next(
        (
            position
            for position in range(index + 1, min(index + 1 + _WINDOW, len(instructions)))
            if instructions[position].kind is InstructionKind.COND_BRANCH
        ),
        None,
    )
    if branch is None:
        return False
    starts = [branch + 1]
    target = index_of.get(instructions[branch].target or -1)
    if target is not None:
        starts.append(target)
    for start in starts:
        position = start
        for _count in range(_WINDOW):
            if position is None or position >= len(instructions):
                break
            ins = instructions[position]
            if ins.kind is InstructionKind.TRAP or ins.mnemonic in _TRAPS:
                return True
            if ins.kind is InstructionKind.CALL and ins.target is not None and never_returns(ins.target):
                return True
            if ins.kind is InstructionKind.JUMP:
                position = index_of.get(ins.target or -1)
                continue
            if ins.kind is not InstructionKind.OTHER:
                break
            position += 1
    return False


__all__ = ["checks_stack_guard", "is_cookie_check"]
