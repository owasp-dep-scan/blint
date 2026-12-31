"""Calls to the stack probe a compiler makes for a frame larger than a page.

A Windows thread's stack grows one guard page at a time, so a function
whose frame is larger than a page calls a helper that touches every page
before the stack pointer moves over it. The helper has a calling
convention of its own (Microsoft, "/Gs (Control Stack Checking Calls)"
and the x64 and ARM64 ABI pages on prolog helpers):

* x64 ``__chkstk`` and ``___chkstk_ms`` take the byte count in ``rax``
  and leave it there; the caller subtracts it from ``rsp``.
* ARM64 ``__chkstk`` takes the count of 16-byte units in ``x15`` and
  leaves it there; the caller subtracts ``x15, lsl #4``.
* i386 ``_chkstk``, ``_alloca_probe`` and ``_alloca`` take the byte count
  in ``eax`` and move ``esp`` themselves; ``___chkstk_ms`` does not.
* Apple's ``___chkstk_darwin`` takes the count in ``x9`` or ``rax`` and
  changes no register.

Every other caller-saved register keeps its value as well, which is why
the helper is not an ordinary call to the frame tracker or the engine. A
linked image without symbols has no name for the helper, so it is then
recognised from its own instructions.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from blint.lib.memsafe.isa.model import Instruction, InstructionKind, MemoryDirection

PROBE_PAGE = 4096

# The register each architecture passes the size in, and the registers
# the helper may leave changed.
_SIZE_FAMILIES = {"x86_64": "rax", "i386": "eax", "aarch64": "x15"}
_SP_FAMILIES = {"x86_64": "rsp", "i386": "esp", "aarch64": "sp"}
_DARWIN_SIZE_FAMILIES = {"x86_64": "rax", "aarch64": "x9"}
_SCRATCH = {"x86_64": frozenset({"r10", "r11"}), "i386": frozenset(), "aarch64": frozenset({"x16", "x17"})}

# The helper's names with their leading underscores removed: how many
# there are depends on the architecture's own symbol prefix.
_PROBE_NAMES = frozenset({"chkstk", "chkstk_ms", "chkstk_darwin", "alloca", "alloca_probe"})
# These round the new stack pointer down, so the byte count alone does
# not say where it ends.
_ALIGNING_NAMES = frozenset({"alloca_probe_8", "alloca_probe_16"})

# The longest helper seen is 25 instructions (Microsoft's x64 one is 19);
# x86 instructions average under five bytes.
_BODY_BYTES = 128
# The name the disassembler gives a function the binary has no symbol for.
_PLACEHOLDER_RE = re.compile(r"(?:0x[0-9a-f]+::)?sub_[0-9a-f]+$")
# How many instructions may stand between the size's constant and the
# call, and between the call and the subtraction.
_WINDOW = 8
_LEAVING = (
    InstructionKind.CALL,
    InstructionKind.INDIRECT_CALL,
    InstructionKind.RETURN,
    InstructionKind.JUMP,
    InstructionKind.INDIRECT_JUMP,
    InstructionKind.COND_BRANCH,
)


@dataclass(frozen=True)
class StackProbe:
    """One call to a stack probe helper.

    ``amount`` is the byte count the call probes, None when the size is
    computed at run time. ``adjusts`` is True for the helpers that move
    the stack pointer themselves; ``adjustment`` is otherwise the address
    of the caller's own subtraction of the size register, None when it
    subtracts a constant or another copy of the size instead. ``scratch`` are the registers the
    helper may change, and ``target`` is the helper's address.
    """

    size_family: str
    amount: int | None = None
    adjusts: bool = False
    adjustment: int | None = None
    scratch: frozenset[str] = frozenset()
    target: int | None = None


def is_probe_name(name: str | None) -> bool:
    """Whether a symbol names a stack probe helper."""
    if not name or not name.startswith("_"):
        return False
    bare = name.removeprefix("__imp_").lstrip("_")
    return bare in _PROBE_NAMES or bare in _ALIGNING_NAMES


def stack_probes(
    instructions: list[Instruction],
    arch: str,
    *,
    name_of: Callable[[Instruction], str | None],
    body_of: Callable[[int, int], list[Instruction]] | None = None,
) -> dict[int, StackProbe]:
    """The stack probe calls of one function, by call address.

    ``name_of`` gives the name of a call's target, None when the binary
    has none. ``body_of(address, size)`` decodes the instructions at a
    target; it is asked only for an unnamed target whose call has the
    shape of a probe: the size register is written shortly before it, or
    subtracted from the stack pointer after it.
    """
    if arch not in _SIZE_FAMILIES:
        return {}
    probes: dict[int, StackProbe] = {}
    branch_targets = {ins.target for ins in instructions if ins.target is not None}
    bodies: dict[int, bool | None] = {}
    for index, ins in enumerate(instructions):
        if ins.kind not in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL) or ins.conditional:
            continue
        name = name_of(ins)
        if name and _PLACEHOLDER_RE.match(name):
            name = None
        bare = (name or "").lstrip("_")
        family = _SIZE_FAMILIES[arch]
        if name:
            if not is_probe_name(name):
                continue
            if bare == "chkstk_darwin":
                family = _DARWIN_SIZE_FAMILIES.get(arch, family)
        adjustment = _subtraction_after(instructions, index, family, arch)
        if name:
            adjusts = adjustment is None and _moves_by_name(name, bare, arch)
        else:
            if ins.target is None or body_of is None:
                continue
            if adjustment is None and not _sets_before(instructions, index, family):
                continue
            if ins.target not in bodies:
                bodies[ins.target] = probe_body(body_of(ins.target, _BODY_BYTES), arch)
            moves = bodies[ins.target]
            if moves is None or (moves and adjustment is not None):
                continue
            adjusts = moves
        amount = None
        if bare not in _ALIGNING_NAMES and not (
            adjustment is not None
            and any(ins.address < target <= adjustment for target in branch_targets)
        ):
            amount = _constant_before(instructions, index, family, branch_targets)
        if amount is not None and arch == "aarch64" and bare != "chkstk_darwin":
            amount *= 16
        scratch = _SCRATCH[arch]
        if adjusts:
            scratch = scratch | {family}
        probes[ins.address] = StackProbe(family, amount, adjusts, adjustment, scratch, ins.target)
    return probes


def _moves_by_name(name: str, bare: str, arch: str) -> bool:
    """Whether the named helper moves the stack pointer itself.

    On i386 all of them do apart from the ``_ms`` and Apple ones. On x64
    only libgcc's ``___chkstk`` and ``_alloca`` do; ``__chkstk``, with two
    underscores, is Microsoft's and does not.
    """
    if bare in ("chkstk_ms", "chkstk_darwin"):
        return False
    if arch == "i386":
        return True
    return arch == "x86_64" and (name.startswith("___chkstk") or bare == "alloca")


def probe_body(body: list[Instruction], arch: str) -> bool | None:
    """Whether the function at the start of ``body`` is a stack probe.

    The helper calls nothing. It walks a register down from the stack
    pointer one page at a time in a loop, touching memory through that
    register on every pass, and it reads the size register and returns
    with it unchanged. The answer is True when it also moves the stack
    pointer over the pages, False when it leaves that to its caller, and
    None when the code is no probe.
    """
    if arch not in _SIZE_FAMILIES:
        return None
    body = _through_last_return(body)
    if not body:
        return None
    size, sp = _SIZE_FAMILIES[arch], _SP_FAMILIES[arch]
    if not any(reg.family == size for ins in body for reg in ins.regs_read):
        return None
    if not any(_walks_pages(body, index) for index in range(len(body))):
        return None
    moves = any(
        ins.mnemonic == "mov" and any(reg.family == sp and not reg.implicit for reg in ins.regs_written)
        for ins in body
    )
    if moves:
        return True if arch != "aarch64" else None
    writes = [ins for ins in body if any(reg.family == size and not reg.implicit for reg in ins.regs_written)]
    if writes and writes[-1].mnemonic != "pop":
        return None
    return False


def _through_last_return(body: list[Instruction]) -> list[Instruction]:
    """The instructions up to the return no earlier branch passes, or none."""
    furthest = 0
    for index, ins in enumerate(body):
        if not ins.parsed or ins.kind in (
            InstructionKind.CALL,
            InstructionKind.INDIRECT_CALL,
            InstructionKind.INDIRECT_JUMP,
            InstructionKind.JUMP,
        ):
            return []
        if ins.kind is InstructionKind.COND_BRANCH:
            if ins.target is None:
                return []
            furthest = max(furthest, ins.target)
        elif ins.kind is InstructionKind.RETURN and furthest <= ins.address:
            return body[: index + 1]
    return []


def _walks_pages(body: list[Instruction], last: int) -> bool:
    """Whether the loop closed at ``last`` touches a page on every pass."""
    branch = body[last]
    if branch.kind is not InstructionKind.COND_BRANCH or branch.target is None or branch.target > branch.address:
        return False
    loop = [ins for ins in body[:last] if ins.address >= branch.target]
    for step in loop:
        family = _page_step(step)
        if family is not None and any(
            mem.base is not None
            and mem.base.family == family
            and not mem.base.implicit
            and mem.direction is not MemoryDirection.PREFETCH
            for ins in loop
            for mem in ins.memory
        ):
            return True
    return False


def _page_step(ins: Instruction) -> str | None:
    """The register one instruction moves down by exactly a page."""
    written = [reg.family for reg in ins.regs_written if not reg.implicit and reg.family != "flags"]
    if len(written) != 1:
        return None
    if ins.mnemonic == "lea" and ins.address_operand is not None:
        mem = ins.address_operand
        if mem.base is not None and mem.base.family == written[0] and mem.index is None:
            return written[0] if mem.displacement == -PROBE_PAGE else None
        return None
    if ins.mnemonic not in ("sub", "subs") or ins.memory or len(ins.immediates) != 1:
        return None
    if not any(reg.family == written[0] for reg in ins.regs_read):
        return None
    shift = ins.extras.operand_shift
    amount = ins.immediates[0].value << (shift[1] if shift is not None and shift[0] == "lsl" else 0)
    return written[0] if amount == PROBE_PAGE else None


def _subtraction_after(instructions: list[Instruction], index: int, family: str, arch: str) -> int | None:
    """The address of the caller's subtraction of the size from the stack pointer.

    ARM64 may compute the new stack pointer in another register first
    (``sub x0, sp, x15, lsl #4``), and subtracts sixteen times the size.
    """
    for ins in instructions[index + 1 : index + 1 + _WINDOW]:
        if not ins.parsed or ins.kind in _LEAVING:
            return None
        reads = {reg.family for reg in ins.regs_read}
        if ins.mnemonic == "sub" and not ins.immediates and not ins.memory:
            if reads >= {family, _SP_FAMILIES[arch]}:
                return ins.address if arch != "aarch64" or _unit_shift(ins) == 4 or family == "x9" else None
        if any(reg.family in (family, _SP_FAMILIES[arch]) for reg in ins.regs_written):
            return None
    return None


def _unit_shift(ins: Instruction) -> int:
    """How far left the register operand of a subtraction is shifted."""
    shift = ins.extras.operand_shift
    return shift[1] if shift is not None and shift[0] in ("lsl", "uxtx") else 0


def _sets_before(instructions: list[Instruction], index: int, family: str) -> bool:
    """Whether the size register is written shortly before the call."""
    for ins in reversed(instructions[max(0, index - _WINDOW) : index]):
        if not ins.parsed or ins.kind in _LEAVING:
            return False
        if any(reg.family == family and not reg.implicit for reg in ins.regs_written):
            return True
    return False


def _constant_before(
    instructions: list[Instruction], index: int, family: str, branch_targets: set[int]
) -> int | None:
    """The constant the size register holds at the call, if one is loaded for it."""
    parts: list[Instruction] = []
    # A branch to any instruction after the load could bring another value.
    if instructions[index].address in branch_targets:
        return None
    for ins in reversed(instructions[max(0, index - _WINDOW) : index]):
        if not ins.parsed or ins.kind in _LEAVING:
            return None
        if any(reg.family == family for reg in ins.regs_written):
            parts.append(ins)
            if ins.mnemonic in ("mov", "movz", "movabs"):
                break
            if ins.mnemonic != "movk":
                return None
        if ins.address in branch_targets:
            return None
    else:
        return None
    load = parts.pop()
    if load.memory or len(load.immediates) != 1 or load.immediates[0].value < 0:
        return None
    value = load.immediates[0].value << _unit_shift(load)
    for part in reversed(parts):
        shift = _unit_shift(part)
        value = value & ~(0xFFFF << shift) | part.immediates[0].value << shift
    return value


__all__ = ["PROBE_PAGE", "StackProbe", "is_probe_name", "probe_body", "stack_probes"]
