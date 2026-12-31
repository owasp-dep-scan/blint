"""Frame layout and object recovery for the memory-safety engine.

One function's frame is recovered from two sources and its objects from
two more. The prologue, read through the operand model alone, gives the
stack pointer's offset at every instruction, the slots the prologue
saved, the frame pointer when one is set up, and the adjustments a
dynamic allocation makes. The offsets come from a forward pass over the
function's control-flow graph, so a return, a tail jump or an
early-exit epilogue never hands its offset to the code laid out after
it. The unwind CFA, run per instruction by
:mod:`blint.lib.memsafe.cfa`, gives the same facts the way an unwinder
sees them. Where the two disagree, both readings are recorded and
neither bounds an object; where they agree, the frame they describe is
verified.

Objects inside the frame start at the base addresses the code takes,
indexes or passes to a call, and each runs up to the next base above or
to the next saved register slot above it. Debug information names its
locals with frame locations and array extents. An object's extent
stands only when the access partition and the debug information agree
on it exactly, in a verified frame; otherwise the distance to the next
saved slot is the bound, which is never smaller than the real object in
a compiler-built frame.

Data and bss objects take their extent from the symbol table when it
names them, never past their section; without a symbol the section's
end bounds them.

Nothing here is user-visible: the layout rides on the analysis of one
function, for the detectors and for the escape rules in
:mod:`blint.lib.memsafe.state`.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from itertools import accumulate
from typing import TYPE_CHECKING, Any, ClassVar

from blint.lib.abi import CallingConvention
from blint.lib.cfg import build_function_cfg
from blint.lib.memsafe.cfa import ExidxFacts, read_call_frame_info
from blint.lib.memsafe.isa.decode import normalize_arch
from blint.lib.memsafe.isa.model import (
    Instruction,
    InstructionKind,
    MemoryAccess,
    MemoryDirection,
    RegisterUse,
    WritebackMode,
)

if TYPE_CHECKING:
    from blint.lib.debuginfo.model import DebugInfo
    from blint.lib.memsafe.domain import Value
    from blint.lib.memsafe.probes import StackProbe

# DWARF register numbers of the operand-model families, as the psABI
# supplements define them and as GCC and Clang write them on every
# target this module reads: the x86-64 psABI (0-15 the general
# registers in the order rax, rdx, rcx, rbx, rsi, rdi, rbp, rsp, r8 to
# r15; 16 the return address; 17-32 xmm0-xmm15), the i386 psABI (0-8
# eax, ecx, edx, ebx, esp, ebp, esi, edi, eip; 21-28 xmm0-xmm7), the
# AArch64 DWARF supplement (0-30 x0-x30, 31 sp, 64-95 v0-v31), the
# ARM one (0-15 r0-r15, 64-95 s0-s31, 256-287 d0-d31), the RISC-V
# one (0-31 x0-x31, where x1 is ra, x2 sp and x8 the frame pointer
# s0; 32-63 f0-f31) and the MIPS one (0-31 $0-$31, where 29 is sp,
# 30 the frame pointer fp and 31 the link register ra; 32-63 $f0-$f31).
# The operand model names a vector register by the
# family that holds it whatever width it is used at: s0-s3 and d0-d1
# are q0 on ARM.
_X86_64_REGNUMS: dict[int, str] = {
    0: "rax",
    1: "rdx",
    2: "rcx",
    3: "rbx",
    4: "rsi",
    5: "rdi",
    6: "rbp",
    7: "rsp",
    **{8 + i: f"r{8 + i}" for i in range(8)},
    16: "rip",
    **{17 + i: f"xmm{i}" for i in range(16)},
}
_I386_REGNUMS: dict[int, str] = {
    0: "eax",
    1: "ecx",
    2: "edx",
    3: "ebx",
    4: "esp",
    5: "ebp",
    6: "esi",
    7: "edi",
    8: "eip",
    **{21 + i: f"xmm{i}" for i in range(8)},
}
_ARM32_REGNUMS: dict[int, str] = {i: f"r{i}" for i in range(13)}
# The operand model names the stack pointer, the link register and the
# program counter the way the instructions do.
_ARM32_REGNUMS[13] = "sp"
_ARM32_REGNUMS[14] = "lr"
_ARM32_REGNUMS[15] = "pc"
_ARM32_REGNUMS.update({64 + i: f"q{i // 4}" for i in range(32)})
_ARM32_REGNUMS.update({256 + i: f"q{i // 2}" for i in range(32)})
_AARCH64_REGNUMS: dict[int, str] = {i: f"x{i}" for i in range(31)}
_AARCH64_REGNUMS[31] = "sp"
_AARCH64_REGNUMS.update({64 + i: f"v{i}" for i in range(32)})
# The RISC-V DWARF register numbers: x0-x31 at 0-31, where x1 is the
# link register, x2 the stack pointer and x8 the frame pointer s0, and
# the float registers f0-f31 at 32-63.
_RISCV64_REGNUMS: dict[int, str] = {i: f"x{i}" for i in range(32)}
_RISCV64_REGNUMS.update({32 + i: f"f{i}" for i in range(32)})
# The MIPS DWARF register numbers: $0-$31 at 0-31, where 28 is gp, 29
# the stack pointer, 30 the frame pointer fp (s8) and 31 the link
# register ra, and the float registers $f0-$f31 at 32-63. The general
# registers 1 to 27 keep the operand model's numbered families; the
# fixed roles keep theirs.
_MIPS64_REGNUMS: dict[int, str] = {i: f"r{i}" for i in range(1, 28)}
_MIPS64_REGNUMS[0] = "zero"
_MIPS64_REGNUMS[28] = "gp"
_MIPS64_REGNUMS[29] = "sp"
_MIPS64_REGNUMS[30] = "fp"
_MIPS64_REGNUMS[31] = "ra"
_MIPS64_REGNUMS.update({32 + i: f"f{i}" for i in range(32)})

_REGNUM_TABLES = {
    "x86_64": _X86_64_REGNUMS,
    "aarch64": _AARCH64_REGNUMS,
    "arm32": _ARM32_REGNUMS,
    "i386": _I386_REGNUMS,
    "riscv64": _RISCV64_REGNUMS,
    "mips64": _MIPS64_REGNUMS,
}
_SP_REGNUMS = {"x86_64": 7, "aarch64": 31, "arm32": 13, "i386": 4, "riscv64": 2, "mips64": 29}
_SP_FAMILIES = {
    "x86_64": "rsp",
    "aarch64": "sp",
    "arm32": "sp",
    "i386": "esp",
    "riscv64": "x2",
    "mips64": "sp",
}
_POINTER_BYTES = {"x86_64": 8, "aarch64": 8, "arm32": 4, "i386": 4, "riscv64": 8, "mips64": 8}
# The vector registers the call conventions callee-save: the d8..d15
# half of q4..q7 on ARM32 and v8..v15 on AArch64, none on x86, where
# the vector registers are caller-saved everywhere the engine reads.
# The operand model names a vector register by its family whatever
# width the instruction uses: an AArch64 store of d8 reads family v8 at
# 64 bits, of q8 the same family at 128, and an ARM32 store of d8 reads
# family q4 at 64 bits. A store of any width of one of these families
# is a save.
_VECTOR_SAVED = {
    "x86_64": frozenset(),
    "aarch64": frozenset(f"v{n}" for n in range(8, 16)) | frozenset(f"q{n}" for n in range(8, 16)),
    "arm32": frozenset(f"d{n}" for n in range(8, 16)) | frozenset(f"q{n}" for n in range(4, 8)),
    "i386": frozenset(),
    # The float registers the lp64d convention callee-saves: fs0-fs11
    # (f8, f9 and f18-f27), which a prologue's ``fsd`` stores save.
    "riscv64": frozenset({f"f{n}" for n in (8, 9)} | {f"f{n}" for n in range(18, 28)}),
    # The float registers n64 callee-saves: $f24-$f31, which a
    # prologue's ``sdc1`` stores save.
    "mips64": frozenset(f"f{n}" for n in range(24, 32)),
}
# The registers a prologue may turn into a frame pointer. AAPCS32
# leaves the choice to the code (r7 in Thumb state, r11 in ARM state);
# the other architectures name one each, s0/fp on RISC-V and $fp on
# MIPS.
_FP_FAMILIES = {
    "x86_64": ("rbp",),
    "aarch64": ("x29",),
    "arm32": ("r7", "r11"),
    "i386": ("ebp",),
    "riscv64": ("x8",),
    "mips64": ("fp",),
}
# The frame register ``enter`` and ``leave`` move on x86.
_X86_FRAME_REGISTER = {"x86_64": "rbp", "i386": "ebp"}
# The bytes the return address occupies above the entry stack pointer
# on the targets whose call pushes it; the link-register targets keep
# it in a register until the prologue saves it.
RA_SLOT_BYTES = {"x86_64": 8, "i386": 4}

# The architectures this module recovers frames for, the engine's
# names for them.
FRAME_ARCHITECTURES = frozenset(_POINTER_BYTES)

SOURCE_ACCESS_DEBUGINFO = "accesses+debuginfo"
SOURCE_SAVED_REGISTER = "saved-register"


@dataclass(frozen=True)
class SavedSlot:
    """One register slot the frame saved, in entry-relative bytes."""

    offset: int  # low edge
    width: int
    family: str | None  # operand-model family when the register is named
    kind: str  # "return-address", "callee-saved" or "vector"


@dataclass
class AllocaSite:
    """One stack adjustment by a non-constant amount.

    ``size_register`` names the register that holds the number of
    bytes the adjustment allocates, read just before the instruction at
    ``size_address``: the register operand of ``sub sp, sp, rN`` at the
    site itself, or the subtrahend of the ``sub rX, sp, rY`` that
    computed the new stack pointer before a ``mov sp, rX``. Both are
    None when no instruction names the size, and the extent then stays
    unknown. ``size_shift`` is how far left the instruction shifts that
    register: Windows ARM64 code counts the size in units of 16 bytes.
    """

    address: int
    extent: Value | None = None  # filled by the driver from the settled state
    direction: str = "sub"
    size_register: str | None = None
    size_address: int | None = None
    size_shift: int = 0


@dataclass(frozen=True)
class FrameObject:
    """One object inside the frame, with the bounds its sources give.

    ``start`` is the entry-relative offset of the object's lowest byte.
    ``extent`` is the byte count when the access partition and the
    debug information agree on it, None otherwise. ``bound`` is the
    distance to the next saved register slot above the object, or to
    the entry stack pointer, which holds whatever the extent says and
    more. ``source`` names the pair of sources that agreed, or the
    saved-register rule.
    """

    start: int
    extent: int | None
    bound: int | None
    source: str
    name: str | None = None
    decl_line: int | None = None


class _ObjectIndex:
    """A frame's objects ordered by start, so an offset is looked up by bisection.

    A frame can hold thousands of objects, and the engine asks for the
    object at an address every time a call may write through one. The
    furthest end among the objects up to each position says where a
    search can stop.
    """

    def __init__(self, objects: list[FrameObject]) -> None:
        self.source = objects
        self.count = len(objects)
        spans: list[tuple[int, int, int, FrameObject]] = []
        verified: list[tuple[int, int, int, FrameObject]] = []
        for position, obj in enumerate(objects):
            if obj.extent is not None:
                span = (obj.start, position, obj.start + obj.extent, obj)
                spans.append(span)
                verified.append(span)
            elif obj.bound is not None:
                spans.append((obj.start, position, obj.start + obj.bound, obj))
        # Of two objects with one start the first listed is the answer: it
        # sorts last here, where the search runs downwards, and first
        # among the verified ones, where it runs upwards.
        self.spans = sorted(spans, key=lambda span: (span[0], -span[1]))
        self.verified = sorted(verified, key=lambda span: (span[0], span[1]))
        self.starts = [span[0] for span in self.spans]
        self.reach = self._furthest_ends(self.spans)
        self.verified_reach = self._furthest_ends(self.verified)

    @staticmethod
    def _furthest_ends(spans: list[tuple[int, int, int, FrameObject]]) -> list[int]:
        """The greatest end among the spans up to and including each one."""
        return list(accumulate((span[2] for span in spans), max))

    def nearest(self, offset: int) -> FrameObject | None:
        """The object starting nearest below ``offset`` whose span holds it."""
        position = bisect_right(self.starts, offset) - 1
        while position >= 0 and self.reach[position] > offset:
            _start, _listed, end, obj = self.spans[position]
            if offset < end:
                return obj
            position -= 1
        return None

    def lowest_verified(self, offset: int) -> FrameObject | None:
        """The lowest object with a verified extent that holds ``offset``."""
        position = bisect_right(self.verified_reach, offset)
        if position == len(self.verified):
            return None
        start, _listed, _end, obj = self.verified[position]
        return obj if start <= offset else None


@dataclass
class FrameLayout:
    """The recovered frame of one function."""

    arch: str
    pointer_bytes: int
    frame_bottom: int | None  # lowest stack-pointer offset, None when unknown
    body_sp_delta: int | None  # the stack-pointer offset the body's calls run at
    saved_slots: list[SavedSlot] = field(default_factory=list)
    # Low edge of the saved-register area, None when the two frame
    # sources disagree and no bound may come from either.
    saved_bottom: int | None = 0
    ra_slot: int | None = None  # low edge of the return address slot; None = link register
    fp: tuple[str, int] | None = None  # family and entry-relative offset
    objects: list[FrameObject] = field(default_factory=list)
    alloca_sites: list[AllocaSite] = field(default_factory=list)
    alloca_extents: dict[int, Any] = field(default_factory=dict)  # driver-filled Values
    bases: list[int] = field(default_factory=list)  # the offsets the code takes
    # The frame offsets, extents, names and declaration lines of the
    # locals the debug information places in this frame, as the extent
    # agreement read them. Empty when no debug information was given.
    dwarf_locals: list[tuple[int, int, str | None, int | None]] = field(default_factory=list)
    # The frame offsets of the located locals whose size the debug
    # information does not give.
    dwarf_unsized: list[int] = field(default_factory=list)
    # The register the debug information names as this function's frame
    # base, when it is one. The compiler addresses its locals through it
    # wherever in the frame it points: Windows Clang sets rbp in the
    # middle of the locals, where it is no frame pointer in the sense of
    # ``fp``, which points at the saved registers.
    frame_base: str | None = None
    # What each i386 call is known to do to the stack pointer, by the
    # call's address: the callee's own ``ret N`` and the unwind row at
    # the return address. The engine's call effect reads it.
    call_effects: dict[int, CallEffect] = field(default_factory=dict)
    # The calls that only touch the pages of a large frame, by address.
    probes: dict[int, StackProbe] = field(default_factory=dict)
    cfa_delta: int | None = None  # canonical frame address in entry-relative bytes
    cfa_source: str = "none"
    cfa_agrees: bool | None = None
    disagreements: list[str] = field(default_factory=list)
    unassessed: list[str] = field(default_factory=list)
    # Not a field: the serialised layout and its comparisons leave the index out.
    _index: ClassVar[_ObjectIndex | None] = None

    def _object_index(self) -> _ObjectIndex:
        """The lookup index over ``objects``, rebuilt when the list is replaced or grows."""
        index = self._index
        if index is None or index.source is not self.objects or index.count != len(self.objects):
            index = _ObjectIndex(self.objects)
            self.__dict__["_index"] = index
        return index

    @property
    def alloca_addresses(self) -> frozenset[int]:
        """The addresses of the dynamic stack adjustments."""
        return frozenset(site.address for site in self.alloca_sites)

    def object_containing(self, offset: int) -> FrameObject | None:
        """The object whose partition holds ``offset``, if one does.

        The partition runs from the object's start to its end: the
        verified extent when two sources agreed on it, the
        saved-register distance otherwise. Of the objects whose span
        holds the offset, the one starting nearest below it is the
        answer. An address the code took inside a larger object starts
        an object of its own, so the answer can be such an interior
        piece; :meth:`verified_object_containing` gives the enclosing
        object when one is verified.
        """
        return self._object_index().nearest(offset)

    def verified_object_containing(self, offset: int) -> FrameObject | None:
        """The lowest object with a verified extent whose bytes hold ``offset``."""
        return self._object_index().lowest_verified(offset)

    def object_at_offset(self, offset: int) -> FrameObject | None:
        """The object whose start is exactly ``offset``, if there is one."""
        for obj in self.objects:
            if obj.start == offset:
                return obj
        return None

    def bound_for(self, start: int) -> tuple[int | None, str]:
        """The bytes writable from ``start`` before leaving its object.

        The answer is the object's extent when two sources agreed on it
        and the saved-register distance otherwise; the second element
        names which case applied. A start with no object has no bound.
        """
        obj = self.object_containing(start)
        if obj is None:
            return None, "no-object"
        if obj.extent is not None:
            return obj.extent - (start - obj.start), obj.source
        if obj.bound is None:
            return None, "not-assessed"
        return obj.bound - (start - obj.start), SOURCE_SAVED_REGISTER

    def desc(self) -> str:
        """The layout as the debug script prints it."""
        parts = [f"arch={self.arch}", f"frame_bottom={self.frame_bottom}", f"saved_bottom={self.saved_bottom}"]
        ra = f"stack@{self.ra_slot}" if self.ra_slot is not None else "link-register"
        parts.append(f"ra={ra}")
        parts.append(f"fp={self.fp}")
        parts.append(f"cfa={self.cfa_delta} ({self.cfa_source}, agrees={self.cfa_agrees})")
        slots = ", ".join(f"{s.family or '?'}@{s.offset}x{s.width}" for s in self.saved_slots)
        parts.append(f"saved=[{slots}]")
        for obj in self.objects:
            extent = f"{obj.extent} ({obj.source})" if obj.extent is not None else f"<{obj.bound}> ({obj.source})"
            parts.append(f"object {obj.name or ''}@{obj.start} extent={extent}")
        for site in self.alloca_sites:
            parts.append(f"alloca @{site.address:#x}")
        for note in self.disagreements:
            parts.append(f"disagreement: {note}")
        for note in self.unassessed:
            parts.append(f"not assessed: {note}")
        return "; ".join(parts)


# -- the prologue tracker ----------------------------------------------------

# The add and subtract spellings whose amount the tracker reads: the
# flag-setting forms and the Thumb-2 wide encodings name the same
# operation on the same operands, and RISC-V's ``addi`` is the only
# spelling its stack-pointer adjustments use, as ``daddiu`` is on MIPS.
_ARITH_OPS = {
    "add": "add",
    "adds": "add",
    "add.w": "add",
    "adds.w": "add",
    "addw": "add",
    "addi": "add",
    "addiu": "add",
    "daddiu": "add",
    "sub": "sub",
    "subs": "sub",
    "sub.w": "sub",
    "subs.w": "sub",
    "subw": "sub",
}
_MOVE_MNEMONICS = frozenset({"mov", "mov.w", "move"})
_CALL_KINDS = (InstructionKind.CALL, InstructionKind.INDIRECT_CALL)
# The control transfers that leave the path when they run: a
# conditional one that does not run falls through with the state it
# found.
_LEAVING_KINDS = (
    InstructionKind.RETURN,
    InstructionKind.JUMP,
    InstructionKind.INDIRECT_JUMP,
    InstructionKind.TRAP,
)


# The marker a written-register set carries once an instruction the
# tracker cannot read has run: it may have written any register.
_ANY_REGISTER = "*"


@dataclass(frozen=True)
class StackPoint:
    """What the tracker knows at one point of the function.

    ``delta`` is the stack pointer's entry-relative offset, None when
    unknown. ``registers`` holds, as sorted pairs, every other register
    whose value is a known entry-relative stack address: the frame
    pointer, a copy of the stack pointer, a local's address. A register
    the tracker cannot value is absent.

    ``written`` names the registers some path to this point has written
    since the entry, so a register absent from it still holds its entry
    value on every path. ``stored`` names the registers some path to
    this point has already stored to memory. ``called`` says some path
    to this point ran a call, or an instruction the tracker cannot
    read. A store is a save only where its register still holds the
    entry value, no path has stored it before, and no call has run.
    """

    delta: int | None
    registers: tuple[tuple[str, int], ...] = ()
    written: frozenset[str] = frozenset()
    stored: frozenset[str] = frozenset()
    called: bool = False

    def value(self, family: str, sp_family: str) -> int | None:
        """The entry-relative value of one register here, None when unknown."""
        if family == sp_family:
            return self.delta
        for name, value in self.registers:
            if name == family:
                return value
        return None

    def may_save(self, family: str) -> bool:
        """Whether a store of one register here may be its save.

        The register must still hold its entry value on every path
        here, and no path may have stored it already: a second store of
        the same entry value is a copy, not a second save.
        """
        return _ANY_REGISTER not in self.written and family not in self.written and family not in self.stored


def _join_points(first: StackPoint, second: StackPoint) -> StackPoint:
    """The facts two paths agree on: a value they differ on is unknown.

    A register either path wrote counts as written, and a call either
    path ran counts as run.
    """
    delta = first.delta if first.delta == second.delta else None
    other = dict(second.registers)
    registers = tuple((name, value) for name, value in first.registers if other.get(name) == value)
    return StackPoint(
        delta,
        registers,
        first.written | second.written,
        first.stored | second.stored,
        first.called or second.called,
    )


def _frozen(registers: dict[str, int]) -> tuple[tuple[str, int], ...]:
    return tuple(sorted(registers.items()))


@dataclass(frozen=True)
class _Machine:
    """The per-architecture facts the transfer functions read."""

    arch: str
    sp_family: str
    pointer_bytes: int
    callee_saved: frozenset[str]
    callee_pops: bool
    # What each call instruction, by address, is known to do to the
    # stack pointer: see :class:`CallEffect`.
    call_effects: dict[int, CallEffect] = field(default_factory=dict)
    # The stack probe calls by address, and the byte count of each
    # instruction that subtracts a probed constant from the stack pointer.
    probes: Mapping[int, StackProbe] = field(default_factory=dict)
    probed_amounts: Mapping[int, int] = field(default_factory=dict)

    @property
    def pointer_bits(self) -> int:
        return self.pointer_bytes * 8

    @property
    def callee_may_pop(self) -> bool:
        """Whether a callee of a caller-pops convention may still pop bytes.

        The i386 System V callee of a function returning a structure in
        memory pops the hidden result pointer with ``ret 4``; the caller
        cannot tell from the call alone. The other conventions this
        module reads never let a callee pop.
        """
        return self.arch == "i386"


@dataclass(frozen=True)
class CallEffect:
    """What one call is known to do to the stack pointer.

    ``callee_pop`` is the number of bytes the callee's return removes
    beyond the return address, read from the callee's own ``ret``
    instructions when the call names a function of the same binary;
    None when the callee cannot be read. ``unwind_delta`` is the
    entry-relative stack-pointer offset the unwind row at the return
    address gives, None when that row does not count the CFA from the
    stack pointer. ``api_pop`` is what the Windows API table says the
    imported callee removes; the two facts above take priority over it.
    """

    callee_pop: int | None = None
    unwind_delta: int | None = None
    api_pop: int | None = None


def _machine(
    arch: str,
    convention: CallingConvention,
    call_effects: dict[int, CallEffect] | None = None,
    probes: Mapping[int, StackProbe] | None = None,
) -> _Machine:
    return _Machine(
        arch=arch,
        sp_family=_SP_FAMILIES[arch],
        pointer_bytes=_POINTER_BYTES[arch],
        callee_saved=frozenset(convention.callee_saved),
        callee_pops=bool(convention.callee_pops_arguments),
        call_effects=dict(call_effects or {}),
        probes=dict(probes or {}),
        probed_amounts={
            probe.adjustment: probe.amount
            for probe in (probes or {}).values()
            if probe.adjustment is not None and probe.amount is not None
        },
    )


@dataclass
class PrologueFacts:
    """What the pass over the function's control-flow graph recovers."""

    sp_deltas: dict[int, int | None] = field(default_factory=dict)
    # The settled state before each reached instruction, by address.
    points: dict[int, StackPoint] = field(default_factory=dict)
    saved_slots: list[SavedSlot] = field(default_factory=list)
    fp: tuple[str, int] | None = None
    frame_bottom: int = 0
    body_sp_delta: int | None = None
    # The stack-pointer offsets the hot body's calls ran at, in
    # instruction order, None for a call at an unknown offset. The
    # frame is settled by the time a call runs.
    call_deltas: list[int | None] = field(default_factory=list)
    alloca_sites: list[AllocaSite] = field(default_factory=list)
    address_bases: set[int] = field(default_factory=set)
    # The return addresses of the calls whose callee pops bytes the
    # tracker counted.
    popped_returns: set[int] = field(default_factory=set)
    notes: list[str] = field(default_factory=list)

    def delta_at(self, address: int) -> int | None:
        """The stack-pointer offset before one instruction, None when unknown."""
        return self.sp_deltas.get(address)

    def register_at(self, address: int, family: str, sp_family: str) -> int | None:
        """The entry-relative value of one register before one instruction."""
        point = self.points.get(address)
        return point.value(family, sp_family) if point is not None else None


def _immediate_amount(ins: Instruction) -> int | None:
    """The amount an add or subtract immediate names, its shift applied.

    AArch64 writes a large amount as a twelve-bit immediate shifted left
    by twelve (``sub sp, sp, #1, lsl #12``); the shift rides in the
    instruction's operand-shift field. Every reader of an add or
    subtract amount comes through here.
    """
    if not ins.immediates:
        return None
    value = ins.immediates[-1].value
    shift = ins.extras.operand_shift
    if shift is not None:
        op, amount = shift
        if op != "lsl":
            return None
        value <<= amount
    return value


def _is_call_next(ins: Instruction) -> bool:
    """The position-independent idiom of calling the next instruction."""
    return ins.kind in _CALL_KINDS and ins.target is not None and ins.target == ins.address + ins.size


def _conditionally_executed(ins: Instruction) -> bool:
    """Whether the instruction may not run at all (ARM conditions, IT blocks)."""
    return ins.conditional or ins.extras.condition not in (None, "al")


def _operand_offset(
    mem: MemoryAccess, point: StackPoint, machine: _Machine, *, allow_implicit: bool
) -> int | None:
    """The entry-relative address one memory operand names, if constant.

    The base must be a register whose value the tracker knows: the
    stack pointer or a register derived from it. An index, a scale
    other than one, or a pc-relative form names no constant offset. The
    implicit stack slot of a push, pop, call or return counts only when
    ``allow_implicit`` says so: it is where a save lands, never an
    object the code addresses.
    """
    if mem.base is None or mem.index is not None or mem.scale != 1:
        return None
    if mem.vl_scaled or mem.element_addressed:
        # The displacement counts vector lengths, or each element sits at
        # its own address: no constant byte offset names the access.
        return None
    if mem.pc_relative_address is not None or mem.address_unknown or mem.layout_part is not None:
        return None
    if mem.base.implicit and not allow_implicit:
        return None
    if mem.base.width != machine.pointer_bits:
        return None
    base = point.value(mem.base.family, machine.sp_family)
    return None if base is None else base + mem.displacement


def _computed_value(ins: Instruction, point: StackPoint, machine: _Machine) -> int | None:
    """The stack address one register write computes, if it computes one.

    A move from a register carries that register's value; an add or a
    subtract of an immediate shifts it; ``lea`` names the address its
    operand computes. The source may be the stack pointer or any
    register whose value is a known stack address, the frame pointer
    included. Anything else computes no stack address.
    """
    if ins.mnemonic == "lea":
        if ins.address_operand is None:
            return None
        return _operand_offset(ins.address_operand, point, machine, allow_implicit=False)
    if ins.memory:
        return None
    if ins.address in machine.probed_amounts:
        base = point.value(machine.sp_family, machine.sp_family)
        return None if base is None else base - machine.probed_amounts[ins.address]
    reads = [r for r in ins.regs_read if not r.implicit]
    if len(reads) != 1 or reads[0].width != machine.pointer_bits:
        return None
    base = point.value(reads[0].family, machine.sp_family)
    if base is None:
        return None
    if ins.mnemonic in _MOVE_MNEMONICS:
        return None if ins.immediates else base
    op = _ARITH_OPS.get(ins.mnemonic)
    if op is None:
        return None
    amount = _immediate_amount(ins)
    if amount is None:
        return None
    return base + amount if op == "add" else base - amount


def _sp_writebacks(ins: Instruction, machine: _Machine) -> list[MemoryAccess]:
    return [
        mem
        for mem in ins.memory
        if mem.base is not None and mem.base.family == machine.sp_family and mem.writeback is not WritebackMode.NONE
    ]


def _writes_sp_explicitly(ins: Instruction, machine: _Machine) -> bool:
    return any(r.family == machine.sp_family and not r.implicit for r in ins.regs_written)


def _delta_after_call(ins: Instruction, delta: int | None, machine: _Machine) -> int | None:
    """The stack pointer's offset once a call returns.

    A call moves the stack pointer only inside the callee, whose return
    puts it back, unless the convention has the callee pop the
    arguments. Where a callee of the convention may still pop bytes
    (the i386 structure return), the callee's own ``ret`` says how
    many when the binary holds it; otherwise the unwind row at the
    return address must confirm the offset is unchanged, and without
    that confirmation, or a count for the import from the Windows API
    table, the offset is unknown.
    """
    if delta is None or machine.callee_pops:
        return None
    if not machine.callee_may_pop:
        return delta
    effect = machine.call_effects.get(ins.address, CallEffect())
    if effect.callee_pop is not None:
        return delta + effect.callee_pop
    if effect.unwind_delta is not None:
        if effect.unwind_delta == delta:
            return delta
        if effect.api_pop is not None and effect.unwind_delta == delta + effect.api_pop:
            return effect.unwind_delta
        return None
    if effect.api_pop is not None:
        return delta + effect.api_pop
    return None


def _execute(ins: Instruction, point: StackPoint, machine: _Machine) -> StackPoint:
    """The state after one instruction runs."""
    sp = machine.sp_family
    registers = dict(point.registers)
    written = point.written | {reg.family for reg in ins.regs_written if reg.family != sp}
    stored = point.stored
    if any(mem.direction is MemoryDirection.WRITE for mem in ins.memory):
        stored = stored | {reg.family for reg in _stored_registers(ins, machine)}
    if ins.kind in _CALL_KINDS:
        # The call to the next instruction pushes its own address for
        # the code to pop; it is no call into anything, but it closes
        # the save phase all the same, as every call does.
        if _is_call_next(ins):
            after = _execute_plain(ins, point, machine, registers)
            return StackPoint(after.delta, after.registers, written, stored, True)
        probe = machine.probes.get(ins.address)
        if probe is not None:
            # A stack probe changes only its scratch registers. It is part
            # of the prologue, so it does not close the save phase either.
            registers = {name: value for name, value in registers.items() if name not in probe.scratch}
            delta = point.delta
            if probe.adjusts:
                delta = None if delta is None or probe.amount is None else delta - probe.amount
            return StackPoint(delta, _frozen(registers), written, stored, point.called)
        # The callee keeps the callee-saved registers and may change
        # every other one.
        registers = {name: value for name, value in registers.items() if name in machine.callee_saved}
        for reg in ins.regs_written:
            registers.pop(reg.family, None)
        return StackPoint(_delta_after_call(ins, point.delta, machine), _frozen(registers), written, stored, True)
    if ins.kind is InstructionKind.RETURN:
        return StackPoint(None, (), written, stored, point.called)
    after = _execute_plain(ins, point, machine, registers)
    return StackPoint(after.delta, after.registers, written, stored, point.called)


def _execute_plain(
    ins: Instruction, point: StackPoint, machine: _Machine, registers: dict[str, int]
) -> StackPoint:
    """The stack pointer and register values after one non-call instruction."""
    sp = machine.sp_family
    frame_register = _X86_FRAME_REGISTER.get(machine.arch)
    if ins.mnemonic == "leave" and frame_register is not None:
        # The frame pointer back into the stack pointer, then the frame
        # pointer popped: its new value is whatever the slot held.
        frame = point.value(frame_register, sp)
        for reg in ins.regs_written:
            registers.pop(reg.family, None)
        return StackPoint(None if frame is None else frame + machine.pointer_bytes, _frozen(registers))

    delta = point.delta
    writebacks = _sp_writebacks(ins, machine)
    if writebacks:
        # The push and pop forms, the pair stores with writeback and
        # enter: the writeback names the amount, and an explicit write
        # of the stack pointer on the same instruction is that same
        # update.
        for mem in writebacks:
            delta = None if delta is None or mem.writeback_offset is None else delta + mem.writeback_offset
    elif _writes_sp_explicitly(ins, machine):
        delta = _computed_value(ins, point, machine)
    elif any(r.family == sp for r in ins.regs_written):
        # An implicit stack-pointer write the model gives no amount for.
        delta = None

    for reg in ins.regs_written:
        if reg.family != sp:
            registers.pop(reg.family, None)
    if ins.mnemonic == "enter" and frame_register is not None:
        # enter pushes the frame pointer and points it at the slot.
        if writebacks and point.delta is not None:
            registers[frame_register] = point.delta - machine.pointer_bytes
    else:
        dests = [r for r in ins.regs_written if not r.implicit and r.family != sp]
        if len(dests) == 1 and dests[0].width == machine.pointer_bits:
            value = _computed_value(ins, point, machine)
            if value is not None:
                registers[dests[0].family] = value
    return StackPoint(delta, _frozen(registers))


def _transfer(ins: Instruction, point: StackPoint, machine: _Machine) -> StackPoint:
    """The state one instruction hands to the next on its path.

    An instruction that may not run leaves either state behind: a
    conditional return or tail jump that does not run falls through
    with the state it found, and any other conditional instruction
    hands on the facts both outcomes share.
    """
    if not ins.parsed:
        return StackPoint(None, (), point.written | {_ANY_REGISTER}, point.stored, True)
    after = _execute(ins, point, machine)
    if _conditionally_executed(ins):
        if ins.kind in _LEAVING_KINDS:
            return point
        return _join_points(point, after)
    return after


def _block_graph(
    instructions: list[Instruction], segment_starts: list[int] | None, memory: Any = None
) -> tuple[list[tuple[int, int]], dict[int, list[tuple[int, str]]]]:
    """The function's blocks as index ranges and their successor edges."""
    # The driver reads the same graph the same way; it imports this
    # module, so the import waits until the graph is needed.
    from blint.lib.memsafe.driver import _parse_blocks, _parse_edges

    cfg = build_function_cfg(
        instructions, instructions[0].address, segment_starts=segment_starts or None, memory=memory
    )
    index_of = {ins.address: index for index, ins in enumerate(instructions)}
    addresses = [ins.address for ins in instructions]
    blocks = _parse_blocks(cfg.get("blocks", []), index_of, addresses)
    successors, _predecessors = _parse_edges(cfg.get("edges", []), blocks)
    return blocks, successors


def _settled_points(
    instructions: list[Instruction],
    machine: _Machine,
    segment_starts: list[int] | None,
    memory: Any = None,
) -> tuple[list[StackPoint | None], list[int]]:
    """The settled state before every instruction, and its block's first index.

    A forward pass over the control-flow graph: the entry starts at
    offset zero, a block's state is the join of what its predecessors
    hand it, and a value two paths disagree on is unknown. A block that
    only a return or a tail jump precedes in address order has no edge
    from it and gets nothing from it; a block no path reaches keeps no
    state at all. Every value only ever moves from known to unknown,
    so the pass settles.
    """
    count = len(instructions)
    points: list[StackPoint | None] = [None] * count
    block_first = list(range(count))
    blocks, successors = _block_graph(instructions, segment_starts, memory)
    if not blocks:
        return points, block_first
    for first, last in blocks:
        for index in range(first, last + 1):
            block_first[index] = first
    entry_states: dict[int, StackPoint] = {0: StackPoint(0)}
    work: deque[int] = deque([0])
    queued = {0}
    while work:
        block = work.popleft()
        queued.discard(block)
        first, last = blocks[block]
        point = entry_states[block]
        for index in range(first, last + 1):
            point = _transfer(instructions[index], point, machine)
        for successor, _kind in successors.get(block, []):
            earlier = entry_states.get(successor)
            joined = point if earlier is None else _join_points(earlier, point)
            if earlier is None or joined != earlier:
                entry_states[successor] = joined
                if successor not in queued:
                    queued.add(successor)
                    work.append(successor)
    for block, start in entry_states.items():
        first, last = blocks[block]
        point = start
        for index in range(first, last + 1):
            points[index] = point
            point = _transfer(instructions[index], point, machine)
    return points, block_first


def _copies_sp(
    instructions: list[Instruction], first: int, index: int, family: str, machine: _Machine
) -> bool:
    """Whether ``family`` holds the stack pointer when instruction ``index`` runs.

    The register must be a plain move from the stack pointer earlier in
    the same block, with no stack-pointer write in between.
    """
    for position in range(index - 1, first - 1, -1):
        ins = instructions[position]
        if not ins.parsed or any(r.family == machine.sp_family for r in ins.regs_written):
            return False
        if any(r.family == family for r in ins.regs_written):
            reads = [r for r in ins.regs_read if not r.implicit]
            return (
                ins.mnemonic in _MOVE_MNEMONICS
                and not ins.immediates
                and len(reads) == 1
                and reads[0].family == machine.sp_family
            )
    return False


def _sp_minus_definition(
    instructions: list[Instruction], first: int, index: int, family: str, machine: _Machine
) -> tuple[int, str, int] | None:
    """The size register of a ``sub rX, sp, rY`` that defined ``family``.

    The register a ``mov sp, rX`` copies is the new stack pointer; the
    allocation's size is the register its definition subtracted from
    the stack pointer, read where that definition runs. The definition
    must be the last write of ``rX`` in the same block, with no
    stack-pointer write between it and the move. Returns the
    definition's address, the size register and its left shift, or None.
    """
    for position in range(index - 1, first - 1, -1):
        ins = instructions[position]
        if not ins.parsed or any(r.family == machine.sp_family for r in ins.regs_written):
            return None
        if not any(r.family == family for r in ins.regs_written):
            continue
        if _ARITH_OPS.get(ins.mnemonic) != "sub" or ins.immediates or ins.memory:
            return None
        reads = [r for r in ins.regs_read if not r.implicit]
        if len(reads) != 2 or any(r.width != machine.pointer_bits for r in reads):
            return None
        minuend, size = reads
        if minuend.family == size.family:
            return None
        if minuend.family != machine.sp_family and not _copies_sp(
            instructions, first, position, minuend.family, machine
        ):
            return None
        return ins.address, size.family, _register_shift(ins)
    return None


def _register_shift(ins: Instruction) -> int:
    """How far left an add or subtract shifts its register operand."""
    shift = ins.extras.operand_shift
    return shift[1] if shift is not None and shift[0] in ("lsl", "uxtx") else 0


def _alloca_site(
    instructions: list[Instruction],
    index: int,
    first: int,
    before: StackPoint,
    after: StackPoint,
    machine: _Machine,
) -> AllocaSite | None:
    """The dynamic allocation one instruction makes, if it makes one.

    A stack-pointer write by a register amount (``sub sp, sp, rN``) is
    a site wherever it runs. A write that copies a computed address into
    the stack pointer is a site when the copied value was computed as
    the stack pointer minus a register. Any other write whose result is
    unknown is a site only when the offset before it was known: a
    restore or a pop after an unknown offset allocates nothing. A
    constant adjustment is never a site.
    """
    ins = instructions[index]
    sp = machine.sp_family
    probe = machine.probes.get(ins.address)
    if probe is not None and probe.adjusts and probe.amount is None:
        return AllocaSite(address=ins.address, size_register=probe.size_family, size_address=ins.address)
    if not ins.parsed or ins.kind in _CALL_KINDS or ins.kind is InstructionKind.RETURN:
        return None
    if _conditionally_executed(ins):
        # A predicated adjustment (``addne sp, sp, #8``) leaves the
        # paths after it at an unknown offset; it allocates nothing the
        # driver could size.
        return None
    if ins.mnemonic in ("leave", "enter"):
        return None
    writebacks = _sp_writebacks(ins, machine)
    if writebacks:
        if before.delta is not None and any(mem.writeback_offset is None for mem in writebacks):
            return AllocaSite(address=ins.address, direction="write")
        return None
    if not _writes_sp_explicitly(ins, machine) or after.delta is not None:
        return None
    reads = [r for r in ins.regs_read if not r.implicit]
    op = _ARITH_OPS.get(ins.mnemonic)
    others = [r for r in reads if r.family != sp]
    if op is not None and not ins.immediates and len(reads) == 2 and len(others) == 1:
        return AllocaSite(
            address=ins.address,
            direction=op,
            size_register=others[0].family if op == "sub" else None,
            size_address=ins.address if op == "sub" else None,
            size_shift=_register_shift(ins) if op == "sub" else 0,
        )
    if op is not None and ins.immediates and len(reads) == 1 and reads[0].family == sp:
        return None
    if ins.mnemonic in _MOVE_MNEMONICS and len(reads) == 1 and not ins.immediates:
        definition = _sp_minus_definition(instructions, first, index, reads[0].family, machine)
        if definition is not None:
            return AllocaSite(
                address=ins.address,
                direction="sub",
                size_register=definition[1],
                size_address=definition[0],
                size_shift=definition[2],
            )
    if before.delta is None:
        return None
    return AllocaSite(address=ins.address, direction=op or "write")


def _segment_starts(instructions: list[Instruction], ranges: list[tuple[int, int]]) -> list[int] | None:
    """The listing indexes where the fragments after the hot body begin."""
    starts: list[int] = []
    for low, _high in ranges[1:]:
        index = next((i for i, ins in enumerate(instructions) if ins.address == low), None)
        if index:
            starts.append(index)
    return sorted(starts) or None


def track_prologue(
    instructions: list[Instruction],
    arch: str,
    convention: CallingConvention,
    segment_starts: list[int] | None = None,
    call_effects: dict[int, CallEffect] | None = None,
    memory: Any = None,
    probes: Mapping[int, StackProbe] | None = None,
) -> PrologueFacts:
    """The frame facts of one function, over its control-flow graph.

    ``sp_deltas`` maps each instruction's address to the stack
    pointer's entry-relative offset before that instruction runs, None
    when unknown or when no path reaches it. The offsets come from the
    operand model alone, settled over the function's blocks: the
    writeback forms of push, pop, stp, ldp and their ARM equivalents,
    the add and subtract forms whose destination is the stack pointer,
    the writes of the stack pointer from a register whose value is a
    known stack address (the frame pointer, or a register computed from
    it), enter and leave. Any other write of the stack pointer makes the
    offset unknown, and a dynamic allocation is recorded where one
    happens.

    ``segment_starts`` lists the indexes where the function's cold
    fragments begin. The fragments take their offsets from the jumps
    into them; their calls do not count towards the body's offset and
    their stores are never saves. ``call_effects`` gives what the
    calls are known to do to the stack pointer where a callee may pop
    bytes (see :class:`CallEffect`), and ``probes`` the calls that only
    touch the pages of a large frame. ``memory``, the binary's memory
    view, lets the block graph resolve jump tables.

    Saved slots are the stores of callee-saved registers and of the
    link register that still hold their entry values on every path to
    the store, made before any path to it has run a call; each is
    recorded at the offset its store names. A register the body wrote
    before storing it is a spill of the body's own value, and a push
    after a call is a call's stack argument. A store that may not run
    (an ARM ``pushne``) saves nothing the frame can rely on.
    """
    facts = PrologueFacts()
    if not instructions:
        return facts
    machine = _machine(arch, convention, call_effects, probes)
    sp = machine.sp_family
    hot_end = min(segment_starts) if segment_starts else len(instructions)
    points, block_first = _settled_points(instructions, machine, segment_starts, memory)
    fp_conflict = False
    for index, ins in enumerate(instructions):
        before = points[index]
        facts.sp_deltas[ins.address] = before.delta if before is not None else None
        if before is None:
            continue
        facts.points[ins.address] = before
        after = _transfer(ins, before, machine)
        hot = index < hot_end
        for delta in (before.delta, after.delta):
            if delta is not None:
                facts.frame_bottom = min(facts.frame_bottom, delta)
        if not ins.parsed:
            continue
        is_call = ins.kind in _CALL_KINDS
        if hot and is_call and not _is_call_next(ins) and ins.address not in machine.probes:
            facts.call_deltas.append(before.delta)
            if machine.call_effects.get(ins.address, CallEffect()).callee_pop:
                facts.popped_returns.add(ins.address + ins.size)
        site = _alloca_site(instructions, index, block_first[index], before, after, machine)
        if site is not None:
            facts.alloca_sites.append(site)
        if (
            before.delta is not None
            and after.delta is None
            and not is_call
            and ins.kind is not InstructionKind.RETURN
            and any(r.family == sp for r in ins.regs_written)
        ):
            facts.notes.append(f"stack offset unknown from {ins.address:#x}")
        _note_bases(ins, before, machine, facts)
        if hot and not before.called:
            # The prologue saves before any path calls anything: the
            # pushes of a call's stack arguments after a call are
            # arguments, not saves. The position-independent call to
            # the next instruction counts too, since the i386 prologue
            # makes it only after its pushes.
            if not _conditionally_executed(ins):
                _note_saves(ins, before, machine, convention, facts)
            fp_conflict = _note_frame_pointer(ins, after, machine, facts, fp_conflict)
    facts.body_sp_delta = _body_sp_delta(facts, instructions[:hot_end])
    if facts.body_sp_delta is not None and facts.body_sp_delta < facts.frame_bottom:
        facts.frame_bottom = facts.body_sp_delta
    facts.saved_slots = _distinct_saved_slots(facts.saved_slots)
    return facts


def _note_bases(ins: Instruction, before: StackPoint, machine: _Machine, facts: PrologueFacts) -> None:
    """The stack addresses one instruction names, as object bases.

    Every constant offset an explicit memory operand names is a base,
    and so is every stack address a register write computes: an x86
    ``lea``, and on the register machines an add, subtract or move from
    the stack pointer, the frame pointer or another register holding a
    stack address. The implicit slots of push, pop, call and return
    name no object, and neither does a write of the stack pointer
    itself.
    """
    for mem in ins.memory:
        if mem.direction is MemoryDirection.PREFETCH:
            continue
        offset = _operand_offset(mem, before, machine, allow_implicit=False)
        if offset is not None:
            facts.address_bases.add(offset)
    dests = [r for r in ins.regs_written if not r.implicit and r.family != machine.sp_family]
    if len(dests) == 1 and dests[0].width == machine.pointer_bits:
        value = _computed_value(ins, before, machine)
        if value is not None:
            facts.address_bases.add(value)


def _note_frame_pointer(
    ins: Instruction, after: StackPoint, machine: _Machine, facts: PrologueFacts, conflict: bool
) -> bool:
    """Record the frame pointer one prologue write sets up.

    The frame pointer is the register that points into the saved
    register area, so a candidate counts only while no slots are
    recorded yet or its value lands within their run. A register the
    body derives from the moved stack pointer sits far below that run;
    it is a local base and not the frame pointer. Two different frame
    pointers leave none, and the return value says so for the next
    instruction. Accesses never read this record: they resolve through
    the register's value at each instruction, so a frame pointer the
    code overwrites stops resolving from that write on.
    """
    for reg in ins.regs_written:
        if reg.family not in _FP_FAMILIES[machine.arch] or reg.family == machine.sp_family:
            continue
        value = after.value(reg.family, machine.sp_family)
        if value is None or not _points_into_saved_run(value, facts.saved_slots, machine.pointer_bytes):
            continue
        candidate = (reg.family, value)
        if conflict or facts.fp == candidate:
            continue
        if facts.fp is None:
            facts.fp = candidate
        else:
            facts.notes.append(f"frame pointer set to {facts.fp} and {candidate}")
            facts.fp = None
            conflict = True
    return conflict


def _points_into_saved_run(value: int, slots: list[SavedSlot], pointer_bytes: int) -> bool:
    """Whether one candidate offset sits within the saved-register run.

    With no slots recorded yet the run is unknown and the candidate
    counts; afterwards every producer's frame pointer lands inside the
    run, because the frame pointer exists to address the saved
    registers, and a register the body derives from the moved stack
    pointer lands below it.
    """
    if not slots:
        return True
    lo = min(slot.offset for slot in slots)
    hi = max(slot.offset + slot.width for slot in slots)
    return lo <= value <= hi


def _distinct_saved_slots(slots: list[SavedSlot]) -> list[SavedSlot]:
    """The saved slots, each once, from the top of the frame down.

    Two paths of a shrink-wrapped prologue may save the same register
    at the same offset; the slot is one.
    """
    return sorted(set(slots), key=lambda slot: (-slot.offset, slot.width, slot.family or "", slot.kind))


def _body_sp_delta(facts: PrologueFacts, hot: list[Instruction]) -> int | None:
    """The stack-pointer offset the function's body runs its calls at.

    The frame is settled by the time a call runs, so when every call of
    the hot body agrees on one offset that offset is the body's. Calls
    at different offsets (the i386 argument pushes, a dynamic
    allocation) or at an unknown one leave no single body offset, and
    the answer is None. A function without calls takes the offset most
    of its instructions run at.
    """
    if facts.call_deltas:
        distinct = set(facts.call_deltas)
        return facts.call_deltas[0] if len(distinct) == 1 else None
    counts: dict[int, int] = {}
    for ins in hot:
        delta = facts.sp_deltas.get(ins.address)
        if delta is not None:
            counts[delta] = counts.get(delta, 0) + 1
    if not counts:
        return None
    return max(counts.items(), key=lambda item: (item[1], item[0]))[0]


def _is_link_register(family: str | None, convention: CallingConvention) -> bool:
    if family is None:
        return False
    return family == convention.link_register or (convention.link_register == "lr" and family == "r14")


def _is_callee_saved(family: str | None, convention: CallingConvention) -> bool:
    if family is None:
        return False
    return family in convention.callee_saved or _is_link_register(family, convention)


def _stored_registers(ins: Instruction, machine: _Machine) -> list[RegisterUse]:
    """The registers one store writes to memory.

    A register that forms the address of a memory operand (its base,
    index or offset register) is not stored by it, and an instruction
    that also reads memory (``push qword ptr [rdi]``) stores what it
    read, not a register. ``enter`` stores the frame register it reads
    implicitly.
    """
    if any(mem.direction in (MemoryDirection.READ, MemoryDirection.READ_WRITE) for mem in ins.memory):
        return []
    frame_register = _X86_FRAME_REGISTER.get(machine.arch)
    if ins.mnemonic == "enter" and frame_register is not None:
        return [r for r in ins.regs_read if r.family == frame_register][:1]
    address_registers = {
        reg.family
        for mem in ins.memory
        for reg in (mem.base, mem.index, mem.offset_register)
        if reg is not None
    }
    return [r for r in ins.regs_read if not r.implicit and r.family not in address_registers]


def _note_saves(
    ins: Instruction,
    before: StackPoint,
    machine: _Machine,
    convention: CallingConvention,
    facts: PrologueFacts,
) -> None:
    """The saved slots one prologue store records.

    A store of a callee-saved register or of the link register that
    still holds its entry value on every path here is a saved slot at
    the offset it names. The caller has already checked that no path
    here ran a call.
    """
    stored_all = _stored_registers(ins, machine)
    if not stored_all or not all(before.may_save(r.family) for r in stored_all):
        # One register the body already wrote makes the whole store a
        # spill: a multi-register save stores entry values only.
        return
    pointer_bytes = machine.pointer_bytes
    writes = [
        (mem, offset)
        for mem in ins.memory
        if mem.direction is MemoryDirection.WRITE
        and mem.width is not None
        and (offset := _operand_offset(mem, before, machine, allow_implicit=True)) is not None
    ]
    if not writes:
        return
    for mem, offset in writes:
        # A vector store saves the callee-saved vector registers of its
        # architecture (vpush {d8} on ARM32, the d8..d15 and v8..v15
        # stores on AArch64), whose slots are part of the saved area,
        # whatever width the store uses. The x86 vector moves are
        # caller-saved registers and ordinary local stores: their
        # offsets stay access bases, not saves.
        if any(r.family in _VECTOR_SAVED[machine.arch] for r in stored_all):
            facts.saved_slots.append(SavedSlot(offset=offset, width=mem.width, family=None, kind="vector"))
            continue
        stored = [r for r in stored_all if r.width == min(mem.width, pointer_bytes) * 8]
        if len(stored) >= 2 and mem.width == len(stored) * pointer_bytes:
            # A multi-register store (the ARM pushes, the AArch64 pair
            # stores): the registers sit at increasing addresses in the
            # order the model lists them, the first at the lowest.
            for position, reg in enumerate(stored):
                if _is_callee_saved(reg.family, convention):
                    kind = "return-address" if _is_link_register(reg.family, convention) else "callee-saved"
                    facts.saved_slots.append(
                        SavedSlot(
                            offset=offset + position * pointer_bytes,
                            width=pointer_bytes,
                            family=reg.family,
                            kind=kind,
                        )
                    )
            continue
        if len(stored) == 1:
            reg = stored[0]
            if _is_callee_saved(reg.family, convention):
                kind = "return-address" if _is_link_register(reg.family, convention) else "callee-saved"
                facts.saved_slots.append(SavedSlot(offset=offset, width=mem.width, family=reg.family, kind=kind))


# -- the unwind source -------------------------------------------------------


def _cfa_regnum_value(regnum: int, arch: str, facts: PrologueFacts, address: int) -> int | None:
    """The entry-relative value of a CFA rule's register where the row starts.

    The register's value is the tracker's at the instruction the row
    starts at: the stack pointer's offset, or the value of the frame
    pointer or any other register holding a known stack address there.
    """
    family = _REGNUM_TABLES.get(arch, {}).get(regnum)
    if family is None:
        return None
    return facts.register_at(address, family, _SP_FAMILIES[arch])


def _function_fde(cfi, ranges: list[tuple[int, int]]):
    """The FDE describing the function's hot body, None when there is none."""
    low, high = ranges[0]
    fde = cfi.fde_covering(low)
    if fde is None or fde.end != high:
        found = cfi.fdes_of_function(ranges)
        fde = found[0] if found else None
    return fde


def _unwind_facts_for_ranges(
    cfi,
    ranges: list[tuple[int, int]],
    arch: str,
    facts: PrologueFacts,
    pointer_bytes: int,
) -> tuple[int | None, str, bool | None, list[SavedSlot], list[str]]:
    """The CFA facts the unwind tables give for one function's ranges.

    Returns the CFA delta, its source, whether the prologue and the
    unwind source agree at every instruction, the saved slots the
    unwind source names in entry-relative bytes, and the notes.
    Fragments get their own rows: their CFA is their own FDE's, and
    their instructions resolve through the parent's objects, so only
    the hot body's rows take part in the agreement check.

    The check runs at every instruction of the hot body the tracker
    reaches: the row in force there counts the CFA from a register,
    the tracker values that register there, and the sum must be the
    same CFA everywhere. Prologue, body and epilogue rows alike take
    part, whether they count from the stack pointer or from the frame
    pointer, since the tracker's offsets follow each path through the
    function. An instruction where the tracker cannot value the row's
    register is left out of the check.
    """
    notes: list[str] = []
    low, high = ranges[0]
    fde = _function_fde(cfi, ranges)
    if fde is None:
        return None, "none", None, [], notes
    rows = cfi.rows(fde)
    if not rows:
        notes.append(f"unwind program unreadable ({fde.source})")
        return None, fde.source, None, [], notes
    rows_end = cfi.rows_end(fde)
    sp_family = _SP_FAMILIES[arch]
    table = _REGNUM_TABLES.get(arch, {})
    cfa_deltas: dict[int, int] = {}
    slot_readings: dict[tuple[int, int], set[int]] = {}
    valued_rows: set[int] = set()
    named_rows: set[int] = set()
    position = 0
    pe_body_delta = None
    pe_body_address = None
    if fde.source == "pe_unwind" and rows:
        # The Windows .pdata table describes the frame after the prologue
        # and says nothing about the epilogue; only instructions in the
        # body whose stack delta is the settled body value take part in
        # the check. A prologue instruction that already moved the stack
        # still runs under the entry row, and comparing it against the
        # settled row would read a frame that does not exist yet.
        pe_body_delta = 8 - rows[-1].cfa.offset
        pe_body_address = rows[-1].address
    for address in sorted(a for a in facts.points if low <= a < high and a < rows_end):
        if pe_body_address is not None and address < pe_body_address:
            continue
        if pe_body_delta is not None and facts.delta_at(address) != pe_body_delta:
            continue
        while position + 1 < len(rows) and rows[position + 1].address <= address:
            position += 1
        row = rows[position]
        if row.address > address or row.cfa.expression or row.cfa.register is None:
            continue
        named_rows.add(position)
        family = table.get(row.cfa.register)
        if address in facts.popped_returns and family == sp_family:
            # A producer may let the CFA row lag the callee's pop by the
            # one instruction that compensates for it (``sub esp, 4``
            # right after the call); the next instruction is compared.
            continue
        value = None if family is None else facts.points[address].value(family, sp_family)
        if value is None:
            continue
        valued_rows.add(position)
        cfa_here = value + row.cfa.offset
        cfa_deltas[cfa_here] = cfa_deltas.get(cfa_here, 0) + 1
        for regnum, slot_offset in row.saved.items():
            slot_readings.setdefault((regnum, slot_offset), set()).add(cfa_here + slot_offset)
    if unresolved := len(named_rows - valued_rows):
        notes.append(f"{unresolved} rows name a register the tracker cannot value")
    if not cfa_deltas:
        return None, fde.source, None, [], notes
    if len(cfa_deltas) > 1:
        ordered = sorted(cfa_deltas.items(), key=lambda item: -item[1])
        notes.append(
            f"CFA readings differ: {ordered[0][0]} at {ordered[0][1]} instructions against "
            f"{[value for value, _count in ordered[1:]]}"
        )
        cfa_delta = ordered[0][0]
        agrees = False
    else:
        cfa_delta = next(iter(cfa_deltas))
        agrees = None
    slots: list[SavedSlot] = []
    for (regnum, slot_offset), readings in sorted(slot_readings.items()):
        if len(readings) > 1:
            notes.append(f"saved slot {regnum} read at {[hex(v) for v in sorted(readings)]}")
            agrees = False
            continue
        offset = next(iter(readings))
        slots.append(
            SavedSlot(
                offset=offset,
                width=_unwind_slot_width(regnum, arch, pointer_bytes),
                family=_REGNUM_TABLES.get(arch, {}).get(regnum),
                kind="return-address" if regnum == fde.ra_column else "callee-saved",
            )
        )
    if agrees is None:
        if not slots and not slot_readings:
            # The unwind source names no saved slots at all, which is
            # silence and not disagreement: the producers that carry no
            # CFI for a function still emit its FDE, empty. The
            # prologue's own facts stand, uncross-checked.
            notes.append(f"the unwind source ({fde.source}) names no saved slots")
        elif fde.source == "debug_frame" and all(slot.kind == "return-address" for slot in slots):
            # The Go toolchain's .debug_frame describes the CFA and the
            # return address only and never the frame pointer it pushes:
            # silence about the callee-saved registers, so only the
            # return address is cross-checked.
            agrees = _slots_agree(
                [slot for slot in facts.saved_slots if slot.kind == "return-address"], slots
            )
        else:
            agrees = _slots_agree(facts.saved_slots, slots)
            if not agrees:
                notes.append(
                    "prologue and unwind sources name different saved slots: "
                    f"{[(s.offset, s.width, s.kind) for s in facts.saved_slots]} against "
                    f"{[(s.offset, s.width, s.kind) for s in slots]}"
                )
    return cfa_delta, fde.source, agrees, slots, notes


def _unwind_slot_width(regnum: int, arch: str, pointer_bytes: int) -> int:
    """The slot width one saved register occupies on the unwind side.

    The general-purpose registers take a pointer width. The vector
    registers take their own widths, which matter only as the bytes
    they cover: the ARM double-precision group at 256 and the AArch64
    v registers at 64, whose callee-saved half is the low 64 bits, take
    eight; the ARM single-precision group at 64 takes four; the x86
    xmm registers take sixteen.
    """
    if arch == "arm32":
        if regnum >= 256:
            return 8
        if regnum >= 64:
            return 4
    if arch == "aarch64" and regnum >= 64:
        return 8
    if (arch == "x86_64" and 17 <= regnum <= 32) or (arch == "i386" and 21 <= regnum <= 28):
        return 16
    return pointer_bytes


def _slots_agree(prologue: list[SavedSlot], unwind: list[SavedSlot]) -> bool:
    """Whether the two sources name the same saved-register slots.

    The callee-saved slots must match as sets of offset, width and
    kind. The return address is compared only where both sources name
    it: the targets whose call pushes it show it to the unwinder alone,
    and a link-register target shows it to whichever source saw the
    store.
    """
    def covered(slots: list[SavedSlot], kinds: tuple[str, ...]) -> set[int]:
        bytes_covered: set[int] = set()
        for slot in slots:
            if slot.kind in kinds:
                bytes_covered.update(range(slot.offset, slot.offset + slot.width))
        return bytes_covered

    if covered(prologue, ("callee-saved", "vector")) != covered(unwind, ("callee-saved", "vector")):
        return False
    prologue_ra = [s.offset for s in prologue if s.kind == "return-address"]
    unwind_ra = [s.offset for s in unwind if s.kind == "return-address"]
    if prologue_ra and unwind_ra:
        return prologue_ra == unwind_ra
    return True


def _exidx_slots(entry: ExidxFacts, fp: tuple[str, int] | None, pointer_bytes: int) -> list[SavedSlot] | None:
    """The saved slots one .ARM.exidx entry names, entry-relative.

    The entry's own slots are already counted from the entry stack
    pointer. Slots the program counted from a register resolve through
    the prologue's frame pointer when that register is the one the
    prologue set up, at its entry-relative offset. Where any slot names
    a register the prologue gives no value for, the entry's slots are
    incomplete and None is returned: a partial list would read as a
    frame that saved fewer registers. The return address is the slot
    of lr, or of pc for the programs that pop it straight into pc.
    """
    def kind(regnum: int) -> str:
        return "return-address" if regnum in (14, 15) else "callee-saved"

    slots: list[SavedSlot] = []
    for regnum, offset in sorted(entry.saved.items()):
        slots.append(
            SavedSlot(
                offset=offset,
                width=pointer_bytes,
                family=_ARM32_REGNUMS.get(regnum),
                kind=kind(regnum),
            )
        )
    for regnum, (base_regnum, offset) in sorted(entry.saved_from_register.items()):
        if fp is None or _ARM32_REGNUMS.get(base_regnum) != fp[0]:
            return None
        slots.append(
            SavedSlot(
                offset=fp[1] + offset,
                width=pointer_bytes,
                family=_ARM32_REGNUMS.get(regnum),
                kind=kind(regnum),
            )
        )
    return slots



# -- calls whose callee may pop -----------------------------------------------


def _call_effects(parsed_obj: Any, instructions: list[Instruction], arch: str, cfi) -> dict[int, CallEffect]:
    """What each call of one function is known to do to the stack pointer.

    The callee's pop comes from its own ``ret`` instructions when the
    call names a function symbol of the same binary and every return of
    that function pops the same number of bytes. A call through a PLT
    stub whose symbol this binary defines (an exported function the
    code reaches through the PLT) reads the definition's returns the
    same way. The unwind delta comes from the row in force at the
    return address, when that row counts the CFA from the stack pointer.
    """
    effects: dict[int, CallEffect] = {}
    sizes: dict[int, int] | None = None
    stubs: dict[int, int] = {}
    pops: dict[int, int | None] = {}
    sp_regnum = _SP_REGNUMS[arch]
    ra_bytes = RA_SLOT_BYTES.get(arch, 0)
    for ins in instructions:
        if not ins.parsed or ins.kind not in _CALL_KINDS or _is_call_next(ins):
            continue
        callee_pop: int | None = None
        if ins.kind is InstructionKind.CALL and ins.target is not None:
            if sizes is None:
                sizes = _function_sizes(parsed_obj)
                stubs = _plt_definitions(parsed_obj, sizes)
            target = stubs.get(ins.target, ins.target)
            if target not in pops:
                pops[target] = _callee_pop(parsed_obj, target, sizes.get(target))
            callee_pop = pops[target]
        unwind_delta: int | None = None
        return_address = ins.address + ins.size
        fde = cfi.fde_covering(return_address)
        row = cfi.row_at(fde, return_address) if fde is not None else None
        if row is not None and not row.cfa.expression and row.cfa.register == sp_regnum:
            unwind_delta = ra_bytes - row.cfa.offset
        effects[ins.address] = CallEffect(callee_pop=callee_pop, unwind_delta=unwind_delta)
    return effects


def _function_sizes(parsed_obj: Any) -> dict[int, int]:
    """The sized function symbols of an ELF, by address."""
    import lief

    if not isinstance(parsed_obj, lief.ELF.Binary):
        return {}
    sizes: dict[int, int] = {}
    for symbol in parsed_obj.symbols:
        if symbol.type == lief.ELF.Symbol.TYPE.FUNC and symbol.size > 0 and symbol.value:
            sizes.setdefault(int(symbol.value), int(symbol.size))
    return sizes


def _plt_definitions(parsed_obj: Any, sizes: dict[int, int]) -> dict[int, int]:
    """Each ELF PLT stub whose symbol a sized function of this binary defines, to that function."""
    import lief

    if not isinstance(parsed_obj, lief.ELF.Binary) or not sizes:
        return {}
    from blint.lib.call_names import elf_stub_names

    defined: dict[str, int] = {}
    for symbol in parsed_obj.dynamic_symbols:
        if symbol.type == lief.ELF.Symbol.TYPE.FUNC and symbol.value and int(symbol.value) in sizes:
            defined.setdefault(symbol.name, int(symbol.value))
    return {
        stub: defined[import_name.name]
        for stub, import_name in elf_stub_names(parsed_obj).items()
        if import_name.name in defined
    }


def _callee_pop(parsed_obj: Any, address: int, size: int | None) -> int | None:
    """The bytes every return of the i386 function at ``address`` pops.

    ``ret`` pops none beyond the return address and ``ret N`` pops N.
    None when the function cannot be read, has no return, or returns
    with different pops.
    """
    if not size:
        return None
    from blint.lib.memsafe.isa.structured import decode_binary_function

    try:
        callee = decode_binary_function(parsed_obj, address=address, size=size, arch_target="i386-linux-gnu")
    except (RuntimeError, ValueError):
        return None
    found = {
        ins.immediates[0].value if ins.immediates else 0
        for ins in callee
        if ins.parsed and ins.kind is InstructionKind.RETURN
    }
    return found.pop() if len(found) == 1 else None


# -- DWARF locals ------------------------------------------------------------


def _in_ranges(address: int, ranges: list[tuple[int, int]]) -> bool:
    return any(low <= address < high for low, high in ranges)


def _scope_register_value(
    family: str,
    scope: list[tuple[int, int]],
    instructions: list[Instruction],
    facts: PrologueFacts,
    arch: str,
) -> int | None:
    """The one value a register holds wherever the code in scope uses it for a local.

    A DWARF location counted from a register (a register-form frame
    base, ``DW_OP_bregN``) means that register's value at the
    instruction where it is evaluated. The readings are the register's
    values at every instruction in ``scope`` that addresses memory
    through it or computes an address from it into another register:
    the instructions that touch or take a local. The prologue's and
    epilogue's own uses are left out: the adjustments and saves that
    move the stack pointer, and the moves that set up the frame
    pointer. When every reading is known and they all agree that value
    is the answer; a reading the tracker cannot value, or two readings
    that differ, leave None.
    """
    sp_family = _SP_FAMILIES[arch]
    pointer_bits = _POINTER_BYTES[arch] * 8
    readings: set[int] = set()
    for ins in instructions:
        if not ins.parsed or not _in_ranges(ins.address, scope):
            continue
        if any(r.family == sp_family for r in ins.regs_written) or any(
            mem.base is not None and mem.base.family == sp_family and mem.writeback is not WritebackMode.NONE
            for mem in ins.memory
        ):
            continue
        operands = list(ins.memory)
        if ins.address_operand is not None:
            operands.append(ins.address_operand)
        addressed = any(
            mem.base is not None and not mem.base.implicit and mem.base.family == family for mem in operands
        )
        dests = [r for r in ins.regs_written if not r.implicit]
        computed = (
            not ins.memory
            and len(dests) == 1
            and dests[0].width == pointer_bits
            and dests[0].family not in _FP_FAMILIES[arch]
            and any(r.family == family and not r.implicit for r in ins.regs_read)
        )
        if not (addressed or computed):
            continue
        value = facts.register_at(ins.address, family, sp_family)
        if value is None:
            return None
        readings.add(value)
    return readings.pop() if len(readings) == 1 else None


def _subprogram_at(debug_info: DebugInfo, entry: int) -> Any | None:
    """The concrete subprogram whose address ranges hold the function's entry."""
    found = [sub for sub in debug_info.functions if _in_ranges(entry, sub.ranges)]
    if not found:
        return None
    bases = {
        (sub.frame_base.kind, sub.frame_base.register, sub.frame_base.offset) if sub.frame_base else None
        for sub in found
    }
    return found[0] if len(bases) == 1 else None


def _dwarf_frame_base_register(debug_info: DebugInfo | None, entry: int, arch: str) -> str | None:
    """The register family DWARF names as the frame base of the function at ``entry``."""
    sub = _subprogram_at(debug_info, entry) if debug_info is not None else None
    base = sub.frame_base if sub is not None else None
    if base is None or base.kind not in ("register", "breg") or base.register is None:
        return None
    return _REGNUM_TABLES.get(arch, {}).get(base.register)


def _dwarf_variable_offsets(
    debug_info: DebugInfo | None,
    entry: int,
    arch: str,
    instructions: list[Instruction],
    facts: PrologueFacts,
    cfa_delta: int | None,
) -> tuple[list[tuple[int, int, str | None, int | None]], list[int]]:
    """The frame offsets and extents DWARF gives this function's locals.

    Returns the located locals with a known size, as ``(offset, extent,
    name, declaration line)``, and the offsets of the located locals
    whose size the debug information does not give.

    The subprogram is the one whose address ranges hold the function's
    entry, and its locals are the variables DWARF nests under that
    subprogram, matched by its ranges and never by name: two static
    functions of one name in different units are different functions.
    A location resolves against the frame base the subprogram names: a
    CFA-form frame base turns fbreg offsets into CFA-relative ones, and
    a register-form or breg-form frame base into offsets from the one
    value that register holds wherever the subprogram's code reads it.
    A location this module cannot resolve is skipped; it is never
    guessed.
    """
    if debug_info is None:
        return [], []
    sub = _subprogram_at(debug_info, entry)
    if sub is None:
        return [], []
    variables = [var for var in debug_info.variables if _in_ranges(entry, var.function_ranges)]
    scope: list[tuple[int, int]] = list(variables[0].function_ranges) if variables else list(sub.ranges)
    regnum_table = _REGNUM_TABLES.get(arch, {})

    def register_value(regnum: int | None) -> int | None:
        family = regnum_table.get(regnum if regnum is not None else -1)
        if family is None:
            return None
        return _scope_register_value(family, scope, instructions, facts, arch)

    frame_base = sub.frame_base
    frame_base_value: int | None = None
    if frame_base is not None and frame_base.kind == "cfa":
        frame_base_value = None if cfa_delta is None else cfa_delta + (frame_base.offset or 0)
    elif frame_base is not None and frame_base.kind == "register":
        frame_base_value = register_value(frame_base.register)
    elif frame_base is not None and frame_base.kind == "breg":
        base = register_value(frame_base.register)
        if base is not None:
            frame_base_value = base + (frame_base.offset or 0)
    def resolve(loc: Any) -> int | None:
        if loc.kind == "fbreg" and frame_base_value is not None and loc.offset is not None:
            return frame_base_value + loc.offset
        if loc.kind == "cfa" and cfa_delta is not None and loc.offset is not None:
            return cfa_delta + loc.offset
        if loc.kind == "breg" and loc.register is not None and loc.offset is not None:
            base = register_value(loc.register)
            if base is not None:
                return base + loc.offset
        return None

    found: list[tuple[int, int, str | None, int | None]] = []
    unsized: list[int] = []
    for var in variables:
        extent = None
        if var.type is not None:
            extent = var.type.byte_size
            if extent is None and var.type.array_count is not None and var.type.element_size is not None:
                extent = var.type.array_count * var.type.element_size
        # Every entry of a location list places the variable for part
        # of its lifetime, and each of those frame slots is the
        # variable's while it lives there.
        locations = var.locations or ([var.frame] if var.frame is not None else [])
        for offset in dict.fromkeys(resolve(loc) for loc in locations):
            if offset is None:
                continue
            if extent is None or extent <= 0:
                unsized.append(offset)
            else:
                found.append((offset, extent, var.name, var.decl_line))
    return found, unsized


# -- data objects ------------------------------------------------------------


def _is_tls_symbol(symbol: Any) -> bool:
    """Whether a symbol names a thread-local object.

    A thread-local symbol's value is an offset into the thread's TLS
    block, not an address of the image, so it never names the object
    at an address.
    """
    import lief

    return symbol.type == lief.ELF.Symbol.TYPE.TLS


def _section_holding(parsed_obj: Any, address: int) -> Any | None:
    """The loaded section whose bytes hold ``address``, if one does.

    Only sections the image maps count (SHF_ALLOC), and not the
    thread-local bss: ``.tbss`` occupies no addresses of the image, and
    the linker places the next section at the same addresses it names.
    """
    import lief

    for section in parsed_obj.sections:
        start = int(section.virtual_address)
        size = int(section.size)
        if not size or not start <= address < start + size:
            continue
        if not section.has(lief.ELF.Section.FLAGS.ALLOC):
            continue
        if section.has(lief.ELF.Section.FLAGS.TLS) and section.type == lief.ELF.Section.TYPE.NOBITS:
            continue
        return section
    return None


def _symbols_holding(parsed_obj: Any, address: int) -> list[tuple[int, int]]:
    """The ``(start, size)`` of every named, sized symbol whose bytes hold ``address``."""
    held: list[tuple[int, int]] = []
    for symbol in parsed_obj.symbols:
        if symbol.size <= 0 or not symbol.name or _is_tls_symbol(symbol):
            continue
        start = int(symbol.value)
        size = int(symbol.size)
        if start <= address < start + size:
            held.append((start, size))
    return held


def data_object_extent(parsed_obj: Any, address: int) -> tuple[int | None, str]:
    """The extent of the data or bss object at ``address``.

    The symbol table names the object and its size when the binary
    keeps it, capped at the section that holds it: an object never
    extends past its section. Several symbols may name one address (an
    aggregate and an alias for its first member), and the object is the
    largest of them. An address inside a symbol that starts below it is
    an interior address of that object, not an object of its own, and
    gets no extent. Without a symbol there is no extent either;
    :func:`data_object_bound` gives the bound that stands then.
    """
    import lief

    if not isinstance(parsed_obj, lief.ELF.Binary):
        return None, "no-symbol"
    held = _symbols_holding(parsed_obj, address)
    if any(start < address for start, _size in held):
        return None, "interior"
    sizes = [size for start, size in held if start == address]
    if not sizes:
        return None, "no-symbol"
    best = max(sizes)
    cap = _section_extent(parsed_obj, address)
    if cap is not None:
        best = min(best, cap)
    return best, "symbol"


def data_object_bound(parsed_obj: Any, address: int) -> tuple[int | None, str]:
    """The bytes writable from a data address before leaving its object.

    With a symbol naming the object at ``address`` the bound is that
    object's extent (source ``symbol``). An interior address is bounded
    by the end of the largest symbol holding it (``enclosing-symbol``).
    An address no symbol names, the stripped case, is bounded by the
    end of its section (``section-end``): the bytes a relocation or a
    code access names further on may still be inside the same object,
    since code addresses the fields and elements of an object directly,
    so only the section's end is sure to lie past it. None when the
    address is in no section.
    """
    import lief

    if not isinstance(parsed_obj, lief.ELF.Binary):
        return None, "no-symbol"
    extent, source = data_object_extent(parsed_obj, address)
    if extent is not None:
        return extent, source
    cap = _section_extent(parsed_obj, address)
    held = _symbols_holding(parsed_obj, address)
    if held:
        end = max(start + size for start, size in held)
        bound = end - address
        return (min(bound, cap) if cap is not None else bound), "enclosing-symbol"
    if cap is None:
        return None, "no-section"
    return cap, "section-end"


def _section_extent(parsed_obj: Any, address: int) -> int | None:
    """The bytes of the loaded section that hold ``address`` and follow it."""
    import lief

    if not isinstance(parsed_obj, lief.ELF.Binary):
        return None
    section = _section_holding(parsed_obj, address)
    if section is None:
        return None
    return int(section.virtual_address) + int(section.size) - address


def data_objects(parsed_obj: Any) -> dict[int, tuple[int, str]]:
    """The extents of every data and bss object the symbol table names.

    Keyed by the object's address; an object the table does not name is
    absent, which the caller reports as unbounded.
    """
    import lief

    out: dict[int, tuple[int, str]] = {}
    if not isinstance(parsed_obj, lief.ELF.Binary):
        return out
    for symbol in parsed_obj.symbols:
        if symbol.size <= 0 or not symbol.name or not symbol.value or _is_tls_symbol(symbol):
            continue
        address = int(symbol.value)
        if not _in_data_section(parsed_obj, address):
            continue
        extent, _source = data_object_extent(parsed_obj, address)
        if extent is not None:
            out[address] = (extent, "symbol")
    return out


def _in_data_section(parsed_obj: Any, address: int) -> bool:
    """Whether an address sits in a loaded data, bss or read-only data section."""
    section = _section_holding(parsed_obj, address)
    return section is not None and any(part in section.name for part in (".data", ".bss", ".rodata"))


# -- assembly ----------------------------------------------------------------


def recover_frame_layout(
    parsed_obj: Any,
    instructions: list[Instruction],
    *,
    arch: str,
    convention: CallingConvention,
    ranges: list[tuple[int, int]],
    debug_info: DebugInfo | None = None,
    cfi=None,
    memory: Any = None,
    import_pops: Mapping[int, int] | None = None,
    probes: Mapping[int, StackProbe] | None = None,
) -> FrameLayout:
    """Recover one function's frame layout and objects.

    ``ranges`` lists the function's address ranges, hot body first and
    cold fragments after; the prologue is tracked over the control-flow
    graph of every instruction and the agreement check runs over the
    hot body's rows. ``debug_info``, when given, contributes the
    locals' offsets and extents; without it every object stands on the
    saved-register bound alone. ``memory`` is the binary's memory view
    the block graph reads jump tables through, the same one the engine
    builds its own graph with. ``arch`` is the engine's name for the
    architecture (``x86_64``, ``aarch64``, ``arm32``, ``i386``).
    ``import_pops`` gives, by call address, the bytes the Windows API table
    says an i386 PE import pops, and ``probes`` the function's calls to a
    stack probe helper.
    """
    arch = normalize_arch(arch) or arch
    if arch not in _POINTER_BYTES:
        raise ValueError(f"frame recovery does not cover {arch}")
    pointer_bytes = _POINTER_BYTES[arch]
    cfi = cfi if cfi is not None else read_call_frame_info(parsed_obj)
    effects = _call_effects(parsed_obj, instructions, arch, cfi) if arch == "i386" else None
    if effects is not None:
        for address, popped in (import_pops or {}).items():
            if address in effects:
                effects[address] = replace(effects[address], api_pop=popped)
    facts = track_prologue(
        instructions,
        arch,
        convention,
        _segment_starts(instructions, ranges),
        effects,
        memory=memory,
        probes=probes,
    )
    cfa_delta, cfa_source, agrees, unwind_slots, notes = _unwind_facts_for_ranges(
        cfi, ranges, arch, facts, pointer_bytes
    )
    if cfa_delta is None and facts.fp is not None:
        # A frame pointer prologue sets the frame address even when the
        # producer emitted no unwind row for the function (Go's own
        # functions carry no .eh_frame). The saved frame pointer and the
        # return address/link register sit above it, two pointer widths in
        # total on every ABI the engine models.
        cfa_delta = facts.fp[1] + 2 * pointer_bytes
        cfa_source = "frame-pointer"
    saved_slots = list(facts.saved_slots)
    if agrees and unwind_slots:
        saved_slots = unwind_slots
    if cfa_delta is None and cfi.exidx:
        entry = cfi.exidx_entry(ranges[0][0])
        exidx_slots = _exidx_slots(entry, facts.fp, pointer_bytes) if entry is not None else None
        if entry is not None and exidx_slots is None:
            notes.append(".ARM.exidx counts the saved slots from a register the prologue gives no value for")
        if exidx_slots is not None:
            if not facts.saved_slots or _slots_agree(facts.saved_slots, exidx_slots):
                saved_slots = exidx_slots
                cfa_source = "arm_exidx"
                agrees = True if facts.saved_slots else None
            else:
                notes.append(
                    "prologue and .ARM.exidx name different saved slots: "
                    f"{[(s.offset, s.width, s.kind) for s in facts.saved_slots]} against "
                    f"{[(s.offset, s.width, s.kind) for s in exidx_slots]}"
                )
                agrees = False

    layout = FrameLayout(
        arch=arch,
        pointer_bytes=pointer_bytes,
        frame_bottom=facts.frame_bottom,
        body_sp_delta=facts.body_sp_delta,
        saved_slots=saved_slots,
        fp=facts.fp,
        alloca_sites=list(facts.alloca_sites),
        cfa_delta=cfa_delta,
        cfa_source=cfa_source,
        cfa_agrees=agrees,
        disagreements=notes,
        call_effects=dict(effects or {}),
        probes=dict(probes or {}),
    )
    layout.unassessed.extend(facts.notes)

    # The saved-register area: the return address slot when the call
    # pushed it, and the lowest saved slot.
    edges: list[int] = []
    if arch in RA_SLOT_BYTES:
        layout.ra_slot = 0
        edges.append(0)
    else:
        ra_slots = [s for s in saved_slots if s.kind == "return-address"]
        layout.ra_slot = min((s.offset for s in ra_slots), default=None)
    edges.extend(s.offset for s in saved_slots)
    if agrees is False:
        # The two frame sources name different saved registers: neither
        # bounds an object, and every bound this layout would give is
        # recorded as not assessed instead.
        layout.saved_bottom = None
    else:
        layout.saved_bottom = min(edges) if edges else 0

    entry = instructions[0].address if instructions else ranges[0][0]
    # A CFA the unwind rows disagree on places no local.
    dwarf, unsized = _dwarf_variable_offsets(
        debug_info, entry, arch, instructions, facts, cfa_delta if agrees is not False else None
    )
    layout.dwarf_locals = dwarf
    layout.dwarf_unsized = unsized
    layout.frame_base = _dwarf_frame_base_register(debug_info, entry, arch)
    layout.bases = sorted(facts.address_bases)
    layout.objects = _assemble_objects(layout, dwarf=dwarf, unsized=unsized, alloca=bool(facts.alloca_sites))
    return layout


def _assemble_objects(
    layout: FrameLayout,
    *,
    dwarf: list[tuple[int, int, str | None, int | None]],
    alloca: bool,
    unsized: list[int] | None = None,
) -> list[FrameObject]:
    """The frame objects, each with the bound and extent its sources give.

    Offsets at or above the entry stack pointer belong to the return
    address and the caller, and offsets inside a saved slot belong to
    the saved registers; every other base the code takes starts an
    object. Its bound runs to the next saved slot above it, or to the
    entry stack pointer when no slot is above, which holds a local
    placed below the saved area as well as one placed above a frame
    record at the bottom of the frame. No bound stands when the two
    frame sources disagree.

    The extent stands only when the frame is verified and the access
    partition (the distance to the next base above, or to the bound)
    equals exactly the size the debug information gives a local at the
    same offset, and no other local of the function overlaps those
    bytes differently: a variable the optimiser placed at the same
    offset with another size, or a larger variable that holds the
    base as an interior address. A located local whose size the debug
    information does not give may cover any bytes from its start up,
    so one that starts below the piece's end refuses the extent. The
    partition of the object nearest
    the saved area runs to its bound, which a dynamic allocation leaves
    unsettled, so that object gets no extent in a frame with one.
    """
    if layout.saved_bottom is None:
        verified = False
        slots: list[SavedSlot] = []
    else:
        verified = layout.cfa_agrees is not False
        slots = layout.saved_slots

    def in_slot(offset: int) -> bool:
        return any(slot.offset <= offset < slot.offset + slot.width for slot in slots)

    bases = sorted({b for b in layout.bases if b < 0 and not in_slot(b)}, reverse=True)
    objects: list[FrameObject] = []
    for position, base in enumerate(bases):
        above = bases[position - 1] if position else None
        if verified:
            ceiling = min([slot.offset for slot in slots if slot.offset > base] + [0])
            bound: int | None = ceiling - base
        else:
            ceiling = None
            bound = None
        ends = [end for end in (above, ceiling) if end is not None]
        piece = min(ends) - base if ends else None
        here = [d for d in dwarf if d[0] == base]
        name = here[0][2] if here else None
        decl_line = here[0][3] if here else None
        extent: int | None = None
        source = SOURCE_SAVED_REGISTER
        if (
            verified
            and piece is not None
            and (above is not None or not alloca)
            and any(d[1] == piece for d in here)
            and not any(
                (offset, size) != (base, piece) and offset < base + piece and base < offset + size
                for offset, size, _n, _l in dwarf
            )
            and not any(offset < base + piece for offset in unsized or ())
        ):
            extent = piece
            source = SOURCE_ACCESS_DEBUGINFO
            name = next(d[2] for d in here if d[1] == piece)
            decl_line = next(d[3] for d in here if d[1] == piece)
        objects.append(
            FrameObject(start=base, extent=extent, bound=bound, source=source, name=name, decl_line=decl_line)
        )
    return objects
