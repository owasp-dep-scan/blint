"""Architecture-parameterized abstract interpretation for value recovery.

``stack_strings`` historically carried a deliberately small x86-64
interpreter (integer register values and the frame stores they feed) as a
straight-line pass over the listing. This module generalizes it so every
architecture shares one traversal, one join and one run-decoding tail,
while the per-arch knowledge — register families, frame bases, call
clobbering and the instruction patterns — lives in an :class:`ArchModel`.

ARM64 string construction looks like:

    sub  sp, sp, #0x30
    movz x8, #0x2F
    movk x8, #0x75, lsl #16     ; 16-bit lanes folded into one register
    str  x8, [sp, #24]

and x86-64 builds the same things with ``mov``/``lea`` arithmetic
(SLEEPWALKER assembles ``\\\\.\\VMCI`` entirely from `lea eax, [rcx - N]`
folds of one loaded constant). Both dialects feed the same state machine.

The traversal is a fixed-point dataflow over the function's CFG, not a
straight-line walk. Blocks are visited from the entry over the CFG's edges
with a worklist; at a merge point a register (or frame-slot byte) survives
only when every contributing path agrees on its value — a value assembled
on a not-taken branch path can no longer leak into the reported result,
which is what the decode filters used to compensate for. Unreachable
blocks never enter the worklist and contribute nothing, so residue after a
``ret`` or behind an indirect branch stays excluded. Blocks that follow an
indirect branch have no incoming edge in the CFG (an indirect transfer can
land anywhere), so they are unreachable to this pass as well.

C++ landing pads are the exception on x86-64 and AArch64. The graph lists them
apart from its edges (:mod:`blint.lib.landing_pads`), and this pass enters
each with the join of the states at the calls that can throw into it
(:func:`_split_at_landing_pads`).

What is *reported* is the set of strings fully assembled in any reachable
block's state (``harvest_strings_over_cfg``): evidence of construction. A
buffer a function builds on one path and reuses for something else on
another makes the slot unknown from the merge onward, but the block that
completed the string still holds it, and a later reuse cannot un-construct
what was built — which is exactly the case an exit-aggregated picture (or
the straight-line pass's last-write-wins scan) loses. Values that conflict
at a merge go unknown and never complete a run downstream of the conflict,
so the convergence, not the decode filters, is what keeps loop-carried and
path-dependent garbage out.

Loops terminate by iteration cap: a block is visited at most
``MAX_BLOCK_VISITS`` times. Values that conflict at a merge go unknown
within a few rounds, but each out-state change propagates along every
intra-function branch edge, so long functions converge through many revisit
waves before the fixed point; the cap is a backstop for the pathological
remainder. When it is hit the function's state is untrustworthy and *no
strings are returned for it*; the caller counts the event in
``stack_strings_coverage.functions_iteration_cap_hit`` so a cap hit is
observable rather than silent.

Functions whose metadata carries no usable CFG (blocks that do not tile
the assembly text, or no CFG at all) fall back to the straight-line pass,
which is also what the public helpers here run when handed a bare
assembly listing. A ``bl``/``blr`` (ARM64) or ``call`` (x86) clobbers the
caller-saved registers exactly as the ABI demands; callee-saved registers
and the frame registers survive. Tail-kind branches (``jmp`` on x86,
``b``/``br`` on ARM64) share one semantics across the models: a branch
whose target is inside the function is pure control flow — the CFG
carries the edge and the state flows along it — while a branch that
leaves the function is a tail call and clobbers (:meth:`ArchModel.
apply_branch` is the one place that line is drawn; without a CFG the
conservative reading applies). Any instruction writing a register the
model does not understand invalidates it, and stores through unknown
registers are ignored.

The same converged dataflow also powers call-site constant-argument
recovery (``recover_call_site_arguments``): a second, replay pass over the
fixed point snapshots the integer argument registers just before every
call instruction, so an argument assembled on one arm of a conditional —
or after the call, or in a register no argument position reads — is never
reported as reaching the call. Which registers hold arguments is a
property of the binary's ABI (format plus architecture), resolved by
``argument_registers``; there is no straight-line fallback for this
recovery, because a fallback would resurface exactly those leaked values.
"""

from __future__ import annotations

import contextlib
import re
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterator, Mapping
from heapq import heappop, heappush
from itertools import pairwise
from typing import Any, NamedTuple, Protocol

from blint.config import get_int_from_env
from blint.lib import win_api_stack
from blint.lib.abi import (
    AAPCS32_BASE,
    AAPCS64,
    ARM64EC,
    ARM64EC_CALL_CHECKER_PRESERVED,
    ARM64EC_CALL_CHECKER_REGISTER,
    I386_CDECL,
    MIPS_N64,
    MIPS_O32,
    PPC64_ELFV2,
    RISCV_LP64D,
    WIN64,
    AbiEvidence,
    convention_for_callee,
    decorated_argument_bytes,
    format_family,
    resolve_convention,
    variadic_register_positions,
    x86_64_union_caller_saved,
)
from blint.logger import LOG

# ---------------------------------------------------------------------------
# Shared decode tail (operates on the recovered frame picture, not on how it
# was computed — x86 and ARM64 results both flow through it unchanged).
# ---------------------------------------------------------------------------

# Immediates appear in whichever base the disassembler was configured for;
# blint defaults to decimal. See the IMMEDIATE_RE note in driver_ioctl for
# why all three renderings have to be accepted. The optional '#' prefix is
# the ARM64 operand spelling.
_IMM = r"#?-?(?:0x[0-9a-fA-F]+|[0-9][0-9a-fA-F]*h|[0-9]+)"


def _parse_immediate(token: str) -> int | None:
    """Parse one immediate operand in any of the disassembler's integer bases."""
    if not token:
        return None
    text = token.strip().lstrip("#")
    negative = text.startswith("-")
    if negative:
        text = text[1:]
    try:
        if text.lower().startswith("0x"):
            value = int(text, 16)
        elif text.lower().endswith("h"):
            value = int(text[:-1], 16)
        else:
            value = int(text, 10)
    except ValueError:
        return None
    return -value if negative else value


# Shortest run of bytes accepted as a recovered string. Three characters is
# long enough to exclude the two-byte fragments that ordinary struct
# initialisation leaves in a frame, while keeping short but meaningful values.
MIN_RECOVERED_LEN = 3
# A single function should not yield an unbounded number of candidates; a frame
# holding more than this many distinct string runs is initialising data, not
# building text.
MAX_RUNS_PER_FUNCTION = 64
# Instruction budget per function. Arithmetic string building is a prologue
# activity, and scanning entire large functions costs more than it recovers.
MAX_INSTRUCTIONS = 4000
# A block is visited at most this many times before the function is declared
# non-converged and dropped from recovery (see module docstring). Values that
# conflict go unknown within a few rounds, but a change now propagates along
# every intra-function branch edge, so long functions need more revisit waves
# than the pre-edge semantics did; at 64 the functions the cap still drops on
# real Rust binaries are the genuinely pathological handful.
MAX_BLOCK_VISITS = 64
# Stack argument slots a call record may read past the convention's argument
# registers. The read stops at the first slot the frame picture cannot prove
# was written, so the bound only caps a runaway outgoing area.
MAX_STACK_ARGUMENT_SLOTS = 8

# Characters that appear in the string literals worth recovering: paths,
# registry keys, device names, module names and API names. The set is ASCII-only
# on purpose. A UTF-16LE run decoded one byte out of phase pairs each character
# with its neighbour's zero byte and yields perfectly well-formed CJK, so a test
# based on `str.isalnum` accepts the misaligned reading of every wide string.
_TEXT_CHARACTERS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\\/.:_-@%$?![]{}()<>+=#'\", "
)


def _looks_like_text(value: str) -> bool:
    """Return True when a decoded run is plausibly a real string literal.

    Frame slots also hold call arguments, structure fields and flags, and any of
    those can decode to a few printable characters by chance. Requiring every
    character to be one that appears in paths, registry keys and API names is
    what separates a recovered literal from arithmetic residue.
    """
    if len(value) < MIN_RECOVERED_LEN:
        return False
    if not any(character.isascii() and character.isalpha() for character in value):
        return False
    return all(character in _TEXT_CHARACTERS for character in value)


def _decode_one(data: bytes, encoding: str) -> str:
    """Decode a byte run up to its first terminator, or return an empty string."""
    if encoding == "utf-16-le":
        usable = data[: len(data) - (len(data) % 2)]
        try:
            text = usable.decode("utf-16-le")
        except (UnicodeDecodeError, ValueError):
            return ""
    else:
        try:
            text = data.decode("ascii")
        except UnicodeDecodeError:
            return ""
    return text.split("\x00", 1)[0].strip()


def _decode_run(run: tuple[str, int, bytes]) -> dict | None:
    """Decode one byte run, keeping its single best reading, or None.

    A run is tried as both UTF-16LE and ASCII because a function may build
    either, but only the longer valid reading is kept. Emitting both would report
    the same literal twice, once truncated at the first zero byte of its own wide
    encoding.
    """
    base, offset, data = run
    best: tuple[str, str] | None = None
    for encoding, label in (("utf-16-le", "utf-16le"), ("ascii", "ascii")):
        if encoding == "utf-16-le" and len(data) < MIN_RECOVERED_LEN * 2:
            continue
        candidate = _decode_one(data, encoding)
        if not candidate or not _looks_like_text(candidate):
            continue
        if best is None or len(candidate) > len(best[0]):
            best = (candidate, label)
    if best is None:
        return None
    return {"value": best[0], "encoding": best[1], "frame": f"{base}{offset:+d}"}


def _decode_runs(runs: Iterator[tuple[str, int, bytes]]) -> list[dict]:
    """Decode the byte runs, dropping repeats of a value already reported."""
    recovered: list[dict] = []
    seen: set[str] = set()
    for run in runs:
        if len(recovered) >= MAX_RUNS_PER_FUNCTION:
            break
        entry = _decode_run(run)
        if entry is None or entry["value"].lower() in seen:
            continue
        seen.add(entry["value"].lower())
        recovered.append(entry)
    return recovered


def iter_frame_runs(state: FrameState) -> Iterator[tuple[str, int, bytes]]:
    """Yield (frame base, start offset, bytes) for each contiguous byte run.

    A slot holding a symbolic-pointer word (i386 pushes and stores) is not
    bytes and breaks the run around it.
    """
    by_base: dict[str, list[int]] = {}
    for base, offset in state.slots:
        if isinstance(state.slots[(base, offset)], int):
            by_base.setdefault(base, []).append(offset)
    for base, offsets in by_base.items():
        offsets.sort()
        run_start = offsets[0]
        current = [state.slots[(base, offsets[0])]]
        for offset in offsets[1:]:
            if offset == run_start + len(current):
                current.append(state.slots[(base, offset)])
                continue
            yield base, run_start, bytes(current)
            run_start = offset
            current = [state.slots[(base, offset)]]
        yield base, run_start, bytes(current)


def _drop_partial_runs(
    runs: list[tuple[str, int, bytes]],
) -> list[tuple[str, int, bytes]]:
    """Drop each run that is a shorter reading of a longer run in the same slot.

    Reading a frame at several program points catches a string mid-assembly:
    ``'fts'``, ``'ftsv'``, ``'ftsvS'`` and six more readings of the one
    ``'ftsvSOiIpom'`` an OrbStack function builds at ``sp+21``. A run is a
    partial reading when a longer run covers its bytes at the same address and
    those bytes agree, which makes it the same construction seen earlier rather
    than a second string; anything else is kept, including a shorter string
    that merely reads like a prefix of one built elsewhere in the function.

    Only runs that decode are allowed to displace a shorter one. A longer run
    the decoder rejects reports nothing itself, so letting it absorb the
    readings inside it would lose them outright — which cost OrbStack four
    values ('--since', 'Challenge', '[ipv', 'ipv') when this filtered raw
    runs.
    """
    runs = [run for run in runs if _decode_run(run) is not None]
    by_base: dict[str, list[tuple[str, int, bytes]]] = {}
    for run in runs:
        by_base.setdefault(run[0], []).append(run)
    kept = []
    for run in runs:
        base, start, data = run
        if any(
            len(other) > len(data)
            and other_start <= start
            and start + len(data) <= other_start + len(other)
            and other[start - other_start : start - other_start + len(data)] == data
            for _, other_start, other in by_base[base]
        ):
            continue
        kept.append(run)
    return kept


# ---------------------------------------------------------------------------
# The abstract state and its join.
# ---------------------------------------------------------------------------


class RegisterFile(dict):
    """A family -> value map that remembers which families were written.

    ``touched`` holds every family assigned or invalidated since it was last
    cleared: the call-site path clears it at each call, so at the next call
    it names the registers the caller set up for that call (with a known
    value or not). A family merely absent from the map was never written
    since the last call, or was clobbered by it.
    """

    __slots__ = ("touched",)

    def __init__(self, *args, touched: set[str] | None = None) -> None:
        super().__init__(*args)
        self.touched: set[str] = set(touched) if touched else set()

    def __setitem__(self, key, value) -> None:
        self.touched.add(key)
        super().__setitem__(key, value)

    def __delitem__(self, key) -> None:
        self.touched.add(key)
        super().__delitem__(key)

    def pop(self, key, *default):
        self.touched.add(key)
        return super().pop(key, *default)

    def setdefault(self, key, default=None):
        self.touched.add(key)
        return super().setdefault(key, default)

    def update(self, *args, **kwargs) -> None:
        other = dict(*args, **kwargs)
        self.touched.update(other)
        super().update(other)

    def copy(self) -> RegisterFile:
        return RegisterFile(self, touched=self.touched)


# The kinds of materialised pointer. In a COFF object the kind also names the
# section or symbol that the relocation refers to (``ptr:[4]``, ``ptr:#17``),
# because an address of the layout can be the end of one section and the start
# of the next. ``ptr32`` is an address that a 32-bit field states, so a 32-bit
# register holds all of it. Two more kinds are never reported: ``page:``, an
# ``adrp`` whose ``add`` is still to come, and ``rva:``, an offset from the
# start of the image.
_POINTER = "ptr"
_IMAGE_BASE_KINDS = frozenset({"ptr:image", "ptr32:image"})
_NO_NUMBERS: tuple[None, dict[int, str]] = (None, {})


def _is_pointer_kind(kind: str) -> bool:
    return kind.startswith(_POINTER)


class PointerSources(NamedTuple):
    """What the numbers in a listing are, where the text does not say it.

    ``lines`` has, by line, the kind of an address the instruction computes
    from its own (None for the default) and the kind of each number that is an
    address or part of one. ``computed`` is that default.
    """

    lines: dict[int, tuple[str | None, dict[int, str]]]
    computed: str = _POINTER


class ObjectPointers(Protocol):
    """How a COFF object says what the numbers of its listings are."""

    def sources(self, record: dict) -> PointerSources: ...

    def locate(self, kind: str, address: int) -> tuple[dict[str, Any], bool]:
        """The fields that say where a pointer points, and whether text can be read there."""
        ...


class FrameState:
    """Register values and frame-slot bytes for one point of one function.

    Register values are plain ints, or tuples naming a symbolic pointer: a
    ``("sp", offset)`` names a slot relative to the *initial* stack pointer
    (so ``add x8, sp, #8`` followed by ``str x9, [x8]`` lands in the frame
    even after ``sub sp`` moved the base), ``("adrp", 0)`` names a page
    pointer whose page could not be computed, and ``("ptr", address)`` names
    a *materialised* pointer whose absolute address the model folded from a
    pc-relative form (ARM64 ``adrp`` [+ ``add``], x86 rip-relative ``lea``).
    Stores through any of these are not frame slots. ``sp_adjustment`` is
    the running sp offset (ARM64 and i386); ``None`` means incoming paths
    disagree on it, after which sp-relative stores cannot be located.

    Slot values are bytes (ints 0-255). The i386 model additionally keeps
    whole words a push or store delivered as a *symbolic pointer* — a frame
    slot that holds ``("esp", k)`` or another tuple rather than bytes
    (:meth:`store_pointer_word`); such a word occupies its four byte keys
    and no byte run is read out of it, so string recovery is unaffected.

    The state carries its :class:`ArchModel` so operand-named accessors know
    the register families; the join below is model-independent.
    """

    def __init__(self, model: ArchModel) -> None:
        self.model = model
        # family -> int | tuple(symbolic pointer)
        self.registers: RegisterFile = RegisterFile()
        # (frame base, signed offset) -> byte value | pointer-word tuple
        self.slots: dict[tuple[str, int], int | tuple[str, int]] = {}
        # The byte keys this path provably saw written since the last call
        # (a store, a pushed word, or an explicit overwrite with an unknown
        # value). Each call clears it: the callee owns its incoming argument
        # slots, so only what the caller stages after one call can be the
        # next call's stack arguments, and a slot the code did not write
        # since then is absent here.
        self.written: set[tuple[str, int]] = set()
        # xmm name -> the frame slot an 8-byte SSE load read (i386 pair moves)
        self.xmm_pairs: dict[str, tuple[str, int]] = {}
        self.sp_adjustment: int | None = 0
        # The bytes the call being stepped is known to pop, set just before
        # the step and consumed by it (i386 PE imports).
        self.call_pop: int | None = None
        # What is known about the numbers in the instruction being stepped,
        # set just before the step (:class:`PointerSources`): the kind of
        # value each stated number makes, and the kind of an address that the
        # instruction computes from its own. The text does not tell an address
        # from a constant of the same value.
        self.addresses: Mapping[int, str] = {}
        self.computed_kind = _POINTER

    # -- join ---------------------------------------------------------------

    def joined_with(self, other: FrameState) -> bool:
        """Narrow ``self`` to what both states agree on; return True if it changed.

        A component survives the join only when it is present and equal in
        both states: a register holding different values on two incoming
        paths becomes unknown, and so does a frame byte. This is the whole
        point of the dataflow — the straight-line pass reported whichever
        value the listing happened to reach last. A written slot survives
        only when both paths wrote it, so the outgoing argument area a
        record reads is a must-fact, exactly like the values in it.
        """
        changed = False
        touched = self.registers.touched & other.registers.touched
        for key in list(self.registers):
            if other.registers.get(key) != self.registers[key]:
                del self.registers[key]
                changed = True
        # A register counts as set up for the next call only when every
        # incoming path wrote it, like the written slots below.
        self.registers.touched = touched
        for key in list(self.slots):
            if other.slots.get(key) != self.slots[key]:
                del self.slots[key]
                changed = True
        if self.written != other.written:
            self.written &= other.written
            changed = True
        for key in list(self.xmm_pairs):
            if other.xmm_pairs.get(key) != self.xmm_pairs[key]:
                del self.xmm_pairs[key]
                changed = True
        if self.sp_adjustment != other.sp_adjustment:
            self.sp_adjustment = None
            changed = True
        return changed

    # -- operand-level accessors (arch knowledge comes from the model) -------

    def get_register(self, name: str) -> tuple[int | tuple[str, int], int] | None:
        """Return the (value, width) a register operand currently reads as."""
        info = self.model.register(name)
        if not info:
            return None
        family, width = info
        if self.model.is_zero_register(family):
            return 0, width
        value = self.registers.get(family)
        if value is None:
            return None
        if isinstance(value, int):
            return value & ((1 << (width * 8)) - 1), width
        return value, width

    def write_operand(self, name: str, value: int | tuple[str, int]) -> None:
        """Write through an operand name, applying the arch's sub-register rules."""
        self.model.write_operand(self, name, value)

    def write_family(self, family: str, value: int | tuple[str, int], width: int) -> None:
        """Write a resolved family; only symbolic-aware models need the width."""
        self.model.write_family(self, family, value, width)

    def invalidate(self, name: str) -> None:
        info = self.model.register(name)
        if info and not self.model.is_zero_register(info[0]):
            self.registers.pop(info[0], None)

    def store(self, base: str, offset: int, value: int, width: int) -> None:
        # A pointer word sitting under any of these bytes is overwritten.
        for index in range(width):
            key = (base, offset + index)
            if isinstance(self.slots.get(key), tuple):
                del self.slots[key]
        for index in range(width):
            key = (base, offset + index)
            self.slots[key] = (value >> (index * 8)) & 0xFF
            self.written.add(key)

    def store_pointer_word(self, base: str, offset: int, value: tuple[str, int]) -> None:
        """Store one word (4 bytes) that holds a symbolic pointer, not bytes."""
        self.drop(base, offset, 4)
        self.slots[(base, offset)] = value

    def load_word(self, base: str, offset: int) -> int | tuple[str, int] | None:
        """Read one aligned word: a pointer word as itself, else its bytes."""
        value = self.slots.get((base, offset))
        if isinstance(value, tuple):
            return value
        byte_values = [self.slots.get((base, offset + index)) for index in range(4)]
        if any(not isinstance(b, int) for b in byte_values):
            return None
        return sum(b << (index * 8) for index, b in enumerate(byte_values))

    def copy_word(self, dst: tuple[str, int], src: tuple[str, int]) -> None:
        """Copy one word slot to another, pointer word or bytes alike."""
        value = self.load_word(*src)
        if isinstance(value, tuple):
            self.store_pointer_word(dst[0], dst[1], value)
        elif isinstance(value, int):
            self.store(dst[0], dst[1], value, 4)
        else:
            self.drop(dst[0], dst[1], 4)

    def drop(self, base: str, offset: int, width: int) -> None:
        """Mark ``width`` bytes as written with an unknown value."""
        for index in range(width):
            key = (base, offset + index)
            self.slots.pop(key, None)
            self.written.add(key)

    def family_value(self, family: str):
        return self.registers.get(family)

    def read_sources(self, sources: PointerSources | None, line: int) -> None:
        """Load what is known about the numbers of the line stepped next."""
        if sources is not None:
            computed, self.addresses = sources.lines.get(line, _NO_NUMBERS)
            self.computed_kind = sources.computed if computed is None else computed

    def immediate(self, value: int) -> int | tuple[str, int] | None:
        """What a number of the stepped instruction is: itself, or a pointer.

        None stands for a number that a relocation wrote and that is no
        address, such as an offset from the image base. It says nothing about
        the program, because a linker writes another one.
        """
        if value not in self.addresses:
            return value
        kind = self.addresses[value]
        return (kind, value) if _is_pointer_kind(kind) else None

    def plus_address(self, value, address: int) -> tuple[str, int] | None:
        """The sum of a register value and a relocated number, if it is a pointer.

        That is an index added to an address, or an offset from the image
        base added to the address of the image base.
        """
        kind = self.addresses[address]
        if isinstance(value, int):
            return (kind, value + address) if _is_pointer_kind(kind) else None
        prefix, _, place = kind.partition(":")
        if prefix == "rva" and value[0] in _IMAGE_BASE_KINDS:
            return f"{_POINTER}:{place}", value[1] + address
        return None


# ---------------------------------------------------------------------------
# Architecture models.
# ---------------------------------------------------------------------------


class ArchModel:
    """The per-architecture knowledge the shared traversal needs.

    Subclasses (and instances) supply register families, frame bases,
    call-clobbered registers and a ``step`` implementing one instruction's
    semantics against the shared :class:`FrameState`. The x86-64 and ARM64
    models below are the two instantiations; the traversal, join and
    run-decoding tail are shared and live outside them.
    """

    frame_bases: frozenset[str] = frozenset()
    call_clobbered: tuple[str, ...] = ()
    # True on the models that track the stack pointer well enough to prove
    # where a call's outgoing argument area sits (i386, ARM32, MIPS,
    # RISC-V, PowerPC). x86-64 and AArch64 keep register-only call records.
    reads_stack_arguments: bool = False
    # True on architectures whose branches have a delay slot (MIPS): the
    # slot instruction runs before the transfer takes effect, which is
    # where compilers stage call arguments at -O2, so the walks apply it
    # before the branch's own semantics.
    delay_slot: bool = False
    # Fixed instruction encoding size in bytes, or None when instructions
    # vary. The call-site recovery uses it (with the disassembler's exported
    # per-instruction lengths, when available) to reconstruct where a line
    # sits, which is what pc-relative materialisations fold against.
    instruction_stride: int | None = None
    # True on the big-endian MIPS and PowerPC targets, whose frame bytes the
    # load/store models lay out most significant byte first.
    big_endian: bool = False

    def register(self, name: str) -> tuple[str, int] | None:  # pragma: no cover - interface
        raise NotImplementedError

    def is_zero_register(self, family: str) -> bool:
        return False

    def write_operand(self, state: FrameState, name: str, value) -> None:  # pragma: no cover
        raise NotImplementedError

    def write_family(
        self, state: FrameState, family: str, value, width: int
    ) -> None:  # pragma: no cover
        raise NotImplementedError

    def step(
        self,
        state: FrameState,
        text: str,
        leaves_function: bool = True,
        address_span: tuple[int, int] | None = None,
    ) -> None:  # pragma: no cover - interface
        """Apply one instruction's semantics to the state.

        ``leaves_function`` says what the caller knows about a tail-kind
        branch's target (``jmp`` on x86, ``b``/``br`` on ARM64): False when
        the CFG carries the branch's edge to a block inside the function,
        True when it does not — the straight-line pass, any block whose
        terminator left no edge, and any tail-kind mnemonic off a block's
        final line, where the target cannot be placed. Only tail-kind
        mnemonics consult it; the default is the conservative reading.

        ``address_span`` is the (start, end) virtual address of this
        instruction when the caller can place it — the call-site recovery
        reconstructs them from the CFG blocks' VAs and the disassembler's
        per-instruction lengths; the stack-string paths deliberately do
        not. Only pc-relative address materialisations (``adrp``, rip-relative
        ``lea``) consult it; every other instruction ignores it, and None
        must reproduce exactly the pre-materialisation semantics.
        """
        raise NotImplementedError

    def is_helper_call(self, text: str) -> bool:
        """True for a call the convention defines as a helper of the next
        call (the ARM64EC call checker), which is never a call site."""
        return False

    def call_kind(self, mnemonic: str) -> str | None:  # pragma: no cover - interface
        """Classify a mnemonic as a call ('call'), a tail transfer ('tail') or None.

        'call' means the mnemonic always transfers control to a callee (x86
        ``call``, ARM64 ``bl``/``blr``); 'tail' means the mnemonic is an
        ordinary branch that only becomes a call when its resolved target
        leaves the function — the test :meth:`apply_branch` applies, from the
        CFG's edges during the dataflow and from the disassembler's
        last-line annotation when resolving callee names. Callers must not
        treat a 'tail' line as a call site without one of those two tests.
        """
        raise NotImplementedError

    def has_delay_slot(self, mnemonic: str) -> bool:
        """True when the line after this control transfer is its delay slot.

        On a delay-slot architecture every transfer has one unless the
        model says otherwise (the MIPS R6 compact branches and calls have
        none, so the next line runs after the transfer, not with it).
        """
        return self.delay_slot and self.call_kind(mnemonic) is not None

    def apply_branch(self, state: FrameState, text: str, leaves_function: bool) -> bool:
        """Consume one control-transfer instruction, applying the branch semantics.

        This is the single place the call-vs-branch clobber decision lives,
        shared by both models. One semantics: a 'call' mnemonic always
        clobbers the caller-saved registers exactly as the ABI demands; a
        'tail' branch clobbers only when it leaves the function, because a
        branch whose target is inside the function is pure control flow —
        the CFG already carries that edge, and destroying the state that
        flows along it truncates recovery at every block ending in an
        unconditional jump. Returns True when the instruction was a
        control transfer, False when the caller must decode it as an
        ordinary instruction.
        """
        parts = text.split(None, 1) if text else []
        kind = self.call_kind(parts[0]) if parts else None
        if kind is None:
            return False
        if kind == "call" or leaves_function:
            self.clobber_call_registers(state)
            self.forget_call_staging(state)
        return True

    def forget_call_staging(self, state: FrameState) -> None:
        """Start the next call's argument set-up from nothing.

        The callee owns the stack arguments it was passed and may change
        them, and the registers it received are clobbered; what the next
        call receives is only what the caller writes after this one.
        """
        state.registers.touched.clear()
        state.written.clear()

    def clobber_call_registers(self, state: FrameState) -> None:
        for name in self.call_clobbered:
            state.invalidate(name)

    def stack_argument_written(self, state: FrameState, offset: int) -> bool:
        """True when the caller provably wrote the stack argument at ``offset``.

        ``offset`` counts from the stack pointer at the call, as the
        convention's stack rule states it. A slot the frame picture cannot
        prove was written is not an argument this record may report.
        """
        return False

    def stack_argument_at(self, state: FrameState, offset: int):
        """Read the stack argument at ``offset`` from sp: its value or None."""
        return


# -- x86-64 -----------------------------------------------------------------

_REGISTER_FAMILIES: tuple[tuple[str, tuple[tuple[str, int], ...]], ...] = (
    ("rax", (("rax", 8), ("eax", 4), ("ax", 2), ("al", 1), ("ah", 1))),
    ("rbx", (("rbx", 8), ("ebx", 4), ("bx", 2), ("bl", 1), ("bh", 1))),
    ("rcx", (("rcx", 8), ("ecx", 4), ("cx", 2), ("cl", 1), ("ch", 1))),
    ("rdx", (("rdx", 8), ("edx", 4), ("dx", 2), ("dl", 1), ("dh", 1))),
    ("rsi", (("rsi", 8), ("esi", 4), ("si", 2), ("sil", 1))),
    ("rdi", (("rdi", 8), ("edi", 4), ("di", 2), ("dil", 1))),
    ("rbp", (("rbp", 8), ("ebp", 4), ("bp", 2), ("bpl", 1))),
    ("rsp", (("rsp", 8), ("esp", 4), ("sp", 2), ("spl", 1))),
)

_X86_REGISTER_INFO: dict[str, tuple[str, int]] = {}
for _family, _members in _REGISTER_FAMILIES:
    for _name, _width in _members:
        _X86_REGISTER_INFO[_name] = (_family, _width)
for _index in range(8, 16):
    _X86_REGISTER_INFO[f"r{_index}"] = (f"r{_index}", 8)
    _X86_REGISTER_INFO[f"r{_index}d"] = (f"r{_index}", 4)
    _X86_REGISTER_INFO[f"r{_index}w"] = (f"r{_index}", 2)
    _X86_REGISTER_INFO[f"r{_index}b"] = (f"r{_index}", 1)

_X86_REG = r"[a-z][a-z0-9]*"
_X86_SIZE_HINTS: dict[str, int] = {"byte": 1, "word": 2, "dword": 4, "qword": 8}

_MOV_REG_IMM_RE = re.compile(rf"^\s*mov(?:abs)?\s+({_X86_REG})\s*,\s*({_IMM})\s*$", re.IGNORECASE)
_MOV_REG_REG_RE = re.compile(
    rf"^\s*(?:mov|movzx|movsx|movsxd)\s+({_X86_REG})\s*,\s*({_X86_REG})\s*$", re.IGNORECASE
)
_XOR_SELF_RE = re.compile(rf"^\s*xor\s+({_X86_REG})\s*,\s*({_X86_REG})\s*$", re.IGNORECASE)
_ARITH_REG_IMM_RE = re.compile(
    rf"^\s*(add|sub|or|and|xor)\s+({_X86_REG})\s*,\s*({_IMM})\s*$", re.IGNORECASE
)
# `lea eax, [rcx - 15]` is how a compiler folds "this character minus that one"
# into a single instruction; it is the workhorse of arithmetic string building.
_LEA_RE = re.compile(
    rf"^\s*lea\s+({_X86_REG})\s*,\s*\[\s*({_X86_REG})\s*(?:([+-])\s*({_IMM})\s*)?\]\s*$",
    re.IGNORECASE,
)
# `lea eax, [4202496]`: an absolute address.
_X86_LEA_ABSOLUTE_RE = re.compile(
    rf"^\s*lea\s+({_X86_REG})\s*,\s*(?:dword\s+ptr\s+)?\[\s*({_IMM})\s*\]\s*$", re.IGNORECASE
)
# A store into a frame slot, with the value either an immediate or a register.
_STORE_RE = re.compile(
    rf"^\s*mov\s+(?:(byte|word|dword|qword)\s+ptr\s+)?"
    rf"\[\s*({_X86_REG})\s*([+-])\s*({_IMM})\s*\]\s*,\s*({_IMM}|{_X86_REG})\s*$",
    re.IGNORECASE,
)
# Any other instruction writing a register invalidates what is known about it.
_DEST_REG_RE = re.compile(
    rf"^\s*(?:{'mov|movabs|movzx|movsx|movsxd|lea|add|sub|or|and|xor|imul|mul|shl|shr|sar|rol|ror|not|neg|inc|dec|pop|cmov[a-z]+|set[a-z]+|bswap|div|idiv'})"
    rf"\s+({_X86_REG})\s*(?:,|$)",
    re.IGNORECASE,
)

# Registers a call clobbers under the Microsoft x64 and SysV ABIs combined
# (from the ABI table). After a call, anything volatile in either convention
# has to be unknown; the call-site path itself picks the binary's exact
# convention through model_for_target.
_X86_CALL_CLOBBERED = tuple(
    sorted(name for name in x86_64_union_caller_saved() if not name.startswith("xmm"))
)

# Registers that address the stack frame. A store through one of these is a
# frame slot; a store through any other register goes to a heap or parameter
# object this pass cannot locate, so it is ignored rather than guessed at.
_X86_FRAME_REGISTERS: frozenset[str] = frozenset({"rbp", "rsp"})


def _addend(op: str, value):
    """The value a register adds to an immediate, None when the result is no sum.

    ``or`` and ``xor`` with zero are sums. They are how code loads a number
    into a register that it has just cleared.
    """
    if op.lower() == "add" or (op.lower() in ("or", "xor") and value == 0):
        return value
    return None


class _X86Model(ArchModel):
    """What the two x86 models do alike with a number that a relocation wrote."""

    address_mask = 0xFFFFFFFFFFFFFFFF

    def apply_absolute_lea(self, state: FrameState, text: str) -> bool:
        """`lea dest, [address]`, when the number is known to be an address."""
        match = _X86_LEA_ABSOLUTE_RE.match(text)
        number = _parse_immediate(match.group(2)) if match else None
        if not match or number not in state.addresses:
            return False
        self.write_sum(state, match.group(1), 0, number)
        return True

    def write_sum(self, state: FrameState, dest: str, value, number: int) -> None:
        """Write a known value plus a relocated number, or that it is unknown."""
        total = None if value is None else state.plus_address(value, number)
        if total is None:
            state.invalidate(dest)
        else:
            state.write_operand(dest, (total[0], total[1] & self.address_mask))


class X86_64Model(_X86Model):
    """The x86-64 register model and instruction semantics."""

    frame_bases = _X86_FRAME_REGISTERS
    call_clobbered = _X86_CALL_CLOBBERED
    instruction_stride = None  # x86 instruction lengths vary

    def register(self, name: str) -> tuple[str, int] | None:
        return _X86_REGISTER_INFO.get(name.strip().lower())

    def call_kind(self, mnemonic: str) -> str | None:
        lowered = mnemonic.strip().lower()
        if lowered.startswith("call"):
            return "call"
        if lowered in ("jmp", "jmpq"):
            return "tail"
        return None

    def write_operand(self, state: FrameState, name: str, value) -> None:
        info = self.register(name)
        if not info:
            return
        family, width = info
        # A materialised pointer passes through untouched at full width:
        # masking it would destroy the address it names (the tuple itself is
        # what the frame store guard and the call-site snapshot read). A
        # narrower write keeps only the low bytes, which are not the address,
        # so the register goes unknown instead of naming a pointer the
        # hardware never formed.
        if isinstance(value, tuple):
            if width < 8 and not (width == 4 and value[0].startswith("ptr32")):
                state.registers.pop(family, None)
            else:
                state.registers[family] = value
            return
        # Writing a sub-register leaves the upper bytes of the family intact,
        # except for the 32-bit forms, which zero-extend on x86-64.
        if width == 8 or width == 4:
            state.registers[family] = value & ((1 << (width * 8)) - 1)
            return
        previous = state.registers.get(family)
        if previous is None or not isinstance(previous, int):
            return
        mask = (1 << (width * 8)) - 1
        state.registers[family] = (previous & ~mask) | (value & mask)

    def write_family(self, state: FrameState, family: str, value, width: int) -> None:
        state.registers[family] = value & ((1 << (width * 8)) - 1)

    def step(
        self,
        state: FrameState,
        text: str,
        leaves_function: bool = True,
        address_span: tuple[int, int] | None = None,
    ) -> None:
        if self.apply_branch(state, text, leaves_function):
            return

        if store := _STORE_RE.match(text):
            self._apply_store(state, *store.groups())
            return

        if match := _MOV_REG_IMM_RE.match(text):
            token = _parse_immediate(match.group(2))
            value = None if token is None else state.immediate(token)
            if value is None:
                state.invalidate(match.group(1))
            else:
                state.write_operand(match.group(1), value)
            return

        if (match := _XOR_SELF_RE.match(text)) and match.group(1).lower() == match.group(
            2
        ).lower():
            state.write_operand(match.group(1), 0)
            return
        # A non-self xor falls through to the invalidating handler below.
        if match := _MOV_REG_REG_RE.match(text):
            source = state.get_register(match.group(2))
            if source is None:
                state.invalidate(match.group(1))
            else:
                # mov copies a pointer as a pointer, but a widening move
                # (movzx/movsx/movsxd) reads narrow bits of it — that is
                # not the pointer, so the destination goes unknown.
                if not isinstance(source[0], int) and match.group(0).strip().lower().startswith(
                    ("movzx", "movsx", "movsxd")
                ):
                    state.invalidate(match.group(1))
                    return
                state.write_operand(match.group(1), source[0])
            return

        if match := _LEA_RE.match(text):
            self._apply_lea(state, match, address_span)
            return

        if self.apply_absolute_lea(state, text):
            return

        if match := _ARITH_REG_IMM_RE.match(text):
            self._apply_arith(state, match)
            return

        # Anything else that writes a register makes its value unknown. Being
        # conservative here is what stops a stale value from being decoded as a
        # character it never was.
        if match := _DEST_REG_RE.match(text):
            state.invalidate(match.group(1))

    def _apply_store(
        self,
        state: FrameState,
        size_hint: str | None,
        base_reg: str,
        sign: str,
        offset_token: str,
        value_token: str,
    ) -> None:
        """Apply one `mov [frame +/- offset], value` to the frame state."""
        base_info = self.register(base_reg)
        if not base_info or base_info[0] not in self.frame_bases:
            return
        offset = _parse_immediate(offset_token)
        if offset is None:
            return
        if sign == "-":
            offset = -offset

        immediate = _parse_immediate(value_token)
        if immediate is not None and not self.register(value_token):
            width = _X86_SIZE_HINTS.get((size_hint or "").lower())
            if width is None:
                # Without a size hint the store width is unknowable, and guessing it
                # would shift every following byte of the reconstruction.
                return
            if immediate in state.addresses:
                state.drop(base_info[0], offset, width)
                return
            state.store(base_info[0], offset, immediate & ((1 << (width * 8)) - 1), width)
            return

        source = state.get_register(value_token)
        if source is None or not isinstance(source[0], int):
            # The slot is written with something unknown (or a symbolic or
            # materialised pointer), so any earlier bytes there must be
            # dropped rather than read as part of a string.
            width = _X86_SIZE_HINTS.get((size_hint or "").lower()) or 1
            state.drop(base_info[0], offset, width)
            return
        value, width = source
        # An explicit size hint overrides the register width, which matters for the
        # `mov byte ptr [rbp-8], al` form.
        width = _X86_SIZE_HINTS.get((size_hint or "").lower(), width)
        state.store(base_info[0], offset, value, width)

    def _apply_lea(
        self, state: FrameState, match: re.Match, address_span: tuple[int, int] | None = None
    ) -> None:
        """Apply `lea dest, [src +/- imm]`, the folded arithmetic form."""
        dest, source_reg, sign, offset_token = match.groups()
        source_info = self.register(source_reg)
        # `lea rcx, [rbp - 32]` takes the address of the frame slot rather than
        # computing a character, so the destination holds a pointer, not a value.
        if source_info and source_info[0] in self.frame_bases:
            state.invalidate(dest)
            return
        if source_reg.lower() == "rip":
            # `lea rax, [rip + N]` is how position-independent code
            # materialises the address of a static object: rip reads as the
            # address of the *next* instruction, so the target is known the
            # moment this instruction's own extent is. The target is tracked
            # as a materialised ("ptr", address) pointer — the same encoding
            # ARM64's completed adrp pairs use — so a store through it is
            # not a frame slot and the call-site snapshot reads the address
            # it names. Without the address the destination stays unknown —
            # never a guessed address.
            delta = _parse_immediate(offset_token) if offset_token else 0
            if address_span is None or delta is None:
                state.invalidate(dest)
                return
            if sign == "-":
                delta = -delta
            if not state.computed_kind:
                state.invalidate(dest)
                return
            address = (address_span[1] + delta) & 0xFFFFFFFFFFFFFFFF
            state.write_operand(dest, (state.computed_kind, address))
            return
        source = state.get_register(source_reg)
        if source is None:
            state.invalidate(dest)
            return
        delta = _parse_immediate(offset_token) if offset_token else 0
        if delta is None:
            state.invalidate(dest)
            return
        if delta in state.addresses:
            self.write_sum(state, dest, source[0] if sign != "-" else None, delta)
            return
        if sign == "-":
            delta = -delta
        if isinstance(source[0], tuple):
            # Folding arithmetic on a symbolic or materialised pointer moves
            # the pointer; it never becomes an integer.
            base_kind, base_offset = source[0]
            state.write_operand(dest, (base_kind, base_offset + delta))
            return
        state.write_operand(dest, (source[0] + delta) & 0xFFFFFFFFFFFFFFFF)

    def _apply_arith(self, state: FrameState, match: re.Match) -> None:
        """Apply an `add`/`sub`/`or`/`and`/`xor` of an immediate into a register."""
        op, register, immediate_token = match.groups()
        current = state.get_register(register)
        immediate = _parse_immediate(immediate_token)
        if current is None or immediate is None:
            state.invalidate(register)
            return
        value, _ = current
        if immediate in state.addresses:
            self.write_sum(state, register, _addend(op, value), immediate)
            return
        if isinstance(value, tuple):
            # Arithmetic on a materialised pointer: add/sub complete or move
            # it (the same semantics ARM64's adrp completions use); a bitwise
            # op destroys the address, so the register goes unknown.
            base_kind, base_offset = value
            if op.lower() == "add":
                state.write_operand(register, (base_kind, base_offset + immediate))
            elif op.lower() == "sub":
                state.write_operand(register, (base_kind, base_offset - immediate))
            else:
                state.invalidate(register)
            return
        if op.lower() == "add":
            result = value + immediate
        elif op.lower() == "sub":
            result = value - immediate
        elif op.lower() == "or":
            result = value | immediate
        elif op.lower() == "and":
            result = value & immediate
        else:
            result = value ^ immediate
        state.write_operand(register, result & 0xFFFFFFFFFFFFFFFF)


# -- i386 ---------------------------------------------------------------------

# The 32-bit x86 register set: the first eight families of the x86-64 table
# (no r8-r15), keyed under each family's 32-bit name so the frame bases are
# ``esp``/``ebp``. Sub-register writes merge into the family's low bytes; on
# i386 no write zero-extends above 32 bits.
_I386_REGISTER_INFO: dict[str, tuple[str, int]] = {}
for _family, _members in _REGISTER_FAMILIES:
    _dword_name = next(name for name, width in _members if width == 4)
    for _name, _width in _members:
        _I386_REGISTER_INFO[_name] = (_dword_name, _width)

# cdecl: the caller saves eax/ecx/edx (and every xmm register); ebx, esi,
# edi, ebp and esp survive calls. The set comes from the ABI table, which
# states it identically for every i386 convention blint models.
_I386_CALL_CLOBBERED = tuple(sorted(I386_CDECL.caller_saved))

# The opaque base a stack realignment (`and esp, imm`) rebases the frame to:
# far below any entry-relative key a real frame or argument area uses, so
# the realigned namespace can never alias the entry-relative one.
_I386_ALIGNED_FRAME_BASE = -(1 << 24)

# The opaque base the PE model rebases the stack pointer to after a call.
# Windows i386 callees decide themselves whether they pop their arguments
# (__stdcall, __fastcall) or leave that to the caller (__cdecl). Where the
# Windows API table states what an import pops, sp moves by that count;
# otherwise sp after the call is only known relative to a fresh base. It sits
# far from the entry-relative and realigned namespaces so no key can alias
# either.
_I386_CALL_REBASE = -(1 << 26)
_I386_REBASE_SPAN = 1 << 20

_I386_FRAME_REGISTERS: frozenset[str] = frozenset({"esp", "ebp"})

# A first operand in memory: `op [size ptr] [segment:][base +/- K ...]`.
# Instructions of this shape write that memory unless they only read it.
_I386_MEMORY_DESTINATION_RE = re.compile(
    r"^\s*(?P<op>[a-z][a-z0-9]*)\s+(?:(?P<size>byte|word|dword|qword|tbyte|xmmword|ymmword|zmmword)\s+ptr\s+)?"
    r"(?:[a-z]s:)?\[(?P<mem>[^\]]*)\]",
    re.IGNORECASE,
)
_I386_MEMORY_DESTINATION_SIZES = {
    "byte": 1,
    "word": 2,
    "dword": 4,
    "qword": 8,
    "tbyte": 10,
    "xmmword": 16,
    "ymmword": 32,
    "zmmword": 64,
}
# First-operand-in-memory instructions that only read it.
_I386_MEMORY_READERS = frozenset(
    {"cmp", "test", "bt", "fld", "fild", "fbld", "fcom", "fcomp", "ficom", "ficomp", "fldcw",
     "fldenv", "frstor", "fxrstor", "ldmxcsr", "nop", "clflush", "clflushopt", "prefetch",
     "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta", "prefetchw", "cmpsb", "cmpsw",
     "cmpsd", "lodsb", "lodsw", "lodsd", "scasb", "scasw", "scasd", "ucomiss", "ucomisd",
     "comiss", "comisd", "ptest", "push", "call", "jmp"}
)
_I386_SECOND_REGISTER_RE = re.compile(rf"\]\s*,\s*({_X86_REG})\s*$", re.IGNORECASE)
_I386_MEMORY_OPERAND_PARTS_RE = re.compile(
    rf"^\s*(?P<base>{_X86_REG})\s*(?:(?P<sign>[+-])\s*(?P<off>{_IMM})\s*)?$", re.IGNORECASE
)

# The i386 store form: the displacement is optional (`mov [esp], esi`).
_I386_STORE_RE = re.compile(
    rf"^\s*mov\s+(?:(byte|word|dword)\s+ptr\s+)?"
    rf"\[\s*({_X86_REG})\s*(?:([+-])\s*({_IMM})\s*)?\]\s*,\s*({_IMM}|{_X86_REG})\s*$",
    re.IGNORECASE,
)
# A push whose source is memory (`push dword ptr [ebp + 12]`): the callee
# re-pushes an incoming argument at its own call.
_I386_PUSH_MEM_RE = re.compile(
    rf"^\s*push\s+(?:(byte|word|dword)\s+ptr\s+)?"
    rf"\[\s*({_X86_REG})\s*(?:([+-])\s*({_IMM})\s*)?\]\s*$",
    re.IGNORECASE,
)
_I386_PUSH_RE = re.compile(rf"^\s*push\s+({_X86_REG}|{_IMM})\s*$", re.IGNORECASE)
_I386_POP_RE = re.compile(rf"^\s*pop\s+({_X86_REG})\s*$", re.IGNORECASE)
# A frame load: `mov reg, [dword ptr] [base +/- imm]`. The base is a frame
# register or any register - resolved through its value when it holds a frame
# symbolic, which is how a callee reads its incoming stack arguments wherever
# its own bytes read them.
_I386_LOAD_RE = re.compile(
    rf"^\s*mov\s+({_X86_REG})\s*,\s*(?:(byte|word|dword)\s+ptr\s+)?"
    rf"\[\s*({_X86_REG})\s*(?:([+-])\s*({_IMM})\s*)?\]\s*$",
    re.IGNORECASE,
)
# SSE pair moves: an 8-byte load into / store out of one xmm register whose
# memory side is frame-relative. Registrar code stages {pointer, count} pairs
# with `movsd [esp+K], xmm0` after `movsd xmm0, [esp+K']`.
_I386_XMM_LOAD_RE = re.compile(
    rf"^\s*mov(?:sd|lps|lpd|ups|aps|q)\s+(xmm\d+)\s*,\s*(?:qword|xmmword|dword)\s+ptr\s+"
    rf"\[\s*({_X86_REG})\s*(?:([+-])\s*({_IMM})\s*)?\]\s*$",
    re.IGNORECASE,
)
_I386_XMM_STORE_RE = re.compile(
    rf"^\s*mov(?:sd|lps|lpd|ups|aps|q)\s+(?:qword|xmmword|dword)\s+ptr\s+"
    rf"\[\s*({_X86_REG})\s*(?:([+-])\s*({_IMM})\s*)?\]\s*,\s*(xmm\d+)\s*$",
    re.IGNORECASE,
)
# `call 0` - the inline pc thunk: a call whose printed operand is zero names
# the next instruction.
_I386_CALL_ZERO_RE = re.compile(r"^\s*call\s+0\s*$", re.IGNORECASE)
# `inc/dec esp` move the frame base by one.
_I386_ESP_UNARY_RE = re.compile(r"^\s*(?:inc|dec)\s+esp\s*$", re.IGNORECASE)


class I386Model(_X86Model):
    """The 32-bit x86 (i386) register model and instruction semantics.

    Text-based over nyxstone instruction text, like the other models. The
    frame is addressed through ``esp``/``ebp``, both keyed relative to the
    *entry* stack pointer through the running ``sp_adjustment`` - the same
    convention the ARM64 model uses for ``sp``. What the 32-bit ABI adds
    over the other models:

    - **Stack arguments.** cdecl passes arguments in memory at ``[esp]``
      upward at the call, written by ``push`` or by ``mov [esp+N]`` stores;
      both land in frame slots (``push`` also moves ``sp_adjustment`` down
      by 4), and a word load reads them back - directly or through a
      register holding a frame symbolic, which is how a callee reads its
      incoming arguments at the slot its own bytes name.
    - **Pointer words in slots.** A pushed or stored symbolic pointer
      (``lea eax, [esp + 0x18]; push eax``) keeps its identity in the slot
      (:meth:`FrameState.store_pointer_word`), so an outgoing-argument area
      can carry a stack-address marker into a callee's walk.
    - **The pc idiom.** ``call 0`` - a call whose printed operand is zero -
      is the i386 PIC prologue: it pushes the address of the *next*
      instruction, which the following ``pop`` takes into the GOT base
      register. The model executes exactly that (the pushed value is the
      instruction's own end address when the caller can place it), so
      ``add ebx, imm`` afterwards yields the GOT base and ebx-relative
      ``lea`` folds GOTOFF operands the way rip-relative ``lea`` folds on
      x86-64.
    - **Alignment rebases.** ``and esp, imm`` moves ``esp`` by an amount
      the bytes do not state, so the post-realignment frame is keyed in
      its own namespace - an opaque base far below any entry-relative
      key (a frame and an argument area are kilobytes at most). Slots
      stored before the realignment keep their entry-relative keys (the
      realignment moves esp *down*; nothing above it moved), and the
      incoming argument slots above the entry stay readable through the
      realignment, which is how a realigned callee still reads the pair
      a caller staged. Within each namespace the naming is exact, and
      the two can never alias.

    Loads through any other pointer (a materialised address, a heap
    pointer) invalidate the destination: their values live in sections
    this module knows nothing about. Sub-dword stores keep byte
    decomposition (string recovery); dword stores may carry pointer words.
    """

    address_mask = 0xFFFFFFFF
    frame_bases = _I386_FRAME_REGISTERS
    call_clobbered = _I386_CALL_CLOBBERED
    instruction_stride = None  # x86 instruction lengths vary
    reads_stack_arguments = True
    # True for PE images, where a callee may pop its own arguments: after a
    # call sp moves by the count ``FrameState.call_pop`` states, or is
    # rebased (see _I386_CALL_REBASE) when there is none.
    callee_may_pop = False

    def forget_call_staging(self, state: FrameState) -> None:
        popped, state.call_pop = state.call_pop, None
        if popped is not None and state.sp_adjustment is not None:
            # Read before the record of what was written is cleared.
            self._forget_passed_locals(state, state.sp_adjustment)
        super().forget_call_staging(state)
        if self.callee_may_pop and state.sp_adjustment is not None:
            if popped is not None:
                # The popped bytes were the callee's own.
                for offset in range(popped):
                    state.slots.pop(("esp", state.sp_adjustment + offset), None)
                state.sp_adjustment += popped
                return
            for key in [
                key
                for key in state.slots
                if key[0] == "esp" and abs(key[1] - _I386_CALL_REBASE) < _I386_REBASE_SPAN
            ]:
                del state.slots[key]
            state.sp_adjustment = _I386_CALL_REBASE

    @staticmethod
    def _forget_passed_locals(state: FrameState, sp: int) -> None:
        """Forget the locals whose address the call about to return received.

        The callee may have written through any frame address staged in its
        argument area. The object's size is unknown, so every slot from the
        address upward goes.
        """
        passed: dict[str, int] = {}
        for key in state.written:
            if key[0] == "esp" and key[1] >= sp:
                value = state.slots.get(key)
                if isinstance(value, tuple) and value[0] in ("esp", "ebp"):
                    passed[value[0]] = min(value[1], passed.get(value[0], value[1]))
        if not passed:
            return
        for key in [
            key
            for key in state.slots
            if key[0] in passed and 0 <= key[1] - passed[key[0]] < _I386_REBASE_SPAN
        ]:
            del state.slots[key]

    def _apply_memory_destination(self, state: FrameState, match: re.Match) -> bool:
        """Forget the frame bytes an unmodelled instruction writes.

        Returns True when the instruction's first operand is memory, so the
        caller does not read it as a register destination. A write the
        frame picture can place drops exactly those bytes; one through a
        frame register at an offset it cannot fold drops every frame byte;
        one through any other pointer is outside the frame and ignored.
        """
        op = match.group("op").lower()
        if op in _I386_MEMORY_READERS:
            return True
        parts = _I386_MEMORY_OPERAND_PARTS_RE.match(match.group("mem"))
        if parts is None:
            # An indexed or scaled address: the offset cannot be folded, so
            # a frame register anywhere in it forgets the frame.
            if any(
                self._resolve_frame_base(state, token) is not None
                for token in re.findall(r"[a-z][a-z0-9]*", match.group("mem").lower())
                if self.register(token)
            ):
                self._forget_frame(state)
            return True
        resolved = self._resolve_frame_base(state, parts.group("base"))
        if resolved is None:
            return True
        offset = _parse_immediate(parts.group("off")) if parts.group("off") else 0
        if offset is None:
            self._forget_frame(state)
            return True
        if parts.group("sign") == "-":
            offset = -offset
        width = _I386_MEMORY_DESTINATION_SIZES.get((match.group("size") or "").lower())
        if width is None or op.startswith(("rep", "stos", "movs")):
            self._forget_frame(state)
            return True
        state.drop(resolved[0], resolved[1] + offset, width)
        return True

    @staticmethod
    def _forget_frame(state: FrameState) -> None:
        state.slots.clear()
        state.written.clear()

    def stack_argument_written(self, state: FrameState, offset: int) -> bool:
        # The outgoing argument area is the four bytes at esp+off at the
        # call, keyed entry-relative through the running sp adjustment.
        if state.sp_adjustment is None:
            return False
        return all(
            ("esp", state.sp_adjustment + offset + index) in state.written
            for index in range(4)
        )

    def stack_argument_at(self, state: FrameState, offset: int):
        if state.sp_adjustment is None:
            return None
        return state.load_word("esp", state.sp_adjustment + offset)

    def register(self, name: str) -> tuple[str, int] | None:
        return _I386_REGISTER_INFO.get(name.strip().lower())

    def call_kind(self, mnemonic: str) -> str | None:
        lowered = mnemonic.strip().lower()
        if lowered.startswith("call"):
            return "call"
        if lowered in ("jmp", "jmpq", "jmpl"):
            return "tail"
        return None

    def is_zero_register(self, family: str) -> bool:
        return False

    def write_operand(self, state: FrameState, name: str, value) -> None:
        info = self.register(name)
        if not info:
            return
        family, width = info
        if isinstance(value, tuple):
            # A symbolic pointer needs all 32 bits; a narrower write keeps
            # bytes that are not the pointer, so the register goes unknown.
            if width < 4:
                state.registers.pop(family, None)
            else:
                state.registers[family] = value
            return
        if width == 4:
            state.registers[family] = value & 0xFFFFFFFF
            return
        previous = state.registers.get(family)
        if not isinstance(previous, int):
            return
        mask = (1 << (width * 8)) - 1
        state.registers[family] = (previous & ~mask & 0xFFFFFFFF) | (value & mask)

    def write_family(self, state: FrameState, family: str, value, width: int) -> None:
        state.registers[family] = value if isinstance(value, tuple) else value & 0xFFFFFFFF

    def clobber_call_registers(self, state: FrameState) -> None:
        super().clobber_call_registers(state)
        # Every xmm register is caller-saved under every i386 ABI that uses
        # them, so a staged pair does not survive a call.
        state.xmm_pairs.clear()

    def step(
        self,
        state: FrameState,
        text: str,
        leaves_function: bool = True,
        address_span: tuple[int, int] | None = None,
    ) -> None:
        # `call 0` is the inline pc thunk (call to the next instruction): it
        # clobbers like any call and pushes the return address - the value
        # the following `pop` takes into the GOT base register. apply_branch
        # would clobber without the push, so this comes first.
        if (match := _I386_CALL_ZERO_RE.match(text)) and address_span is not None:
            self.clobber_call_registers(state)
            if state.sp_adjustment is not None:
                state.sp_adjustment -= 4
                address = address_span[1] & 0xFFFFFFFF
                if state.computed_kind == _POINTER:
                    state.store("esp", state.sp_adjustment, address, 4)
                else:
                    state.store_pointer_word(
                        "esp", state.sp_adjustment, (state.computed_kind, address)
                    )
            return
        if self.apply_branch(state, text, leaves_function):
            return
        mnemonic = text.split(None, 1)[0].lower() if text else ""
        if mnemonic == "leave":
            # mov esp, ebp; pop ebp - esp moves to a register this pass may
            # not relate to the entry sp.
            state.sp_adjustment = None
            state.invalidate("ebp")
            return
        if match := _I386_PUSH_MEM_RE.match(text):
            self._apply_push_memory(state, *match.groups())
            return
        if match := _I386_PUSH_RE.match(text):
            self._apply_push(state, match.group(1))
            return
        if match := _I386_POP_RE.match(text):
            self._apply_pop(state, match.group(1))
            return
        if match := _I386_LOAD_RE.match(text):
            self._apply_load(state, *match.groups())
            return
        if match := _I386_XMM_LOAD_RE.match(text):
            self._apply_xmm_load(state, match)
            return
        if match := _I386_XMM_STORE_RE.match(text):
            self._apply_xmm_store(state, match)
            return
        if match := _I386_STORE_RE.match(text):
            self._apply_store(
                state,
                match.group(1),
                match.group(2),
                match.group(3) or "+",
                match.group(4) or "0",
                match.group(5),
            )
            return
        if match := _MOV_REG_IMM_RE.match(text):
            token = _parse_immediate(match.group(2))
            value = None if token is None else state.immediate(token)
            if value is None:
                state.invalidate(match.group(1))
            else:
                state.write_operand(match.group(1), value)
            return
        if (match := _XOR_SELF_RE.match(text)) and match.group(1).lower() == match.group(
            2
        ).lower():
            state.write_operand(match.group(1), 0)
            return
        if match := _MOV_REG_REG_RE.match(text):
            self._apply_mov_reg_reg(state, match)
            return
        if match := _LEA_RE.match(text):
            self._apply_lea(state, match)
            return
        if self.apply_absolute_lea(state, text):
            return
        if match := _ARITH_REG_IMM_RE.match(text):
            self._apply_arith(state, match)
            return
        if match := _I386_ESP_UNARY_RE.match(text):
            if state.sp_adjustment is not None:
                state.sp_adjustment += 1 if mnemonic == "inc" else -1
            return
        if match := _I386_MEMORY_DESTINATION_RE.match(text):
            if self._apply_memory_destination(state, match):
                if mnemonic in ("xchg", "xadd", "cmpxchg") and (
                    reg := _I386_SECOND_REGISTER_RE.search(text)
                ):
                    state.invalidate(reg.group(1))
                return
        # Anything else that writes a register makes its value unknown, and
        # a write to esp this model does not fold leaves sp unknown.
        if match := _DEST_REG_RE.match(text):
            info = self.register(match.group(1))
            if info and info[0] == "esp":
                state.sp_adjustment = None
            state.invalidate(match.group(1))

    # -- frame resolution ---------------------------------------------------

    def _resolve_frame_base(self, state: FrameState, base_reg: str) -> tuple[str, int] | None:
        """Resolve a memory operand's base to a (frame base, offset) pair.

        ``esp``/``ebp`` resolve as themselves (esp with the running
        adjustment); a register holding a frame symbolic - including ebp
        after ``mov ebp, esp`` - resolves to the slot it names. Anything
        else returns None: the access is through a pointer this pass cannot
        locate.
        """
        info = self.register(base_reg)
        if not info:
            return None
        family = info[0]
        if family == "esp":
            return None if state.sp_adjustment is None else ("esp", state.sp_adjustment)
        value = state.registers.get(family)
        if isinstance(value, tuple) and value[0] in ("esp", "ebp"):
            return value
        if family == "ebp":
            return ("ebp", 0)
        return None

    def _apply_push(self, state: FrameState, token: str) -> None:
        if state.sp_adjustment is None:
            return
        state.sp_adjustment -= 4
        info = self.register(token)
        if info:
            value = state.registers.get(info[0])
            if isinstance(value, tuple):
                state.store_pointer_word("esp", state.sp_adjustment, value)
            elif isinstance(value, int):
                state.store("esp", state.sp_adjustment, value, 4)
            else:
                state.drop("esp", state.sp_adjustment, 4)
            return
        immediate = _parse_immediate(token)
        if immediate in state.addresses:
            self.store_relocated(state, "esp", state.sp_adjustment, immediate)
        elif immediate is not None:
            state.store("esp", state.sp_adjustment, immediate, 4)
        else:
            state.drop("esp", state.sp_adjustment, 4)

    def _apply_push_memory(
        self,
        state: FrameState,
        size_hint: str | None,
        base_reg: str,
        sign: str | None,
        offset_token: str | None,
    ) -> None:
        """`push [base +/- K]`: the word a frame slot holds is pushed
        (pointer words keep their identity), and an unresolvable source
        still moves the stack."""
        resolved = self._resolve_frame_base(state, base_reg)
        offset = _parse_immediate(offset_token) if offset_token else 0
        if offset is not None and sign == "-":
            offset = -offset
        value = (
            state.load_word(resolved[0], resolved[1] + offset)
            if resolved is not None and offset is not None
            else None
        )
        if state.sp_adjustment is None:
            return
        state.sp_adjustment -= 4
        if isinstance(value, tuple):
            state.store_pointer_word("esp", state.sp_adjustment, value)
        elif isinstance(value, int):
            state.store("esp", state.sp_adjustment, value, 4)
        else:
            state.drop("esp", state.sp_adjustment, 4)

    def _apply_pop(self, state: FrameState, name: str) -> None:
        if state.sp_adjustment is None:
            state.invalidate(name)
            return
        value = state.load_word("esp", state.sp_adjustment)
        state.drop("esp", state.sp_adjustment, 4)
        state.sp_adjustment += 4
        if isinstance(value, (int, tuple)):
            state.write_operand(name, value)
        else:
            state.invalidate(name)

    def _apply_load(
        self,
        state: FrameState,
        dest: str,
        size_hint: str | None,
        base_reg: str,
        sign: str | None,
        offset_token: str | None,
    ) -> None:
        resolved = self._resolve_frame_base(state, base_reg)
        if resolved is None:
            state.invalidate(dest)
            return
        offset = _parse_immediate(offset_token) if offset_token else 0
        if offset is None:
            state.invalidate(dest)
            return
        if sign == "-":
            offset = -offset
        key = (resolved[0], resolved[1] + offset)
        width = _X86_SIZE_HINTS.get((size_hint or "dword").lower(), 4)
        if width == 4:
            value = state.load_word(*key)
            if isinstance(value, (int, tuple)):
                state.write_operand(dest, value)
            else:
                state.invalidate(dest)
            return
        # A sub-dword read of known bytes; a pointer word's low bytes are not
        # the pointer, so they stay unknown.
        byte = state.slots.get(key)
        if isinstance(byte, int):
            state.write_operand(dest, byte)
        else:
            state.invalidate(dest)

    def _apply_store(
        self,
        state: FrameState,
        size_hint: str | None,
        base_reg: str,
        sign: str,
        offset_token: str,
        value_token: str,
    ) -> None:
        resolved = self._resolve_frame_base(state, base_reg)
        if resolved is None:
            return
        offset = _parse_immediate(offset_token)
        if offset is None:
            return
        if sign == "-":
            offset = -offset
        offset += resolved[1]
        hint = _X86_SIZE_HINTS.get((size_hint or "").lower())
        source_info = self.register(value_token)
        if source_info:
            width = hint or source_info[1]
            value = state.registers.get(source_info[0])
            if width == 4:
                if isinstance(value, tuple):
                    state.store_pointer_word(resolved[0], offset, value)
                elif isinstance(value, int):
                    state.store(resolved[0], offset, value, 4)
                else:
                    state.drop(resolved[0], offset, 4)
            elif isinstance(value, int):
                state.store(resolved[0], offset, value, width)
            else:
                state.drop(resolved[0], offset, width)
            return
        immediate = _parse_immediate(value_token)
        if immediate is None:
            return
        # An i386 immediate store is a dword unless its size hint says
        # otherwise (the byte form prints `byte ptr`).
        width = hint or 4
        if width == 4 and immediate in state.addresses:
            self.store_relocated(state, resolved[0], offset, immediate)
        elif width == 4:
            state.store(resolved[0], offset, immediate, 4)
        else:
            state.store(resolved[0], offset, immediate, width)

    def _apply_xmm_load(self, state: FrameState, match: re.Match) -> None:
        xmm, base_reg, sign, offset_token = match.groups()
        resolved = self._resolve_frame_base(state, base_reg)
        if resolved is None or (offset := self._offset(sign, offset_token)) is None:
            state.xmm_pairs.pop(xmm.lower(), None)
            return
        state.xmm_pairs[xmm.lower()] = (resolved[0], resolved[1] + offset)

    def _apply_xmm_store(self, state: FrameState, match: re.Match) -> None:
        base_reg, sign, offset_token, xmm = match.groups()
        resolved = self._resolve_frame_base(state, base_reg)
        if resolved is None or (offset := self._offset(sign, offset_token)) is None:
            return
        dst = (resolved[0], resolved[1] + offset)
        source_pair = state.xmm_pairs.get(xmm.lower())
        if source_pair is None:
            state.drop(dst[0], dst[1], 8)
            return
        state.copy_word(dst, source_pair)
        state.copy_word((dst[0], dst[1] + 4), (source_pair[0], source_pair[1] + 4))

    @staticmethod
    def _offset(sign: str | None, token: str | None) -> int | None:
        offset = _parse_immediate(token) if token else 0
        if offset is None:
            return None
        return -offset if sign == "-" else offset

    def _apply_mov_reg_reg(self, state: FrameState, match: re.Match) -> None:
        dest, source = match.group(1), match.group(2)
        dest_info = self.register(dest)
        source_info = self.register(source)
        # `mov esp, ebp` restores the frame base; trackable when ebp holds an
        # esp symbolic, unknowable otherwise.
        if dest_info and dest_info[0] == "esp":
            value = state.registers.get("ebp") if source_info and source_info[0] == "ebp" else None
            if isinstance(value, tuple) and value[0] == "esp":
                state.sp_adjustment = value[1]
            else:
                state.sp_adjustment = None
            return
        if source_info and source_info[0] == "esp":
            if state.sp_adjustment is None:
                state.invalidate(dest)
            else:
                state.write_operand(dest, ("esp", state.sp_adjustment))
            return
        value = state.get_register(source)
        if value is None:
            state.invalidate(dest)
            return
        if not isinstance(value[0], int) and match.group(0).strip().lower().startswith(
            ("movzx", "movsx", "movsxd")
        ):
            state.invalidate(dest)
            return
        state.write_operand(dest, value[0])

    def _apply_lea(self, state: FrameState, match: re.Match) -> None:
        """`lea dest, [src +/- imm]`, including a frame-base source, which
        names a slot rather than computing a character."""
        dest, source_reg, sign, offset_token = match.groups()
        resolved = self._resolve_frame_base(state, source_reg)
        if resolved is not None:
            offset = _parse_immediate(offset_token) if offset_token else 0
            if offset is None:
                state.invalidate(dest)
                return
            if sign == "-":
                offset = -offset
            state.write_operand(dest, (resolved[0], resolved[1] + offset))
            return
        source = state.get_register(source_reg)
        if source is None:
            state.invalidate(dest)
            return
        delta = _parse_immediate(offset_token) if offset_token else 0
        if delta is None:
            state.invalidate(dest)
            return
        if delta in state.addresses:
            self.write_sum(state, dest, source[0] if sign != "-" else None, delta)
            return
        if sign == "-":
            delta = -delta
        if isinstance(source[0], tuple):
            base_kind, base_offset = source[0]
            state.write_operand(dest, (base_kind, base_offset + delta))
            return
        state.write_operand(dest, (source[0] + delta) & 0xFFFFFFFF)

    def _apply_arith(self, state: FrameState, match: re.Match) -> None:
        """`add/sub/or/and/xor reg, imm`, with the frame-base and GOT-base
        cases cdecl registrars rely on."""
        op, register, immediate_token = match.groups()
        immediate = _parse_immediate(immediate_token)
        info = self.register(register)
        if not info:
            return
        if info[0] == "esp":
            if state.sp_adjustment is None or immediate is None:
                return
            if op.lower() == "sub":
                state.sp_adjustment -= immediate
            elif op.lower() == "add":
                state.sp_adjustment += immediate
            elif op.lower() == "and":
                # A realignment: the bytes do not state the delta, so the
                # post-realignment frame is keyed from an opaque base no
                # entry-relative key can reach. Nothing above the entry
                # moved, so earlier slots and the incoming arguments keep
                # their entry-relative keys.
                state.sp_adjustment = _I386_ALIGNED_FRAME_BASE
            return
        current = state.get_register(register)
        if current is None or immediate is None:
            state.invalidate(register)
            return
        value = current[0]
        if immediate in state.addresses:
            self.write_sum(state, register, _addend(op, value), immediate)
            return
        if isinstance(value, tuple):
            base_kind, base_offset = value
            if op.lower() == "add":
                state.write_operand(register, (base_kind, base_offset + immediate))
            elif op.lower() == "sub":
                state.write_operand(register, (base_kind, base_offset - immediate))
            else:
                state.invalidate(register)
            return
        if op.lower() == "add":
            result = value + immediate
        elif op.lower() == "sub":
            result = value - immediate
        elif op.lower() == "or":
            result = value | immediate
        elif op.lower() == "and":
            result = value & immediate
        else:
            result = value ^ immediate
        state.write_operand(register, result & 0xFFFFFFFF)

    @staticmethod
    def store_relocated(state: FrameState, base: str, offset: int, number: int) -> None:
        """Store a dword that a relocation wrote: a pointer, or an unknown value."""
        value = state.immediate(number)
        if isinstance(value, tuple):
            state.store_pointer_word(base, offset, value)
        else:
            state.drop(base, offset, 4)


# -- ARM64 --------------------------------------------------------------------

# Frame bases whose stores land in a recoverable frame slot. x29 is the frame
# pointer (`fp` in some listings); everything else is a pointer this pass
# cannot locate. Registers derived from these bases (``add x8, sp, #8``)
# inherit the base symbolically.
ARM64_FRAME_BASES = frozenset({"sp", "x29", "fp"})

# Caller-saved registers under the AAPCS64 ABI, from the ABI table. After a
# call their values are unknown, x30 (lr) included since the call writes it;
# x19-x28 (callee-saved), x29 (fp) and sp survive.
ARM64_CALL_CLOBBERED = tuple(sorted(AAPCS64.caller_saved))

_ARM64_REG = r"[wx]\d+|xzr|wzr|sp|fp|lr"

_ARM64_MOV_IMM_RE = re.compile(rf"^\s*mov\s+({_ARM64_REG})\s*,\s*({_IMM})\s*$", re.IGNORECASE)
_ARM64_MOVZ_RE = re.compile(
    rf"^\s*movz\s+({_ARM64_REG})\s*,\s*({_IMM})(?:\s*,\s*(?:lsl|LSL)\s*#?(\d+))?\s*$",
    re.IGNORECASE,
)
_ARM64_MOVK_RE = re.compile(
    rf"^\s*movk\s+({_ARM64_REG})\s*,\s*({_IMM})(?:\s*,\s*(?:lsl|LSL)\s*#?(\d+))?\s*$",
    re.IGNORECASE,
)
_ARM64_MOV_REG_RE = re.compile(
    rf"^\s*mov\s+({_ARM64_REG})\s*,\s*({_ARM64_REG})\s*$", re.IGNORECASE
)
_ARM64_ARITH_IMM_RE = re.compile(
    rf"^\s*(add|sub)\s+({_ARM64_REG})\s*,\s*({_ARM64_REG})\s*,\s*({_IMM})\s*$",
    re.IGNORECASE,
)
_ARM64_STR_RE = re.compile(
    rf"^\s*(stur[bh]?|str[bh]?|stp)\s+({_ARM64_REG})(?:\s*,\s*({_ARM64_REG}))?\s*,\s*"
    rf"\[\s*({_ARM64_REG})\s*(?:,\s*({_IMM})\s*)?\](!?)\s*(?:,\s*({_IMM}))?\s*$",
    re.IGNORECASE,
)
# adrp renders as `adrp x0, #<delta>`: the delta is the page displacement
# from the instruction's own page (`pc & ~0xFFF`), so the computed page is
# `(pc & ~0xFFF) + delta`. Negative when the target lies below the page.
_ARM64_ADRP_RE = re.compile(rf"^\s*adrp\s+({_ARM64_REG})\s*,\s*({_IMM})\s*$", re.IGNORECASE)

# Any other instruction whose first operand is a register kills the known
# value it held. Keeping this strict is what prevents stale values from being
# decoded as characters they never were.
_ARM64_DEST_REG_RE = re.compile(rf"^\s*[a-z][a-z0-9.]*\s+({_ARM64_REG})\s*(?:,|$)", re.IGNORECASE)

_ARM64_STORE_WIDTHS = {
    "strb": 1,
    "sturb": 1,
    "strh": 2,
    "sturh": 2,
    "str": None,
    "stur": None,  # width comes from the register
    "stp": None,
}


def _arm64_register_family(name: str) -> tuple[str, int] | None:
    """Map an ARM64 register name to its (family, width); None for untracked regs."""
    name = name.strip().lower()
    if name in ("xzr", "wzr"):
        return ("xzr", 8 if name == "xzr" else 4)
    if name == "sp":
        return ("sp", 8)
    if name in ("fp", "lr"):
        return ("x29" if name == "fp" else "x30", 8)
    if name.startswith("x") and name[1:].isdigit():
        return (name, 8)
    if name.startswith("w") and name[1:].isdigit():
        return (f"x{name[1:]}", 4)
    return None


class Arm64Model(ArchModel):
    """The AArch64 register model and instruction semantics."""

    frame_bases = ARM64_FRAME_BASES
    call_clobbered = ARM64_CALL_CLOBBERED
    instruction_stride = 4  # AArch64 instructions are one fixed word

    def register(self, name: str) -> tuple[str, int] | None:
        return _arm64_register_family(name)

    def call_kind(self, mnemonic: str) -> str | None:
        lowered = mnemonic.strip().lower()
        if lowered in ("bl", "blr", "blraa", "blrab"):
            return "call"
        if lowered in ("b", "br"):
            return "tail"
        return None

    def is_zero_register(self, family: str) -> bool:
        return family == "xzr"

    def write_operand(self, state: FrameState, name: str, value) -> None:
        info = self.register(name)
        if info:
            self.write_family(state, info[0], value, info[1])

    def write_family(self, state: FrameState, family: str, value, width: int) -> None:
        if width >= 8:
            state.registers[family] = value
            return
        # 32-bit writes zero-extend the upper half of the 64-bit register, so
        # they keep only the low half of a materialised address — which is not
        # that address. Drop it rather than report a pointer the hardware
        # never formed.
        if isinstance(value, tuple):
            if value[0].startswith((_POINTER, "page:")):
                state.registers.pop(family, None)
            else:
                state.registers[family] = value
            return
        state.registers[family] = value & 0xFFFFFFFF

    def resolve_base(self, state: FrameState, base_reg: str) -> tuple[str, int] | None:
        """Resolve a store's base operand to a (frame base, offset) pair.

        ``sp`` resolves with the running adjustment applied; ``x29``/``fp``
        resolve as themselves; a register holding a derived ``("sp", off)``
        tuple resolves to that slot. Anything else returns None — the store
        is through a pointer this pass cannot locate.
        """
        info = self.register(base_reg)
        if not info:
            return None
        family = info[0]
        if family == "sp":
            return None if state.sp_adjustment is None else ("sp", state.sp_adjustment)
        if family in ("x29", "fp"):
            return "x29", 0
        value = state.registers.get(family)
        if isinstance(value, tuple) and value[0] == "sp":
            return "sp", value[1]
        return None

    def step(
        self,
        state: FrameState,
        text: str,
        leaves_function: bool = True,
        address_span: tuple[int, int] | None = None,
    ) -> None:
        # bl/blr always call; b/br are tail calls exactly when they leave the
        # function (see apply_branch — the one place that line is drawn).
        if self.apply_branch(state, text, leaves_function):
            return
        lowered = text.split(None, 1)[0].lower() if text else ""
        if lowered.startswith("b.") or lowered in ("ret", "brk", "cbz", "cbnz", "tbz", "tbnz"):
            # Pure control flow writes nothing.
            return

        if match := _ARM64_STR_RE.match(text):
            self._apply_store(state, match)
            return

        if match := _ARM64_MOVZ_RE.match(text):
            value = _parse_immediate(match.group(2))
            shift = int(match.group(3) or 0)
            if value is None:
                state.invalidate(match.group(1))
            else:
                info = self.register(match.group(1))
                if info:
                    # movz defines the whole register regardless of the w/x form.
                    state.write_family(info[0], value << shift, 8)
            return

        if match := _ARM64_MOVK_RE.match(text):
            value = _parse_immediate(match.group(2))
            shift = int(match.group(3) or 0)
            info = self.register(match.group(1))
            if info is None or value is None:
                state.invalidate(match.group(1))
                return
            current = state.registers.get(info[0])
            if current is None or not isinstance(current, int):
                # movk on a symbolic pointer or an unknown value stays unknown.
                return
            lane = 0xFFFF << shift
            state.write_family(
                info[0], (current & ~lane & 0xFFFFFFFFFFFFFFFF) | ((value << shift) & lane), 8
            )
            return

        if match := _ARM64_MOV_IMM_RE.match(text):
            value = _parse_immediate(match.group(2))
            if value is None:
                state.invalidate(match.group(1))
            else:
                info = self.register(match.group(1))
                if info:
                    state.write_family(info[0], value, info[1])
            return

        if match := _ARM64_MOV_REG_RE.match(text):
            source = state.get_register(match.group(2))
            if source is None:
                state.invalidate(match.group(1))
            else:
                info = self.register(match.group(1))
                if info:
                    state.write_family(info[0], source[0], info[1])
            return

        if match := _ARM64_ARITH_IMM_RE.match(text):
            self._apply_arith(state, match)
            return

        # adrp computes a page address: `pc & ~0xFFF` plus the page
        # displacement the disassembler renders. When the instruction's own
        # address is known the page is computed and tracked as a *materialised
        # pointer* — a ("ptr", address) tuple, so a store through it is still
        # not a frame slot and an `add xN, xN, #imm` completes it into the
        # absolute address instead of manufacturing an integer. A
        # `ldr xN, [xM, #off]` off an adrp base is a load *through* the
        # pointer, not the pointer: it is not matched here and falls through
        # to the invalidating handler below, so a dereference is never
        # reported as the address. Without the instruction's address the
        # page cannot be computed and the register keeps the legacy
        # non-frame symbolic marker.
        if match := _ARM64_ADRP_RE.match(text):
            info = self.register(match.group(1))
            if info is None:
                return
            delta = _parse_immediate(match.group(2))
            if address_span is None or delta is None:
                state.write_family(info[0], ("adrp", 0), 8)
                return
            page = ((address_span[0] & ~0xFFF) + delta) & 0xFFFFFFFFFFFFFFFF
            kind = state.computed_kind
            if kind != _POINTER and not kind.startswith("page:"):
                # Without its relocation, a page of the layout means nothing.
                state.invalidate(match.group(1))
                return
            state.write_family(info[0], (kind, page), 8)
            return

        # Anything else writing its first-operand register invalidates it.
        if match := _ARM64_DEST_REG_RE.match(text):
            state.invalidate(match.group(1))

    def _apply_store(self, state: FrameState, match: re.Match) -> None:
        """Apply one str/stur/stp to the frame state."""
        opcode, reg_a, reg_b, base, offset_token, pre_index, post_token = match.groups()
        offset = _parse_immediate(offset_token) if offset_token else 0
        if offset is None:
            return

        resolved = self.resolve_base(state, base)
        if resolved is None:
            return
        frame_base, base_adjustment = resolved
        # Pre-index ([base, #imm]!) folds the offset into the base before the
        # store; post-index ([base], #imm) stores at the base and moves it after.
        effective_offset = offset + base_adjustment
        if pre_index and base.strip().lower() == "sp" and state.sp_adjustment is not None:
            state.sp_adjustment += offset
        if post_token and state.sp_adjustment is not None:
            state.sp_adjustment += _parse_immediate(post_token) or 0

        source_a = state.get_register(reg_a)
        if opcode.lower() == "stp":
            # Store pair: both registers land side by side.
            info_a = self.register(reg_a)
            width_a = (
                source_a[1]
                if source_a and isinstance(source_a[0], int)
                else (info_a or (None, 8))[1]
            ) or 8
            if source_a is not None and isinstance(source_a[0], int):
                state.store(frame_base, effective_offset, source_a[0], width_a)
            else:
                state.drop(frame_base, effective_offset, width_a)
            if reg_b:
                source_b = state.get_register(reg_b)
                width_b = (
                    source_b[1]
                    if source_b and isinstance(source_b[0], int)
                    else (self.register(reg_b) or (None, 8))[1]
                )
                if source_b is not None and isinstance(source_b[0], int):
                    state.store(frame_base, effective_offset + width_a, source_b[0], width_b)
                else:
                    state.drop(frame_base, effective_offset + width_a, width_b or 1)
            return
        width = _ARM64_STORE_WIDTHS.get(opcode.lower())
        if width is None:
            width = (
                source_a[1]
                if source_a and isinstance(source_a[0], int)
                else (self.register(reg_a) or (None, 8))[1]
            )
        if source_a is None or not isinstance(source_a[0], int):
            state.drop(frame_base, effective_offset, width)
            return
        state.store(frame_base, effective_offset, source_a[0], width)

    def _apply_arith(self, state: FrameState, match: re.Match) -> None:
        """Apply an add/sub of an immediate into a register.

        Arithmetic with ``sp`` as the source (``add x8, sp, #8``) derives a
        frame pointer: the destination names a slot relative to the initial
        stack pointer. Arithmetic on a derived frame pointer
        (``add x8, x8, #4``) moves the derived slot, and ``add/sub sp, sp,
        #imm`` is the prologue's frame adjustment.
        """
        op, dest, source_reg, immediate_token = match.groups()
        source = state.get_register(source_reg)
        immediate = _parse_immediate(immediate_token)
        info = self.register(dest)
        if not info:
            return
        source_info = self.register(source_reg)
        if source_info and source_info[0] == "sp" and source is None:
            # sp lives in the running adjustment, not in `registers`.
            if state.sp_adjustment is None:
                state.invalidate(dest)
                return
            source = (("sp", state.sp_adjustment), 8)
        if source is not None and isinstance(source[0], tuple):
            base_kind, base_offset = source[0]
            if base_kind.startswith("page:"):
                # The relocation of the add has to name the same place.
                base_kind = base_kind.replace("page", _POINTER, 1)
                if base_kind != state.computed_kind:
                    immediate = None
            if immediate is None:
                state.invalidate(dest)
                return
            delta = immediate if op.lower() == "add" else -immediate
            # The destination's own width decides: a w-register cannot hold a
            # materialised address (write_family drops it), while the derived
            # frame-pointer tuples keep the semantics they have always had.
            state.write_family(info[0], (base_kind, base_offset + delta), info[1])
            return
        if info[0] == "sp":
            # `add sp, sp, #imm` / `sub sp, sp, #imm` move the frame base.
            if immediate is not None and state.sp_adjustment is not None:
                state.sp_adjustment += immediate if op.lower() == "add" else -immediate
            return
        if source is None or immediate is None:
            state.invalidate(dest)
            return
        value = source[0] + immediate if op.lower() == "add" else source[0] - immediate
        state.write_family(info[0], value, info[1])


# -- arm32 (ARM and Thumb) -------------------------------------------------------

# The AAPCS caller-saved set from the ABI table: r0-r3 (the argument and
# return registers), r12 (ip, the interworking veneer scratch), lr (the
# call writes it) and the volatile VFP registers. r4-r11 and sp survive.
_ARM32_CALL_CLOBBERED = tuple(sorted(AAPCS32_BASE.caller_saved))

# Only sp is a frame base. Thumb code keeps its frame pointer in r7 and ARM
# code in r11 (fp), but both derive it from sp in the prologue, so a derived
# ("sp", k) symbolic is what locates their frames - the same convention the
# ARM64 model uses for registers derived off sp.
ARM32_FRAME_BASES = frozenset({"sp"})

# The opaque base a stack realignment rebases the frame to (ARM-mode
# -mstackrealign emits `bfc sp, #0, #2`), far below any entry-relative key a
# real frame or argument area uses - the same namespace split as i386's
# `and esp, imm`.
_ARM32_ALIGNED_FRAME_BASE = -(1 << 24)

_ARM32_ALIASES = {"ip": "r12", "fp": "r11", "sb": "r9", "sl": "r10"}

# ARM condition suffixes, so a branch (b + cond) is never read as a call
# (bl + cond) and vice versa - `blt` branches, `bleq` calls.
_ARM32_CONDITIONS = frozenset(
    [
        "eq",
        "ne",
        "cs",
        "hs",
        "cc",
        "lo",
        "mi",
        "pl",
        "vs",
        "vc",
        "hi",
        "ls",
        "ge",
        "lt",
        "le",
        "gt",
        "al",
    ]
)

_ARM32_REG = r"(?:r\d+|sp|lr|pc|ip|fp|sb|sl)"

_ARM32_PUSH_RE = re.compile(r"^\s*push(?:\.w)?\s+\{(?P<regs>[^}]+)\}\s*$", re.IGNORECASE)
_ARM32_POP_RE = re.compile(r"^\s*pop(?:\.w)?\s+\{(?P<regs>[^}]+)\}\s*$", re.IGNORECASE)
# A stack realignment: the bytes do not state the delta, so the frame moves to
# its own opaque namespace (the i386 `and esp, imm` rule). ARM-mode
# -mstackrealign realigns sp directly; the Thumb spelling routes through a
# register (`mov r4, sp; bfc r4, #0, #2; mov sp, r4`), so the bit-field
# clear's destination is any register.
_ARM32_REALIGN_RE = re.compile(
    rf"^\s*(?:bfc(?:\.w)?\s+(?P<dst>{_ARM32_REG})\s*,\s*#\d+\s*,\s*#\d+"
    rf"|bics?(?:\.w)?\s+(?P<dst2>{_ARM32_REG})\s*,\s*(?P<src>{_ARM32_REG})\s*,\s*{_IMM})\s*$",
    re.IGNORECASE,
)
_ARM32_MOV_RE = re.compile(
    rf"^\s*movs?(?:\.w)?\s+(?P<dst>{_ARM32_REG})\s*,\s*(?P<src>{_ARM32_REG}|{_IMM})\s*$",
    re.IGNORECASE,
)
_ARM32_MOVW_RE = re.compile(
    rf"^\s*movw(?:\.w)?\s+(?P<dst>{_ARM32_REG})\s*,\s*(?P<imm>{_IMM})\s*$",
    re.IGNORECASE,
)
_ARM32_MOVT_RE = re.compile(
    rf"^\s*movt(?:\.w)?\s+(?P<dst>{_ARM32_REG})\s*,\s*(?P<imm>{_IMM})\s*$",
    re.IGNORECASE,
)
_ARM32_ADR_RE = re.compile(
    rf"^\s*adr(?:\.w)?\s+(?P<dst>{_ARM32_REG})\s*,\s*(?P<delta>{_IMM})\s*$",
    re.IGNORECASE,
)
# The two- and three-operand add/sub spellings nyxstone prints: Thumb's
# `adds r1, #1` and `add r0, pc` against ARM's `add r11, sp, #8`.
_ARM32_ARITH_RE = re.compile(
    rf"^\s*(?P<op>add|sub)s?(?:\.w)?\s+(?P<dst>{_ARM32_REG})\s*,\s*(?P<a>{_ARM32_REG}|{_IMM})"
    rf"(?:\s*,\s*(?P<b>{_ARM32_REG}|{_IMM}))?\s*$",
    re.IGNORECASE,
)
# The memory operand shared by every load/store form: [base], [base, #K],
# [base, #K]! (pre-index), [base], #K and [base], rM (post-index), and the
# pc-relative literal-pool forms [pc], [pc, #K] and [pc, rM].
_ARM32_MEM_OPERAND_RE = re.compile(
    rf"^\[\s*(?P<base>{_ARM32_REG})\s*(?:,\s*(?P<off>{_IMM}|{_ARM32_REG}))?\s*\]"
    rf"(?P<pre>!)?(?:\s*,\s*(?P<post>{_IMM}|{_ARM32_REG}))?$"
)
_ARM32_MEM_RE = re.compile(
    rf"^\s*(?P<op>ldrsb|ldrsh|ldrb|strb|ldrh|strh|ldr|str)(?:\.w)?\s+"
    rf"(?P<reg>{_ARM32_REG})\s*,\s*(?P<mem>\[.*\])\s*$",
    re.IGNORECASE,
)
_ARM32_PAIR_RE = re.compile(
    rf"^\s*(?P<op>strd|ldrd)(?:\.w)?\s+(?P<ra>{_ARM32_REG})\s*,\s*(?P<rb>{_ARM32_REG})\s*,"
    rf"\s*(?P<mem>\[.*\])\s*$",
    re.IGNORECASE,
)
_ARM32_BLOCK_RE = re.compile(
    rf"^\s*(?P<op>stm|ldm)(?P<variant>ib|ia|db)?(?:\.w)?\s+(?P<base>{_ARM32_REG})(?P<wb>!)?"
    rf"\s*,\s*\{{(?P<regs>[^}}]+)\}}\s*$",
    re.IGNORECASE,
)
# NEON loads/stores write D registers (unmodelled); only a writeback form
# touches a general-purpose register, and the amount is the element stride.
_ARM32_NEON_RE = re.compile(r"^\s*v(?:ld|st)[a-z0-9.]*", re.IGNORECASE)
_ARM32_NEON_MEM_RE = re.compile(rf"\[\s*({_ARM32_REG})[^\]]*\]\s*(.*)$", re.IGNORECASE)
# The VFP/NEON store forms that write the frame: vstr, vstm*, vst1-vst4.
_ARM32_VECTOR_STORE_RE = re.compile(
    rf"^\s*v(?:str|stm[a-z]*|st[1-4])[a-z0-9.]*\s+(?P<regs>\{{[^}}]*\}}|[sdq]\d+)\s*,\s*"
    rf"(?:(?P<base_only>{_ARM32_REG})(?P<wb>!)?\s*,\s*(?P<list>\{{[^}}]*\}})|\[\s*(?P<base>{_ARM32_REG})"
    rf"\s*(?:,\s*(?P<off>{_IMM}))?[^\]]*\])",
    re.IGNORECASE,
)
_ARM32_VECTOR_PUSH_RE = re.compile(r"^\s*(?P<op>vpush|vpop)(?:\.\d+)?\s+\{(?P<regs>[^}]*)\}\s*$", re.IGNORECASE)
_ARM32_VECTOR_REGS_RE = re.compile(r"([sdq])(\d+)(?:\[[^\]]*\])?(?:\s*-\s*[sdq](\d+))?", re.IGNORECASE)
_ARM32_VECTOR_BYTES = {"s": 4, "d": 8, "q": 16}


def _arm32_vector_bytes(text: str) -> int | None:
    """Bytes a VFP/NEON register list ({d8-d15}, {s0, s1}, d3) covers."""
    total = 0
    for kind, first, last in _ARM32_VECTOR_REGS_RE.findall(text):
        count = int(last) - int(first) + 1 if last else 1
        if count < 1:
            return None
        total += _ARM32_VECTOR_BYTES[kind.lower()] * count
    return total or None
# Instructions that write no general-purpose register: the flag setters, the
# IT-block predicates, the barriers, the hints and every syscall instruction.
_ARM32_NO_WRITE_RE = re.compile(
    r"^\s*(?:cmp|cmn|tst|teq|cbz|cbnz|dmb|dsb|isb|nop|svc|bkpt|udf|pld|pldw|plli|it[a-z]*)\b",
    re.IGNORECASE,
)
# Any other instruction whose first operand is a register kills the known
# value it held. Stores, loads and the flag-setting mnemonics are matched
# before this, so a source register is never invalidated by its own store;
# the condition-suffixed forms (IT blocks) land here too, which is the
# conservative reading - they may not execute.
_ARM32_DEST_REG_RE = re.compile(rf"^\s*[a-z][a-z0-9.]*\s+({_ARM32_REG})\s*(?:,|$)", re.IGNORECASE)


def _arm32_register_family(name: str) -> tuple[str, int] | None:
    """Map an ARM32 register name to its (family, width); None for untracked."""
    lowered = name.strip().lower()
    if lowered in _ARM32_ALIASES:
        lowered = _ARM32_ALIASES[lowered]
    if lowered == "sp":
        return ("sp", 4)
    if lowered == "lr":
        return ("lr", 4)
    if lowered == "pc":
        return ("pc", 4)
    if lowered.startswith("r") and lowered[1:].isdigit():
        if int(lowered[1:]) <= 12:
            return (lowered, 4)
    return None


def _arm32_register_list(text: str) -> list[str]:
    """Expand a brace register list (`r4, r10, lr` or `r4-r7, r9`)."""
    names: list[str] = []
    for token in text.split(","):
        token = token.strip().lower()
        if not token:
            continue
        head, sep, tail = token.partition("-")
        if sep and head.startswith("r") and head[1:].isdigit() and tail.startswith("r"):
            for number in range(int(head[1:]), int(tail[1:]) + 1):
                names.append(f"r{number}")
        else:
            names.append(token)
    return names


def _arm32_mnemonic_root(mnemonic: str) -> str:
    """The mnemonic without its width suffix (`.w`/`.n`)."""
    return mnemonic.split(".", 1)[0]


class Arm32Model(ArchModel):
    """The 32-bit ARM register model and instruction semantics.

    Text-based over nyxstone instruction text, like the other models, and
    dialect-agnostic: one handler set covers the ARM and Thumb spellings
    (``sub sp, sp, #16`` against ``subs sp, #16``, the two- and three-operand
    ``add`` forms, ``ldr rN, [pc, #K]`` literal pools in both). The one place
    the dialect decides is what ``pc`` reads as - Thumb's
    current-instruction+4 against ARM's +8 - so the model carries
    :attr:`pc_read` and ships as :data:`ARM32_MODEL` (Thumb, the NDK
    armeabi-v7a default) and :data:`ARM32_ARM_MODEL`.

    What the 32-bit ABI adds over the shared machinery:

    - **Frame-pointer derivation.** Thumb keeps its frame pointer in r7 and
      ARM in r11, both derived by ``add rN, sp, #imm`` in the prologue, so a
      store through either resolves by the derived ``("sp", k)`` symbolic -
      the ARM64 model's rule. ``sub sp, rN, #imm`` restores the frame base
      from that symbolic in the epilogue.
    - **Literal pools.** A pc-relative load (``ldr rN, [pc, #K]``, in the
      ``[pc]`` and ``[pc, rM]`` forms too) reads a word this text-based model
      cannot see; the destination stays unknown here, and the caller that
      owns the bytes (the FindClass walk) resolves it beside the model the
      way i386's GOT loads resolve. The completions - ``add rN, pc`` (Thumb)
      and ``add rN, pc, rM`` / ``add rN, rM, pc`` (ARM), plus ``adr`` - fold
      against the instruction's own address when the caller provides it.
    - **Alignment rebases.** ARM-mode ``-mstackrealign`` emits
      ``bfc sp, #0, #2``; like i386's ``and esp, imm`` the bytes do not state
      the delta, so the post-realignment frame is keyed from an opaque base
      while the pre-realignment slots and the incoming arguments keep their
      entry-relative keys.
    - **Register-list stores.** ``push``/``pop``, ``stm``/``ldm`` blocks and
      the ``strd``/``ldrd`` pairs land whole words in the frame, so a
      registrar's entry words survive as pointer words exactly as i386's
      staged stores do.
    """

    frame_bases = ARM32_FRAME_BASES
    call_clobbered = _ARM32_CALL_CLOBBERED
    instruction_stride = None  # Thumb instructions are 2 or 4 bytes
    reads_stack_arguments = True

    def stack_argument_written(self, state: FrameState, offset: int) -> bool:
        # AAPCS32 stack arguments sit at sp+off at the call, word-sized.
        if state.sp_adjustment is None:
            return False
        return all(
            ("sp", state.sp_adjustment + offset + index) in state.written
            for index in range(4)
        )

    def stack_argument_at(self, state: FrameState, offset: int):
        if state.sp_adjustment is None:
            return None
        return state.load_word("sp", state.sp_adjustment + offset)

    def __init__(self, thumb: bool = True) -> None:
        super().__init__()
        # pc reads as current-instruction+4 in Thumb and +8 in ARM.
        self.pc_read = 4 if thumb else 8

    def register(self, name: str) -> tuple[str, int] | None:
        return _arm32_register_family(name)

    def call_kind(self, mnemonic: str) -> str | None:
        root = _arm32_mnemonic_root(mnemonic.strip().lower())
        if root in ("bl", "blx"):
            return "call"
        if root in ("b", "bx"):
            return "tail"
        # Conditional spellings: `bleq` calls, `blt` is b+lt and branches -
        # the condition split keeps the two apart.
        if root.startswith("blx") and root[3:] in _ARM32_CONDITIONS:
            return "call"
        if root.startswith("bl") and root[2:] in _ARM32_CONDITIONS:
            return "call"
        if root.startswith("bx") and root[2:] in _ARM32_CONDITIONS:
            return None  # a conditional bx is a return or transfer, not a call site
        return None

    def write_operand(self, state: FrameState, name: str, value) -> None:
        info = self.register(name)
        if not info:
            return
        if isinstance(value, (tuple, int)):
            state.registers[info[0]] = value if isinstance(value, tuple) else value & 0xFFFFFFFF
        else:
            state.registers.pop(info[0], None)

    def write_family(self, state: FrameState, family: str, value, width: int) -> None:
        if isinstance(value, (tuple, int)):
            state.registers[family] = value if isinstance(value, tuple) else value & 0xFFFFFFFF
        else:
            state.registers.pop(family, None)

    def resolve_base(self, state: FrameState, base_reg: str) -> tuple[str, int] | None:
        """Resolve a memory operand's base to a (frame base, offset) pair.

        ``sp`` resolves with the running adjustment applied; a register
        holding a derived ``("sp", off)`` tuple resolves to that slot (r7/r11
        frame pointers arrive this way). Anything else returns None - the
        access is through a pointer this pass cannot locate.
        """
        info = self.register(base_reg)
        if not info:
            return None
        family = info[0]
        if family == "sp":
            return None if state.sp_adjustment is None else ("sp", state.sp_adjustment)
        value = state.registers.get(family)
        if isinstance(value, tuple) and value[0] == "sp":
            return "sp", value[1]
        return None

    def step(
        self,
        state: FrameState,
        text: str,
        leaves_function: bool = True,
        address_span: tuple[int, int] | None = None,
    ) -> None:
        parts = text.split(None, 1)
        mnemonic = parts[0].lower() if parts else ""
        root = _arm32_mnemonic_root(mnemonic)
        # `bx lr` (and its conditional forms) are returns, not transfers: no
        # register is written.
        if root == "bx" or (root.startswith("bx") and root[2:] in _ARM32_CONDITIONS):
            if len(parts) > 1 and parts[1].strip().lower() == "lr":
                return
        if self.apply_branch(state, text, leaves_function):
            return
        if _ARM32_NO_WRITE_RE.match(text):
            return
        if match := _ARM32_PUSH_RE.match(text):
            self._apply_push(state, match.group("regs"))
            return
        if match := _ARM32_POP_RE.match(text):
            self._apply_pop(state, match.group("regs"))
            return
        if match := _ARM32_REALIGN_RE.match(text):
            self._apply_realign(state, match)
            return
        if match := _ARM32_MEM_RE.match(text):
            self._apply_memory(state, match, address_span)
            return
        if match := _ARM32_PAIR_RE.match(text):
            self._apply_pair(state, match)
            return
        if match := _ARM32_BLOCK_RE.match(text):
            self._apply_block(state, match)
            return
        if match := _ARM32_MOV_RE.match(text):
            self._apply_mov(state, match, address_span)
            return
        if match := _ARM32_MOVW_RE.match(text):
            self._apply_movw(state, match)
            return
        if match := _ARM32_MOVT_RE.match(text):
            self._apply_movt(state, match)
            return
        if match := _ARM32_ADR_RE.match(text):
            self._apply_adr(state, match, address_span)
            return
        if match := _ARM32_ARITH_RE.match(text):
            self._apply_arith(state, match, address_span)
            return
        if match := _ARM32_VECTOR_PUSH_RE.match(text):
            size = _arm32_vector_bytes(match.group("regs"))
            if state.sp_adjustment is not None and size is not None:
                if match.group("op").lower() == "vpush":
                    state.sp_adjustment -= size
                    state.drop("sp", state.sp_adjustment, size)
                else:
                    state.sp_adjustment += size
            else:
                state.sp_adjustment = None
            return
        if match := _ARM32_VECTOR_STORE_RE.match(text):
            self._apply_vector_store(state, match)
        if _ARM32_NEON_RE.match(text):
            # Only a writeback form touches a general-purpose register, and
            # the amount is the element stride - the base goes unknown.
            if mem := _ARM32_NEON_MEM_RE.search(text):
                if mem.group(2).strip():
                    if self.register(mem.group(1))[0] == "sp":
                        state.sp_adjustment = None
                    else:
                        state.invalidate(mem.group(1))
            return
        # Anything else writing a register makes its value unknown, and a
        # write to sp this model does not fold leaves sp unknown.
        if match := _ARM32_DEST_REG_RE.match(text):
            info = self.register(match.group(1))
            if info and info[0] == "sp":
                state.sp_adjustment = None
            state.invalidate(match.group(1))

    def _apply_vector_store(self, state: FrameState, match: re.Match) -> None:
        """Forget the frame bytes a VFP/NEON store writes (their values are floats or vectors)."""
        base = match.group("base") or match.group("base_only")
        resolved = self.resolve_base(state, base) if base else None
        if resolved is None:
            return
        size = _arm32_vector_bytes(match.group("list") or match.group("regs"))
        offset = _parse_immediate(match.group("off")) if match.group("off") else 0
        if size is None or offset is None or match.group("base_only"):
            # Multiple-register forms through a base (vstmdb sp!, {...}) and
            # unparsed sizes: the exact bytes are not placed, so the frame
            # picture is dropped.
            state.slots.clear()
            state.written.clear()
            if match.group("wb") and self.register(base) and self.register(base)[0] == "sp":
                state.sp_adjustment = None
            return
        state.drop(resolved[0], resolved[1] + offset, size)

    # -- handlers -----------------------------------------------------------

    @staticmethod
    def _offset(token: str | None) -> int | None:
        return _parse_immediate(token) if token else 0

    def _store_word(self, state: FrameState, base: str, offset: int, value) -> None:
        """Store one 4-byte word: a pointer word keeps its identity."""
        if isinstance(value, tuple):
            state.store_pointer_word(base, offset, value)
        elif isinstance(value, int):
            state.store(base, offset, value, 4)
        else:
            state.drop(base, offset, 4)

    def _apply_realign(self, state: FrameState, match: re.Match) -> None:
        """A bit-field clear (or bic) that aligns the frame pointer.

        The bytes do not state the delta, so whatever the destination names -
        sp itself (ARM) or a register holding a derived sp symbolic that a
        following `mov sp, rN` installs (Thumb) - is rebased to the opaque
        namespace. Nothing above the entry moved, so earlier slots and the
        incoming arguments keep their entry-relative keys.
        """
        dst = match.group("dst") or match.group("dst2")
        info = self.register(dst) if dst else None
        if dst and dst.lower() == "sp":
            state.sp_adjustment = _ARM32_ALIGNED_FRAME_BASE
            return
        if info:
            state.registers[info[0]] = ("sp", _ARM32_ALIGNED_FRAME_BASE)

    def _apply_push(self, state: FrameState, regs_text: str) -> None:
        """Store the list's registers low-to-high below sp, moving sp down."""
        names = _arm32_register_list(regs_text)
        if state.sp_adjustment is None:
            return
        state.sp_adjustment -= 4 * len(names)
        for index, name in enumerate(names):
            if name == "pc":
                continue
            if info := self.register(name):
                self._store_word(
                    state, "sp", state.sp_adjustment + 4 * index, state.registers.get(info[0])
                )

    def _apply_pop(self, state: FrameState, regs_text: str) -> None:
        names = _arm32_register_list(regs_text)
        if state.sp_adjustment is None:
            for name in names:
                state.invalidate(name)
            return
        for index, name in enumerate(names):
            if name == "pc":
                continue
            if info := self.register(name):
                value = state.load_word("sp", state.sp_adjustment + 4 * index)
                if isinstance(value, (int, tuple)):
                    state.registers[info[0]] = value
                else:
                    state.registers.pop(info[0], None)
        state.sp_adjustment += 4 * len(names)

    def _apply_memory(self, state: FrameState, match: re.Match, address_span) -> None:
        op = match.group("op").lower()
        reg = match.group("reg")
        mem = _ARM32_MEM_OPERAND_RE.match(match.group("mem"))
        if not mem:
            return
        base = mem.group("base").lower()
        source = mem.group("off")
        offset: int | None
        if source and self.register(source):
            offset = None  # a register offset this model cannot fold
        else:
            offset = self._offset(source)
        width = 1 if op.endswith("b") else 2 if op.endswith("h") else 4
        if base == "pc":
            # The literal pool: a word this model cannot see. The caller that
            # owns the bytes resolves it beside the model.
            state.invalidate(reg)
            return
        resolved = self.resolve_base(state, base)
        if resolved is None or offset is None:
            if op.startswith("ldr"):
                state.invalidate(reg)
            return
        frame_base, base_adjustment = resolved
        effective = base_adjustment + offset
        pre_indexed = bool(mem.group("pre"))
        if pre_indexed and base == "sp" and state.sp_adjustment is not None:
            # Pre-index writeback folds the offset into sp before the access.
            state.sp_adjustment += offset
            effective = state.sp_adjustment
        if op.startswith("ldr"):
            if width == 4:
                value = state.load_word(frame_base, effective)
                if isinstance(value, (int, tuple)):
                    self.write_operand(state, reg, value)
                else:
                    state.invalidate(reg)
            else:
                # A sub-word read of known bytes; a pointer word's low bytes
                # are not the pointer, so they stay unknown.
                byte = state.slots.get((frame_base, effective))
                if isinstance(byte, int):
                    self.write_operand(state, reg, byte)
                else:
                    state.invalidate(reg)
        else:
            value = state.get_register(reg)
            if width == 4:
                self._store_word(state, frame_base, effective, value[0] if value else None)
            elif value and isinstance(value[0], int):
                state.store(frame_base, effective, value[0], width)
            else:
                state.drop(frame_base, effective, width)
        post = mem.group("post")
        if post is not None:
            # Post-index writeback moves the base after the access; only sp's
            # running adjustment tracks that without losing the frame.
            delta = _parse_immediate(post) if not self.register(post) else None
            if base == "sp" and delta is not None and state.sp_adjustment is not None:
                state.sp_adjustment += delta
            else:
                state.invalidate(base)
        elif pre_indexed and base != "sp":
            state.invalidate(base)

    def _apply_pair(self, state: FrameState, match: re.Match) -> None:
        """strd/ldrd: two whole words at [base(+off)] and base(+off)+4."""
        op = match.group("op").lower()
        mem = _ARM32_MEM_OPERAND_RE.match(match.group("mem"))
        if not mem:
            return
        offset = self._offset(mem.group("off"))
        resolved = self.resolve_base(state, mem.group("base"))
        if resolved is None or offset is None:
            if op == "ldrd":
                state.invalidate(match.group("ra"))
                state.invalidate(match.group("rb"))
            return
        base, adjustment = resolved
        slots = (adjustment + offset, adjustment + offset + 4)
        if op == "strd":
            for reg, slot in zip((match.group("ra"), match.group("rb")), slots):
                value = state.get_register(reg)
                self._store_word(state, base, slot, value[0] if value else None)
        else:
            for reg, slot in zip((match.group("ra"), match.group("rb")), slots):
                value = state.load_word(base, slot)
                if isinstance(value, (int, tuple)):
                    self.write_operand(state, reg, value)
                else:
                    state.invalidate(reg)

    def _apply_block(self, state: FrameState, match: re.Match) -> None:
        """stm/ldm: the register list stored or loaded as ascending words."""
        op = match.group("op").lower()
        variant = (match.group("variant") or "ia").lower()
        base_reg = match.group("base")
        names = _arm32_register_list(match.group("regs"))
        resolved = self.resolve_base(state, base_reg)
        if resolved is None or variant not in ("ia", "ib"):
            if op == "ldm":
                for name in names:
                    state.invalidate(name)
            state.invalidate(base_reg)
            return
        base, adjustment = resolved
        # `ib` addresses the first word one above the base before
        # ascending; `ia` (the default spelling) starts at the base.
        lead = 4 if variant == "ib" else 0
        if op == "stm":
            for index, name in enumerate(names):
                info = self.register(name)
                self._store_word(
                    state,
                    base,
                    adjustment + lead + 4 * index,
                    state.registers.get(info[0]) if info else None,
                )
        else:
            for index, name in enumerate(names):
                if name == "pc":
                    continue
                if info := self.register(name):
                    value = state.load_word(base, adjustment + lead + 4 * index)
                    if isinstance(value, (int, tuple)):
                        state.registers[info[0]] = value
                    else:
                        state.registers.pop(info[0], None)
        if match.group("wb"):
            # The writeback moves the base by the block size; only sp's
            # running adjustment tracks that without losing the frame.
            if base_reg.lower() == "sp" and state.sp_adjustment is not None:
                state.sp_adjustment += 4 * len(names)
            else:
                state.invalidate(base_reg)

    def _apply_mov(self, state: FrameState, match: re.Match, address_span) -> None:
        dst, src = match.group("dst"), match.group("src")
        dst_info = self.register(dst)
        if not dst_info:
            return
        src_lower = src.lower()
        if (imm := _parse_immediate(src)) is not None:
            state.registers[dst_info[0]] = imm & 0xFFFFFFFF
            return
        if src_lower == "pc":
            # pc reads as this instruction's own address plus the dialect's
            # fixed offset, so the value only exists when the caller placed
            # the instruction.
            if address_span is not None:
                state.registers[dst_info[0]] = (address_span[0] + self.pc_read) & 0xFFFFFFFF
            else:
                state.registers.pop(dst_info[0], None)
            return
        if src_lower == "sp":
            if state.sp_adjustment is None:
                state.registers.pop(dst_info[0], None)
            else:
                state.registers[dst_info[0]] = ("sp", state.sp_adjustment)
            return
        if dst_info[0] == "sp":
            # `mov sp, rN`: the frame base moves to whatever rN holds, when
            # that is a derived sp symbolic.
            src_info = self.register(src)
            value = state.registers.get(src_info[0]) if src_info else None
            if isinstance(value, tuple) and value[0] == "sp":
                state.sp_adjustment = value[1]
            else:
                state.sp_adjustment = None
            return
        src_info = self.register(src)
        if not src_info:
            return
        value = state.registers.get(src_info[0])
        if isinstance(value, (int, tuple)):
            state.registers[dst_info[0]] = value
        else:
            state.registers.pop(dst_info[0], None)

    def _apply_movw(self, state: FrameState, match: re.Match) -> None:
        info = self.register(match.group("dst"))
        value = _parse_immediate(match.group("imm"))
        if info and value is not None:
            state.registers[info[0]] = value & 0xFFFF
        elif info:
            state.registers.pop(info[0], None)

    def _apply_movt(self, state: FrameState, match: re.Match) -> None:
        info = self.register(match.group("dst"))
        value = _parse_immediate(match.group("imm"))
        if not info or value is None:
            if info:
                state.registers.pop(info[0], None)
            return
        current = state.registers.get(info[0])
        if not isinstance(current, int):
            state.registers.pop(info[0], None)
            return
        state.registers[info[0]] = (current & 0xFFFF) | ((value & 0xFFFF) << 16)

    def _apply_adr(self, state: FrameState, match: re.Match, address_span) -> None:
        """`adr rN, #delta`: pc + delta, folded when the caller placed it."""
        info = self.register(match.group("dst"))
        delta = _parse_immediate(match.group("delta"))
        if not info or delta is None:
            if info:
                state.registers.pop(info[0], None)
            return
        if address_span is None:
            state.registers.pop(info[0], None)
            return
        state.registers[info[0]] = (address_span[0] + delta) & 0xFFFFFFFF

    def _apply_arith(self, state: FrameState, match: re.Match, address_span) -> None:
        op = match.group("op").lower()
        dst, a, b = match.group("dst"), match.group("a"), match.group("b")
        dst_info = self.register(dst)
        if not dst_info:
            return
        operands = [a] + ([b] if b else [])
        # The sp forms first: `subs sp, #imm` / `sub sp, sp, #imm` move the
        # frame base, and the epilogue `sub sp, rN, #imm` restores it from a
        # derived frame pointer.
        if dst_info[0] == "sp":
            imm = next(
                (parsed for token in operands if (parsed := _parse_immediate(token)) is not None),
                None,
            )
            reg_tokens = [token for token in operands if self.register(token)]
            if imm is None:
                # sp moved by a register amount (alloca, a VLA).
                state.sp_adjustment = None
                return
            if not reg_tokens or reg_tokens[0].lower() == "sp":
                if state.sp_adjustment is not None:
                    state.sp_adjustment += imm if op == "add" else -imm
                return
            src_info = self.register(reg_tokens[0])
            value = state.registers.get(src_info[0]) if src_info else None
            if isinstance(value, tuple) and value[0] == "sp":
                state.sp_adjustment = value[1] + (imm if op == "add" else -imm)
            else:
                state.sp_adjustment = None
            return
        # The pc completion: `add rN, pc` (Thumb, rN += pc), `add rN, pc, rM`
        # / `add rN, rM, pc` (ARM). The pool word usually arrives as the other
        # operand's value - resolved beside the model by the caller - and the
        # pc side needs this instruction's address.
        pc_position = next(
            (index for index, token in enumerate(operands) if token.lower() == "pc"), None
        )
        if pc_position is not None and op == "add":
            if len(operands) == 1:
                # The two-operand spelling: the other addend is rN itself.
                other_value = state.registers.get(dst_info[0])
            else:
                other = operands[1 - pc_position]
                if (imm := _parse_immediate(other)) is not None:
                    other_value = imm
                else:
                    other_info = self.register(other)
                    other_value = state.registers.get(other_info[0]) if other_info else None
            if isinstance(other_value, int) and address_span is not None:
                state.registers[dst_info[0]] = (
                    other_value + address_span[0] + self.pc_read
                ) & 0xFFFFFFFF
            elif (
                isinstance(other_value, tuple)
                and other_value[0] == "sp"
                and address_span is not None
            ):
                # Folding arithmetic on a frame symbolic moves the pointer.
                state.registers[dst_info[0]] = (
                    "sp",
                    other_value[1] + address_span[0] + self.pc_read,
                )
            else:
                state.registers.pop(dst_info[0], None)
            return
        # A frame-pointer derivation: `add rN, sp[, #imm]`, and the epilogue
        # move of one (`sub.w r4, r7, #8`): arithmetic on a derived sp
        # symbolic moves the symbolic, so a `mov sp, rN` after it restores the
        # frame base instead of losing it.
        sp_position = next(
            (index for index, token in enumerate(operands) if token.lower() == "sp"), None
        )
        symbolic_source = None
        for token in operands:
            if info := self.register(token):
                value = state.registers.get(info[0])
                if isinstance(value, tuple) and value[0] == "sp":
                    symbolic_source = value
        if symbolic_source is not None:
            imm = next(
                (parsed for token in operands if (parsed := _parse_immediate(token)) is not None),
                0,
            )
            delta = imm if op == "add" else -imm
            state.registers[dst_info[0]] = ("sp", symbolic_source[1] + delta)
            return
        if sp_position is not None and op == "add":
            other = operands[1 - sp_position] if len(operands) > 1 else "#0"
            imm = _parse_immediate(other) if not self.register(other) else 0
            if imm is None or state.sp_adjustment is None:
                state.registers.pop(dst_info[0], None)
            else:
                state.registers[dst_info[0]] = ("sp", state.sp_adjustment + imm)
            return
        # Plain register/immediate arithmetic; the two-operand spelling adds
        # into rN itself (adds r1, #0x3a).
        values: list[int] = []
        if len(operands) == 1:
            current = state.registers.get(dst_info[0])
            if not isinstance(current, int):
                state.registers.pop(dst_info[0], None)
                return
            values.append(current)
        for token in operands:
            if (imm := _parse_immediate(token)) is not None:
                values.append(imm)
                continue
            info = self.register(token)
            if not info or info[0] == "sp":
                state.registers.pop(dst_info[0], None)
                return
            value = state.registers.get(info[0])
            if not isinstance(value, int):
                state.registers.pop(dst_info[0], None)
                return
            values.append(value)
        if not values:
            state.registers.pop(dst_info[0], None)
            return
        result = values[0]
        for extra in values[1:]:
            result = result + extra if op == "add" else result - extra
        state.registers[dst_info[0]] = result & 0xFFFFFFFF


# -- Shared by the RISC-V, MIPS and PowerPC models ------------------------------

# These three models remember the extent of every frame store they decode as
# a pseudo-register keyed ``(_STORE_EXTENT, frame base, offset)`` whose value
# is the store's width. A load folds a value only when one store of the same
# width and offset wrote every byte it reads, so the byte order the slot bytes
# are kept in never shows in a result: a big-endian MIPS or PowerPC build
# reads back what it stored, and a load that reassembles bytes from several
# stores reports nothing. The join keeps an extent only when both paths
# recorded it, exactly like a register value.
_STORE_EXTENT = "store-extent"

_MASK32 = 0xFFFFFFFF
_MASK64 = 0xFFFFFFFFFFFFFFFF


def _signed(value: int, bits: int) -> int:
    """Read the low ``bits`` bits of ``value`` as a two's complement integer."""
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def _sext32(value: int) -> int:
    """Sign-extend the low 32 bits of ``value`` to an unsigned 64-bit value."""
    return _signed(value, 32) & _MASK64


def _extent_keys(state: FrameState, base: str) -> list:
    return [
        key
        for key in state.registers
        if isinstance(key, tuple) and key[0] == _STORE_EXTENT and key[1] == base
    ]


def _frame_store(state: FrameState, base: str, offset: int, width: int, value) -> None:
    """Write ``width`` frame bytes at ``offset``; a None value leaves them unknown.

    Any recorded store the new bytes overlap stops being a whole store. An
    ``("sp", k)`` value of a full word is kept as a pointer word at the
    first byte, which is how a saved back chain or frame pointer reloads.
    """
    end = offset + width
    for key in _extent_keys(state, base):
        if key[2] < end and offset < key[2] + state.registers[key]:
            del state.registers[key]
    if isinstance(value, int):
        state.store(base, offset, _memory_order(state, value, width), width)
    elif isinstance(value, tuple) and value[0] == "sp":
        state.drop(base, offset, width)
        state.slots[(base, offset)] = value
    else:
        state.drop(base, offset, width)
        return
    state.registers[(_STORE_EXTENT, base, offset)] = width


def _frame_drop_all(state: FrameState, base: str) -> None:
    """Forget every frame byte: a store whose address is unknown may hit any."""
    for key in [key for key in state.slots if key[0] == base]:
        del state.slots[key]
    for key in _extent_keys(state, base):
        del state.registers[key]


def _frame_load(state: FrameState, base: str, offset: int, width: int):
    """The value one store of ``width`` bytes left at ``offset``, else None."""
    if state.registers.get((_STORE_EXTENT, base, offset)) != width:
        return None
    first = state.slots.get((base, offset))
    if isinstance(first, tuple):
        return first
    data = [state.slots.get((base, offset + index)) for index in range(width)]
    if any(not isinstance(item, int) for item in data):
        return None
    return _memory_order(state, sum(item << (index * 8) for index, item in enumerate(data)), width)


def _memory_order(state: FrameState, value: int, width: int) -> int:
    """Swap a value between register order and the bytes a big-endian target keeps.

    Slot bytes are kept in address order; FrameState.store lays a value out
    least significant byte first, which is the memory image only on a
    little-endian target. Applied on store and again on load, the swap is its
    own inverse, and stack strings read the bytes in the order the target
    really wrote them.
    """
    if not state.model.big_endian:
        return value
    return int.from_bytes((value & ((1 << (width * 8)) - 1)).to_bytes(width, "little"), "big")


_MEMORY_OPERAND_RE = re.compile(r"^(.*?)\(\s*([^()\s]+)\s*\)$")


class _LoadStoreModel(ArchModel):
    """Frame, stack pointer and call handling shared by RISC-V, MIPS and PowerPC.

    Register operands read as an int, as ``("sp", k)`` for a pointer ``k``
    bytes from the entry stack pointer (the stack pointer itself reads this
    way while ``sp_adjustment`` is known), or as None. Every write goes
    through :meth:`_write`, so a write to the stack pointer moves
    ``sp_adjustment`` when the written value is a known frame pointer and
    makes it unknown otherwise, whatever instruction did it.
    """

    reads_stack_arguments = True
    # The register family of the stack pointer, which is also the frame base.
    frame_base = ""
    # Bytes in one general register and one stack argument slot.
    word_size = 8
    # Families a memory base names as the literal zero (PowerPC r0).
    zero_bases: frozenset[str] = frozenset()

    def clobber_call_registers(self, state: FrameState) -> None:
        # The ABI table names register families (r6, x12, f3, vs3, lr), which
        # are the keys of the register map, not operand spellings.
        for family in self.call_clobbered:
            state.registers.pop(family, None)

    def write_family(self, state: FrameState, family: str, value, width: int) -> None:
        if self.is_zero_register(family):
            return
        if family == self.frame_base:
            self._set_sp(state, value)
            return
        mask = (1 << (self.word_size * 8)) - 1
        state.registers[family] = value if isinstance(value, tuple) else value & mask

    def write_operand(self, state: FrameState, name: str, value) -> None:
        self._write(state, name, value)

    @staticmethod
    def _set_sp(state: FrameState, value) -> None:
        if isinstance(value, tuple) and value[0] == "sp":
            state.sp_adjustment = value[1]
        else:
            state.sp_adjustment = None

    def _write(self, state: FrameState, name: str, value) -> None:
        """Write a register operand; None makes it unknown."""
        info = self.register(name)
        if not info or self.is_zero_register(info[0]):
            return
        if info[0] == self.frame_base:
            self._set_sp(state, value)
            return
        if value is None:
            state.registers.pop(info[0], None)
            return
        self.write_family(state, info[0], value, info[1])

    def _read(self, state: FrameState, name: str):
        """A register operand's value: an int, an ``("sp", k)`` pointer or None."""
        info = self.register(name)
        if not info:
            return None
        if self.is_zero_register(info[0]):
            return 0
        if info[0] == self.frame_base:
            return None if state.sp_adjustment is None else ("sp", state.sp_adjustment)
        value = state.registers.get(info[0])
        if isinstance(value, tuple) and value[0] != "sp":
            return None
        return value

    def resolve_base(self, state: FrameState, base_reg: str) -> tuple[str, int] | None:
        """Resolve a memory base register to a (frame base, offset) pair."""
        info = self.register(base_reg)
        if not info or info[0] in self.zero_bases:
            return None
        value = self._read(state, base_reg)
        if isinstance(value, tuple):
            return self.frame_base, value[1]
        return None

    def stack_argument_written(self, state: FrameState, offset: int) -> bool:
        if state.sp_adjustment is None:
            return False
        return all(
            (self.frame_base, state.sp_adjustment + offset + index) in state.written
            for index in range(self.word_size)
        )

    def stack_argument_at(self, state: FrameState, offset: int):
        if state.sp_adjustment is None:
            return None
        return _frame_load(state, self.frame_base, state.sp_adjustment + offset, self.word_size)

    def _store(
        self, state: FrameState, base_reg: str, offset: int | None, width: int | None, value
    ) -> None:
        """Apply one store through ``base_reg``; None offset or width is unknown.

        A store whose base is not a known frame pointer is not a frame
        write, unless the stack pointer itself is unknown (after an alloca or
        a realignment): then any base may point into the frame, so every
        frame byte is forgotten.
        """
        resolved = self.resolve_base(state, base_reg)
        if resolved is None:
            if state.sp_adjustment is None:
                _frame_drop_all(state, self.frame_base)
            return
        if offset is None or width is None:
            _frame_drop_all(state, self.frame_base)
            return
        if isinstance(value, tuple) and width != self.word_size:
            value = None
        _frame_store(state, resolved[0], resolved[1] + offset, width, value)

    def _store_unknown_address(self, state: FrameState, *registers: str) -> None:
        """A store whose address is a sum of registers (an indexed form)."""
        if state.sp_adjustment is None or any(
            self.resolve_base(state, name) is not None for name in registers
        ):
            _frame_drop_all(state, self.frame_base)

    def _load(
        self, state: FrameState, base_reg: str, offset: int | None, width: int, signed: bool
    ):
        """Fold a load from the frame, extended to the register width, or None."""
        resolved = self.resolve_base(state, base_reg)
        if resolved is None or offset is None:
            return None
        value = _frame_load(state, resolved[0], resolved[1] + offset, width)
        if isinstance(value, tuple):
            return value if width == self.word_size else None
        if value is None:
            return None
        if signed:
            value = _signed(value, width * 8)
        return value & ((1 << (self.word_size * 8)) - 1)

    @staticmethod
    def _operands(text: str) -> tuple[str, list[str]]:
        parts = text.split(None, 1)
        mnemonic = parts[0].lower() if parts else ""
        operands = [item.strip() for item in parts[1].split(",")] if len(parts) > 1 else []
        return mnemonic, [item for item in operands if item]

    @staticmethod
    def _memory(operand: str) -> tuple[str, str] | None:
        """Split ``off(base)`` into (offset text, base register)."""
        match = _MEMORY_OPERAND_RE.match(operand)
        if not match:
            return None
        return match.group(1).strip(), match.group(2)

    def _add(self, left, right):
        """Add two operand values, one of which may be a frame pointer."""
        bits = self.word_size * 8
        if isinstance(left, int) and isinstance(right, int):
            return left + right
        if isinstance(left, tuple) and isinstance(right, int):
            return ("sp", left[1] + _signed(right, bits))
        if isinstance(right, tuple) and isinstance(left, int):
            return ("sp", right[1] + _signed(left, bits))
        return None

    def _subtract(self, left, right):
        if isinstance(left, int) and isinstance(right, int):
            return left - right
        if isinstance(left, tuple) and isinstance(right, int):
            return ("sp", left[1] - _signed(right, self.word_size * 8))
        return None


# -- RISC-V (RV64) -------------------------------------------------------------

# ABI names to the x-families the operand model uses; the numeric spellings
# map themselves.
_RISCV_ABI_NAMES = {
    "zero": "x0",
    "ra": "x1",
    "sp": "x2",
    "gp": "x3",
    "tp": "x4",
    "t0": "x5",
    "t1": "x6",
    "t2": "x7",
    "fp": "x8",
    "s0": "x8",
    "s1": "x9",
    **{f"a{i}": f"x{i + 10}" for i in range(8)},
    **{f"s{i}": f"x{i + 16}" for i in range(2, 12)},
    **{f"t{i}": f"x{i + 25}" for i in range(3, 7)},
}

# Instructions that write no general register and touch no frame byte.
_RISCV_NO_EFFECT = frozenset(
    {
        "nop",
        "ret",
        "fence",
        "fence.i",
        "fence.tso",
        "pause",
        "ebreak",
        "wfi",
        "unimp",
        "mret",
        "sret",
        "sfence.vma",
        "sinval.vma",
        "sfence.w.inval",
        "sfence.inval.ir",
        "hfence.vvma",
        "hfence.gvma",
        "csrw",
        "csrs",
        "csrc",
        "csrwi",
        "csrsi",
        "csrci",
        "fscsr",
        "fsrm",
        "fsflags",
        "fsrmi",
        "fsflagsi",
        "prefetch.i",
        "prefetch.r",
        "prefetch.w",
        "cbo.clean",
        "cbo.flush",
        "cbo.inval",
    }
)
_RISCV_BRANCHES = frozenset(
    {
        "beq",
        "bne",
        "blt",
        "bge",
        "bltu",
        "bgeu",
        "beqz",
        "bnez",
        "blez",
        "bgez",
        "bltz",
        "bgtz",
        "bgt",
        "ble",
        "bgtu",
        "bleu",
    }
)
# Decoded loads: width and whether the value is sign-extended.
_RISCV_LOADS = {
    "ld": (8, False),
    "lw": (4, True),
    "lwu": (4, False),
    "lh": (2, True),
    "lhu": (2, False),
    "lb": (1, True),
    "lbu": (1, False),
}
_RISCV_STORES = {"sd": 8, "sw": 4, "sh": 2, "sb": 1}
# Stores the model does not decode the value of, by width.
_RISCV_OPAQUE_STORES = {"fsd": 8, "fsw": 4, "fsh": 2, "fsq": 16}
# The arithmetic the model folds: immediate forms map to their register form.
_RISCV_IMMEDIATE_FORMS = {
    "addi": "add",
    "andi": "and",
    "ori": "or",
    "xori": "xor",
    "slli": "sll",
    "srli": "srl",
    "srai": "sra",
    "slti": "slt",
    "sltiu": "sltu",
    "addiw": "addw",
    "slliw": "sllw",
    "srliw": "srlw",
    "sraiw": "sraw",
}
_RISCV_REGISTER_FORMS = frozenset(
    {
        "add",
        "sub",
        "and",
        "or",
        "xor",
        "sll",
        "srl",
        "sra",
        "slt",
        "sltu",
        "mul",
        "addw",
        "subw",
        "sllw",
        "srlw",
        "sraw",
        "mulw",
    }
)
_RISCV_UNARY = frozenset(
    {
        "mv",
        "neg",
        "negw",
        "not",
        "sext.w",
        "sext.b",
        "sext.h",
        "zext.b",
        "zext.h",
        "zext.w",
        "seqz",
        "snez",
        "sltz",
        "sgtz",
    }
)


def _riscv_compute(mnemonic: str, a: int, b: int) -> int:
    """One RV64 integer operation on unsigned 64-bit operands."""
    a &= _MASK64
    b &= _MASK64
    if mnemonic == "add":
        return a + b
    if mnemonic == "sub":
        return a - b
    if mnemonic == "and":
        return a & b
    if mnemonic == "or":
        return a | b
    if mnemonic == "xor":
        return a ^ b
    if mnemonic == "sll":
        return a << (b & 63)
    if mnemonic == "srl":
        return a >> (b & 63)
    if mnemonic == "sra":
        return _signed(a, 64) >> (b & 63)
    if mnemonic == "slt":
        return int(_signed(a, 64) < _signed(b, 64))
    if mnemonic == "sltu":
        return int(a < b)
    if mnemonic == "mul":
        return a * b
    # The W forms compute on the low 32 bits and sign-extend the result.
    if mnemonic == "addw":
        return _sext32(a + b)
    if mnemonic == "subw":
        return _sext32(a - b)
    if mnemonic == "sllw":
        return _sext32(a << (b & 31))
    if mnemonic == "srlw":
        return _sext32((a & _MASK32) >> (b & 31))
    if mnemonic == "sraw":
        return _sext32(_signed(a, 32) >> (b & 31))
    if mnemonic == "mulw":
        return _sext32(a * b)
    raise ValueError(mnemonic)


def _riscv_unary(mnemonic: str, a: int) -> int:
    a &= _MASK64
    return {
        "mv": a,
        "neg": -a,
        "negw": _sext32(-a),
        "not": ~a,
        "sext.w": _sext32(a),
        "sext.b": _signed(a, 8),
        "sext.h": _signed(a, 16),
        "zext.b": a & 0xFF,
        "zext.h": a & 0xFFFF,
        "zext.w": a & _MASK32,
        "seqz": int(a == 0),
        "snez": int(a != 0),
        "sltz": int(_signed(a, 64) < 0),
        "sgtz": int(_signed(a, 64) > 0),
    }[mnemonic]


class Riscv64Model(_LoadStoreModel):
    """The RV64 register model and instruction semantics.

    Text-based over nyxstone instruction text like the other models, with
    the compressed spellings nyxstone prints expanded (``c.addi`` prints as
    ``addi``). The frame is addressed through ``sp``/``x2`` and registers
    derived from it (``addi s0, sp, 48``), keyed relative to the entry
    stack pointer through the running ``sp_adjustment``. ``x0``/``zero``
    always reads as zero. Constants reach argument registers through
    ``li`` (nyxstone's print of ``addi rd, zero, imm``), ``lui`` and the
    integer arithmetic, with the ``W`` forms computed on 32 bits and
    sign-extended; every other instruction whose first operand is a general
    register is taken to write it and makes it unknown, unless it is known
    to write none (stores, branches, fences, CSR writes without a
    destination).
    """

    frame_bases = frozenset({"x2"})
    frame_base = "x2"
    instruction_stride = None  # compressed instructions are 2 or 4 bytes

    def __init__(self) -> None:
        super().__init__()
        self.call_clobbered = tuple(sorted(RISCV_LP64D.caller_saved))

    def register(self, name: str) -> tuple[str, int] | None:
        token = name.strip().lower()
        family = _RISCV_ABI_NAMES.get(token)
        if family is None and token.startswith("x") and token[1:].isdigit():
            family = token
        if family is None:
            return None
        return (family, 8)

    def is_zero_register(self, family: str) -> bool:
        return family == "x0"

    def call_kind(self, mnemonic: str) -> str | None:
        lowered = mnemonic.strip().lower()
        if lowered in ("jal", "jalr"):
            return "call"
        if lowered in ("j", "jr"):
            return "tail"
        return None

    def step(
        self,
        state: FrameState,
        text: str,
        leaves_function: bool = True,
        address_span: tuple[int, int] | None = None,
    ) -> None:
        mnemonic, operands = self._operands(text)
        if self.apply_branch(state, text, leaves_function):
            # `jal rd, off` and `jalr rd, ...` link through an explicit rd.
            if len(operands) > 1 and self.register(operands[0]):
                self._write(state, operands[0], None)
            return
        if mnemonic in _RISCV_NO_EFFECT or mnemonic in _RISCV_BRANCHES:
            return
        if mnemonic == "ecall":
            # The kernel returns in a0 (and a1); the convention's volatile set
            # covers both.
            self.clobber_call_registers(state)
            return
        memory = self._memory(operands[-1]) if operands else None
        if memory is not None:
            self._apply_memory(state, mnemonic, operands, memory)
            return
        if not operands:
            return
        destination = operands[0]
        if mnemonic == "li" and len(operands) == 2:
            self._write(state, destination, _parse_immediate(operands[1]))
            return
        if mnemonic == "lui" and len(operands) == 2:
            immediate = _parse_immediate(operands[1])
            value = None if immediate is None else _sext32((immediate & 0xFFFFF) << 12)
            self._write(state, destination, value)
            return
        if mnemonic in _RISCV_UNARY and len(operands) == 2:
            source = self._read(state, operands[1])
            if mnemonic == "mv":
                self._write(state, destination, source)
            elif isinstance(source, int):
                self._write(state, destination, _riscv_unary(mnemonic, source))
            else:
                self._write(state, destination, None)
            return
        if mnemonic in _RISCV_IMMEDIATE_FORMS and len(operands) == 3:
            immediate = _parse_immediate(operands[2])
            source = self._read(state, operands[1])
            operation = _RISCV_IMMEDIATE_FORMS[mnemonic]
            self._write(state, destination, self._compute(operation, source, immediate))
            return
        if mnemonic in _RISCV_REGISTER_FORMS and len(operands) == 3:
            left = self._read(state, operands[1])
            right = self._read(state, operands[2])
            self._write(state, destination, self._compute(mnemonic, left, right))
            return
        # Anything else whose first operand is a general register writes it:
        # amo*, lr/sc, the Zb* and Zicond operations, csrr, the moves and
        # conversions out of the floating-point registers, and the rest.
        # A floating-point destination names no general register.
        if self.register(destination):
            self._write(state, destination, None)

    def _compute(self, operation: str, left, right):
        if isinstance(left, int) and isinstance(right, int):
            return _riscv_compute(operation, left, right)
        if operation == "add":
            return self._add(left, right)
        if operation == "sub":
            return self._subtract(left, right)
        return None

    def _apply_memory(
        self, state: FrameState, mnemonic: str, operands: list[str], memory: tuple[str, str]
    ) -> None:
        offset_text, base = memory
        offset = _parse_immediate(offset_text) if offset_text else 0
        if mnemonic in _RISCV_LOADS:
            width, signed = _RISCV_LOADS[mnemonic]
            self._write(state, operands[0], self._load(state, base, offset, width, signed))
            return
        if mnemonic.startswith(("lr.", "fl")):
            # A load-reserved writes its destination; fl* write a float register.
            self._write(state, operands[0], None)
            return
        if mnemonic in _RISCV_STORES and len(operands) == 2:
            self._store(
                state, base, offset, _RISCV_STORES[mnemonic], self._read(state, operands[0])
            )
            return
        if mnemonic in _RISCV_OPAQUE_STORES:
            self._store(state, base, offset, _RISCV_OPAQUE_STORES[mnemonic], None)
            return
        # sc.*, amo* (and cbo.zero) write memory the model does not decode and,
        # for sc/amo, a result register.
        suffix = mnemonic.split(".")
        width = {"w": 4, "d": 8}.get(suffix[1]) if len(suffix) > 1 else None
        if mnemonic.startswith(("sc.", "amo")):
            self._write(state, operands[0], None)
        self._store(state, base, offset, width, None)


# -- MIPS ------------------------------------------------------------------------

# Both spellings nyxstone prints: the numeric ($4) and the ABI names ($a0).
_MIPS_ABI_NAMES = {
    "zero": "r0",
    "at": "r1",
    "v0": "r2",
    "v1": "r3",
    **{f"a{index}": f"r{index + 4}" for index in range(8)},
    **{f"t{index}": f"r{index + 8}" for index in range(8)},
    **{f"s{index}": f"r{index + 16}" for index in range(8)},
    "t8": "r24",
    "t9": "r25",
    "k0": "r26",
    "k1": "r27",
    "gp": "r28",
    "sp": "r29",
    "fp": "r30",
    "s8": "r30",
    "ra": "r31",
}

_MIPS_CALLS = frozenset(
    {
        "jal",
        "jalr",
        "jalr.hb",
        "jals",
        "jalrs",
        "jalrs16",
        "jalx",
        "bal",
        "balc",
        "jalrc",
        "jalrc.hb",
        "jialc",
        "bgezal",
        "bltzal",
        "bgezall",
        "bltzall",
        "beqzalc",
        "bnezalc",
        "blezalc",
        "bgezalc",
        "bgtzalc",
        "bltzalc",
    }
)
_MIPS_TAILS = frozenset({"j", "jr", "jr.hb", "jrc", "jic", "bc"})
# The R6 compact transfers: no delay slot, the next line is not executed
# with the transfer.
_MIPS_COMPACT = frozenset(
    {
        "balc",
        "bc",
        "jalrc",
        "jalrc.hb",
        "jialc",
        "jic",
        "jrc",
        "beqzalc",
        "bnezalc",
        "blezalc",
        "bgezalc",
        "bgtzalc",
        "bltzalc",
    }
)
# Calls whose register form can name the link register (`jalr $2, $25`).
_MIPS_LINK_REGISTER_CALLS = frozenset({"jalr", "jalr.hb", "jalrc", "jalrc.hb", "jalrs"})
# Instructions whose first operand is a general register they only read.
_MIPS_READS_FIRST = frozenset(
    {
        "jr",
        "jr.hb",
        "jrc",
        "jic",
        "teq",
        "tne",
        "tge",
        "tgeu",
        "tlt",
        "tltu",
        "teqi",
        "tnei",
        "tgei",
        "tgeiu",
        "tlti",
        "tltiu",
        "mthi",
        "mtlo",
        "mtc0",
        "dmtc0",
        "mthc0",
        "mtc1",
        "dmtc1",
        "mthc1",
        "ctc1",
        "mtc2",
        "dmtc2",
        "mthc2",
        "ctc2",
    }
)
# Multiply and divide forms that write hi/lo with two operands; their R6
# three-operand spellings (`div $6, $4, $5`) write the first.
_MIPS_HI_LO = frozenset(
    {
        "mult",
        "multu",
        "dmult",
        "dmultu",
        "madd",
        "maddu",
        "msub",
        "msubu",
        "div",
        "divu",
        "ddiv",
        "ddivu",
    }
)
_MIPS_NO_EFFECT = frozenset(
    {
        "nop",
        "ssnop",
        "ehb",
        "pause",
        "sync",
        "synci",
        "pref",
        "prefx",
        "cache",
        "wait",
        "eret",
        "deret",
        "break",
        "sdbbp",
    }
)
_MIPS_LOADS = {
    "ld": (8, False),
    "lld": (8, False),
    "lw": (4, True),
    "ll": (4, True),
    "lwu": (4, False),
    "lh": (2, True),
    "lhu": (2, False),
    "lb": (1, True),
    "lbu": (1, False),
}
_MIPS_STORES = {"sd": 8, "sw": 4, "sh": 2, "sb": 1}
# Stores whose value is not decoded, by width; the unaligned word stores
# write some bytes of the word around the address.
_MIPS_OPAQUE_STORES = {
    "sc": 4,
    "scd": 8,
    "swc1": 4,
    "sdc1": 8,
    "swc2": 4,
    "sdc2": 8,
    "sbe": 1,
    "she": 2,
    "swe": 4,
    "sce": 4,
}
_MIPS_UNALIGNED_STORES = {"swl": 4, "swr": 4, "sdl": 8, "sdr": 8, "swle": 4, "swre": 4}
# Operations that compute on 32 bits and sign-extend the result to the
# register (the n64 rule; on o32 the extension is invisible).
_MIPS_WORD_OPERATIONS = frozenset(
    {
        "addu",
        "add",
        "addiu",
        "addi",
        "subu",
        "sub",
        "sll",
        "srl",
        "sra",
        "sllv",
        "srlv",
        "srav",
        "mul",
    }
)
_MIPS_IMMEDIATE_FORMS = {
    "addiu": "addu",
    "addi": "addu",
    "daddiu": "daddu",
    "daddi": "daddu",
    "andi": "and",
    "ori": "or",
    "xori": "xor",
    "slti": "slt",
    "sltiu": "sltu",
    "sll": "sllv",
    "srl": "srlv",
    "sra": "srav",
    "dsll": "dsllv",
    "dsrl": "dsrlv",
    "dsra": "dsrav",
    "dsll32": "dsllv",
    "dsrl32": "dsrlv",
    "dsra32": "dsrav",
}
_MIPS_REGISTER_FORMS = frozenset(
    {
        "addu",
        "add",
        "daddu",
        "dadd",
        "subu",
        "sub",
        "dsubu",
        "dsub",
        "and",
        "or",
        "xor",
        "nor",
        "slt",
        "sltu",
        "sllv",
        "srlv",
        "srav",
        "dsllv",
        "dsrlv",
        "dsrav",
        "mul",
        "dmul",
    }
)


class MipsModel(_LoadStoreModel):
    """The MIPS register model and instruction semantics (o32 and n64).

    Text-based over nyxstone instruction text; both the numeric
    (``$4``) and ABI (``$a0``) register spellings resolve to the operand
    model's ``r``-families. The two ABIs differ in register width, which
    the ``bits`` parameter carries (32 for o32, 64 for n64); the
    instruction set is shared, with the ``d``-prefixed forms the 64-bit
    ones and the word forms (``addiu``, ``addu``, ``sll``, ``lui``...)
    computed on 32 bits and sign-extended to the register. ``$zero``
    always reads as zero. The frame is addressed through ``$sp`` and
    registers derived from it (``move $fp, $sp``), keyed entry-relative
    through ``sp_adjustment``; a value stored to a frame slot and loaded
    back with the same width and offset is folded.

    A branch's delay slot executes before the transfer takes effect, and
    the walks step it first, so an argument staged in a call's slot reaches
    the call. The R6 compact transfers (``balc``, ``jalrc``, ``jialc``,
    ``bc``, the ``b*zalc`` forms) have no delay slot. Every call form,
    conditional link branches included, clobbers the convention's
    caller-saved registers.
    """

    frame_bases = frozenset({"r29"})
    frame_base = "r29"
    instruction_stride = 4
    delay_slot = True

    def __init__(self, bits: int = 64) -> None:
        super().__init__()
        self.bits = bits
        self.mask = (1 << bits) - 1
        self.word_size = bits // 8
        record = MIPS_N64 if bits == 64 else MIPS_O32
        self.call_clobbered = tuple(sorted(record.caller_saved))

    def register(self, name: str) -> tuple[str, int] | None:
        token = name.strip().lower()
        if not token.startswith("$"):
            return None
        body = token[1:]
        family = _MIPS_ABI_NAMES.get(body) or (f"r{int(body)}" if body.isdigit() else None)
        if family is None:
            return None
        return (family, self.bits // 8)

    def is_zero_register(self, family: str) -> bool:
        return family == "r0"

    def call_kind(self, mnemonic: str) -> str | None:
        lowered = mnemonic.strip().lower()
        if lowered in _MIPS_CALLS:
            return "call"
        if lowered in _MIPS_TAILS:
            return "tail"
        return None

    def has_delay_slot(self, mnemonic: str) -> bool:
        lowered = mnemonic.strip().lower()
        return self.call_kind(lowered) is not None and lowered not in _MIPS_COMPACT

    def _word(self, value: int) -> int:
        """A 32-bit result sign-extended to the register."""
        return _sext32(value) & self.mask

    def _compute(self, operation: str, left, right):
        if not (isinstance(left, int) and isinstance(right, int)):
            if operation in ("daddu", "dadd") or (
                self.bits == 32 and operation in ("addu", "add")
            ):
                return self._add(left, right)
            if operation in ("dsubu", "dsub") or (
                self.bits == 32 and operation in ("subu", "sub")
            ):
                return self._subtract(left, right)
            return None
        a, b = left & self.mask, right & _MASK64
        if operation in ("addu", "add"):
            return self._word(a + b)
        if operation in ("subu", "sub"):
            return self._word(a - b)
        if operation == "mul":
            return self._word(_signed(a, 32) * _signed(b, 32))
        if operation == "sllv":
            return self._word(a << (b & 31))
        if operation == "srlv":
            return self._word((a & _MASK32) >> (b & 31))
        if operation == "srav":
            return self._word(_signed(a, 32) >> (b & 31))
        if operation in ("daddu", "dadd"):
            return a + b
        if operation in ("dsubu", "dsub"):
            return a - b
        if operation == "dmul":
            return a * b
        if operation == "dsllv":
            return a << (b & 63)
        if operation == "dsrlv":
            return a >> (b & 63)
        if operation == "dsrav":
            return _signed(a, 64) >> (b & 63)
        if operation == "and":
            return a & b
        if operation == "or":
            return a | b
        if operation == "xor":
            return a ^ b
        if operation == "nor":
            return ~(a | b)
        if operation == "slt":
            return int(_signed(a, self.bits) < _signed(b, self.bits))
        if operation == "sltu":
            return int(a < (b & self.mask))
        return None

    def step(
        self,
        state: FrameState,
        text: str,
        leaves_function: bool = True,
        address_span: tuple[int, int] | None = None,
    ) -> None:
        mnemonic, operands = self._operands(text)
        if self.apply_branch(state, text, leaves_function):
            if (
                mnemonic in _MIPS_LINK_REGISTER_CALLS
                and len(operands) == 2
                and self.register(operands[0])
            ):
                self._write(state, operands[0], None)
            return
        if mnemonic in _MIPS_NO_EFFECT or mnemonic in _MIPS_READS_FIRST:
            return
        if mnemonic == "syscall":
            self.clobber_call_registers(state)
            return
        if mnemonic.startswith("b") and mnemonic not in ("bitswap", "dbitswap", "balign"):
            # Every other b-mnemonic is a branch without a link.
            return
        memory = self._memory(operands[-1]) if operands else None
        if memory is not None:
            self._apply_memory(state, mnemonic, operands, memory)
            return
        if not operands:
            return
        destination = operands[0]
        if mnemonic in _MIPS_HI_LO and len(operands) < 3:
            return
        if mnemonic in ("li", "dli") and len(operands) == 2:
            immediate = _parse_immediate(operands[1])
            self._write(state, destination, None if immediate is None else immediate & self.mask)
            return
        if mnemonic == "lui" and len(operands) == 2:
            immediate = _parse_immediate(operands[1])
            value = None if immediate is None else self._word((immediate & 0xFFFF) << 16)
            self._write(state, destination, value)
            return
        if mnemonic == "move" and len(operands) == 2:
            self._write(state, destination, self._read(state, operands[1]))
            return
        if mnemonic in ("negu", "dnegu", "not") and len(operands) == 2:
            source = self._read(state, operands[1])
            if not isinstance(source, int):
                value = None
            elif mnemonic == "negu":
                value = self._word(-source)
            elif mnemonic == "dnegu":
                value = -source
            else:
                value = ~source
            self._write(state, destination, value)
            return
        if mnemonic in _MIPS_IMMEDIATE_FORMS and len(operands) == 3:
            immediate = _parse_immediate(operands[2])
            source = self._read(state, operands[1])
            operation = _MIPS_IMMEDIATE_FORMS[mnemonic]
            if immediate is not None:
                if mnemonic in ("andi", "ori", "xori"):
                    immediate &= 0xFFFF
                elif mnemonic.endswith("32"):
                    immediate += 32
            value = None if immediate is None else self._compute(operation, source, immediate)
            self._write(state, destination, value)
            return
        if mnemonic in _MIPS_REGISTER_FORMS and len(operands) == 3:
            # The variable shifts print as rd, rt, rs: the amount comes last.
            left = self._read(state, operands[1])
            right = self._read(state, operands[2])
            self._write(state, destination, self._compute(mnemonic, left, right))
            return
        # Any other instruction whose first operand is a general register
        # writes it (mfhi, movn, seleqz, the R6 three-operand mod/div/muh, ...).
        if self.register(destination):
            self._write(state, destination, None)

    def _apply_memory(
        self, state: FrameState, mnemonic: str, operands: list[str], memory: tuple[str, str]
    ) -> None:
        offset_text, base = memory
        offset = _parse_immediate(offset_text) if offset_text else 0
        indexed = bool(offset_text) and self.register(offset_text) is not None
        if mnemonic in _MIPS_LOADS and not indexed:
            width, signed = _MIPS_LOADS[mnemonic]
            self._write(state, operands[0], self._load(state, base, offset, width, signed))
            return
        if not mnemonic.startswith("s"):
            # Other loads (lwl, ldc1, lwxc1, ...): a general destination is
            # unknown; pref and cache write nothing.
            if mnemonic.startswith("l") and self.register(operands[0]):
                self._write(state, operands[0], None)
            return
        if indexed:
            # swxc1/sdxc1/suxc1: index plus base.
            self._store_unknown_address(state, offset_text, base)
            return
        if mnemonic in _MIPS_STORES and len(operands) == 2:
            self._store(
                state, base, offset, _MIPS_STORES[mnemonic], self._read(state, operands[0])
            )
            return
        if mnemonic in ("sc", "scd", "sce"):
            # The store-conditional writes a success flag to its source register.
            self._write(state, operands[0], None)
        if mnemonic in _MIPS_UNALIGNED_STORES:
            width = _MIPS_UNALIGNED_STORES[mnemonic]
            if offset is not None:
                self._store(state, base, offset - (width - 1), 2 * width - 1, None)
                return
        self._store(state, base, offset, _MIPS_OPAQUE_STORES.get(mnemonic), None)


# -- PowerPC 64 (ELFv2) -----------------------------------------------------------

# b, then an optional condition, an optional lr/ctr/tar target, the link bit
# and the absolute bit: every branch spelling (bl, bctrl, beqctrl, bdnzl,
# blr, bclrl...), and nothing else that starts with b (bpermd, brd, brw).
_PPC_BRANCH_RE = re.compile(
    r"b(dnzt|dnzf|dzt|dzf|dnz|dz|lt|le|eq|ge|gt|nl|ne|ng|so|ns|un|nu|c|t|f)?"
    r"(lr|ctr|tar)?(l)?(a)?"
)
_PPC_NO_GPR_WRITE_PREFIXES = ("st", "cmp", "tw", "td", "mt", "dcb", "icb", "cr", "mffs")
_PPC_NO_GPR_WRITE = frozenset(
    {
        "nop",
        "sync",
        "lwsync",
        "hwsync",
        "isync",
        "eieio",
        "ptesync",
        "msync",
        "mbar",
        "attn",
        "trap",
        "mcrf",
        "mcrfs",
        "mcrxr",
        "mcrxrx",
        "wait",
        "slbia",
        "tlbie",
        "tlbiel",
        "tlbsync",
        "rfid",
    }
)
# Mnemonic prefixes whose first operand is a floating-point or vector
# register; the bare number it is printed as names no general register.
_PPC_FLOAT_PREFIXES = ("f", "lf", "lxv", "lxs", "lv", "xs", "xv", "xx")
_PPC_FLOAT_TO_GPR = frozenset({"xsxexpdp", "xsxsigdp"})
_PPC_LOADS = {
    "ld": (8, False),
    "lwz": (4, False),
    "lwa": (4, True),
    "lhz": (2, False),
    "lha": (2, True),
    "lbz": (1, False),
}
_PPC_STORES = {"std": 8, "stw": 4, "sth": 2, "stb": 1}
_PPC_OPAQUE_STORES = {"stfd": 8, "stfs": 4, "stq": 16, "stxsd": 8, "stxssp": 4, "stxv": 16}
_PPC_INDEXED_STORE_WIDTHS = {
    "stdx": 8,
    "stwx": 4,
    "sthx": 2,
    "stbx": 1,
    "stdbrx": 8,
    "stwbrx": 4,
    "sthbrx": 2,
    "stfdx": 8,
    "stfsx": 4,
    "stfiwx": 4,
    "stdcx": 8,
    "stwcx": 4,
    "sthcx": 2,
    "stbcx": 1,
    "stvx": 16,
    "stxvx": 16,
    "stxvd2x": 16,
    "stxvw4x": 16,
}


def _ppc_compute(operation: str, a: int, b: int) -> int | None:
    """One PowerPC integer operation on unsigned 64-bit operands."""
    a &= _MASK64
    b &= _MASK64
    if operation == "add":
        return a + b
    if operation == "sub":
        return a - b
    if operation == "subf":
        return b - a
    if operation == "and":
        return a & b
    if operation == "or":
        return a | b
    if operation == "xor":
        return a ^ b
    if operation == "mullw":
        return _signed(a, 32) * _signed(b, 32)
    if operation in ("mulld", "mulli"):
        return a * b
    if operation == "sld":
        shift = b & 127
        return 0 if shift >= 64 else a << shift
    if operation == "srd":
        shift = b & 127
        return 0 if shift >= 64 else a >> shift
    if operation == "srad":
        shift = b & 127
        return _signed(a, 64) >> min(shift, 63)
    if operation == "slw":
        shift = b & 63
        return 0 if shift >= 32 else ((a & _MASK32) << shift) & _MASK32
    if operation == "srw":
        shift = b & 63
        return 0 if shift >= 32 else (a & _MASK32) >> shift
    if operation == "sraw":
        shift = b & 63
        return _signed(a, 32) >> min(shift, 31)
    if operation == "srawi":
        return _signed(a, 32) >> (b & 31)
    if operation == "sradi":
        return _signed(a, 64) >> (b & 63)
    if operation == "sldi":
        return a << (b & 63)
    if operation == "srdi":
        return a >> (b & 63)
    if operation == "slwi":
        return (a << (b & 31)) & _MASK32
    if operation == "srwi":
        return (a & _MASK32) >> (b & 31)
    if operation == "clrldi":
        return a & ((1 << (64 - (b & 63))) - 1)
    if operation == "clrlwi":
        return a & ((1 << (32 - (b & 31))) - 1)
    return None


_PPC_REGISTER_FORMS = frozenset(
    {
        "add",
        "sub",
        "subf",
        "and",
        "or",
        "xor",
        "mullw",
        "mulld",
        "sld",
        "srd",
        "srad",
        "slw",
        "srw",
        "sraw",
    }
)
_PPC_IMMEDIATE_SHIFTS = frozenset(
    {"srawi", "sradi", "sldi", "srdi", "slwi", "srwi", "clrldi", "clrlwi", "mulli"}
)


class Ppc64Model(_LoadStoreModel):
    """The 64-bit PowerPC (ELFv2) register model and instruction semantics.

    Text-based over nyxstone instruction text, which prints GPRs as bare
    numbers or ``r``-prefixed names; both map to the operand model's
    ``r``-families. Two PowerPC spelling rules matter for values: in the
    offset-form arithmetic (``addi``, ``addis``, ``li``) and in a memory
    operand's base a register 0 means the literal zero, not r0's value,
    while every other instruction (``ori``, ``mr``, ``add``) reads r0 like
    any register. The frame is addressed through ``r1`` with pre-indexed
    updates (``stdu 1, -80(1)`` both stores the old sp and moves it; the
    update forms move whichever base register they name), and through
    registers derived from it (``mr 31, 1``). ``mflr``/``mtlr``/``mtctr``
    move the special registers, whose values this model does not track.
    Every instruction whose first operand is a general register writes it
    unless it is known not to (stores, branches, compares, traps, moves to
    special registers, cache and synchronisation operations, and the
    floating-point and vector forms whose first operand is not a GPR).
    """

    frame_bases = frozenset({"r1"})
    frame_base = "r1"
    zero_bases = frozenset({"r0"})
    instruction_stride = 4

    def __init__(self) -> None:
        super().__init__()
        self.call_clobbered = tuple(sorted(PPC64_ELFV2.caller_saved))

    def register(self, name: str) -> tuple[str, int] | None:
        token = name.strip().lower()
        if token.startswith("r") and token[1:].isdigit():
            number = int(token[1:])
        elif token.isdigit():
            number = int(token)
        else:
            return None
        if 0 <= number <= 31:
            return (f"r{number}", 8)
        return None

    def call_kind(self, mnemonic: str) -> str | None:
        lowered = mnemonic.strip().lower().rstrip("+-")
        match = _PPC_BRANCH_RE.fullmatch(lowered)
        if not match:
            return None
        condition, target, link, _ = match.groups()
        if link:
            return "call"
        if condition is None and target in (None, "ctr"):
            return "tail"
        return None

    def _offset_form_source(self, state: FrameState, name: str):
        """A source register of addi/addis: register 0 is the literal zero."""
        info = self.register(name)
        if info and info[0] == "r0":
            return 0
        return self._read(state, name)

    @staticmethod
    def _writes_gpr(mnemonic: str) -> bool:
        if mnemonic in _PPC_NO_GPR_WRITE or _PPC_BRANCH_RE.fullmatch(mnemonic):
            return False
        if mnemonic.startswith(_PPC_NO_GPR_WRITE_PREFIXES):
            return False
        return not (mnemonic.startswith(_PPC_FLOAT_PREFIXES) and mnemonic not in _PPC_FLOAT_TO_GPR)

    def step(
        self,
        state: FrameState,
        text: str,
        leaves_function: bool = True,
        address_span: tuple[int, int] | None = None,
    ) -> None:
        if self.apply_branch(state, text, leaves_function):
            return
        mnemonic, operands = self._operands(text)
        # Record forms (`add.`, `andi.`) also set CR0, which is not modelled.
        base_mnemonic = mnemonic.rstrip("+-").rstrip(".")
        if base_mnemonic in ("sc", "scv"):
            self.clobber_call_registers(state)
            return
        if not operands:
            return
        if self._apply_memory(state, base_mnemonic, operands):
            return
        if not self._writes_gpr(base_mnemonic):
            return
        destination = operands[0]
        if base_mnemonic in ("li", "lis") and len(operands) == 2:
            immediate = _parse_immediate(operands[1])
            if immediate is not None and base_mnemonic == "lis":
                immediate = _sext32((immediate & 0xFFFF) << 16)
            self._write(state, destination, immediate)
            return
        if base_mnemonic in ("addi", "addis") and len(operands) == 3:
            immediate = _parse_immediate(operands[2])
            source = self._offset_form_source(state, operands[1])
            if immediate is not None and base_mnemonic == "addis":
                immediate = _sext32((immediate & 0xFFFF) << 16)
            value = None if immediate is None else self._add(source, immediate & _MASK64)
            self._write(state, destination, value)
            return
        if (
            base_mnemonic in ("ori", "oris", "xori", "xoris", "andi", "andis")
            and len(operands) == 3
        ):
            immediate = _parse_immediate(operands[2])
            source = self._read(state, operands[1])
            if immediate is None or not isinstance(source, int):
                self._write(state, destination, None)
                return
            immediate &= 0xFFFF
            if base_mnemonic.endswith("s"):
                immediate <<= 16
            operation = {"o": "or", "x": "xor", "a": "and"}[base_mnemonic[0]]
            self._write(state, destination, _ppc_compute(operation, source, immediate))
            return
        if base_mnemonic == "mr" and len(operands) == 2:
            self._write(state, destination, self._read(state, operands[1]))
            return
        if base_mnemonic in ("extsb", "extsh", "extsw", "neg", "not") and len(operands) == 2:
            source = self._read(state, operands[1])
            if not isinstance(source, int):
                value = None
            elif base_mnemonic == "neg":
                value = -source
            elif base_mnemonic == "not":
                value = ~source
            else:
                value = _signed(source, {"extsb": 8, "extsh": 16, "extsw": 32}[base_mnemonic])
            self._write(state, destination, value)
            return
        if base_mnemonic in _PPC_REGISTER_FORMS and len(operands) == 3:
            left = self._read(state, operands[1])
            right = self._read(state, operands[2])
            if isinstance(left, int) and isinstance(right, int):
                value = _ppc_compute(base_mnemonic, left, right)
            elif base_mnemonic == "add":
                value = self._add(left, right)
            elif base_mnemonic == "sub":
                value = self._subtract(left, right)
            elif base_mnemonic == "subf":
                value = self._subtract(right, left)
            else:
                value = None
            self._write(state, destination, value)
            return
        if base_mnemonic in _PPC_IMMEDIATE_SHIFTS and len(operands) == 3:
            source = self._read(state, operands[1])
            immediate = _parse_immediate(operands[2])
            value = (
                _ppc_compute(base_mnemonic, source, immediate)
                if isinstance(source, int) and immediate is not None
                else None
            )
            self._write(state, destination, value)
            return
        if base_mnemonic == "lmw" or base_mnemonic.startswith("lsw"):
            # Load multiple/string: rT through r31 (lsw* may wrap; drop all).
            first = self.register(destination)
            start = int(first[0][1:]) if first and base_mnemonic == "lmw" else 0
            for number in range(start, 32):
                self._write(state, f"r{number}", None)
            return
        if self.register(destination):
            self._write(state, destination, None)

    def _apply_memory(self, state: FrameState, mnemonic: str, operands: list[str]) -> bool:
        """Apply a load or store; False when ``mnemonic`` is neither."""
        is_store = mnemonic.startswith("st") or mnemonic in ("dcbz", "dcbzl")
        is_load = (
            mnemonic.startswith("l")
            and mnemonic not in ("li", "lis", "lwsync")
            and not mnemonic.startswith(("lmw", "lsw"))
        )
        if not (is_store or is_load):
            return False
        memory = self._memory(operands[-1])
        if memory is None:
            if mnemonic in ("dcbz", "dcbzl") and len(operands) == 2:
                operands = ["", *operands]
            if len(operands) == 3:
                self._apply_indexed(state, mnemonic, operands, is_store)
                return True
            if is_store:
                _frame_drop_all(state, self.frame_base)
                return True
            return False
        offset_text, base = memory
        offset = _parse_immediate(offset_text) if offset_text else 0
        update = mnemonic.endswith("u")
        root = mnemonic[:-1] if update else mnemonic
        before = self._read(state, base) if update else None
        if is_load:
            value = None
            if root in _PPC_LOADS:
                width, signed = _PPC_LOADS[root]
                value = self._load(state, base, offset, width, signed)
            if update:
                self._write(state, base, self._add(before, offset))
            if not mnemonic.startswith(_PPC_FLOAT_PREFIXES):
                self._write(state, operands[0], value)
                first = self.register(operands[0])
                if root == "lq" and first:
                    # Load quadword fills an even/odd register pair.
                    self._write(state, f"r{int(first[0][1:]) + 1}", None)
            return True
        value = None
        if root in _PPC_STORES:
            width = _PPC_STORES[root]
            value = self._read(state, operands[0])
        elif mnemonic == "stmw":
            first = self.register(operands[0])
            width = 4 * (32 - int(first[0][1:])) if first else None
        else:
            width = _PPC_OPAQUE_STORES.get(root)
        self._store(state, base, offset, width, value)
        if update:
            self._write(state, base, self._add(before, offset))
        return True

    def _apply_indexed(
        self, state: FrameState, mnemonic: str, operands: list[str], is_store: bool
    ) -> None:
        """An X-form access ``rT, rA, rB``: the address is (rA|0) + rB."""
        _, base, index = operands[0], operands[1], operands[2]
        update = mnemonic.removesuffix("x").endswith("u")
        address = self._add(self._offset_form_source(state, base), self._read(state, index))
        if is_store:
            width = _PPC_INDEXED_STORE_WIDTHS.get(mnemonic.replace("ux", "x"))
            if isinstance(address, tuple) and width is not None:
                _frame_store(state, self.frame_base, address[1], width, None)
            elif (
                isinstance(address, tuple)
                or state.sp_adjustment is None
                or any(isinstance(self._read(state, name), tuple) for name in (base, index))
            ):
                _frame_drop_all(state, self.frame_base)
        elif self.register(operands[0]) and not mnemonic.startswith(_PPC_FLOAT_PREFIXES):
            self._write(state, operands[0], None)
        if update:
            self._write(state, base, address)


X86_64_MODEL = X86_64Model()
# The Microsoft x64 convention's exact volatile set (rsi and rdi survive a
# Win64 call), used when the binary's format names the OS.
X86_64_WIN_MODEL = X86_64Model()
X86_64_WIN_MODEL.call_clobbered = tuple(
    sorted(name for name in WIN64.caller_saved if not name.startswith("xmm"))
)
I386_MODEL = I386Model()
# The PE variant: a Windows callee may pop its own arguments.
I386_PE_MODEL = I386Model()
I386_PE_MODEL.callee_may_pop = True
ARM64_MODEL = Arm64Model()


class Arm64ECModel(Arm64Model):
    """The AArch64 model under the ARM64EC convention.

    The instructions are AArch64; the call clobbers are ARM64EC's, and a
    call through the checker register (``blr x9``, the documented call
    checker sequence) preserves what Microsoft's document says the checkers
    preserve, so the arguments survive to the real call through x11. The
    checker call is never a call site of its own.
    """

    call_clobbered = tuple(sorted(ARM64EC.caller_saved))

    def is_helper_call(self, text: str) -> bool:
        parts = text.split()
        return len(parts) == 2 and parts[0].lower() == "blr" and parts[1].lower() == ARM64EC_CALL_CHECKER_REGISTER

    def apply_branch(self, state: FrameState, text: str, leaves_function: bool) -> bool:
        if self.is_helper_call(text):
            for name in self.call_clobbered:
                if name not in ARM64EC_CALL_CHECKER_PRESERVED:
                    state.invalidate(name)
            return True
        return super().apply_branch(state, text, leaves_function)


ARM64EC_MODEL = Arm64ECModel()
ARM32_MODEL = Arm32Model(thumb=True)
ARM32_ARM_MODEL = Arm32Model(thumb=False)
RISCV64_MODEL = Riscv64Model()
MIPS64_MODEL = MipsModel(bits=64)
MIPS32_MODEL = MipsModel(bits=32)
PPC64_MODEL = Ppc64Model()
MIPS64_BE_MODEL = MipsModel(bits=64)
MIPS64_BE_MODEL.big_endian = True
MIPS32_BE_MODEL = MipsModel(bits=32)
MIPS32_BE_MODEL.big_endian = True
PPC64_BE_MODEL = Ppc64Model()
PPC64_BE_MODEL.big_endian = True

# ---------------------------------------------------------------------------
# Traversals: the shared straight-line pass and the CFG dataflow.
# ---------------------------------------------------------------------------


def interpret(lines: list[str], model: ArchModel) -> FrameState:
    """Run the straight-line forward pass over one function's assembly lines."""
    state = FrameState(model)
    for line in lines[:MAX_INSTRUCTIONS]:
        text = line.strip()
        if not text:
            continue
        model.step(state, text)
    return state


def _block_line_spans(blocks: list[dict], lines: list[str]) -> list[tuple[int, int]] | None:
    """Map each CFG block to its [start, end) slice of the assembly lines.

    Returns None unless the blocks tile the text exactly: every block must
    carry a positive instruction count, the counts must add up to the line
    count, and no line may be blank (a blank line shifts every following
    block's correspondence). A mismatch means the CFG and the listing
    describe different functions, and analyzing one against the other would
    attribute instructions to blocks they do not belong to.
    """
    if not blocks:
        return None
    spans: list[tuple[int, int]] = []
    cursor = 0
    for block in blocks:
        count = block.get("instructions")
        if not isinstance(count, int) or count <= 0:
            return None
        spans.append((cursor, cursor + count))
        cursor += count
    if cursor != len(lines) or any(not line.strip() for line in lines):
        return None
    return spans


def _line_address_spans(
    model: ArchModel,
    lines: list[str],
    blocks: list[dict],
    spans: list[tuple[int, int]],
    instruction_lengths: list[int] | None,
) -> tuple[list[tuple[int, int]] | None, str]:
    """Reconstruct each assembly line's (start, end) address, or refuse.

    The CFG blocks carry their start and end VAs and the disassembler
    exports per-instruction lengths (``instruction_lengths``, aligned
    one-to-one with the assembly lines); a line's address is its block's
    start VA plus the strides of the lines before it in that block. On a
    model with a fixed instruction stride (ARM64's 4-byte word) the
    exported lengths may be absent and the stride serves instead.

    Returns ``(address_spans, reason)``. ``reason`` names a refusal so the
    caller can count it rather than stay silent: ``"no_addresses"`` when a
    block carries no usable start/end VAs (or the lengths array does not
    align with the listing), ``"extent_mismatch"`` when a block's extent
    contradicts the strides its lines claim to cover. Any disagreement
    refuses the whole function: a wrong address here would fold into a
    confidently wrong pointer, which is worse than no pointer.
    """
    if len(blocks) != len(spans):
        return None, "no_addresses"
    strides: list[int] | None = None
    if isinstance(instruction_lengths, list) and len(instruction_lengths) == len(lines):
        strides = instruction_lengths
    result: list[tuple[int, int]] = []
    for block, (start, end) in zip(blocks, spans):
        try:
            block_start = int(str(block.get("start")), 16)
            block_end = int(str(block.get("end")), 16)
        except (TypeError, ValueError):
            return None, "no_addresses"
        count = end - start
        extent = block_end - block_start
        if strides is not None:
            block_strides = strides[start:end]
        else:
            stride = model.instruction_stride
            if stride is None:
                # Variable-length encodings cannot be located without the
                # exported lengths.
                return None, "no_addresses"
            block_strides = [stride] * count
        if extent <= 0 or sum(block_strides) != extent:
            return None, "extent_mismatch"
        address = block_start
        for stride in block_strides:
            result.append((address, address + stride))
            address += stride
    if len(result) != len(lines):
        return None, "no_addresses"
    return result, "ok"


def _cfg_spans_and_graph(
    lines: list[str], blocks: list[dict], edges: list[dict]
) -> tuple[list[tuple[int, int]], list[list[int]], list[list[int]]]:
    """Return (block→line spans, successors, predecessors) for one function.

    Raises ValueError unless the blocks tile the text exactly: a mismatch
    means the CFG and the listing describe different functions, and analyzing
    one against the other would attribute instructions to blocks they do not
    belong to. Every edge endpoint is range-checked: an out-of-range ``src``
    would index another block's successor list (or raise), silently rewiring
    the graph the pass reasons over.
    """
    spans = _block_line_spans(blocks, lines)
    if spans is None:
        raise ValueError("CFG blocks do not tile the assembly text")
    block_count = len(blocks)
    successors: list[list[int]] = [[] for _ in range(block_count)]
    for edge in edges:
        src, dst = edge.get("src"), edge.get("dst")
        if (
            isinstance(src, int)
            and isinstance(dst, int)
            and 0 <= src < block_count
            and 0 <= dst < block_count
            and dst not in successors[src]
        ):
            successors[src].append(dst)
    for block_index in range(block_count):
        successors[block_index].sort()
    predecessors: list[list[int]] = [[] for _ in range(block_count)]
    for src, dsts in enumerate(successors):
        for dst in dsts:
            predecessors[dst].append(src)
    return spans, successors, predecessors


class _PadFlow(NamedTuple):
    """How the unwinder enters the blocks of one function.

    ``sources`` maps a landing pad's block to the blocks whose last
    instruction is a call that can throw into it, ``targets`` is the reverse,
    and ``unlisted`` holds the pads that something else may enter as well.
    """

    sources: dict[int, list[int]]
    targets: dict[int, list[int]]
    unlisted: frozenset[int]


def _split_at_landing_pads(
    blocks: list[dict],
    edges: list[dict],
    spans: list[tuple[int, int]],
    address_spans: list[tuple[int, int]] | None,
    landing_pads: list[dict] | None,
) -> tuple[list[dict], list[dict], _PadFlow | None]:
    """Cut the blocks so that landing pads can be entered with the right state.

    An exception leaves a block at the call that throws, not at its end. Each
    block is cut behind such a call, so the state a pad receives is the out
    state of a block: the one in which the call has just made the caller-saved
    registers unknown, and in which later instructions have not run. A pad
    inside a block starts a block here too. The graph in the metadata keeps
    its blocks. Without pads, or without the addresses to place them, blocks
    and edges come back as they are.
    """
    if not landing_pads or address_spans is None:
        return blocks, edges, None
    line_at = {start: line for line, (start, _end) in enumerate(address_spans)}
    pads: dict[int, tuple[list[int], bool]] = {}
    cuts: set[int] = set()
    for pad in landing_pads:
        line = line_at.get(int(pad["address"], 16))
        if line is None:
            continue
        calls = [line_at.get(int(call, 16)) for call in pad["calls"]]
        placed = [call for call in calls if call is not None]
        pads[line] = (placed, bool(pad.get("unlisted_entry")) or len(placed) != len(calls))
        cuts.add(line)
        cuts.update(call + 1 for call in placed)
    ordered = sorted(cuts)
    pieces: list[dict] = []
    first_piece: list[int] = []
    last_piece: list[int] = []
    begins: list[int] = []
    flow_edges: list[dict] = []
    for start, end in spans:
        first_piece.append(len(pieces))
        inner = ordered[bisect_right(ordered, start) : bisect_left(ordered, end)]
        limits = [start, *inner, end]
        for low, high in pairwise(limits):
            if low != start:
                flow_edges.append({"src": len(pieces) - 1, "dst": len(pieces)})
            begins.append(low)
            pieces.append({"instructions": high - low})
        last_piece.append(len(pieces) - 1)
    for edge in edges:
        src, dst = edge.get("src"), edge.get("dst")
        if (
            isinstance(src, int)
            and isinstance(dst, int)
            and 0 <= src < len(blocks)
            and 0 <= dst < len(blocks)
        ):
            flow_edges.append({"src": last_piece[src], "dst": first_piece[dst]})
    sources: dict[int, list[int]] = {}
    targets: dict[int, list[int]] = {}
    unlisted = set()
    for line, (calls, other) in sorted(pads.items()):
        pad = bisect_right(begins, line) - 1
        if other:
            unlisted.add(pad)
        for call in calls:
            piece = bisect_right(begins, call) - 1
            sources.setdefault(pad, []).append(piece)
            targets.setdefault(piece, []).append(pad)
    return pieces, flow_edges, _PadFlow(sources, targets, frozenset(unlisted))


def _followed_landing_pads(model: ArchModel, cfg: dict) -> list[dict] | None:
    """The landing pads of a graph, for the models that can enter them.

    On i386 the unwinder also takes the arguments a call pushed off the
    stack, by an amount this pass does not read. The i386 model follows the
    stack pointer through every push, so it keeps to the ordinary edges.
    """
    if not isinstance(model, (X86_64Model, Arm64Model)):
        return None
    return cfg.get("landing_pads")


def _block_in_state(
    model: ArchModel,
    block_index: int,
    predecessors: list[list[int]],
    out_states: list[FrameState | None],
    pads: _PadFlow | None = None,
) -> FrameState | None:
    """Join the visited predecessors' out-states into one block's in-state.

    Block 0 always joins the function entry state, which knows nothing, in
    with its predecessors: control reaches the entry block along the entry
    path as well as along any back edge, so a value the loop body writes is
    not established on the first iteration and must not survive the join. A
    non-entry block whose predecessors have not produced an out-state yet
    returns None and is retried later by the worklist.

    A landing pad also joins the out-states of the calls that throw into it.
    The unwinder restores the callee-saved registers and the stack pointer to
    what the call had and passes the exception in caller-saved registers,
    which the call has made unknown. A pad with an entry nothing is known
    about joins the state that knows nothing, like block 0.
    """
    unknown_entry = block_index == 0 or (pads is not None and block_index in pads.unlisted)
    state: FrameState | None = FrameState(model) if unknown_entry else None
    incoming = predecessors[block_index]
    if pads is not None and block_index in pads.sources:
        incoming = [*incoming, *pads.sources[block_index]]
    for pred in incoming:
        pred_out = out_states[pred]
        if pred_out is None:
            continue
        if state is None:
            state = FrameState(model)
            state.registers = RegisterFile(pred_out.registers, touched=getattr(pred_out.registers, "touched", None))
            state.slots = dict(pred_out.slots)
            state.written = set(pred_out.written)
            state.xmm_pairs = dict(pred_out.xmm_pairs)
            state.sp_adjustment = pred_out.sp_adjustment
        else:
            state.joined_with(pred_out)
    return state


def _block_terminator_position(
    model: ArchModel, lines: list[str], start: int, end: int
) -> int:
    """The line a block's control transfer sits on.

    Every block's last line is its terminator, except on a delay-slot
    architecture where the slot can occupy the final line and the transfer
    sits just before it.
    """
    if model.delay_slot and end - start >= 2:
        parts = lines[end - 2].strip().split(None, 1)
        if parts and model.has_delay_slot(parts[0]):
            return end - 2
    return end - 1


def _step_line(
    model: ArchModel,
    state: FrameState,
    lines: list[str],
    position: int,
    block_end: int,
    leaves_function: bool,
    address_spans: list[tuple[int, int]] | None,
    call_pops: dict[int, int] | None = None,
    sources: PointerSources | None = None,
) -> int:
    """Step one instruction, applying a delay slot first; returns lines used.

    On a delay-slot architecture the instruction after a control transfer
    executes before the transfer takes effect, so it is stepped first and
    the caller skips it. Every other architecture steps one line.
    """
    text = lines[position].strip()
    if not text:
        return 1
    if model.delay_slot and position + 1 < block_end:
        parts = text.split(None, 1)
        slot_text = lines[position + 1].strip()
        if parts and slot_text and model.has_delay_slot(parts[0]):
            model.step(
                state,
                slot_text,
                leaves_function=True,
                address_span=address_spans[position + 1] if address_spans else None,
            )
            model.step(
                state,
                text,
                leaves_function=leaves_function,
                address_span=address_spans[position] if address_spans else None,
            )
            return 2
    if call_pops:
        state.call_pop = call_pops.get(position)
    state.read_sources(sources, position)
    model.step(
        state,
        text,
        leaves_function=leaves_function,
        address_span=address_spans[position] if address_spans else None,
    )
    return 1


def _converge_over_cfg(
    lines: list[str],
    model: ArchModel,
    blocks: list[dict],
    edges: list[dict],
    address_spans: list[tuple[int, int]] | None = None,
    call_pops: dict[int, int] | None = None,
    sources: PointerSources | None = None,
    pads: _PadFlow | None = None,
) -> (
    tuple[list[tuple[int, int]], list[list[int]], list[list[int]], list[FrameState | None]] | None
):
    """Iterate the function's blocks to a fixed point over the CFG.

    The worklist starts at block 0 and follows the CFG's edges, so
    unreachable blocks never contribute values. A block's in-state is the
    join of its visited predecessors' out-states (the join's identity is the
    unconstrained state, not the empty one); when out-states stop changing
    the pass has reached its fixed point. Blocks are limited to
    ``MAX_BLOCK_VISITS`` visits — conflicting values go unknown within a few
    rounds, but a change propagates along every intra-function branch edge,
    so a long function reaches its fixed point over many revisit waves and
    the cap is the backstop for the pathological remainder. Returning None
    (rather than a half-converged state) keeps such a function's residue out
    of every result built on this pass.

    ``pads`` comes from :func:`_split_at_landing_pads` together with the
    blocks and edges, and makes the landing pads reachable. They stay out of
    the returned successors and predecessors: a throw is no way out of the
    block for the terminator to be judged by.

    Returns the block→line spans, the successor and predecessor lists and
    the final out-state per block (None for blocks never reached), or None
    when the iteration cap was hit. Raises ValueError when the blocks do not
    tile the assembly text.
    """
    spans, successors, predecessors = _cfg_spans_and_graph(lines, blocks, edges)
    block_count = len(blocks)
    out_states: list[FrameState | None] = [None] * block_count
    visits = [0] * block_count
    worklist = [0] if pads is None else sorted(pads.unlisted | {0})
    while worklist:
        if pads is None:
            index = worklist.pop()
        else:
            # A pad collects the states of many calls. Taking the lowest block
            # first lets those settle, which keeps the pad within its visits.
            index = heappop(worklist)
        visits[index] += 1
        if visits[index] > MAX_BLOCK_VISITS:
            return None
        state = _block_in_state(model, index, predecessors, out_states, pads)
        if state is None:
            # A non-entry block queued before any predecessor ran: retried
            # when one lands.
            visits[index] -= 1
            continue
        start, end = spans[index]
        # A tail-kind terminator clobbers only when it leaves the function:
        # an outgoing edge means the branch stays inside, no edge means the
        # target is outside the window (tail call) or unresolvable
        # (indirect), and both are treated as leaving. Only the block's last
        # line can be its terminator; earlier lines default to the
        # conservative reading.
        block_leaves_function = not successors[index]
        terminator_position = _block_terminator_position(model, lines, start, end)
        position = start
        while position < end:
            position += _step_line(
                model,
                state,
                lines,
                position,
                end,
                block_leaves_function if position == terminator_position else True,
                address_spans,
                call_pops,
                sources,
            )
        previous = out_states[index]
        if (
            previous is None
            or previous.registers != state.registers
            or previous.slots != state.slots
            or previous.written != state.written
            or previous.sp_adjustment != state.sp_adjustment
        ):
            out_states[index] = state
            following = successors[index]
            if pads is not None and index in pads.targets:
                following = [*following, *pads.targets[index]]
            for successor in following:
                if successor in worklist:
                    continue
                if pads is None:
                    worklist.append(successor)
                else:
                    heappush(worklist, successor)
    return spans, successors, predecessors, out_states


def interpret_over_cfg(
    lines: list[str],
    model: ArchModel,
    blocks: list[dict],
    edges: list[dict],
) -> FrameState | None:
    """Iterate the function's blocks to a fixed point; None when the cap is hit.

    The state returned is the join over the reachable exit blocks'
    out-states: what holds at every way out of the function. That is the
    right aggregate for a caller that needs a value guaranteed to hold at
    exit, and the wrong one for construction evidence — a string rebuilt for
    a second purpose on another path is gone from every exit's state, so
    string recovery uses :func:`harvest_strings_over_cfg` instead.

    Blocks with no successor (ret/trap/unresolved jumps) are the exits; when
    every block has one - a loop back to the top that leaves the function
    only through a call or a trap - the join runs over every visited block
    instead, which keeps only what holds everywhere in the function.

    Raises ValueError when the blocks do not tile the assembly text; callers
    are expected to check that first and pick their own fallback.
    """
    converged = _converge_over_cfg(lines, model, blocks, edges)
    if converged is None:
        return None
    _, successors, _, out_states = converged
    exits = [i for i in range(len(blocks)) if out_states[i] is not None and not successors[i]]
    if not exits:
        exits = [i for i in range(len(blocks)) if out_states[i] is not None]
    result: FrameState | None = None
    for index in exits:
        exit_state = out_states[index]
        if result is None:
            result = FrameState(model)
            result.registers = RegisterFile(exit_state.registers, touched=getattr(exit_state.registers, "touched", None))
            result.slots = dict(exit_state.slots)
            result.written = set(exit_state.written)
            result.xmm_pairs = dict(exit_state.xmm_pairs)
            result.sp_adjustment = exit_state.sp_adjustment
        else:
            result.joined_with(exit_state)
    # Reaching here means the pass converged, so an absent result is a
    # function nothing was learned about, not a cap hit. Those are two
    # different outcomes to the caller, so this returns an empty state.
    return result if result is not None else FrameState(model)


def harvest_strings_over_cfg(
    lines: list[str],
    model: ArchModel,
    blocks: list[dict],
    edges: list[dict],
    pads: _PadFlow | None = None,
) -> list[dict] | None:
    """Recover the strings a function constructs at any reachable program point.

    Runs the same converged dataflow as :func:`interpret_over_cfg`, but reads
    the result out of every reachable block's out-state instead of one
    exit-aggregated picture. A string a function assembles on one path is
    evidence of construction even when a later merge sees the slot reused for
    something else on another path: the reuse makes the slot unknown from the
    merge onward, so an exit-aggregated reading loses the earlier
    construction, while the block whose state completed it still holds it.
    Unreachable blocks have no out-state and contribute nothing, and values
    conflicting at a merge go unknown exactly as before, so nothing downstream
    of a conflict can complete a run.

    Reading every block's state sees one string several times over, because a
    string assembled across block boundaries is complete to a different length
    in each of them. Those partial readings are dropped
    (:func:`_drop_partial_runs`) so a function reports the string it built, not
    the block layout it built it in.

    Returns None when the iteration cap was hit. Raises ValueError when the
    blocks do not tile the assembly text.
    """
    converged = _converge_over_cfg(lines, model, blocks, edges, pads=pads)
    if converged is None:
        return None
    _, _, _, out_states = converged
    runs: list[tuple[str, int, bytes]] = []
    seen_runs: set[tuple[str, int, bytes]] = set()
    for state in out_states:
        if state is None:
            continue
        for run in iter_frame_runs(state):
            if run in seen_runs:
                continue
            seen_runs.add(run)
            runs.append(run)
    return _decode_runs(iter(_drop_partial_runs(runs)))


# ---------------------------------------------------------------------------
# Call-site constant-argument recovery.
# ---------------------------------------------------------------------------

# The argument registers live in blint.lib.abi's table, one record per
# calling convention; argument_registers resolves a binary's record from
# its format, architecture and ELF evidence.

# ---------------------------------------------------------------------------
# Pure thunks: the machine outliner's OUTLINED_FUNCTION_* and hand-written
# forwarders. A call into one is reported as a call to its final callee, with
# the thunk's instructions stepped over the caller's state.
# ---------------------------------------------------------------------------

THUNK_MAX_PREP = 4

_ARM64_THUNK_PREP = re.compile(r"^(?:mov|movz|movk|fmov|nop|adrp)\b", re.IGNORECASE)
_X86_THUNK_PREP = re.compile(r"^(?:mov|nop)\b", re.IGNORECASE)


def _is_thunk_prep(prep: list[str], is_arm64: bool) -> bool:
    """True when every prep line is a register move or constant load.

    ARM64 also accepts the ``adrp`` + ``add`` address pair (an ``add`` only
    directly after an ``adrp``); x86 accepts ``xor`` of a register with
    itself, the zeroing idiom. A memory operand is never accepted.
    """
    previous = ""
    for line in prep:
        if "[" in line:
            return False
        parts = line.split(None, 1)
        mnemonic = parts[0].lower() if parts else ""
        if is_arm64:
            if not (_ARM64_THUNK_PREP.match(line) or (mnemonic == "add" and previous == "adrp")):
                return False
        elif not _X86_THUNK_PREP.match(line):
            match = _XOR_SELF_RE.match(line)
            if not match or match.group(1).lower() != match.group(2).lower():
                return False
        previous = mnemonic
    return True


def _thunk_tail_callee(func_data: dict, last_index: int) -> str | None:
    """The named callee of a function's last-line tail branch, if resolved."""
    for entry in func_data.get("direct_call_targets") or []:
        if not isinstance(entry, dict) or entry.get("kind") != "tailcall":
            continue
        if entry.get("site_index") != last_index:
            continue
        name = str(entry.get("target_name") or "").strip()
        operand = " ".join(str(entry.get("raw_operand") or "").split()).lower()
        # A name that is just the operand echoed back is the disassembler's
        # stand-in for an unresolved numeric target, not a resolution.
        if name and " ".join(name.split()).lower() != operand:
            return name
    return None


def pure_thunk_map(
    disassembled_functions: dict | None,
    arch_target: str,
    pointers: ObjectPointers | None = None,
) -> dict[int, dict]:
    """``{thunk start address: facts}`` for the local pure thunks.

    A pure thunk is at most :data:`THUNK_MAX_PREP` register-move or
    constant-load instructions followed by one unconditional immediate tail
    branch to a callee the disassembler named. It has a single path, so a
    call into it can be resolved through it. Facts carry the thunk's
    ``name``, its final ``callee``, the ``prep`` lines and their
    ``prep_spans`` (virtual address ranges, for pc-relative folds), and for a
    COFF object the ``sources`` of the numbers in them. A
    conditional tail, a branch or a memory operand among the prep, or an
    unnamed callee keeps a function out of the map.
    """
    if not disassembled_functions:
        return {}
    lowered = (arch_target or "").lower()
    is_arm64 = "aarch64" in lowered or "arm64" in lowered
    if not is_arm64 and not any(
        marker in lowered for marker in ("x86_64", "x86-64", "amd64", "x64")
    ):
        return {}
    thunks: dict[int, dict] = {}
    for func_key, func_data in disassembled_functions.items():
        if not isinstance(func_data, dict):
            continue
        lines = [line.strip() for line in str(func_data.get("assembly") or "").split("\n")]
        lengths = func_data.get("instruction_lengths") or []
        if not 2 <= len(lines) <= THUNK_MAX_PREP + 1 or len(lengths) != len(lines):
            continue
        try:
            start = int(str(func_data.get("address")), 16)
        except (TypeError, ValueError):
            continue
        parts = lines[-1].split(None, 1)
        mnemonic = parts[0].lower() if parts else ""
        operand = parts[1].strip() if len(parts) > 1 else ""
        if mnemonic not in (("b",) if is_arm64 else ("jmp", "jmpq", "jmpl")):
            continue
        if _parse_immediate(operand.lstrip("#")) is None:
            continue
        callee = _thunk_tail_callee(func_data, len(lines) - 1)
        if not callee or not _is_thunk_prep(lines[:-1], is_arm64):
            continue
        prep_spans = []
        cursor = start
        for length in lengths[:-1]:
            prep_spans.append((cursor, cursor + int(length)))
            cursor += int(length)
        thunks[start] = {
            "name": str(func_data.get("name") or func_key),
            "callee": callee,
            "prep": lines[:-1],
            "prep_spans": prep_spans,
            "sources": pointers.sources(func_data) if pointers else None,
        }
    return thunks


def _state_after_thunk(model: ArchModel, state: FrameState, thunk: dict) -> FrameState:
    """A copy of ``state`` with the thunk's prep instructions stepped over it."""
    stepped = FrameState(model)
    stepped.registers = RegisterFile(state.registers, touched=getattr(state.registers, "touched", None))
    stepped.slots = dict(state.slots)
    stepped.written = set(state.written)
    stepped.xmm_pairs = dict(state.xmm_pairs)
    stepped.sp_adjustment = state.sp_adjustment
    for line, (text, span) in enumerate(zip(thunk["prep"], thunk["prep_spans"])):
        stepped.read_sources(thunk["sources"], line)
        model.step(stepped, text, address_span=span)
    return stepped


def argument_registers(
    binary_format: str,
    arch_target: str,
    evidence: AbiEvidence | None = None,
) -> tuple[str, ...] | None:
    """Integer argument register families for the ABI a binary was built for.

    The answer comes from :mod:`blint.lib.abi`'s table: the binary's format
    and architecture pick the convention (Win64 against SysV on x86-64,
    Apple's variadic variant on arm64), and the ELF ``e_flags`` word settles
    the variants the triple alone cannot (MIPS o32 against n64, the RISC-V
    float ABI). None means the binary's convention is not modelled and
    call-site arguments are not recoverable; an empty tuple means a
    modelled convention that passes every argument on the stack (i386
    cdecl and stdcall), whose arguments the stack rule carries instead.
    """
    convention, _ = resolve_convention(binary_format, arch_target, evidence)
    if convention is None:
        return None
    return convention.integer_argument_registers


def _callee_resolvers(
    direct_call_targets: list[dict] | None,
) -> tuple[dict, dict, dict, dict, dict[int, str]]:
    """Index the disassembler's resolved call targets for site resolution.

    Returns four maps: call and tail-transfer targets keyed by the emitting
    line (``site_index``), then the same keyed by operand text; plus each
    resolved site's hex ``target_address``, which is how a call into a pure
    thunk is recognised. The line key comes first because ARM branch
    operands are pc-relative (``bl #1280``), so one operand text can name
    different callees at different sites. The operand maps serve entries
    recorded without a line. A key that resolves
    to more than one name is refused: an unresolved callee is a legitimate
    result, a wrong one is not.
    """
    call_sites: dict[int, set[str]] = {}
    tail_sites: dict[int, set[str]] = {}
    call_operands: dict[str, set[str]] = {}
    tail_operands: dict[str, set[str]] = {}
    site_addrs: dict[int, str] = {}
    for entry in direct_call_targets or []:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("target_name") or "").strip()
        operand = " ".join(str(entry.get("raw_operand") or "").split()).lower()
        if not name or not operand:
            continue
        # A name that is just the operand echoed back (the disassembler's
        # stand-in for an unresolved numeric target) carries no resolution.
        if " ".join(name.split()).lower() == operand:
            continue
        is_tail = entry.get("kind") == "tailcall"
        site_index = entry.get("site_index")
        if isinstance(site_index, int):
            (tail_sites if is_tail else call_sites).setdefault(site_index, set()).add(name)
            address = entry.get("target_address")
            if address and isinstance(address, str):
                site_addrs.setdefault(site_index, address)
        (tail_operands if is_tail else call_operands).setdefault(operand, set()).add(name)
    return call_sites, tail_sites, call_operands, tail_operands, site_addrs


def _call_site_callee(
    model: ArchModel,
    text: str,
    call_sites: dict[int, set[str]],
    tail_sites: dict[int, set[str]],
    call_operands: dict[str, set[str]],
    tail_operands: dict[str, set[str]],
    is_last_line: bool,
    line_index: int | None = None,
) -> str | None:
    """Resolve one instruction's callee name from the disassembler's targets.

    Only instruction text the disassembler itself annotated is trusted: an
    operand that no target entry resolves to yields None (the callee is
    genuinely unknown), and the tail-branch forms (``jmp``/``b``/``br``)
    resolve only on the function's last line, which is the only place the
    disassembler annotates them — elsewhere they are ordinary branches and
    must not inherit a callee by operand coincidence.
    """
    parts = text.split(None, 1)
    if len(parts) < 2:
        return None
    kind = model.call_kind(parts[0])
    if kind is None:
        return None
    if kind == "tail" and not is_last_line:
        return None
    sites = tail_sites if kind == "tail" else call_sites
    operands = tail_operands if kind == "tail" else call_operands
    names = sites.get(line_index) if line_index is not None else None
    if not names:
        key = " ".join(parts[1].split()).lower()
        names = operands.get(key)
    if names and len(names) == 1:
        return next(iter(names))
    return None


_I386_IAT_OPERAND_RE = re.compile(rf"^(?:dword\s+ptr\s+)?\[\s*({_IMM})\s*\]$", re.IGNORECASE)
_I386_IAT_LOAD_RE = re.compile(
    rf"^mov\s+(e[a-z]{{2}})\s*,\s*dword\s+ptr\s+\[\s*({_IMM})\s*\]$", re.IGNORECASE
)
# Mnemonics whose first operand is read and not written.
_I386_FIRST_OPERAND_READS = frozenset({"push", "cmp", "test", "call", "jmp"})


def _i386_register_holds_one_slot(
    lines: list[str],
    model: ArchModel,
    position: int,
    block_start: int,
    register: str,
    writes: dict[str, bool],
) -> bool:
    """Whether ``call register`` at ``position`` can only reach one import slot.

    The disassembler names a register call from the last load it saw in
    listing order, which says nothing about other paths. A register that
    calls preserve qualifies when every instruction of the function writing
    it is a load of the same absolute address (a ``pop`` not fed by a
    ``push`` just before it restores the caller's value and does not count).
    A register calls clobber qualifies only when such a load precedes the
    call in its block with no other call in between. ``writes`` caches the
    first test per register.
    """
    if register in _I386_CALL_CLOBBERED:
        for index in range(position - 1, block_start - 1, -1):
            text = lines[index].strip().lower()
            match = _I386_IAT_LOAD_RE.match(text)
            if match and match.group(1) == register:
                return True
            mnemonic, _, operands = text.partition(" ")
            if mnemonic == "call" or mnemonic.startswith("j"):
                return False
            info = model.register(operands.split(",")[0])
            if info and info[0] == register and mnemonic not in _I386_FIRST_OPERAND_READS:
                return False
        return False
    if register not in writes:
        slots = set()
        previous = ""
        for line in lines:
            text = line.strip().lower()
            mnemonic, _, operands = text.partition(" ")
            info = model.register(operands.split(",")[0])
            written = info and info[0] == register and mnemonic not in _I386_FIRST_OPERAND_READS
            if mnemonic == "pop" and previous != "push":
                written = False
            if mnemonic == "xchg" and register in operands:
                written = True
            if written:
                match = _I386_IAT_LOAD_RE.match(text)
                slots.add(_parse_immediate(match.group(2)) if match else None)
            previous = mnemonic
        writes[register] = len(slots) == 1 and None not in slots
    return writes[register]


def _stated_by_target(direct_call_targets: list[dict] | None, field: str) -> dict:
    """What the call targets themselves state in a field, by line index."""
    return {
        entry["site_index"]: entry[field]
        for entry in direct_call_targets or []
        if isinstance(entry, dict) and field in entry and "site_index" in entry
    }


def _i386_call_pops(
    lines: list[str],
    model: ArchModel,
    spans: list[tuple[int, int]],
    direct_call_targets: list[dict] | None,
) -> dict[int, int]:
    """The bytes each call to a Windows API import pops, by line index.

    Only calls the disassembler resolved at that line to an import the API
    table lists are included: a direct call (to an import thunk), a call
    through an absolute slot, or a register call whose register provably
    holds one slot's value. The decorated symbol of a COFF object states the
    count itself, which the target entry then carries as ``callee_pop_bytes``.
    """
    call_sites = _callee_resolvers(direct_call_targets)[0]
    stated = _stated_by_target(direct_call_targets, "callee_pop_bytes")
    pops: dict[int, int] = {}
    writes: dict[str, bool] = {}
    starts: list[int] = []
    for position, names in call_sites.items():
        if len(names) != 1 or not 0 <= position < len(lines):
            continue
        parts = lines[position].strip().lower().split(None, 1)
        if len(parts) != 2 or parts[0] != "call":
            continue
        pop_bytes = stated.get(position)
        if pop_bytes is None:
            api = win_api_stack.lookup_qualified(next(iter(names)))
            if api is None:
                continue
            pop_bytes = api.pop_bytes
        operand = parts[1].strip()
        if not (_parse_immediate(operand) is not None or _I386_IAT_OPERAND_RE.match(operand)):
            info = model.register(operand)
            if not info or info[1] != 4:
                continue
            starts = starts or [start for start, _ in spans]
            block_start = starts[max(bisect_right(starts, position) - 1, 0)]
            if not _i386_register_holds_one_slot(
                lines, model, position, block_start, info[0], writes
            ):
                continue
        pops[position] = pop_bytes
    return pops


def _is_materialised(value) -> bool:
    """True for a ("ptr", address) value the model folded from a pc-relative form."""
    return isinstance(value, tuple) and _is_pointer_kind(value[0]) and isinstance(value[1], int)


def _call_site_records(
    lines: list[str],
    model: ArchModel,
    spans: list[tuple[int, int]],
    successors: list[list[int]],
    predecessors: list[list[int]],
    out_states: list[FrameState | None],
    convention,
    direct_call_targets: list[dict] | None,
    address_spans: list[tuple[int, int]] | None = None,
    thunks: dict[int, dict] | None = None,
    binary_format: str = "",
    call_pops: dict[int, int] | None = None,
    sources: PointerSources | None = None,
    pads: _PadFlow | None = None,
) -> list[dict]:
    """Snapshot the argument registers at every call instruction.

    One replay pass over the converged out-states: each block is re-walked
    once from its final in-state (the same join the worklist computed), and
    a record is taken just before a call instruction is stepped — the model
    clobbers the argument registers at the call itself, so this is the only
    point the incoming arguments are observable. Only integer constants are
    reported; a symbolic pointer or an unknown value yields None for that
    position, never a stale value from before the call sequence. A
    *materialised* pointer — a (``"ptr"``, address) tuple the model folded
    from a pc-relative form when the caller could place the instruction —
    is reported as the address it names, and counted in the record's
    ``materialised`` field (``materialised_page`` for bare pages, which an
    uncompleted ``adrp`` leaves behind). Tail-kind branches step with the
    same leaves-functions decision the convergence pass used, and the same
    address spans, so the replayed state matches it exactly.

    Which positions a record reads comes from the calling convention: its
    integer argument registers, then (where the model tracks the outgoing
    argument area: i386, ARM32, MIPS, RISC-V, PowerPC) the stack slots
    the caller provably wrote since the previous call, at the offsets and
    slot size the convention states. Nothing says how many arguments a
    callee takes, so the stack positions are bounded by what the caller
    shows: a convention with argument registers reads the stack only when
    the caller wrote every one of them since the previous call (a callee
    with stack arguments receives all of its register arguments first);
    the read stops at the first slot not written since that call; trailing
    unknown slots are dropped, since they name nothing; and a decorated
    i386 PE callee (``_name@N``, ``@name@N``, whose own convention the
    record then reads) bounds it at the ``N`` bytes its decoration states,
    and an i386 PE import the Windows API table lists with a fixed
    parameter list bounds it at the bytes of those parameters. A target
    entry that carries the decoration itself (``decorated_name``, for the
    undecorated import name of a COFF object) is read the same way. The
    table has no vectorcall convention, so such a site has no arguments.
    Positions count argument slots, not C parameters: a 64-bit value
    occupies two on a 32-bit target. x86-64 and AArch64 records stay
    register-only: their conventions exhaust the first arguments in
    registers, and extending them would change the exported block.

    When ``thunks`` names pure thunks by start address and the site's
    resolved target is one, the record names the thunk's final callee
    (``callee``), keeps the thunk itself in ``callee_via_thunk``, and the
    arguments are read after the thunk's instructions are stepped over a
    copy of the caller's state.

    The replay is O(lines) time and holds one FrameState at a time; the
    records are O(call sites) small dicts, which is the only extra memory
    retained.
    """
    call_sites, tail_sites, call_operands, tail_operands, site_addrs = _callee_resolvers(
        direct_call_targets
    )
    decorated_names = _stated_by_target(direct_call_targets, "decorated_name")
    last_line = len(lines) - 1
    records: list[dict] = []
    for block_index, (start, end) in enumerate(spans):
        if out_states[block_index] is None:
            continue  # unreachable to the dataflow: contributes nothing
        state = _block_in_state(model, block_index, predecessors, out_states, pads)
        if state is None:
            continue
        block_leaves_function = not successors[block_index]
        terminator_position = _block_terminator_position(model, lines, start, end)
        position = start
        while position < end:
            line = lines[position]
            text = line.strip()
            if not text:
                position += 1
                continue
            offset = position - start
            kind = model.call_kind(text.split(None, 1)[0])
            # A tail branch is a call site only on the function's last line,
            # the only place the disassembler annotates it; elsewhere it is
            # an ordinary branch and must not be recorded at all.
            slot_stepped = False
            if kind is not None and (kind == "call" or position == last_line) and not model.is_helper_call(text):
                callee = _call_site_callee(
                    model,
                    text,
                    call_sites,
                    tail_sites,
                    call_operands,
                    tail_operands,
                    start + offset == last_line,
                    line_index=start + offset,
                )
                via_thunk = None
                thunk = None
                if thunks and callee:
                    address = site_addrs.get(start + offset)
                    if address:
                        with contextlib.suppress(ValueError):
                            thunk = thunks.get(int(address, 16))
                if model.has_delay_slot(text.split(None, 1)[0]) and position + 1 < end:
                    # A delay slot runs before the callee observes its
                    # arguments, and -O2 code stages them there, so the
                    # slot's effect belongs in the snapshot.
                    slot_text = lines[position + 1].strip()
                    if slot_text:
                        slot_stepped = True
                        model.step(
                            state,
                            slot_text,
                            leaves_function=True,
                            address_span=address_spans[position + 1] if address_spans else None,
                        )
                snapshot = state
                if thunk is not None:
                    callee = thunk["callee"]
                    via_thunk = thunk["name"]
                    snapshot = _state_after_thunk(model, state, thunk)
                decorated_name = decorated_names.get(start + offset)
                is_vectorcall = bool(decorated_name) and "@@" in decorated_name
                site_convention = (
                    convention_for_callee(convention, decorated_name or callee)
                    if "pe" in format_family(binary_format)
                    else convention
                )
                arg_families = (
                    () if is_vectorcall else site_convention.integer_argument_registers
                )
                arguments = []
                pointer_positions = []
                pointer_kinds: dict[int, str] = {}
                materialised = 0
                materialised_page = 0
                for family in arg_families:
                    value = snapshot.registers.get(family)
                    if isinstance(value, int):
                        arguments.append(value)
                        continue
                    if _is_materialised(value):
                        pointer_kinds[len(arguments)] = value[0]
                        pointer_positions.append(len(arguments))
                        arguments.append(value[1])
                        materialised += 1
                        if value[1] % 4096 == 0:
                            # A bare page: an adrp its `add` never completed,
                            # or a target that really is page-aligned. The
                            # page is still what the register held, so it is
                            # reported and counted, never hidden.
                            materialised_page += 1
                        continue
                    arguments.append(None)
                # A known variadic callee receives only some positions in
                # registers under conventions that move unnamed arguments
                # (Apple arm64 to the stack, ARM64EC to x0-x3 only): what
                # the other registers hold is not an argument.
                variadic_positions = variadic_register_positions(site_convention, callee)
                if variadic_positions is not None:
                    for index in range(variadic_positions, len(arguments)):
                        if index in pointer_positions:
                            pointer_positions.remove(index)
                            materialised -= 1
                            if arguments[index] % 4096 == 0:
                                materialised_page -= 1
                        arguments[index] = None
                if model.reads_stack_arguments and not is_vectorcall and all(
                    family in snapshot.registers.touched for family in arg_families
                ):
                    stack = site_convention.stack
                    limit = MAX_STACK_ARGUMENT_SLOTS
                    decorated = None
                    if site_convention is not convention:
                        decorated = decorated_argument_bytes(decorated_name or callee)
                    if decorated is None and model is I386_PE_MODEL:
                        api = win_api_stack.lookup_qualified(callee)
                        decorated = api.argument_bytes if api is not None else None
                    if decorated is not None:
                        limit = min(limit, max(0, decorated // stack.slot_size - len(arg_families)))
                    stack_values: list = []
                    slot_index = 0
                    while slot_index < limit and model.stack_argument_written(
                        snapshot, stack.first_offset + slot_index * stack.slot_size
                    ):
                        stack_values.append(
                            model.stack_argument_at(
                                snapshot, stack.first_offset + slot_index * stack.slot_size
                            )
                        )
                        slot_index += 1
                    while stack_values and not (
                        isinstance(stack_values[-1], int) or _is_materialised(stack_values[-1])
                    ):
                        stack_values.pop()
                    for value in stack_values:
                        if isinstance(value, int):
                            arguments.append(value)
                        elif _is_materialised(value):
                            pointer_kinds[len(arguments)] = value[0]
                            pointer_positions.append(len(arguments))
                            arguments.append(value[1])
                            materialised += 1
                            if value[1] % 4096 == 0:
                                materialised_page += 1
                        else:
                            arguments.append(None)
                records.append(
                    {
                        "line": start + offset,
                        "instruction": text,
                        "callee": callee,
                        "callee_via_thunk": via_thunk,
                        "registers": tuple(arg_families),
                        "arguments": arguments,
                        "pointer_positions": tuple(pointer_positions),
                        "pointer_kinds": pointer_kinds,
                        "materialised": materialised,
                        "materialised_page": materialised_page,
                    }
                )
            if slot_stepped:
                # The record path already applied the delay slot; only the
                # transfer itself remains, and both lines are consumed.
                model.step(
                    state,
                    text,
                    leaves_function=block_leaves_function if position == terminator_position else True,
                    address_span=address_spans[position] if address_spans else None,
                )
                position += 2
            else:
                position += _step_line(
                    model,
                    state,
                    lines,
                    position,
                    end,
                    block_leaves_function if position == terminator_position else True,
                    address_spans,
                    call_pops,
                    sources,
                )
    return records


def _linked_i386_sources(
    lines: list[str],
    address_spans: list[tuple[int, int]],
    is_address: Callable[[int, int], bool],
) -> PointerSources:
    """The absolute ``lea`` operands of a linked i386 file that are addresses.

    ``lea reg, [number]`` computes an address, and its text has nothing else
    to show that the number is one. ``is_address`` decides, given the number
    and the address of the four bytes that hold it.
    """
    found: dict[int, tuple[str | None, dict[int, str]]] = {}
    for index, line in enumerate(lines):
        if match := _X86_LEA_ABSOLUTE_RE.match(line):
            value = _parse_immediate(match.group(2))
            if value is not None and is_address(value, address_spans[index][1] - 4):
                found[index] = (None, {value: _POINTER})
    return PointerSources(found)


def recover_call_site_arguments_with_method(
    func_data: dict,
    arch_target: str = "",
    binary_format: str = "",
    thunks: dict[int, dict] | None = None,
    evidence: AbiEvidence | None = None,
    is_address: Callable[[int, int], bool] | None = None,
    pointers: ObjectPointers | None = None,
) -> tuple[list[dict], str]:
    """Recover one function's call-site constant arguments via the CFG dataflow.

    Returns ``(records, method)``. Each record names one call instruction
    (``line`` index into the assembly text, ``instruction`` text), the
    ``callee`` the disassembler resolved it to (None when unresolved), the
    ABI's ``registers`` tuple and the integer constants in ``arguments`` at
    that point (None where the model does not know one). A constant the
    model materialised from a pc-relative form (ARM64 ``adrp`` [+ ``add``],
    x86 rip-relative ``lea``) is reported as the address it names, counted
    in the record's ``materialised`` field. So is an address that the
    instruction holds as a plain number, where ``is_address`` (a linked i386
    file) or ``pointers`` (a COFF object) says that it is one.
    ``pointer_kinds`` has the kind of each. ``callee_via_thunk`` names the
    local pure thunk (from :func:`pure_thunk_map`, passed as ``thunks``) a
    call goes through; the record then names the thunk's final callee and
    its arguments as they stand after the thunk. ``method`` names how the
    function was analyzed: ``"dataflow"`` (CFG fixed point),
    ``"no_cfg"`` / ``"cfg_mismatch"`` (no CFG, or one that does not tile the
    text — there is deliberately no straight-line fallback, which would
    report values that leak from not-taken paths), ``"cap_hit"`` (iteration
    cap; no records), ``"abi_not_modelled"`` (the binary's convention is
    not in the table; no arguments, never another convention's registers),
    ``"model_not_available"`` (the table has the convention but this module
    has no instruction model for it), or ``"skipped"`` (nothing to analyze,
    or past the instruction budget).
    """
    assembly = func_data.get("assembly") or ""
    if not assembly:
        return [], "skipped"
    convention, _ = resolve_convention(binary_format, arch_target, evidence)
    if convention is None:
        return [], "abi_not_modelled"
    model = model_for_target(arch_target, binary_format)
    if model is None:
        return [], "model_not_available"
    lines = assembly.split("\n")
    if len(lines) > MAX_INSTRUCTIONS:
        return [], "skipped"
    cfg = func_data.get("cfg") or {}
    blocks = cfg.get("blocks") or []
    edges = cfg.get("edges") or []
    if not blocks:
        return [], "no_cfg"
    spans = _block_line_spans(blocks, lines)
    if spans is None:
        return [], "cfg_mismatch"
    # Reconstruct where each line sits so pc-relative materialisations
    # (adrp, rip-relative lea) fold into absolute pointers. A refusal is
    # fine — the model then keeps those registers symbolic, and the block
    # builder counts the reason — but the spans must be the same for the
    # convergence and the replay, or the replayed state would not match.
    address_spans, _ = _line_address_spans(
        model, lines, blocks, spans, func_data.get("instruction_lengths")
    )
    call_pops = (
        _i386_call_pops(lines, model, spans, func_data.get("direct_call_targets"))
        if model is I386_PE_MODEL
        else None
    )
    sources = None
    if pointers is not None:
        sources = pointers.sources(func_data)
    elif is_address is not None and address_spans is not None and isinstance(model, I386Model):
        sources = _linked_i386_sources(lines, address_spans, is_address)
    blocks, edges, pads = _split_at_landing_pads(
        blocks, edges, spans, address_spans, _followed_landing_pads(model, cfg)
    )
    converged = _converge_over_cfg(
        lines,
        model,
        blocks,
        edges,
        address_spans=address_spans,
        call_pops=call_pops,
        sources=sources,
        pads=pads,
    )
    if converged is None:
        return [], "cap_hit"
    spans, successors, predecessors, out_states = converged
    records = _call_site_records(
        lines,
        model,
        spans,
        successors,
        predecessors,
        out_states,
        convention,
        func_data.get("direct_call_targets"),
        address_spans=address_spans,
        thunks=thunks,
        binary_format=binary_format,
        call_pops=call_pops,
        sources=sources,
        pads=pads,
    )
    return records, "dataflow"


def recover_call_site_arguments(
    func_data: dict, arch_target: str = "", binary_format: str = ""
) -> list[dict]:
    """Recover one function's call-site constant arguments (see _with_method)."""
    return recover_call_site_arguments_with_method(func_data, arch_target, binary_format)[0]


# ---------------------------------------------------------------------------
# The call-site constant-argument metadata block.
# ---------------------------------------------------------------------------

# Size budget of the exported block, stated up front: the block is the *next per-function emitter* after the CFG
# block listing, and without a bound it would carry a record per call site
# with a constant — tens of thousands on a large Rust binary. The exported
# form is therefore one entry per distinct (callee, argument index, value)
# triple, and the bounds below cap it further. All are named when they trip,
# in the coverage counters, never silently.
#
# BLINT_MAX_CALLSITE_ARGUMENTS overrides the per-binary entry bound; 0
# disables the block entirely.
MAX_CALLSITE_ARGUMENT_ENTRIES = 4096
# Distinct entries a single function may contribute before the rest of its
# constants are counted as truncated. A function contributing hundreds of
# distinct constants is initialising data through calls, not expressing
# capability-relevant arguments.
MAX_CALLSITE_ENTRIES_PER_FUNCTION = 256
# Citing functions kept per entry; the full reach stays in ``site_count``.
MAX_CALLSITE_SITES_PER_ENTRY = 3
# Keep at most this many function names in the coverage counter that names
# the functions whose contributions were cut by the per-function cap.
MAX_NAMED_CAPPED_FUNCTIONS = 20
# A plain integer below this is a flag, size or count, so it is never offered
# to the string resolver. A materialised pointer is an address by
# construction and is offered wherever it lands: a shared object maps its
# read-only data from address zero, often well below this bound.
MIN_PLAIN_POINTER_VALUE = 0x10000


def _wide_terminated_prefix(data: bytes) -> bytes | None:
    """Return the bytes up to the first aligned UTF-16 NUL terminator.

    Pairs are formed from the first byte of the run, so the terminator is a
    ``\\x00\\x00`` at an even offset — the same bytes straddling odd offsets
    are data, not a terminator. A run with no terminator anywhere yields
    None: nothing in the bytes says where the literal ends, so there is no
    prefix to vouch for.
    """
    end = len(data) - (len(data) % 2)
    for i in range(0, end, 2):
        if data[i] == 0 and data[i + 1] == 0:
            return data[:i]
    return None


def decode_pointer_string(data: bytes, min_length: int = 4) -> str | None:
    """Decode the NUL-terminated text run at the start of ``data``.

    The shared decoder for naming what a recovered call-site constant points
    at, reading both encodings a pointed-at literal uses — ASCII and
    UTF-16LE — under the stack-string decoder's policy (:func:`_decode_run`):
    both encodings are tried and the longer valid reading kept, the wide
    attempt waits for ``min_length * 2`` bytes (a wide character costs two),
    and the same character filter applies (:func:`_looks_like_text`), with a
    longer minimum than the stack-string path because a constant that happens
    to land on three printable bytes is too easy to manufacture. The minimum
    counts decoded characters for both encodings. The two encodings cannot
    both be valid: the filter is ASCII-only, so a valid wide reading forces
    every high byte to zero and truncates the ASCII reading at one byte,
    while a valid ASCII reading puts a non-zero byte inside the first wide
    pair. Byte order is LE only, matching the decoder this policy comes from
    and every Windows target the dataflow recovers constants for.

    The terminator is located *before* decoding, unlike :func:`_decode_one`,
    which decodes its whole input and splits afterwards: a pointer read is a
    fixed-size window that continues past the string into whatever follows it
    in the section, and under a whole-run decode a non-ASCII byte after an
    ASCII string's NUL — or a lone surrogate after a wide string's — would
    veto an otherwise valid reading. Returns None when the bytes do not read
    as text in either encoding.

    A run whose terminator never appears inside the window is rejected in
    both encodings. Bytes without a NUL are not evidence of where a string
    ends, and reading the whole window would manufacture one: Rust binaries
    pack rodata literals back to back with no terminators (the length lives
    in a register), and a C string longer than the window would be reported
    as a false prefix. Both stay unresolved rather than misnamed.
    """
    if not data:
        return None
    best: str | None = None
    for encoding in ("utf-16-le", "ascii"):
        if encoding == "utf-16-le":
            if len(data) < min_length * 2:
                continue
            usable = _wide_terminated_prefix(data)
            if usable is None:
                continue
        else:
            nul = data.find(b"\x00")
            if nul == -1:
                continue
            usable = data[:nul]
        try:
            text = usable.decode(encoding)
        except (UnicodeDecodeError, ValueError):
            continue
        if len(text) < min_length or not _looks_like_text(text):
            continue
        if best is None or len(text) > len(best):
            best = text
    return best


def analyze_call_site_arguments(
    disassembled_functions: dict | None,
    arch_target: str = "",
    binary_format: str = "",
    resolve_string: Callable[[int], str | None] | None = None,
    max_entries: int | None = None,
    evidence: AbiEvidence | None = None,
    is_address: Callable[[int, int], bool] | None = None,
    pointers: ObjectPointers | None = None,
) -> tuple[list[dict], dict]:
    """Aggregate call-site constant arguments into the exported metadata block.

    Runs :func:`recover_call_site_arguments_with_method` per disassembled
    function and folds the per-site records into one entry per distinct
    ``(callee, argument, value)`` triple, keeping the first citation as the
    example and counting the rest. Records with an unresolved callee
    contribute a counter, not an entry: an integer constant with no resolved
    destination is the noise this block exists to keep out of reports.

    ``resolve_string``, when given, is called once per distinct constant that
    could be an address (a materialised pointer, or a plain integer of at
    least :data:`MIN_PLAIN_POINTER_VALUE`) and may return the string its
    value points at (the caller owns the
    section-level answer; this module deliberately knows nothing about
    sections). ``max_entries`` bounds the block and defaults to the
    ``BLINT_MAX_CALLSITE_ARGUMENTS`` environment value or
    :data:`MAX_CALLSITE_ARGUMENT_ENTRIES`; ``0`` disables the block, and a
    tripped bound is reported in the coverage counters.

    ``is_address`` answers for a linked i386 image whether the operand of an
    absolute ``lea`` is an address (:func:`_linked_i386_sources`).
    ``pointers`` is given for a COFF object, where nothing has an address: it
    says which numbers the relocations wrote and where a pointer points in the
    file. Such an entry has ``value`` None, and a number that no relocation
    wrote is never read as a pointer, whatever its value.

    Returns ``(entries, coverage)``. Every way this can fail to recover a
    constant is a named coverage counter — no silent gaps.
    """
    if max_entries is None:
        max_entries = get_int_from_env(
            "BLINT_MAX_CALLSITE_ARGUMENTS", MAX_CALLSITE_ARGUMENT_ENTRIES
        )
    coverage = {
        "functions_total": 0,
        "functions_dataflow": 0,
        "functions_no_cfg": 0,
        "functions_cfg_mismatch": 0,
        "functions_cap_hit": 0,
        # The ABI table refused this binary's convention (abi_not_modelled);
        # the historical counter name is kept so existing readers stay flat.
        "functions_no_abi": 0,
        "functions_model_not_available": 0,
        "functions_skipped": 0,
        "functions_entries_capped": 0,
        "records_unresolved_callee": 0,
        # Pointer materialisation: every way a pc-relative
        # materialisation can fail to light up is named here, never silent.
        "functions_no_line_addresses": 0,
        "functions_extent_mismatch": 0,
        "functions_unmodelled_pc_relative": 0,
        "arguments_materialised": 0,
        "pointer_values_page_only": 0,
        "strings_resolved": 0,
        "max_entries": max(0, max_entries),
    }
    if not max_entries or not disassembled_functions:
        coverage["functions_total"] = len(disassembled_functions or {})
        return [], coverage

    aggregated: dict[tuple[str, int, int, str], dict] = {}
    truncated_by_function: list[str] = []
    truncated = False
    model = model_for_target(arch_target, binary_format)
    thunks = pure_thunk_map(disassembled_functions, arch_target, pointers)
    for func_key, func_data in disassembled_functions.items():
        if not isinstance(func_data, dict):
            continue
        coverage["functions_total"] += 1
        records, method = recover_call_site_arguments_with_method(
            func_data,
            arch_target,
            binary_format,
            thunks=thunks,
            evidence=evidence,
            is_address=is_address,
            pointers=pointers,
        )
        if method == "dataflow":
            coverage["functions_dataflow"] += 1
        elif method == "abi_not_modelled":
            coverage["functions_no_abi"] += 1
        elif f"functions_{method}" in coverage:
            coverage[f"functions_{method}"] += 1
        if method != "dataflow":
            continue
        _count_materialisation_coverage(coverage, func_data, model)
        coverage["arguments_materialised"] += sum(
            record.get("materialised") or 0 for record in records
        )
        coverage["pointer_values_page_only"] += sum(
            record.get("materialised_page") or 0 for record in records
        )
        function_name = str(func_data.get("name") or func_key)
        named_lines = {
            entry["line"]: entry["instruction"]
            for entry in func_data.get("relocated_operands") or []
        }
        contributed = 0
        function_capped = False
        for record in records:
            callee = record.get("callee")
            if not callee:
                coverage["records_unresolved_callee"] += len(
                    [value for value in record.get("arguments", []) if value is not None]
                )
                continue
            pointer_positions = record.get("pointer_positions") or ()
            for argument, value in enumerate(record.get("arguments") or []):
                if value is None:
                    continue
                kind = ""
                if pointers is not None:
                    kind = record["pointer_kinds"].get(argument, "").replace("ptr32", "ptr")
                key = (callee, argument, value, kind)
                if key in aggregated:
                    aggregated[key]["site_count"] += 1
                    if argument in pointer_positions:
                        aggregated[key]["pointer"] = True
                    if (
                        len(aggregated[key]["functions"]) < MAX_CALLSITE_SITES_PER_ENTRY
                        and function_name not in aggregated[key]["functions"]
                    ):
                        aggregated[key]["functions"].append(function_name)
                    continue
                if truncated:
                    continue
                if contributed >= MAX_CALLSITE_ENTRIES_PER_FUNCTION:
                    if not function_capped:
                        function_capped = True
                        coverage["functions_entries_capped"] += 1
                        if len(truncated_by_function) < MAX_NAMED_CAPPED_FUNCTIONS:
                            truncated_by_function.append(function_name)
                    continue
                contributed += 1
                aggregated[key] = {
                    "callee": callee,
                    "argument": argument,
                    "value": value,
                    "site_count": 1,
                    "functions": [function_name],
                    "example": {
                        "function": function_name,
                        "line": record.get("line"),
                        "instruction": named_lines.get(
                            record.get("line"), record.get("instruction")
                        ),
                    },
                    "pointer": argument in pointer_positions,
                    "kind": kind,
                    "callee_via_thunk": record.get("callee_via_thunk"),
                }
                if len(aggregated) >= max_entries:
                    truncated = True
    if truncated:
        coverage["entries_truncated"] = True
    if truncated_by_function:
        coverage["functions_entries_capped_names"] = truncated_by_function

    resolved: dict[int, str | None] = {}
    entries: list[dict] = []
    for key in sorted(aggregated, key=lambda k: (k[0].lower(), *k[1:])):
        item = aggregated[key]
        may_be_text = item["pointer"] or item["value"] >= MIN_PLAIN_POINTER_VALUE
        place = {}
        if pointers is not None:
            may_be_text = False
            if item["pointer"]:
                place, may_be_text = pointers.locate(item["kind"], item["value"])
        entry = {
            "callee": item["callee"],
            "argument": item["argument"],
            "value": item["value"],
            **place,
            "site_count": item["site_count"],
            "functions": list(item["functions"]),
            "example": item["example"],
        }
        if item.get("callee_via_thunk"):
            # The first citation's thunk, like its example; later sites into
            # the same callee fold in and are counted by site_count.
            entry["callee_via_thunk"] = item["callee_via_thunk"]
        if resolve_string is not None and may_be_text:
            if item["value"] not in resolved:
                resolved[item["value"]] = resolve_string(item["value"])
            if string := resolved[item["value"]]:
                entry["string"] = string
        entries.append(entry)
    coverage["entries"] = len(entries)
    coverage["strings_resolved"] = sum(1 for entry in entries if entry.get("string"))
    return entries, coverage


def _count_materialisation_coverage(coverage: dict, func_data: dict, model: ArchModel) -> None:
    """Name how this function's pc-relative materialisations fared.

    Only functions whose listing actually carries an address-materialising
    form are counted: an ``adrp`` on ARM64 or a rip-relative ``lea`` on
    x86. When the line addresses those forms need could not be
    reconstructed, the reason is counted (``functions_no_line_addresses``
    for blocks without usable VAs or without the exported lengths;
    ``functions_extent_mismatch`` when a block's extent contradicted the
    strides its lines claim). An ``adr`` — ARM64's other pc-relative form,
    which the model deliberately does not fold — is counted as
    ``functions_unmodelled_pc_relative`` so its silence is named.
    """
    assembly = str(func_data.get("assembly") or "")
    if not assembly:
        return
    if isinstance(model, Arm64Model):
        candidates = assembly.count("adrp")
        unmodelled = re.search(r"(?<![\w.])adr\s", assembly) is not None
    elif isinstance(model, X86_64Model):
        candidates = len(re.findall(r"lea\s+[^\s,]+,\s*\[\s*rip", assembly, re.IGNORECASE))
        unmodelled = False
    else:
        return
    if unmodelled:
        coverage["functions_unmodelled_pc_relative"] += 1
    if not candidates:
        return
    lines = assembly.split("\n")
    blocks = (func_data.get("cfg") or {}).get("blocks") or []
    spans = _block_line_spans(blocks, lines)
    if spans is None:
        return  # already counted as functions_cfg_mismatch
    _, reason = _line_address_spans(
        model, lines, blocks, spans, func_data.get("instruction_lengths")
    )
    if reason == "extent_mismatch":
        coverage["functions_extent_mismatch"] += 1
    elif reason == "no_addresses":
        coverage["functions_no_line_addresses"] += 1


# 32-bit x86 triples: i386/i486/i586/i686 and the bare ia32. Everything
# else non-aarch64 (including the empty triple) stays x86-64, as before.
_I386_TARGET_MARKERS = ("i386", "i486", "i586", "i686", "ia32")

# The stack-string helpers predate per-architecture models and were written
# for x86-64 listings; a caller that names no triple keeps that meaning
# explicitly. An empty triple anywhere else names no architecture.
STACK_STRINGS_DEFAULT_TARGET = "x86_64-unknown-linux-gnu"


def model_for_target(arch_target: str, binary_format: str = "") -> ArchModel | None:
    """Pick the architecture model for an LLVM triple or Mach-O cpu name.

    Returns None when the architecture has no instruction model here: the
    caller records the reason (``abi_not_modelled`` when the ABI table has
    no convention for it either, ``model_not_available`` when it does) and
    never falls back to another architecture's model, an empty triple
    included. ``binary_format`` selects
    the x86-64 model's exact call-clobber set when it names the OS (PE is
    Win64, where rsi and rdi survive calls); without it the superset both
    conventions need applies.
    """
    lowered = (arch_target or "").lower()
    if lowered.startswith("arm64ec"):
        return ARM64EC_MODEL
    if "aarch64" in lowered or "arm64" in lowered:
        return ARM64_MODEL
    arch = lowered.split("-", 1)[0]
    # 32-bit ARM and Thumb triples (arm*/thumb*, armeb/thumbeb included) -
    # never aarch64/arm64, which matched above.
    if arch.startswith(("arm", "thumb")):
        return ARM32_MODEL
    if any(marker in lowered for marker in ("x86_64", "x86-64", "amd64", "x64")):
        return X86_64_WIN_MODEL if "pe" in format_family(binary_format) else X86_64_MODEL
    if any(marker in lowered for marker in _I386_TARGET_MARKERS):
        return I386_PE_MODEL if "pe" in format_family(binary_format) else I386_MODEL
    if arch.startswith("riscv64"):
        return RISCV64_MODEL
    if arch.startswith("mips"):
        if arch.endswith("el"):
            return MIPS64_MODEL if "64" in arch else MIPS32_MODEL
        return MIPS64_BE_MODEL if "64" in arch else MIPS32_BE_MODEL
    if "ppc64" in arch or "powerpc64" in arch:
        return PPC64_MODEL if arch.endswith("le") else PPC64_BE_MODEL
    return None


# ---------------------------------------------------------------------------
# Recovery entry points.
# ---------------------------------------------------------------------------


def interpret_arm64(lines: list[str]) -> FrameState:
    """Run the ARM64 straight-line pass over one function's assembly lines."""
    return interpret(lines, ARM64_MODEL)


def recover_arm64_stack_strings(assembly: str) -> list[dict]:
    """Recover string literals one ARM64 function builds on its stack.

    Produces the same entry shape as the x86-64 pass so callers can consume
    both without special cases.
    """
    if not assembly:
        return []
    state = interpret_arm64(assembly.split("\n"))
    return _decode_runs(iter_frame_runs(state))


def recover_function_stack_strings_with_method(
    func_data: dict, arch_target: str = STACK_STRINGS_DEFAULT_TARGET
) -> tuple[list[dict], str]:
    """Recover one function's stack-built strings, preferring the CFG dataflow.

    Returns ``(entries, method)`` where method names how the function was
    analyzed: ``"dataflow"`` (CFG fixed point, harvested from every reachable
    block's state — see :func:`harvest_strings_over_cfg`), ``"fallback"``
    (no usable CFG, or one past the instruction budget — straight-line pass),
    ``"cap_hit"`` (iteration cap reached; no entries, because a
    half-converged state is exactly the residue this pass exists to remove)
    or ``"skipped"`` (nothing to analyze).
    """
    assembly = func_data.get("assembly") or ""
    if not assembly:
        return [], "skipped"
    lines = assembly.split("\n")
    model = model_for_target(arch_target)
    if model is None:
        # An architecture without an instruction model here is never decoded
        # with another architecture's; there is nothing to recover.
        return [], "no_model"
    cfg = func_data.get("cfg") or {}
    blocks = cfg.get("blocks") or []
    edges = cfg.get("edges") or []
    # The dataflow maps block instruction counts onto line positions, so it
    # needs the CFG to tile the text exactly. A mismatch means the CFG and
    # the listing describe different functions; falling back silently would
    # hide exactly that bug, so it warns.
    spans = _block_line_spans(blocks, lines)
    tiles = spans is not None
    if spans is not None and len(lines) <= MAX_INSTRUCTIONS:
        pads = None
        if landing_pads := _followed_landing_pads(model, cfg):
            address_spans, _ = _line_address_spans(
                model, lines, blocks, spans, func_data.get("instruction_lengths")
            )
            blocks, edges, pads = _split_at_landing_pads(
                blocks, edges, spans, address_spans, landing_pads
            )
        runs = harvest_strings_over_cfg(lines, model, blocks, edges, pads)
        if runs is None:
            return [], "cap_hit"
        return runs, "dataflow"
    if blocks and not tiles:
        LOG.warning(
            "stack strings: CFG blocks do not tile the %d-line assembly text for %s;"
            " falling back to the straight-line pass",
            len(lines),
            func_data.get("name") or func_data.get("address") or "<unnamed>",
        )
    return _recover_straight_line(lines, model), "fallback"


def recover_function_stack_strings(func_data: dict, arch_target: str = STACK_STRINGS_DEFAULT_TARGET) -> list[dict]:
    """Recover string literals a single disassembled function builds on its stack.

    The x86-64 and ARM64 dialects are served by the same abstract interpreter
    in this module; functions carrying a usable CFG are analyzed as a
    fixed-point dataflow over its blocks, the rest by the straight-line pass.
    """
    return recover_function_stack_strings_with_method(func_data, arch_target)[0]


def _recover_straight_line(lines: list[str], model: ArchModel) -> list[dict]:
    return _decode_runs(iter_frame_runs(interpret(lines, model)))
