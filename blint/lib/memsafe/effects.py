"""The call-effect step of the memory-safety engine.

One function describes what a call does to the caller's state: the ABI
clobber, what the callee may write through its pointer arguments, what
it may free, what it returns, and whether it returns at all. The facts
come either from the conservative rule, which assumes the callee may
write through any pointer argument and reach anything from it, or from
a :class:`CallSummary` a summary provider hands out. The API-summary
and function-summary layers produce those providers; the engine ships
with none, and every call without a summary takes the conservative
rule, which is what the driver did before this step existed.

A summary is data, so a caller can build one for a test or read one
from a file without this module knowing where it came from:

- ``writes`` names, per argument position, the length the callee
  writes through that pointer: another argument's position, a
  constant, or unknown.
- ``frees`` names the argument positions the callee may free. Freeing
  reads the pointer and writes nothing through it, so a freed argument
  does not invalidate the object's contents here; the detectors read
  the fact from the summary itself.
- ``returns`` says what the return register holds: an unknown value,
  or a heap object named by the call site for an allocation.
- ``never_returns`` says control never comes back, and the caller's
  path ends at the call.

- ``writes_only_arguments`` promises that the callee writes no memory
  beyond what ``writes`` names: no global, no heap object it could
  reach some other way, and no structure returned through the indirect
  result register (AAPCS64 x8). Left False, every global and heap slot
  goes at the call, and the indirect result register is a pointer
  argument, as under the conservative rule.

The engine reads pointer arguments out of the convention's integer
argument registers. A summary that names a position at or beyond the
register count, a stack argument the engine cannot read yet, takes the
conservative memory effect whole; its return and no-return facts still
apply.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from blint.lib.memsafe.state import PTR_WIDTH, AbstractState, Pointer, unknown
from blint.lib.memsafe.transfer import TransferContext

# The allocation families whose return value names a heap region by the
# call site. The names are known from imports and symbols, never from
# the analysed function's own name; the API-summary deliverable widens
# this table.
ALLOCATOR_NAMES = frozenset({"malloc", "calloc", "realloc", "strdup", "aligned_alloc"})

# The largest write a summary's length applies as one exact store. A
# longer one, or a length that reads as negative, is taken as unknown,
# which is the conservative effect for that argument.
MAX_BOUNDED_WRITE = 1 << 12


@dataclass(frozen=True)
class WriteLength:
    """The length a summary's write through one argument covers.

    ``argument`` names the argument position that holds the length,
    ``constant`` a fixed byte count, and neither one an unknown
    length, which is what the conservative rule assumes.
    """

    argument: int | None = None
    constant: int | None = None

    @classmethod
    def unknown(cls) -> WriteLength:
        return cls()

    @classmethod
    def of_argument(cls, position: int) -> WriteLength:
        return cls(argument=position)

    @classmethod
    def of_constant(cls, value: int) -> WriteLength:
        return cls(constant=value)

    @property
    def is_unknown(self) -> bool:
        return self.argument is None and self.constant is None


@dataclass(frozen=True)
class ReturnSpec:
    """What a call's return register holds.

    ``unknown`` is the conservative answer: the caller-saved clobber
    already emptied the register. ``allocation`` names a heap object by
    the call site, the way the engine names an allocator's return.
    """

    kind: str = "unknown"

    @classmethod
    def allocation(cls) -> ReturnSpec:
        return cls(kind="allocation")


@dataclass(frozen=True)
class CallSummary:
    """What one callee does to its arguments, as data.

    A provider hands out a summary only where it has evidence, and
    every field at its default keeps the conservative behaviour for
    that part: ``writes`` and ``frees`` left empty leave the memory
    effects conservative, ``returns`` left unknown leaves the return
    register unknown, and ``never_returns`` left False keeps the path.
    ``writes_only_arguments`` left False keeps every global and heap
    slot going at the call. A provider that has nothing to say about a
    callee returns None, which is the same as having no provider at all.
    """

    writes: Mapping[int, WriteLength] = field(default_factory=dict)
    frees: frozenset[int] = frozenset()
    returns: ReturnSpec = field(default_factory=ReturnSpec)
    never_returns: bool = False
    writes_only_arguments: bool = False

    @property
    def narrows_memory(self) -> bool:
        """Whether the summary says anything about the callee's writes."""
        return bool(self.writes or self.frees or self.writes_only_arguments)


@dataclass(frozen=True)
class CallSite:
    """One call, as a summary provider sees it.

    ``address`` is the call instruction, ``target`` the resolved target
    address when the call has one, and ``name`` the name the binary
    gives the target, a local function's included. ``import_name`` is
    set only when the target is an import the binary's own import
    tables name (the stub a direct call lands on, or the slot an
    indirect call reads): an API summary keys on it, so a local
    function that happens to share a library function's name never
    takes that function's summary.
    """

    address: int
    target: int | None = None
    name: str | None = None
    import_name: str | None = None


@runtime_checkable
class SummaryProvider(Protocol):
    """Where a call's summary comes from.

    A provider returns None when it has no summary, and the call takes
    the conservative rule.
    """

    def summary_for(self, call: CallSite) -> CallSummary | None:
        """The summary for one call, or None."""


@dataclass
class CallEffect:
    """What one call did to the caller's state.

    ``state`` is the state after the call. ``returns`` is False when
    the summary says control never comes back, and the caller ends its
    path: no state flows past the call and no later block joins one
    from it.
    """

    state: AbstractState
    returns: bool = True


def bare_name(name: str | None) -> str | None:
    """A call target's plain name, without spelling decorations."""
    if not name:
        return None
    bare = name.rsplit("::", 1)[-1].split("@", 1)[0]
    bare = bare.removeprefix("__imp_").removeprefix("_")
    return bare


def call_effect(
    state: AbstractState,
    *,
    call: CallSite,
    ctx: TransferContext,
    provider: SummaryProvider | None = None,
) -> CallEffect:
    """Apply one call to the caller's state and return the state after it.

    The call's address names a heap region for an allocation. Without
    a summary the conservative rule applies: the pointer arguments are
    read before the caller-saved registers are clobbered, everything a
    pointer argument reaches goes unknown, every global and heap slot
    goes, the callee's own frame below the stack pointer goes with
    them, and an allocation's return register names a heap object by
    this call site. With a summary only the arguments it names are
    written: a write whose length is a constant, or names another
    argument that holds one, applies as a store of exactly those bytes
    through the pointer the argument holds, and every other written
    argument keeps the conservative effect. A frame address passed to
    the callee escapes either way, so the calls after this one may
    change what it points to.
    """
    convention = ctx.convention
    registers = convention.integer_argument_registers
    summary = provider.summary_for(call) if provider is not None else None
    if summary is None or not summary.narrows_memory or not _positions_readable(summary, len(registers)):
        state.clobber_caller_saved(
            convention.caller_saved,
            registers,
            home_area_bytes=convention.stack.home_area_bytes,
            indirect_result_register=convention.indirect_result_register,
        )
        if summary is not None:
            _apply_return(state, summary, call.address, ctx)
            return CallEffect(state=state, returns=not summary.never_returns)
        if bare_name(call.name) in ALLOCATOR_NAMES:
            state.write_register(convention.integer_return_registers[0], state.allocate(call.address))
        return CallEffect(state=state, returns=True)
    # The lengths and the pointers are read before the clobber: they
    # sit in caller-saved registers themselves.
    bounded: list[tuple[Pointer, int]] = []
    unbounded: set[int] = set()
    for position, length in sorted(summary.writes.items()):
        count = _length_bytes(length, state, ctx)
        ptr = state.read_pointer(registers[position])
        if count is None or ptr is None:
            unbounded.add(position)
        elif count:
            bounded.append((ptr, count))
    state.clobber_caller_saved(
        convention.caller_saved,
        registers,
        home_area_bytes=convention.stack.home_area_bytes,
        written_arguments=frozenset(unbounded),
        # The promise covers a returned structure's write too: a callee
        # that returns one through the indirect result register writes
        # memory beyond its arguments, and its summary makes no promise.
        indirect_result_register=None if summary.writes_only_arguments else convention.indirect_result_register,
        writes_elsewhere=not summary.writes_only_arguments,
    )
    for ptr, count in bounded:
        state.store_through(ptr, count, unknown(count * 8))
    _apply_return(state, summary, call.address, ctx)
    return CallEffect(state=state, returns=not summary.never_returns)


def _positions_readable(summary: CallSummary, register_count: int) -> bool:
    """Whether every position a summary names sits in an argument register."""
    positions = [*summary.writes, *summary.frees]
    positions += [length.argument for length in summary.writes.values() if length.argument is not None]
    return all(0 <= position < register_count for position in positions)


def _length_bytes(length: WriteLength, state: AbstractState, ctx: TransferContext) -> int | None:
    """The byte count a summary's written length names, when it holds one.

    A constant length is one; a length said to be another argument's
    value is that argument's register when it holds a constant. A
    length above :data:`MAX_BOUNDED_WRITE`, one that reads as negative
    included, and anything else is an unknown length.
    """
    if length.constant is not None:
        count = length.constant
    elif length.argument is not None:
        family = ctx.convention.integer_argument_registers[length.argument]
        count = state.read_register(family, PTR_WIDTH).as_constant()
    else:
        return None
    if count is None or not 0 <= count <= MAX_BOUNDED_WRITE:
        return None
    return count


def _apply_return(state: AbstractState, summary: CallSummary, site: int, ctx: TransferContext) -> None:
    """Set the return register from a summary's return spec."""
    if summary.returns.kind == "allocation":
        state.write_register(ctx.convention.integer_return_registers[0], state.allocate(site))


__all__ = [
    "ALLOCATOR_NAMES",
    "MAX_BOUNDED_WRITE",
    "CallEffect",
    "CallSite",
    "CallSummary",
    "ReturnSpec",
    "SummaryProvider",
    "WriteLength",
    "bare_name",
    "call_effect",
]
