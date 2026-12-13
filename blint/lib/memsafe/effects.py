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
  constant, or unknown, at the offset the callee writes at (the
  pointer itself, unless the callee writes a member of the object the
  argument points into), and whether that length is exact or an upper
  bound. Both readings apply as one store of that many bytes, so the
  bound is a fact for the detectors.
- ``frees`` names the argument positions the callee frees on every
  path. ``may_frees`` names the positions it frees on some path only.
  Freeing reads the pointer and writes nothing through it, so a freed
  argument does not invalidate the object's contents here; the
  detectors read the facts from the summary itself. A may-free keeps
  the object's contents unknown all the same, because the object may
  have been freed and its memory reused: the effect step forgets it
  like an unbounded write, without marking it freed.
- ``returns`` says what the return register holds: an unknown value,
  or a heap object named by the call site for an allocation, with the
  allocation family and whether it may be NULL when those are known.
- ``never_returns`` says control never comes back, and the caller's
  path ends at the call.
- ``returns_twice`` marks ``setjmp`` and its kin. The second return
  arrives from a ``longjmp`` made later, with whatever the frame held
  then, so the call forgets every frame slot on top of the
  conservative effect.

- ``writes_only_arguments`` promises that the callee writes no memory
  beyond what ``writes`` names: no global, no heap object it could
  reach some other way, and no structure returned through the indirect
  result register (AAPCS64 x8). Left False, every global and heap slot
  goes at the call, and the indirect result register is a pointer
  argument, as under the conservative rule.
- ``writes_anywhere`` says the callee may write through a pointer it
  cannot name: one it loaded from memory, or one an unknown callee of
  its own was handed. Such a write may land in any object the caller
  can reach, an argument the summary does not name included, so the
  memory effect is the conservative rule whole, and only the return,
  no-return, free and format facts stand.

The engine reads pointer arguments out of the convention's integer
argument registers. A summary that names a position at or beyond the
register count, a stack argument the engine cannot read yet, takes the
conservative memory effect whole; its return and no-return facts still
apply.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Protocol, runtime_checkable

from blint.lib.memsafe.state import (
    PTR_WIDTH,
    AbstractState,
    Pointer,
    RegionKind,
    constant,
    unknown,
)
from blint.lib.memsafe.transfer import TransferContext

# The largest write a summary's length applies as one exact store. A
# longer one, or a length that reads as negative, is taken as unknown,
# which is the conservative effect for that argument.
MAX_BOUNDED_WRITE = 1 << 12

_ALLOCATOR_NAMES: frozenset[str] | None = None


def allocator_names() -> frozenset[str]:
    """The names whose return value names a heap region by the call site.

    The names come from the API-summary table, which the call name and
    import tables feed; the rule matches local names on purpose,
    because a statically linked allocator is a local function. A broken
    table file raises where the first caller can see it, never quietly
    empties the set.
    """
    global _ALLOCATOR_NAMES
    if _ALLOCATOR_NAMES is None:
        from blint.lib.memsafe.apis import table

        _ALLOCATOR_NAMES = table().allocator_names
    return _ALLOCATOR_NAMES


@dataclass(frozen=True)
class WriteLength:
    """The length a summary's write through one argument covers.

    ``argument`` names the argument position that holds the length,
    ``plus`` a slack the callee adds beyond that value (``strncat``
    appends its terminator after ``n`` bytes, so its upper bound is
    ``n + 1``), ``constant`` a fixed byte count, and neither one an
    unknown length, which is what the conservative rule assumes.
    ``offset`` is the byte offset inside the object the argument points
    to where the write starts, or None when the callee writes at an
    offset the summary cannot name; a write at an unknown offset forgets
    the whole object, so None is the conservative reading. ``bound``
    says whether the length is exact or an upper bound; the effect step
    applies both as one store of that many bytes, and the detectors read
    the difference.
    """

    argument: int | None = None
    plus: int = 0
    constant: int | None = None
    offset: int | None = 0
    bound: str = "exact"

    @classmethod
    def unknown(cls, offset: int | None = 0, bound: str = "exact") -> WriteLength:
        return cls(offset=offset, bound=bound)

    @classmethod
    def of_argument(
        cls, position: int, plus: int = 0, offset: int | None = 0, bound: str = "exact"
    ) -> WriteLength:
        return cls(argument=position, plus=plus, offset=offset, bound=bound)

    @classmethod
    def of_constant(cls, value: int, offset: int | None = 0, bound: str = "exact") -> WriteLength:
        return cls(constant=value, offset=offset, bound=bound)

    @property
    def is_unknown(self) -> bool:
        return self.argument is None and self.constant is None


@dataclass(frozen=True)
class ReturnSpec:
    """What a call's return register holds.

    ``unknown`` is the conservative answer: the caller-saved clobber
    already emptied the register. ``allocation`` names a heap object by
    the call site, the way the engine names an allocator's return, with
    ``family`` the allocation family the callee's own summary or table
    entry names and ``may_null`` whether the allocation may fail.
    ``argument`` names the call's own argument the callee returns:
    ``strcpy`` and its kin return their destination, which the effect
    step reads out of the argument register before the clobber and
    writes to the return register after it.
    """

    kind: str = "unknown"
    argument_position: int | None = None
    family: str = ""
    may_null: bool = False

    @classmethod
    def allocation(cls, family: str = "", may_null: bool = False) -> ReturnSpec:
        return cls(kind="allocation", family=family, may_null=may_null)

    @classmethod
    def argument(cls, position: int, may_null: bool = False) -> ReturnSpec:
        return cls(kind="argument", argument_position=position, may_null=may_null)


@dataclass(frozen=True)
class FormatPass:
    """A parameter the callee passes on as a format argument.

    ``argument`` names the parameter position the callee hands to a
    format function, and ``variadic_from`` the position where its own
    variadic arguments start, when the callee is variadic and the code
    proves where they start. ``va_list_argument`` names the position
    where the callee consumes a va_list it was handed, for the wrapper
    that forwards its own variadic arguments through one. A caller
    whose format argument passes the constant-format gate may take the
    summary's narrowed effect; any other caller keeps the conservative
    memory effect. The fact itself stands either way, and the detectors
    read it to report a format that reaches the callee from its caller.
    """

    argument: int
    variadic_from: int | None = None
    va_list_argument: int | None = None


@dataclass(frozen=True)
class CallSummary:
    """What one callee does to its arguments, as data.

    A provider hands out a summary only where it has evidence, and
    every field at its default keeps the conservative behaviour for
    that part: ``writes``, ``frees`` and ``may_frees`` left empty leave
    the memory effects conservative, ``returns`` left unknown leaves
    the return register unknown, and ``never_returns`` left False keeps
    the path. ``writes_only_arguments`` left False keeps every global
    and heap slot going at the call. ``format`` left None says nothing
    about a parameter passed on as a format. A provider that has
    nothing to say about a callee returns None, which is the same as
    having no provider at all.
    """

    writes: Mapping[int, WriteLength] = field(default_factory=dict)
    frees: frozenset[int] = frozenset()
    may_frees: frozenset[int] = frozenset()
    returns: ReturnSpec = field(default_factory=ReturnSpec)
    never_returns: bool = False
    writes_only_arguments: bool = False
    returns_twice: bool = False
    format: FormatPass | None = None
    writes_anywhere: bool = False

    @property
    def narrows_memory(self) -> bool:
        """Whether the summary says anything about the callee's writes."""
        if self.writes_anywhere:
            return False
        return bool(self.writes or self.frees or self.may_frees or self.writes_only_arguments)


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
    takes that function's summary. ``import_library`` is the supplying
    library those same tables record, which separates the DLL families
    on PE. ``argument_addresses`` holds, per argument register, the
    absolute address the caller's state proves the register holds (a
    pointer into a data object with a constant offset), or None; a
    provider reads a format string through it. The call-effect step
    fills it from the state before it asks the provider.
    """

    address: int
    target: int | None = None
    name: str | None = None
    import_name: str | None = None
    import_library: str = ""
    argument_addresses: tuple[int | None, ...] = ()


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
    summary = None
    if provider is not None:
        call = replace(call, argument_addresses=_argument_addresses(state, registers))
        summary = provider.summary_for(call)
    # A callee that returns one of its own arguments (``strcpy`` returns
    # its destination) is read before the clobber: the argument
    # registers are caller-saved, and the clobber would empty them.
    return_pointer = _returned_argument(summary, registers, state)
    if summary is None or not summary.narrows_memory or not _positions_readable(summary, len(registers)):
        state.clobber_caller_saved(
            convention.caller_saved,
            registers,
            home_area_bytes=convention.stack.home_area_bytes,
            indirect_result_register=convention.indirect_result_register,
        )
        if summary is not None:
            if summary.returns_twice:
                state.forget_frame()
            _apply_return(state, summary, call.address, ctx, return_pointer)
            return CallEffect(state=state, returns=not summary.never_returns)
        if bare_name(call.name) in allocator_names():
            state.write_register(convention.integer_return_registers[0], state.allocate(call.address))
        return CallEffect(state=state, returns=True)
    # The lengths and the pointers are read before the clobber: they
    # sit in caller-saved registers themselves. A may-free is applied
    # as a may-free: the object's contents go, the way an unbounded
    # write through it would forget them, but nothing marks it freed;
    # the detectors read that fact from the summary itself.
    bounded: list[tuple[Pointer, int]] = []
    bounded_positions: set[int] = set()
    unbounded: set[int] = set(summary.may_frees)
    for position, length in sorted(summary.writes.items()):
        if position in unbounded:
            continue
        count = _length_bytes(length, state, ctx)
        ptr = _write_pointer(state.read_pointer(registers[position]), length.offset)
        if count is None or ptr is None:
            unbounded.add(position)
        elif count:
            # A count of zero writes nothing, and the object stays whole.
            bounded.append((ptr, count))
            bounded_positions.add(position)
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
        bounded_arguments=frozenset(bounded_positions),
    )
    for ptr, count in bounded:
        state.store_through(ptr, count, unknown(count * 8))
    _apply_return(state, summary, call.address, ctx, return_pointer)
    return CallEffect(state=state, returns=not summary.never_returns)


def _argument_addresses(state: AbstractState, registers: tuple[str, ...]) -> tuple[int | None, ...]:
    """The absolute address each argument register provably holds.

    A pointer into a data object keys on the address it was formed
    from, so a constant offset gives the absolute address. Any other
    value gives None.
    """
    addresses: list[int | None] = []
    for family in registers:
        ptr = state.read_pointer(family)
        offset = ptr.offset.as_constant() if ptr is not None else None
        if ptr is None or ptr.region.kind is not RegionKind.DATA or offset is None or not isinstance(ptr.region.key, int):
            addresses.append(None)
            continue
        addresses.append(ptr.region.key + offset)
    return tuple(addresses)


def _positions_readable(summary: CallSummary, register_count: int) -> bool:
    """Whether every position a summary names sits in an argument register."""
    positions = [*summary.writes, *summary.frees, *summary.may_frees]
    positions += [length.argument for length in summary.writes.values() if length.argument is not None]
    if summary.returns.argument_position is not None:
        positions.append(summary.returns.argument_position)
    return all(0 <= position < register_count for position in positions)


def _write_pointer(ptr: Pointer | None, offset: int | None) -> Pointer | None:
    """The pointer a summary's write stores through.

    The write lands at the offset the summary names on top of the
    offset the caller's argument already carries. Either offset unknown,
    or no pointer in the argument register at all, gives None, which
    the effect step reads as an unbounded write through the argument.
    """
    if ptr is None or offset is None:
        return None
    base = ptr.offset.as_constant()
    if base is None:
        return None
    return Pointer(ptr.region, constant(base + offset, PTR_WIDTH))


def _returned_argument(
    summary: CallSummary | None, registers: tuple[str, ...], state: AbstractState
) -> Pointer | None:
    """The argument a summary says the callee returns, read early.

    ``strcpy`` returns its destination exactly, so the effect step
    carries the pointer over the clobber. A position the register
    count cannot hold leaves None, and the return register stays
    whatever the clobber made it.
    """
    if summary is None or summary.returns.kind != "argument":
        return None
    position = summary.returns.argument_position
    if position is None or not 0 <= position < len(registers):
        return None
    return state.read_pointer(registers[position])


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
        if count is not None:
            count += length.plus
    else:
        return None
    if count is None or not 0 <= count <= MAX_BOUNDED_WRITE:
        return None
    return count


def _apply_return(
    state: AbstractState,
    summary: CallSummary,
    site: int,
    ctx: TransferContext,
    return_pointer: Pointer | None = None,
) -> None:
    """Set the return register from a summary's return spec."""
    if summary.returns.kind == "allocation":
        state.write_register(ctx.convention.integer_return_registers[0], state.allocate(site))
    elif summary.returns.kind == "argument" and return_pointer is not None and not summary.returns.may_null:
        # A callee that may return NULL instead leaves the register
        # unknown: the pointer alone would claim it is never NULL.
        state.write_register(ctx.convention.integer_return_registers[0], return_pointer)


__all__ = [
    "MAX_BOUNDED_WRITE",
    "CallEffect",
    "CallSite",
    "CallSummary",
    "FormatPass",
    "ReturnSpec",
    "SummaryProvider",
    "WriteLength",
    "allocator_names",
    "bare_name",
    "call_effect",
]
