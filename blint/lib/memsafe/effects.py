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
argument registers and, on i386 and ARM32, out of the outgoing stack
slots the caller filled, by the position each one lives at. A summary
that names a position the convention and the callee's widths cannot
place, a stack argument the engine cannot read yet, takes the
conservative memory effect whole; its return and no-return facts still
apply.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Protocol, runtime_checkable

from blint.lib import win_api_stack
from blint.lib.abi import (
    CallingConvention,
    convention_for_callee,
    decorated_argument_bytes,
)
from blint.lib.memsafe import domain
from blint.lib.memsafe.domain import Value, input_flags, with_input_flags
from blint.lib.memsafe.probes import StackProbe
from blint.lib.memsafe.state import (
    OUTGOING_ARGUMENT_BYTES,
    AbstractState,
    Pointer,
    Region,
    RegionKind,
    constant,
    unknown,
)
from blint.lib.memsafe.transfer import (
    TransferContext,
    argument_layout,
    argument_reading,
)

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
    # True when the bytes written come from a known input source, so a
    # copy of them, or a load from the object written, carries the
    # input flag: the API table's ``input`` fact for a library call,
    # or a callee that fills its argument from such a source.
    from_input: bool = False
    # Where the callee compared the length first: the lowest and highest
    # value it writes with, both included. Only for ``argument``.
    argument_range: tuple[int, int] | None = None

    def admits(self, value: Value | None) -> bool:
        """Whether every value the length argument may hold passes the callee's own check."""
        if self.argument_range is None:
            return True
        low, high = self.argument_range
        if value is None:
            return False
        reading = value.signed_reading() if low < 0 else value.unsigned_reading()
        return reading is not None and low <= reading[0] and reading[1] <= high

    @classmethod
    def unknown(
        cls, offset: int | None = 0, bound: str = "exact", *, from_input: bool = False
    ) -> WriteLength:
        return cls(offset=offset, bound=bound, from_input=from_input)

    @classmethod
    def of_argument(
        cls,
        position: int,
        plus: int = 0,
        offset: int | None = 0,
        bound: str = "exact",
        *,
        from_input: bool = False,
        argument_range: tuple[int, int] | None = None,
    ) -> WriteLength:
        return cls(
            argument=position,
            plus=plus,
            offset=offset,
            bound=bound,
            from_input=from_input,
            argument_range=argument_range,
        )

    @classmethod
    def of_constant(
        cls,
        value: int,
        offset: int | None = 0,
        bound: str = "exact",
        *,
        from_input: bool = False,
    ) -> WriteLength:
        return cls(constant=value, offset=offset, bound=bound, from_input=from_input)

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
    # True when the returned plain value derives from a known input
    # call on some path: the callee returns bytes a ``read`` filled.
    # A value that is input only because the callee is exported does
    # not count; its callers in this binary chose that value.
    from_input: bool = False
    # True when the returned value is the address of a cell holding
    # input, the way ``__p___argc`` returns the argument count's.
    points_to_input: bool = False
    # True when the returned value counts the bytes an object holds, so
    # it lies between zero and PTRDIFF_MAX.
    object_count: bool = False
    # The argument position the returned number never exceeds, and
    # whether the callee returns -1 when it fails. An ``int`` result
    # leaves the upper half of a 64-bit register open.
    at_most: int | None = None
    may_be_negative: bool = False
    int_result: bool = False
    # The argument position whose string the callee converts to the
    # value it returns: ``atoi`` of input bytes returns input.
    converts: int | None = None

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
    # Argument positions the callee fills from a known input source,
    # the variadic output pointers from ``input_variadic_from`` when
    # it names one, and the positions it always leaves terminated.
    input_writes: frozenset[int] = frozenset()
    input_variadic_from: int | None = None
    # The argument position whose bytes must already hold input for
    # the input writes to count: ``sscanf`` converts the string it is
    # given, which is input only when that string is. None means the
    # writes are input whatever the other arguments hold.
    input_requires: int | None = None
    # Argument positions holding the address of a pointer cell the
    # callee fills with the address of a buffer it read input into
    # (``getline``'s ``char **lineptr``).
    input_deref: frozenset[int] = frozenset()
    # Argument positions the callee leaves NUL-terminated on every path
    # back to its caller: a byte-wide zero store, or a terminating
    # callee, that no path to a return skips.
    terminates: frozenset[int] = frozenset()
    # Argument positions the callee terminates on every path where one
    # of its integer arguments meets a condition the callee tests:
    # position -> (argument, operator, signed, constant, width), read
    # as "terminated when argument <operator> constant holds for the
    # argument's low ``width`` bits". ``terminated_positions`` decides
    # it at a call site.
    terminates_when: Mapping[int, tuple[int, str, bool, int, int]] = field(default_factory=dict)
    # Argument positions the callee reads as a C string: a local
    # function that passes one to strlen or its kin, so its callers
    # can tell a string use from a binary read of the same bytes.
    string_reads: frozenset[int] = frozenset()
    # Argument positions whose object the callee reads through (a
    # load through the parameter pointer), so its callers can tell
    # a callee that reads a buffer from one that only writes it.
    reads_params: frozenset[int] = frozenset()
    # Per read position, the furthest byte offset (plus width) the
    # callee provably reads through it, when every such load has a
    # constant offset; absent means the extent is unbounded.
    reads_extent: Mapping[int, int] = field(default_factory=dict)
    returns: ReturnSpec = field(default_factory=ReturnSpec)
    never_returns: bool = False
    writes_only_arguments: bool = False
    returns_twice: bool = False
    format: FormatPass | None = None
    writes_anywhere: bool = False
    # The callee-saved registers the callee's own returns do not give
    # back. The ABI promises the rest, so a caller keeps them across
    # every other call.
    clobbers_callee_saved: frozenset[str] = frozenset()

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


def terminated_positions(
    summary: CallSummary, value_of: Callable[[int], Value | None]
) -> set[int]:
    """The argument positions a call to ``summary``'s callee leaves terminated.

    The unconditional positions always count. A conditional one counts
    when the call's own argument proves the callee's condition:
    ``value_of(position)`` gives the integer an argument holds at the
    call, or None when it is not known.
    """
    out = set(summary.terminates)
    for position, (argument, op, signed, bound, width) in summary.terminates_when.items():
        value = value_of(argument)
        if value is None or value.width < width:
            continue
        if value.width > width:
            value = domain.truncate(value, width)
        if domain.compare(value, op, domain.constant(bound, width), signed=signed) is True:
            out.add(position)
    return out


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
    probe = ctx.frame.probes.get(call.address) if ctx.frame is not None else None
    if probe is not None:
        _apply_stack_probe(state, probe, ctx)
        return CallEffect(state=state)
    convention = ctx.convention
    layout = argument_layout(
        ctx,
        _argument_widths(ctx, call),
        callee_name=call.import_name or call.name,
    )
    registers = convention.integer_argument_registers
    outgoing_bytes = OUTGOING_ARGUMENT_BYTES
    count = _parameter_count(ctx, call)
    if count is not None:
        # Past the last parameter of a known prototype the registers and
        # the stack hold the caller's own values, which the callee never
        # receives.
        registers = registers[:count]
        layout = [slot if position < count else None for position, slot in enumerate(layout)]
        outgoing_bytes = _stack_argument_bytes(layout, ctx)
    summary = None
    if provider is not None:
        call = replace(call, argument_addresses=_argument_addresses(state, ctx, layout))
        summary = provider.summary_for(call)
    # A callee that returns one of its own arguments (``strcpy`` returns
    # its destination) is read before the clobber: the argument
    # registers are caller-saved, and the clobber would empty them.
    return_pointer = _returned_argument(summary, layout, state, ctx)
    converted = _converted_input(summary, layout, state, ctx)
    counted = _counted_result(summary, layout, state, ctx)
    # The buffers a known input source fills, and every argument
    # buffer already holding input bytes, read before the clobber:
    # the write through the first keeps the flag on its destination,
    # and a copy out of the second carries the flag to its own.
    input_sources, sources_call = _input_sources(state, ctx, layout)
    input_positions, input_call = _input_positions(summary, layout, state, ctx)
    input_pointers: dict[int, Pointer | None] = {
        position: _argument_pointer_at(state, ctx, layout, position)
        for position in sorted(input_positions)
    }
    deref_pointers = [
        _argument_pointer_at(state, ctx, layout, position)
        for position in sorted(summary.input_deref if summary is not None else ())
    ]
    if summary is None or not summary.narrows_memory or not _positions_readable(summary, layout):
        state.clobber_caller_saved(
            convention.caller_saved,
            registers,
            home_area_bytes=convention.stack.home_area_bytes,
            indirect_result_register=convention.indirect_result_register,
            stack_argument_pointers=_stack_argument_pointers(state, ctx, layout),
            outgoing_bytes=outgoing_bytes,
        )
        _settle_callee_pop(state, call, convention, ctx)
        if summary is not None:
            if summary.returns_twice:
                state.forget_frame()
            _drop_violated_callee_saved(state, summary, ctx)
            _apply_return(state, summary, call.address, ctx, return_pointer, converted, counted)
            for position, ptr in input_pointers.items():
                if ptr is not None:
                    offset = summary.writes[position].offset if position in summary.writes else 0
                    written = _write_pointer(ptr, offset)
                    if written is not None:
                        state.mark_input(written, call=input_call)
            _mark_deref(state, ctx, deref_pointers)
            return CallEffect(state=state, returns=not summary.never_returns)
        if bare_name(call.name) in allocator_names():
            state.write_register(convention.integer_return_registers[0], state.allocate(call.address))
        return CallEffect(state=state, returns=True)
    # The lengths and the pointers are read before the clobber: they
    # sit in caller-saved registers themselves. A may-free is applied
    # as a may-free: the object's contents go, the way an unbounded
    # write through it would forget them, but nothing marks it freed;
    # the detectors read that fact from the summary itself.
    bounded: list[tuple[Pointer, int, int]] = []
    bounded_positions: set[int] = set()
    unbounded: set[int] = set(summary.may_frees)
    write_pointers: dict[int, Pointer | None] = {}
    for position, length in sorted(summary.writes.items()):
        if position in unbounded or position >= len(layout):
            continue
        count = _length_bytes(length, state, ctx, layout)
        ptr, _value = argument_reading(state, ctx, layout[position])
        ptr = _write_pointer(ptr, length.offset)
        write_pointers[position] = ptr
        if count is None or ptr is None:
            unbounded.add(position)
        elif count:
            # A count of zero writes nothing, and the object stays whole.
            bounded.append((ptr, count, position))
            bounded_positions.add(position)
    for position in (*summary.frees, *summary.may_frees):
        if position >= len(layout) or layout[position] is None:
            unbounded.add(position)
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
        stack_argument_pointers=_stack_argument_pointers(state, ctx, layout),
        outgoing_bytes=outgoing_bytes,
    )
    for ptr, count, position in bounded:
        from_input = position in input_positions
        state.store_through(
            ptr, count, unknown(count * 8, from_input=from_input, from_input_call=from_input and input_call)
        )
        if not from_input and input_sources and not _is_self_copy(ptr, input_sources):
            # A copy out of a buffer that holds input: the destination
            # bytes are input bytes, whatever wrote them.
            state.mark_input(ptr, count, call=sources_call)
    for position in sorted(unbounded & input_positions):
        ptr = input_pointers.get(position)
        if ptr is not None:
            offset = summary.writes[position].offset if position in summary.writes else 0
            written = _write_pointer(ptr, offset)
            if written is not None:
                state.mark_input(written, call=input_call)
    for position in sorted(unbounded - input_positions):
        ptr = write_pointers.get(position)
        if ptr is not None and input_sources and not _is_self_copy(ptr, input_sources):
            state.mark_input(ptr, call=sources_call)
    _mark_deref(state, ctx, deref_pointers)
    _settle_callee_pop(state, call, convention, ctx)
    _drop_violated_callee_saved(state, summary, ctx)
    _apply_return(state, summary, call.address, ctx, return_pointer, converted, counted)
    return CallEffect(state=state, returns=not summary.never_returns)


def _apply_stack_probe(state: AbstractState, probe: StackProbe, ctx: TransferContext) -> None:
    """The effect of a call that only touches the pages of a large frame.

    It writes nothing the caller can see and keeps every register apart
    from its scratch ones; the i386 helpers also move the stack pointer
    down by the size they were given.
    """
    if probe.adjusts:
        size = state.read_register(probe.size_family)
        state.sp_frame_offset = (
            domain.sub(state.sp_frame_offset, size)
            if size is not None and size.width == ctx.ptr_width
            else unknown(ctx.ptr_width)
        )
    for family in probe.scratch:
        state.write_register(family, unknown(ctx.ptr_width))
    state.flags = None


def _drop_violated_callee_saved(state: AbstractState, summary: CallSummary, ctx: TransferContext) -> None:
    """Empty the callee-saved registers the callee's returns break.

    The ABI leaves every callee-saved register standing unless the
    callee's own analysis shows a return that hands it back other than
    it came in, which is what the summary's set names.
    """
    for family in sorted(summary.clobbers_callee_saved):
        state.write_register(family, domain.unknown(ctx.ptr_width))


def _argument_widths(ctx: TransferContext, call: CallSite) -> tuple[int, ...] | None:
    """The callee's argument widths, where a provider knows them.

    The provider of the API summaries knows the prototype of every
    function its table describes; a provider without the question, or
    a callee the tables say nothing about, gives None, and the layout
    keeps every position it cannot prove conservative.
    """
    lookup = getattr(ctx.summary_provider, "argument_widths", None)
    if lookup is None or not call.import_name:
        return None
    return lookup(call.import_name, call.import_library)


def _settle_callee_pop(
    state: AbstractState,
    call: CallSite,
    convention: CallingConvention,
    ctx: TransferContext,
) -> None:
    """Leave the stack pointer where the callee's return leaves it.

    Only i386 lets a callee pop bytes past its return address: the
    stdcall, fastcall and thiscall conventions pop their stack
    arguments, and a System V callee returning a structure in memory
    pops the hidden result pointer with ``ret 4``. Neither shows at the
    call, so the count comes from what is proven about the callee, in
    order:

    * the callee's ``_name@N`` or ``@name@N`` decoration;
    * the callee's own returns, when the call lands on a function of
      this binary and every return pops the same count;
    * the unwind row at the return address, when it counts the frame
      from the stack pointer and agrees the pointer is back where the
      call found it;
    * a C library import the API table describes, which pops nothing:
      its prototypes return scalars and pointers, and the C runtime DLLs
      of PE use cdecl;
    * for a PE import, the Windows API table
      (:mod:`blint.lib.win_api_stack`), which states what the import
      pops. An unwind row that says the pointer moved accepts the
      table's count only when the two agree.

    Anything else, an import no table lists or a callee whose code the
    binary does not hold, may have popped any number of bytes, so the
    stack pointer goes unknown and no frame offset after the call rests
    on a guess.
    """
    if ctx.arch != "i386":
        return
    width = ctx.ptr_width
    site_convention = convention_for_callee(convention, call.name)
    if site_convention.callee_pops_arguments:
        pop_bytes = decorated_argument_bytes(call.name)
        if pop_bytes is None:
            state.sp_frame_offset = unknown(width)
        else:
            state.sp_frame_offset = domain.add(state.sp_frame_offset, domain.constant(pop_bytes, width))
        return
    effect = ctx.frame.call_effects.get(call.address) if ctx.frame is not None else None
    if effect is not None and effect.callee_pop is not None:
        state.sp_frame_offset = domain.add(state.sp_frame_offset, domain.constant(effect.callee_pop, width))
        return
    api = None
    if ctx.pe_image and call.import_name:
        api = win_api_stack.lookup(call.import_name, call.import_library)
    if effect is not None and effect.unwind_delta is not None:
        # The unwind row speaks for this call: it confirms the pointer
        # stayed, or it says the pointer moved by a count the engine
        # takes only when the API table states the same one.
        expected = effect.unwind_delta & ((1 << width) - 1)
        if state.sp_frame_offset.as_constant() == expected:
            return
        if api is not None:
            popped = domain.add(state.sp_frame_offset, domain.constant(api.pop_bytes, width))
            if popped.as_constant() == expected:
                state.sp_frame_offset = popped
                return
    elif _pops_nothing(call, ctx):
        return
    elif api is not None:
        state.sp_frame_offset = domain.add(state.sp_frame_offset, domain.constant(api.pop_bytes, width))
        return
    state.sp_frame_offset = unknown(width)


# The PE DLLs whose exports are C runtime functions, cdecl like every C
# function the API table describes; the rest of the Win32 surface is
# stdcall.
_C_RUNTIME_DLL_PREFIXES = ("msvcr", "msvcp", "ucrtbase", "api-ms-win-crt-", "vcruntime", "libgcc", "libstdc++")


def _pops_nothing(call: CallSite, ctx: TransferContext) -> bool:
    """Whether an import the call reaches is a cdecl C function that pops nothing."""
    if not call.import_name:
        return False
    lookup = getattr(ctx.summary_provider, "argument_widths", None)
    if lookup is None or lookup(call.import_name, call.import_library) is None:
        return False
    library = (call.import_library or "").lower()
    if library.endswith(".dll"):
        return library.startswith(_C_RUNTIME_DLL_PREFIXES)
    return True


def _argument_addresses(state: AbstractState, ctx: TransferContext, layout: list) -> tuple[int | None, ...]:
    """The absolute address each argument slot provably holds.

    A pointer into a data object keys on the address it was formed
    from, so a constant offset gives the absolute address. Any other
    value gives None.
    """
    addresses: list[int | None] = []
    for slot in layout:
        if slot is None:
            addresses.append(None)
            continue
        if slot[0] == "reg":
            ptr = state.read_pointer(slot[1])
        else:
            ptr, _value = argument_reading(state, ctx, slot)
        offset = ptr.offset.as_constant() if ptr is not None else None
        if ptr is None or ptr.region.kind is not RegionKind.DATA or offset is None or not isinstance(ptr.region.key, int):
            addresses.append(None)
            continue
        addresses.append(ptr.region.key + offset)
    return tuple(addresses)


def _parameter_count(ctx: TransferContext, call: CallSite) -> int | None:
    """How many parameters an import takes, None where that is unknown or open."""
    lookup = getattr(ctx.summary_provider, "argument_count", None)
    if lookup is None or not call.import_name:
        return None
    count, open_ended = lookup(call.import_name, call.import_library)
    return None if open_ended else count


def _stack_argument_bytes(layout: list, ctx: TransferContext) -> int:
    """The bytes above the stack pointer a known prototype's arguments fill."""
    return max(
        (int(slot[1]) + ctx.ptr_width // 8 for slot in layout if slot is not None and slot[0] == "stack"),
        default=0,
    )


def _stack_argument_pointers(state: AbstractState, ctx: TransferContext, layout: list) -> dict[int, Pointer | None]:
    """The pointer of each argument position that lives outside a register.

    The clobber forgets what every pointer argument reaches, the
    stack-passed ones included; the register positions it reads
    itself, and the stack positions it takes from here. A slot that
    holds no pointer the state can name maps to None, which the clobber
    reads as an address it cannot bound, the way it reads such a
    register.
    """
    pointers: dict[int, Pointer | None] = {}
    for position, slot in enumerate(layout):
        if slot is None or slot[0] == "reg":
            continue
        ptr, _value = argument_reading(state, ctx, slot)
        pointers[position] = ptr
    return pointers


def _positions_readable(summary: CallSummary, layout: list) -> bool:
    """Whether every position a summary names sits in a slot the state reads."""
    positions = [*summary.writes, *summary.frees, *summary.may_frees]
    positions += [length.argument for length in summary.writes.values() if length.argument is not None]
    if summary.returns.argument_position is not None:
        positions.append(summary.returns.argument_position)
    return all(0 <= position < len(layout) and layout[position] is not None for position in positions)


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
    return Pointer(ptr.region, constant(base + offset, ptr.offset.width))


def _returned_argument(
    summary: CallSummary | None,
    layout: list,
    state: AbstractState,
    ctx: TransferContext,
) -> Pointer | None:
    """The argument a summary says the callee returns, read early.

    ``strcpy`` returns its destination exactly, so the effect step
    carries the pointer over the clobber. A position the layout cannot
    place leaves None, and the return register stays whatever the
    clobber made it.
    """
    if summary is None or summary.returns.kind != "argument":
        return None
    position = summary.returns.argument_position
    if position is None or not 0 <= position < len(layout) or layout[position] is None:
        return None
    slot = layout[position]
    if slot[0] == "reg":
        # A register the state does not prove holds a pointer leaves
        # None, and the return register stays whatever the clobber
        # made of it.
        return state.read_pointer(slot[1])
    ptr, _value = argument_reading(state, ctx, slot)
    return ptr


def _length_bytes(
    length: WriteLength, state: AbstractState, ctx: TransferContext, layout: list
) -> int | None:
    """The byte count a summary's written length names, when it holds one.

    A constant length is one; a length said to be another argument's
    value is that argument's reading when it holds a constant, the
    wide value of a register pair included. A length above
    :data:`MAX_BOUNDED_WRITE`, one that reads as negative included,
    and anything else is an unknown length.
    """
    if length.constant is not None:
        count = length.constant
    elif length.argument is not None and length.argument < len(layout):
        _ptr, value = argument_reading(state, ctx, layout[length.argument])
        count = value.as_constant() if value is not None and length.admits(value) else None
        if count is not None:
            count += length.plus
    else:
        return None
    if count is None or not 0 <= count <= MAX_BOUNDED_WRITE:
        return None
    return count


def _input_positions(
    summary: CallSummary | None, layout: list, state: AbstractState, ctx: TransferContext
) -> tuple[set[int], bool]:
    """The argument positions a call fills with input, and whether a known input call filled them.

    A summary that names an ``input_requires`` position fills them only
    when that argument's bytes already hold input, and passes on what
    kind of input it was.
    """
    if summary is None:
        return set(), False
    positions = {p for p in summary.input_writes if 0 <= p < len(layout)}
    positions.update(
        p for p, length in summary.writes.items() if length.from_input and 0 <= p < len(layout)
    )
    if summary.input_variadic_from is not None:
        positions.update(range(summary.input_variadic_from, len(layout)))
    if not positions:
        return set(), False
    if summary.input_requires is None:
        return positions, True
    required = summary.input_requires
    if not 0 <= required < len(layout) or layout[required] is None:
        return set(), False
    ptr, value = argument_reading(state, ctx, layout[required])
    if isinstance(value, Value) and value.points_to_input:
        return positions, True
    if ptr is None:
        return set(), False
    found, call, _deref = state.input_tag(ptr, 1)
    return (positions, call) if found else (set(), False)


def _input_sources(
    state: AbstractState, ctx: TransferContext, layout: list
) -> tuple[list[Pointer], bool]:
    """The argument buffers that already hold input, and whether a known input call filled any.

    A copy out of one of them carries the input to its destination. An
    argument holding the address of an input buffer (a getline line, an
    argv string) counts too; it names no buffer the state tracks.
    """
    sources: list[Pointer] = []
    call = False
    for slot in layout:
        if slot is None:
            continue
        ptr, value = argument_reading(state, ctx, slot)
        if ptr is not None:
            found, from_call, _deref = state.input_tag(ptr, 1)
            if found:
                sources.append(ptr)
                call = call or from_call
        elif isinstance(value, Value) and value.points_to_input:
            sources.append(Pointer(Region(RegionKind.UNKNOWN), value))
            call = True
    return sources, call


def _converted_input(
    summary: CallSummary | None, layout: list, state: AbstractState, ctx: TransferContext
) -> dict[str, bool]:
    """The input flags of a string a conversion such as ``atoi`` reads its result from."""
    position = summary.returns.converts if summary is not None else None
    if position is None or position >= len(layout) or layout[position] is None:
        return {}
    ptr, value = argument_reading(state, ctx, layout[position])
    if isinstance(value, Value) and value.points_to_input:
        return {"from_input": True, "from_input_call": True}
    if ptr is None:
        return {}
    found, call, _deref = state.input_tag(ptr, 1)
    return {"from_input": True, "from_input_call": call} if found else {}


def _mark_deref(state: AbstractState, ctx: TransferContext, pointers: list[Pointer | None]) -> None:
    """Mark the pointer cells a call filled with the address of an input buffer."""
    for ptr in pointers:
        if ptr is not None:
            state.mark_input(ptr, ctx.ptr_width // 8, call=True, deref=True)


def _argument_pointer_at(
    state: AbstractState, ctx: TransferContext, layout: list, position: int
) -> Pointer | None:
    """The pointer one argument position holds, before any clobber."""
    if not 0 <= position < len(layout) or layout[position] is None:
        return None
    slot = layout[position]
    if slot[0] == "reg":
        return state.read_pointer(slot[1])
    ptr, _value = argument_reading(state, ctx, slot)
    return ptr


def _counted_result(
    summary: CallSummary | None, layout: list, state: AbstractState, ctx: TransferContext
) -> Value | None:
    """The range of a result that never exceeds one of the call's arguments."""
    position = summary.returns.at_most if summary is not None else None
    if position is None or position >= len(layout) or layout[position] is None:
        return None
    _ptr, asked = argument_reading(state, ctx, layout[position])
    reading = asked.unsigned_reading() if asked is not None else None
    width = 32 if summary.returns.int_result else ctx.ptr_width
    if reading is None or reading[1] > domain.signed_max(width):
        return None
    low = -1 if summary.returns.may_be_negative else 0
    return domain.interval(low, reading[1], width, signed=low < 0)


def _is_self_copy(ptr: Pointer, sources: list[Pointer]) -> bool:
    """Whether ``ptr`` is the very buffer a copy reads from."""
    return any(
        ptr.region == source.region and ptr.offset.as_constant() == source.offset.as_constant()
        for source in sources
    )


def _apply_return(
    state: AbstractState,
    summary: CallSummary,
    site: int,
    ctx: TransferContext,
    return_pointer: Pointer | None = None,
    converted: dict[str, bool] | None = None,
    counted: Value | None = None,
) -> None:
    """Set the return register from a summary's return spec.

    ``converted`` holds the input flags of the string the callee turned
    into its result, and ``counted`` the range the callee's own argument
    puts on its result, both read before the clobber.
    """
    if summary.returns.kind == "allocation":
        state.write_register(ctx.convention.integer_return_registers[0], state.allocate(site))
    elif summary.returns.kind == "argument" and return_pointer is not None and not summary.returns.may_null:
        # A callee that may return NULL instead leaves the register
        # unknown: the pointer alone would claim it is never NULL.
        state.write_register(ctx.convention.integer_return_registers[0], return_pointer)
    elif counted is not None:
        family = ctx.convention.integer_return_registers[0]
        flags = input_flags(state.read_register(family))
        if counted.width == ctx.ptr_width:
            state.write_register(family, with_input_flags(counted, flags))
        else:
            state.write_register(family, domain.unknown(ctx.ptr_width, **flags))
            state.low_views[family] = with_input_flags(counted, flags)
    elif summary.returns.object_count:
        family = ctx.convention.integer_return_registers[0]
        flags = input_flags(state.read_register(family))
        state.write_register(
            family, domain.interval(0, domain.signed_max(ctx.ptr_width), ctx.ptr_width, **flags)
        )
    elif summary.returns.from_input or summary.returns.points_to_input or converted:
        # The flags ride on whatever the clobber left, a cell or none,
        # so the register's shape stays what the summary alone gives.
        family = ctx.convention.integer_return_registers[0]
        flags = dict(converted or {})
        if summary.returns.from_input:
            flags.update(from_input=True, from_input_call=True)
        if summary.returns.points_to_input:
            flags["points_to_input"] = True
        cell = state.registers.get(family)
        if cell is None:
            state.note_absent_input(family, flags)
        elif isinstance(cell, Value):
            state.write_register(family, with_input_flags(cell, flags))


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
    "terminated_positions",
]
