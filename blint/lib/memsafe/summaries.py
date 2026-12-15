"""Function summaries computed bottom-up over the binary's own call graph.

The API-summary layer describes what library functions do. A wrapper in
the binary itself hides the library call behind it: a copy helper that
calls ``memcpy``, a logging function that passes its parameter to
``vfprintf``, a destroy function that frees its argument. This pass
computes what each of those functions does to its own arguments, from
the function's code and the summaries of its callees, and hands the
results to the call-effect step as ordinary :class:`CallSummary` data.

The pass builds the call graph over the binary's own functions from
direct call targets, splits it into strongly connected components, and
analyses them bottom-up. A function inside a component starts from a
bottom summary, and the component is iterated until the summaries stop
changing or a bound is hit; on the bound every function in the
component falls back to no summary. Functions in the same bottom-up
level are independent: :class:`FunctionSummaryProvider` reads a frozen
mapping of summaries and holds no state of its own, so a level could
later run in blint's process pool.

A summary is keyed by the function's entry address, never by its name,
and is computed only from the function's code and the summaries of its
callees. It is kept only when the function was fully analysed: the
fixed point converged and no reason was recorded. Anything else hands
out None, and the callers keep the conservative effect. A function that
may write memory its summary cannot name (a store through a pointer the
state cannot place, a callee with the conservative memory effect, an
instruction the engine does not model, a path that runs off its end)
carries ``writes_anywhere``, and its callers take the conservative
memory effect while its return, no-return, free and format facts stand.

Calls are bound to a local definition per format before a summary
applies. A direct call whose target is the definition address is bound.
A call through a stub is bound only when the binary's own tables show
the slot's symbol is defined in the binary and cannot be preempted at
load time: a LOCAL binding, PROTECTED or HIDDEN visibility, the
symbolic binding flags, or the binary is an executable, whose own
definitions always win the lookup. Every other stub call, an exported
shared-object symbol reached through its PLT stub included, is
interposable: another definition can replace it, so the call keeps the
conservative effect. Mach-O and PE import stubs never name local
definitions.
"""

from __future__ import annotations

import contextlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from blint.lib.memsafe.apis import ApiSummaryProvider, MemoryReader, format_argument_is_constant
from blint.lib.memsafe.driver import (
    FunctionAnalysis,
    _condition_of_branch,
    _facts_usable,
    _resolve_call_name,
    is_guarded,
    leaves_through_jump,
)
from blint.lib.memsafe.effects import (
    CallSite,
    CallSummary,
    FormatPass,
    ReturnSpec,
    SummaryProvider,
    WriteLength,
    _argument_addresses,
    _positions_readable,
    allocator_names,
    bare_name,
)
from blint.lib.memsafe.engine import analyze_function
from blint.lib.memsafe.isa.model import InstructionKind
from blint.lib.memsafe.isa.structured import decode_binary_function
from blint.lib.memsafe.replay import _step_replay
from blint.lib.memsafe.state import AbstractState, Pointer, RegionKind
from blint.lib.memsafe.transfer import (
    STACK_ARGUMENT_SLOTS,
    WRITES,
    TransferContext,
    _resolve_address,
    argument_layout,
    argument_reading,
    promote_base,
    zero_test_facts,
)

# The component iteration stops after this many rounds; on the bound
# every member falls back to no summary.
MAX_COMPONENT_ITERATIONS = 5


@dataclass(frozen=True)
class LocalFunction:
    """One function of the binary, by its definition address."""

    address: int
    size: int
    name: str


class CallTargets:
    """Which call targets reach the binary's own definitions.

    ``functions`` maps each definition address to its size. A call is
    bound to a local definition when its target is that address, or,
    on ELF, when the stub or slot it reaches names a locally defined
    symbol the load-time lookup cannot replace. Everything else, an
    exported shared-object symbol reached through its PLT stub
    included, is interposable and keeps the conservative effect.
    """

    def __init__(self, functions: Mapping[int, int]) -> None:
        self.functions = dict(functions)
        self._bound_stub: dict[int, int] = {}
        self._bound_slot: dict[int, int] = {}
        # The stubs and slots the import tables name, by address: a tail
        # jump to a stub carries no import name of its own, because the
        # import tables are read for calls only.
        self.import_names: dict[int, tuple[str, str]] = {}
        # Only 32-bit ARM code carries the Thumb bit in a symbol
        # address, so only there can a call target and its symbol
        # differ by bit 0. On the other architectures a symbol one byte
        # past a call target is an unrelated definition, and binding
        # the call to it would hide the import the tables name.
        self.interworking = False

    @classmethod
    def from_binary(cls, parsed_obj: Any, functions: Mapping[int, int]) -> CallTargets:
        """The binding tables of one binary, from its own symbols."""
        targets = cls(functions)
        # The stubs and slots the import tables name, on every
        # format: a tail jump to a stub carries no import name of
        # its own, and the summary walk reads it from here.
        from blint.lib.call_names import call_name_lookup

        for address, import_name in call_name_lookup(parsed_obj).items():
            targets.import_names[address] = (import_name.name, import_name.library)
        if _is_elf(parsed_obj):
            import lief

            targets.interworking = parsed_obj.header.machine_type == lief.ELF.ARCH.ARM
            targets._read_elf_binding(parsed_obj)
        return targets

    def bound_function(self, call: CallSite) -> int | None:
        """The local definition this call is bound to, or None."""
        if call.target is not None:
            if call.target in self.functions:
                return call.target
            if self.interworking:
                # A Thumb function's symbol address carries bit 0, and
                # the branch that reaches it does not; try the address
                # both ways before giving up.
                for candidate in (call.target & ~1, call.target | 1):
                    if candidate != call.target and candidate in self.functions:
                        return candidate
            return self._bound_stub.get(call.target)
        # An indirect call reads its target from a slot; the slot the
        # import tables name may bind to the binary's own definition.
        return self._bound_slot.get(call.address)

    def _read_elf_binding(self, parsed_obj: Any) -> None:
        """The ELF stubs and slots that bind to the binary's own symbols.

        The import tables name a stub or slot through the dynamic
        relocation that binds it. When the relocation's symbol is
        defined in this binary, the stub names program code; the call
        it carries is bound only when that symbol cannot be preempted:
        a LOCAL binding, PROTECTED or HIDDEN visibility, the symbolic
        binding flags, or an executable, whose own definitions always
        win the lookup.
        """
        defined, preemptible = _elf_defined_symbols(parsed_obj)
        symbolic = _elf_symbolic_binding(parsed_obj)
        executable = _elf_is_executable(parsed_obj)
        from blint.lib.call_names import call_name_lookup

        for address, import_name in call_name_lookup(parsed_obj).items():
            self.import_names[address] = (import_name.name, import_name.library)
        if not defined:
            return
        for address, import_name in call_name_lookup(parsed_obj).items():
            name = import_name.name
            if name not in defined:
                continue
            if not (executable or symbolic) and defined[name] in preemptible:
                continue
            start = defined[name]
            if start in self.functions:
                self._bound_stub[address] = start
                self._bound_slot[address] = start


def _is_elf(parsed_obj: Any) -> bool:
    import lief

    return isinstance(parsed_obj, lief.ELF.Binary)


def _elf_defined_symbols(parsed_obj: Any) -> tuple[dict[str, int], set[int]]:
    """The function symbols the binary defines, and which are preemptible.

    A GLOBAL symbol with DEFAULT visibility in a shared object can be
    replaced by an earlier definition at load time; LOCAL bindings and
    PROTECTED or HIDDEN visibility cannot.
    """
    import lief

    defined: dict[str, int] = {}
    preemptible: set[int] = set()
    ambiguous: set[str] = set()
    with contextlib.suppress(Exception):
        for symbol in parsed_obj.dynamic_symbols:
            if not symbol.name or symbol.shndx == 0 or symbol.type != lief.ELF.Symbol.TYPE.FUNC:
                continue
            name = symbol.name.strip()
            if defined.get(name, symbol.value) != symbol.value:
                # Two versions of one name at different addresses: the
                # relocation names one of them, and the name alone cannot
                # tell which, so neither binds.
                ambiguous.add(name)
            defined[name] = symbol.value
            preemptable_binding = symbol.binding in (
                lief.ELF.Symbol.BINDING.GLOBAL,
                lief.ELF.Symbol.BINDING.WEAK,
            )
            if preemptable_binding and symbol.visibility == lief.ELF.Symbol.VISIBILITY.DEFAULT:
                preemptible.add(symbol.value)
    for name in ambiguous:
        defined.pop(name, None)
    return defined, preemptible


# DT_FLAGS DF_SYMBOLIC, and DT_FLAGS_1 DF_1_PIE.
_DF_SYMBOLIC = 0x2
_DF_1_PIE = 0x08000000


def _elf_dynamic_flags(parsed_obj: Any) -> tuple[bool, int]:
    """Whether DT_SYMBOLIC is present, and DT_FLAGS and DT_FLAGS_1 or-ed by tag."""
    import lief

    tags = lief.ELF.DynamicEntry.TAG
    symbolic = False
    flags = 0
    flags_1 = 0
    with contextlib.suppress(Exception):
        for entry in parsed_obj.dynamic_entries:
            if entry.tag == tags.SYMBOLIC:
                symbolic = True
            elif entry.tag == tags.FLAGS:
                flags |= int(entry.value)
            elif entry.tag == tags.FLAGS_1:
                flags_1 |= int(entry.value) << 32
    return symbolic, flags | flags_1


def _elf_symbolic_binding(parsed_obj: Any) -> bool:
    """Whether the binary asks for symbolic binding (``-Bsymbolic``).

    DT_SYMBOLIC or DF_SYMBOLIC in DT_FLAGS: the dynamic linker then
    looks a reference up in the object itself before anywhere else.
    """
    symbolic, flags = _elf_dynamic_flags(parsed_obj)
    return symbolic or bool(flags & _DF_SYMBOLIC)


def _elf_is_executable(parsed_obj: Any) -> bool:
    """Whether the ELF is an executable: ET_EXEC, or ET_DYN marked DF_1_PIE.

    An interpreter alone does not make one: a shared library may carry
    PT_INTERP to run on its own (glibc's ``libc.so.6`` does) and is
    still loaded as a library whose exported symbols can be preempted.
    A PIE whose linker did not set DF_1_PIE reads as a shared object,
    which only keeps more calls conservative.
    """
    import lief

    with contextlib.suppress(Exception):
        if parsed_obj.header.file_type == lief.ELF.Header.FILE_TYPE.EXEC:
            return True
    _symbolic, flags = _elf_dynamic_flags(parsed_obj)
    return bool((flags >> 32) & _DF_1_PIE)


# -- the chained provider --------------------------------------------------------


class FunctionSummaryProvider:
    """The provider the pass runs the engine with.

    A call bound to a local function takes that function's summary;
    every other call goes to the API-summary provider exactly as the
    engine does today. A bound call never reaches the API provider:
    the stub behind it may name program code, and no entry's promise
    holds for that.
    """

    def __init__(
        self,
        targets: CallTargets,
        summaries: Mapping[int, CallSummary],
        fallback: ApiSummaryProvider,
    ) -> None:
        self._targets = targets
        self._summaries = dict(summaries)
        self._fallback = fallback

    @property
    def summaries(self) -> Mapping[int, CallSummary]:
        """The summaries this provider answers with, frozen at construction."""
        return self._summaries

    def summary_for(self, call: CallSite, *, format_proved: bool = False) -> CallSummary | None:
        """The summary for one call, or None for the conservative rule.

        ``format_proved`` skips the constant-format gate, for the walk
        of a function that passes its own parameter on as the format:
        the gate runs at that function's callers instead.
        """
        bound = self._targets.bound_function(call)
        if bound is not None:
            summary = self._summaries.get(bound)
            return summary if format_proved else self._gated(summary, call)
        return self._fallback.summary_for(call, format_proved=format_proved)

    def _gated(self, summary: CallSummary | None, call: CallSite) -> CallSummary | None:
        """The summary of a local function, gated on the caller's format.

        A format the caller does not prove constant may write through
        ``%n`` into any argument's object, so the memory effect goes
        back to the conservative rule. The return and no-return facts
        keep standing, and the format fact stays, for the detectors.
        """
        if summary is None or summary.format is None:
            return summary
        if format_argument_is_constant(summary.format.argument, call, self._reader):
            return summary
        return CallSummary(
            never_returns=summary.never_returns,
            returns_twice=summary.returns_twice,
            format=summary.format,
            writes_anywhere=True,
        )

    def argument_widths(self, import_name: str, library: str = "") -> tuple[int, ...] | None:
        """The argument widths of one import, answered by the API layer.

        A call bound to a local function takes the layout's own
        conservative answer, because the widths of a function defined
        in this binary are not known here.
        """
        return self._fallback.argument_widths(import_name, library)

    @property
    def _reader(self) -> MemoryReader:
        # The fallback provider's reader is read-only over the binary,
        # so the gate reads the caller's format through it.
        return self._fallback.reader


# -- one function's walk ---------------------------------------------------------

# A free of a pointer the state cannot name: every parameter may be
# that pointer, so the event is uncertain for all of them.
UNCERTAIN_FREE: int | None = None


@dataclass
class _Walk:
    """Everything one function's replayed walk contributed to its summary."""

    # The writes the function makes through its parameters, joined
    # across its own stores and the calls it makes.
    writes: dict[int, WriteLength] = field(default_factory=dict)
    # The free events by call-site address, in instruction order: a
    # parameter position, or None for a free of a pointer the state
    # cannot name, with whether the event certainly frees it.
    free_events: dict[int, list[tuple[int | None, bool]]] = field(default_factory=dict)
    # The parameter positions written at each site, for the facts that
    # decide whether a write's exact length holds on every path.
    write_events: dict[int, set[int]] = field(default_factory=dict)
    # A branch that tests one parameter's pointer against zero, with
    # the edge that holds the zero: the object is absent there, so a
    # free need not run for it.
    guards: dict[int, tuple[int, str]] = field(default_factory=dict)
    # The return register's content at each return instruction.
    returns: list[tuple[int, Any]] = field(default_factory=list)
    return_blocks: set[int] = field(default_factory=set)
    # A tail jump whose target may come back: the function returns
    # through it.
    returning_tail: bool = False
    # The blocks whose walk ends in a tail jump, and the ones holding a
    # conditional tail jump: their paths return through the callee, so
    # they are return points of the function.
    tail_blocks: set[int] = field(default_factory=set)
    conditional_tail_blocks: set[int] = field(default_factory=set)
    # The return spec of each tail callee, with the pointers its
    # arguments held, for the composed return facts.
    tail_returns: list[tuple[int, Any, list[Pointer | None]]] = field(default_factory=list)
    # Why the function may not promise to write only its arguments.
    violation: str | None = None
    # Why the function may write through a pointer it cannot name: an
    # unknown store, a callee whose memory effect is the conservative
    # rule, or a write that lands on no object the state can name.
    # Such a write may reach any object the caller holds, an argument
    # the summary would not name included, so the memory effect of the
    # whole function is the conservative rule.
    anywhere: str | None = None
    # The blocks whose path ends with no return, no tail call, no trap
    # and no call that never comes back: the code runs on past the
    # function's end, so the function may come back by a way the walk
    # cannot read.
    falls_off: set[int] = field(default_factory=set)
    # A callee returned twice: no summary for the function.
    returns_twice: bool = False
    # The allocation each call site produced, for the return facts.
    site_allocations: dict[int, tuple[str, bool]] = field(default_factory=dict)
    # A parameter the function passes on as a format, when one does.
    format: FormatPass | None = None
    # The allocation sites whose object a call may have freed or kept:
    # a pointer to one is no fresh allocation when it is returned.
    released_sites: set[Any] = field(default_factory=set)


def _walk_function(fx: Any, targets: CallTargets, call_names: Mapping[int, str] | None) -> _Walk:
    """Replay one converged analysis block by block, collecting the facts.

    The replay runs the same transfer functions over the same settled
    entry states the fixed point left, so every reading here matches
    the observations the driver recorded.
    """
    walk = _Walk()
    ctx: TransferContext = fx.ctx
    registers = ctx.convention.integer_argument_registers
    names = call_names if call_names is not None else fx.call_names
    for block in sorted(fx.entry_states):
        state = fx.entry_states[block].copy()
        first, last = fx.blocks[block]
        saved_entry_flag = ctx.in_entry_block
        ctx.in_entry_block = block == 0
        ended = False
        try:
            for index in range(first, last + 1):
                ins = fx.instructions[index]
                if ins.kind is InstructionKind.COND_BRANCH:
                    _collect_guard(state, ins, ctx, walk)
                if ins.kind is InstructionKind.CALL and ins.target is not None and ins.target == ins.address + ins.size:
                    # ``call next`` only pushes its return address.
                    _step_replay(state, ins, fx, block, names)
                    continue
                if (
                    ins.kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL)
                    or _is_tail_call(ins, fx, block)
                    or _is_conditional_tail_call(ins, fx)
                ):
                    _collect_call(state, ins, fx, block, names, registers, walk, targets)
                if _writes_unlisted_memory(ins):
                    walk.anywhere = walk.anywhere or "instruction writes memory it does not list"
                    walk.violation = walk.violation or "instruction writes memory it does not list"
                for mem in ins.memory:
                    if mem.direction in WRITES:
                        _collect_store(state, ins, mem, ctx, walk)
                event = _step_replay(state, ins, fx, block, names)
                if event == "return":
                    walk.return_blocks.add(block)
                    _collect_returns(fx, block, index, names, walk)
                    ended = True
                    break
                if event in ("no-return", "tail-call"):
                    ended = True
                    break
        finally:
            ctx.in_entry_block = saved_entry_flag
        if not ended and not fx.successors.get(block) and fx.instructions[last].kind is not InstructionKind.TRAP:
            walk.falls_off.add(block)
    return walk


def _is_tail_call(ins: Any, fx: Any, block: int) -> bool:
    """Whether the instruction ends its block as a tail jump, as the driver reads it."""
    return (
        ins.kind is InstructionKind.JUMP
        and ins.target is not None
        and ins.target not in fx.index_of
    ) or leaves_through_jump(ins, fx.successors.get(block, ()))


def _is_conditional_tail_call(ins: Any, fx: Any) -> bool:
    """Whether a conditional branch calls out on its taken edge.

    The driver records such a call on the taken edge alone and lets the
    path go on along the fall-through, so the summary collects the
    callee's effects as a may: they hold on the taken edge only.
    """
    return (
        ins.kind is InstructionKind.COND_BRANCH
        and ins.target is not None
        and ins.target not in fx.index_of
    )



def _collect_returns(fx: Any, block: int, return_index: int, names: Mapping[int, str] | None, walk: _Walk) -> None:
    """The return register at one return, read once per incoming edge.

    The block's settled entry state joins every path in, and a join of
    a pointer with NULL reads as an unknown pointer, which would hide
    an allocation return. Each predecessor's exit state is replayed
    through the block instead, so every path's own reading is kept and
    the join happens over the return facts, where NULL means may-null.
    A block no edge reaches keeps the joined reading.
    """
    ctx: TransferContext = fx.ctx
    register = ctx.convention.integer_return_registers[0]
    first, _last = fx.blocks[block]
    edges = [
        state
        for pred in sorted(fx.predecessors.get(block, ()))
        if (state := fx.edge_states.get(pred, {}).get(block)) is not None
    ]
    if not edges:
        edges = [fx.entry_states.get(block)]
    for edge_state in edges:
        if edge_state is None:
            continue
        state = edge_state.copy()
        saved_entry_flag = ctx.in_entry_block
        ctx.in_entry_block = block == 0
        try:
            for index in range(first, return_index):
                _step_replay(state, fx.instructions[index], fx, block, names)
        finally:
            ctx.in_entry_block = saved_entry_flag
        walk.returns.append((fx.instructions[return_index].address, state.registers.get(register)))

def _collect_call(
    state: AbstractState,
    ins: Any,
    fx: Any,
    block: int,
    names: Mapping[int, str] | None,
    registers: tuple[str, ...],
    walk: _Walk,
    targets: CallTargets,
) -> None:
    """Record what one call or tail jump contributes, before stepping it.

    The callee's summary comes from the provider the analysis ran
    under. A summary names writes through its argument positions; each
    one lands on the caller's parameter the register held, at the
    offset that reading carries. A free of one of the callee's
    arguments becomes a free event for the parameter it holds, and a
    free of a pointer the state cannot name is an uncertain event:
    every parameter may be that pointer. A call without a summary
    takes the conservative rule, and keeps the writes-only promise
    from holding.
    """
    ctx: TransferContext = fx.ctx
    provider = ctx.summary_provider
    import_name = ctx.import_names.get(ins.address)
    import_library = ctx.import_libraries.get(ins.address, "")
    is_tail = _is_tail_call(ins, fx, block) or _is_conditional_tail_call(ins, fx)
    if import_name is None and is_tail and ins.target is not None:
        # A tail jump carries no import name of its own: the tables are
        # read for calls, so the stub it lands on is read here.
        name, library = targets.import_names.get(ins.target, ("", ""))
        import_name = name or None
        import_library = library
    widths = None
    widths_lookup = getattr(provider, "argument_widths", None)
    if widths_lookup is not None and import_name:
        widths = widths_lookup(import_name, import_library)
    # A tail jump hands over this function's own return address, which
    # moves the stack arguments of i386 one word up; a conditional
    # branch out is a tail jump too.
    layout = argument_layout(ctx, widths, tail=is_tail and ins.kind is not InstructionKind.CALL)
    call = CallSite(
        address=ins.address,
        target=ins.target,
        name=_resolve_call_name(ins, names, ctx.arch),
        import_name=import_name,
        import_library=import_library,
        argument_addresses=_argument_addresses(state, ctx, layout),
    )
    pointers, values = _argument_readings(state, ctx, layout)
    summary = provider.summary_for(call) if provider is not None else None
    _release_heap_arguments(walk, summary, pointers)
    format_parameter = None
    if provider is not None and summary is not None and summary.format is not None and summary.writes_anywhere:
        # The gate kept the callee's memory effect conservative because
        # its format is no constant here. When that format is this
        # function's own parameter, the callee's full effect holds
        # whenever each caller passes a constant format, so the walk
        # composes the full effect, and the format fact moves the gate
        # to the callers.
        format_parameter = _format_parameter(pointers, summary.format.argument)
        # Only the two providers here know how to skip the gate.
        proved = None
        if format_parameter is not None and isinstance(provider, (FunctionSummaryProvider, ApiSummaryProvider)):
            proved = provider.summary_for(call, format_proved=True)
        if proved is not None and not proved.writes_anywhere:
            summary = proved
        else:
            format_parameter = None
    if summary is not None and summary.returns_twice:
        walk.returns_twice = True
        if is_tail:
            walk.returning_tail = True
        return
    if summary is not None and summary.never_returns:
        # The path ends in the callee, so nothing it does reaches a
        # caller of this function.
        return
    if is_tail:
        if ins.kind is InstructionKind.COND_BRANCH or is_guarded(ins):
            walk.conditional_tail_blocks.add(block)
        else:
            walk.tail_blocks.add(block)
        walk.returning_tail = True
    if summary is None or summary.writes_anywhere or not _positions_readable(summary, layout):
        # The callee's memory effect is the conservative rule: it may
        # write anything it can reach, through a pointer this function
        # hands it now or one stored where the callee can find it, and
        # it may free anything it can reach.
        walk.anywhere = walk.anywhere or "call with the conservative memory effect"
        walk.violation = walk.violation or "call with the conservative memory effect"
        walk.free_events[ins.address] = [(UNCERTAIN_FREE, False)]
        return
    # A conditional branch that calls out makes the call on its taken
    # edge only, so its writes and frees hold on some paths.
    conditional = is_guarded(ins) or ins.kind is InstructionKind.COND_BRANCH
    if summary.returns.kind == "allocation":
        family = summary.returns.family
        may_null = summary.returns.may_null
        if family == "" and bare_name(call.name) in allocator_names():
            may_null = True
        walk.site_allocations[ins.address] = (family, may_null)
    written_here: set[int] = set()
    for position, length in summary.writes.items():
        landing = _add_composed_write(
            walk, position, length, pointers, values, layout, freed=position in summary.frees
        )
        if landing is not None:
            written_here.add(landing)
    if written_here and not conditional:
        # A write made on one edge only is no write on every path, so
        # the must-write facts never see it and its length stays a bound.
        walk.write_events[ins.address] = written_here
    for position in summary.frees:
        _add_free_event(walk, ins.address, pointers, position, certain=not conditional)
    for position in summary.may_frees:
        _add_free_event(walk, ins.address, pointers, position, certain=False)
    if summary.format is not None:
        _collect_format(walk, summary.format, pointers, format_parameter)
    if not summary.writes_only_arguments:
        walk.violation = walk.violation or "callee may write beyond its arguments"
    if is_tail and summary.returns.kind in ("allocation", "argument", "destination"):
        walk.tail_returns.append((ins.address, summary.returns, pointers))


def _release_heap_arguments(walk: _Walk, summary: CallSummary | None, pointers: list[Pointer | None]) -> None:
    """Record the allocations a call may free or keep.

    A callee with the conservative memory effect may free any object it
    is handed, or store it where something frees it later; a summary
    names the positions it frees. Either way the object the function
    allocated may be gone when the function returns it.
    """
    conservative = summary is None or summary.writes_anywhere
    released = set() if summary is None else set(summary.frees) | set(summary.may_frees)
    for position, ptr in enumerate(pointers):
        if ptr is None or ptr.region.kind is not RegionKind.HEAP:
            continue
        if conservative or position in released:
            walk.released_sites.add(ptr.region.key)


def _format_parameter(pointers: list[Pointer | None], position: int) -> int | None:
    """The parameter one argument register passes on as a format, when it does.

    Only a pointer to the start of the parameter's own object counts:
    the gate at the caller reads the string the caller passes, and a
    suffix of a constant may still hold a conversion that writes, as
    ``"%%n" + 1`` does.
    """
    if position >= len(pointers):
        return None
    ptr = pointers[position]
    if ptr is None or ptr.region.kind is not RegionKind.PARAM or not isinstance(ptr.region.key, int):
        return None
    if ptr.offset.as_constant() != 0:
        return None
    return ptr.region.key


def _offset_of(ptr: Pointer) -> int | None:
    """The constant offset a pointer carries into its object."""
    return ptr.offset.as_constant()


def _argument_readings(
    state: AbstractState, ctx: TransferContext, layout: list
) -> tuple[list[Pointer | None], list[Any]]:
    """The pointer each argument slot holds, and its raw value.

    A slot whose content is a plain value reads as the pointer it
    would be as a destination, the way the driver reads the arguments
    of a call: a pristine parameter reads as the parameter's object at
    offset zero. A register pair reads as its one wide value and never
    as a pointer.
    """
    pointers: list[Pointer | None] = []
    values: list[Any] = []
    for slot in layout:
        if slot is None:
            pointers.append(None)
            values.append(None)
            continue
        if slot[0] == "reg":
            content = state.registers.get(slot[1])
            if isinstance(content, Pointer):
                pointers.append(content)
                values.append(None)
                continue
            pointers.append(promote_base(state, slot[1], ctx))
            values.append(state.read_register(slot[1]))
            continue
        ptr, value = argument_reading(state, ctx, slot)
        pointers.append(ptr)
        values.append(value)
    return pointers, values


def _add_composed_write(
    walk: _Walk,
    position: int,
    length: WriteLength,
    pointers: list[Pointer | None],
    values: list[Any],
    layout: list,
    *,
    freed: bool = False,
) -> int | None:
    """Fold one callee write into the function's own write through a parameter.

    ``freed`` says the callee frees that argument on every path. Only a
    heap object can be freed, so a write through such an argument that
    the state cannot name still lands in the heap, which the callers'
    conservative heap rule covers.

    The callee writes through its argument at ``position``, which is
    the argument register the caller filled. The write lands on the
    parameter that register's pointer names, at the sum of the offset
    the caller's reading carries and the callee's ``length.offset``. A
    length that names another of the callee's arguments maps through
    the pristine parameter that register still holds; anything else,
    or a write through a pointer the summary cannot attribute to a
    parameter, cannot be promised. Returns the parameter the write
    landed on, or None.
    """
    if position >= len(pointers) or layout[position] is None:
        walk.anywhere = walk.anywhere or "write through an argument the state cannot place"
        walk.violation = walk.violation or "write through an argument the state cannot place"
        return None
    ptr = pointers[position]
    kind = ptr.region.kind if ptr is not None else RegionKind.UNKNOWN
    if kind is RegionKind.FRAME:
        # The callee writes this function's own frame, which no caller
        # of this function can see.
        return None
    if kind in (RegionKind.DATA, RegionKind.HEAP, RegionKind.RODATA):
        walk.violation = walk.violation or f"write into {kind.value} memory through a callee"
        return None
    if freed and (ptr is None or kind is RegionKind.UNKNOWN):
        walk.violation = walk.violation or "write into a freed heap object through a callee"
        return None
    if ptr is None or kind is not RegionKind.PARAM or not isinstance(ptr.region.key, int):
        walk.anywhere = walk.anywhere or "write through a pointer the state cannot name"
        walk.violation = walk.violation or "write through a pointer the state cannot name"
        return None
    landing = ptr.region.key
    base = ptr.offset.as_constant()
    if base is None or length.offset is None:
        walk.writes[landing] = _join_writes(walk.writes.get(landing), WriteLength.unknown(offset=None))
        return landing
    composed_offset = base + length.offset
    if length.constant is not None:
        composed = WriteLength.of_constant(length.constant, offset=composed_offset, bound=length.bound)
    elif length.argument is not None:
        held = values[length.argument] if length.argument < len(values) else None
        if held is not None and held.is_constant:
            composed = WriteLength.of_constant(
                held.as_constant() + length.plus, offset=composed_offset, bound=length.bound
            )
        else:
            source = _pristine_parameter(values, length.argument)
            if source is None:
                composed = WriteLength.unknown(offset=composed_offset, bound=length.bound)
            else:
                composed = WriteLength.of_argument(source, plus=length.plus, offset=composed_offset, bound=length.bound)
    else:
        composed = WriteLength.unknown(offset=composed_offset, bound=length.bound)
    walk.writes[landing] = _join_writes(walk.writes.get(landing), composed)
    return landing


def _pristine_parameter(values: list[Any], position: int) -> int | None:
    """The parameter whose pristine value one argument register still holds.

    ``None`` when the register holds anything else: a length said to be
    another argument's value only transfers when that value is the
    parameter itself, untouched.
    """
    if position >= len(values):
        return None
    value = values[position]
    if value is None or not value.is_unknown or value.param_source is None:
        return None
    return value.param_source


def _add_free_event(
    walk: _Walk, site: int, pointers: list[Pointer | None], position: int, *, certain: bool
) -> None:
    """Record that the callee frees its argument at ``position``."""
    if position >= len(pointers):
        return
    ptr = pointers[position]
    if ptr is not None and ptr.region.kind is RegionKind.PARAM:
        walk.free_events.setdefault(site, []).append((ptr.region.key, certain))
        return
    # A free of a pointer the state cannot name may free any object
    # the function holds, its parameters included.
    walk.free_events.setdefault(site, []).append((UNCERTAIN_FREE, False))


def _collect_format(
    walk: _Walk,
    callee_format: FormatPass,
    pointers: list[Pointer | None],
    argument: int | None,
) -> None:
    """Fold the callee's format fact into the function's own.

    ``argument`` is the parameter the walk proved the callee takes as
    its format, or None when the format was a constant the gate read
    here, which leaves no fact to pass on. The variadic arguments start
    right after the format parameter when the callee consumes a va_list
    this function built. The callers' gate checks one format parameter,
    so a function that passes two different parameters on as formats
    cannot have its memory effect gated: it takes the conservative rule.
    """
    if argument is None:
        return
    variadic_from = None
    va_list_position = callee_format.va_list_argument
    if va_list_position is not None and va_list_position < len(pointers):
        held = pointers[va_list_position]
        if held is not None and held.region.kind is RegionKind.FRAME:
            # The callee consumes the variadic arguments through the
            # va_list this function built, so this function's own
            # variadic arguments start after the format parameter.
            variadic_from = argument + 1
    fact = FormatPass(argument=argument, variadic_from=variadic_from)
    if walk.format is None:
        walk.format = fact
        return
    if walk.format == fact:
        return
    if walk.format.argument != argument:
        walk.anywhere = walk.anywhere or "two format parameters"
        walk.violation = walk.violation or "two format parameters"
    walk.format = FormatPass(argument=walk.format.argument)


# The instructions that hand control to the kernel or a hypervisor,
# which writes whatever memory the request names without the
# instruction listing it.
_SYSTEM_CALLS = frozenset({"syscall", "sysenter", "int", "into", "svc", "hvc", "smc"})


def _writes_unlisted_memory(ins: Any) -> bool:
    """Whether an instruction may write memory its operands do not list.

    The walk reads every listed store, whether or not the engine models
    the instruction's value. An instruction the decoder could not read
    lists nothing reliable (a masked store among them), and a system
    call lets the kernel write through any pointer it was handed.
    """
    return not ins.parsed or ins.mnemonic in _SYSTEM_CALLS


def _collect_store(
    state: AbstractState,
    ins: Any,
    mem: Any,
    ctx: TransferContext,
    walk: _Walk,
) -> None:
    """Fold one store into the function's writes, or break its promise.

    A store through a parameter's pointer is the function's own write
    through that argument, at the offset and width the access carries.
    A store into a global, a heap object, or anything the state cannot
    name breaks the writes-only promise; the pointer in the indirect
    result register is unknown at entry, so a returned structure's
    stores break it the same way.
    """
    ptr = _resolve_address(state, mem, ctx)
    kind = ptr.region.kind
    if kind is RegionKind.FRAME or kind is RegionKind.RODATA:
        return
    if kind is RegionKind.PARAM and isinstance(ptr.region.key, int):
        offset = ptr.offset.as_constant()
        width = mem.width
        if offset is None or width is None or mem.count_register is not None:
            walk.writes[ptr.region.key] = _join_writes(
                walk.writes.get(ptr.region.key), WriteLength.unknown(offset=None)
            )
        else:
            walk.writes[ptr.region.key] = _join_writes(
                walk.writes.get(ptr.region.key), WriteLength.of_constant(width, offset=offset)
            )
        # A store a condition or an IT block gates (an ARM condition
        # field, a Thumb it) holds on some paths only, so it joins the
        # writes as a bound and stays out of the every-path events.
        if not (
            ins.conditional or ins.extras.condition is not None or ins.extras.in_it_block
        ):
            walk.write_events.setdefault(ins.address, set()).add(ptr.region.key)
        return
    walk.violation = walk.violation or f"store into {kind.value} memory"
    if kind not in (RegionKind.DATA, RegionKind.HEAP):
        # A store the state cannot place may land in any object the
        # caller holds, an argument this function never names included.
        walk.anywhere = walk.anywhere or f"store into {kind.value} memory"


def _collect_guard(state: AbstractState, ins: Any, ctx: TransferContext, walk: _Walk) -> None:
    """Record a branch that tests one parameter's pointer against zero.

    The object the parameter points to does not exist on the zero
    edge, so a free need not run for it there. Only an equality with
    zero counts: an ordered comparison proves nothing about absence,
    and a register that holds a plain flag or a counter is no
    parameter pointer at all. The parameter is read from the location
    the comparison tested: a pointer into the parameter's object, or
    the parameter's own pristine value, which is what the entry block
    spilled.
    """
    if ins.mnemonic in ("cbz", "cbnz"):
        facts = zero_test_facts(state, ins, ctx)
    else:
        facts = _facts_usable(state.flags, state)
    condition = _condition_of_branch(ins)
    if facts is None or condition is None:
        return
    op, _signed = condition
    if op not in ("==", "!="):
        return
    location = None
    compared = None
    if facts.kind == "test":
        if not facts.same_operands:
            return
        location, compared = facts.left_loc, facts.left
    elif facts.right.is_constant and facts.right.as_constant() == 0:
        location, compared = facts.left_loc, facts.left
    elif facts.left.is_constant and facts.left.as_constant() == 0:
        location, compared = facts.right_loc, facts.right
    if location is None or compared is None or compared.width != state.ptr_width:
        # A comparison of the low half of a pointer proves nothing: a
        # pointer whose low 32 bits are zero is not NULL.
        return
    if location.kind == "reg":
        content = state.registers.get(location.family)
    else:
        content = state.frame_slots.get((location.offset, location.width))
    param = _parameter_of(content, ctx)
    if param is None:
        return
    zero_edge = "taken" if op == "==" else "fall"
    walk.guards[ins.address] = (param, zero_edge)


def _parameter_of(content: Any, ctx: TransferContext) -> int | None:
    """The parameter a compared location names, when it names one."""
    if isinstance(content, Pointer):
        if content.region.kind is RegionKind.PARAM and isinstance(content.region.key, int):
            return content.region.key
        return None
    if isinstance(content, domain_value_type()):
        # The pristine value the entry block wrote: the pointer is
        # NULL exactly when this value reads zero. A value that
        # arithmetic has touched no longer names the pointer.
        if content.param_source is None or not content.is_unknown:
            return None
        if ctx.parameters.get(content.param_source) == content:
            return content.param_source
    return None


def domain_value_type() -> Any:
    from blint.lib.memsafe import domain

    return domain.Value


def _join_writes(left: WriteLength | None, right: WriteLength) -> WriteLength:
    """The write entry that covers two writes through one parameter.

    One entry must cover every write the function makes through the
    parameter, so anything the two disagree on goes unknown: an offset
    either cannot name, or two different offsets or lengths, forgets
    the whole object. The bound stays exact only when both writes name
    exactly the same bytes and both are exact.
    """
    if left is None:
        return right
    if left.offset is None or right.offset is None:
        return WriteLength.unknown(offset=None, bound="at-most")
    if left.offset != right.offset:
        return WriteLength.unknown(offset=None, bound="at-most")
    if left.is_unknown or right.is_unknown:
        return WriteLength.unknown(offset=left.offset, bound="at-most")
    if left.argument is not None and right.argument is not None:
        if left.argument == right.argument and left.plus == right.plus:
            bound = "exact" if left.bound == "exact" and right.bound == "exact" else "at-most"
            return WriteLength.of_argument(left.argument, plus=left.plus, offset=left.offset, bound=bound)
        return WriteLength.unknown(offset=left.offset, bound="at-most")
    if left.argument is not None or right.argument is not None:
        return WriteLength.unknown(offset=left.offset, bound="at-most")
    if left.constant == right.constant:
        bound = "exact" if left.bound == "exact" and right.bound == "exact" else "at-most"
        return WriteLength.of_constant(left.constant, offset=left.offset, bound=bound)
    return WriteLength.unknown(offset=left.offset, bound="at-most")


# -- the free facts over paths ---------------------------------------------------


def _free_facts(fx: Any, walk: _Walk, param_count: int) -> tuple[set[int], set[int]]:
    """The parameters freed on every path to a return, and on some path.

    A must-and-may dataflow over the fixed point's own edges: a block
    passes its in-facts through its free events, a certain free sets
    both facts, a may-only or an uncertain free sets the may fact, and
    a NULL-guard branch's zero edge proves the object absent on that
    edge alone. The every-path fact at the function is the meet over
    its return blocks, because the caller continues only where a
    return does. Both facts move in one direction, so the iteration
    terminates.
    """
    # The NULL-guard's zero edge proves the object absent, which counts
    # toward the every-path free of a parameter the function frees; for
    # anything else the branch tests a flag or a counter, and proves
    # nothing about an object.
    freed_somewhere = {
        param
        for events in walk.free_events.values()
        for param, _certain in events
        if param is not None
    }
    blocks = sorted(fx.entry_states)
    must_in: dict[int, set[int]] = {block: set(range(param_count)) for block in blocks}
    may_in: dict[int, set[int]] = {block: set() for block in blocks}
    if 0 in must_in:
        must_in[0] = set()
    edge_out: dict[tuple[int, int], tuple[set[int], set[int]]] = {}
    for _round in range(len(blocks) + 2):
        changed = False
        for block in blocks:
            for succ in fx.edge_states.get(block, {}):
                facts = _block_edge_facts(
                    fx, block, succ, walk, must_in[block], may_in[block], param_count, freed_somewhere
                )
                if edge_out.get((block, succ)) != facts:
                    edge_out[(block, succ)] = facts
                    changed = True
        for block in blocks:
            preds = [src for (src, dst) in edge_out if dst == block]
            if not preds:
                continue
            # The entry block is also entered from the caller, with
            # nothing freed, so its must-facts stay empty; a back edge
            # into it still brings the frees some path made.
            joined_must: set[int] = set() if block == 0 else set(range(param_count))
            joined_may: set[int] = set()
            for src in preds:
                out_must, out_may = edge_out[(src, block)]
                joined_must &= out_must
                joined_may |= out_may
            if joined_must != must_in[block]:
                must_in[block] = joined_must
                changed = True
            if joined_may != may_in[block]:
                may_in[block] = joined_may
                changed = True
        if not changed:
            break
    # The caller regains control where the function returns, and where
    # a tail jump hands it to a callee that comes back: those are the
    # return points, and the every-path fact meets over all of them. A
    # function with none never comes back, and no free fact matters.
    return_points = _return_points(walk)
    if not return_points:
        return set(), set()
    return_must: set[int] = set(range(param_count))
    return_may: set[int] = set()
    for block in sorted(return_points):
        out_must, out_may = _block_edge_facts(
            fx, block, None, walk, must_in[block], may_in[block], param_count, freed_somewhere
        )
        return_must &= out_must
        return_may |= out_may
    return return_must, return_may


def _block_edge_facts(
    fx: Any,
    block: int,
    succ: int | None,
    walk: _Walk,
    in_must: set[int],
    in_may: set[int],
    param_count: int,
    freed_somewhere: set[int] = frozenset(),
) -> tuple[set[int], set[int]]:
    """The free facts on one edge out of a block, its events applied.

    A certain free sets both facts for its parameter. A may-only free
    sets the may fact. An uncertain free, of a pointer the state could
    not name, sets the may fact for every parameter: any object the
    function holds may be that pointer. A prior certain free is never
    undone, because the object was already freed on that path. A
    NULL-guard branch's zero edge carries the proof that the guarded
    parameter's object is absent.
    """
    out_must = set(in_must)
    out_may = set(in_may)
    first, last = fx.blocks[block]
    for index in range(first, last + 1):
        for param, certain in walk.free_events.get(fx.instructions[index].address, []):
            if param is UNCERTAIN_FREE:
                out_may = set(range(param_count))
                continue
            out_may.add(param)
            if certain:
                out_must.add(param)
    if succ is not None:
        guard = walk.guards.get(fx.instructions[last].address)
        if guard is not None:
            param, zero_edge = guard
            kind = next((k for dst, k in fx.successors.get(block, ()) if dst == succ), "")
            holds_zero = (kind == "conditional") == (zero_edge == "taken")
            if holds_zero and param in freed_somewhere:
                out_must = out_must | {param}
    return out_must, out_may


def _written_facts(fx: Any, walk: _Walk, param_count: int) -> set[int]:
    """The parameters the function writes on every path to a return point.

    The same meet the free facts run: a block passes its in-set through
    its write events, and the every-path set meets over the return
    points, because those are where the caller regains control. A
    length may call itself exact only for a parameter in this set: a
    write that some paths skip promises a bound, never an exact count.
    """
    blocks = sorted(fx.entry_states)
    written_in: dict[int, set[int]] = {block: set(range(param_count)) for block in blocks}
    if 0 in written_in:
        written_in[0] = set()
    edge_out: dict[tuple[int, int], set[int]] = {}
    for _round in range(len(blocks) + 2):
        changed = False
        for block in blocks:
            for succ in fx.edge_states.get(block, {}):
                out = set(written_in[block])
                first, last = fx.blocks[block]
                for index in range(first, last + 1):
                    out |= walk.write_events.get(fx.instructions[index].address, set())
                if edge_out.get((block, succ)) != out:
                    edge_out[(block, succ)] = out
                    changed = True
        for block in blocks:
            preds = [src for (src, dst) in edge_out if dst == block]
            if not preds or block == 0:
                continue
            joined: set[int] = set(range(param_count))
            for pred in preds:
                joined &= edge_out[(pred, block)]
            if joined != written_in[block]:
                written_in[block] = joined
                changed = True
        if not changed:
            break
    return_points = _return_points(walk)
    exact_everywhere: set[int] = set(range(param_count))
    for block in sorted(return_points):
        out = set(written_in[block])
        first, last = fx.blocks[block]
        for index in range(first, last + 1):
            out |= walk.write_events.get(fx.instructions[index].address, set())
        exact_everywhere &= out
    return exact_everywhere


# -- assembly --------------------------------------------------------------------


def _summary_of_analysis(
    analysis: FunctionAnalysis,
    targets: CallTargets,
    call_names: Mapping[int, str] | None,
) -> tuple[CallSummary | None, str]:
    """The summary of one function, or the reason it has none."""
    fx = analysis.fixed_point
    if fx is None or not analysis.converged or analysis.reason:
        return None, analysis.reason or "not fully analysed"
    param_count = len(fx.ctx.convention.integer_argument_registers)
    if fx.ctx.arch in ("i386", "arm32"):
        # The stack-passing conventions name up to eight argument
        # positions at entry, the stack slots included, so the
        # every-path facts range over those as well.
        param_count = STACK_ARGUMENT_SLOTS
    walk = _walk_function(fx, targets, call_names)
    if walk.falls_off:
        # The code past the function's end runs on the same call, and
        # nothing here read what it writes.
        walk.anywhere = walk.anywhere or "path runs off the end"
        walk.violation = walk.violation or "path runs off the end"
    if walk.returns_twice:
        # The only fact a setjmp-like function can carry: its second
        # return arrives with whatever the caller's frame held when the
        # first one left, and the caller's own later code has run by
        # then. The driver forgets the frame on this fact.
        return CallSummary(returns_twice=True), "a callee returns twice"
    must, may = _free_facts(fx, walk, param_count)
    returns, returns_reason = _return_spec(walk)
    if returns_reason is not None:
        return None, returns_reason
    exact_everywhere = _written_facts(fx, walk, param_count)
    writes = {}
    if walk.anywhere is None:
        for position, length in sorted(walk.writes.items()):
            if length.bound == "exact" and not length.is_unknown and position not in exact_everywhere:
                length = replace(length, bound="at-most")
            writes[position] = length
    summary = CallSummary(
        writes=writes,
        frees=frozenset(must),
        may_frees=frozenset(may - must),
        returns=returns,
        never_returns=_never_returns(fx, walk),
        writes_only_arguments=walk.violation is None,
        format=walk.format,
        writes_anywhere=walk.anywhere is not None,
        clobbers_callee_saved=analysis.clobbered_callee_saved,
    )
    if not _summary_says_anything(summary):
        return None, "no narrowing fact"
    return summary, "summarised"


def _summary_says_anything(summary: CallSummary) -> bool:
    """Whether the summary carries a fact a caller could use.

    A summary that names no write still tells its callers that the
    function writes nothing beyond its globals and the heap, which is
    more than no summary at all says, unless it writes anywhere.
    """
    return bool(
        not summary.writes_anywhere
        or summary.writes
        or summary.frees
        or summary.may_frees
        or summary.writes_only_arguments
        or summary.never_returns
        or summary.format is not None
        or summary.returns.kind != "unknown"
        or summary.clobbers_callee_saved
    )


def _return_spec(walk: _Walk) -> tuple[ReturnSpec, None]:
    """What the function returns, read off its returns and joined.

    A heap pointer at offset zero that an allocation call produced
    makes an allocation; a parameter pointer makes an argument return;
    a constant zero makes a NULL return; anything else, a frame or
    data address, a middle-of-object pointer, or a plain value, keeps
    the return register unknown, which is sound on its own because the
    caller-saved clobber emptied the register. A function whose
    returns disagree beyond NULL keeps it unknown too.
    """
    if walk.falls_off:
        # A path that runs off the end returns whatever its register
        # holds wherever it comes back.
        return ReturnSpec(), None
    allocations: list[tuple[str, bool]] = []
    arguments: set[int] = set()
    null_return = False
    for _site, spec, pointers in walk.tail_returns:
        # The function returns whatever the tail callee returns: an
        # allocation keeps its family, and an argument return maps
        # through the pointer the call passed.
        if spec.kind == "allocation":
            allocations.append((spec.family, spec.may_null))
        elif spec.argument_position is not None and spec.argument_position < len(pointers):
            held = pointers[spec.argument_position]
            if (
                held is not None
                and held.region.kind is RegionKind.PARAM
                and isinstance(held.region.key, int)
                and held.offset.as_constant() == 0
            ):
                arguments.add(held.region.key)
            else:
                return ReturnSpec(), None
    for _address, content in walk.returns:
        if isinstance(content, Pointer):
            kind = content.region.kind
            offset = content.offset.as_constant()
            if kind is RegionKind.HEAP and offset == 0 and content.region.key not in walk.released_sites:
                # A heap object no summarised allocation produced came
                # from the allocator-name rule, which says nothing about
                # failure, so it may be NULL.
                allocations.append(walk.site_allocations.get(content.region.key, ("", True)))
            elif kind is RegionKind.PARAM and isinstance(content.region.key, int) and offset == 0:
                # An argument return names the pointer the caller passed,
                # so it holds only for the start of the object.
                arguments.add(content.region.key)
            else:
                return ReturnSpec(), None
        elif content is not None and content.is_constant and content.as_constant() == 0:
            null_return = True
        else:
            return ReturnSpec(), None
    if arguments and allocations:
        return ReturnSpec(), None
    if allocations:
        families = {family for family, _may in allocations}
        family = next(iter(families)) if len(families) == 1 else ""
        may_null = any(may for _family, may in allocations) or null_return
        return ReturnSpec.allocation(family=family, may_null=may_null), None
    if len(arguments) == 1:
        return ReturnSpec.argument(next(iter(arguments)), may_null=null_return), None
    if len(arguments) > 1:
        return ReturnSpec(), None
    # Every path returns NULL, or the register holds some other value:
    # the effect step has no kind for either, so it stays unknown.
    return ReturnSpec(), None


def _never_returns(fx: Any, walk: _Walk) -> bool:
    """Whether no path reaches a return or a tail call that comes back.

    The walk recorded the blocks whose replay reached a return, and
    whether a tail jump hands the return to a callee that comes back;
    both are read off the replay, so a return instruction sitting in a
    block no path reaches, the one after a call that never comes back,
    counts for nothing. What is left is loops with no exit and paths
    that end in calls that never come back.
    """
    return not walk.returning_tail and not walk.return_blocks and not walk.falls_off


def _return_points(walk: _Walk) -> set[int]:
    """The blocks where the caller may regain control.

    A return, a tail jump to a callee that comes back, and a path that
    runs off the end of the function, which may come back by a way the
    walk cannot read.
    """
    return walk.return_blocks | walk.tail_blocks | walk.conditional_tail_blocks | walk.falls_off


# -- the pass --------------------------------------------------------------------


@dataclass
class BinaryAnalysis:
    """The whole-binary output: every analysis, and every summary.

    ``summary_status`` records, per function address, ``summarised``
    or why the function has no summary, so a corpus run can account
    for the parts the pass left conservative. ``budget_hit`` says the
    pass stopped at its step limit with functions left unanalysed.
    """

    arch: str
    analyses: dict[int, FunctionAnalysis] = field(default_factory=dict)
    summaries: dict[int, CallSummary] = field(default_factory=dict)
    summary_status: dict[int, str] = field(default_factory=dict)
    components: int = 0
    largest_component: int = 0
    max_component_iterations: int = 0
    budget_hit: bool = False


def analyze_binary(
    parsed_obj: Any,
    *,
    arch_target: str,
    functions: Iterable[LocalFunction] | None = None,
    call_names: Mapping[int, str] | None = None,
    debug_info: Any | None = None,
    cfi: Any | None = None,
    import_lookup: Mapping[int, Any] | None = None,
    memory: Any | None = None,
    max_steps: int = 0,
) -> BinaryAnalysis:
    """Analyse every function of one binary, bottom-up, with summaries.

    ``functions`` lists the functions to analyse; without it the ELF
    symbol table names them. ``max_steps`` (0 for none) bounds the
    fixed-point steps of the whole pass: once the analyses so far
    have taken that many, no further component starts, the functions
    left have no analysis, and ``budget_hit`` is set. The summaries feed the call effect the
    engine runs under, so each function's analysis already sees the
    summaries of its callees. Nothing here reaches blint's metadata
    output; the CLI does not run this pass.
    """
    from blint.lib.call_names import call_name_lookup
    from blint.lib.disassembler import cfg_memory_view

    if functions is None:
        functions = _elf_functions(parsed_obj)
    function_list = sorted(functions, key=lambda fn: fn.address)
    if not function_list:
        return BinaryAnalysis(arch=arch_target)
    sizes = {fn.address: fn.size for fn in function_list}
    names = {fn.address: fn.name for fn in function_list}
    targets = CallTargets.from_binary(parsed_obj, sizes)
    fallback = ApiSummaryProvider.for_binary(parsed_obj)
    import_lookup = import_lookup if import_lookup is not None else call_name_lookup(parsed_obj)
    memory = memory if memory is not None else cfg_memory_view(parsed_obj)
    out = BinaryAnalysis(arch=arch_target)
    graph = _call_graph(parsed_obj, function_list, targets, arch_target)
    components = _strongly_connected(graph, set(sizes))
    out.components = len(components)
    out.largest_component = max((len(component) for component in components), default=0)
    # Bottom-up over the condensation: Tarjan emits a component only
    # after every component it reaches, so callees are summarised
    # before their callers.
    steps_taken = 0
    for component in components:
        if max_steps and steps_taken >= max_steps:
            out.budget_hit = True
            break
        out.max_component_iterations = max(
            out.max_component_iterations,
            _analyse_component(
                parsed_obj,
                component,
                targets,
                fallback,
                out,
                arch_target,
                call_names=call_names,
                debug_info=debug_info,
                cfi=cfi,
                import_lookup=import_lookup,
                memory=memory,
                sizes=sizes,
                names=names,
                recursive=len(component) > 1 or component[0] in graph.get(component[0], ()),
            ),
        )
        steps_taken += sum(
            int(getattr(out.analyses.get(address), "steps", 0) or 0) for address in component
        )
    return out


def _analyse_component(
    parsed_obj: Any,
    component: list[int],
    targets: CallTargets,
    fallback: ApiSummaryProvider,
    out: BinaryAnalysis,
    arch_target: str,
    *,
    call_names: Mapping[int, str] | None,
    debug_info: Any | None,
    cfi: Any | None,
    import_lookup: Mapping[int, Any] | None,
    memory: Any | None,
    sizes: Mapping[int, int],
    names: Mapping[int, str],
    recursive: bool = True,
) -> int:
    """Summarise one component, iterating it to its fixpoint.

    A single function that does not call itself needs no summary of its
    own to be analysed, so its first round is final.

    Members start from a bottom summary (no summary at all), and the
    whole component is recomputed with the previous round's summaries
    until they stop changing or the bound is hit. On the bound every
    member falls back to no summary. The analyses of a stable round
    are the final ones: they already ran under the settled provider.
    """
    members = set(component)
    outside = {address: summary for address, summary in out.summaries.items() if address not in members}
    previous: dict[int, CallSummary | None] = {}
    analyses: dict[int, FunctionAnalysis] = {}
    for iteration in range(1, MAX_COMPONENT_ITERATIONS + 1):
        provider = FunctionSummaryProvider(targets, {**outside, **previous}, fallback)
        current: dict[int, CallSummary | None] = {}
        statuses: dict[int, str] = {}
        for address in sorted(component):
            analysis = _analyse_one(
                parsed_obj,
                address,
                sizes[address],
                targets,
                provider,
                arch_target,
                call_names=call_names,
                debug_info=debug_info,
                cfi=cfi,
                import_lookup=import_lookup,
                memory=memory,
                name=names.get(address),
            )
            analyses[address] = analysis
            summary, reason = _summary_of_analysis(analysis, targets, call_names)
            current[address] = summary
            statuses[address] = reason
        if current == previous or not recursive:
            for address in sorted(component):
                if current[address] is not None:
                    out.summaries[address] = current[address]
                out.summary_status[address] = statuses[address]
                out.analyses[address] = analyses[address]
            return iteration
        previous = current
    # The bound: no member keeps a summary, and every member's analysis
    # runs again under the provider without the component's summaries.
    provider = FunctionSummaryProvider(targets, outside, fallback)
    for address in sorted(component):
        analysis = _analyse_one(
            parsed_obj,
            address,
            sizes[address],
            targets,
            provider,
            arch_target,
            call_names=call_names,
            debug_info=debug_info,
            cfi=cfi,
            import_lookup=import_lookup,
            memory=memory,
            name=names.get(address),
        )
        out.analyses[address] = analysis
        # The decision is the bound's, whatever the last round produced.
        out.summary_status[address] = "component bound"
    return MAX_COMPONENT_ITERATIONS


def _analyse_one(
    parsed_obj: Any,
    address: int,
    size: int,
    targets: CallTargets,
    provider: SummaryProvider,
    arch_target: str,
    *,
    call_names: Mapping[int, str] | None,
    debug_info: Any | None,
    cfi: Any | None,
    import_lookup: Mapping[int, Any] | None,
    memory: Any | None,
    name: str | None,
) -> FunctionAnalysis:
    """One function analysed under one provider."""
    return analyze_function(
        parsed_obj,
        address=address,
        size=size,
        arch_target=arch_target,
        call_names=call_names,
        name=name,
        debug_info=debug_info,
        cfi=cfi,
        import_lookup=import_lookup,
        summary_provider=provider,
        memory=memory,
    )


def _elf_functions(parsed_obj: Any) -> list[LocalFunction]:
    """The ELF's own functions, from its symbol tables."""
    import lief

    found: dict[int, LocalFunction] = {}
    with contextlib.suppress(Exception):
        for symbol in parsed_obj.symbols:
            if symbol.type != lief.ELF.Symbol.TYPE.FUNC or symbol.size <= 0 or not symbol.value:
                continue
            if symbol.name.startswith("$"):
                continue
            found.setdefault(symbol.value, LocalFunction(symbol.value, symbol.size, symbol.name or ""))
    return sorted(found.values(), key=lambda fn: fn.address)


def _call_graph(
    parsed_obj: Any,
    functions: list[LocalFunction],
    targets: CallTargets,
    arch_target: str,
) -> dict[int, set[int]]:
    """The edges between the binary's own functions, from direct calls.

    Only a call bound to a local definition is an edge: an
    interposable call may reach other code at load time, and no
    summary flows through it. A call to an address no enumerated
    function starts at is not an edge either.
    """
    graph: dict[int, set[int]] = {fn.address: set() for fn in functions}
    for fn in functions:
        with contextlib.suppress(Exception):
            instructions = decode_binary_function(
                parsed_obj, address=fn.address, size=fn.size, arch_target=arch_target
            )
            for ins in instructions:
                kinds = (InstructionKind.CALL, InstructionKind.JUMP, InstructionKind.COND_BRANCH)
                if ins.target is None or ins.kind not in kinds:
                    continue
                bound = targets.bound_function(CallSite(address=ins.address, target=ins.target))
                if bound is not None and bound in graph:
                    graph[fn.address].add(bound)
    return graph


def _strongly_connected(graph: Mapping[int, set[int]], nodes: set[int]) -> list[list[int]]:
    """The components of the call graph, callees first.

    Tarjan's algorithm, iterative. A component is emitted only after
    every component it reaches, which is the bottom-up order the pass
    analyses in.
    """
    index = 0
    indices: dict[int, int] = {}
    lowlink: dict[int, int] = {}
    on_stack: set[int] = set()
    stack: list[int] = []
    components: list[list[int]] = []
    for root in sorted(nodes):
        if root in indices:
            continue
        work: list[tuple[int, Any]] = [(root, iter(sorted(graph.get(root, ()))))]
        indices[root] = lowlink[root] = index
        index += 1
        stack.append(root)
        on_stack.add(root)
        while work:
            node, children = work[-1]
            advanced = False
            for child in children:
                if child not in nodes:
                    continue
                if child not in indices:
                    indices[child] = lowlink[child] = index
                    index += 1
                    stack.append(child)
                    on_stack.add(child)
                    work.append((child, iter(sorted(graph.get(child, ())))))
                    advanced = True
                    break
                if child in on_stack:
                    lowlink[node] = min(lowlink[node], indices[child])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                lowlink[parent] = min(lowlink[parent], lowlink[node])
            if lowlink[node] == indices[node]:
                component: list[int] = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    component.append(member)
                    if member == node:
                        break
                components.append(sorted(component))
    return components
