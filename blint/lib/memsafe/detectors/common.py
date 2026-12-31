"""Shared readings the detectors build their findings from.

Every finding carries the trace decision 0006 asks for: where the
buffer comes from, where its extent comes from, where the length
comes from, and the call or store that goes wrong, each as a
``TraceStep`` with an address. The helpers here build those steps
from engine values in one place, so no rule invents its own.

The readings come from the engine's settled states only: a call's
arguments are read from the abstract state at the call, through the
same argument layout the driver used, and a destination's bound
comes from the recovered frame or data object, never from a guess.
A function the pass did not converge on never reaches a detector,
so nothing here has to re-check convergence.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from blint.lib.memsafe import domain
from blint.lib.memsafe.apis import ApiEntry
from blint.lib.memsafe.apis import table as api_table
from blint.lib.memsafe.effects import CallSite, bare_name
from blint.lib.memsafe.frames import data_object_bound, data_object_extent
from blint.lib.memsafe.isa.model import LayoutAddress
from blint.lib.memsafe.model import (
    Confidence,
    Finding,
    Severity,
    TraceRole,
    TraceStep,
)
from blint.lib.memsafe.registry import FunctionContext
from blint.lib.memsafe.state import Pointer, RegionKind

COPY_FAMILIES = frozenset(
    {
        "memcpy",
        "memmove",
        "memset",
        "bcopy",
        "__aeabi_memcpy",
        "__aeabi_memcpy4",
        "__aeabi_memcpy8",
        "__aeabi_memmove",
    }
)
UNBOUNDED_COPIES = frozenset({"strcpy", "strcat", "sprintf", "vsprintf", "gets"})


# -- call and API resolution ---------------------------------------------------


def import_of(ctx: FunctionContext, address: int) -> tuple[str | None, str]:
    """The import name and library a call address reaches, if the tables name one."""
    name, library = ctx.import_names.get(address, (None, ""))
    return name, library


def provider_families(ctx: FunctionContext) -> tuple[str, ...]:
    """The platform families the summary provider answers for."""
    provider = ctx.summary_provider
    fallback = getattr(provider, "_fallback", provider)
    return tuple(getattr(fallback, "families", ()) or ())


def api_entry(ctx: FunctionContext, address: int) -> ApiEntry | None:
    """The API table entry for the import a call reaches, in this binary's family."""
    name, library = import_of(ctx, address)
    if not name:
        return None
    return api_table().lookup(name, provider_families(ctx), library)


def call_summary(ctx: FunctionContext, observation: Any) -> Any:
    """The summary for one observed call, from function summaries over the API table."""
    if ctx.summary_provider is None:
        return None
    name, library = import_of(ctx, observation.address)
    call = CallSite(
        address=observation.address,
        target=observation.call_target,
        name=observation.call_name,
        import_name=name,
        import_library=library,
        argument_addresses=_argument_addresses(ctx, observation),
    )
    try:
        return ctx.summary_provider.summary_for(call)
    except Exception:
        return None


def _argument_addresses(ctx: FunctionContext, observation: Any) -> tuple[int | None, ...]:
    """The absolute address each argument provably holds, as the engine's walk reads it.

    The summary provider's format gate reads the string at the format
    argument's address; without the addresses a local wrapper's summary
    (an inline snprintf over ``__stdio_common_vsprintf``) would always
    take the conservative effect at its callers.
    """
    try:
        read = readings(ctx, observation)
    except Exception:
        return ()
    if not read:
        return ()
    addresses: list[int | None] = [None] * (max(read) + 1)
    for position, (ptr, _value) in read.items():
        if ptr is None or ptr.region.kind is not RegionKind.DATA or not isinstance(ptr.region.key, int):
            continue
        offset = ptr.offset.as_constant()
        if offset is not None:
            addresses[position] = ptr.region.key + offset
    return tuple(addresses)


def bound_callee(ctx: FunctionContext, observation: Any) -> int | None:
    """The local definition a call is bound to, when the pass proved the binding."""
    return ctx.bound_calls.get(observation.address)


def bare(call_name: str | None) -> str | None:
    """A call target's plain name, without version or decoration."""
    return bare_name(call_name)


# -- argument readings ----------------------------------------------------------


def _layout(ctx: FunctionContext, observation: Any) -> tuple[Any, list]:
    """The places that hold one observed call's arguments, and the transfer context."""
    from blint.lib.memsafe.outgoing import call_places

    cache = getattr(ctx, "_call_places", None)
    if cache is None:
        cache = {}
        object.__setattr__(ctx, "_call_places", cache)
    # A path replay asks about one call with many stack pointers.
    key = (observation.address, observation.state.sp_frame_offset.signed_constant())
    if key not in cache:
        name, library = import_of(ctx, observation.address)
        cache[key] = call_places(ctx, ctx.analysis, observation, name, library, ctx.summaries)
    return ctx.analysis.fixed_point.ctx, cache[key]  # type: ignore[union-attr]


def readings(
    ctx: FunctionContext, observation: Any, state: Any = None
) -> dict[int, tuple[Pointer | None, domain.Value | None]]:
    """Each argument position's pointer and plain value, read from one state.

    ``state`` defaults to the observation's settled state; a path
    replay passes its own per-path state. A position without evidence
    that the call passes an argument there is left out, and an i386 call whose stack
    pointer the engine lost has no argument readings at all: no
    detector may guess one.
    """
    from blint.lib.memsafe.transfer import argument_reading

    if ctx.analysis is None or ctx.analysis.fixed_point is None:
        return {}
    transfer_ctx, layout = _layout(ctx, observation)
    source = state if state is not None else observation.state
    out: dict[int, tuple[Pointer | None, domain.Value | None]] = {}
    for position, slot in enumerate(layout):
        if slot is None:
            continue
        out[position] = argument_reading(source, transfer_ctx, slot)
    return out


def pointer_at(
    read: Mapping[int, tuple[Pointer | None, domain.Value | None]],
    observation: Any,
    position: int,
) -> Pointer | None:
    """The pointer one argument holds, from the reading or the driver's view."""
    ptr, _value = read.get(position, (None, None))
    if ptr is not None:
        return ptr
    promoted = (observation.arguments or {}).get(position)
    return promoted if isinstance(promoted, Pointer) else None


def value_at(
    read: Mapping[int, tuple[Pointer | None, domain.Value | None]], position: int
) -> domain.Value | None:
    """The plain value one argument holds, when it holds one."""
    _ptr, value = read.get(position, (None, None))
    if isinstance(value, domain.Value):
        return value
    ptr = _ptr
    if ptr is not None and ptr.region.kind is RegionKind.DATA:
        # A constant the driver promoted to a data pointer at offset
        # zero: the region key is the constant itself. The address of
        # something in an unlinked object is no constant.
        if isinstance(ptr.region.key, LayoutAddress):
            return None
        if isinstance(ptr.region.key, int) and ptr.offset.as_constant() == 0:
            return domain.constant(ptr.region.key, ptr.offset.width)
    return None


def const_value(value: domain.Value | None) -> int | None:
    """One value as a signed constant, when it holds exactly one."""
    if value is None:
        return None
    return value.signed_constant()


def min_length(value: domain.Value | None) -> int | None:
    """The smallest length a value can hold, read unsigned, when it has one."""
    if value is None:
        return None
    reading = value.unsigned_reading()
    if reading is None:
        return None
    return reading[0]


def length_exceeds(value: domain.Value | None, bound: int) -> bool:
    """Whether every length the value can hold exceeds ``bound`` bytes."""
    low = min_length(value)
    return low is not None and low > bound


def write_limit_allows(read: Mapping[int, tuple[Pointer | None, domain.Value | None]], spec) -> bool:
    """Whether a checked-size write can run and write its length.

    A ``_s`` secure CRT function checks the destination-size argument
    before it writes: a length above that size is refused, not an
    overflow. The write is proven only when both the length and the
    limit are constants and the length is within the limit; an unknown
    side keeps the proven-overflow detectors silent.
    """
    limit = getattr(spec, "limit", None)
    if limit is None:
        return True
    if limit.constant is not None:
        limit_value = limit.constant
    elif limit.argument is not None:
        found = value_at(read, limit.argument)
        limit_value = found.as_constant() if found is not None else None
    else:
        return False
    if spec.length.constant is not None:
        length_value = spec.length.constant
    elif spec.length.argument is not None:
        found = value_at(read, spec.length.argument)
        length_value = found.as_constant() if found is not None else None
    else:
        return False
    if length_value is None or limit_value is None:
        return False
    return length_value <= limit_value


# -- destination bounds ---------------------------------------------------------


def alloc_sizes(ctx: FunctionContext) -> dict[int, int]:
    """The constant size of each allocation site in this function, by call address.

    Sites come from the calls whose summary returns an allocation
    whose size an argument holds (the API table's ``size`` fact);
    only a constant size bounds the object it returns.
    """
    cached = getattr(ctx, "_alloc_sizes", None)
    if cached is not None:
        return cached
    sizes: dict[int, int] = {}
    if ctx.analysis is not None:
        for observation in ctx.analysis.observations:
            entry = api_entry(ctx, observation.address)
            position = None
            if entry is not None and entry.returns.kind == "allocation":
                size = entry.returns.size
                if size is not None and size.argument is not None:
                    position = size.argument
            if position is None and not (
                entry is not None and entry.name == "calloc"
            ):
                continue
            value = value_at(readings(ctx, observation), position) if position is not None else None
            amount = const_value(value)
            if amount is not None and amount >= 0:
                sizes[observation.address] = amount
            elif entry.name == "calloc":
                # calloc(count, size): the object is count*size
                # bytes when both are constant.
                read = readings(ctx, observation)
                count = const_value(value_at(read, 0))
                each = const_value(value_at(read, 1))
                if count is not None and each is not None and count >= 0 and each >= 0:
                    sizes[observation.address] = count * each
    try:
        object.__setattr__(ctx, "_alloc_sizes", sizes)
    except Exception:
        pass
    return sizes


def dest_bound(ctx: FunctionContext, ptr: Pointer | None) -> tuple[int | None, str]:
    """Bytes writable from ``ptr`` before leaving its object, and the source.

    A frame object's extent counts only when the access partition
    and the debug information agree on it (``FrameObject.extent``);
    otherwise the saved-register bound the layout reports is the
    bound, which is never smaller than the real object. A pointer
    into a verified object is bounded by that object, not by the
    frame piece that starts inside it. A heap object's extent is
    its allocation's constant size. Anything else has no proven
    bound and gives ``None``.
    """
    if ptr is None:
        return None, "no-pointer"
    offset = ptr.offset.signed_constant()
    kind = ptr.region.kind
    if kind is RegionKind.FRAME:
        if offset is None or ctx.frame is None:
            return None, "unknown-offset"
        verified = ctx.frame.verified_object_containing(offset)
        if verified is not None and verified.extent is not None:
            return verified.start + verified.extent - offset, verified.source
        bound, source = ctx.frame.bound_for(offset)
        return bound, source
    if kind is RegionKind.DATA:
        if not isinstance(ptr.region.key, int):
            return None, "no-object"
        base = ptr.region.key
        if ctx.parsed_obj is None:
            return None, "no-object"
        extent, source = data_object_extent(ctx.parsed_obj, base)
        if extent is not None:
            if offset is None or offset < 0:
                return None, "interior"
            return extent - offset, source
        if offset is None:
            # An unknown offset may reach below the base, where the
            # distance to the section's end is larger than from it.
            return None, "unknown-offset"
        bound, bound_source = data_object_bound(ctx.parsed_obj, base + offset)
        return bound, bound_source
    if kind is RegionKind.HEAP:
        if offset is None or not isinstance(ptr.region.key, int):
            return None, "unknown-size"
        size = alloc_sizes(ctx).get(ptr.region.key)
        if size is None:
            return None, "unknown-size"
        return size - offset, "allocation-size"
    return None, kind.value


def object_desc(ptr: Pointer | None) -> str:
    """A short description of the object a pointer addresses, for titles."""
    if ptr is None:
        return "an unknown destination"
    kind = ptr.region.kind
    if kind is RegionKind.FRAME:
        return "a stack buffer"
    if kind is RegionKind.HEAP:
        return "a heap buffer"
    if kind is RegionKind.DATA:
        return "a static buffer"
    if kind is RegionKind.PARAM:
        return "the caller's buffer"
    return "a buffer"


# -- instructions and traces ----------------------------------------------------


def instruction_text(ctx: FunctionContext, address: int) -> str:
    """The decoded text of one instruction in this function, for traces."""
    analysis = ctx.analysis
    if analysis is None or analysis.fixed_point is None:
        return ""
    fx = analysis.fixed_point
    index = fx.index_of.get(address)
    if index is None:
        return ""
    ins = fx.instructions[index]
    return f"{ins.mnemonic} {ins.operand_text}".strip()


def instruction_at(ctx: FunctionContext, address: int) -> Any:
    """The decoded instruction at ``address`` in this function, or None."""
    analysis = ctx.analysis
    if analysis is None or analysis.fixed_point is None:
        return None
    fx = analysis.fixed_point
    index = fx.index_of.get(address)
    return fx.instructions[index] if index is not None else None


def last_writer(ctx: FunctionContext, before: int, family: str | None) -> int | None:
    """The last instruction before ``before`` that wrote ``family``, in listing order."""
    if not family or ctx.analysis is None or ctx.analysis.fixed_point is None:
        return None
    fx = ctx.analysis.fixed_point
    stop = fx.index_of.get(before)
    if stop is None:
        return None
    for index in range(stop - 1, -1, -1):
        ins = fx.instructions[index]
        if any(
            reg.family == family and (not reg.implicit or _implicit_result(ins, family))
            for reg in ins.regs_written
        ):
            return ins.address
    return None


# x86 instructions whose results land in implicit registers: the
# quotient and remainder of ``div``/``idiv`` (rax, rdx), the wide
# product of one-operand ``mul``/``imul`` and the sign extensions into
# rdx. Their implicit writes define the value; flags and the stack
# pointer of other instructions stay out.
_IMPLICIT_RESULT_PREFIXES = ("div", "idiv", "mul", "imul", "cqo", "cdq", "cwd", "cltd", "cqto")


def _implicit_result(ins: Any, family: str) -> bool:
    return family in ("rax", "rdx") and ins.mnemonic.startswith(_IMPLICIT_RESULT_PREFIXES)


def argument_family(ctx: FunctionContext, observation: Any, position: int) -> str | None:
    """The register family holding one argument, when it lives in a register."""
    if ctx.analysis is None or ctx.analysis.fixed_point is None:
        return None
    _transfer_ctx, layout = _layout(ctx, observation)
    if 0 <= position < len(layout):
        slot = layout[position]
        if slot is not None and slot[0] == "reg":
            return str(slot[1])
    return None


def step(
    ctx: FunctionContext,
    address: int,
    role: TraceRole,
    *,
    function_start: int | None = None,
    function_name: str | None = None,
) -> TraceStep:
    """One trace step in this function, or in a named callee when given."""
    start = function_start if function_start is not None else ctx.function.start
    text = instruction_text(ctx, address) if function_start is None else ""
    return TraceStep(
        address=address,
        function_start=start,
        role=role,
        instruction=text,
        function_name=function_name,
    )


def make_trace(
    ctx: FunctionContext,
    sink: int,
    *,
    origin: int | None = None,
    extent: int | None = None,
    length: int | None = None,
    events: Iterable[tuple[int, TraceRole]] = (),
    callee_start: int | None = None,
    callee_name: str | None = None,
    callee_sink: int | None = None,
) -> tuple[TraceStep, ...]:
    """Build the trace of one finding: origin, extent, length, events, sink.

    Every address defaults to the sink instruction in the finding's
    own function, which is where the values the call reads were
    settled; callers pass the writer of the destination or length
    register when the listing names one. A callee step names the
    callee function for an interprocedural trace.
    """
    steps: list[TraceStep] = []
    steps.append(step(ctx, origin if origin is not None else sink, TraceRole.BUFFER_ORIGIN))
    if extent is not None:
        steps.append(step(ctx, extent, TraceRole.EXTENT))
    if length is not None:
        steps.append(step(ctx, length, TraceRole.LENGTH))
    for address, role in events:
        steps.append(step(ctx, address, role))
    if callee_start is not None:
        steps.append(
            TraceStep(
                address=callee_sink if callee_sink is not None else callee_start,
                function_start=callee_start,
                role=TraceRole.SINK,
                instruction="",
                function_name=callee_name,
            )
        )
    steps.append(step(ctx, sink, TraceRole.SINK))
    steps.extend(crossing_steps(ctx, sink, callee_start))
    seen: list[TraceStep] = []
    for item in steps:
        if item not in seen:
            seen.append(item)
    return tuple(seen)


def crossing_steps(ctx: FunctionContext, sink: int, callee_start: int | None = None) -> tuple[TraceStep, ...]:
    """The crossing steps a sink call contributes, when it crosses.

    A call whose site the engine pass recorded as a cross-language call
    (Rust into a C import, Go through cgo, Swift into C) names that step
    in the trace: the caller, the callee and the call address. The step
    sits in the crossing's own function, so its identity comes from the
    crossing record rather than from the finding.
    """
    crossings = getattr(ctx, "crossings", None)
    if crossings is None:
        return ()
    sites = getattr(crossings, "sites", None) or {}
    into = getattr(crossings, "into", None) or {}
    cross = sites.get(sink)
    if cross is None and callee_start is not None:
        cross = sites.get(callee_start)
    if cross is None:
        cross = into.get(ctx.function.start)
    if cross is None:
        return ()
    text = crossing_instruction_text(ctx, cross.address)
    function_start = getattr(cross, "caller_start", None) or ctx.function.start
    function_name = None
    if function_start != ctx.function.start:
        function_name = cross.caller
    return (
        TraceStep(
            address=cross.address,
            function_start=function_start,
            role=TraceRole.CROSSING,
            instruction=text,
            function_name=function_name,
            caller=cross.caller or None,
            callee=cross.callee or None,
        ),
    )


def crossing_instruction_text(ctx: FunctionContext, address: int) -> str:
    """The call instruction of a crossing, read from the function the call
    sits in: this function's fixed point first, then the engine pass's
    analysis of the crossing's own function."""
    text = instruction_text(ctx, address)
    if text:
        return text
    analyses = getattr(ctx, "analyses", None) or {}
    candidates = []
    if address in analyses:
        candidates.append(analyses[address])
    candidates.extend(value for key, value in analyses.items() if key != address)
    for analysis in candidates:
        fixed_point = getattr(analysis, "fixed_point", None)
        if fixed_point is None:
            continue
        index = fixed_point.index_of.get(address)
        if index is not None:
            ins = fixed_point.instructions[index]
            text = f"{ins.mnemonic} {ins.operand_text}".strip()
            if text:
                return text
    return ""


def make_finding(
    ctx: FunctionContext,
    rule_id: str,
    cwe: int,
    title: str,
    severity: Severity | str,
    confidence: Confidence | str,
    address: int,
    trace: tuple[TraceStep, ...],
) -> Finding:
    """One finding in this function, with its trace."""
    return Finding(
        rule_id=rule_id,
        cwe=cwe,
        title=title,
        severity=severity,
        confidence=confidence,
        binary=ctx.binary,
        function=ctx.function,
        address=address,
        trace=trace,
    )


def callee_sink_address(ctx: FunctionContext, callee: int, entry_name: str | None) -> int:
    """The address of the copy inside a callee, for an interprocedural trace.

    The callee's own settled observations name its copy calls; the
    first whose resolved name matches ``entry_name`` (a plain copy
    name) is the sink. When the callee's analysis is not at hand, or
    it makes no such call, the callee's entry stands in.
    """
    analysis = ctx.analyses.get(callee)
    if analysis is not None and entry_name:
        for observation in analysis.observations:
            if bare_name(observation.call_name) == entry_name:
                return observation.address
    return callee


def callee_name(ctx: FunctionContext, callee: int) -> str | None:
    """The name the binary gives a callee function, for interprocedural traces."""
    recorded = ctx.call_names.get(callee)
    if recorded:
        return recorded
    analysis = ctx.analyses.get(callee)
    if analysis is not None:
        for observation in ctx.analysis.observations if ctx.analysis else []:
            if observation.call_target == callee and observation.call_name:
                return observation.call_name
    return None


def observations_by_address(ctx: FunctionContext) -> dict[int, Any]:
    """This function's call observations by address."""
    if ctx.analysis is None:
        return {}
    return {obs.address: obs for obs in ctx.analysis.observations}


# Operator new and delete spellings, Itanium then MSVC, sized and
# aligned forms included by prefix. A static C++ runtime names no
# platform family in the tables, so the families read these
# spellings directly; they are symbols naming library functions.
ALLOC_PREFIXES = (
    ("_Znam", "new_array"),
    ("_Znaj", "new_array"),
    ("_Znay", "new_array"),
    ("_Znwm", "new"),
    ("_Znwj", "new"),
    ("_Znwy", "new"),
    ("??_U@YAP", "new_array"),
    ("??2@YAP", "new"),
)
DEALLOC_PREFIXES = (
    ("_ZdaPv", "new_array"),
    ("_ZdlPv", "new"),
    ("??_V@YAX", "new_array"),
    ("??3@YAX", "new"),
)


def mangled_family(name: str | None, prefixes) -> str | None:
    """The family a mangled operator spelling names, if it names one."""
    if not name:
        return None
    for prefix, family in prefixes:
        if name.startswith(prefix):
            return family
    return None


def raw_call_name(ctx: FunctionContext, observation: Any) -> str | None:
    """The spelling a call was resolved by, before decoration is stripped."""
    name, _library = import_of(ctx, observation.address)
    return name or observation.call_name


def alloc_site_at(ctx: FunctionContext, observation: Any, position: int) -> int | None:
    """The allocation call site an argument came from, by provenance.

    Follows the argument register's definition chain backwards
    (moves, slot loads and stores, and callee-saved registers
    across calls) to the call that produced the value, for the
    cases where the settled state lost the pointer identity
    across an intervening call. Every path to the call must reach
    the same producing call; a path on which the pointer is NULL
    adds nothing, since releasing NULL does nothing.
    """
    from blint.lib.memsafe.detectors.copy_rules import _backward_chain

    if ctx.analysis is None or ctx.analysis.fixed_point is None:
        return None
    fx = ctx.analysis.fixed_point
    family = argument_family(ctx, observation, position)
    if family is None:
        return None
    chain = _backward_chain(
        ctx,
        observation.address,
        family,
        preserve=frozenset(fx.ctx.convention.callee_saved),
        null_neutral=True,
    )
    if chain[0] == "call":
        return int(chain[1])
    return None
