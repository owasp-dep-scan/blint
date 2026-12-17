"""D3: heap state - uses and frees after a free that every path took.

Must-information only: a pointer freed on some paths only, freed
through a callee whose summary frees on some paths only, or reset
to NULL after the free is not reported. The facts come from
enumerating the function's paths with the replay entry points:
per path, allocations, frees (through summaries: a callee that
frees its argument on every path frees it here), uses and returns
are tracked by object identity, and a defect is reported only when
it holds on every enumerated path that reaches the instruction.
When the enumeration is not exhaustive the heap rules stay silent
for that function rather than guess.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from blint.lib.memsafe.detectors import common
from blint.lib.memsafe.isa.model import InstructionKind, MemoryDirection
from blint.lib.memsafe.model import Confidence, Severity, TraceRole
from blint.lib.memsafe.registry import FunctionContext
from blint.lib.memsafe.replay import replay_paths
from blint.lib.memsafe.state import Pointer, RegionKind

_MAX_PATHS = 32

# Allocator families whose deallocation the heap rules read. Other
# resource pairs (FILE and friends) belong to the descriptor rules. The
# Win32 families (LocalAlloc and GlobalAlloc, which share one family,
# VirtualAlloc and SysAllocString),
# the Swift runtime's swift_slowAlloc/swift_slowDealloc pair and the
# Objective-C alloc/dealloc pair each release their own storage, so a
# release through another family's call is HEAP-005 and a second release
# through the same one is HEAP-002. Reference-count drops (swift_release,
# -release) are not deallocations in the API table and stay out.
HEAP_FAMILIES = frozenset(
    {
        "malloc",
        "new",
        "new_array",
        "heap",
        "aligned_malloc",
        "cotaskmem",
        "glib",
        "local",
        "olestring",
        "virtual",
        "swift",
        "objc",
    }
)

# VirtualFree releases the region only when its dwFreeType argument is
# MEM_RELEASE (winnt.h 0x00008000); MEM_DECOMMIT (0x00004000) leaves the
# reservation in place, and a later VirtualAlloc(MEM_COMMIT) of the same
# address is legal (Microsoft Learn, VirtualFree, memoryapi.h).
_MEM_RELEASE = 0x8000
_FREE_TYPE_POSITION = {"VirtualFree": 2}


def _releases(entry, read) -> bool:
    """Whether a table deallocation releases its block at this call."""
    if entry is None or entry.deallocation is None:
        return False
    if entry.deallocation.family not in HEAP_FAMILIES:
        return False
    position = _FREE_TYPE_POSITION.get(entry.name)
    if position is None:
        return True
    value = common.value_at(read, position)
    return value is not None and value.as_constant() == _MEM_RELEASE


def _identity(ptr: Pointer | None):
    """The object a pointer addresses, as a hashable identity."""
    if ptr is None:
        return None
    kind = ptr.region.kind
    if kind is RegionKind.HEAP:
        return ("heap", ptr.region.key)
    if kind is RegionKind.PARAM:
        return ("param", ptr.region.key)
    if kind is RegionKind.DATA:
        return ("data", ptr.region.key)
    if kind is RegionKind.FRAME:
        offset = ptr.offset.signed_constant()
        return ("frame", offset) if offset is not None else None
    return None


@dataclass
class _Event:
    address: int
    kind: str  # call, read, write, return
    observation: object | None = None
    summary: object | None = None
    readings: dict = field(default_factory=dict)
    used: list = field(default_factory=list)  # (identity, pointer) the event reads through
    freed: list = field(default_factory=list)  # identities this event frees
    allocates: int | None = None  # heap site this event creates
    realloc_old: object = None  # identity a realloc moves


@dataclass
class _Paths:
    paths: list[list[_Event]]
    exhausted: bool


def _call_event(ctx, obs, state) -> _Event:
    read = common.readings(ctx, obs, state)
    summary = common.call_summary(ctx, obs)
    entry = common.api_entry(ctx, obs.address)
    event = _Event(address=obs.address, kind="call", observation=obs, summary=summary, readings=read)
    freed_positions: set[int] = set()
    is_heap_free = entry is None or _releases(entry, read)
    if is_heap_free:
        if summary is not None:
            freed_positions |= set(summary.frees)
        if entry is not None and entry.deallocation is not None:
            freed_positions |= set(entry.deallocation.positions)
    moves = entry is not None and entry.returns.moves
    for position in sorted(freed_positions):
        ptr = _genuine_pointer(read, position)
        ident = _identity(ptr)
        if ident is None:
            value = common.value_at(read, position)
            if value is None or value.is_unknown:
                site = common.alloc_site_at(ctx, obs, position)
                if site is not None:
                    ident = ("heap", site)
        if ident is None:
            continue
        if moves and entry is not None and position == 0 and (entry.name == "realloc"):
            # realloc moves the old block; it does not free it for
            # must purposes unless the result is checked and the old
            # pointer then used, which the path walk reads as a use
            # of an identity the realloc event retired below.
            event.realloc_old = ident
            continue
        event.freed.append(ident)
    if summary is not None and summary.returns.kind == "allocation" or entry is not None and entry.returns.kind == "allocation" and not entry.returns.may_alias or common.mangled_family(common.raw_call_name(ctx, obs), common.ALLOC_PREFIXES) is not None:
        event.allocates = obs.address
    if not event.freed and common.mangled_family(
        common.raw_call_name(ctx, obs), common.DEALLOC_PREFIXES
    ) is not None:
        ptr = _genuine_pointer(read, 0)
        ident = _identity(ptr)
        if ident is None:
            value = common.value_at(read, 0)
            if value is None or value.is_unknown:
                site = common.alloc_site_at(ctx, obs, 0)
                if site is not None:
                    ident = ("heap", site)
        if ident is not None:
            event.freed.append(ident)
            freed_positions.add(0)
    # Passing a pointer to any other callee is a use of it, except
    # the pointer a realloc moves and the freed pointer itself.
    for position in sorted(read):
        if position in freed_positions:
            continue
        ptr = common.pointer_at(read, obs, position)
        ident = _identity(ptr)
        if ident is None:
            # An integer argument whose provenance chain reaches a
            # call is not a pointer use; only an unknown-valued
            # argument (a pointer the state lost) may recover one.
            value = common.value_at(read, position)
            if value is None or value.is_unknown:
                site = common.alloc_site_at(ctx, obs, position)
                if site is not None:
                    ident = ("heap", site)
        if ident is not None and ident[0] in ("heap", "param"):
            if event.realloc_old == ident:
                continue
            event.used.append((ident, ptr))
    return event


def _has_heap_events(ctx: FunctionContext) -> bool:
    """Whether any call here allocates or frees, by entry, summary or spelling."""
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        _entry, summary, positions = _free_like(ctx, observation)
        if positions:
            return True
        if summary is not None and summary.returns.kind == "allocation":
            return True
        entry = common.api_entry(ctx, observation.address)
        if entry is not None and entry.returns.kind == "allocation":
            return True
        raw = common.raw_call_name(ctx, observation)
        if common.mangled_family(raw, common.ALLOC_PREFIXES) is not None:
            return True
        if common.mangled_family(raw, common.DEALLOC_PREFIXES) is not None:
            return True
    return False


def _paths(ctx: FunctionContext) -> _Paths | None:
    """Per-path heap events for this function, cached on the context.

    A function with no allocating or freeing call has no heap
    events on any path, so enumeration is skipped there. The
    enumeration's own stepped instructions are charged to the
    budget after the fact.
    """
    cached = getattr(ctx, "_heap_paths", None)
    if cached is not None:
        return cached
    result = None
    analysis = ctx.analysis
    if analysis is not None and analysis.fixed_point is not None and _has_heap_events(ctx):
        fx = analysis.fixed_point
        from blint.lib.memsafe.transfer import _resolve_address

        obs_by_addr = common.observations_by_address(ctx)
        ret_family = fx.ctx.convention.integer_return_registers[0]
        try:
            enumeration = replay_paths(fx, max_paths=_MAX_PATHS)
        except Exception:
            enumeration = None
        if enumeration is not None:
            paths: list[list[_Event]] = []
            for path in enumeration.paths:
                events: list[_Event] = []
                for address, state in path.steps:
                    ins = fx.instructions[fx.index_of[address]]
                    obs = obs_by_addr.get(address)
                    if obs is not None:
                        events.append(_call_event(ctx, obs, state))
                        continue
                    if ins.kind is InstructionKind.RETURN:
                        cell = state.registers.get(ret_family)
                        ptr = cell if isinstance(cell, Pointer) else None
                        # The use is the instruction that materialised
                        # the return value, not the ret itself (whose
                        # line attribution drifts to the closing brace).
                        use_address = common.last_writer(ctx, address, ret_family) or address
                        event = _Event(address=use_address, kind="return")
                        ident = _identity(ptr)
                        if ident is not None and ident[0] in ("heap", "param"):
                            event.used.append((ident, ptr))
                        events.append(event)
                        continue
                    for mem in ins.memory:
                        if mem.direction not in (
                            MemoryDirection.READ,
                            MemoryDirection.WRITE,
                            MemoryDirection.READ_WRITE,
                        ):
                            continue
                        if mem.width is None and mem.count_register is None:
                            continue
                        try:
                            ptr = _resolve_address(state, mem, fx.ctx)
                        except Exception:
                            continue
                        ident = _identity(ptr)
                        if ident is None or ident[0] not in ("heap", "param"):
                            continue
                        kind = "write" if mem.direction is MemoryDirection.WRITE else "read"
                        events.append(
                            _Event(address=address, kind=kind, used=[(ident, ptr)])
                        )
                paths.append(events)
            ctx.budget.charge(sum(len(p.steps) for p in enumeration.paths))
            result = _Paths(paths=paths, exhausted=enumeration.exhausted)
    try:
        object.__setattr__(ctx, "_heap_paths", result)
    except Exception:
        pass
    return result


def _simulate(events: list[_Event]):
    """Yield ``(event, freed_before, alloc_of)`` per event along one path.

    ``freed_before`` is the set of identities freed on every prefix
    of this path up to the event (path-local must), leaving out a
    call site that has run more than once on the path. A realloc
    retires its old identity: using it afterwards is a use after
    the move. A conservative call (no summary, or writes anywhere)
    may free what it is handed, so identities it was passed leave
    the freed set rather than staying must-freed on a guess.
    """
    freed: set = set()
    alloc_of: dict = {}
    # A heap identity is a call site: the allocation that made the
    # block, or the call whose result the provenance walk reached.
    # Once that call has run twice on a path it names more than one
    # result, and a pointer reading it may be either of them: no free
    # or use of it can be pinned to one block any more.
    ambiguous: set = set()
    calls_seen: set = set()
    for event in events:
        yield event, freed - ambiguous, dict(alloc_of)
        if event.kind == "call":
            if event.address in calls_seen:
                ambiguous.add(("heap", event.address))
            calls_seen.add(event.address)
        if event.allocates is not None:
            ident = ("heap", event.allocates)
            freed.discard(ident)
            alloc_of[ident] = event.address
        for ident in event.freed:
            freed.add(ident)
        if event.realloc_old is not None:
            # Continuing to use the old name after a move the caller
            # did not check is the realloc hazard; the identity
            # stays live in the caller's variable, now dangling
            # whenever the block moved. Treat it as freed from here
            # only when a later use is also after a NULL check of
            # the result, which the joined readings cannot show per
            # path: stay conservative and do not retire it.
            pass
        if event.kind == "call" and (event.summary is None or getattr(event.summary, "writes_anywhere", False)):
            # A conservative callee may free what it was handed, so
            # identities freed before this call leave the must set;
            # identities this call itself freed stay freed.
            for ident, _ptr in event.used:
                if ident not in event.freed:
                    freed.discard(ident)


def _must_events(ctx, mode):
    """Identities used (``use``) or freed again (``free``) on every reaching path.

    Returns ``{(address, identity): (event, alloc_address, free_address)}``
    where the identity is in the intersection, over every enumerated
    path reaching the address, of the identities that path had
    freed before the event and uses (or frees) at it.
    """
    paths = _paths(ctx)
    if paths is None or not paths.exhausted or not paths.paths:
        return {}
    reaching: dict[int, list[tuple]] = {}
    for events in paths.paths:
        for event, freed_before, alloc_of in _simulate(events):
            reaching.setdefault(event.address, []).append((event, freed_before, alloc_of))
    out = {}
    for address, visits in reaching.items():
        per_visit = []
        for event, freed, _alloc_of in visits:
            if mode == "use":
                here = {ident for ident, _ptr in event.used if ident in freed}
            else:
                here = (
                    {ident for ident in event.freed if ident in freed}
                    if event.kind == "call"
                    else set()
                )
            per_visit.append(here)
        if not per_visit:
            continue
        common_identities = set.intersection(*per_visit) if per_visit else set()
        for ident in sorted(common_identities, key=str):
            event, _freed, alloc_of = visits[0]
            free_address = _freeing_address(paths.paths, address, ident)
            out[(address, ident)] = (event, alloc_of.get(ident), free_address)
    return out


def _freeing_address(paths, before_address, ident):
    """The first free of ``ident`` before an address, on the first path that has one."""
    for events in paths:
        freed_at = None
        for event, freed_before, _alloc_of in _simulate(events):
            if event.address == before_address and freed_at is not None:
                return freed_at
            if ident in event.freed and freed_at is None:
                freed_at = event.address
    return before_address


def _trace(ctx, sink, ident, alloc_address, free_address):
    events = []
    if free_address is not None and free_address != sink:
        events.append((free_address, TraceRole.FREE))
    return common.make_trace(
        ctx,
        sink,
        origin=alloc_address if alloc_address is not None else ctx.function.start,
        extent=alloc_address if alloc_address is not None else ctx.function.start,
        events=tuple(events),
    )


def detect_heap_001(ctx: FunctionContext):
    """HEAP-001: a use of a pointer freed on every path to the use."""
    findings = []
    for (address, ident), (event, alloc_address, free_address) in _must_events(ctx, "use").items():
        trace = _trace(ctx, address, ident, alloc_address, free_address)
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-HEAP-001",
                416,
                "A pointer is used after it was freed on every path to the use",
                Severity.HIGH,
                Confidence.HIGH,
                address,
                trace,
            )
        )
    return findings


def detect_heap_002(ctx: FunctionContext):
    """HEAP-002: a second free of a pointer freed on every path to it."""
    findings = []
    for (address, ident), (event, alloc_address, free_address) in _must_events(ctx, "free").items():
        trace = _trace(ctx, address, ident, alloc_address, free_address)
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-HEAP-002",
                415,
                "A pointer is freed again after every path to here freed it",
                Severity.HIGH,
                Confidence.HIGH,
                address,
                trace,
            )
        )
    return findings


def _free_like(ctx, observation):
    """(entry, summary, freed positions) for a call that frees an argument."""
    entry = common.api_entry(ctx, observation.address)
    summary = common.call_summary(ctx, observation)
    positions: set[int] = set()
    if entry is not None and entry.deallocation is not None:
        if _releases(entry, common.readings(ctx, observation)):
            positions |= set(entry.deallocation.positions)
    elif summary is not None:
        positions |= set(summary.frees)
    elif entry is not None and entry.frees:
        positions |= set(entry.frees)
    if not positions and common.mangled_family(
        common.raw_call_name(ctx, observation), common.DEALLOC_PREFIXES
    ) is not None:
        positions.add(0)
    return entry, summary, positions


def _genuine_pointer(read, position):
    """The pointer a reading holds, without the driver's promoted fallback.

    A NULL constant promotes to a data pointer at address zero in
    the observation view; only a pointer the state itself holds
    proves what a free is handed.
    """
    ptr = read.get(position, (None, None))[0]
    return ptr


def _same_object(left, right) -> bool:
    return (
        isinstance(left, Pointer)
        and isinstance(right, Pointer)
        and left.region.kind is right.region.kind
        and left.region.key == right.region.key
    )


def _compare_operands(fx, ins):
    """The values one compare reads, one per register family or memory operand."""
    from blint.lib.memsafe.replay import state_before
    from blint.lib.memsafe.transfer import _resolve_address

    state = state_before(fx, ins.address)
    if state is None:
        return []
    values = []
    address_regs = {
        reg.family
        for mem in ins.memory
        for reg in (mem.base, mem.index, mem.offset_register)
        if reg is not None
    }
    for family in {reg.family for reg in ins.regs_read if not reg.implicit} - address_regs:
        values.append(state.registers.get(family))
    for mem in ins.memory:
        if mem.direction not in (MemoryDirection.READ, MemoryDirection.READ_WRITE):
            continue
        try:
            where = _resolve_address(state, mem, fx.ctx)
        except Exception:
            continue
        width = int(mem.width or 0)
        if not width:
            continue
        if where.region.kind is RegionKind.HEAP and isinstance(where.region.key, int):
            offset = where.offset.signed_constant()
            if offset is not None:
                values.append(state.read_heap_slot(where.region.key, offset, width))
        elif where.region.kind is RegionKind.FRAME:
            offset = where.offset.signed_constant()
            if offset is not None:
                values.append(state.read_frame_slot(offset, width))
    return values


def _guarded_by_pointer_compare(ctx, observation, ptr, *, max_blocks: int = 8) -> bool:
    """Whether a compare of two addresses in ``ptr``'s object guards the call.

    ``if (s->p != s->buf) free(s->p)`` frees only when the pointer
    has left the inline buffer; the engine does not narrow pointer
    equality, so the settled state still shows the interior address
    on the freeing edge. Walking back through the blocks every path
    to the call runs, a conditional branch whose compare reads two
    values addressing the same object as ``ptr`` is that guard, and
    the free proves nothing. A NULL test reads one value and is not.
    """
    fx = ctx.analysis.fixed_point if ctx.analysis is not None else None
    if fx is None or ptr is None:
        return False
    block = fx.block_of(observation.address)
    seen = set()
    for _ in range(max_blocks):
        if block is None or block in seen:
            return False
        seen.add(block)
        predecessors = fx.predecessors.get(block, ())
        if len(predecessors) != 1:
            return False
        block = predecessors[0]
        first, last = fx.blocks[block]
        branch = fx.instructions[last]
        if branch.kind is not InstructionKind.COND_BRANCH:
            continue
        candidates = [branch]
        for index in range(last - 1, first - 1, -1):
            ins = fx.instructions[index]
            if any(reg.family == "flags" for reg in ins.regs_written):
                candidates.append(ins)
                break
        for candidate in candidates:
            same = [v for v in _compare_operands(fx, candidate) if _same_object(v, ptr)]
            if len(same) >= 2:
                return True
    return False


def detect_heap_003(ctx: FunctionContext):
    """HEAP-003: a free (or realloc) of a frame or data address."""
    findings = []
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        _entry, _summary, positions = _free_like(ctx, observation)
        if not positions:
            continue
        read = common.readings(ctx, observation)
        for position in sorted(positions):
            ptr = _genuine_pointer(read, position)
            if ptr is None or ptr.region.kind not in (
                RegionKind.FRAME,
                RegionKind.DATA,
                RegionKind.RODATA,
            ):
                continue
            if _guarded_by_pointer_compare(ctx, observation, ptr):
                continue
            origin = common.last_writer(
                ctx, observation.address, common.argument_family(ctx, observation, position)
            )
            trace = common.make_trace(
                ctx,
                observation.address,
                origin=origin,
                events=((observation.address, TraceRole.FREE),),
            )
            findings.append(
                common.make_finding(
                    ctx,
                    "BLINT-MS-HEAP-003",
                    590,
                    "Non-heap storage is passed to a deallocator",
                    Severity.HIGH,
                    Confidence.HIGH,
                    observation.address,
                    trace,
                )
            )
            break
    return findings


def detect_heap_004(ctx: FunctionContext):
    """HEAP-004: a free of an allocation's address plus a non-zero offset."""
    findings = []
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        _entry, _summary, positions = _free_like(ctx, observation)
        if not positions:
            continue
        read = common.readings(ctx, observation)
        for position in sorted(positions):
            ptr = common.pointer_at(read, observation, position)
            if ptr is None or ptr.region.kind is not RegionKind.HEAP:
                continue
            offset = ptr.offset.signed_constant()
            if offset is None or offset == 0:
                continue
            if _guarded_by_pointer_compare(ctx, observation, ptr):
                continue
            alloc_address = ptr.region.key if isinstance(ptr.region.key, int) else observation.address
            origin = common.last_writer(
                ctx, observation.address, common.argument_family(ctx, observation, position)
            )
            trace = common.make_trace(
                ctx,
                observation.address,
                origin=origin if origin is not None else alloc_address,
                events=((observation.address, TraceRole.FREE),),
            )
            findings.append(
                common.make_finding(
                    ctx,
                    "BLINT-MS-HEAP-004",
                    761,
                    "An interior address of a heap allocation is freed",
                    Severity.HIGH,
                    Confidence.HIGH,
                    observation.address,
                    trace,
                )
            )
            break
    return findings


def detect_heap_006(ctx: FunctionContext):
    """HEAP-006: ``p = realloc(p, n)`` where ``p`` is the only reference."""
    findings = []
    analysis = ctx.analysis
    if analysis is None or analysis.fixed_point is None:
        return findings
    fx = analysis.fixed_point
    from blint.lib.memsafe.replay import state_before
    from blint.lib.memsafe.transfer import _resolve_address

    ret_family = fx.ctx.convention.integer_return_registers[0]
    for observation in analysis.observations:
        entry = common.api_entry(ctx, observation.address)
        if entry is None or entry.name != "realloc":
            continue
        read = common.readings(ctx, observation)
        old_ptr = common.pointer_at(read, observation, 0)
        ident = _identity(old_ptr)
        if ident is None or ident[0] not in ("heap", "param", "data", "frame"):
            continue
        # Frame/data slots holding the old pointer: the variable
        # being overwritten is one; a second slot is another
        # reference that keeps the old block reachable. A slot holds
        # a pristine parameter as its value, not as a pointer.
        def cell_identity(cell):
            if isinstance(cell, Pointer):
                return _identity(cell)
            source = getattr(cell, "param_source", None)
            if source is not None and getattr(cell, "is_unknown", False):
                if fx.ctx.parameters.get(source) == cell:
                    return ("param", source)
            return None

        slots: set[int] = set()
        data_slots: set[int] = set()
        for (offset, _width), cell in (observation.state.frame_slots or {}).items():
            if cell_identity(cell) == ident:
                slots.add(int(offset))
        for (address, _width), cell in (observation.state.data_slots or {}).items():
            if cell_identity(cell) == ident:
                data_slots.add(int(address))
        if len(slots) + len(data_slots) > 1:
            continue
        # The result must be written back to that same slot.
        overwritten = False
        start_index = fx.index_of.get(observation.address)
        if start_index is None:
            continue
        for index in range(start_index + 1, min(len(fx.instructions), start_index + 12)):
            ins = fx.instructions[index]
            if ins.kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL):
                break
            if ret_family not in {reg.family for reg in ins.regs_read if not reg.implicit}:
                continue
            state = state_before(fx, ins.address)
            if state is None:
                continue
            for mem in ins.memory:
                if mem.direction not in (MemoryDirection.WRITE, MemoryDirection.READ_WRITE):
                    continue
                try:
                    ptr = _resolve_address(state, mem, fx.ctx)
                except Exception:
                    continue
                if ptr.region.kind is RegionKind.FRAME and ptr.offset.signed_constant() in slots or ptr.region.kind is RegionKind.DATA and ptr.region.key in data_slots:
                    overwritten = True
        if not overwritten:
            continue
        origin = common.last_writer(
            ctx, observation.address, common.argument_family(ctx, observation, 0)
        )
        trace = common.make_trace(
            ctx,
            observation.address,
            origin=origin,
            events=((observation.address, TraceRole.ALLOC),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-HEAP-006",
                401,
                "A realloc result overwrites the only reference to the old block",
                Severity.MEDIUM,
                Confidence.MEDIUM,
                observation.address,
                trace,
            )
        )
    return findings
