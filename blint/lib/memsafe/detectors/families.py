"""D4: allocator family mismatches.

Families come from the API summaries and their mangled C++ names
on the Itanium and MSVC ABIs, sized and aligned forms included.
A custom allocator in the binary is a family only when a function
summary shows it returns an allocation; a header-prefixed
allocator (one returning ``malloc(...) + k``) is its own family,
paired with a free function that frees ``p - k``. Static C++
runtimes name no family in the platform tables, so the mangled
spellings are read here directly: they are symbols naming library
functions, and a binary that defines its own operator new behind
the same spelling is declined by the defined-names guard in the
provider before any family is read from the table.
"""

from __future__ import annotations

from blint.lib.memsafe.detectors import common
from blint.lib.memsafe.detectors.heap_rules import _free_like, _genuine_pointer
from blint.lib.memsafe.effects import CallSite
from blint.lib.memsafe.model import Confidence, Severity, TraceRole
from blint.lib.memsafe.registry import FunctionContext
from blint.lib.memsafe.state import Pointer, RegionKind

ALLOC_PREFIXES = common.ALLOC_PREFIXES
DEALLOC_PREFIXES = common.DEALLOC_PREFIXES
mangled_family = common.mangled_family


def _table_entry(ctx, observation):
    """The API table entry a call reaches: its import, or its selector's entry.

    A selector stub (``objc_msgSend$alloc``) is a function the linker
    synthesised in the binary, not an import, so only the selector names
    the contract.
    """
    entry = common.api_entry(ctx, observation.address)
    if entry is not None:
        return entry
    provider = ctx.summary_provider
    provider = getattr(provider, "_fallback", provider)
    lookup = getattr(provider, "selector_entry", None)
    if lookup is None:
        return None
    name, library = common.import_of(ctx, observation.address)
    return lookup(
        CallSite(
            address=observation.address,
            target=observation.call_target,
            name=observation.call_name,
            import_name=name,
            import_library=library,
        )
    )


def _raw_name(ctx, observation) -> str | None:
    """The spelling a call was resolved by, before any decoration is stripped."""
    import_name, _library = common.import_of(ctx, observation.address)
    return import_name or observation.call_name


def _callee_readings(ctx, callee_analysis, observation):
    """Argument readings of a call inside a callee, under the callee's context."""
    from blint.lib.memsafe.transfer import argument_layout, argument_reading

    fx = callee_analysis.fixed_point
    if fx is None:
        return {}
    transfer_ctx = fx.ctx
    layout = argument_layout(transfer_ctx, None, callee_name=_raw_name(ctx, observation))
    out = {}
    for position, slot in enumerate(layout):
        if slot is None:
            continue
        out[position] = argument_reading(observation.state, transfer_ctx, slot)
    return out


def _alloc_family(ctx, observation):
    """The family of the allocation one call returns, when evidence names it."""
    raw = _raw_name(ctx, observation)
    entry = _table_entry(ctx, observation)
    if entry is not None and entry.returns.kind == "allocation":
        return ("api", entry.returns.family)
    mangled = mangled_family(raw, ALLOC_PREFIXES)
    if mangled is not None:
        return ("api", mangled)
    callee = common.bound_callee(ctx, observation)
    if callee is None:
        return None
    summary = ctx.summaries.get(callee)
    if summary is not None and summary.returns.kind == "allocation" and summary.returns.family:
        return ("api", summary.returns.family)
    analysis = ctx.analyses.get(callee)
    if analysis is None or analysis.fixed_point is None:
        return None
    ret_family = analysis.fixed_point.ctx.convention.integer_return_registers[0]
    offsets: set[int] = set()
    inner_families: set[tuple] = set()
    for state in analysis.return_states.values():
        cell = state.registers.get(ret_family)
        if isinstance(cell, Pointer) and cell.region.kind is RegionKind.HEAP:
            offset = cell.offset.signed_constant()
            if offset is None:
                return None
            offsets.add(offset)
            if offset == 0 and isinstance(cell.region.key, int):
                inner = _alloc_family_at_site(ctx, cell.region.key)
                if inner is not None:
                    inner_families.add(inner)
    if len(offsets) != 1:
        return None
    (offset,) = offsets
    if offset == 0:
        return next(iter(inner_families)) if len(inner_families) == 1 else None
    if offset > 0:
        # A header-prefixed allocator: its own family, keyed by the
        # prefix width its matching free must step back over.
        return ("hdr", offset)
    return None


def _alloc_family_at_site(ctx, site):
    """The family of the allocation made at one call site in a callee."""
    provider = ctx.summary_provider
    index = getattr(provider, "_alloc_site_index", None)
    if index is None:
        index = {}
        for candidate in ctx.analyses.values():
            for observation in candidate.observations or []:
                index.setdefault(observation.address, (candidate, observation))
        if provider is not None:
            try:
                object.__setattr__(provider, "_alloc_site_index", index)
            except Exception:
                pass
    found = index.get(site)
    if found is None:
        return None
    return _alloc_family_in(ctx, found[0], found[1])


def _alloc_family_in(ctx, owner_analysis, observation):
    """The family of one call's allocation, whatever function it sits in."""
    raw = _raw_name(ctx, observation)
    entry = _table_entry(ctx, observation)
    if entry is not None and entry.returns.kind == "allocation":
        return ("api", entry.returns.family)
    mangled = mangled_family(raw, ALLOC_PREFIXES)
    if mangled is not None:
        return ("api", mangled)
    callee = common.bound_callee(ctx, observation)
    if callee is None:
        return None
    summary = ctx.summaries.get(callee)
    if summary is not None and summary.returns.kind == "allocation" and summary.returns.family:
        return ("api", summary.returns.family)
    return None


def _dealloc_family(ctx, observation):
    """The family a deallocation call releases, when evidence names it."""
    entry = _table_entry(ctx, observation)
    if entry is not None and entry.deallocation is not None:
        return ("api", entry.deallocation.family)
    raw = _raw_name(ctx, observation)
    mangled = mangled_family(raw, DEALLOC_PREFIXES)
    if mangled is not None:
        return ("api", mangled)
    callee = common.bound_callee(ctx, observation)
    if callee is None:
        return None
    summary = ctx.summaries.get(callee)
    if summary is None or not summary.frees:
        return None
    analysis = ctx.analyses.get(callee)
    if analysis is None or analysis.fixed_point is None:
        return None
    families: set[tuple] = set()
    for inner in analysis.observations:
        inner_entry = _table_entry(ctx, inner)
        inner_family = None
        if inner_entry is not None and inner_entry.deallocation is not None:
            inner_family = ("api", inner_entry.deallocation.family)
        else:
            inner_mangled = mangled_family(_raw_name(ctx, inner), DEALLOC_PREFIXES)
            if inner_mangled is not None:
                inner_family = ("api", inner_mangled)
        if inner_family is None:
            continue
        read = _callee_readings(ctx, analysis, inner)
        freed_positions = {0}
        if inner_entry is not None and inner_entry.deallocation is not None:
            freed_positions = set(inner_entry.deallocation.positions)
        for position in sorted(freed_positions):
            ptr = read.get(position, (None, None))[0]
            if ptr is None or ptr.region.kind is not RegionKind.PARAM:
                continue
            if ptr.region.key not in summary.frees:
                # Another parameter's block: not the one this
                # deallocator's summary says it releases.
                continue
            offset = ptr.offset.signed_constant()
            if offset is None:
                return None
            if offset == 0:
                families.add(inner_family)
            elif offset < 0:
                families.add(("hdr", -offset))
            else:
                families.add(("hdrpos", offset))
    return next(iter(families)) if len(families) == 1 else None


def _allocation_observation(ctx, observation, position, ptr):
    """The call whose allocation ``ptr`` came from, by site or by provenance."""
    if ptr is not None and ptr.region.kind is RegionKind.HEAP and isinstance(ptr.region.key, int):
        for candidate in ctx.analysis.observations:  # type: ignore[union-attr]
            if candidate.address == ptr.region.key:
                return candidate
        return None
    if ptr is not None and ptr.region.kind in (
        RegionKind.PARAM,
        RegionKind.FRAME,
        RegionKind.DATA,
        RegionKind.RODATA,
    ):
        # The state holds a pointer that is not a heap allocation
        # here (a parameter's, the frame's, static data): no call in
        # this function produced it.
        return None
    # A header-prefixed or summary allocation returns an unknown
    # pointer in the joined state; follow the argument's definition
    # chain back to the call that produced it.
    site = common.alloc_site_at(ctx, observation, position)
    if site is None:
        return None
    return common.observations_by_address(ctx).get(site)


def detect_heap_005(ctx: FunctionContext):
    """HEAP-005: a deallocation from a different family than the allocation."""
    findings = []
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        _entry, _summary, positions = _free_like(ctx, observation)
        if not positions:
            # A sized or aligned operator delete reached by a
            # mangled spelling the tables did not name for this
            # family set still frees position 0.
            raw = _raw_name(ctx, observation)
            if mangled_family(raw, DEALLOC_PREFIXES) is None:
                continue
            positions = {0}
        dealloc_family = _dealloc_family(ctx, observation)
        if dealloc_family is None:
            continue
        read = common.readings(ctx, observation)
        for position in sorted(positions):
            ptr = _genuine_pointer(read, position) or common.pointer_at(read, observation, position)
            alloc_obs = _allocation_observation(ctx, observation, position, ptr)
            if alloc_obs is None:
                continue
            alloc_family = _alloc_family(ctx, alloc_obs)
            if alloc_family is None or alloc_family == dealloc_family:
                continue
            callee = common.bound_callee(ctx, observation)
            origin = common.last_writer(
                ctx,
                observation.address,
                common.argument_family(ctx, observation, position),
            )
            trace = common.make_trace(
                ctx,
                observation.address,
                origin=origin if origin is not None else alloc_obs.address,
                events=(
                    (alloc_obs.address, TraceRole.ALLOC),
                    (observation.address, TraceRole.FREE),
                ),
                callee_start=callee,
                callee_name=common.callee_name(ctx, callee) if callee else None,
                callee_sink=callee,
            )
            findings.append(
                common.make_finding(
                    ctx,
                    "BLINT-MS-HEAP-005",
                    762,
                    "Storage is released through a different allocator family than allocated it",
                    Severity.HIGH,
                    Confidence.HIGH,
                    observation.address,
                    trace,
                )
            )
            break
    return findings
