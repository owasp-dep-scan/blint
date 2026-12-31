"""D11: files, descriptors, realloc to zero, and allocation leaks.

Resource pairs come from the API table: allocation families whose
return is a fresh FILE, descriptor returns, and deallocations in
the file and descriptor families. A use or a second close counts
when it is reached on an enumerated path on which the resource was
already closed, its identity is proven (an allocation site, a
parameter, or a value the definition chain ties to one producing
call), and that site ran only once on the path. A close through a
summary counts only when the summary frees on every path.
"""

from __future__ import annotations

from blint.lib.memsafe.detectors import common
from blint.lib.memsafe.detectors.copy_rules import _backward_chain, _plain_entry
from blint.lib.memsafe.detectors.heap_rules import _identity, _paths
from blint.lib.memsafe.detectors.return_rules import _derived_from_call
from blint.lib.memsafe.detectors.string_rules import _defined_summary, _ptr_at
from blint.lib.memsafe.isa.model import InstructionKind, MemoryDirection
from blint.lib.memsafe.model import Confidence, Severity, TraceRole
from blint.lib.memsafe.registry import FunctionContext
from blint.lib.memsafe.replay import _step_replay, replay_paths
from blint.lib.memsafe.state import Pointer, RegionKind
from blint.lib.memsafe.transfer import _resolve_address

_MAX_PATHS = 32


def _fx(ctx: FunctionContext):
    return ctx.analysis.fixed_point if ctx.analysis is not None else None


def _is_file_alloc(entry) -> bool:
    return (
        entry is not None
        and entry.returns.kind == "allocation"
        and entry.returns.family == "file"
    )


def _is_desc_alloc(entry, summary) -> bool:
    if entry is not None and entry.returns.kind == "descriptor":
        return True
    return bool(summary is not None and summary.returns.kind == "descriptor")


def _close_positions(entry, family: str) -> tuple[int, ...]:
    if entry is not None and entry.deallocation is not None:
        if entry.deallocation.family == family:
            return entry.deallocation.positions
    return ()


def _fd_identity(ctx: FunctionContext, observation, position: int):
    """The descriptor identity an argument derives from, or None."""
    family = common.argument_family(ctx, observation, position)
    if family is None:
        return None
    fx = _fx(ctx)
    if fx is None:
        return None
    chain = _backward_chain(
        ctx,
        observation.address,
        family,
        preserve=frozenset(fx.ctx.convention.callee_saved),
    )
    if chain[0] == "call":
        producer = common.observations_by_address(ctx).get(int(chain[1]))
        if producer is None:
            return None
        entry = _plain_entry(ctx, producer)
        summary = common.call_summary(ctx, producer)
        if _is_desc_alloc(entry, summary) or _is_file_alloc(entry):
            return ("fd", int(chain[1]))
        return None
    if chain[0] == "register":
        regs = fx.ctx.convention.integer_argument_registers
        if str(chain[1]) in regs:
            return ("fdparam", regs.index(str(chain[1])))
        return None
    if chain[0] == "slot":
        return ("fdslot", int(chain[1]))
    # One addressing step through a plain operand (a loaded slot).
    derived = _derived_from_call(ctx, observation.address, family)
    if derived is not None:
        producer = common.observations_by_address(ctx).get(derived)
        if producer is not None and _is_desc_alloc(
            _plain_entry(ctx, producer), common.call_summary(ctx, producer)
        ):
            return ("fd", derived)
    return None


def _file_identity(ctx: FunctionContext, observation, read, position: int):
    """The FILE identity a pointer argument holds, or None.

    Only an allocation-site identity whose producer is a file
    allocation, or a parameter identity, counts: a heap pointer
    from anywhere else is malloc's ground, not this rule's.
    """
    ptr = _ptr_at(ctx, observation, read, position)
    ident = _identity(ptr)
    if ident is None:
        return None
    if ident[0] == "param":
        return ident
    if ident[0] == "heap" and isinstance(ident[1], int):
        producer = common.observations_by_address(ctx).get(ident[1])
        if producer is not None and _is_file_alloc(_plain_entry(ctx, producer)):
            return ident
    return None


def _fd_candidates(ctx: FunctionContext):
    """{(address, rule, cwe): (origin, close_address)} over all paths."""
    cached = getattr(ctx, "_fd_candidates", None)
    if cached is not None:
        return cached
    result: dict[tuple[int, str, int], tuple[int, int]] = {}
    fx = _fx(ctx)
    if fx is None:
        try:
            object.__setattr__(ctx, "_fd_candidates", result)
        except Exception:
            pass
        return result
    obs_by_addr = common.observations_by_address(ctx)
    relevant = False
    for obs in ctx.analysis.observations:  # type: ignore[union-attr]
        entry = _plain_entry(ctx, obs)
        if _is_file_alloc(entry) or _is_desc_alloc(
            entry, common.call_summary(ctx, obs)
        ):
            relevant = True
            break
        if entry is not None and entry.deallocation is not None and entry.deallocation.family in (
            "file",
            "descriptor",
        ):
            relevant = True
            break
        if entry is not None and entry.returns.kind == "descriptor":
            relevant = True
            break
    if not relevant:
        # A use-after-close of a parameter resource still needs a
        # close call in the function.
        for obs in ctx.analysis.observations:  # type: ignore[union-attr]
            entry = _plain_entry(ctx, obs)
            if entry is not None and entry.name in ("close", "fclose", "pclose"):
                relevant = True
                break
    if not relevant:
        try:
            object.__setattr__(ctx, "_fd_candidates", result)
        except Exception:
            pass
        return result
    try:
        enumeration = replay_paths(fx, max_paths=_MAX_PATHS)
    except Exception:
        try:
            object.__setattr__(ctx, "_fd_candidates", result)
        except Exception:
            pass
        return result
    ctx.budget.charge(sum(len(p.steps) for p in enumeration.paths))
    ret_family = fx.ctx.convention.integer_return_registers[0]
    for path in enumeration.paths:
        closed_file: dict[object, int] = {}
        closed_desc: dict[object, int] = {}
        ambiguous: set[object] = set()
        calls_seen: set[int] = set()
        alloc_of: dict[object, int] = {}
        for address, state in path.steps:
            ins = fx.instructions[fx.index_of[address]]
            obs = obs_by_addr.get(address)
            if obs is not None:
                entry = _plain_entry(ctx, obs)
                summary = common.call_summary(ctx, obs)
                if summary is None:
                    summary = _defined_summary(ctx, obs)
                read = common.readings(ctx, obs, state)
                repeated = address in calls_seen
                calls_seen.add(address)
                # Allocations reset their identity unless the site
                # already ran on this path (then it names several).
                if _is_file_alloc(entry):
                    ident = ("heap", address)
                    alloc_of[ident] = address
                    if repeated:
                        ambiguous.add(ident)
                    else:
                        closed_file.pop(ident, None)
                if _is_desc_alloc(entry, summary):
                    ident = ("fd", address)
                    alloc_of[ident] = address
                    if repeated:
                        ambiguous.add(ident)
                    else:
                        closed_desc.pop(ident, None)
                # Uses: file pointer arguments.
                for position in sorted(read):
                    ident = _file_identity(ctx, obs, read, position)
                    if ident is not None and ident in closed_file and ident not in ambiguous:
                        result.setdefault(
                            (address, "BLINT-MS-FD-001", 416),
                            (alloc_of.get(ident, closed_file[ident]), closed_file[ident]),
                        )
                # Uses: descriptor arguments at descriptor positions.
                desc_positions: set[int] = set()
                if entry is not None:
                    desc_positions.update(
                        pos for pos, role in entry.roles.items() if role == "descriptor"
                    )
                if not desc_positions and entry is None:
                    desc_positions = set(read)
                for position in sorted(desc_positions):
                    if position not in read:
                        continue
                    ident = _fd_identity(ctx, obs, position)
                    if ident is None or ident in ambiguous:
                        continue
                    if ident in closed_desc:
                        is_close = position in _close_positions(entry, "descriptor")
                        cwe = 1341 if is_close else 672
                        result.setdefault(
                            (address, "BLINT-MS-FD-002", cwe),
                            (alloc_of.get(ident, closed_desc[ident]), closed_desc[ident]),
                        )
                # Close effects from the table.
                for position in _close_positions(entry, "file"):
                    ident = _file_identity(ctx, obs, read, position)
                    if ident is None or ident in ambiguous:
                        continue
                    if ident in closed_file:
                        result.setdefault(
                            (address, "BLINT-MS-FD-001", 415),
                            (alloc_of.get(ident, closed_file[ident]), closed_file[ident]),
                        )
                    closed_file[ident] = address
                for position in _close_positions(entry, "descriptor"):
                    ident = _fd_identity(ctx, obs, position)
                    if ident is None or ident in ambiguous:
                        continue
                    if ident in closed_desc:
                        result.setdefault(
                            (address, "BLINT-MS-FD-002", 1341),
                            (alloc_of.get(ident, closed_desc[ident]), closed_desc[ident]),
                        )
                    closed_desc[ident] = address
                # A summary that frees on every path closes too, for
                # identities proven to be this resource kind. A
                # position the table deallocation already handled
                # for this same call is not a second close.
                table_file = set(_close_positions(entry, "file"))
                table_desc = set(_close_positions(entry, "descriptor"))
                if summary is not None and not summary.writes_anywhere:
                    for position in sorted(summary.frees):
                        if position in table_file or position in table_desc:
                            continue
                        fident = _file_identity(ctx, obs, read, position)
                        if fident is not None and fident not in ambiguous:
                            if fident in closed_file:
                                result.setdefault(
                                    (address, "BLINT-MS-FD-001", 415),
                                    (alloc_of.get(fident, closed_file[fident]), closed_file[fident]),
                                )
                            closed_file[fident] = address
                            continue
                        dident = _fd_identity(ctx, obs, position)
                        if dident is not None and dident not in ambiguous:
                            if dident in closed_desc:
                                result.setdefault(
                                    (address, "BLINT-MS-FD-002", 1341),
                                    (alloc_of.get(dident, closed_desc[dident]), closed_desc[dident]),
                                )
                            closed_desc[dident] = address
                continue
            if ins.kind is InstructionKind.RETURN:
                cell = state.registers.get(ret_family)
                if isinstance(cell, Pointer):
                    ident = _identity(cell)
                    if (
                        ident is not None
                        and ident in closed_file
                        and ident not in ambiguous
                    ):
                        result.setdefault(
                            (address, "BLINT-MS-FD-001", 416),
                            (alloc_of.get(ident, closed_file[ident]), closed_file[ident]),
                        )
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
                if ident is not None and ident in closed_file and ident not in ambiguous:
                    result.setdefault(
                        (address, "BLINT-MS-FD-001", 416),
                        (alloc_of.get(ident, closed_file[ident]), closed_file[ident]),
                    )
    try:
        object.__setattr__(ctx, "_fd_candidates", result)
    except Exception:
        pass
    return result


def _fd_findings(ctx: FunctionContext, rule_id: str, severity):
    findings = []
    # One finding per address: a second close is both a use and a
    # double close, and the double-close reading is the sharper one.
    by_address: dict[int, tuple[int, int, int]] = {}
    for (address, rid, cwe), (origin, close_addr) in sorted(_fd_candidates(ctx).items()):
        if rid != rule_id:
            continue
        existing = by_address.get(address)
        if existing is not None and existing[0] in (415, 1341):
            continue
        by_address[address] = (cwe, origin, close_addr)
    for address, (cwe, origin, close_addr) in sorted(by_address.items()):
        if rid != rule_id:
            continue
        title = (
            "A FILE is closed again after it was closed on this path"
            if cwe == 415
            else "A FILE is used after it was closed on every path to the use"
            if rule_id == "BLINT-MS-FD-001"
            else "A descriptor is closed again after it was closed on this path"
            if cwe == 1341
            else "A descriptor is used after it was closed on this path"
        )
        trace = common.make_trace(
            ctx,
            address,
            origin=origin,
            events=((close_addr, TraceRole.FREE),),
        )
        findings.append(
            common.make_finding(
                ctx,
                rule_id,
                cwe,
                title,
                severity,
                Confidence.HIGH if rule_id == "BLINT-MS-FD-001" else Confidence.MEDIUM,
                address,
                trace,
            )
        )
    return findings


def detect_fd_001(ctx: FunctionContext):
    """FD-001: a FILE used or closed again after fclose on this path."""
    return _fd_findings(ctx, "BLINT-MS-FD-001", Severity.HIGH)


def detect_fd_002(ctx: FunctionContext):
    """FD-002: a descriptor used or closed again after close on this path."""
    return _fd_findings(ctx, "BLINT-MS-FD-002", Severity.MEDIUM)


# -- HEAP-007 ------------------------------------------------------------------------


def _size_includes_zero(value) -> bool:
    if value is None:
        return True
    if value.as_constant() is not None:
        return value.as_constant() == 0
    reading = value.unsigned_reading()
    if reading is not None:
        return reading[0] == 0
    signed = value.signed_reading()
    if signed is not None:
        return signed[0] <= 0 <= signed[1]
    return True


def detect_heap_007(ctx: FunctionContext):
    """HEAP-007: realloc to a size that can be zero, old block still used."""
    findings = []
    if _fx(ctx) is None:
        return findings
    seen: set[int] = set()

    def fire(address: int, origin: int):
        if address in seen:
            return
        seen.add(address)
        trace = common.make_trace(
            ctx,
            address,
            origin=origin,
            events=((address, TraceRole.ALLOC),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-HEAP-007",
                416,
                "A realloc size can be zero and the old block is still used",
                Severity.MEDIUM,
                Confidence.MEDIUM,
                address,
                trace,
            )
        )

    realloc_obs = []
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        entry = _plain_entry(ctx, observation)
        if entry is not None and entry.name == "realloc":
            realloc_obs.append(observation)
    if not realloc_obs:
        return findings
    # A constant zero size fires on its own: the old block is freed
    # by the call whatever the caller does with the result.
    for observation in realloc_obs:
        read = common.readings(ctx, observation)
        size = common.value_at(read, 1)
        if size is not None and size.as_constant() == 0:
            fire(observation.address, observation.address)
    paths = _paths(ctx)
    if paths is None:
        return findings
    for events in paths.paths:
        for index, event in enumerate(events):
            if event.kind != "call" or event.realloc_old is None:
                continue
            if event.address in seen:
                continue
            read = event.readings or {}
            size = common.value_at(read, 1)
            if size is not None and size.as_constant() is not None and size.as_constant() != 0:
                continue
            if not _size_includes_zero(size):
                continue
            old = event.realloc_old
            for later in events[index + 1:]:
                # A data access through the old block, or freeing
                # it, is the hazard; merely passing the pointer
                # along (to an error reporter, say) is not.
                uses_old = later.kind in ("read", "write") and any(
                    ident == old for ident, _p in later.used
                )
                frees_old = old in later.freed
                if uses_old or frees_old:
                    fire(event.address, event.address)
                    break
    return findings


# -- HEAP-008 ------------------------------------------------------------------------


def _is_allocation(ctx: FunctionContext, observation) -> bool:
    entry = _plain_entry(ctx, observation)
    if entry is not None and entry.returns.kind == "allocation":
        return True
    summary = common.call_summary(ctx, observation)
    if summary is not None and summary.returns.kind == "allocation":
        return True
    return (
        common.mangled_family(common.raw_call_name(ctx, observation), common.ALLOC_PREFIXES)
        is not None
    )


def _binary_callees(ctx: FunctionContext):
    """(bound call targets, bare callee names) over every analysed function.

    Built once per binary and kept on the shared summary provider:
    scanning every observation of the binary for each function made
    the rule quadratic in the binary's size.
    """
    provider = ctx.summary_provider
    cached = getattr(provider, "_heap_008_callees", None)
    if cached is not None:
        return cached
    targets: set[int] = set()
    names: set[str] = set()
    for other in ctx.analyses.values():
        for obs in getattr(other, "observations", []) or []:
            target = ctx.bound_calls.get(obs.address)
            if target is not None:
                targets.add(target)
            name = common.bare(obs.call_name)
            if name:
                names.add(name)
    result = (frozenset(targets), frozenset(names))
    try:
        object.__setattr__(provider, "_heap_008_callees", result)
    except Exception:
        pass
    return result


def _result_consumed(fx, block: int, start: int, ret_family, seen: set[int]) -> bool:
    """Whether the return register is read before it is overwritten.

    The scan starts at instruction index ``start`` of ``block`` and follows
    the block's successors, so a result that lives in the return register
    across a branch is consumed by the code on either side of it. Where the
    return register is also the first argument register (arm64), a call or
    tail jump with the register untouched receives the result as its
    argument: swift_slowDealloc, objc_release and objc_msgSend$dealloc take
    the allocation that way.
    """
    first_argument = ret_family in fx.ctx.convention.integer_argument_registers[:1]
    pending = [(block, start)]
    while pending:
        block, start = pending.pop()
        _first, last = fx.blocks[block]
        settled = False
        for index in range(start, last + 1):
            ins = fx.instructions[index]
            if any(reg.family == ret_family and not reg.implicit for reg in ins.regs_read):
                return True
            if any(reg.family == ret_family and not reg.implicit for reg in ins.regs_written):
                settled = True
                break
            if ins.kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL):
                if first_argument:
                    return True
                settled = True
                break
        if settled:
            continue
        final = fx.instructions[last]
        if final.kind is InstructionKind.RETURN:
            continue
        successors = fx.successors.get(block, ())
        if not successors:
            if first_argument and final.kind in (InstructionKind.JUMP, InstructionKind.INDIRECT_JUMP):
                return True
            continue
        for destination, _kind in successors:
            if destination not in seen:
                seen.add(destination)
                pending.append((destination, fx.blocks[destination][0]))
    return False


def _kept_allocations(ctx: FunctionContext, analysis) -> tuple[frozenset, frozenset]:
    """The regions a function stores a pointer to outside its frame, and those it returns.

    One walk over the settled states answers for every caller.
    """
    fx = analysis.fixed_point
    cached = getattr(fx, "_kept_allocations", None)
    if cached is not None:
        return cached
    ctx.budget.charge(len(fx.instructions))
    result = fx.ctx.convention.integer_return_registers[0]
    kept: set = set()
    returned: set = set()
    for block in sorted(fx.entry_states):
        state = fx.entry_states[block].copy()
        first, last = fx.blocks[block]
        for index in range(first, last + 1):
            ins = fx.instructions[index]
            if ins.kind is InstructionKind.RETURN:
                held = state.registers.get(result)
                returned.add(held.region if isinstance(held, Pointer) else None)
            for mem in ins.memory:
                if mem.direction is not MemoryDirection.WRITE:
                    continue
                address = _resolve_address(state, mem, fx.ctx)
                if address is None or address.region.kind is RegionKind.FRAME:
                    continue
                bases = {reg.family for reg in (mem.base, mem.index) if reg is not None}
                for reg in ins.regs_read:
                    held = state.registers.get(reg.family)
                    if not reg.implicit and reg.family not in bases and isinstance(held, Pointer):
                        kept.add(held.region)
            _step_replay(state, ins, fx, block, fx.call_names)
    cached = (frozenset(kept), frozenset(returned))
    object.__setattr__(fx, "_kept_allocations", cached)
    return cached


def _callee_keeps_allocation(ctx: FunctionContext, call_address: int) -> bool:
    """Whether a local callee stores the allocation it returns outside its frame.

    A constructor that fills a member from ``new`` still has the pointer
    in the return register when it comes back. The object owns it, so a
    caller that ignores the register discards nothing. Every allocation
    the callee returns must be one it stored: storing another does not
    keep it.
    """
    target = (ctx.bound_calls or {}).get(call_address)
    analysis = (ctx.analyses or {}).get(target) if target is not None else None
    if getattr(analysis, "fixed_point", None) is None:
        return False
    kept, returned = _kept_allocations(ctx, analysis)
    return bool(returned) and returned <= kept


def detect_heap_008(ctx: FunctionContext):
    """HEAP-008: a discarded allocation result, or a leaked allocation."""
    findings = []
    fx = _fx(ctx)
    if fx is None or ctx.analysis is None:
        return findings
    ret_family = fx.ctx.convention.integer_return_registers[0]
    # Discarded: the return register is overwritten or the block
    # ends before anything reads it. A function whose summary says
    # it returns a pointer returns its allocation that way, so its
    # allocations are not discarded even when the return register
    # is never read between the call and the ret.
    own_summary = ctx.summaries.get(ctx.function.start)
    returns_pointer = bool(
        own_summary is not None and own_summary.returns.kind in ("allocation", "argument")
    )
    # A tail-returned allocation (`return malloc(n)`) and a discarded
    # one (`malloc(n);`) compile identically; callers distinguish
    # them. Only suppress the discarded reading when a caller in
    # this binary is bound to this function.
    has_caller = False
    if returns_pointer:
        targets, names = _binary_callees(ctx)
        has_caller = ctx.function.start in targets or (
            bool(ctx.function.name) and common.bare(ctx.function.name) in names
        )
    for observation in ctx.analysis.observations:
        if returns_pointer and has_caller:
            break
        # A tail jump to the allocator returns its result directly.
        tail_ins = common.instruction_at(ctx, observation.address)
        if tail_ins is not None and tail_ins.kind in (
            InstructionKind.JUMP,
            InstructionKind.INDIRECT_JUMP,
        ):
            continue
        if not _is_allocation(ctx, observation):
            continue
        block = fx.block_of(observation.address)
        if block is None:
            continue
        stop = fx.index_of[observation.address]
        if _result_consumed(fx, block, stop + 1, ret_family, set()):
            continue
        if _callee_keeps_allocation(ctx, observation.address):
            continue
        trace = common.make_trace(
            ctx,
            observation.address,
            origin=observation.address,
            events=((observation.address, TraceRole.ALLOC),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-HEAP-008",
                401,
                "An allocation result is discarded",
                Severity.MEDIUM,
                Confidence.HIGH,
                observation.address,
                trace,
            )
        )
    # General leak (low confidence): an allocation that reaches a
    # return on some path without being freed, returned, or handed
    # to a callee on that path. Judged per enumerated path, so a
    # return on the allocation's NULL edge is not a leak and a
    # return register the allocation merely still occupies (a void
    # function) is not a return of it.
    discarded_sites = {f.address for f in findings}
    try:
        enumeration = replay_paths(fx, max_paths=_MAX_PATHS)
    except Exception:
        return findings
    if not enumeration.paths:
        return findings
    ctx.budget.charge(sum(len(p.steps) for p in enumeration.paths))
    return findings + _leak_findings(ctx, enumeration, discarded_sites)


def _leak_findings(ctx: FunctionContext, enumeration, discarded_sites: set[int]):
    """Leak findings over enumerated paths (see detect_heap_008)."""
    from blint.lib.memsafe.detectors.heap_rules import HEAP_FAMILIES
    from blint.lib.memsafe.driver import _condition_of_branch

    fx = _fx(ctx)
    findings = []
    if fx is None or ctx.analysis is None:
        return findings
    ret_family = fx.ctx.convention.integer_return_registers[0]
    obs_by_addr = common.observations_by_address(ctx)
    # Sites freed on some path, and sites stored into a data or heap
    # slot at any settled return: the ownership evidence bounds.
    freed_sites: set[int] = set()
    globally_stored: set[int] = set()
    for state in ctx.analysis.return_states.values():
        for slots in (state.data_slots, state.heap_slots):
            for cell in slots.values():
                if isinstance(cell, Pointer) and cell.region.kind is RegionKind.HEAP:
                    if isinstance(cell.region.key, int):
                        globally_stored.add(cell.region.key)

    def pointer_identity(ptr) -> tuple | None:
        if not isinstance(ptr, Pointer):
            return None
        return _identity(ptr)

    leaked: dict[int, int] = {}
    for path in enumeration.paths:
        live: dict[tuple, int] = {}
        materialized: set[tuple] = set()
        on_null_edge: set[int] = set()
        steps = path.steps
        for step_index, (address, state) in enumerate(steps):
            ins = fx.instructions[fx.index_of[address]]
            obs = obs_by_addr.get(address)
            if obs is not None:
                entry = _plain_entry(ctx, obs)
                summary = common.call_summary(ctx, obs)
                if summary is None:
                    summary = _defined_summary(ctx, obs)
                read = common.readings(ctx, obs, state)
                is_alloc = _is_allocation(ctx, obs)
                if is_alloc:
                    live[("heap", address)] = address
                # Frees: table deallocations in a heap family, file
                # closes, and summary frees on every path.
                freed_positions: set[int] = set()
                if entry is not None and entry.deallocation is not None:
                    if entry.deallocation.family in HEAP_FAMILIES or entry.deallocation.family == "file":
                        freed_positions.update(entry.deallocation.positions)
                if summary is not None and not summary.writes_anywhere:
                    freed_positions.update(summary.frees)
                elif entry is not None:
                    freed_positions.update(entry.frees)
                for position in sorted(freed_positions):
                    ident = pointer_identity(_ptr_at(ctx, obs, read, position))
                    if ident is not None:
                        live.pop(ident, None)
                        if ident[0] == "heap" and isinstance(ident[1], int):
                            freed_sites.add(ident[1])
                # Handing the pointer to any other callee may move
                # ownership; the allocation call itself does not.
                if not is_alloc:
                    for position in sorted(read):
                        if position in freed_positions:
                            continue
                        ptr = _ptr_at(ctx, obs, read, position)
                        ident = pointer_identity(ptr)
                        if ident is not None and ident in live:
                            live.pop(ident, None)
                continue
            if ins.kind is InstructionKind.COND_BRANCH:
                from blint.lib.memsafe.transfer import (
                    mips_branch_facts,
                    riscv_branch_facts,
                    zero_test_facts,
                )

                if ins.mnemonic in ("cbz", "cbnz"):
                    facts = zero_test_facts(state, ins, fx.ctx)
                elif fx.ctx.arch == "riscv64":
                    facts = riscv_branch_facts(state, ins, fx.ctx)
                elif fx.ctx.arch == "mips64":
                    facts = mips_branch_facts(state, ins, fx.ctx)
                else:
                    facts = state.flags
                condition = _condition_of_branch(ins, fx.ctx)
                if facts is not None and condition is not None:
                    op, _signed = condition
                    if op in ("==", "!="):
                        # Which edge did this path take?
                        next_block = None
                        if step_index + 1 < len(steps):
                            next_block = fx.block_of(steps[step_index + 1][0])
                        block = fx.block_of(address)
                        if next_block is not None and block is not None:
                            for dst, kind in fx.successors.get(block, []):
                                if dst != next_block:
                                    continue
                                holds_zero = (kind == "conditional") == (op == "==")
                                if not holds_zero:
                                    continue
                                for loc in (facts.left_loc, facts.right_loc):
                                    if loc is None:
                                        continue
                                    if loc.kind == "reg":
                                        cell = state.registers.get(loc.family)
                                    else:
                                        cell = state.frame_slots.get((loc.offset, loc.width))
                                    ident = pointer_identity(cell)
                                    if ident is not None and ident[0] == "heap":
                                        on_null_edge.add(ident[1])
                                    elif isinstance(cell, common.domain.Value) and cell.param_source is not None:
                                        pass
                continue
            if ins.kind is InstructionKind.RETURN:
                cell = state.registers.get(ret_family)
                returned_ident = pointer_identity(cell) if isinstance(cell, Pointer) else None
                for ident, site in list(live.items()):
                    if site in discarded_sites or site in globally_stored:
                        continue
                    if ident == returned_ident and ident in materialized:
                        continue
                    if site in on_null_edge:
                        continue
                    leaked.setdefault(site, address)
                live.clear()
                continue
            # Storing the pointer through a non-frame pointer hands
            # it off; a frame slot is still this function's own.
            for mem in ins.memory:
                if mem.direction not in (MemoryDirection.WRITE, MemoryDirection.READ_WRITE):
                    continue
                try:
                    dest_ptr = _resolve_address(state, mem, fx.ctx)
                except Exception:
                    dest_ptr = None
                if dest_ptr is not None and dest_ptr.region.kind is RegionKind.FRAME:
                    continue
                address_regs = {
                    reg.family
                    for reg in (mem.base, mem.index, mem.offset_register)
                    if reg is not None
                }
                for reg in ins.regs_read:
                    if reg.implicit or reg.family in address_regs:
                        continue
                    ident = pointer_identity(state.registers.get(reg.family))
                    if ident is not None:
                        live.pop(ident, None)
            # Track return-register materialisation after allocation.
            if any(
                reg.family == ret_family and not reg.implicit for reg in ins.regs_written
            ):
                cell = state.registers.get(ret_family)
                # The write lands in the next step's state; mark by
                # the pointer the register holds before this write
                # only when the write is a move from a holder: use
                # the settled destination via the next step when it
                # exists, else the source cells.
                for ident in list(live):
                    materialized.add(ident)
    for site, ret_address in sorted(leaked.items()):
        if site not in freed_sites:
            continue
        trace = common.make_trace(
            ctx,
            ret_address,
            origin=site,
            events=((site, TraceRole.ALLOC),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-HEAP-008",
                401,
                "An allocation reaches a return without being freed",
                Severity.LOW,
                Confidence.LOW,
                ret_address,
                trace,
            )
        )
    return findings
