"""D6: integer sizes, indexes and stack allocations.

These rules read value ranges and narrowing on conditions, and
ship disabled: their precision is measured per optimisation level
by the corpus gate before any of them is enabled. An allocation
through ``calloc``, or a size whose provenance the engine does
not tie to a parameter (a checked ``__builtin_mul_overflow``
result), is silent. An index fires only on a range the settled
state proves: an unknown index says nothing either way.
"""

from __future__ import annotations

from blint.lib.memsafe.detectors import common
from blint.lib.memsafe.detectors.copy_rules import _frame_piece
from blint.lib.memsafe.detectors.nullfmt_rules import _dominators
from blint.lib.memsafe.frames import data_object_bound, data_object_extent
from blint.lib.memsafe.isa.model import InstructionKind, MemoryDirection
from blint.lib.memsafe.model import Confidence, Severity, TraceRole
from blint.lib.memsafe.registry import FunctionContext
from blint.lib.memsafe.replay import state_before
from blint.lib.memsafe.state import Pointer, RegionKind

_STACK_LIMIT = 1 << 20


def _is_fragment(ctx) -> bool:
    """Whether this function starts strictly inside another known function.

    The disassembler sometimes carves a mid-function branch target
    out as a ``sub_`` entry; its entry state (fresh parameters at a
    point that is really mid-flight) proves nothing, so the
    range-based rules stay silent there.
    """
    start = ctx.function.start
    for entry in ctx.metadata.get("functions") or ():
        if not isinstance(entry, dict):
            continue
        try:
            other = int(str(entry.get("address")), 16)
            size = int(entry.get("size") or 0)
        except (TypeError, ValueError):
            continue
        if other < start < other + size:
            return True
    return False


def _allocations(ctx):
    """(observation, entry, size position, size value) per allocation call."""
    out = []
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        entry = common.api_entry(ctx, observation.address)
        if entry is None or entry.returns.kind != "allocation":
            continue
        if entry.name == "calloc":
            continue
        position = None
        size = entry.returns.size
        if size is not None and size.argument is not None:
            position = size.argument
        if position is None:
            for pos, role in entry.roles.items():
                if role == "allocation_size":
                    position = pos
        if position is None:
            continue
        value = common.value_at(common.readings(ctx, observation), position)
        out.append((observation, entry, position, value))
    return out


def _dominating_blocks(ctx, address: int):
    """Blocks that dominate the block holding ``address`` (itself included)."""
    fx = ctx.analysis.fixed_point  # type: ignore[union-attr]
    site_block = fx.block_of(address)
    if site_block is None:
        return set()
    dom = _dominators({b: list(e) for b, e in fx.successors.items()}, list(fx.blocks))
    return dom.get(site_block, set())


def _has_compare(ctx, before_address: int, *, minimum: int | None = None, maximum: int | None = None) -> bool:
    """A dominating compare of a parameter-derived value against a constant.

    Reads the compare's operands from the settled states: a value
    carried in a register the preceding move loaded with a constant
    counts, as does a slot holding a parameter value. With
    ``minimum`` the constant must reach it unsigned (a limit check);
    with ``maximum`` it must lie within it signed or unsigned (a
    sane bound). An overflow-flag branch (``jo``) counts as a check
    for the limit form.
    """
    from blint.lib.memsafe.replay import _step_replay
    from blint.lib.memsafe.transfer import _resolve_address

    analysis = ctx.analysis
    fx = analysis.fixed_point  # type: ignore[union-attr]
    dominating = _dominating_blocks(ctx, before_address)
    if not dominating:
        return False
    for block in sorted(dominating):
        if block not in fx.entry_states:
            continue
        state = fx.entry_states[block].copy()
        first, last = fx.blocks[block]
        consts: dict[str, int] = {}
        shifted_derived = False
        for index in range(first, last + 1):
            ins = fx.instructions[index]
            if ins.kind is InstructionKind.COND_BRANCH and ins.mnemonic in ("jo", "jno"):
                if minimum is not None:
                    return True
            if (
                minimum is not None
                and shifted_derived
                and ins.kind is InstructionKind.COND_BRANCH
            ):
                return True
            if ins.kind is InstructionKind.COND_BRANCH and state.flags is not None:
                # The flag facts keep the compared values' provenance
                # even when a lea between compare and branch dropped
                # it from the register cell.
                flag_derived = any(
                    hasattr(side, "from_param")
                    and (side.from_param or side.param_source is not None)
                    for side in (state.flags.left, state.flags.right)
                    if side is not None
                )
                if flag_derived:
                    for side in (state.flags.left, state.flags.right):
                        amount = side.as_constant() if hasattr(side, "as_constant") else None
                        if amount is None:
                            continue
                        if minimum is not None and amount >= minimum:
                            return True
                        if maximum is not None and (
                            0 <= amount <= maximum
                            or -maximum <= amount <= maximum
                            or -maximum <= amount - (1 << 64) <= maximum
                        ):
                            return True
            if ins.mnemonic.startswith(("shr", "lsr", "srl")) and ins.immediates:
                if int(ins.immediates[-1].value) >= 32:
                    for reg in ins.regs_read:
                        if reg.implicit:
                            continue
                        cell = state.read_register(reg.family)
                        if hasattr(cell, "from_param") and (
                            cell.from_param or cell.param_source is not None
                        ):
                            shifted_derived = True
            if ins.mnemonic.startswith(("cmp", "test", "tst", "cmn", "subs", "adds")):
                derived = False
                constants: list[int] = []
                for imm in ins.immediates:
                    constants.append(int(imm.value))
                for reg in ins.regs_read:
                    if reg.implicit:
                        continue
                    cell = state.read_register(reg.family)
                    source_cell = cell.offset if isinstance(cell, Pointer) else cell
                    if hasattr(source_cell, "from_param") and (
                        source_cell.from_param or source_cell.param_source is not None
                    ):
                        derived = True
                    amount = cell.as_constant() if hasattr(cell, "as_constant") else None
                    if amount is not None:
                        constants.append(amount)
                    if reg.family in consts:
                        constants.append(consts[reg.family])
                for mem in ins.memory:
                    if mem.direction in (MemoryDirection.READ, MemoryDirection.READ_WRITE):
                        try:
                            ptr = _resolve_address(state, mem, fx.ctx)
                            cell = state.load_through(ptr, mem.width or 8)
                        except Exception:
                            continue
                        if hasattr(cell, "from_param") and (
                            cell.from_param or cell.param_source is not None
                        ):
                            derived = True
                        amount = cell.as_constant() if hasattr(cell, "as_constant") else None
                        if amount is not None:
                            constants.append(amount)
                if derived:
                    for amount in constants:
                        if minimum is not None and amount >= minimum:
                            return True
                        if maximum is not None and (
                            0 <= amount <= maximum
                            or -maximum <= amount <= maximum
                            or -maximum <= amount - (1 << 64) <= maximum
                        ):
                            return True
            written = [reg.family for reg in ins.regs_written if not reg.implicit]
            if ins.immediates and ins.mnemonic.startswith(("mov", "movabs")):
                for family in written:
                    consts[family] = int(ins.immediates[-1].value)
            else:
                for family in written:
                    consts.pop(family, None)
            _step_replay(state, ins, fx, block, fx.call_names)
    return False


def _has_limit_check(ctx, before_address: int, *, minimum: int) -> bool:
    return _has_compare(ctx, before_address, minimum=minimum)


_ARITH_PREFIXES = (
    "imul",
    "mul",
    "add",
    "sub",
    "shl",
    "shr",
    "sar",
    "lsl",
    "lsr",
    "asr",
    "madd",
    "msub",
)


def _chain_has_arith(ctx, observation, position) -> bool:
    """Whether the size argument's definition multiplies, shifts or adds on every path."""
    from blint.lib.memsafe.detectors.copy_rules import _backward_chain

    family = common.argument_family(ctx, observation, position)
    if family is None:
        return False

    def arithmetic(ins) -> bool:
        if ins.mnemonic.startswith(_ARITH_PREFIXES):
            return True
        return ins.mnemonic == "lea" and any(mem.index is not None for mem in ins.memory)

    chain = _backward_chain(ctx, observation.address, family, find_arith=arithmetic)
    return chain[0] == "arith"


def _copy_dests(ctx, site):
    """Copy calls in this function whose destination is the allocation at ``site``."""
    out = []
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        entry = common.api_entry(ctx, observation.address)
        if entry is None:
            summary = common.call_summary(ctx, observation)
            writes = summary.writes if summary is not None else {}
        else:
            writes = {spec.position: spec for spec in entry.writes}
            writes = {
                pos: spec.length for pos, spec in writes.items()
            }
        read = common.readings(ctx, observation)
        for position, length in writes.items():
            dest = common.pointer_at(read, observation, position)
            if dest is not None and dest.region.kind is RegionKind.HEAP and dest.region.key == site:
                out.append((observation, position, length))
    return out


def detect_int_001(ctx: FunctionContext):
    """INT-001: a parameter-sized allocation that wraps, reaching a copy."""
    if _is_fragment(ctx):
        return []
    findings = []
    for observation, _entry, position, value in _allocations(ctx):
        if value is None or value.is_constant or not value.from_param:
            continue
        width = value.width
        unsigned = value.unsigned_reading()
        overflow_possible = value.is_unknown or (
            unsigned is not None and unsigned[1] >= (1 << width) - 1
        )
        if not overflow_possible:
            continue
        if not _chain_has_arith(ctx, observation, position):
            continue
        copies = _copy_dests(ctx, observation.address)
        if not copies:
            continue
        minimum = (1 << max(width - 4, 0)) - 1
        if _has_limit_check(ctx, observation.address, minimum=minimum):
            continue
        copy_obs = copies[0][0]
        origin = common.last_writer(
            ctx, observation.address, common.argument_family(ctx, observation, position)
        )
        trace = common.make_trace(
            ctx,
            observation.address,
            origin=origin,
            length=origin,
            events=((copy_obs.address, TraceRole.SINK),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-INT-001",
                190,
                "An allocation size computed from a parameter can overflow",
                Severity.MEDIUM,
                Confidence.MEDIUM,
                observation.address,
                trace,
            )
        )
    return findings


def _size_positions(ctx, observation):
    """Yield (position, value) for allocation sizes and copy lengths."""
    entry = common.api_entry(ctx, observation.address)
    read = common.readings(ctx, observation)
    positions = []
    if entry is not None:
        if entry.returns.size is not None and entry.returns.size.argument is not None:
            positions.append(entry.returns.size.argument)
        for spec in entry.writes:
            if spec.length.argument is not None:
                positions.append(spec.length.argument)
    seen = set()
    for position in positions:
        if position in seen:
            continue
        seen.add(position)
        yield position, common.value_at(read, position)


def detect_int_002(ctx: FunctionContext):
    """INT-002: a signed length that passes a one-sided check to a size."""
    if _is_fragment(ctx):
        return []
    findings = []
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        for position, value in _size_positions(ctx, observation):
            if value is None or not value.from_param:
                continue
            reading = value.signed_reading()
            if reading is None:
                continue
            low, high, _stride = reading
            if low >= 0 or high < 0:
                continue
            # A one-sided check narrows the top: a full 32-bit
            # signed span is an unchecked parameter, not a
            # checked one (the value may have been widened to the
            # pointer width since).
            if high - low >= (1 << 32) - 1:
                continue
            origin = common.last_writer(
                ctx, observation.address, common.argument_family(ctx, observation, position)
            )
            trace = common.make_trace(
                ctx, observation.address, origin=origin, length=origin
            )
            findings.append(
                common.make_finding(
                    ctx,
                    "BLINT-MS-INT-002",
                    195,
                    "A signed length checked only from above reaches a size argument",
                    Severity.MEDIUM,
                    Confidence.MEDIUM,
                    observation.address,
                    trace,
                )
            )
            break
    return findings


def detect_int_003(ctx: FunctionContext):
    """INT-003: a truncated allocation size used at full width for the copy."""
    if _is_fragment(ctx):
        return []
    findings = []
    for observation, _entry, position, value in _allocations(ctx):
        if value is None or value.param_source is None:
            continue
        source = value.param_source
        unsigned = value.unsigned_reading()
        if unsigned is None:
            continue
        _low, high, _stride = unsigned
        if high >= (1 << value.width) - 1:
            continue
        for copy_obs, _dest_pos, length in _copy_dests(ctx, observation.address):
            if isinstance(length, int):
                continue
            length_pos = length.argument if hasattr(length, "argument") else None
            if length_pos is None:
                continue
            copy_value = common.value_at(common.readings(ctx, copy_obs), length_pos)
            if (
                copy_value is not None
                and copy_value.param_source == source
                and copy_value.is_unknown
            ):
                origin = common.last_writer(
                    ctx, copy_obs.address, common.argument_family(ctx, copy_obs, length_pos)
                )
                trace = common.make_trace(
                    ctx,
                    copy_obs.address,
                    origin=observation.address,
                    length=origin,
                    events=((observation.address, TraceRole.ALLOC),),
                )
                findings.append(
                    common.make_finding(
                        ctx,
                        "BLINT-MS-INT-003",
                        197,
                        "An allocation size truncated from a length the copy uses whole",
                        Severity.MEDIUM,
                        Confidence.MEDIUM,
                        copy_obs.address,
                        trace,
                    )
                )
                break
    return findings


def _access_range(ptr):
    """(low, high) byte range of a pointer offset, signed reading preferred."""
    signed = ptr.offset.signed_reading()
    if signed is not None:
        return signed[0], signed[1]
    unsigned = ptr.offset.unsigned_reading()
    if unsigned is not None:
        return unsigned[0], unsigned[1]
    return None


def _walk_accesses(ctx):
    """Yield (instruction, block, pointer, width, write) per memory access."""
    from blint.lib.memsafe.replay import _step_replay
    from blint.lib.memsafe.transfer import _resolve_address

    analysis = ctx.analysis
    if analysis is None or analysis.fixed_point is None:
        return
    fx = analysis.fixed_point
    for block in sorted(fx.entry_states):
        state = fx.entry_states[block].copy()
        first, last = fx.blocks[block]
        for index in range(first, last + 1):
            ins = fx.instructions[index]
            for mem in ins.memory:
                if mem.direction not in (
                    MemoryDirection.READ,
                    MemoryDirection.WRITE,
                    MemoryDirection.READ_WRITE,
                ):
                    continue
                if mem.base is not None and mem.base.implicit:
                    continue
                if mem.width is None:
                    continue
                try:
                    ptr = _resolve_address(state, mem, fx.ctx)
                except Exception:
                    continue
                yield ins, block, ptr, int(mem.width), mem.direction is not MemoryDirection.READ
            _step_replay(state, ins, fx, block, fx.call_names)


def _object_span(ctx, ptr, low):
    """(object_start, total_bytes, verified) for an access range starting at ``low``."""
    if ptr.region.kind is RegionKind.FRAME:
        offset = low
        verified = ctx.frame.verified_object_containing(offset) if ctx.frame else None
        piece = _frame_piece(ctx, offset)
        if piece is None:
            return None
        if verified is not None and verified.extent is not None:
            return verified.start, verified.extent, True
        from blint.lib.memsafe import domain
        from blint.lib.memsafe.state import Region

        bits = ctx.analysis.fixed_point.ctx.ptr_width  # type: ignore[union-attr]
        probe = Pointer(
            Region(RegionKind.FRAME),
            domain.constant(piece.start & ((1 << bits) - 1), bits),
        )
        bound, _src = common.dest_bound(ctx, probe)
        if bound is None:
            return None
        return piece.start, bound, False
    if ptr.region.kind is RegionKind.DATA and isinstance(ptr.region.key, int):
        # Offset space starts at the address the pointer was formed
        # from, which is the region key: ranges compare against 0.
        if ctx.parsed_obj is None:
            return None
        extent, source = data_object_extent(ctx.parsed_obj, ptr.region.key)
        if extent is not None:
            return 0, extent, source == "symbol"
        bound, bound_source = data_object_bound(ctx.parsed_obj, ptr.region.key)
        if bound is None:
            return None
        return 0, bound, bound_source == "symbol"
    return None


def detect_idx_001(ctx: FunctionContext):
    """IDX-001: an access whose proven index range leaves its object."""
    if _is_fragment(ctx):
        return []
    findings = []
    seen = set()
    for ins, _block, ptr, width, is_write in _walk_accesses(ctx):
        if ptr.region.kind not in (RegionKind.FRAME, RegionKind.DATA):
            continue
        span = _access_range(ptr)
        if span is None:
            continue
        low, high = span
        obj = _object_span(ctx, ptr, low)
        if obj is None:
            continue
        start, total, verified = obj
        if not is_write and ptr.region.kind is RegionKind.DATA and not verified:
            # A section-end bound is not an object's extent: a jump
            # table read at a computed offset proves nothing.
            continue
        if low >= start and high + width <= start + total:
            continue
        if ins.address in seen:
            continue
        seen.add(ins.address)
        if low < start:
            cwe, title = 129, "An index can step before a fixed object"
        elif is_write:
            cwe, title = 787, "An index range writes past a fixed object"
        else:
            cwe, title = 125, "An index range reads past a fixed object"
        trace = common.make_trace(
            ctx,
            ins.address,
            origin=ins.address,
            extent=ins.address,
            length=ins.address,
            events=((ins.address, TraceRole.INDEX),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-IDX-001",
                cwe,
                title,
                Severity.MEDIUM,
                Confidence.MEDIUM,
                ins.address,
                trace,
            )
        )
    return findings


def detect_idx_002(ctx: FunctionContext):
    """IDX-002: a loop index whose range reaches exactly one past a verified object."""
    if _is_fragment(ctx):
        return []
    findings = []
    seen = set()
    analysis = ctx.analysis
    if analysis is None or analysis.fixed_point is None:
        return findings
    fx = analysis.fixed_point
    from blint.lib.memsafe.summaries import _strongly_connected

    graph = {
        block: {dst for dst, _kind in edges} for block, edges in fx.successors.items()
    }
    cyclic: set[int] = set()
    for component in _strongly_connected(graph, set(range(len(fx.blocks)))):
        if len(component) > 1 or component and component[0] in graph.get(component[0], set()):
            cyclic.update(component)
    for ins, block, ptr, width, _is_write in _walk_accesses(ctx):
        if ins.address in seen or block not in cyclic:
            continue
        if ptr.region.kind not in (RegionKind.FRAME, RegionKind.DATA):
            continue
        span = _access_range(ptr)
        if span is None:
            continue
        low, high = span
        obj = _object_span(ctx, ptr, low)
        if obj is None:
            continue
        start, total, verified = obj
        if not verified or low < start or high != start + total:
            continue
        seen.add(ins.address)
        trace = common.make_trace(
            ctx,
            ins.address,
            origin=ins.address,
            extent=ins.address,
            length=ins.address,
            events=((ins.address, TraceRole.INDEX),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-IDX-002",
                193,
                "A loop index can reach one past the end of its object",
                Severity.LOW,
                Confidence.LOW,
                ins.address,
                trace,
            )
        )
    return findings


def _has_bound_check(ctx, site_address: int) -> bool:
    """A dominating compare of a parameter-derived value against a sane bound."""
    return _has_compare(ctx, site_address, maximum=_STACK_LIMIT)


def detect_stack_001(ctx: FunctionContext):
    """STACK-001: alloca or VLA sized by a parameter or input with no bound."""
    if _is_fragment(ctx):
        return []
    findings = []
    frame = ctx.frame
    analysis = ctx.analysis
    if frame is None or analysis is None or analysis.fixed_point is None:
        return findings
    fx = analysis.fixed_point
    for site in frame.alloca_sites:
        read_at = site.size_address if site.size_address is not None else site.address
        state = state_before(fx, read_at)
        value = None
        if state is not None and site.size_register is not None:
            cell = state.read_register(site.size_register)
            value = cell if hasattr(cell, "is_unknown") else None
        if value is None:
            extent = getattr(site, "extent", None)
            value = extent if hasattr(extent, "is_unknown") else None
        if value is None or not value.is_unknown:
            continue
        if not (value.from_param or value.from_input or value.param_source is not None):
            continue
        if _has_bound_check(ctx, site.address):
            continue
        trace = common.make_trace(
            ctx,
            site.address,
            origin=read_at,
            length=read_at,
            events=((read_at, TraceRole.INPUT),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-STACK-001",
                789,
                "A stack allocation is sized by a parameter with no upper bound",
                Severity.MEDIUM,
                Confidence.MEDIUM,
                site.address,
                trace,
            )
        )
    return findings
