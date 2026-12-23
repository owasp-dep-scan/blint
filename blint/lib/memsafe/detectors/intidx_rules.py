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

from bisect import bisect_left, bisect_right
from itertools import accumulate

from blint.lib.memsafe.detectors import common
from blint.lib.memsafe.detectors.copy_rules import _backward_chain, _frame_piece, _plain_entry
from blint.lib.memsafe.detectors.nullfmt_rules import _dominators
from blint.lib.memsafe.detectors.return_rules import _derived_from_call, _is_frame_base
from blint.lib.memsafe.detectors.return_rules import _walk_accesses as _rr_walk
from blint.lib.memsafe.detectors.string_rules import _object_id
from blint.lib.memsafe.domain import Value
from blint.lib.memsafe.frames import data_object_bound, data_object_extent
from blint.lib.memsafe.isa.model import InstructionKind, MemoryDirection
from blint.lib.memsafe.model import Confidence, Severity, TraceRole
from blint.lib.memsafe.registry import FunctionContext
from blint.lib.memsafe.replay import state_before
from blint.lib.memsafe.state import Pointer, RegionKind
from blint.lib.memsafe.transfer import _resolve_address

_STACK_LIMIT = 1 << 20


def _metadata_address(value) -> int | None:
    """An address from metadata, which stores ints or hexadecimal strings."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip():
        try:
            return int(value.strip(), 16)
        except ValueError:
            return None
    return None


def _exported_function_starts(metadata) -> set[int]:
    """Function starts the binary exports, the strongest real-definition evidence."""
    starts: set[int] = set()
    for bucket in ("functions", "exports", "symtab_symbols", "dynamic_symbols"):
        for entry in metadata.get(bucket) or ():
            if not isinstance(entry, dict):
                continue
            address = _metadata_address(
                entry.get("address") or entry.get("rva_start") or entry.get("value")
            )
            if address is None:
                continue
            flags = str(entry.get("flags") or "")
            if entry.get("is_exported") or "EXPORTED" in flags.upper():
                starts.add(address)
    return starts


class _FunctionRanges:
    """The binary's sized functions and exported starts, ordered for lookup."""

    def __init__(self, metadata) -> None:
        self.exported = _exported_function_starts(metadata)
        self.exported_order = sorted(self.exported)
        ranges = []
        for entry in metadata.get("functions") or ():
            if not isinstance(entry, dict):
                continue
            start = _metadata_address(entry.get("address"))
            size = entry.get("size")
            if start is None or not isinstance(size, int) or size <= 0:
                continue
            ranges.append((start, start + size))
        self.ranges = sorted(ranges)
        self.starts = [start for start, _end in self.ranges]
        # The furthest end among the ranges up to each one: a search
        # downwards stops where none left can reach the address.
        self.reach = list(accumulate((end for _start, end in self.ranges), max))

    def containing(self, address: int):
        """Every range that starts below ``address`` and ends past it."""
        position = bisect_left(self.starts, address) - 1
        while position >= 0 and self.reach[position] > address:
            if self.ranges[position][1] > address:
                yield self.ranges[position]
            position -= 1

    def exports_inside(self, start: int, end: int, besides: int) -> bool:
        """Whether an exported function other than ``besides`` starts strictly inside a range."""
        first = bisect_right(self.exported_order, start)
        count = bisect_left(self.exported_order, end) - first
        if start < besides < end and besides in self.exported:
            count -= 1
        return count > 0


def _function_ranges(ctx) -> _FunctionRanges:
    """The binary's function ranges, built once and kept on the shared summary provider.

    Reading them from the metadata for every function a rule looks at
    made the rules quadratic in the number of functions.
    """
    provider = getattr(ctx, "summary_provider", None)
    cached = getattr(provider, "_function_ranges", None)
    if cached is None:
        cached = _FunctionRanges(ctx.metadata)
        try:
            object.__setattr__(provider, "_function_ranges", cached)
        except Exception:
            pass
    return cached


def _is_fragment(ctx) -> bool:
    """Whether this function starts strictly inside another known function.

    The disassembler sometimes carves a mid-function branch target
    out as a ``sub_`` entry; its entry state (fresh parameters at a
    point that is really mid-flight) proves nothing, so the
    range-based rules stay silent there. An overlapping range that
    itself spans several exported functions is a size derived from a
    gap (Mach-O compact unwind omits leaf functions), not a containing
    function, so it does not make the nested exported function a
    fragment. A named local symbol inside a coherent containing
    function stays a fragment.
    """
    start = ctx.function.start
    functions = _function_ranges(ctx)
    for other, end in functions.containing(start):
        # A coherent function range contains its own export at most and
        # no other exported function start inside it. An unwind-gap
        # size that swallows a whole run of exported functions is not a
        # containing function.
        if functions.exports_inside(other, end, start) or (
            start in functions.exported and other not in functions.exported
        ):
            continue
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
                    and (side.from_param or side.from_input or side.param_source is not None)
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
                            cell.from_param or cell.from_input or cell.param_source is not None
                        ):
                            shifted_derived = True
            if ins.mnemonic.startswith(("cmp", "test", "tst", "cmn", "subs", "adds")):
                derived = False
                constants: list[int] = []
                for imm in ins.immediates:
                    amount = int(imm.value)
                    shift = ins.extras.operand_shift
                    if shift is not None and len(ins.immediates) == 1:
                        amount <<= int(shift[1])
                    constants.append(amount)
                for reg in ins.regs_read:
                    if reg.implicit:
                        continue
                    cell = state.read_register(reg.family)
                    source_cell = cell.offset if isinstance(cell, Pointer) else cell
                    if hasattr(source_cell, "from_param") and (
                        source_cell.from_param or source_cell.from_input or source_cell.param_source is not None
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
                            cell.from_param or cell.from_input or cell.param_source is not None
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


# A bound at or past the 32-bit signed extremes is what widening a
# sign-extended loop counter leaves (``movslq`` of a slot whose
# widening wrapped to the whole ``int`` range), not a proven index: no
# compare put it there. An index that comes from a parameter or an
# input does reach those extremes (an unchecked ``int`` argument), so
# its bounds stand.
_WIDENED_LOW = -(1 << 31)
_WIDENED_HIGH = (1 << 31) - 1


def _caller_controlled(ptr) -> bool:
    offset = ptr.offset
    return bool(
        getattr(offset, "from_param", False)
        or getattr(offset, "from_input", False)
        or getattr(offset, "param_source", None) is not None
    )


def _low_proven_negative(ptr, low: int, start: int = 0) -> bool:
    """Whether a lower bound below ``start`` is a proven step before the object."""
    if low >= start:
        return False
    return _caller_controlled(ptr) or low - start > _WIDENED_LOW


def _high_proven_past(ptr, high: int, width: int, end: int, start: int = 0) -> bool:
    """Whether an upper bound reaching past ``end`` is proven, not a widening extreme."""
    if high + width <= end:
        return False
    return _caller_controlled(ptr) or high - start < _WIDENED_HIGH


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


def _computed_frame_pointer(ins, ctx) -> bool:
    """Whether the instruction's access goes through a computed address.

    A direct ``[rsp + N]``/``[rbp - N]`` access names a stack slot the
    compiler laid out; an access through another register addresses
    whatever address the code computed in it.
    """
    sp = ctx.analysis.fixed_point.ctx.convention.stack_pointer if ctx.analysis and ctx.analysis.fixed_point else ""
    fp = ctx.frame.fp[0] if ctx.frame and ctx.frame.fp else None
    for mem in ins.memory:
        if mem.base is not None and not mem.base.implicit and mem.base.family not in (sp, fp):
            return True
        if mem.index is not None or mem.offset_register is not None:
            return True
    return False


def _object_span(ctx, ptr, low, *, computed: bool = False, width: int | None = None):
    """(object_start, total_bytes, verified) for an access range starting at ``low``."""
    if ptr.region.kind is RegionKind.FRAME:
        offset = low
        verified = ctx.frame.verified_object_containing(offset) if ctx.frame else None
        if (
            verified is None
            and computed
            and ctx.frame is not None
            and ctx.frame.dwarf_locals
            and offset < 0
            and width is not None
            and width <= ctx.frame.pointer_bytes
        ):
            # A scalar-width computed pointer into the local area that
            # lies outside every listed local: the nearest verified local
            # below it is the object the address stepped past (an
            # unsafe.Add or a pointer arithmetic offset folded into a
            # lea). A wide vector store is the compiler initialising an
            # unnamed stack temporary, not a scalar out-of-bounds access.
            below = [
                obj
                for obj in ctx.frame.objects
                if obj.extent is not None
                and obj.name is not None
                and obj.start + obj.extent <= offset
            ]
            if below:
                near = max(below, key=lambda obj: (obj.start + obj.extent, obj.start))
                return near.start, near.extent, True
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
        obj = _object_span(
            ctx, ptr, low, computed=_computed_frame_pointer(ins, ctx), width=width
        )
        if obj is None:
            continue
        start, total, verified = obj
        if not is_write and ptr.region.kind is RegionKind.DATA and not verified:
            # A section-end bound is not an object's extent: a jump
            # table read at a computed offset proves nothing.
            continue
        before = _low_proven_negative(ptr, low, start)
        past = _high_proven_past(ptr, high, width, start + total, start)
        if not before and not past:
            continue
        if ins.address in seen:
            continue
        seen.add(ins.address)
        if before:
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


# -- D12: heap bounds and values from input -------------------------------------------


def detect_idx_003(ctx: FunctionContext):
    """IDX-003: an access at or past a heap allocation's constant size."""
    if _is_fragment(ctx):
        return []
    findings = []
    sizes = common.alloc_sizes(ctx)
    seen: set[int] = set()
    for ins, _block, ptr, width, is_write in _walk_accesses(ctx):
        if ptr.region.kind is not RegionKind.HEAP or not isinstance(ptr.region.key, int):
            continue
        size = sizes.get(ptr.region.key)
        if size is None:
            continue
        span = _access_range(ptr)
        if span is None:
            continue
        low, high = span
        before = _low_proven_negative(ptr, low)
        past = _high_proven_past(ptr, high, width, size)
        if not before and not past:
            continue
        if ins.address in seen:
            continue
        seen.add(ins.address)
        if before:
            cwe, title = 122, "An index can step before a heap allocation"
        elif is_write:
            cwe, title = 787, "An index range writes past a heap allocation"
        else:
            cwe, title = 125, "An index range reads past a heap allocation"
        trace = common.make_trace(
            ctx,
            ins.address,
            origin=ptr.region.key,
            extent=ptr.region.key,
            length=ins.address,
            events=((ins.address, TraceRole.INDEX),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-IDX-003",
                cwe,
                title,
                Severity.HIGH,
                Confidence.HIGH,
                ins.address,
                trace,
            )
        )
    return findings


def _mask_bound(ctx, ins, family: str) -> int | None:
    """The mask a plain integer AND leaves in ``family``, if any."""
    writer = common.last_writer(ctx, ins.address, family)
    if writer is None:
        return None
    wins = common.instruction_at(ctx, writer)
    if wins is None:
        return None
    if wins.mnemonic.startswith(("mov", "movsxd", "movzx")) and not wins.memory:
        sources = [
            reg.family
            for reg in wins.regs_read
            if not reg.implicit and reg.family != family
        ]
        if len(sources) == 1:
            return _mask_bound(ctx, wins, sources[0])
        if not sources:
            # A self-move (``mov eax, eax``) the model lists with no
            # reads: the definition is further back.
            return _mask_bound(ctx, wins, family)
    if not wins.mnemonic.startswith(("and", "andi")):
        return None
    if not any(reg.family == family and not reg.implicit for reg in wins.regs_written):
        return None
    for imm in wins.immediates:
        value = int(imm.value)
        # Immediates arrive as signed or unsigned patterns depending
        # on the decoder; a mask is small and non-negative either way.
        if value < 0:
            value += 1 << 64
        return value
    return None


def _definition_slot(ctx: FunctionContext, address: int, family: str, depth: int = 4) -> int | None:
    """The frame slot a register's last load read, or None.

    Plain register moves are followed (``mov ecx, eax`` after
    ``mov eax, [slot]``), as are self-moves the model lists with no
    reads.
    """
    if depth < 0:
        return None
    fx = ctx.analysis.fixed_point
    if fx is None:
        return None
    writer = common.last_writer(ctx, address, family)
    if writer is None:
        return None
    wins = common.instruction_at(ctx, writer)
    if wins is None:
        return None
    state = state_before(fx, writer)
    if state is None:
        return None
    for mem in wins.memory:
        if mem.direction not in (MemoryDirection.READ, MemoryDirection.READ_WRITE):
            continue
        try:
            ptr = _resolve_address(state, mem, fx.ctx)
        except Exception:
            continue
        if ptr.region.kind is RegionKind.FRAME:
            off = ptr.offset.signed_constant()
            if off is not None:
                return off
    if not wins.memory and wins.mnemonic.startswith(("mov", "movzx")):
        sources = [
            reg.family
            for reg in wins.regs_read
            if not reg.implicit and reg.family != family
        ]
        if len(sources) == 1:
            return _definition_slot(ctx, writer, sources[0], depth - 1)
        if not sources:
            return _definition_slot(ctx, writer, family, depth - 1)
    return None


def _value_root(ctx: FunctionContext, address: int, family: str, depth: int = 6):
    """The definition a register reading ultimately comes from.

    Moves are followed: the root is the instruction that last
    defined the value, or ``("entry", family)`` when the chain runs
    back to a function-entry register unchanged.
    """
    if depth < 0:
        return ("unknown", None)
    writer = common.last_writer(ctx, address, family)
    if writer is None:
        return ("entry", family)
    wins = common.instruction_at(ctx, writer)
    if wins is not None and not wins.memory and wins.mnemonic.startswith(("mov", "movzx")):
        sources = [
            reg.family
            for reg in wins.regs_read
            if not reg.implicit and reg.family != family
        ]
        if len(sources) == 1:
            return _value_root(ctx, writer, sources[0], depth - 1)
        if not sources:
            return _value_root(ctx, writer, family, depth - 1)
    return ("ins", writer)


def _same_value(
    ctx: FunctionContext, address1: int, family1: str, address2: int, family2: str
) -> bool:
    """Whether two register readings are the same computed value."""
    if family1 == family2:
        writer1 = common.last_writer(ctx, address1, family1)
        writer2 = common.last_writer(ctx, address2, family2)
        if writer1 is not None and writer1 == writer2:
            return True
    root1 = _value_root(ctx, address1, family1)
    root2 = _value_root(ctx, address2, family2)
    if root1 == root2 and root1[0] in ("ins", "entry"):
        return True
    slot1 = _definition_slot(ctx, address1, family1)
    slot2 = _definition_slot(ctx, address2, family2)
    return slot1 is not None and slot1 == slot2


def _is_unsigned_remainder(
    ctx: FunctionContext, address: int, family: str, depth: int = 6
) -> bool:
    """Whether a register holds an unsigned remainder or quotient.

    Three compiler shapes are recognised: an unsigned divide whose
    remainder register reaches the value through moves (x86 ``div``),
    the AArch64 ``udiv``/``mul``/``subs`` reconstruction, and the
    x86 magic-multiply ``imul``/``shr``/``lea``/``sub`` sequence. In
    each case the dividend is the value the subtraction starts from.
    """
    if depth < 0:
        return False
    writer = common.last_writer(ctx, address, family)
    wins = common.instruction_at(ctx, writer) if writer is not None else None
    if wins is None:
        return False
    mnemonic = wins.mnemonic
    # An unsigned divide: the remainder register (x86 rdx), or an
    # AArch64 udiv quotient feeding the value directly.
    if mnemonic.startswith("div") and not mnemonic.startswith("idiv"):
        if family == "rdx":
            return True
    if mnemonic == "udiv":
        return True
    if not wins.memory and mnemonic.startswith(("mov", "movzx")):
        sources = [
            reg.family
            for reg in wins.regs_read
            if not reg.implicit and reg.family != family
        ]
        if len(sources) == 1:
            return _is_unsigned_remainder(ctx, writer, sources[0], depth - 1)
        if not sources:
            return _is_unsigned_remainder(ctx, writer, family, depth - 1)
        return False
    if wins.memory or not mnemonic.startswith(("sub", "subs")):
        return False
    reads = [reg.family for reg in wins.regs_read if not reg.implicit]
    if len(reads) != 2:
        return False
    dividend, subtrahend = reads
    # AArch64: subs r, a, q*k where q is udiv(a, k).
    mul_writer = common.last_writer(ctx, wins.address, subtrahend)
    mul_ins = common.instruction_at(ctx, mul_writer) if mul_writer is not None else None
    if mul_ins is not None and mul_ins.mnemonic in ("mul", "imul", "umull", "smull") and not mul_ins.memory:
        for reg in mul_ins.regs_read:
            if reg.implicit:
                continue
            quot_writer = common.last_writer(ctx, mul_ins.address, reg.family)
            quot_ins = (
                common.instruction_at(ctx, quot_writer)
                if quot_writer is not None
                else None
            )
            if quot_ins is None or quot_ins.mnemonic != "udiv":
                continue
            div_reads = [
                r.family for r in quot_ins.regs_read if not r.implicit
            ]
            if div_reads and _same_value(
                ctx, wins.address, dividend, quot_ins.address, div_reads[0]
            ):
                return True
    # x86 magic division: sub a, b where b descends from
    # shr(imul(magic, a)) through lea/add within a few definitions.
    frontier = {(wins.address, subtrahend)}
    seen_nodes: set[tuple[int, str]] = set()
    for _ in range(depth):
        following = set()
        for node_address, node_family in frontier:
            if (node_address, node_family) in seen_nodes:
                continue
            seen_nodes.add((node_address, node_family))
            node_writer = common.last_writer(ctx, node_address, node_family)
            node_ins = (
                common.instruction_at(ctx, node_writer)
                if node_writer is not None
                else None
            )
            if node_ins is None:
                continue
            if node_ins.mnemonic in ("imul", "mul", "umull", "smull") and not node_ins.memory:
                for reg in node_ins.regs_read:
                    if reg.implicit:
                        continue
                    if _magic_constant(ctx, node_ins.address, reg.family):
                        others = [
                            r.family
                            for r in node_ins.regs_read
                            if not r.implicit and r.family != reg.family
                        ]
                        if others and _same_value(
                            ctx, wins.address, dividend, node_ins.address, others[0]
                        ):
                            return True
                continue
            if node_ins.mnemonic.startswith(("lea", "add", "shr", "lsr", "shl", "lsl")):
                for reg in node_ins.regs_read:
                    if not reg.implicit:
                        following.add((node_writer, reg.family))
        frontier = following
        if not frontier:
            break
    return False


def _magic_constant(ctx: FunctionContext, address: int, family: str) -> bool:
    """Whether a register holds a large odd constant the compiler loaded.

    A wide magic constant may arrive as a ``mov`` plus ``movk``
    pieces (AArch64); the pieces are assembled before judging.
    """
    value = 0
    seen_any = False
    current_address, current_family = address, family
    for _ in range(5):
        writer = common.last_writer(ctx, current_address, current_family)
        wins = common.instruction_at(ctx, writer) if writer is not None else None
        if wins is None or wins.memory:
            return False
        if not wins.mnemonic.startswith(("mov", "movk", "movz")):
            break
        for imm in wins.immediates:
            piece = int(imm.value)
            if piece < 0:
                piece += 1 << 64
            shift = wins.extras.operand_shift
            amount = int(shift[1]) if shift is not None and len(wins.immediates) == 1 else 0
            if wins.mnemonic.startswith("movk") or (amount and wins.mnemonic.startswith("mov")):
                value |= piece << amount
            else:
                value |= piece
            seen_any = True
        if wins.mnemonic.startswith("movk") or wins.mnemonic.startswith("movz"):
            current_address = writer
            continue
        break
    return seen_any and value >= 1 << 31 and value % 2 == 1


def _has_unsigned_compare(ctx: FunctionContext, family: str, before_address: int) -> bool:
    """A dominating unsigned branch comparing a value in ``family``.

    The compared register and the index register need not be the
    same register: both may reload the same slot (the compare loads
    w8, the access loads x10), so a chain slot match counts too.
    """
    from blint.lib.memsafe.driver import _condition_of_branch

    fx = ctx.analysis.fixed_point if ctx.analysis is not None else None
    if fx is None:
        return False
    block = fx.block_of(before_address)
    if block is None:
        return False

    target_slot = _definition_slot(ctx, before_address, family)
    dom = _dominating_blocks(ctx, before_address)
    for other in sorted(dom - {block}):
        if other not in fx.entry_states:
            continue
        _first, last = fx.blocks[other]
        ins = fx.instructions[last]
        if ins.kind is not InstructionKind.COND_BRANCH:
            continue
        condition = _condition_of_branch(ins, fx.ctx)
        if condition is None or condition[1]:
            continue
        state = state_before(fx, ins.address)
        if state is None:
            continue
        if state.flags is None or (state.flags.left_loc is None and state.flags.right_loc is None):
            # A flag-setting subs/adds/cmp whose facts the engine
            # did not keep: its own register operands are compared.
            first = fx.blocks[other][0]
            branch_index = fx.index_of[ins.address]
            for back in range(branch_index - 1, first - 1, -1):
                wins = fx.instructions[back]
                if wins.mnemonic.startswith(("cmp", "cmn", "subs", "adds", "tst")):
                    for reg in wins.regs_read:
                        if reg.implicit:
                            continue
                        if reg.family == family:
                            return True
                        if target_slot is not None and _definition_slot(ctx, wins.address, reg.family) == target_slot:
                            return True
                    break
                if wins.kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL):
                    break
            continue
        for loc in (state.flags.left_loc, state.flags.right_loc):
            if loc is None:
                continue
            if loc.kind == "frame":
                if target_slot is not None and loc.offset == target_slot:
                    return True
                continue
            if loc.family == family:
                return True
            if _same_value(ctx, before_address, family, ins.address, loc.family):
                return True
            if target_slot is not None and _definition_slot(ctx, ins.address, loc.family) == target_slot:
                return True
    return False


def detect_idx_004(ctx: FunctionContext):
    """IDX-004: a signed index from input checked only from above."""
    if _is_fragment(ctx):
        return []

    findings = []
    seen: set[int] = set()
    for ins, mem, ptr, _state, _block in _rr_walk(ctx):
        if ptr is None or ptr.region.kind not in (
            RegionKind.FRAME,
            RegionKind.DATA,
            RegionKind.HEAP,
        ):
            continue
        # The offset may sit in the base register when the decoder
        # names the object pointer as the index (``(%r15,%r14)`` for
        # ``tmp[n]``); an integer-valued base is an offset too.
        guard_families = [
            reg.family
            for reg in (mem.index, mem.offset_register)
            if reg is not None and not reg.implicit
        ]
        if mem.base is not None and not mem.base.implicit:
            base_cell = _state.registers.get(mem.base.family)
            if isinstance(base_cell, Value) and not isinstance(base_cell, Pointer):
                guard_families.append(mem.base.family)
        offset = ptr.offset
        signed = offset.signed_reading()
        negative_possible = (signed is not None and signed[0] < 0) or offset.is_unknown
        if not negative_possible:
            continue
        from_input = offset.from_input or offset.from_param
        if not from_input:
            for reg in (mem.index, mem.offset_register):
                if (
                    reg is not None
                    and not reg.implicit
                    and _derived_from_call(ctx, ins.address, reg.family) is not None
                ):
                    from_input = True
                    break
        if not from_input:
            continue
        # An unsigned dominating compare bounds the index below by
        # zero on this path, whatever the source signedness was.
        if any(
            _has_unsigned_compare(ctx, family, ins.address)
            for family in guard_families
        ):
            continue
        # An unsigned remainder cannot step below zero either.
        if any(
            _is_unsigned_remainder(ctx, ins.address, family)
            for family in guard_families
        ):
            continue
        # A masked index cannot step below zero.
        masked = False
        for family in guard_families:
            mask = _mask_bound(ctx, ins, family)
            if mask is not None:
                span = _access_range(ptr)
                if span is not None:
                    obj = _object_span(ctx, ptr, span[0])
                elif ptr.region.kind is RegionKind.DATA:
                    obj = _object_span(ctx, ptr, 0)
                else:
                    obj = None
                if obj is not None and mask < obj[1]:
                    masked = True
        if masked:
            continue
        if ins.address in seen:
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
                "BLINT-MS-IDX-004",
                129,
                "A signed index from input can step before its object",
                Severity.MEDIUM,
                Confidence.MEDIUM,
                ins.address,
                trace,
            )
        )
    return findings


def detect_int_004(ctx: FunctionContext):
    """INT-004: a heap allocation size from input with no upper bound."""
    if _is_fragment(ctx):
        return []
    from blint.lib.memsafe.detectors.heap_rules import HEAP_FAMILIES

    findings = []
    for observation, entry, position, value in _allocations(ctx):
        if entry.returns.family not in HEAP_FAMILIES:
            continue
        if value is None or value.is_constant or not value.from_input:
            continue
        # A pristine parameter (or arithmetic on one alone) is
        # INT-001's ground; INT-004 is for sizes built from input
        # bytes, which carry no single parameter source.
        if value.param_source is not None:
            continue
        # An upper-bound compare only: a check of the form
        # ``n < 16`` bounds the size from below and leaves the
        # allocation just as unbounded above.
        if _has_compare(ctx, observation.address, minimum=4096):
            continue
        origin = common.last_writer(
            ctx, observation.address, common.argument_family(ctx, observation, position)
        )
        trace = common.make_trace(
            ctx,
            observation.address,
            origin=origin,
            length=origin,
            events=((observation.address, TraceRole.INPUT),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-INT-004",
                789,
                "A heap allocation size comes from input with no upper bound",
                Severity.MEDIUM,
                Confidence.MEDIUM,
                observation.address,
                trace,
            )
        )
    return findings


def _has_family_compare(ctx: FunctionContext, family: str, before_address: int) -> bool:
    """A dominating branch comparing a value in ``family``."""
    fx = ctx.analysis.fixed_point if ctx.analysis is not None else None
    if fx is None:
        return False
    block = fx.block_of(before_address)
    if block is None:
        return False
    dom = _dominating_blocks(ctx, before_address)
    for other in sorted(dom - {block}):
        if other not in fx.entry_states:
            continue
        _first, last = fx.blocks[other]
        ins = fx.instructions[last]
        if ins.kind is not InstructionKind.COND_BRANCH:
            continue
        state = state_before(fx, ins.address)
        if state is None or state.flags is None:
            continue
        for loc in (state.flags.left_loc, state.flags.right_loc):
            if loc is not None and loc.kind == "reg" and loc.family == family:
                return True
    return False


def _value_from_input_region(ctx: FunctionContext, address: int, family: str, depth: int = 3) -> bool:
    """Whether a register's value flows from an input-marked load.

    An inlined copy (a vector load from an input-filled parameter
    object, a vector store into a frame slot, a scalar reload)
    drops the flag at the vector register write; following the
    load/store chain in the same block reaches the input load.
    """
    from blint.lib.memsafe.replay import state_before as _sb

    fx = ctx.analysis.fixed_point if ctx.analysis is not None else None
    if fx is None or depth < 0:
        return False
    writer = common.last_writer(ctx, address, family)
    if writer is None:
        return False
    wins = common.instruction_at(ctx, writer)
    wstate = _sb(fx, writer)
    if wins is None or wstate is None:
        return False
    for mem in wins.memory:
        if mem.direction not in (MemoryDirection.READ, MemoryDirection.READ_WRITE):
            continue
        try:
            ptr = _resolve_address(wstate, mem, fx.ctx)
        except Exception:
            continue
        if wstate.input_covers(ptr, int(mem.width or 1)):
            return True
        if ptr.region.kind is RegionKind.FRAME:
            slot = ptr.offset.signed_constant()
            if slot is not None:
                block = fx.block_of(writer)
                if block is not None:
                    first = fx.blocks[block][0]
                    stop = fx.index_of[writer]
                    for index in range(first, stop):
                        ins2 = fx.instructions[index]
                        state2 = _sb(fx, ins2.address)
                        if state2 is None:
                            continue
                        for mem2 in ins2.memory:
                            if mem2.direction not in (
                                MemoryDirection.WRITE,
                                MemoryDirection.READ_WRITE,
                            ):
                                continue
                            try:
                                ptr2 = _resolve_address(state2, mem2, fx.ctx)
                            except Exception:
                                continue
                            off2 = ptr2.offset.signed_constant()
                            if (
                                ptr2.region.kind is not RegionKind.FRAME
                                or off2 is None
                                or not (off2 <= slot < off2 + int(mem2.width or 1))
                            ):
                                continue
                            address_regs = {
                                reg.family
                                for reg in (mem2.base, mem2.index, mem2.offset_register)
                                if reg is not None
                            }
                            for reg in ins2.regs_read:
                                if reg.implicit or reg.family in address_regs:
                                    continue
                                cell2 = state2.registers.get(reg.family)
                                if (
                                    isinstance(cell2, Value)
                                    and cell2.is_unknown
                                    and cell2.from_input
                                ):
                                    return True
                                if _value_from_input_region(ctx, ins2.address, reg.family, depth - 1):
                                    return True
    sources = [
        reg.family
        for reg in wins.regs_read
        if not reg.implicit and reg.family != family
    ]
    if len(sources) == 1 and not wins.memory:
        return _value_from_input_region(ctx, writer, sources[0], depth - 1)
    return False


def _address_read_from_input(ctx: FunctionContext, address: int, family: str, depth: int = 6) -> bool:
    """Whether a register's value is an address read from input bytes.

    The definition, through moves and frame spills, must be a load of
    at least pointer width from memory the input covers, or a call
    result marked as read from outside the process; an add of such an
    address and anything else still names it. A spill reload continues
    at the store that filled the slot, in a block dominating the
    reload: a spilled parameter of an exported function is input only
    because it was received, not bytes read. A value built from an
    unknown base plus an input-derived offset (a VLA pointer the engine
    forgot, plus an input length) is not an address read from input.
    """
    from blint.lib.memsafe.replay import state_after as _sa
    from blint.lib.memsafe.replay import state_before as _sb

    fx = ctx.analysis.fixed_point if ctx.analysis is not None else None
    if fx is None or depth < 0:
        return False
    ptr_bytes = fx.ctx.ptr_width // 8
    writer = common.last_writer(ctx, address, family)
    if writer is None:
        return False
    wins = common.instruction_at(ctx, writer)
    wstate = _sb(fx, writer)
    if wins is None or wstate is None:
        return False
    if wins.kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL):
        after = _sa(fx, writer)
        cell = after.registers.get(family) if after is not None else None
        return bool(getattr(cell, "from_input_call", False))
    loads = [
        mem for mem in wins.memory if mem.direction in (MemoryDirection.READ, MemoryDirection.READ_WRITE)
    ]
    for mem in loads:
        width = int(mem.width or 0)
        try:
            where = _resolve_address(wstate, mem, fx.ctx)
        except Exception:
            continue
        if where.region.kind is not RegionKind.FRAME:
            if width >= ptr_bytes and wstate.input_covers(where, width):
                return True
            continue
        slot = where.offset.signed_constant()
        if slot is None:
            continue
        found = _spill_store(ctx, fx, writer, slot, width)
        if found is None:
            continue
        store_address, source = found
        if _address_read_from_input(ctx, store_address, source, depth - 1):
            return True
    if loads:
        return False
    sources = [reg.family for reg in wins.regs_read if not reg.implicit and reg.family != family]
    if not wins.immediates and len(sources) == 1 and wins.mnemonic.startswith(("mov", "uxt", "sxt")):
        return _address_read_from_input(ctx, writer, sources[0], depth - 1)
    if wins.mnemonic.startswith(("add", "lea", "orr")):
        return any(
            _address_read_from_input(ctx, writer, reg.family, depth - 1)
            for reg in wins.regs_read
            if not reg.implicit
        )
    return False


def _spill_store(ctx: FunctionContext, fx, load_address: int, slot: int, width: int):
    """(store address, stored register) of the store a frame reload reads back.

    The latest store before the reload, in listing order, whose bytes
    cover the reloaded slot, accepted only from a block that dominates
    the reload's block (the same block counts when it comes first).
    """
    from blint.lib.memsafe.replay import state_before as _sb

    load_index = fx.index_of.get(load_address)
    load_block = fx.block_of(load_address)
    if load_index is None or load_block is None:
        return None
    dom_map = getattr(ctx, "_ptr001_dominators", None)
    if dom_map is None:
        dom_map = _dominators(fx.successors, fx.blocks)
        try:
            object.__setattr__(ctx, "_ptr001_dominators", dom_map)
        except Exception:
            pass
    doms = dom_map.get(load_block, set())
    for index in range(load_index - 1, -1, -1):
        ins = fx.instructions[index]
        writes = [
            mem for mem in ins.memory if mem.direction in (MemoryDirection.WRITE, MemoryDirection.READ_WRITE)
        ]
        if not writes:
            continue
        state = _sb(fx, ins.address)
        if state is None:
            continue
        for mem in writes:
            try:
                where = _resolve_address(state, mem, fx.ctx)
            except Exception:
                continue
            offset = where.offset.signed_constant()
            if where.region.kind is not RegionKind.FRAME or offset is None:
                continue
            store_width = int(mem.width or 0)
            if not (offset < slot + max(width, 1) and slot < offset + store_width):
                continue
            if fx.block_of(ins.address) not in doms:
                return None
            if not (offset <= slot and slot + width <= offset + store_width):
                return None
            address_regs = {
                reg.family for reg in (mem.base, mem.index, mem.offset_register) if reg is not None
            }
            stored = [
                reg.family for reg in ins.regs_read if not reg.implicit and reg.family not in address_regs
            ]
            if len(stored) != 1 or ins.mnemonic in ("stp", "stnp"):
                return None
            return ins.address, stored[0]
    return None


def _chain_reaches_entry_arg(
    ctx: FunctionContext, address: int, family: str, depth: int = 3
) -> bool:
    """Whether a definition chain ends at a function-entry argument.

    The shared backward chain stops at arithmetic, so an unknown
    answer retries through each operand of an ``add``/``sub`` that
    defined the register (``param + i`` keeps the parameter chain).
    """
    fx = ctx.analysis.fixed_point
    if fx is None or depth < 0:
        return False
    chain = _backward_chain(
        ctx,
        address,
        family,
        preserve=frozenset(fx.ctx.convention.callee_saved),
    )
    if chain[0] == "register":
        return str(chain[1]) in fx.ctx.convention.integer_argument_registers
    if chain[0] != "unknown":
        return False
    writer = common.last_writer(ctx, address, family)
    wins = common.instruction_at(ctx, writer) if writer is not None else None
    if wins is None or wins.memory:
        return False
    if not wins.mnemonic.startswith(("add", "sub")):
        return False
    for reg in wins.regs_read:
        if not reg.implicit and _chain_reaches_entry_arg(
            ctx, writer, reg.family, depth - 1
        ):
            return True
    return False


def detect_ptr_001(ctx: FunctionContext):
    """PTR-001: an address read from input used without an object check."""
    if _is_fragment(ctx):
        return []

    findings = []
    seen: set[int] = set()

    def consider(address: int, family: str):
        if address in seen:
            return
        # A base that reaches a function-entry argument register is
        # a parameter pointer, whatever slot round-trips lost.
        if _chain_reaches_entry_arg(ctx, address, family):
            return
        if _has_family_compare(ctx, family, address):
            return
        seen.add(address)
        trace = common.make_trace(
            ctx,
            address,
            origin=address,
            events=((address, TraceRole.INPUT),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-PTR-001",
                822,
                "An address from input is used without a check against a known object",
                Severity.LOW,
                Confidence.LOW,
                address,
                trace,
            )
        )

    for ins, mem, _ptr, state, _block in _rr_walk(ctx):
        if mem.direction not in (
            MemoryDirection.READ,
            MemoryDirection.WRITE,
            MemoryDirection.READ_WRITE,
        ):
            continue
        reg = mem.base
        if reg is None or reg.implicit or _is_frame_base(ctx, reg.family):
            continue
        cell = state.registers.get(reg.family)
        if isinstance(cell, Value) and cell.is_unknown and cell.param_source is None:
            if (cell.from_input or _value_from_input_region(ctx, ins.address, reg.family)) and (
                _address_read_from_input(ctx, ins.address, reg.family)
            ):
                consider(ins.address, reg.family)
    fx = ctx.analysis.fixed_point if ctx.analysis is not None else None
    if fx is not None:
        for ins in fx.instructions:
            if ins.kind is not InstructionKind.INDIRECT_CALL:
                continue
            state = state_before(fx, ins.address)
            if state is None:
                continue
            for reg in ins.regs_read:
                if reg.implicit or _is_frame_base(ctx, reg.family):
                    continue
                cell = state.registers.get(reg.family)
                if (
                    isinstance(cell, Value)
                    and cell.is_unknown
                    and cell.param_source is None
                    and (cell.from_input or _value_from_input_region(ctx, ins.address, reg.family))
                    and _address_read_from_input(ctx, ins.address, reg.family)
                ):
                    consider(ins.address, reg.family)
    return findings


def _subtraction_operands(ctx: FunctionContext, arith_address: int):
    """Pointer operands of a subtraction at ``arith_address``."""
    from blint.lib.memsafe.replay import state_before as _sb

    fx = ctx.analysis.fixed_point if ctx.analysis is not None else None
    if fx is None:
        return []
    ins = common.instruction_at(ctx, arith_address)
    state = _sb(fx, arith_address)
    if ins is None or state is None:
        return []
    pointers = []
    for reg in ins.regs_read:
        if reg.implicit:
            continue
        cell = state.registers.get(reg.family)
        if isinstance(cell, Pointer):
            pointers.append(cell)
        elif isinstance(cell, Value) and cell.param_source is not None:
            # A pristine parameter value names that parameter's
            # object when the subtraction reads it as a pointer.
            pointers.append(cell)
    return pointers


def detect_ptr_002(ctx: FunctionContext):
    """PTR-002: a cross-object pointer difference used as a length or index."""
    if _is_fragment(ctx):
        return []

    findings = []
    seen: set[int] = set()

    def consider(sink: int, family: str | None):
        if not family or sink in seen:
            return
        chain = _backward_chain(
            ctx,
            sink,
            family,
            find_arith=lambda ins: ins.mnemonic.startswith(("sub", "lea")),
        )
        if chain[0] != "arith":
            return
        operands = _subtraction_operands(ctx, int(chain[1]))
        ids = set()
        for operand in operands:
            if isinstance(operand, Pointer):
                ids.add(_object_id(ctx, operand))
            elif isinstance(operand, Value) and operand.param_source is not None:
                ids.add(("param", operand.param_source))
        ids.discard(None)
        if len(ids) < 2:
            return
        seen.add(sink)
        trace = common.make_trace(
            ctx,
            sink,
            origin=int(chain[1]),
            length=int(chain[1]),
            events=((int(chain[1]), TraceRole.INDEX),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-PTR-002",
                469,
                "A subtraction of pointers into different objects is used as a length",
                Severity.MEDIUM,
                Confidence.MEDIUM,
                sink,
                trace,
            )
        )

    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        entry = _plain_entry(ctx, observation)
        if entry is None:
            continue
        positions: set[int] = set()
        for spec in entry.writes:
            if spec.length.argument is not None:
                positions.add(spec.length.argument)
        if entry.returns.size is not None and entry.returns.size.argument is not None:
            positions.add(entry.returns.size.argument)
        for position in sorted(positions):
            consider(
                observation.address,
                common.argument_family(ctx, observation, position),
            )
    for ins, mem, _ptr, _state, _block in _rr_walk(ctx):
        for reg in (mem.index, mem.offset_register):
            if reg is not None and not reg.implicit:
                consider(ins.address, reg.family)
    return findings
