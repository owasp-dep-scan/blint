"""D5: unchecked allocations and uncontrolled format strings.

A NULL check counts only when a branch compares the allocation
result itself with zero at pointer width and every path to the use
avoids the zero edge: a guard on a copy of the pointer counts, a
guard on a flag or a counter does not, and a 32-bit compare of the
low half of a 64-bit pointer proves nothing (on a 32-bit target
the pointer compare is the full width and counts).

A format argument is reported when it comes from a parameter of an
exported function, from input, or from writable memory. A format
in immutable bytes (read-only data, RELRO and .got words with no
pending non-relative relocation, as ``immutable_bytes`` decides),
or one chosen between constants, is silent.
"""

from __future__ import annotations

import contextlib

from blint.lib.memsafe.detectors import common
from blint.lib.memsafe.detectors.heap_rules import HEAP_FAMILIES, _free_like
from blint.lib.memsafe.driver import _condition_of_branch
from blint.lib.memsafe.isa.model import InstructionKind, MemoryDirection
from blint.lib.memsafe.model import Confidence, Severity, TraceRole
from blint.lib.memsafe.registry import FunctionContext
from blint.lib.memsafe.replay import state_before
from blint.lib.memsafe.state import Pointer, RegionKind
from blint.lib.memsafe.transfer import mips_branch_facts, riscv_branch_facts, zero_test_facts

# -- NULL-001 --------------------------------------------------------------------


def _dominators(successors: dict[int, list[tuple[int, str]]], blocks: list) -> dict[int, set[int]]:
    """The reachable blocks and each one's dominator set."""
    reachable: set[int] = set()
    stack = [0]
    while stack:
        block = stack.pop()
        if block in reachable or block >= len(blocks):
            continue
        reachable.add(block)
        for dst, _kind in successors.get(block, []):
            stack.append(dst)
    preds: dict[int, list[int]] = {b: [] for b in reachable}
    for src in reachable:
        for dst, _kind in successors.get(src, []):
            if dst in reachable:
                preds[dst].append(src)
    dom = {b: set(reachable) for b in reachable}
    if 0 in dom:
        dom[0] = {0}
    changed = True
    while changed:
        changed = False
        for block in sorted(reachable):
            if block == 0:
                continue
            incoming = [dom[p] for p in preds[block] if p in dom]
            if not incoming:
                continue
            new = set.intersection(*incoming) | {block}
            if new != dom[block]:
                dom[block] = new
                changed = True
    return dom


def _reachable_without(successors, removed_edge, reachable):
    """Blocks reachable from entry with one CFG edge removed."""
    seen: set[int] = set()
    stack = [0]
    while stack:
        block = stack.pop()
        if block in seen or block not in reachable:
            continue
        seen.add(block)
        for dst, kind in successors.get(block, []):
            if (block, dst, kind) == removed_edge:
                continue
            stack.append(dst)
    return seen


def _guard_sites(ctx):
    """Zero-edge guards by heap site: ``{site: [(block, zero_edge)]}``.

    A guard is a conditional branch whose flags compare a heap
    pointer (an allocation result, or a copy of one held in a
    register or slot) with zero at pointer width.
    """
    analysis = ctx.analysis
    if analysis is None or analysis.fixed_point is None:
        return {}
    fx = analysis.fixed_point
    guards: dict[int, list[tuple[int, tuple[int, int, str]]]] = {}
    for block in sorted(fx.entry_states):
        _first, last = fx.blocks[block]
        ins = fx.instructions[last]
        if ins.kind is not InstructionKind.COND_BRANCH:
            continue
        state = state_before(fx, ins.address)
        if state is None:
            continue
        # The driver's narrowing usability check rejects compares of
        # pointer cells (their fact values read unknown), so the
        # guard reads the flag facts directly and proves the
        # comparison from the compared location's own content.
        if ins.mnemonic in ("cbz", "cbnz"):
            facts = zero_test_facts(state, ins, fx.ctx)
        elif fx.ctx.arch == "riscv64":
            facts = riscv_branch_facts(state, ins, fx.ctx)
        elif fx.ctx.arch == "mips64":
            facts = mips_branch_facts(state, ins, fx.ctx)
        else:
            facts = state.flags
        condition = _condition_of_branch(ins, fx.ctx)
        if facts is None or condition is None:
            continue
        op, _signed = condition
        if op not in ("==", "!="):
            continue
        location = compared = None
        if facts.kind == "test":
            if not facts.same_operands:
                continue
            location, compared = facts.left_loc, facts.left
        elif facts.right.is_constant and facts.right.as_constant() == 0:
            location, compared = facts.left_loc, facts.left
        elif facts.left.is_constant and facts.left.as_constant() == 0:
            location, compared = facts.right_loc, facts.right
        if location is None or compared is None:
            continue
        if compared.width != state.ptr_width:
            continue
        if location.kind == "reg":
            content = state.registers.get(location.family)
        else:
            content = state.frame_slots.get((location.offset, location.width))
        if not isinstance(content, Pointer):
            continue
        if content.region.kind is not RegionKind.HEAP or not isinstance(content.region.key, int):
            continue
        zero_taken = op == "=="
        for dst, kind in fx.successors.get(block, []):
            holds_zero = (kind == "conditional") == zero_taken
            if holds_zero:
                guards.setdefault(content.region.key, []).append((block, (block, dst, kind)))
    return guards


def _alloc_sites(ctx):
    """Allocation sites whose result may be NULL: ``{site: True}``."""
    sites: dict[int, bool] = {}
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        summary = common.call_summary(ctx, observation)
        entry = common.api_entry(ctx, observation.address)
        may_null = None
        if summary is not None and summary.returns.kind == "allocation":
            may_null = summary.returns.may_null
            family = summary.returns.family
            if family and family not in HEAP_FAMILIES and family != "file":
                may_null = None
        if may_null is None and entry is not None and entry.returns.kind == "allocation":
            may_null = entry.returns.may_null
        if may_null:
            sites[observation.address] = True
    return sites


def _uses(ctx, sites):
    """Uses of each allocation site: ``{site: [(address, block)]}``."""
    from blint.lib.memsafe.replay import _step_replay
    from blint.lib.memsafe.transfer import _resolve_address

    analysis = ctx.analysis
    fx = analysis.fixed_point  # type: ignore[union-attr]
    uses: dict[int, list[tuple[int, int]]] = {}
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
                if mem.width is None and mem.count_register is None:
                    continue
                try:
                    ptr = _resolve_address(state, mem, fx.ctx)
                except Exception:
                    continue
                if ptr.region.kind is RegionKind.HEAP and ptr.region.key in sites:
                    uses.setdefault(int(ptr.region.key), []).append((ins.address, block))
            _step_replay(state, ins, fx, block, fx.call_names)
    # Passing the pointer to a callee that may dereference it is a
    # use; handing it to its deallocator (or to realloc, which
    # accepts NULL) is not.
    for observation in analysis.observations:
        _entry, _summary, freed_positions = _free_like(ctx, observation)
        entry = common.api_entry(ctx, observation.address)
        read = common.readings(ctx, observation)
        block = fx.block_of(observation.address)
        if block is None:
            continue
        for position in sorted(read):
            if position in freed_positions:
                continue
            if entry is not None and entry.name == "realloc" and position == 0:
                continue
            ptr = common.pointer_at(read, observation, position)
            if ptr is not None and ptr.region.kind is RegionKind.HEAP and ptr.region.key in sites:
                uses.setdefault(int(ptr.region.key), []).append((observation.address, block))
    return uses


def detect_null_001(ctx: FunctionContext):
    """NULL-001: an allocation result used before any comparison with zero."""
    analysis = ctx.analysis
    if analysis is None or analysis.fixed_point is None:
        return []
    fx = analysis.fixed_point
    sites = _alloc_sites(ctx)
    if not sites:
        return []
    guards = _guard_sites(ctx)
    uses = _uses(ctx, sites)
    successors = {b: list(edges) for b, edges in fx.successors.items()}
    dom = _dominators(successors, list(fx.blocks))
    reachable = set(dom)
    findings = []
    seen: set[tuple[int, int]] = set()
    for site, site_uses in sorted(uses.items()):
        site_guards = guards.get(site, [])
        without_zero = {
            edge: _reachable_without(successors, edge, reachable)
            for _block, edge in site_guards
        }
        for address, block in site_uses:
            if (site, address) in seen or block not in dom:
                continue
            guarded = False
            for guard_block, edge in site_guards:
                if guard_block not in dom[block]:
                    continue
                # The use must stay reachable when the zero edge is
                # removed: some path to it passes the guard's
                # non-zero edge. A guard whose both edges reach the
                # same block cannot prove that.
                taken = [d for d, k in successors.get(guard_block, []) if k == "conditional"]
                fall = [d for d, k in successors.get(guard_block, []) if k == "fallthrough"]
                if taken and fall and taken[0] == fall[0] == block:
                    continue
                if block in without_zero[edge]:
                    guarded = True
                    break
            if guarded:
                continue
            seen.add((site, address))
            trace = common.make_trace(
                ctx,
                address,
                origin=site,
                events=((site, TraceRole.ALLOC),),
            )
            findings.append(
                common.make_finding(
                    ctx,
                    "BLINT-MS-NULL-001",
                    690,
                    "An allocation result is dereferenced before a NULL check",
                    Severity.MEDIUM,
                    Confidence.MEDIUM,
                    address,
                    trace,
                )
            )
    return findings


# -- FMT-001 ----------------------------------------------------------------------


def _immutable_string(ctx, ptr):
    """The immutable bytes at a constant data address, when proven."""
    if ptr is None or ctx.memory is None:
        return None
    if ptr.region.kind not in (RegionKind.DATA, RegionKind.RODATA):
        return None
    offset = ptr.offset.signed_constant()
    if offset is None or not isinstance(ptr.region.key, int):
        return None
    address = ptr.region.key + offset
    for size in (*range(1, 65), 96, 128, 192, 256, 384, 512, 768, 1024):
        data = ctx.memory.immutable_bytes(address, size)
        if data is None:
            continue
        end = data.find(b"\x00")
        if end >= 0:
            return data[:end]
    return None


def _is_exported(ctx: FunctionContext, address: int) -> bool:
    """Whether the binary exports this function (best effort from its tables)."""
    parsed = ctx.parsed_obj
    if parsed is None:
        return True
    try:
        import lief

        if isinstance(parsed, lief.ELF.Binary):
            with contextlib.suppress(Exception):
                for symbol in list(parsed.dynamic_symbols) + list(parsed.symbols):
                    if symbol.type != lief.ELF.Symbol.TYPE.FUNC or symbol.value != address:
                        continue
                    if symbol.binding in (
                        lief.ELF.Symbol.BINDING.GLOBAL,
                        lief.ELF.Symbol.BINDING.WEAK,
                    ):
                        return True
            # No global symbol at this address: a local or unnamed
            # function is not exported as far as the tables show.
            return False
        if isinstance(parsed, lief.MachO.Binary):
            with contextlib.suppress(Exception):
                for symbol in parsed.exported_symbols:
                    if symbol.value == address:
                        return True
            return False
        if isinstance(parsed, lief.PE.Binary):
            if parsed.has_exports:
                base = int(parsed.optional_header.imagebase)
                for entry in parsed.get_export().entries:
                    if base + int(entry.address) == address:
                        return True
            return False
    except Exception:
        return True
    return True


def detect_fmt_001(ctx: FunctionContext):
    """FMT-001: a format argument from a parameter, input or writable memory."""
    findings = []
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        entry = common.api_entry(ctx, observation.address)
        summary = common.call_summary(ctx, observation)
        format_pos = None
        if summary is not None and summary.format is not None:
            format_pos = summary.format.argument
        elif entry is not None and entry.format is not None:
            format_pos = entry.format.argument
        if format_pos is None:
            continue
        read = common.readings(ctx, observation)
        ptr = common.pointer_at(read, observation, format_pos)
        if ptr is None or ptr.region.kind is RegionKind.UNKNOWN:
            continue
        kind = ptr.region.kind
        if kind is RegionKind.DATA or kind is RegionKind.RODATA:
            if _immutable_string(ctx, ptr) is not None:
                continue
            if kind is RegionKind.RODATA or ptr.offset.signed_constant() is None:
                # Read-only region whose bytes the view cannot read
                # whole, or a computed offset into a constant table:
                # not proven writable, stay silent.
                continue
            # Writable data at a proven address: the string can
            # change before the call.
        elif kind is RegionKind.PARAM:
            index = ptr.region.key
            own = ctx.summaries.get(ctx.function.start)
            consumes_va_list = (
                entry is not None
                and any(role == "va_list" for role in entry.roles.values())
            ) or (
                summary is not None
                and summary.format is not None
                and summary.format.va_list_argument is not None
            )
            # A bound local callee summarised as passing a format
            # makes this function a wrapper in a chain, like the
            # va_list form: the defect is at the outermost caller.
            bound_format_callee = (
                common.bound_callee(ctx, observation) is not None
                and summary is not None
                and summary.format is not None
            )
            if (
                (consumes_va_list or bound_format_callee)
                and own is not None
                and own.format is not None
                and own.format.argument == index
            ):
                # This function passes its parameter on as the
                # format through a va_list; the defect, when there
                # is one, is at its callers, reported through the
                # summary there.
                continue
            if not _is_exported(ctx, ctx.function.start):
                continue
        elif kind in (RegionKind.HEAP, RegionKind.FRAME):
            pass
        else:
            continue
        origin = common.last_writer(
            ctx,
            observation.address,
            common.argument_family(ctx, observation, format_pos),
        )
        callee = common.bound_callee(ctx, observation)
        if callee is not None:
            trace = common.make_trace(
                ctx,
                observation.address,
                origin=origin,
                events=((origin or observation.address, TraceRole.FORMAT),),
                callee_start=callee,
                callee_name=common.callee_name(ctx, callee),
                callee_sink=common.callee_sink_address(ctx, callee, "vfprintf"),
            )
        else:
            trace = common.make_trace(
                ctx,
                observation.address,
                origin=origin,
                events=((origin or observation.address, TraceRole.FORMAT),),
            )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-FMT-001",
                134,
                "A format argument comes from writable or caller-supplied memory",
                Severity.MEDIUM,
                Confidence.MEDIUM,
                observation.address,
                trace,
            )
        )
    return findings
