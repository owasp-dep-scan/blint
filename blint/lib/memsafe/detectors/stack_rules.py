"""D10: stack lifetimes and uninitialised reads.

STACK-002 reads settled states: a frame pointer in the return
register at a return, a frame pointer stored through a pointer
into a proven non-frame object, or a frame address handed to
`putenv`, whose table entry says it keeps the string. A frame
address passed to a callee that does not keep it (its summary
writes nothing through it and the summary is available) is not an
escape. STACK-003 reads the engine's stack-pointer values on loop
back edges: an alloca whose loop restores the stack pointer on the
back edge (a variable-length array) is silent. UNINIT-001 walks
the enumerated paths and reports a scalar frame slot read with no
store to it on any path, when no writing call could have filled it.
"""

from __future__ import annotations

from blint.lib.memsafe.detectors import common
from blint.lib.memsafe.detectors.copy_rules import _plain_entry
from blint.lib.memsafe.detectors.return_rules import _walk_accesses
from blint.lib.memsafe.detectors.string_rules import _defined_summary, _object_id, _ptr_at
from blint.lib.memsafe.isa.model import MemoryDirection
from blint.lib.memsafe.model import Confidence, Severity, TraceRole
from blint.lib.memsafe.registry import FunctionContext
from blint.lib.memsafe.replay import replay_paths
from blint.lib.memsafe.state import Pointer, RegionKind
from blint.lib.memsafe.transfer import _resolve_address

_MAX_PATHS = 32


def _fx(ctx: FunctionContext):
    return ctx.analysis.fixed_point if ctx.analysis is not None else None


def _reloaded_frame_pointer(ctx: FunctionContext, address: int, family: str):
    """The frame pointer a register reloads through forgotten slots.

    Follows the last writer in the listing: a lea or sp-relative
    add leaves a frame pointer in the settled state after it; a
    load from a frame slot continues at the store that filled the
    slot (its source register), up to three hops. This is the
    shape of a result pointer reloaded after an intervening call
    forgot its slot. An ``add`` or ``sub`` of a constant on the way
    (``buf + 8`` computed from the reloaded base) moves the returned
    pointer by that constant; any other arithmetic ends the walk.
    """
    from blint.lib.memsafe import domain
    from blint.lib.memsafe.replay import state_after, state_before

    fx = _fx(ctx)
    if fx is None:
        return None
    delta = 0

    def moved(cell):
        if not delta:
            return cell
        return Pointer(cell.region, domain.add(cell.offset, domain.constant(delta, cell.offset.width)))

    cur_addr, cur_family = address, family
    for _hop in range(3):
        writer = common.last_writer(ctx, cur_addr, cur_family)
        if writer is None:
            return None
        after = state_after(fx, writer)
        if after is not None:
            cell = after.registers.get(cur_family)
            if isinstance(cell, Pointer) and cell.region.kind is RegionKind.FRAME:
                return moved(cell)
        wins = common.instruction_at(ctx, writer)
        wstate = state_before(fx, writer)
        if wins is None or wstate is None:
            return None
        slot = None
        for mem in wins.memory:
            if mem.direction not in (MemoryDirection.READ, MemoryDirection.READ_WRITE):
                continue
            try:
                ptr = _resolve_address(wstate, mem, fx.ctx)
            except Exception:
                continue
            if ptr.region.kind is RegionKind.FRAME:
                slot = ptr.offset.signed_constant()
        if slot is None:
            # A plain move continues at its source register.
            sources = [
                reg.family
                for reg in wins.regs_read
                if not reg.implicit and reg.family != cur_family
            ]
            if len(sources) == 1 and not wins.memory:
                if wins.immediates:
                    # Only a constant add or subtract keeps the
                    # pointer's object; the walk tracks its offset.
                    if len(wins.immediates) != 1 or not wins.mnemonic.startswith(("add", "sub")):
                        return None
                    if wins.mnemonic.startswith(("adds", "subs")):
                        return None
                    if getattr(wins.extras, "operand_shift", None) is not None:
                        return None
                    amount = int(wins.immediates[0].value)
                    delta += amount if wins.mnemonic.startswith("add") else -amount
                cur_addr, cur_family = writer, sources[0]
                continue
            return None
        block = fx.block_of(writer)
        if block is None:
            return None
        first = fx.blocks[block][0]
        stop = fx.index_of[writer]
        advanced = False
        for index in range(first, stop):
            ins2 = fx.instructions[index]
            state2 = state_before(fx, ins2.address)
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
                if (
                    ptr2.region.kind is not RegionKind.FRAME
                    or ptr2.offset.signed_constant() != slot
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
                    if isinstance(cell2, Pointer) and cell2.region.kind is RegionKind.FRAME:
                        return moved(cell2)
                    cur_addr, cur_family = ins2.address, reg.family
                    advanced = True
                    break
                if advanced:
                    break
            if advanced:
                break
        if not advanced:
            return None
    return None


# -- STACK-002 ---------------------------------------------------------------------


def detect_stack_002(ctx: FunctionContext):
    """STACK-002: a frame address returned, stored out, or given to putenv."""
    findings = []
    fx = _fx(ctx)
    if fx is None or ctx.analysis is None:
        return findings
    seen: set[int] = set()

    def fire(address: int, title: str):
        if address in seen:
            return
        seen.add(address)
        trace = common.make_trace(
            ctx,
            address,
            origin=address,
            events=((address, TraceRole.RETURN),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-STACK-002",
                562,
                title,
                Severity.HIGH,
                Confidence.HIGH,
                address,
                trace,
            )
        )

    ret_family = fx.ctx.convention.integer_return_registers[0]

    def return_writer_ok(ret_address: int, writer: int) -> bool:
        """Whether the return register was last written for this return.

        A void function leaves whatever its last call returned in
        the return register (a `memcpy` destination, say); only a
        write after that call, in the return's own block or in a
        block dominating it with no later call in between, shows
        the value was materialised for the caller.
        """
        from blint.lib.memsafe.detectors.return_rules import _dominator_map
        from blint.lib.memsafe.isa.model import InstructionKind as _IK

        ret_block = fx.block_of(ret_address)
        writer_block = fx.block_of(writer)
        if ret_block is None or writer_block is None:
            return False
        if writer_block == ret_block:
            w_index = fx.index_of[writer]
            r_index = fx.index_of[ret_address]
            # A value materialised for the return is not read again
            # on the way to the ret; a read means the register served
            # another purpose first (a store of the address) and the
            # function may not return it at all.
            ret_family = fx.ctx.convention.integer_return_registers[0]
            for k in range(w_index + 1, r_index):
                ins = fx.instructions[k]
                if ins.kind in (_IK.CALL, _IK.INDIRECT_CALL):
                    return False
                if any(
                    reg.family == ret_family and not reg.implicit for reg in ins.regs_read
                ):
                    return False
            return True
        dom = _dominator_map(ctx)
        if writer_block not in dom.get(ret_block, set()):
            return False
        last_writer_block = fx.blocks[writer_block][1]
        if any(
            fx.instructions[k].kind in (_IK.CALL, _IK.INDIRECT_CALL)
            for k in range(fx.index_of[writer] + 1, last_writer_block + 1)
        ):
            return False
        for block, dominators in dom.items():
            if block in (writer_block, ret_block):
                continue
            if writer_block in dominators and block in dom.get(ret_block, set()):
                first, last = fx.blocks[block]
                if any(
                    fx.instructions[k].kind in (_IK.CALL, _IK.INDIRECT_CALL)
                    for k in range(first, last + 1)
                ):
                    return False
        first = fx.blocks[ret_block][0]
        r_index = fx.index_of[ret_address]
        return not any(
            fx.instructions[k].kind in (_IK.CALL, _IK.INDIRECT_CALL)
            for k in range(first, r_index)
        )

    for ret_address, state in sorted(ctx.analysis.return_states.items()):
        cell = state.registers.get(ret_family)
        is_frame = isinstance(cell, Pointer) and cell.region.kind is RegionKind.FRAME
        if not is_frame and isinstance(cell, common.domain.Value):
            # The result reloads a pointer the intervening call made
            # the engine forget (its slot sat inside the escaped
            # object): following the reloads reaches the frame
            # pointer the slots held.
            is_frame = _reloaded_frame_pointer(ctx, ret_address, ret_family) is not None
        if not is_frame:
            continue
        where = common.last_writer(ctx, ret_address, ret_family)
        if where is None or not return_writer_ok(ret_address, where):
            continue
        fire(where, "A frame address is returned to the caller")

    for ins, mem, ptr, state, _block in _walk_accesses(ctx):
        if mem.direction not in (MemoryDirection.WRITE, MemoryDirection.READ_WRITE):
            continue
        if ptr is None:
            continue
        if ptr.region.kind is RegionKind.UNKNOWN:
            # An unknown destination counts only when the pointer
            # was loaded from a data or heap object (a global holder
            # variable): a pointer the engine merely lost track of
            # may still address the frame.
            base_family = mem.base.family if mem.base is not None else None
            external = False
            if base_family is not None:
                from blint.lib.memsafe.replay import state_before as _sb

                writer = common.last_writer(ctx, ins.address, base_family)
                wins = common.instruction_at(ctx, writer) if writer else None
                wstate = _sb(fx, writer) if writer else None
                if wins is not None and wstate is not None:
                    for mem2 in wins.memory:
                        if mem2.direction not in (
                            MemoryDirection.READ,
                            MemoryDirection.READ_WRITE,
                        ):
                            continue
                        try:
                            ptr2 = _resolve_address(wstate, mem2, fx.ctx)
                        except Exception:
                            continue
                        if ptr2.region.kind in (RegionKind.DATA, RegionKind.HEAP):
                            external = True
            if not external:
                continue
        elif ptr.region.kind not in (
            RegionKind.DATA,
            RegionKind.HEAP,
            RegionKind.PARAM,
        ):
            continue
        address_regs = {
            reg.family
            for reg in (mem.base, mem.index, mem.offset_register)
            if reg is not None
        }
        for reg in ins.regs_read:
            if reg.implicit or reg.family in address_regs:
                continue
            cell = state.registers.get(reg.family)
            if isinstance(cell, Pointer) and cell.region.kind is RegionKind.FRAME:
                fire(ins.address, "A frame address is stored outside the frame")
                break
            if isinstance(cell, common.domain.Value) and _reloaded_frame_pointer(
                ctx, ins.address, reg.family
            ) is not None:
                fire(ins.address, "A frame address is stored outside the frame")
                break

    for observation in ctx.analysis.observations:
        entry = _plain_entry(ctx, observation)
        if entry is None or entry.name != "putenv":
            continue
        read = common.readings(ctx, observation)
        ptr = _ptr_at(ctx, observation, read, 0)
        if ptr is not None and ptr.region.kind is RegionKind.FRAME:
            fire(observation.address, "A frame address is passed to putenv")
        else:
            family = common.argument_family(ctx, observation, 0)
            if family and _reloaded_frame_pointer(ctx, observation.address, family) is not None:
                fire(observation.address, "A frame address is passed to putenv")
    return findings


# -- STACK-003 -----------------------------------------------------------------------


def _edge_sp(fx, src: int, dst: int):
    """The stack-pointer offset on one settled edge, as a constant, else None."""
    exits = fx.edge_states.get(src) if fx.edge_states is not None else None
    state = exits.get(dst) if exits is not None else None
    if state is None:
        return None
    return state.sp_frame_offset.signed_constant()


def _structurally_restored(fx, component, site_address: int, sp_family: str) -> bool:
    """Whether a cycle writes the stack pointer from a saved value.

    Writing the stack pointer from another register (a frame pointer or a
    saved pointer restored before the back edge) re-establishes the loop's
    stack pointer. An ``add sp, constant`` after a call is argument-area
    cleanup, not a restore: the dynamic alloca's unknown delta remains on
    the stack pointer, so it does not count.
    """
    for block in component:
        first, last = fx.blocks[block]
        for index in range(first, last + 1):
            ins = fx.instructions[index]
            if ins.address == site_address:
                continue
            if not any(reg.family == sp_family and not reg.implicit for reg in ins.regs_written):
                continue
            if not any(reg.family == sp_family and not reg.implicit for reg in ins.regs_read):
                return True
    return False


def detect_stack_003(ctx: FunctionContext):
    """STACK-003: a dynamic stack allocation in a loop without SP restore.

    Each alloca site inside a cycle of the block graph is judged at
    the cycle's entry blocks: the stack pointer on every edge that
    enters the cycle from outside is compared with the stack pointer
    on every edge that comes back around it. Equal known offsets mean
    the loop restored the pointer before repeating (a variable-length
    array restores it on the back edge), whatever the body did in
    between: a stack-clash probe loop or a second allocation moves
    the pointer at the site itself on later iterations without the
    loop growing. A known back-edge offset different from the entry
    offset proves growth. When either side is unknown (a size from
    an unknown call), the cycle grows the stack unless some
    instruction in it writes the stack pointer from a saved value. A
    fixed ``add sp, constant`` is argument-area cleanup after a call,
    not a restore of a dynamic allocation's unknown delta.
    """
    findings = []
    fx = _fx(ctx)
    if fx is None or ctx.frame is None or not ctx.frame.alloca_sites:
        return findings
    if not fx.loop_heads:
        return findings
    from blint.lib.memsafe.summaries import _strongly_connected

    graph = {b: {dst for dst, _k in edges} for b, edges in fx.successors.items()}
    components = _strongly_connected(graph, set(range(len(fx.blocks))))
    component_of: dict[int, list[int]] = {}
    for component in components:
        for block in component:
            component_of[block] = component
    sp_family = fx.ctx.convention.stack_pointer
    fired_sites: set[int] = set()
    for site in ctx.frame.alloca_sites:
        site_block = fx.block_of(site.address)
        if site_block is None:
            continue
        component = component_of.get(site_block)
        if not component:
            continue
        members = set(component)
        cyclic = len(component) > 1 or component[0] in graph.get(component[0], set())
        if not cyclic:
            continue
        entering: set[object] = set()
        returning: set[object] = set()
        for block in component:
            preds = fx.predecessors.get(block, ())
            if block == 0 or any(pred not in members for pred in preds):
                for pred in preds:
                    target = returning if pred in members else entering
                    target.add(_edge_sp(fx, pred, block))
                if block == 0:
                    from blint.lib.memsafe.state import sp_offset_at_entry

                    entering.add(sp_offset_at_entry(fx.ctx.ptr_width).signed_constant())
        if entering and returning and None not in entering and None not in returning:
            if len(entering | returning) == 1:
                continue
            fired_sites.add(site.address)
            continue
        if not _structurally_restored(fx, component, site.address, sp_family):
            fired_sites.add(site.address)
    for site in ctx.frame.alloca_sites:
        if site.address not in fired_sites:
            continue
        trace = common.make_trace(
            ctx,
            site.address,
            origin=site.size_address if site.size_address is not None else site.address,
            length=site.size_address if site.size_address is not None else site.address,
            events=((site.address, TraceRole.ALLOC),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-STACK-003",
                770,
                "A dynamic stack allocation in a loop does not restore the stack pointer",
                Severity.HIGH,
                Confidence.HIGH,
                site.address,
                trace,
            )
        )
    return findings


# -- UNINIT-001 -----------------------------------------------------------------------


def _saved_slot_offsets(ctx: FunctionContext) -> set[int]:
    offsets: set[int] = set()
    if ctx.frame is None:
        return offsets
    for slot in ctx.frame.saved_slots:
        for i in range(slot.width):
            offsets.add(slot.offset + i)
    if ctx.frame.ra_slot is not None:
        for i in range(ctx.frame.pointer_bytes):
            offsets.add(ctx.frame.ra_slot + i)
    return offsets


def detect_uninit_001(ctx: FunctionContext):
    """UNINIT-001: a scalar frame slot read before any store, on every path."""
    findings = []
    fx = _fx(ctx)
    if fx is None:
        return findings
    # Cheap prescan: some frame load must exist.
    analysis = ctx.analysis
    assert analysis is not None
    try:
        enumeration = replay_paths(fx, max_paths=_MAX_PATHS)
    except Exception:
        return findings
    if not enumeration.exhausted or not enumeration.paths:
        return findings
    ctx.budget.charge(sum(len(p.steps) for p in enumeration.paths))
    saved = _saved_slot_offsets(ctx)
    obs_by_addr = common.observations_by_address(ctx)
    # load address -> set of path indexes where it read an unstored slot,
    # and the set of path indexes reaching it at all.
    uninit_paths: dict[int, set[int]] = {}
    reached_paths: dict[int, set[int]] = {}
    # Callee reads are may-bugs: a byte unstored on one enumerated
    # path to the call is read uninitialised on that path, even
    # when another path stored it.
    callee_uninit: set[int] = set()
    def covered(ranges: list[tuple[int, int]], offset: int, width: int) -> bool:
        """Whether every byte of a load was stored to on this path."""
        end = offset + width
        cursor = offset
        for start, stop in sorted(ranges):
            if stop <= cursor:
                continue
            if start > cursor:
                return False
            cursor = max(cursor, stop)
            if cursor >= end:
                return True
        return cursor >= end

    def object_range(oid) -> tuple[int, int] | None:
        if ctx.frame is None or oid is None or oid[0] != "frame":
            return None
        start = oid[1]
        for dstart, extent, _name, _line in ctx.frame.dwarf_locals:
            if dstart == start and extent is not None:
                return start, start + extent
        for obj in ctx.frame.objects:
            if obj.start == start:
                size = obj.extent if obj.extent is not None else obj.bound
                return (start, start + size) if size is not None else None
        return None

    for path_index, path in enumerate(enumeration.paths):
        stored: list[tuple[int, int]] = []
        escaped: set[object] = set()
        for address, state in path.steps:
            ins = fx.instructions[fx.index_of[address]]
            obs = obs_by_addr.get(address)
            if obs is not None:
                summary = common.call_summary(ctx, obs)
                if summary is None:
                    summary = _defined_summary(ctx, obs)
                read = common.readings(ctx, obs, state)
                entry = _plain_entry(ctx, obs)
                # A memset of zero or any fill writes its destination.
                if entry is not None and entry.name in (
                    "memset",
                    "__memset_chk",
                    "__aeabi_memset",
                    "__aeabi_memset4",
                    "__aeabi_memset8",
                ):
                    dest = _ptr_at(ctx, obs, read, 0)
                    length = None
                    for spec in entry.writes:
                        if spec.length.argument is not None:
                            length = common.value_at(read, spec.length.argument)
                    amount = length.as_constant() if length is not None else None
                    if dest is not None and dest.region.kind is RegionKind.FRAME and amount:
                        base = dest.offset.signed_constant()
                        if base is not None:
                            stored.append((base, base + amount))
                    continue
                if summary is not None and not summary.writes_anywhere:
                    # A callee that reads through this argument reads
                    # the frame object: an unstored byte in it is an
                    # uninitialised read at this call.
                    for position in sorted(summary.reads_params):
                        ptr = _ptr_at(ctx, obs, read, position)
                        if ptr is None or ptr.region.kind is not RegionKind.FRAME:
                            continue
                        oid = _object_id(ctx, ptr, variable=True)
                        if oid is None:
                            continue
                        reached_paths.setdefault(address, set()).add(path_index)
                        if oid in escaped or ("frame", None) in escaped:
                            continue
                        rng = object_range(oid)
                        if rng is None:
                            continue
                        start, stop = rng
                        # The callee's own read extent bounds the
                        # read when every load through the parameter
                        # has a constant offset; failing that, a
                        # constant length argument right after the
                        # pointer bounds it (without debug information
                        # the piece bound runs past the variable).
                        ptr_off = ptr.offset.signed_constant()
                        extent = summary.reads_extent.get(position)
                        if extent is not None and ptr_off is not None:
                            start, stop = ptr_off, ptr_off + extent
                        else:
                            length_value = (
                                common.value_at(read, position + 1)
                                if position + 1 in read
                                else None
                            )
                            amount = (
                                length_value.as_constant()
                                if length_value is not None
                                else None
                            )
                            if amount is not None and amount > 0 and ptr_off is not None:
                                start, stop = ptr_off, ptr_off + amount
                            else:
                                # The read length is not one constant: only
                                # the bytes every length it can take reads
                                # are proven read. That is the smallest
                                # value the length argument holds, or one
                                # byte for a callee that reads the argument
                                # as a C string. With no proven minimum, or
                                # no constant offset, nothing past the
                                # stored bytes is shown to be read.
                                least = common.min_length(length_value)
                                if least is None or least <= 0:
                                    least = 1 if position in getattr(summary, "string_reads", ()) else 0
                                if least <= 0 or ptr_off is None:
                                    continue
                                start, stop = ptr_off, ptr_off + least
                        if not covered(stored, start, stop - start):
                            if extent is not None:
                                # A bounded read extent: the byte is
                                # read uninitialised on this path.
                                callee_uninit.add(address)
                            else:
                                # An unbounded read (a loop over the
                                # object): only an every-path miss
                                # counts, since loop unrolling leaves
                                # every finite path partly covered.
                                uninit_paths.setdefault(address, set()).add(path_index)
                    wrote_frame = False
                    for position, length in summary.writes.items():
                        ptr = _ptr_at(ctx, obs, read, position)
                        if ptr is None or ptr.region.kind is not RegionKind.FRAME:
                            continue
                        oid = _object_id(ctx, ptr, variable=True)
                        if oid is None:
                            continue
                        amount = length.constant
                        if amount is None and length.argument is not None:
                            amount_value = common.value_at(read, length.argument)
                            amount = (
                                amount_value.as_constant()
                                if amount_value is not None and length.admits(amount_value)
                                else None
                            )
                            if amount is not None:
                                amount += length.plus or 0
                        base_off = ptr.offset.signed_constant()
                        if amount is not None and base_off is not None:
                            # A bounded write stores those bytes.
                            offset_in_write = length.offset or 0
                            stored.append(
                                (
                                    base_off + offset_in_write,
                                    base_off + offset_in_write + amount,
                                )
                            )
                        else:
                            escaped.add(oid)
                        wrote_frame = True
                    if wrote_frame:
                        continue
                    # A summary that writes nothing through its frame
                    # arguments cannot have initialised the slot.
                    continue
                # A conservative or unknown call may write any frame
                # object it was handed (or, with no frame pointer
                # argument we can name, any object at all).
                handed = False
                for position in sorted(read):
                    ptr = _ptr_at(ctx, obs, read, position)
                    if ptr is not None and ptr.region.kind is RegionKind.FRAME:
                        oid = _object_id(ctx, ptr, variable=True)
                        if oid is not None:
                            escaped.add(oid)
                            handed = True
                if not handed:
                    escaped.add(("frame", None))
                continue
            for mem in ins.memory:
                if mem.width is None and mem.count_register is None:
                    continue
                try:
                    ptr = _resolve_address(state, mem, fx.ctx)
                except Exception:
                    continue
                if ptr.region.kind is not RegionKind.FRAME:
                    continue
                offset = ptr.offset.signed_constant()
                if offset is None:
                    escaped.add(("frame", None))
                    continue
                width = int(mem.width or 0)
                if mem.direction in (MemoryDirection.WRITE, MemoryDirection.READ_WRITE):
                    if width > 0:
                        stored.append((offset, offset + width))
                elif mem.direction is MemoryDirection.READ:
                    reached_paths.setdefault(address, set()).add(path_index)
                    if offset in saved:
                        continue
                    if covered(stored, offset, width):
                        continue
                    oid = _object_id(ctx, ptr, variable=True)
                    if oid in escaped or ("frame", None) in escaped:
                        continue
                    uninit_paths.setdefault(address, set()).add(path_index)
    report_addresses = set(callee_uninit)
    for address in sorted(uninit_paths):
        reached = reached_paths.get(address, set())
        if reached and uninit_paths[address] == reached:
            report_addresses.add(address)
    for address in sorted(report_addresses):
        trace = common.make_trace(
            ctx,
            address,
            origin=address,
            events=((address, TraceRole.INPUT),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-UNINIT-001",
                457,
                "A frame slot is read before any store to it",
                Severity.LOW,
                Confidence.LOW,
                address,
                trace,
            )
        )
    return findings
