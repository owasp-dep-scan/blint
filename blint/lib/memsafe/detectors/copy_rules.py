"""D1 and D2: copy overflows, unbounded copies, dangerous APIs' copy side.

A copy finding rests on a proven destination bound only: the frame
object's extent when the access partition and the debug information
agree on it, otherwise the saved-register distance, a data object's
symbol extent, or a heap allocation's constant size. A length that
may exceed the bound is not enough; the smallest length the value
can hold must exceed it, so the copy overflows on every execution
that reaches it.
"""

from __future__ import annotations

import contextlib
import re

from blint.lib.memsafe.detectors import common
from blint.lib.memsafe.isa.model import InstructionKind, MemoryDirection
from blint.lib.memsafe.model import Confidence, Severity, TraceRole
from blint.lib.memsafe.registry import FunctionContext
from blint.lib.memsafe.replay import BlockReplay
from blint.lib.memsafe.state import Pointer, RegionKind

COPY_002_NAMES = frozenset(
    {
        "snprintf",
        "__snprintf_chk",
        "vsnprintf",
        "__vsnprintf_chk",
        "_snprintf",
        "_vsnprintf",
        "fgets",
        "__fgets_chk",
        "read",
        "_read",
        "__read_chk",
        "recv",
        "__recv_chk",
        "readlink",
        "__readlink_chk",
        "strncpy",
        "__strncpy_chk",
        "strncat",
        "__strncat_chk",
    }
)
COPY_001_NAMES = frozenset(
    {
        "memcpy",
        "memmove",
        "memset",
        "bcopy",
        "memcpy_s",
        "memmove_s",
        "__memcpy_chk",
        "__memmove_chk",
        "__memset_chk",
        "__aeabi_memcpy",
        "__aeabi_memcpy4",
        "__aeabi_memcpy8",
        "__aeabi_memmove",
        "__aeabi_memmove4",
        "__aeabi_memmove8",
    }
)
_UNBOUNDED = frozenset({"strcpy", "strcat", "sprintf", "vsprintf", "gets"})
_SCANF_NAMES = frozenset(
    {"scanf", "__isoc99_scanf", "__isoc23_scanf", "fscanf", "__isoc99_fscanf", "sscanf", "__isoc99_sscanf"}
)
_ARCH64 = ("x86_64", "aarch64")


def _cwe_for(ptr: Pointer | None) -> int:
    if ptr is not None and ptr.region.kind is RegionKind.HEAP:
        return 122
    if ptr is not None and ptr.region.kind is RegionKind.FRAME:
        return 121
    return 787


def _trace_for_copy(ctx, observation, dest_pos, len_pos, dest_ptr, *, callee=None):
    sink = observation.address
    origin = common.last_writer(ctx, sink, common.argument_family(ctx, observation, dest_pos))
    length = common.last_writer(ctx, sink, common.argument_family(ctx, observation, len_pos))
    if callee is not None:
        return common.make_trace(
            ctx,
            sink,
            origin=origin,
            extent=origin,
            length=length,
            events=((sink, TraceRole.CALL),),
            callee_start=callee,
            callee_name=common.callee_name(ctx, callee),
            callee_sink=common.callee_sink_address(ctx, callee, "memcpy"),
        )
    return common.make_trace(ctx, sink, origin=origin, extent=origin, length=length)


def _plain_entry(ctx, observation):
    """The API entry for a call, following a FORTIFY check to its plain form."""
    entry = common.api_entry(ctx, observation.address)
    if entry is not None and entry.fortify is not None:
        checked = common.api_table().lookup(
            entry.fortify.checks, common.provider_families(ctx), ""
        )
        if checked is not None:
            return checked
    return entry


def _fortify_overflow(ctx, observation, entry, read):
    """A FORTIFY call whose constant length exceeds its constant object size."""
    if entry is None or entry.fortify is None or entry.fortify.object_size_argument is None:
        return None
    plain = _plain_entry(ctx, observation)
    if plain is None:
        return None
    length_pos = None
    for spec in plain.writes:
        if spec.length.argument is not None:
            length_pos = spec.length.argument
            break
    if length_pos is None:
        return None
    # Both are size_t: read them as unsigned bit patterns. An object
    # size of all ones is ``__builtin_object_size``'s "unknown", which
    # bounds nothing.
    length_value = common.value_at(read, length_pos)
    size_value = common.value_at(read, entry.fortify.object_size_argument)
    if length_value is None or size_value is None:
        return None
    length = length_value.as_constant()
    obj_size = size_value.as_constant()
    if length is None or obj_size is None:
        return None
    if obj_size == (1 << size_value.width) - 1 or length <= obj_size:
        return None
    dest_pos = plain.writes[0].position if plain.writes else 0
    return dest_pos, length_pos


def _api_copy_findings(ctx, observation):
    """COPY-001 and COPY-002 from one API copy call, when a length is present."""
    findings = []
    entry = common.api_entry(ctx, observation.address)
    if entry is None:
        return findings
    name = entry.name
    read = common.readings(ctx, observation)
    fortified = _fortify_overflow(ctx, observation, entry, read)
    if fortified is not None:
        dest_pos, len_pos = fortified
        dest_ptr = common.pointer_at(read, observation, dest_pos)
        trace = _trace_for_copy(ctx, observation, dest_pos, len_pos, dest_ptr)
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-COPY-001",
                787,
                "A fortified copy writes past the object size the compiler passed",
                Severity.HIGH,
                Confidence.HIGH,
                observation.address,
                trace,
            )
        )
        return findings
    plain = _plain_entry(ctx, observation) if entry.fortify is not None else entry
    writes = plain.writes if plain is not None else entry.writes
    for spec in writes:
        if spec.length.argument is None:
            continue
        dest_ptr = common.pointer_at(read, observation, spec.position)
        bound, _source = common.dest_bound(ctx, dest_ptr)
        if bound is None:
            continue
        length = common.value_at(read, spec.length.argument)
        if not common.write_limit_allows(read, spec):
            continue
        if not common.length_exceeds(length, bound):
            continue
        if name in COPY_002_NAMES:
            rule_id, severity, confidence = "BLINT-MS-COPY-002", Severity.HIGH, Confidence.HIGH
            title = f"A size argument exceeds the proven size of {common.object_desc(dest_ptr)}"
            cwe = 121 if dest_ptr and dest_ptr.region.kind is RegionKind.FRAME else 787
        elif name in COPY_001_NAMES or entry.fortify is not None:
            rule_id, severity, confidence = "BLINT-MS-COPY-001", Severity.HIGH, Confidence.HIGH
            title = f"A copy writes past the proven size of {common.object_desc(dest_ptr)}"
            cwe = _cwe_for(dest_ptr)
        else:
            continue
        trace = _trace_for_copy(
            ctx, observation, spec.position, spec.length.argument, dest_ptr
        )
        findings.append(
            common.make_finding(
                ctx, rule_id, cwe, title, severity, confidence, observation.address, trace
            )
        )
    return findings


def _summary_copy_findings(ctx, observation):
    """COPY-001 through a summarised helper: the callee writes a length it is given."""
    bound_callee = common.bound_callee(ctx, observation)
    if bound_callee is None:
        return []
    summary = common.call_summary(ctx, observation)
    if summary is None or summary.writes_anywhere:
        return []
    read = common.readings(ctx, observation)
    findings = []
    for position, length in sorted(summary.writes.items()):
        if length.bound != "exact":
            continue
        dest_ptr = common.pointer_at(read, observation, position)
        bound, _source = common.dest_bound(ctx, dest_ptr)
        if bound is None:
            continue
        overflow = False
        len_pos = None
        if length.constant is not None:
            overflow = length.constant + (length.offset or 0) > bound
        elif length.argument is not None:
            len_pos = length.argument
            value = common.value_at(read, length.argument)
            low = common.min_length(value)
            if low is not None and length.admits(value):
                overflow = low + length.plus + (length.offset or 0) > bound
        if not overflow:
            continue
        trace = _trace_for_copy(
            ctx, observation, position, len_pos if len_pos is not None else position, dest_ptr,
            callee=bound_callee,
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-COPY-001",
                _cwe_for(dest_ptr),
                f"A copy through a helper writes past the proven size of {common.object_desc(dest_ptr)}",
                Severity.HIGH,
                Confidence.HIGH,
                observation.address,
                trace,
            )
        )
    return findings


def _summary_bounded_findings(ctx, observation):
    """COPY-002 through a summarised helper: a size argument larger than the destination.

    A local wrapper whose summary writes at most a length it is given
    (the inline snprintf and vsnprintf the MSVC and mingw-w64 headers
    define over ``__stdio_common_vsprintf``) may write that many bytes,
    so a size argument past the destination's proven extent is the same
    defect as passing it to the library function itself.
    """
    bound_callee = common.bound_callee(ctx, observation)
    if bound_callee is None or common.api_entry(ctx, observation.address) is not None:
        # A wrapper read as the library function it forwards to is the
        # API copy rule's call.
        return []
    # The helper's own summary, before the caller's format gate: a format
    # the gate cannot prove constant (MSVC ARM64 /Od leaves literals in
    # the writable .data section) may add %n writes, but never lifts the
    # bound the helper puts on its destination.
    summary = ctx.summaries.get(bound_callee)
    if summary is None or summary.writes_anywhere:
        return []
    read = common.readings(ctx, observation)
    findings = []
    for position, length in sorted(summary.writes.items()):
        if length.bound != "at-most" or length.argument is None or length.constant is not None:
            continue
        dest_ptr = common.pointer_at(read, observation, position)
        bound, _source = common.dest_bound(ctx, dest_ptr)
        if bound is None:
            continue
        value = common.value_at(read, length.argument)
        low = common.min_length(value)
        if low is None or not length.admits(value) or low + length.plus + (length.offset or 0) <= bound:
            continue
        trace = _trace_for_copy(
            ctx, observation, position, length.argument, dest_ptr, callee=bound_callee
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-COPY-002",
                121 if dest_ptr and dest_ptr.region.kind is RegionKind.FRAME else 787,
                f"A size argument exceeds the proven size of {common.object_desc(dest_ptr)}",
                Severity.HIGH,
                Confidence.HIGH,
                observation.address,
                trace,
            )
        )
    return findings


# -- inlined copies --------------------------------------------------------------


def _frame_piece(ctx, offset: int):
    """The frame object a store at ``offset`` belongs to, for run grouping."""
    frame = ctx.frame
    if frame is None:
        return None
    verified = frame.verified_object_containing(offset)
    if verified is not None:
        return verified
    return frame.object_containing(offset)


def _inline_copy_findings(ctx):
    """Inlined copies: a run of wide stores covering more than the bound.

    Vector moves, ``rep movsb`` and pair stores the compiler emitted
    instead of a copy call are copies of their total width. A run is
    consecutive wide stores into one frame object with no call or
    branch between them; the compiler may emit the chunks out of
    order, so the run's span is their whole extent, checked against
    the bound of the object the lowest chunk starts in. A loop body
    copies one element at a time at a computed offset, which never
    forms a constant-offset run, and a scalar field write is narrower
    than a copy chunk and never joins one.
    """
    findings = []
    analysis = ctx.analysis
    if analysis is None or analysis.fixed_point is None or ctx.frame is None:
        return findings
    fx = analysis.fixed_point
    from blint.lib.memsafe import domain
    from blint.lib.memsafe.replay import _step_replay
    from blint.lib.memsafe.state import Region
    from blint.lib.memsafe.transfer import _resolve_address

    def frame_pointer(offset: int) -> Pointer:
        bits = fx.ctx.ptr_width
        return Pointer(
            Region(RegionKind.FRAME),
            domain.constant(offset & ((1 << bits) - 1), bits),
        )

    def bound_at(start: int):
        bound, _source = common.dest_bound(ctx, frame_pointer(start))
        return bound

    runs: list[dict] = []
    direct: list[tuple[int, int, int, int]] = []
    active = None
    # Registers a load in this block filled: a copy chunk stores one
    # of them, a save or a spill stores an entry value instead, so
    # only loaded sources join a copy run.
    loaded: set[str] = set()

    def flush():
        nonlocal active
        if active is not None:
            runs.append(active)
            active = None

    for block in sorted(fx.entry_states):
        loaded.clear()
        state = fx.entry_states[block].copy()
        first, last = fx.blocks[block]
        for index in range(first, last + 1):
            ins = fx.instructions[index]
            if ins.kind in (
                InstructionKind.CALL,
                InstructionKind.INDIRECT_CALL,
                InstructionKind.COND_BRANCH,
                InstructionKind.RETURN,
                InstructionKind.JUMP,
                InstructionKind.INDIRECT_JUMP,
            ):
                flush()
                loaded.clear()
            address_regs = {
                reg.family
                for mem0 in ins.memory
                for reg in (mem0.base, mem0.index, mem0.offset_register)
                if reg is not None
            }
            stored_families = {
                reg.family
                for reg in ins.regs_read
                if not reg.implicit and reg.family not in address_regs
            }
            for mem in ins.memory:
                if mem.direction not in (MemoryDirection.WRITE, MemoryDirection.READ_WRITE):
                    continue
                if mem.base is not None and mem.base.implicit:
                    continue
                if mem.width is None and mem.count_register is None:
                    continue
                try:
                    ptr = _resolve_address(state, mem, fx.ctx)
                except Exception:
                    flush()
                    continue
                if ptr.region.kind is not RegionKind.FRAME:
                    flush()
                    continue
                offset = ptr.offset.signed_constant()
                if offset is None:
                    flush()
                    continue
                if mem.count_register is not None:
                    # rep movsb and kin: one instruction copies the count.
                    count_value = state.read_register(mem.count_register.family)
                    count = common.const_value(count_value) if count_value is not None else None
                    piece = _frame_piece(ctx, offset)
                    if piece is not None and count is not None:
                        bound = bound_at(piece.start)
                        if bound is not None and (offset - piece.start) + count > bound:
                            direct.append(
                                (ins.address, piece.start, (offset - piece.start) + count, bound)
                            )
                    flush()
                    continue
                width = int(mem.width or 0)
                if width < max(8, fx.ctx.ptr_width // 8) or not (stored_families & loaded):
                    flush()
                    continue
                piece = _frame_piece(ctx, offset)
                piece_key = piece.start if piece is not None else None
                if (
                    active is not None
                    and (piece_key is None or active["piece"] is None or piece_key == active["piece"])
                    and offset <= active["end"]
                    and offset + width >= active["start"]
                ):
                    active["start"] = min(active["start"], offset)
                    active["end"] = max(active["end"], offset + width)
                    active["address"] = ins.address
                    if active["piece"] is None:
                        active["piece"] = piece_key
                else:
                    flush()
                    active = {
                        "piece": piece_key,
                        "start": offset,
                        "end": offset + width,
                        "address": ins.address,
                    }
            written = {
                reg.family for reg in ins.regs_written if not reg.implicit
            }
            if any(
                mem.direction in (MemoryDirection.READ, MemoryDirection.READ_WRITE)
                for mem in ins.memory
            ):
                loaded |= written
            else:
                loaded -= written
            _step_replay(state, ins, fx, block, fx.call_names)
        flush()
    flush()
    findings.extend(direct)
    for run in runs:
        bound = bound_at(run["start"])
        span = run["end"] - run["start"]
        if bound is not None and span > bound:
            findings.append((run["address"], run["start"], span, bound))
    out = []
    seen = set()
    for address, start, span, bound in findings:
        key = (address, start)
        if key in seen:
            continue
        seen.add(key)
        trace = common.make_trace(
            ctx, address, origin=address, extent=address, length=address,
            events=((address, TraceRole.LENGTH),),
        )
        out.append(
            common.make_finding(
                ctx,
                "BLINT-MS-COPY-001",
                121,
                "An inlined copy writes past the proven size of a stack buffer",
                Severity.HIGH,
                Confidence.HIGH,
                address,
                trace,
            )
        )
    return out


# -- unbounded copies ------------------------------------------------------------


def _const_string(ctx, ptr):
    """The immutable bytes at a constant data address, when the view proves them."""
    if ptr is None or ctx.memory is None:
        return None
    if ptr.region.kind not in (RegionKind.DATA, RegionKind.RODATA):
        return None
    offset = ptr.offset.signed_constant()
    if offset is None or not isinstance(ptr.region.key, int):
        return None
    address = ptr.region.key + offset
    # immutable_bytes answers for one exact size at a time and only
    # where the bytes cannot change at run time (read-only ranges,
    # RELRO and .got words with no pending relocation). Grow the
    # window until the terminator is inside it.
    for size in (*range(1, 65), 96, 128, 192, 256, 384, 512, 768, 1024):
        data = ctx.memory.immutable_bytes(address, size)
        if data is None:
            continue
        end = data.find(b"\x00")
        if end >= 0:
            return data[:end]
    return None


def _string_fits(ctx, ptr, bound, *, extra=1):
    """Whether a constant source string fits ``bound`` bytes with its terminator."""
    text = _const_string(ctx, ptr)
    return text is not None and len(text) + extra <= bound


_SPEC_RE = re.compile(rb"%[-+ #0']*(\d+)?(?:\.\d+)?[hlLqjztZ]*[diouxXeEfFgGaAcsp]")


def _scanf_findings(ctx, observation, entry, read):
    """An unbounded ``%s`` conversion by its width, when the format is constant."""
    findings = []
    if entry is None:
        return findings
    format_pos = next(
        (pos for pos, role in entry.roles.items() if role == "format"), None
    )
    if format_pos is None:
        return findings
    fmt_ptr = common.pointer_at(read, observation, format_pos)
    fmt = _const_string(ctx, fmt_ptr)
    if fmt is None:
        return findings
    # Walk conversions in order; only %s conversions write buffers.
    conversions = []
    index = 0
    raw = fmt
    while index < len(raw):
        if raw[index:index + 1] != b"%":
            index += 1
            continue
        if raw[index:index + 2] == b"%%":
            index += 2
            continue
        match = _SPEC_RE.match(raw, index)
        if match is None:
            index += 1
            continue
        conversions.append((match.group(1), raw[match.end() - 1:match.end()]))
        index = match.end()
    vararg = format_pos + 1
    s_index = 0
    for width, letter in conversions:
        if letter != b"s":
            vararg += 1
            continue
        dest_ptr = common.pointer_at(read, observation, vararg)
        bound, _src = common.dest_bound(ctx, dest_ptr)
        vararg += 1
        if bound is None:
            continue
        limit = int(width) if width else None
        if limit is None or limit + 1 > bound:
            trace = common.make_trace(
                ctx, observation.address, origin=observation.address,
                extent=observation.address,
                events=((fmt_ptr.address if hasattr(fmt_ptr, "address") else observation.address, TraceRole.FORMAT),),
            )
            findings.append(
                common.make_finding(
                    ctx,
                    "BLINT-MS-COPY-003",
                    120,
                    "An unbounded scanf conversion writes into a fixed buffer",
                    Severity.MEDIUM,
                    Confidence.MEDIUM,
                    observation.address,
                    trace,
                )
            )
        s_index += 1
    return findings


def _unbounded_findings(ctx, observation):
    """COPY-003: an unbounded copy into a fixed object from a source that may not fit."""
    findings = []
    entry = common.api_entry(ctx, observation.address)
    if entry is None:
        return findings
    name = entry.name
    plain = _plain_entry(ctx, observation)
    checked = plain.name if plain is not None else name
    read = common.readings(ctx, observation)
    if name in _SCANF_NAMES or checked in _SCANF_NAMES:
        return _scanf_findings(ctx, observation, plain or entry, read)
    if checked not in _UNBOUNDED and name not in _UNBOUNDED:
        return findings
    dest_pos = 0
    for spec in (plain.writes if plain else entry.writes):
        dest_pos = spec.position
        break
    dest_ptr = common.pointer_at(read, observation, dest_pos)
    bound, _src = common.dest_bound(ctx, dest_ptr)
    if bound is None:
        return findings
    if checked in ("strcpy", "strcat"):
        src_ptr = common.pointer_at(read, observation, 1)
        if _string_fits(ctx, src_ptr, bound):
            return findings
    elif checked in ("sprintf", "vsprintf"):
        fmt_pos = 1
        if plain is not None and plain.format is not None:
            fmt_pos = plain.format.argument
        fmt_ptr = common.pointer_at(read, observation, fmt_pos)
        fmt = _const_string(ctx, fmt_ptr)
        if fmt is not None and b"%" not in fmt.replace(b"%%", b"") and len(fmt) + 1 <= bound:
            return findings
    trace = _trace_for_copy(ctx, observation, dest_pos, dest_pos, dest_ptr)
    findings.append(
        common.make_finding(
            ctx,
            "BLINT-MS-COPY-003",
            120,
            f"An unbounded copy writes into {common.object_desc(dest_ptr)}",
            Severity.MEDIUM,
            Confidence.MEDIUM,
            observation.address,
            trace,
        )
    )
    return findings


# -- source-length copies ---------------------------------------------------------


_STRLEN_NAMES = frozenset({"strlen", "__strlen_chk", "strnlen"})


def _same_pointer(left, right) -> bool:
    return (
        left is not None
        and right is not None
        and left.region.kind == right.region.kind
        and left.region.key == right.region.key
        and left.offset.signed_constant() is not None
        and left.offset.signed_constant() == right.offset.signed_constant()
    )


# The blocks whose replayed states one function's chains keep.
_REPLAYED_BLOCKS = 16


def _block_replay(ctx, fx, block):
    """The shared replay of one block, for the definition chains of one function.

    The rules start a chain at every access and argument they look at,
    and each chain reads states at instruction after instruction.
    """
    cached = getattr(ctx, "_block_replays", None)
    if cached is None or cached[0] is not fx:
        cached = (fx, {})
        with contextlib.suppress(Exception):
            object.__setattr__(ctx, "_block_replays", cached)
    replays = cached[1]
    replay = replays.pop(block, None) or BlockReplay(fx, block)
    # The most recently used block goes last, and the first one is dropped.
    replays[block] = replay
    if len(replays) > _REPLAYED_BLOCKS:
        del replays[next(iter(replays))]
    return replay


def _slot_survives_call(fx, replay, index: int, slot: int) -> bool:
    """Whether the engine keeps a frame slot's content across one call.

    The fixed point forgets a slot a callee may write (its address
    escaped, or the call is conservative about the frame); only a
    slot holding the same content before and after the call keeps
    its definition from before it. A slot the state holds nothing for,
    such as one that joined NULL with a heap pointer, is asked about
    with a cell of its own that the call either forgets or leaves.
    """
    from blint.lib.memsafe.replay import _step_replay
    from blint.lib.memsafe.state import _canonical_offset, unknown

    before = replay.before(index)
    after = replay.after(index)
    if before is None or after is None:
        return False
    key = _canonical_offset(slot, fx.ctx.ptr_width)
    held = {cell_key: cell for cell_key, cell in before.frame_slots.items() if cell_key[0] == key}
    if not held:
        ins = fx.instructions[index]
        width = max(1, fx.ctx.ptr_width // 8)
        probe = before.copy()
        probe.write_frame_slot(slot, width, unknown(fx.ctx.ptr_width))
        _step_replay(probe, ins, fx, fx.block_of(ins.address), fx.call_names)
        return (key, width) in probe.frame_slots
    return all(after.frame_slots.get(cell_key) == cell for cell_key, cell in held.items())


_ARITH_PREFIXES = ("add", "sub", "imul", "mul", "shl", "shr", "sar", "lsl", "lsr", "asr", "inc", "dec", "neg")
_UNKNOWN = ("unknown", None)
# A walk that came back to a block it is already inside: that path
# adds no definition of its own, the other paths decide.
_CYCLE = ("cycle", None)
# A path on which the value is the constant zero: with ``null_neutral``
# it adds no definition either, since freeing or releasing NULL does
# nothing in any allocator family.
_NULL = ("null", None)


def _constant_written(fx, replay, index: int, family=None, slot=None):
    """The constant one instruction leaves in a register or frame slot, if any."""
    from blint.lib.memsafe import domain

    state = replay.after(index)
    if state is None:
        return None
    if family is not None:
        cell = state.registers.get(family)
    else:
        width = max(1, fx.ctx.ptr_width // 8)
        cell = state.read_frame_slot(slot, width)
    if isinstance(cell, domain.Value):
        return cell.as_constant()
    return None


def _is_adjustment(ins) -> bool:
    """Whether an instruction adjusts a value rather than moving it."""
    if ins.mnemonic.startswith(_ARITH_PREFIXES):
        return True
    if ins.mnemonic != "lea":
        return False
    operands = list(ins.memory)
    if getattr(ins, "address_operand", None) is not None:
        operands.append(ins.address_operand)
    return any(mem.displacement != 0 or mem.index is not None for mem in operands)


def _backward_chain(
    ctx,
    sink_address,
    family,
    *,
    stop_at=None,
    preserve=frozenset(),
    stop_arith=False,
    find_arith=None,
    null_neutral=False,
):
    """Walk a value's definition chain backwards from one register.

    Returns ``("call", address)`` when the chain reaches a call's
    return register, ``("slot", offset)`` when it reaches a frame
    slot load, ``("register", family, index)`` when the walk budget
    or the function's entry ends it, else ``("unknown", None)``.
    Moves between registers are followed; a load switches the chain
    to its slot.

    The answer holds on every path to the sink: at a block with
    several predecessors the walk follows each, and the chain stands
    only when all of them reach the same definition (a path that
    loops back into a block the walk is inside adds nothing). A slot
    is carried across a call only when the engine kept it there.
    With ``stop_at`` the walk ends at that instruction, and a path
    that never meets it makes the answer unknown. ``find_arith`` is a
    predicate over instructions: the first definition it accepts ends
    the walk as ``("arith", address)``. A constant definition ends a
    path as unknown, except that with ``null_neutral`` a zero is a
    path that adds nothing (the other paths decide).
    """
    fx = ctx.analysis.fixed_point  # type: ignore[union-attr]
    stop = fx.index_of.get(sink_address)
    if stop is None or family is None:
        return _UNKNOWN
    block = fx.block_of(sink_address)
    if block is None:
        return _UNKNOWN
    budget = [400]
    result = _chain_from(
        ctx, fx, block, stop - 1, family, None, frozenset({block}), budget,
        stop_at=stop_at, preserve=preserve, stop_arith=stop_arith, find_arith=find_arith,
        null_neutral=null_neutral,
    )
    return _UNKNOWN if result in (_CYCLE, _NULL) else result


def _chain_from(
    ctx,
    fx,
    block,
    index,
    current,
    slot,
    inside,
    budget,
    *,
    stop_at,
    preserve,
    stop_arith,
    find_arith,
    null_neutral,
):
    """One block's part of :func:`_backward_chain`, from ``index`` back."""
    from blint.lib.memsafe.transfer import _resolve_address

    first = fx.blocks[block][0]
    replay = _block_replay(ctx, fx, block)
    while index >= first:
        budget[0] -= 1
        if budget[0] < 0:
            return _UNKNOWN
        ins = fx.instructions[index]
        index -= 1
        if stop_at is not None and ins.address == stop_at:
            if slot is not None:
                return ("slot", slot)
            return ("register", current, index + 1)
        if ins.kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL):
            if slot is not None:
                # A slot keeps its definition across a call only when
                # the engine shows the callee left it alone.
                if _slot_survives_call(fx, replay, index + 1, slot):
                    continue
                return _UNKNOWN
            if current in preserve:
                # A callee-saved register keeps its value by the ABI:
                # the definition is further back.
                continue
            return ("call", ins.address)
        if slot is not None:
            # Looking for the store that filled the slot.
            state = replay.before(index + 1)
            if state is None:
                continue
            for mem in ins.memory:
                if mem.direction not in (MemoryDirection.WRITE, MemoryDirection.READ_WRITE):
                    continue
                try:
                    ptr = _resolve_address(state, mem, fx.ctx)
                except Exception:
                    continue
                if ptr.region.kind is not RegionKind.FRAME:
                    continue
                if ptr.offset.signed_constant() != slot:
                    continue
                address_regs = {
                    reg.family
                    for reg in (mem.base, mem.index, mem.offset_register)
                    if reg is not None
                }
                sources = [
                    reg.family
                    for reg in ins.regs_read
                    if not reg.implicit and reg.family not in address_regs
                ]
                if null_neutral and _constant_written(fx, replay, index + 1, slot=slot) == 0:
                    # ``mov qword ptr [rbp - 8], 0`` and ``str xzr, [sp, #8]``.
                    return _NULL
                if len(sources) != 1:
                    # A store of an immediate or of a computed value:
                    # the chain has no register to follow.
                    return _UNKNOWN
                current = sources[0]
                slot = None
            continue
        if not any(reg.family == current and not reg.implicit for reg in ins.regs_written):
            continue
        if find_arith is not None and find_arith(ins):
            return ("arith", ins.address)
        if stop_arith and _is_adjustment(ins):
            # The length was adjusted after the call that produced
            # it (``strlen(s) + 1`` is not the source's length).
            return _UNKNOWN
        constant = _constant_written(fx, replay, index + 1, family=current)
        if constant is not None:
            # ``xor eax, eax``, ``mov w0, #0``, a load of a constant:
            # the value is defined here, not moved from anywhere.
            return _NULL if null_neutral and constant == 0 else _UNKNOWN
        reads = [reg for reg in ins.regs_read if not reg.implicit]
        if len(reads) == 1 and not ins.memory and not ins.immediates:
            if reads[0].family == current:
                if ins.mnemonic.startswith(("mov", "uxt", "sxt")):
                    # ``mov eax, eax`` and the extensions keep the
                    # value (widened): the definition is further back.
                    continue
                # An operation on the register itself (``neg``,
                # ``not``): a new value, not a move.
                return _UNKNOWN
            current = reads[0].family
            continue
        state = replay.before(index + 1)
        found_slot = None
        if state is not None:
            for mem in ins.memory:
                if mem.direction not in (MemoryDirection.READ, MemoryDirection.READ_WRITE):
                    continue
                try:
                    ptr = _resolve_address(state, mem, fx.ctx)
                except Exception:
                    continue
                if ptr.region.kind is RegionKind.FRAME:
                    found_slot = ptr.offset.signed_constant()
        if found_slot is None:
            return _UNKNOWN
        slot = found_slot
    predecessors = fx.predecessors.get(block, ())
    if not predecessors:
        # The function's entry.
        if stop_at is not None:
            return _UNKNOWN
        if slot is not None:
            return ("slot", slot)
        return ("register", current, first)
    answers = set()
    for predecessor in predecessors:
        if predecessor in inside:
            answers.add(_CYCLE)
            continue
        answer = _chain_from(
            ctx, fx, predecessor, fx.blocks[predecessor][1], current, slot,
            inside | {predecessor}, budget,
            stop_at=stop_at, preserve=preserve, stop_arith=stop_arith, find_arith=find_arith,
            null_neutral=null_neutral,
        )
        if answer == _UNKNOWN:
            return _UNKNOWN
        answers.add(answer[:2])
    neutral = answers & {_CYCLE, _NULL}
    answers -= neutral
    if not answers:
        return _NULL if _NULL in neutral else _CYCLE
    if len(answers) != 1:
        return _UNKNOWN
    (answer,) = answers
    if answer[0] == "register":
        return ("register", answer[1], first)
    return answer


def _pointer_at_chain_end(ctx, chain, at_address):
    """The pointer a definition chain holds in the state at ``at_address``."""
    from blint.lib.memsafe import domain
    from blint.lib.memsafe.replay import state_before
    from blint.lib.memsafe.transfer import promote_base

    fx = ctx.analysis.fixed_point  # type: ignore[union-attr]
    state = state_before(fx, at_address)
    if state is None:
        return None
    if chain[0] == "slot":
        width = max(1, fx.ctx.ptr_width // 8)
        cell = state.read_frame_slot(int(chain[1]), width)
        if isinstance(cell, Pointer):
            return cell
        if isinstance(cell, domain.Value):
            # A pristine parameter value stored in the slot names
            # that parameter's object at offset zero; a constant
            # names mapped memory at that address.
            source = cell.param_source
            if (
                source is not None
                and cell.is_unknown
                and fx.ctx.parameters.get(source) == cell
            ):
                from blint.lib.memsafe.state import Region

                return Pointer(
                    Region(RegionKind.PARAM, source),
                    domain.constant(0, fx.ctx.ptr_width),
                )
            amount = cell.as_constant()
            if amount is not None:
                from blint.lib.memsafe.state import Region

                return Pointer(
                    Region(RegionKind.DATA, amount),
                    domain.constant(0, fx.ctx.ptr_width),
                )
        return None
    if chain[0] == "register":
        family = str(chain[1])
        content = state.registers.get(family)
        if isinstance(content, Pointer):
            return content
        return promote_base(state, family, fx.ctx)
    return None


def _whole_strlen(length) -> bool:
    """Whether a length can still be anything a strlen returns: no check bounded it."""
    if length.is_unknown:
        return True
    reading = length.unsigned_reading()
    return reading is not None and reading[1] >= (1 << (length.width - 1)) - 1


def _source_length_findings(ctx, observation):
    """COPY-004: a copy length measured from the source string itself."""
    entry = common.api_entry(ctx, observation.address)
    if entry is None:
        return []
    name = entry.name
    if name not in ("strncpy", "strncat", "memcpy", "memmove", "__strncpy_chk", "__strncat_chk"):
        return []
    read = common.readings(ctx, observation)
    length_pos = next(
        (pos for pos, role in entry.roles.items() if role == "length"), None
    )
    if length_pos is None:
        for spec in entry.writes:
            if spec.length.argument is not None:
                length_pos = spec.length.argument
                break
    if length_pos is None:
        return []
    length = common.value_at(read, length_pos)
    if length is None:
        return []
    if not _whole_strlen(length):
        # A check that still lets the length past the destination is none.
        bound, _source = common.dest_bound(ctx, common.pointer_at(read, observation, 0))
        reading = length.unsigned_reading()
        if bound is None or reading is None or reading[1] <= bound:
            return []
    src_pos = next((pos for pos, role in entry.roles.items() if role == "source"), 1)
    src_ptr = common.pointer_at(read, observation, src_pos)
    # The length's own chain: it must come from a strlen-family call.
    len_family = common.argument_family(ctx, observation, length_pos)
    chain = _backward_chain(ctx, observation.address, len_family, stop_arith=True)
    if chain[0] != "call":
        return []
    strlen_obs = common.observations_by_address(ctx).get(int(chain[1]))
    if strlen_obs is None or common.bare(strlen_obs.call_name) not in _STRLEN_NAMES:
        # The call name resolves through the import tables on some
        # builds; the entry name is the canonical spelling.
        other_entry = common.api_entry(ctx, strlen_obs.address) if strlen_obs else None
        if other_entry is None or other_entry.name not in _STRLEN_NAMES:
            return []
    other_read = common.readings(ctx, strlen_obs)
    other_src = common.pointer_at(other_read, strlen_obs, 0)
    if other_src is None:
        return []
    if _same_pointer(other_src, src_ptr):
        matched = src_ptr
    else:
        # The copy's source register was reloaded after the call from
        # a slot the call's conservative effect forgot; its chain
        # back to the state before the strlen call names the string.
        src_family = common.argument_family(ctx, observation, src_pos)
        src_chain = _backward_chain(
            ctx, observation.address, src_family, stop_at=strlen_obs.address
        )
        matched = _pointer_at_chain_end(ctx, src_chain, strlen_obs.address)
        if not _same_pointer(other_src, matched):
            return []
    trace = _trace_for_copy(ctx, observation, 0, length_pos, matched)
    return [
        common.make_finding(
            ctx,
            "BLINT-MS-COPY-004",
            805,
            "A copy length is measured from the source string",
            Severity.MEDIUM,
            Confidence.MEDIUM,
            observation.address,
            trace,
        )
    ]


def detect_copy_001(ctx: FunctionContext):
    findings = []
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        findings.extend(
            f for f in _api_copy_findings(ctx, observation) if f.rule_id == "BLINT-MS-COPY-001"
        )
        findings.extend(_summary_copy_findings(ctx, observation))
    findings.extend(_inline_copy_findings(ctx))
    # One rule, one address: an API copy and its inline reading of the
    # same store never both stand.
    seen = set()
    out = []
    for finding in findings:
        if finding.address in seen:
            continue
        seen.add(finding.address)
        out.append(finding)
    return out


def detect_copy_002(ctx: FunctionContext):
    findings = []
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        for finding in _api_copy_findings(ctx, observation):
            if finding.rule_id == "BLINT-MS-COPY-002":
                findings.append(finding)
        findings.extend(_summary_bounded_findings(ctx, observation))
    return findings


def detect_copy_003(ctx: FunctionContext):
    findings = []
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        findings.extend(_unbounded_findings(ctx, observation))
    return findings


def detect_copy_004(ctx: FunctionContext):
    findings = []
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        findings.extend(_source_length_findings(ctx, observation))
    return findings
