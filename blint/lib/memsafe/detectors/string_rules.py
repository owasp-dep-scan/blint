"""D8: string lengths, termination, pointer-sized sizes and overlaps.

STR-001 follows the allocation size back to the ``strlen`` that
measured the copied string, through the all-paths chain, so a size
of ``strlen(s) + 1`` (an adjustment on the chain) stays silent.
STR-002 walks the enumerated paths: a buffer a non-terminating fill
left unterminated, then read as a string on that path, with no
terminating store, zeroing fill or summarised terminator between.
SIZE-001 fires only where the destination bound is proven larger
than a pointer. COPY-005 reports an overlap only where both
pointers are proven into the same object at proven offsets.
"""

from __future__ import annotations

import re

from blint.lib.memsafe.detectors import common
from blint.lib.memsafe.detectors.copy_rules import (
    _STRLEN_NAMES,
    _backward_chain,
    _plain_entry,
    _pointer_at_chain_end,
    _same_pointer,
)
from blint.lib.memsafe.effects import terminated_positions
from blint.lib.memsafe.isa.model import InstructionKind, MemoryDirection
from blint.lib.memsafe.model import Confidence, Severity, TraceRole
from blint.lib.memsafe.registry import FunctionContext
from blint.lib.memsafe.replay import replay_paths
from blint.lib.memsafe.state import Pointer, RegionKind
from blint.lib.memsafe.transfer import _resolve_address

_MAX_PATHS = 32

_FILL_READS = frozenset({"read", "pread", "recv", "recvfrom", "readlink"})
_FILL_COPIES = frozenset({"strncpy", "__strncpy_chk"})
# The Microsoft bounded printfs, which write no terminator when the text
# fills the buffer, by the position of their length.
_FILL_PRINTS = {"_snprintf": 1, "_vsnprintf": 1}
_SIZE_NAMES = frozenset(
    {
        "memcpy",
        "memmove",
        "memset",
        "bcopy",
        "strncpy",
        "strncat",
        "stpncpy",
        "__memcpy_chk",
        "__memmove_chk",
        "__memset_chk",
        "__strncpy_chk",
        "__strncat_chk",
        "__aeabi_memcpy",
        "__aeabi_memcpy4",
        "__aeabi_memcpy8",
        "__aeabi_memmove",
        "__aeabi_memmove4",
        "__aeabi_memmove8",
        "__aeabi_memset",
        "__aeabi_memset4",
        "__aeabi_memset8",
    }
)
_COPY_005_NAMES = frozenset(
    {"memcpy", "strcpy", "strncpy", "__memcpy_chk", "__strcpy_chk", "__strncpy_chk"}
)
_SPRINTF_005_NAMES = frozenset({"sprintf", "snprintf", "_snprintf", "__sprintf_chk", "__snprintf_chk"})
# Calls that read a C string at the named argument position.
_STRING_ARG0 = frozenset(
    {"strlen", "strnlen", "strcmp", "strncmp", "strchr", "strrchr", "strstr", "strpbrk", "puts"}
)
_STRING_ARG1 = frozenset({"strcpy", "strncpy", "strcat", "strncat", "memcpy"})


def _object_id(ctx: FunctionContext, ptr: Pointer | None, *, variable: bool = False):
    """A fine-grained object identity for one pointer, or None.

    The frame region alone names every local, so a frame pointer
    identifies by the verified object (or layout piece) holding its
    constant offset; an unknown offset names its region only when
    the offset is a known constant.

    ``variable`` widens a frame pointer to the whole variable the
    access partition pieces belong to (the lowest containing piece,
    or a debug-info local): the terminating store at ``name[31]``
    starts a piece of its own inside ``name``. The precise form
    (the highest containing piece) is the one overlap proof uses,
    so two neighbouring stack buffers never read as one object.
    """
    if ptr is None:
        return None
    kind = ptr.region.kind
    if kind is RegionKind.FRAME:
        offset = ptr.offset.signed_constant()
        if offset is None:
            return None
        if ctx.frame is not None:
            verified = ctx.frame.verified_object_containing(offset)
            if verified is not None:
                return ("frame", verified.start)
            for start, extent, _name, _line in ctx.frame.dwarf_locals:
                if extent is not None and start <= offset < start + extent:
                    return ("frame", start)
            containing = []
            for obj in ctx.frame.objects:
                end = obj.start + obj.extent if obj.extent is not None else None
                if end is None and obj.bound is not None:
                    end = obj.start + obj.bound
                if end is not None and obj.start <= offset < end:
                    containing.append(obj.start)
            if containing:
                return ("frame", min(containing) if variable else max(containing))
        return ("frame", offset)
    if kind is RegionKind.HEAP:
        return ("heap", ptr.region.key) if isinstance(ptr.region.key, int) else None
    if kind is RegionKind.DATA:
        # The region key is only an anchor (an AArch64 ``adrp`` page
        # names every object on it): the object is the sized symbol
        # holding the address, and without one there is no identity.
        if not isinstance(ptr.region.key, int):
            return None
        offset = ptr.offset.signed_constant()
        if offset is None:
            return None
        start = _data_symbol_start(ctx, ptr.region.key + offset)
        return ("data", start) if start is not None else None
    if kind is RegionKind.PARAM:
        return ("param", ptr.region.key)
    return None


def _data_symbols(ctx: FunctionContext):
    """Sorted ``(start, end)`` of the binary's sized ELF symbols, cached per binary."""
    provider = ctx.summary_provider
    cached = getattr(provider, "_data_symbol_spans", None)
    if cached is not None:
        return cached
    spans: list[tuple[int, int]] = []
    parsed = ctx.parsed_obj
    try:
        import lief

        if isinstance(parsed, lief.ELF.Binary):
            for symbol in parsed.symbols:
                size = int(symbol.size)
                if size <= 0 or not symbol.name:
                    continue
                if symbol.type == lief.ELF.Symbol.TYPE.TLS:
                    continue
                start = int(symbol.value)
                spans.append((start, start + size))
    except Exception:
        spans = []
    spans.sort()
    try:
        object.__setattr__(provider, "_data_symbol_spans", spans)
    except Exception:
        pass
    return spans


def _data_symbol_start(ctx: FunctionContext, address: int) -> int | None:
    """The start of the largest sized symbol holding ``address``, or None."""
    import bisect

    spans = _data_symbols(ctx)
    if not spans:
        return None
    best = None
    index = bisect.bisect_right(spans, (address, float("inf")))
    # Symbols are few around one address; walk back over the starts
    # at or below it and keep the widest one that holds it.
    for start, end in reversed(spans[max(0, index - 64):index]):
        if start <= address < end and (best is None or end - start > best[1] - best[0]):
            best = (start, end)
    return best[0] if best is not None else None


def _max_length(value) -> int | None:
    if value is None:
        return None
    reading = value.unsigned_reading()
    return reading[1] if reading is not None else None


def _proven_extent(ctx: FunctionContext, ptr: Pointer | None) -> int | None:
    """Bytes writable from ``ptr`` by a proven extent, else None.

    The saved-register fallback bound is never smaller than the real
    object, so it cannot prove a length reaches the object's end
    (STR-002) or that an object is larger than a pointer (SIZE-001
    on a frame slot): only a verified extent, a debug-info local, a
    symbol extent or an allocation size proves either.
    """
    if ptr is None:
        return None
    offset = ptr.offset.signed_constant()
    if offset is None:
        return None
    if ptr.region.kind is RegionKind.FRAME and ctx.frame is not None:
        verified = ctx.frame.verified_object_containing(offset)
        if verified is not None and verified.extent is not None:
            return verified.start + verified.extent - offset
        for start, extent, _name, _line in ctx.frame.dwarf_locals:
            if extent is not None and start <= offset < start + extent:
                return start + extent - offset
        return None
    bound, _source = common.dest_bound(ctx, ptr)
    if bound is None:
        return None
    if ptr.region.kind is RegionKind.HEAP:
        return bound
    if ptr.region.kind is RegionKind.DATA and isinstance(ptr.region.key, int):
        from blint.lib.memsafe.frames import data_object_extent

        if ctx.parsed_obj is not None:
            extent, _src = data_object_extent(ctx.parsed_obj, ptr.region.key)
            if extent is not None:
                return extent - offset if offset >= 0 else None
    return None


# -- STR-001 ---------------------------------------------------------------------


def _strlen_source(ctx: FunctionContext, observation, position: int):
    """(strlen address, its string pointer) a size argument came from."""
    family = common.argument_family(ctx, observation, position)
    if family is None:
        return None
    chain = _backward_chain(ctx, observation.address, family, stop_arith=True)
    if chain[0] != "call":
        return None
    strlen_obs = common.observations_by_address(ctx).get(int(chain[1]))
    if strlen_obs is None:
        return None
    entry = common.api_entry(ctx, strlen_obs.address)
    if entry is None or entry.name not in _STRLEN_NAMES:
        if common.bare(strlen_obs.call_name) not in _STRLEN_NAMES:
            return None
    src = common.pointer_at(common.readings(ctx, strlen_obs), strlen_obs, 0)
    return strlen_obs, src


def _copy_source_matches(ctx, copy_obs, src_pos: int, strlen_obs, strlen_src) -> bool:
    read = common.readings(ctx, copy_obs)
    src_ptr = common.pointer_at(read, copy_obs, src_pos)
    if _same_pointer(src_ptr, strlen_src):
        return True
    family = common.argument_family(ctx, copy_obs, src_pos)
    if family is None:
        return False
    chain = _backward_chain(ctx, copy_obs.address, family, stop_at=strlen_obs.address)
    matched = _pointer_at_chain_end(ctx, chain, strlen_obs.address)
    return _same_pointer(matched, strlen_src)


# Copies that always write the source's terminator after its bytes.
_TERMINATING_COPIES = frozenset({"strcpy", "stpcpy", "strcat"})
# Copies whose length argument says how many bytes land.
_LENGTH_COPIES = frozenset({"memcpy", "memmove", "mempcpy", "strncpy", "stpncpy"})


def _format_layout(ctx: FunctionContext, observation):
    """(format position, first variadic position) of a formatted call.

    Read from the call's own table entry, not the plain form a
    FORTIFY entry checks: ``__sprintf_chk`` takes its format and
    variadic arguments two positions later than ``sprintf``.
    """
    entry = common.api_entry(ctx, observation.address)
    if entry is None:
        return None
    fmt_pos = next((pos for pos, role in sorted(entry.roles.items()) if role == "format"), None)
    if fmt_pos is None:
        return None
    vararg = next(
        (pos for pos, role in sorted(entry.roles.items()) if role == "variadic"), fmt_pos + 1
    )
    return fmt_pos, vararg


def _vararg_pointer(ctx: FunctionContext, observation, read, position: int, first_variadic: int):
    """The pointer an unnamed argument holds, from its register or its stack slot.

    Apple arm64 passes every unnamed argument on the stack, so the
    register layout names the wrong value there: the argument is the
    word at the convention's slot from the call's stack pointer, in
    the state before the call.
    """
    fx = ctx.analysis.fixed_point if ctx.analysis is not None else None
    if fx is None:
        return None
    from blint.lib.abi import VariadicRule

    convention = fx.ctx.convention
    if convention.variadic != VariadicRule.STACK:
        return common.pointer_at(read, observation, position)
    from blint.lib.memsafe.replay import state_before

    state = state_before(fx, observation.address)
    if state is None:
        return None
    sp_offset = state.sp_frame_offset.signed_constant()
    if sp_offset is None:
        return None
    slot = sp_offset + convention.stack.first_offset + (position - first_variadic) * convention.stack.slot_size
    cell = state.read_frame_slot(slot, convention.stack.slot_size)
    if isinstance(cell, Pointer):
        return cell
    source = getattr(cell, "param_source", None)
    if source is not None and cell.is_unknown and fx.ctx.parameters.get(source) == cell:
        # A pristine parameter value stored to the slot names that
        # parameter's object at offset zero.
        from blint.lib.memsafe import domain
        from blint.lib.memsafe.state import Region

        return Pointer(Region(RegionKind.PARAM, source), domain.constant(0, fx.ctx.ptr_width))
    return None


def _string_argument_positions(ctx: FunctionContext, observation, read):
    """The argument positions a constant format prints with ``%s``."""
    layout = _format_layout(ctx, observation)
    if layout is None:
        return []
    from blint.lib.memsafe.detectors.copy_rules import _const_string

    fmt_pos, vararg = layout
    fmt = _const_string(ctx, common.pointer_at(read, observation, fmt_pos))
    if fmt is None:
        return []
    positions = []
    index = 0
    while index < len(fmt):
        if fmt[index:index + 1] != b"%":
            index += 1
            continue
        if fmt[index:index + 2] == b"%%":
            index += 2
            continue
        match = _SPEC_RE.match(fmt, index)
        if match is None or b"$" in fmt[index:match.end()]:
            # A positional or unparsed conversion: the argument
            # mapping is no longer known.
            return positions
        vararg += fmt[index:match.start(2)].count(b"*")
        if match.group(2) == b"s" and b"." not in fmt[index:match.start(2)]:
            # A precision bounds the bytes printed; without one the
            # whole string and the terminator land.
            positions.append(vararg)
        vararg += 1
        index = match.end()
    return positions


def _positive_increment(ins) -> int | None:
    """The positive constant an add-shaped instruction adds, else None."""
    mnemonic = ins.mnemonic
    if mnemonic == "inc":
        return 1
    if mnemonic == "lea":
        operands = list(ins.memory)
        if getattr(ins, "address_operand", None) is not None:
            operands.append(ins.address_operand)
        for mem in operands:
            if mem.index is None and mem.base is not None and mem.displacement > 0:
                return int(mem.displacement)
        return None
    if mnemonic in ("add", "addq", "addl", "adds") and len(ins.immediates) == 1:
        amount = int(ins.immediates[0].value)
        return amount if amount > 0 else None
    return None


def _length_exceeds_strlen(ctx: FunctionContext, copy_obs, length_pos: int, strlen_src) -> bool:
    """Whether a copy's length is a strlen of the same string plus at least one.

    The length's definition chain must reach a positive increment on
    every path, and the increment's operand must reach a strlen call
    measuring the same pointer the allocation was sized by.
    """
    family = common.argument_family(ctx, copy_obs, length_pos)
    if family is None:
        return False
    # A callee-saved register keeps the length across the allocation
    # call between the strlen and the copy.
    preserve = frozenset(ctx.analysis.fixed_point.ctx.convention.callee_saved)
    arith = _backward_chain(
        ctx,
        copy_obs.address,
        family,
        preserve=preserve,
        find_arith=lambda ins: _positive_increment(ins) is not None,
    )
    if arith[0] != "arith":
        return False
    ins = common.instruction_at(ctx, int(arith[1]))
    if ins is None or _positive_increment(ins) is None:
        return False
    if ins.mnemonic == "lea":
        sources = [
            mem.base.family for mem in ins.memory if mem.base is not None
        ]
        address_operand = getattr(ins, "address_operand", None)
        if address_operand is not None and address_operand.base is not None:
            sources.append(address_operand.base.family)
    else:
        sources = [reg.family for reg in ins.regs_read if not reg.implicit]
    if len(set(sources)) != 1:
        return False
    chain = _backward_chain(ctx, ins.address, sources[0], stop_arith=True, preserve=preserve)
    if chain[0] != "call":
        return False
    strlen_obs = common.observations_by_address(ctx).get(int(chain[1]))
    if strlen_obs is None or common.bare(strlen_obs.call_name) not in _STRLEN_NAMES:
        entry = common.api_entry(ctx, int(chain[1]))
        if entry is None or entry.name not in _STRLEN_NAMES or strlen_obs is None:
            return False
    measured = common.pointer_at(common.readings(ctx, strlen_obs), strlen_obs, 0)
    return _same_pointer(measured, strlen_src)


def _str_001_copy(ctx: FunctionContext, copy_obs, alloc_address: int, strlen_obs, strlen_src) -> bool:
    """Whether one call copies the measured string into the allocation with its terminator."""
    copy_entry = _plain_entry(ctx, copy_obs)
    if copy_entry is None:
        return False
    read = common.readings(ctx, copy_obs)
    dest_pos = next(
        (pos for pos, role in sorted(copy_entry.roles.items()) if role == "destination"), 0
    )
    dest = common.pointer_at(read, copy_obs, dest_pos)
    if dest is None or dest.region.kind is not RegionKind.HEAP or dest.region.key != alloc_address:
        return False
    name = copy_entry.name
    if name == "sprintf":
        layout = _format_layout(ctx, copy_obs)
        for pos in _string_argument_positions(ctx, copy_obs, read):
            from blint.lib.abi import VariadicRule

            if ctx.analysis.fixed_point.ctx.convention.variadic == VariadicRule.STACK:
                arg = _vararg_pointer(ctx, copy_obs, read, pos, layout[1])
                if _same_pointer(arg, strlen_src):
                    return True
            elif _copy_source_matches(ctx, copy_obs, pos, strlen_obs, strlen_src):
                return True
        return False
    src_pos = next(
        (pos for pos, role in sorted(copy_entry.roles.items()) if role == "source"), None
    )
    if src_pos is None:
        return False
    if name in _TERMINATING_COPIES:
        return _copy_source_matches(ctx, copy_obs, src_pos, strlen_obs, strlen_src)
    if name in _LENGTH_COPIES:
        length_pos = next(
            (spec.length.argument for spec in copy_entry.writes if spec.length.argument is not None),
            None,
        )
        if length_pos is None:
            return False
        if not _copy_source_matches(ctx, copy_obs, src_pos, strlen_obs, strlen_src):
            return False
        return _length_exceeds_strlen(ctx, copy_obs, length_pos, strlen_src)
    return False


def detect_str_001(ctx: FunctionContext):
    """STR-001: an allocation sized by strlen, then filled with that string.

    Only a copy that writes the string's terminator overflows: a
    terminating string copy, a ``sprintf`` printing the string with
    an unbounded ``%s``, or a length copy whose length is that same
    strlen plus at least one. ``memcpy(p, s, strlen(s))`` into
    ``malloc(strlen(s))`` fills the allocation exactly.
    """
    findings = []
    if ctx.analysis is None or ctx.analysis.fixed_point is None:
        return findings
    for observation in ctx.analysis.observations:
        entry = common.api_entry(ctx, observation.address)
        if entry is None or entry.returns.kind != "allocation":
            continue
        size = entry.returns.size
        position = size.argument if size is not None else None
        if position is None:
            continue
        found = _strlen_source(ctx, observation, position)
        if found is None:
            continue
        strlen_obs, strlen_src = found
        if strlen_src is None:
            continue
        for copy_obs in ctx.analysis.observations:
            if copy_obs.address == observation.address:
                continue
            if not _str_001_copy(ctx, copy_obs, observation.address, strlen_obs, strlen_src):
                continue
            trace = common.make_trace(
                ctx,
                copy_obs.address,
                origin=observation.address,
                extent=strlen_obs.address,
                length=strlen_obs.address,
                events=((observation.address, TraceRole.ALLOC),),
            )
            findings.append(
                common.make_finding(
                    ctx,
                    "BLINT-MS-STR-001",
                    131,
                    "An allocation sized by a string length receives a copy of that string",
                    Severity.HIGH,
                    Confidence.HIGH,
                    copy_obs.address,
                    trace,
                )
            )
    return findings


# -- SIZE-001 ----------------------------------------------------------------------


def detect_size_001(ctx: FunctionContext):
    """SIZE-001: a pointer-width size into a proven larger destination."""
    findings = []
    if ctx.analysis is None or ctx.analysis.fixed_point is None:
        return findings
    ptr_bytes = ctx.analysis.fixed_point.ctx.ptr_width // 8
    for observation in ctx.analysis.observations:
        entry = _plain_entry(ctx, observation)
        if entry is None or entry.name not in _SIZE_NAMES:
            continue
        read = common.readings(ctx, observation)
        for spec in entry.writes:
            if spec.length.argument is None:
                continue
            dest = common.pointer_at(read, observation, spec.position)
            bound = _proven_extent(ctx, dest)
            if bound is None or bound <= ptr_bytes:
                continue
            length = common.value_at(read, spec.length.argument)
            if length is None or length.as_constant() != ptr_bytes:
                continue
            trace = common.make_trace(
                ctx,
                observation.address,
                origin=common.last_writer(
                    ctx, observation.address, common.argument_family(ctx, observation, spec.position)
                ),
                extent=observation.address,
                length=common.last_writer(
                    ctx,
                    observation.address,
                    common.argument_family(ctx, observation, spec.length.argument),
                ),
            )
            findings.append(
                common.make_finding(
                    ctx,
                    "BLINT-MS-SIZE-001",
                    467,
                    "A size equal to the pointer width reaches a larger destination",
                    Severity.MEDIUM,
                    Confidence.MEDIUM,
                    observation.address,
                    trace,
                )
            )
            break
    return findings


# -- COPY-005 ------------------------------------------------------------------------


_SPEC_RE = re.compile(rb"%[-+ #0']*(\d+)?(?:\.\d+)?[hlLqjztZ]*([diouxXeEfFgGaAcsp%])")


def _offsets(ptr: Pointer | None) -> int | None:
    return ptr.offset.signed_constant() if ptr is not None else None


def _overlap_fires(dest_off, src_off, min_len, *, string_op: bool, padded: bool) -> bool:
    """Whether the copy ranges overlap on every execution, offsets proven.

    A length copy overlaps when its proven minimum length exceeds the
    distance between the offsets (or is nonzero at one offset). A
    string copy writes at least its terminator, so one offset always
    overlaps; at different offsets the source string's length decides,
    and nothing proves it, so it stays silent. ``strncpy`` (``padded``)
    always writes its full length and reads at least one source byte,
    so a source after the destination by less than that length
    overlaps.
    """
    if dest_off is None or src_off is None:
        return False
    if dest_off == src_off:
        return string_op or (min_len is not None and min_len >= 1)
    distance = abs(dest_off - src_off)
    if padded:
        return src_off > dest_off and min_len is not None and min_len > distance
    if string_op:
        return False
    return min_len is not None and min_len > distance


def _ptr_at(ctx: FunctionContext, observation, read, position: int):
    """The pointer an argument holds, promoting a pristine parameter."""
    ptr = common.pointer_at(read, observation, position)
    if ptr is not None:
        return ptr
    family = common.argument_family(ctx, observation, position)
    if family is None or ctx.analysis is None or ctx.analysis.fixed_point is None:
        return None
    from blint.lib.memsafe.transfer import promote_base

    promoted = promote_base(observation.state, family, ctx.analysis.fixed_point.ctx)
    return promoted if promoted.region.kind is not RegionKind.UNKNOWN else None


def _copy_operand(ctx: FunctionContext, observation, read, position: int):
    """A copy argument's pointer, following reloads of a forgotten frame address.

    A call before the copy (an -O0 ``memset`` of the same buffer) makes
    the engine forget the slots holding the buffer's address, so the
    argument reloads an unknown value; the store that filled the slot
    still names the frame address.
    """
    ptr = _ptr_at(ctx, observation, read, position)
    if ptr is not None and ptr.region.kind is not RegionKind.UNKNOWN:
        return ptr
    family = common.argument_family(ctx, observation, position)
    if family is None:
        return ptr
    from blint.lib.memsafe.detectors.stack_rules import _reloaded_frame_pointer

    reloaded = _reloaded_frame_pointer(ctx, observation.address, family)
    return reloaded if reloaded is not None else ptr


def _defined_summary(ctx: FunctionContext, observation):
    """The summary of the definition this call names, when only one does.

    An exported function in a shared object is interposable, so the
    pass binds no summary to its call sites; the binary's own name
    map still names the definition compiled here, and its summary
    facts (reads a string, terminates an argument) are evidence
    about the code in this binary for the string rules.
    """
    from blint.lib.memsafe.effects import bare_name

    name = bare_name(observation.call_name)
    if not name:
        return None
    # The provider is shared by every function of the binary, so the
    # cache lives there: per-function storage would rescan the name
    # map for every function of a large binary.
    cache = getattr(ctx.summary_provider, "_defined_summaries", None)
    if cache is None:
        cache = {}
        try:
            object.__setattr__(ctx.summary_provider, "_defined_summaries", cache)
        except Exception:
            pass
    if name in cache:
        return cache[name]
    found = []
    for address, callee in ctx.call_names.items():
        if bare_name(callee) == name and address in ctx.summaries:
            summary = ctx.summaries[address]
            if summary not in found:
                found.append(summary)
    result = found[0] if len(found) == 1 else None
    cache[name] = result
    return result


def defined_analysis(ctx: FunctionContext, call_address: int):
    """The settled analysis of the one definition a call names in this binary, or None."""
    from blint.lib.memsafe.effects import bare_name

    target = (ctx.bound_calls or {}).get(call_address)
    if target is None:
        observation = common.observations_by_address(ctx).get(call_address)
        name = bare_name(observation.call_name) if observation is not None else None
        named = {
            address for address, callee in ctx.call_names.items() if address in ctx.analyses and bare_name(callee) == name
        }
        target = named.pop() if name and len(named) == 1 else None
    analysis = ctx.analyses.get(target)
    return analysis if analysis is not None and analysis.converged and analysis.fixed_point is not None else None


# What a conditional branch after ``cmp x, C`` (or ``subs``) proves on
# its taken edge: (relation, signed). The fallthrough edge proves the
# negation.
_BRANCH_RELATIONS = {
    "jae": ">=", "jnb": ">=", "jnc": ">=", "b.hs": ">=", "b.cs": ">=",
    "jb": "<", "jc": "<", "jnae": "<", "b.lo": "<", "b.cc": "<",
    "ja": ">", "jnbe": ">", "b.hi": ">",
    "jbe": "<=", "jna": "<=", "b.ls": "<=",
    "jge": ">=s", "jnl": ">=s", "b.ge": ">=s",
    "jl": "<s", "jnge": "<s", "b.lt": "<s",
    "jg": ">s", "jnle": ">s", "b.gt": ">s",
    "jle": "<=s", "jng": "<=s", "b.le": "<=s",
}
_NEGATED = {">=": "<", "<": ">=", ">": "<=", "<=": ">"}


def _entry_parameter_chain(ctx, address: int, family: str, preserve):
    """The argument register whose entry value a register holds at ``address``, else None."""
    chain = _backward_chain(ctx, address, family, stop_arith=True, preserve=preserve)
    if chain[0] != "register":
        return None
    return chain[1]


def _immediate_adjustment(ins) -> int | None:
    """The signed constant an add or subtract of one immediate applies, else None."""
    if ins.mnemonic == "lea":
        operands = list(ins.memory)
        if getattr(ins, "address_operand", None) is not None:
            operands.append(ins.address_operand)
        for mem in operands:
            if mem.index is None and mem.base is not None:
                return int(mem.displacement)
        return None
    if ins.mnemonic in ("inc", "dec"):
        return 1 if ins.mnemonic == "inc" else -1
    if len(ins.immediates) != 1 or getattr(ins.extras, "operand_shift", None) is not None:
        return None
    amount = int(ins.immediates[0].value)
    if ins.mnemonic in ("add", "adds"):
        return amount
    if ins.mnemonic in ("sub", "subs"):
        return -amount
    return None


def _guarded_min_length(ctx: FunctionContext, observation, length_pos: int) -> int | None:
    """The smallest length a dominating guard on the same parameter proves.

    The length must be an argument register's entry value, possibly
    plus or minus one constant, on every path to the call. A block
    dominating the call that compares the same entry value with a
    constant and branches, with the call only reachable through the
    edge where the value is at least ``C``, proves the length is at
    least ``C`` plus that constant. ``if (n < 8) return;`` before
    ``memcpy(buf + 1, buf, n - 1)`` proves a length of at least 7.
    """
    fx = ctx.analysis.fixed_point if ctx.analysis is not None else None
    if fx is None:
        return None
    family = common.argument_family(ctx, observation, length_pos)
    if family is None:
        return None
    convention = fx.ctx.convention
    preserve = frozenset(convention.callee_saved)
    params = set(convention.integer_argument_registers)
    adjust = 0
    arith = _backward_chain(
        ctx,
        observation.address,
        family,
        preserve=preserve,
        find_arith=lambda ins: _immediate_adjustment(ins) is not None,
    )
    if arith[0] == "arith":
        ins = common.instruction_at(ctx, int(arith[1]))
        if ins is None:
            return None
        adjust = _immediate_adjustment(ins) or 0
        if ins.mnemonic == "lea":
            sources = {mem.base.family for mem in ins.memory if mem.base is not None}
            address_operand = getattr(ins, "address_operand", None)
            if address_operand is not None and address_operand.base is not None:
                sources.add(address_operand.base.family)
        else:
            sources = {reg.family for reg in ins.regs_read if not reg.implicit}
        if len(sources) != 1:
            return None
        param = _entry_parameter_chain(ctx, ins.address, next(iter(sources)), preserve)
    elif arith[0] == "register":
        param = arith[1]
    else:
        return None
    if param not in params:
        return None
    from blint.lib.memsafe.detectors.nullfmt_rules import _dominators

    call_block = fx.block_of(observation.address)
    if call_block is None:
        return None
    dom = _dominators(fx.successors, fx.blocks)
    best = None
    for block in sorted(dom.get(call_block, set())):
        edges = {kind: dst for dst, kind in fx.successors.get(block, ())}
        taken, fall = edges.get("conditional"), edges.get("fallthrough")
        if taken is None or fall is None or taken == fall:
            continue
        first, last = fx.blocks[block]
        branch = fx.instructions[last]
        side = None
        if taken == call_block or taken in dom.get(call_block, set()):
            side = "taken"
        elif fall == call_block or fall in dom.get(call_block, set()):
            side = "fall"
        if side is None:
            continue
        mnemonic = branch.mnemonic
        minimum = None
        if mnemonic in ("cbnz", "cbz"):
            regs = [reg.family for reg in branch.regs_read if not reg.implicit]
            nonzero_side = "taken" if mnemonic == "cbnz" else "fall"
            if (
                side == nonzero_side
                and len(regs) == 1
                and _entry_parameter_chain(ctx, branch.address, regs[0], preserve) == param
            ):
                minimum = 1
        elif mnemonic in _BRANCH_RELATIONS:
            relation = _BRANCH_RELATIONS[mnemonic]
            signed = relation.endswith("s")
            relation = relation.rstrip("s")
            if side == "fall":
                relation = _NEGATED[relation]
            # The compare is the last flag writer before the branch.
            compare = None
            for index in range(last - 1, first - 1, -1):
                ins = fx.instructions[index]
                if ins.mnemonic in ("cmp", "subs") or (ins.mnemonic == "cmn"):
                    compare = ins
                    break
                if ins.kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL):
                    break
            if compare is None or compare.mnemonic == "cmn" or compare.memory:
                continue
            if len(compare.immediates) != 1 or getattr(compare.extras, "operand_shift", None) is not None:
                continue
            bound = int(compare.immediates[0].value)
            regs = [reg.family for reg in compare.regs_read if not reg.implicit]
            if len(set(regs)) != 1 or bound < 0:
                continue
            if _entry_parameter_chain(ctx, compare.address, regs[0], preserve) != param:
                continue
            if relation == ">=":
                minimum = bound
            elif relation == ">":
                minimum = bound + 1
            if signed and minimum is not None and minimum <= 0:
                minimum = None
        if minimum is not None and minimum + adjust > 0:
            best = max(best or 0, minimum + adjust)
    return best


def _sprintf_overlap(ctx, observation, entry) -> bool:
    read = common.readings(ctx, observation)
    dest = common.pointer_at(read, observation, 0)
    dest_id = _object_id(ctx, dest)
    if dest_id is None:
        return False
    from blint.lib.memsafe.detectors.copy_rules import _const_string

    layout = _format_layout(ctx, observation)
    if layout is None:
        return False
    fmt_pos, vararg = layout
    fmt = _const_string(ctx, common.pointer_at(read, observation, fmt_pos))
    if fmt is None:
        return False
    index = 0
    while index < len(fmt):
        if fmt[index:index + 1] != b"%":
            index += 1
            continue
        if fmt[index:index + 2] == b"%%":
            index += 2
            continue
        match = _SPEC_RE.match(fmt, index)
        if match is None:
            index += 1
            continue
        conversion = match.group(2)
        width_star = fmt[index:match.start(2)].count(b"*")
        # Each '*' consumes an integer argument before this conversion.
        vararg += width_star
        if conversion == b"s":
            arg_ptr = _vararg_pointer(ctx, observation, read, vararg, layout[1])
            if (
                _object_id(ctx, arg_ptr) == dest_id
                and _offsets(arg_ptr) is not None
                and _offsets(arg_ptr) == _offsets(dest)
            ):
                return True
        vararg += 1
        index = match.end()
    return False


def detect_copy_005(ctx: FunctionContext):
    """COPY-005: an overlapping copy whose contract forbids overlap."""
    findings = []
    reported: set[int] = set()
    if ctx.analysis is None or ctx.analysis.fixed_point is None:
        return findings
    for observation in ctx.analysis.observations:
        entry = _plain_entry(ctx, observation)
        if entry is None:
            continue
        fire = False
        if entry.name in _SPRINTF_005_NAMES:
            fire = _sprintf_overlap(ctx, observation, entry)
        elif entry.name in _COPY_005_NAMES:
            read = common.readings(ctx, observation)
            dest_pos = next(
                (pos for pos, role in sorted(entry.roles.items()) if role == "destination"), 0
            )
            src_pos = next(
                (pos for pos, role in sorted(entry.roles.items()) if role == "source"), 1
            )
            dest = _copy_operand(ctx, observation, read, dest_pos)
            src = _copy_operand(ctx, observation, read, src_pos)
            if _object_id(ctx, dest) is not None and _object_id(ctx, dest) == _object_id(ctx, src):
                length_pos = next(
                    (spec.length.argument for spec in entry.writes if spec.length.argument is not None),
                    None,
                )
                min_len = None
                if length_pos is not None:
                    min_len = common.min_length(common.value_at(read, length_pos))
                    guarded = _guarded_min_length(ctx, observation, length_pos)
                    if guarded is not None and (min_len is None or guarded > min_len):
                        min_len = guarded
                fire = _overlap_fires(
                    _offsets(dest),
                    _offsets(src),
                    min_len,
                    string_op=entry.name in ("strcpy", "strncpy"),
                    padded=entry.name == "strncpy",
                )
        if not fire or observation.address in reported:
            continue
        reported.add(observation.address)
        trace = common.make_trace(
            ctx,
            observation.address,
            origin=common.last_writer(
                ctx, observation.address, common.argument_family(ctx, observation, 0)
            ),
            events=((observation.address, TraceRole.SOURCE),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-COPY-005",
                475,
                "A copy overlaps its source in the same object",
                Severity.HIGH,
                Confidence.HIGH,
                observation.address,
                trace,
            )
        )
    return findings


# -- STR-002 -------------------------------------------------------------------------


def _is_zero_store(ctx, state, ins, mem) -> bool:
    address_regs = {
        reg.family
        for reg in (mem.base, mem.index, mem.offset_register)
        if reg is not None
    }
    sources = [
        reg
        for reg in ins.regs_read
        if not reg.implicit and reg.family not in address_regs
    ]
    from blint.lib.memsafe import domain
    from blint.lib.memsafe.transfer import _read_value

    for reg in sources:
        cell = _read_value(state, reg, ctx.analysis.fixed_point.ctx)
        if isinstance(cell, domain.Value) and cell.as_constant() == 0:
            return True
        # ``xorps xmm0, xmm0`` zeroes its register without the cell
        # reading as a constant: the store that follows it stores
        # zero bytes (`movaps` of a zeroed vector register).
        writer = common.last_writer(ctx, ins.address, reg.family)
        if writer is not None:
            wins = common.instruction_at(ctx, writer)
            if (
                wins is not None
                and wins.mnemonic == "movi"
                and any(int(imm.value) == 0 for imm in wins.immediates)
            ):
                return True
            if wins is not None and wins.mnemonic in ("xor", "xorps", "pxor"):
                # The operand model drops the self-read of the
                # zero idiom, so an empty read list counts too.
                reads = {
                    r.family for r in wins.regs_read if not r.implicit
                }
                if reads <= {reg.family}:
                    return True
    return not sources and any(int(imm.value) == 0 for imm in ins.immediates)


def _reloaded_oid(ctx: FunctionContext, observation, position: int, filled: dict):
    """The filled object an argument reloads from a slot, or None.

    The argument register's last writer in the call's block is a
    load from a frame slot the fill call forgot; the store that
    filled that slot earlier in the same block held a pointer into
    the filled object, read from the settled state at that store.
    """
    fx = ctx.analysis.fixed_point if ctx.analysis is not None else None
    if fx is None:
        return None
    family = common.argument_family(ctx, observation, position)
    if family is None:
        return None
    writer = common.last_writer(ctx, observation.address, family)
    if writer is None or fx.block_of(writer) != fx.block_of(observation.address):
        return None
    from blint.lib.memsafe.replay import state_before

    wins = common.instruction_at(ctx, writer)
    slot = None
    wstate = state_before(fx, writer)
    if wins is None or wstate is None:
        return None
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
        return None
    block = fx.block_of(observation.address)
    first = fx.blocks[block][0]
    stop = fx.index_of[writer]
    for index in range(first, stop):
        ins = fx.instructions[index]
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
            if ptr.region.kind is not RegionKind.FRAME or ptr.offset.signed_constant() != slot:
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
                if isinstance(cell, Pointer):
                    oid = _object_id(ctx, cell, variable=True)
                    if oid is not None and oid in filled:
                        return oid
    return None


def _prints_open_text(ctx: FunctionContext, observation, read) -> bool:
    """Whether a bounded printf may print more text than its buffer holds.

    True for a format the caller supplies, and for a constant one that
    prints a whole string not known to fit. Numbers and fixed text have a
    length a sized buffer was made for.
    """
    from blint.lib.memsafe.detectors.copy_rules import _string_fits

    layout = _format_layout(ctx, observation)
    if layout is None:
        return False
    text = common.pointer_at(read, observation, layout[0])
    if text is not None and text.region.kind is RegionKind.PARAM:
        return True
    bound, _source = common.dest_bound(ctx, common.pointer_at(read, observation, 0))
    for position in _string_argument_positions(ctx, observation, read):
        source = _vararg_pointer(ctx, observation, read, position, layout[1])
        extent, _source = common.dest_bound(ctx, source)
        if bound is None or not (_string_fits(ctx, source, bound) or (extent is not None and extent < bound)):
            return True
    return False


def _print_result_checked(ctx: FunctionContext, fill: int, use: int) -> bool:
    """Whether every path from a bounded printf to a use of its text looks at its result."""
    from blint.lib.memsafe.detectors.return_rules import _accept_any, _guarded

    observation = common.observations_by_address(ctx).get(fill)
    entry = _plain_entry(ctx, observation) if observation is not None else None
    return entry is not None and entry.name in _FILL_PRINTS and _guarded(ctx, fill, use, _accept_any)


def detect_str_002(ctx: FunctionContext):
    """STR-002: an unterminated filled buffer read as a string."""
    findings = []
    analysis = ctx.analysis
    if analysis is None or analysis.fixed_point is None:
        return findings
    fx = analysis.fixed_point
    # Enumeration is the expensive step, so it runs only where a
    # non-terminating fill and a string use can meet: a settled-call
    # scan for either shape first (the path walk below re-reads
    # both in detail).
    shapes = _FILL_READS | _FILL_COPIES | _FILL_PRINTS.keys() | _STRING_ARG0 | _STRING_ARG1 | {"memset"}
    has_fill = False
    has_use = False
    for obs in analysis.observations:
        entry = _plain_entry(ctx, obs)
        summary = common.call_summary(ctx, obs)
        if summary is None:
            summary = _defined_summary(ctx, obs)
        if entry is not None and entry.name in shapes:
            if entry.name in _FILL_READS or entry.name in _FILL_COPIES or entry.name in _FILL_PRINTS:
                has_fill = True
            else:
                has_use = True
        if summary is not None and (
            summary.string_reads or summary.terminates or summary.terminates_when
        ):
            has_use = True
    if not (has_fill and has_use):
        return findings
    try:
        enumeration = replay_paths(fx, max_paths=_MAX_PATHS)
    except Exception:
        return findings
    if not enumeration.exhausted or not enumeration.paths:
        return findings
    ctx.budget.charge(sum(len(p.steps) for p in enumeration.paths))
    obs_by_addr = common.observations_by_address(ctx)
    candidates: dict[tuple[int, object], int] = {}

    for path in enumeration.paths:
        # object id -> (fill address, prezeroed-and-short enough)
        filled: dict[object, tuple[int, bool]] = {}
        terminated: set[object] = set()
        # object id -> furthest byte offset (object-relative frame
        # offsets are entry-relative) a zeroing write provably
        # covered before the fill; None when coverage is unknown.
        prezeroed: dict[object, int | None] = {}
        prezeroed_any_frame = False
        for address, state in path.steps:
            ins = fx.instructions[fx.index_of[address]]
            obs = obs_by_addr.get(address)
            if obs is not None:
                entry = _plain_entry(ctx, obs)
                summary = common.call_summary(ctx, obs)
                if summary is None:
                    summary = _defined_summary(ctx, obs)
                read = common.readings(ctx, obs, state)
                # A summarised or tabled terminator ends the question
                # for its argument on this path.
                term_positions: set[int] = set()
                if entry is not None:
                    term_positions.update(entry.terminates)
                if summary is not None:
                    term_positions.update(
                        terminated_positions(summary, lambda at, read=read: common.value_at(read, at))
                    )
                for position in sorted(term_positions):
                    oid = _object_id(ctx, _ptr_at(ctx, obs, read, position), variable=True)
                    if oid is not None:
                        terminated.add(oid)
                # Uses, before this call's own fill below.
                use_positions: list[tuple[int, object]] = []
                if entry is not None:
                    if entry.name in _STRING_ARG0:
                        use_positions.append((0, None))
                    if entry.name in _STRING_ARG1:
                        src_pos = next(
                            (
                                pos
                                for pos, role in sorted(entry.roles.items())
                                if role == "source"
                            ),
                            1,
                        )
                        if entry.name != "memcpy":
                            use_positions.append((src_pos, None))
                    if entry.name in ("strcat", "strncat"):
                        use_positions.append((0, None))
                if summary is not None:
                    for position in sorted(summary.string_reads):
                        use_positions.append((position, None))
                for position, _ in use_positions:
                    oid = _object_id(ctx, _ptr_at(ctx, obs, read, position), variable=True)
                    if oid is None:
                        # The argument reloads a pointer the fill call
                        # made the engine forget (its slot sat inside
                        # the escaped object): the definition chain
                        # from the argument register reaches the fill
                        # call itself, and failing that the reload's
                        # slot store names the filled object.
                        family = common.argument_family(ctx, obs, position)
                        matched = None
                        if family is not None:
                            chain = _backward_chain(ctx, address, family)
                            if chain[0] == "call":
                                for filled_oid, (fill_addr, prezero_ok) in filled.items():
                                    if (
                                        fill_addr == int(chain[1])
                                        and filled_oid not in terminated
                                        and not prezero_ok
                                    ):
                                        matched = (filled_oid, fill_addr)
                                        break
                        if matched is None:
                            reloaded = _reloaded_oid(ctx, obs, position, filled)
                            if reloaded is not None and reloaded not in terminated:
                                fill_addr, prezero_ok = filled[reloaded]
                                if not prezero_ok:
                                    matched = (reloaded, fill_addr)
                        if matched is not None:
                            candidates.setdefault((address, matched[0]), matched[1])
                        continue
                    if oid not in filled:
                        continue
                    if oid in terminated:
                        continue
                    fill_addr, prezero_ok = filled[oid]
                    if prezero_ok or _print_result_checked(ctx, fill_addr, address):
                        continue
                    candidates.setdefault((address, oid), fill_addr)
                if entry is None:
                    continue
                name = entry.name
                # A zeroing fill before any other fill pre-zeroes.
                if name in ("memset", "__memset_chk", "__aeabi_memset", "__aeabi_memset4", "__aeabi_memset8"):
                    value_pos = (
                        1
                        if name == "memset" or name.startswith("__memset")
                        else 2
                    )
                    value = common.value_at(read, value_pos)
                    is_zero = value is not None and value.as_constant() == 0
                    dest = _ptr_at(ctx, obs, read, 0)
                    oid = _object_id(ctx, dest, variable=True)
                    if is_zero and oid is not None:
                        if oid in filled:
                            terminated.add(oid)
                        else:
                            len_pos_m = 1 if name.startswith("__aeabi_memset") else 2
                            amount = common.min_length(common.value_at(read, len_pos_m))
                            dest_off = dest.offset.signed_constant() if dest else None
                            coverage = (
                                dest_off + amount
                                if dest_off is not None and amount is not None
                                else None
                            )
                            previous = prezeroed.get(oid)
                            if coverage is not None and previous is not None:
                                coverage = max(previous, coverage)
                            elif coverage is None:
                                coverage = previous
                            prezeroed[oid] = coverage
                    continue
                # Non-terminating fills.
                fill_pos = None
                len_pos = None
                if name in _FILL_READS:
                    fill_pos, len_pos = 1, 2
                elif name in _FILL_COPIES:
                    fill_pos, len_pos = 0, 2
                elif name in _FILL_PRINTS and _prints_open_text(ctx, obs, read):
                    fill_pos, len_pos = 0, _FILL_PRINTS[name]
                if fill_pos is not None:
                    dest = _ptr_at(ctx, obs, read, fill_pos)
                    oid = _object_id(ctx, dest, variable=True)
                    if oid is None:
                        continue
                    bound = _proven_extent(ctx, dest)
                    length = common.value_at(read, len_pos) if len_pos is not None else None
                    if name in _FILL_COPIES or name in _FILL_PRINTS:
                        lo = common.min_length(length)
                        hi = _max_length(length)
                        may_fill = bound is None or lo is None or hi is None or hi >= bound
                        if bound is not None and lo is not None and lo < bound and hi is not None and hi < bound:
                            may_fill = False
                        if not may_fill:
                            continue
                    prezero_ok = False
                    hi = _max_length(length)
                    dest_off = dest.offset.signed_constant() if dest else None
                    coverage = prezeroed.get(oid)
                    if (
                        coverage is not None
                        and hi is not None
                        and dest_off is not None
                        and dest_off + hi < coverage
                    ):
                        # The zeroing write covered a byte past the
                        # longest fill, so that byte stays zero.
                        prezero_ok = True
                    elif oid in prezeroed or (prezeroed_any_frame and oid[0] == "frame"):
                        if bound is not None and hi is not None and hi < bound:
                            prezero_ok = True
                    filled[oid] = (address, prezero_ok)
                    terminated.discard(oid)
                continue
            # Plain stores: a zero store terminates or pre-zeroes.
            for mem in ins.memory:
                if mem.direction not in (MemoryDirection.WRITE, MemoryDirection.READ_WRITE):
                    continue
                if not _is_zero_store(ctx, state, ins, mem):
                    continue
                try:
                    ptr = _resolve_address(state, mem, fx.ctx)
                except Exception:
                    continue
                oid = _object_id(ctx, ptr, variable=True)
                if oid is not None:
                    if oid in filled:
                        terminated.add(oid)
                    else:
                        off = ptr.offset.signed_constant()
                        coverage = (
                            off + int(mem.width)
                            if off is not None and mem.width is not None
                            else None
                        )
                        previous = prezeroed.get(oid)
                        if coverage is not None and previous is not None:
                            coverage = max(previous, coverage)
                        elif coverage is None:
                            coverage = previous
                        prezeroed[oid] = coverage
                elif ptr.region.kind is RegionKind.FRAME:
                    for filled_oid in list(filled):
                        if filled_oid[0] == "frame":
                            terminated.add(filled_oid)
                    prezeroed_any_frame = True
    for (address, oid), fill_addr in sorted(candidates.items()):
        trace = common.make_trace(
            ctx,
            address,
            origin=fill_addr,
            events=((fill_addr, TraceRole.CALL),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-STR-002",
                170,
                "A buffer filled without a terminator is used as a string",
                Severity.MEDIUM,
                Confidence.MEDIUM,
                address,
                trace,
            )
        )
    return findings
