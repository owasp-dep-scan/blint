"""D9: return values, library contracts and format arity.

A check counts when the result, or a value derived from it without
loss (a move, a slot round-trip, a constant adjustment, a lea or an
add through a plain operand), is compared on every path from the
call to the use. Each rule says which comparisons count: the
truncation rule wants the buffer bound or another non-trivial
limit, the read rule anything that excludes the failure value, the
NULL rules a comparison with zero. A comparison made inside a local
helper on the value passed to it counts when the caller branches on
the helper's result, and a NULL check a local callee makes before
every use of its parameter covers the pointer passed to it.
Anything the chain cannot follow is silent.
"""

from __future__ import annotations

import re

from blint.lib.abi import VariadicRule
from blint.lib.memsafe.detectors import common
from blint.lib.memsafe.detectors.copy_rules import (
    _CYCLE,
    _NULL,
    _UNKNOWN,
    _backward_chain,
    _chain_from,
    _plain_entry,
)
from blint.lib.memsafe.detectors.nullfmt_rules import _dominators, _reachable_without
from blint.lib.memsafe.domain import Value
from blint.lib.memsafe.isa.model import InstructionKind, MemoryDirection
from blint.lib.memsafe.model import Confidence, Severity, TraceRole
from blint.lib.memsafe.registry import FunctionContext
from blint.lib.memsafe.replay import replay_paths, state_before
from blint.lib.memsafe.state import Pointer, RegionKind
from blint.lib.memsafe.transfer import _resolve_address

_SCANF_NAMES = frozenset(
    {
        "scanf",
        "fscanf",
        "sscanf",
        "__isoc99_scanf",
        "__isoc23_scanf",
        "__isoc99_fscanf",
        "__isoc23_fscanf",
        "__isoc99_sscanf",
        "__isoc23_sscanf",
    }
)
_SPEC_RE = re.compile(rb"%(?:(\d+)\$)?[-+ #0']*(\d+)?(?:\.\d+)?[hlLqjztZ]*[diouxXeEfFgGaAcsp]")

_MAX_PATHS = 32

# Instructions that set the flags a following branch or select reads,
# by how they combine their operands.
_X86_COMPARE = frozenset({"cmp", "sub"})
_X86_ADDING = frozenset({"add"})
_X86_TESTING = frozenset({"test", "and"})
_X86_OTHER_FLAGS = frozenset(
    {
        "or", "xor", "inc", "dec", "neg", "adc", "sbb", "shl", "sal", "shr", "sar",
        "rol", "ror", "rcl", "rcr", "imul", "mul", "bt", "bts", "btr", "btc", "bsf",
        "bsr", "tzcnt", "lzcnt", "popcnt", "cmpxchg", "xadd", "sahf", "popf", "popfq",
    }
)
_A64_COMPARE = frozenset({"cmp", "subs", "ccmp"})
_A64_ADDING = frozenset({"cmn", "adds", "ccmn"})
_A64_TESTING = frozenset({"tst", "ands", "bics"})
_A64_OTHER_FLAGS = frozenset({"adcs", "sbcs", "negs", "ngcs", "fcmp", "fcmpe", "fccmp", "fccmpe"})
_SELECT_PREFIXES = ("csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg", "cmov", "set")

_CONDITIONS = {
    "e": "==", "z": "==", "eq": "==",
    "ne": "!=", "nz": "!=",
    "l": "<", "lt": "<", "b": "<", "nae": "<", "c": "<", "lo": "<", "cc": "<",
    "le": "<=", "ng": "<=", "be": "<=", "na": "<=", "ls": "<=",
    "g": ">", "gt": ">", "nle": ">", "a": ">", "nbe": ">", "hi": ">",
    "ge": ">=", "nl": ">=", "ae": ">=", "nb": ">=", "nc": ">=", "hs": ">=", "cs": ">=",
    "s": "sign", "ns": "sign", "mi": "sign", "pl": "sign",
}

# The steps a value takes without losing its identity: a constant
# adjustment keeps it exactly (the delta is tracked), an addition of
# another operand or a scale keeps it as part of an address or size.
_STEP_MNEMONICS = frozenset(
    {"add", "sub", "adds", "subs", "inc", "dec", "lea", "imul", "shl", "sal", "lsl"}
)


def _fx(ctx: FunctionContext):
    return ctx.analysis.fixed_point if ctx.analysis is not None else None


def _cache(ctx, name: str) -> dict:
    cached = getattr(ctx, name, None)
    if cached is None:
        cached = {}
        try:
            object.__setattr__(ctx, name, cached)
        except Exception:
            pass
    return cached


def _is_step(ins) -> bool:
    return ins.mnemonic in _STEP_MNEMONICS


def _signed(value: int, bits: int) -> int:
    bits = bits if bits in (8, 16, 32, 64) else 64
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def _ignored_family(fx, family: str) -> bool:
    """The stack pointer and program counter never carry a result."""
    return family in (fx.ctx.convention.stack_pointer, "rip", "eip", "pc", "xzr", "wzr")


def _walk(ctx, address: int, family=None, slot=None, inside=None, stop_at=None):
    """The all-paths definition chain of a register or frame slot read at ``address``."""
    fx = _fx(ctx)
    if fx is None or (family is None and slot is None):
        return _UNKNOWN
    block = fx.block_of(address)
    index = fx.index_of.get(address)
    if block is None or index is None:
        return _UNKNOWN
    result = _chain_from(
        ctx,
        fx,
        block,
        index - 1,
        family,
        slot,
        frozenset(inside or ()) | {block},
        [400],
        stop_at=stop_at,
        preserve=frozenset(fx.ctx.convention.callee_saved),
        stop_arith=False,
        find_arith=_is_step,
        null_neutral=False,
    )
    return _UNKNOWN if result in (_CYCLE, _NULL) else result


def _derive(ctx, address: int, family=None, slot=None, inside=None, depth: int = 3):
    """``(origin, delta)`` for the value a register or slot holds at ``address``.

    The origin is the address of the call whose result the value is,
    or ``("param", family)`` for a parameter's entry value. ``delta``
    is the constant the value differs from the origin by, or None
    when an addition of another operand or a scale took it apart
    (the value still derives from the origin as an address or size
    built on it). None when the chain cannot follow the value.
    """
    fx = _fx(ctx)
    if fx is None:
        return None
    if family is not None and _ignored_family(fx, family):
        return None
    chain = _walk(ctx, address, family, slot, inside)
    kind = chain[0]
    if kind == "call":
        call = int(chain[1])
        ret = fx.ctx.convention.integer_return_registers[0]
        if family == ret and slot is None:
            return call, 0
        # The chain stops at a call for any caller-saved register it
        # meets untouched, including registers the call merely
        # clobbered: the value is the call's result only when the
        # register it held at the call was the return register.
        stopped = _walk(ctx, address, family, slot, inside, stop_at=call)
        if stopped[0] == "register" and stopped[1] == ret:
            return call, 0
        return None
    if kind == "register":
        name = str(chain[1])
        if name in fx.ctx.convention.integer_argument_registers:
            return ("param", name), 0
        return None
    if kind == "arith" and depth > 0:
        ins = common.instruction_at(ctx, int(chain[1]))
        if ins is None:
            return None
        return _step(ctx, ins, depth - 1)
    return None


def _step(ctx, ins, depth: int):
    """The origin of the value one adjusting instruction wrote."""
    fx = _fx(ctx)
    mnemonic = ins.mnemonic
    if mnemonic == "lea":
        operand = ins.address_operand or (ins.memory[0] if ins.memory else None)
        if operand is None:
            return None
        base = operand.base if operand.base is not None and not _ignored_family(fx, operand.base.family) else None
        index = operand.index
        if base is not None and index is None:
            found = _derive(ctx, ins.address, base.family, depth=depth)
            if found is None:
                return None
            origin, delta = found
            return origin, (delta + int(operand.displacement) if delta is not None else None)
        return _first_origin(
            [_derive(ctx, ins.address, reg.family, depth=depth) for reg in (base, index) if reg is not None]
        )
    reads = []
    for reg in ins.regs_read:
        if reg.implicit or reg.width == 0 or _ignored_family(fx, reg.family):
            continue
        if reg.family not in [r.family for r in reads]:
            reads.append(reg)
    address_regs = {
        reg.family
        for mem in ins.memory
        for reg in (mem.base, mem.index, mem.offset_register)
        if reg is not None
    }
    reads = [reg for reg in reads if reg.family not in address_regs]
    if mnemonic in ("inc", "dec") and len(reads) == 1 and not ins.memory:
        found = _derive(ctx, ins.address, reads[0].family, depth=depth)
        if found is None:
            return None
        origin, delta = found
        if delta is None:
            return origin, None
        return origin, delta + (1 if mnemonic == "inc" else -1)
    if (
        mnemonic in ("add", "sub", "adds", "subs")
        and len(reads) == 1
        and ins.immediates
        and not ins.memory
        and ins.extras.operand_shift is None
    ):
        found = _derive(ctx, ins.address, reads[0].family, depth=depth)
        if found is None:
            return None
        origin, delta = found
        if delta is None:
            return origin, None
        amount = _signed(int(ins.immediates[-1].value), reads[0].width or 64)
        return origin, delta + (amount if mnemonic in ("add", "adds") else -amount)
    # Two operands, or a scale: the value is built on the origin.
    candidates = [_derive(ctx, ins.address, reg.family, depth=depth) for reg in reads]
    state = state_before(fx, ins.address)
    if state is not None and mnemonic in ("add", "sub", "imul"):
        for mem in ins.memory:
            if mem.direction not in (MemoryDirection.READ, MemoryDirection.READ_WRITE):
                continue
            slot = _frame_slot(state, mem, fx)
            if slot is not None:
                candidates.append(_derive(ctx, ins.address, slot=slot, depth=depth))
    return _first_origin(candidates)


def _first_origin(candidates):
    """The origin of a value built from several operands, a call result first.

    ``buf + n`` derives from the call that returned ``n`` rather than
    from the parameter ``buf``; a parameter is the origin only when
    no operand comes from a call.
    """
    found = [c for c in candidates if c is not None]
    for origin, _delta in found:
        if isinstance(origin, int):
            return origin, None
    return (found[0][0], None) if found else None


def _frame_slot(state, mem, fx) -> int | None:
    try:
        ptr = _resolve_address(state, mem, fx.ctx)
    except Exception:
        return None
    if ptr is None or ptr.region.kind is not RegionKind.FRAME:
        return None
    return ptr.offset.signed_constant()


def _origin(ctx, address: int, family, inside=None):
    found = _derive(ctx, address, family, inside=inside)
    return found[0] if found is not None else None


def _derived_from_call(ctx: FunctionContext, sink_address: int, family: str | None) -> int | None:
    """The call a value derives from, for the descriptor and index rules.

    Those rules keep their own reading of a derived value (one
    addressing step, calls only); the return rules use
    :func:`_derive`, which tracks constant adjustments and parameters.
    """
    return _derived_depth(ctx, sink_address, family, depth=2)


def _derived_depth(
    ctx: FunctionContext, sink_address: int, family: str | None, depth: int
) -> int | None:
    """The call a value at ``sink_address`` derives from, or None.

    Follows the all-paths definition chain, then one addressing or
    arithmetic step at its last writer in the same block (a lea
    index, one operand of an add or sub) when the direct chain
    stops there. Two-operand arithmetic follows only plain integer
    operands, never a pointer base.
    """
    if not family:
        return None
    fx0 = _fx(ctx)
    preserve = (
        frozenset(fx0.ctx.convention.callee_saved) if fx0 is not None else frozenset()
    )

    def accepted(chain, from_address: int, fam: str) -> int | None:
        """The call a chain result names, when it is a result at all.

        The chain stops at a call for any caller-saved register it
        meets untouched, including registers the call merely
        clobbered. The value is the call's result only when the
        register it held at the call was the return register:
        re-walk with the call as the stop, which names that
        register (a slot round-trip from the return register also
        lands there).
        """
        if chain[0] != "call" or fx0 is None:
            return None
        ret_family = fx0.ctx.convention.integer_return_registers[0]
        if fam == ret_family:
            return int(chain[1])
        stopped = _backward_chain(
            ctx, from_address, fam, preserve=preserve, stop_at=int(chain[1])
        )
        if stopped[0] == "register" and stopped[1] == ret_family:
            return int(chain[1])
        return None
    # A flag-setting self-adjustment by zero (``subs x8, x8, #0``)
    # leaves the value in place: the chain continues at that
    # instruction's other operand, which is the register itself
    # before the adjustment.
    writer0 = common.last_writer(ctx, sink_address, family)
    if writer0 is not None:
        wins0 = common.instruction_at(ctx, writer0)
        if (
            wins0 is not None
            and wins0.mnemonic in ("subs", "adds")
            and any(int(imm.value) == 0 for imm in wins0.immediates)
            and {r.family for r in wins0.regs_read if not r.implicit} <= {family}
        ):
            chain = _backward_chain(ctx, writer0, family, preserve=preserve)
            result = accepted(chain, writer0, family)
            if result is not None:
                return result
    chain = _backward_chain(ctx, sink_address, family, preserve=preserve)
    if chain[0] == "call":
        return accepted(chain, sink_address, family)
    fx = _fx(ctx)
    if fx is None:
        return None
    writer = common.last_writer(ctx, sink_address, family)
    if writer is None or fx.block_of(writer) != fx.block_of(sink_address):
        return None
    ins = common.instruction_at(ctx, writer)
    state = state_before(fx, writer)
    if ins is None or state is None:
        return None
    candidates: list[str] = []
    for mem in ins.memory:
        for reg in (mem.base, mem.index, mem.offset_register):
            if reg is not None and not reg.implicit:
                candidates.append(reg.family)
    candidates.extend(
        reg.family for reg in ins.regs_read if not reg.implicit and reg.family != family
    )
    if depth <= 0:
        return None
    seen: list[str] = []
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.append(candidate)
        cell = state.registers.get(candidate)
        if not isinstance(cell, (Pointer, Value)):
            continue
        inner = _derived_depth(ctx, writer, candidate, depth - 1)
        if inner is not None:
            return inner
    return None


def _dominator_map(ctx: FunctionContext):
    fx = _fx(ctx)
    if fx is None:
        return {}
    cached = getattr(ctx, "_return_dominators", None)
    if cached is None:
        cached = _dominators(
            {b: list(edges) for b, edges in fx.successors.items()}, list(fx.blocks)
        )
        try:
            object.__setattr__(ctx, "_return_dominators", cached)
        except Exception:
            pass
    return cached


def _dominated_by(ctx, block: int) -> frozenset:
    """The blocks ``block`` dominates: a path into it from them is a back edge."""
    cache = _cache(ctx, "_return_dominated")
    found = cache.get(block)
    if found is None:
        dom = _dominator_map(ctx)
        found = frozenset(b for b, doms in dom.items() if block in doms)
        cache[block] = found
    return found


# -- comparisons --------------------------------------------------------------------


def _reader_op(ins) -> str | None:
    """The operator a branch or select reads the flags with."""
    mnemonic = ins.mnemonic
    if mnemonic == "cbz":
        return "=="
    if mnemonic == "cbnz":
        return "!="
    cc = None
    if mnemonic.startswith("cmov"):
        cc = mnemonic[4:]
    elif mnemonic.startswith("set") and ins.arch in ("x86_64", "i386", "x86"):
        cc = mnemonic[3:]
    elif mnemonic.startswith("j") and len(mnemonic) > 1:
        cc = mnemonic[1:]
    else:
        cc = ins.extras.condition
    return _CONDITIONS.get(cc) if cc else None


def _flag_class(fx, ins) -> str | None:
    """How one instruction sets the flags: compare, add, test, other, or None."""
    mnemonic = ins.mnemonic
    if fx.ctx.arch in ("x86_64", "i386", "x86"):
        if mnemonic in _X86_COMPARE:
            return "compare"
        if mnemonic in _X86_ADDING:
            return "add"
        if mnemonic in _X86_TESTING:
            return "test"
        if mnemonic in _X86_OTHER_FLAGS:
            return mnemonic if mnemonic in ("inc", "dec", "neg") else "other"
        return None
    if mnemonic in _A64_COMPARE:
        return "compare"
    if mnemonic in _A64_ADDING:
        return "add"
    if mnemonic in _A64_TESTING:
        return "test"
    if mnemonic in _A64_OTHER_FLAGS:
        return "other"
    return None


def _operand_origins(ctx, ins, inside):
    """``[(origin_or_None, delta, kind, extra, bits)]`` per operand of a flag setter.

    ``kind`` is ``"reg"`` (``extra`` the constant the register holds,
    if any), ``"slot"`` or ``"imm"`` (``extra`` the signed value);
    ``bits`` is the width the operand is compared at.
    """
    fx = _fx(ctx)
    state = state_before(fx, ins.address)
    address_regs = {
        reg.family
        for mem in ins.memory
        for reg in (mem.base, mem.index, mem.offset_register)
        if reg is not None
    }
    out = []
    seen: set[str] = set()
    width = 64
    for reg in ins.regs_read:
        if reg.implicit or reg.width == 0 or reg.family in address_regs or reg.family in seen:
            continue
        seen.add(reg.family)
        width = reg.width or width
        if reg.name in ("xzr", "wzr"):
            out.append((None, None, "imm", 0, reg.width))
            continue
        found = _derive(ctx, ins.address, reg.family, inside=inside)
        constant = None
        if state is not None:
            cell = state.registers.get(reg.family)
            if isinstance(cell, Value) and cell.as_constant() is not None:
                constant = _signed(int(cell.as_constant()), reg.width or 64)
        out.append(
            (found[0] if found else None, found[1] if found else None, "reg", constant, reg.width)
        )
    for mem in ins.memory:
        if mem.direction not in (MemoryDirection.READ, MemoryDirection.READ_WRITE):
            continue
        width = (mem.width or 8) * 8
        slot = _frame_slot(state, mem, fx) if state is not None else None
        found = _derive(ctx, ins.address, slot=slot, inside=inside) if slot is not None else None
        out.append((found[0] if found else None, found[1] if found else None, "slot", None, width))
    immediates = list(ins.immediates)
    if ins.mnemonic in ("ccmp", "ccmn") and immediates:
        # The last immediate is the flag value the instruction sets
        # when its condition fails, not an operand.
        immediates = immediates[:-1]
    for imm in immediates[:1]:
        out.append((None, None, "imm", _signed(int(imm.value), width), width))
    return out


def _setter_shapes(ctx, ins, cls: str, op: str | None, inside):
    """``[(origin, (op, other, full))]`` for each operand of one flag setter.

    ``other`` is ``("const", c)`` with the constant the origin itself
    is compared with (the delta folded in), ``("reg",)`` for another
    value, ``("bit",)`` for a bit test and ``("sign",)`` for a test
    of the sign alone. ``full`` says the comparison reads the whole
    pointer width: a test of a pointer's low half proves nothing
    about NULL.
    """
    operands = _operand_origins(ctx, ins, inside)
    ptr_bits = _fx(ctx).ctx.ptr_width
    shapes = []
    for i, (origin, delta, _kind, _extra, bits) in enumerate(operands):
        if origin is None:
            continue
        rest = [o for j, o in enumerate(operands) if j != i and o[0] != origin]
        others_const = None
        other_reg = False
        if rest:
            first = rest[0]
            if first[2] == "imm" or (first[2] == "reg" and first[3] is not None):
                others_const = first[3]
            else:
                other_reg = True
        if cls == "test":
            if rest:
                shape = ("bit",)
            elif op == "sign":
                shape = ("sign",) if delta == 0 else ("bit",)
            else:
                shape = ("const", -delta) if delta is not None else ("reg",)
        elif cls in ("compare", "add", "inc", "dec", "neg"):
            if cls in ("inc", "dec", "neg"):
                others_const = {"inc": -1, "dec": 1, "neg": 0}[cls]
                other_reg = False
            elif cls == "add" and others_const is not None:
                others_const = -others_const
            if other_reg or others_const is None or delta is None:
                shape = ("reg",)
            else:
                value = others_const - delta
                if op == "sign":
                    shape = ("sign",) if value == 0 else ("bit",)
                else:
                    shape = ("const", value)
        else:
            shape = ("bit",)
        shapes.append((origin, (op, shape, (bits or 0) >= ptr_bits)))
    return shapes


def _reader_shapes(ctx, address: int, inside=None):
    """``[(origin, (op, other, full))]``: what one branch or select compares."""
    fx = _fx(ctx)
    if fx is None:
        return []
    cache = _cache(ctx, "_return_shapes")
    key = (address, inside)
    if key in cache:
        return cache[key]
    ins = common.instruction_at(ctx, address)
    shapes: list = []
    cache[key] = shapes
    if ins is None:
        return shapes
    op = _reader_op(ins)
    mnemonic = ins.mnemonic
    if mnemonic in ("cbz", "cbnz", "tbz", "tbnz"):
        reg = next((r for r in ins.regs_read if not r.implicit and r.width), None)
        if reg is None:
            return shapes
        found = _derive(ctx, address, reg.family, inside=inside)
        if found is None:
            return shapes
        origin, delta = found
        if mnemonic in ("cbz", "cbnz"):
            other = ("const", -delta) if delta is not None else ("reg",)
            shapes.append((origin, (op, other, (reg.width or 0) >= fx.ctx.ptr_width)))
        else:
            bit = int(ins.immediates[0].value) if ins.immediates else -1
            sign = delta == 0 and bit == (reg.width or 64) - 1
            shapes.append((origin, ("sign", ("sign",) if sign else ("bit",), False)))
        return shapes
    block = fx.block_of(address)
    index = fx.index_of.get(address)
    if block is None or index is None:
        return shapes
    first = fx.blocks[block][0]
    for back in range(index - 1, first - 1, -1):
        setter = fx.instructions[back]
        if setter.kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL):
            return shapes
        cls = _flag_class(fx, setter)
        if cls is None:
            continue
        if cls == "other":
            return shapes
        shapes.extend(_setter_shapes(ctx, setter, cls, op, inside))
        if setter.mnemonic not in ("ccmp", "ccmn"):
            return shapes
        # A conditional compare chains onto the comparison before it.
    if shapes:
        return shapes
    # The flags come from a predecessor: read the facts the state
    # carries for them.
    state = state_before(fx, address)
    facts = state.flags if state is not None else None
    if facts is None:
        return shapes
    for loc, other in ((facts.left_loc, facts.right), (facts.right_loc, facts.left)):
        if loc is None:
            continue
        if loc.kind == "reg":
            found = _derive(ctx, address, loc.family, inside=inside)
        else:
            found = _derive(ctx, address, slot=loc.offset, inside=inside)
        if found is None:
            continue
        origin, delta = found
        if facts.kind == "test":
            shape = ("const", -delta) if facts.same_operands and delta is not None else ("bit",)
        else:
            constant = other.as_constant() if isinstance(other, Value) else None
            if constant is None or delta is None:
                shape = ("reg",)
            else:
                value = _signed(int(constant), other.width or 64)
                if facts.operation == "add":
                    value = -value
                shape = ("const", value - delta)
        compared = facts.left if loc is facts.left_loc else facts.right
        full = isinstance(compared, Value) and (compared.width or 0) >= fx.ctx.ptr_width
        shapes.append((origin, (op, shape, full)))
    return shapes


# What each rule accepts as a check.


def _accept_any(shape) -> bool:
    return True


def _accept_bound(shape) -> bool:
    """A truncating result: a comparison with a bound, not a sign or zero test."""
    other = shape[1]
    if other[0] == "reg":
        return True
    return other[0] == "const" and other[1] not in (0, -1)


def _accept_failure(shape) -> bool:
    """A count result: anything that tells the failure value apart."""
    op, other = shape[0], shape[1]
    if other[0] == "bit":
        return False
    # An equality with zero leaves the failure value standing.
    return not (other == ("const", 0) and op in ("==", "!=", None))


def _accept_zero(shape) -> bool:
    """A NULL check: an equality with zero over the whole pointer."""
    return shape[1] == ("const", 0) and shape[2]


def _accept_map_failed(shape) -> bool:
    return shape[1] == ("const", -1) and shape[0] in ("==", "!=", None)


class _CalleeContext:
    """A local callee's analysis, read through the caller's context."""

    def __init__(self, outer, analysis):
        self._outer = outer
        self.analysis = analysis
        self.frame = getattr(analysis, "frame", None)
        self._return_nested = True

    def __getattr__(self, name):
        return getattr(self._outer, name)


def _callee_context(ctx, call_address: int):
    if getattr(ctx, "_return_nested", False):
        return None
    bound = getattr(ctx, "bound_calls", None) or {}
    target = bound.get(call_address)
    if target is None:
        return None
    analyses = getattr(ctx, "analyses", None) or {}
    analysis = analyses.get(target)
    if analysis is None or getattr(analysis, "fixed_point", None) is None:
        return None
    if not getattr(analysis, "converged", True):
        return None
    cache = _cache(ctx, "_return_callees")
    sub = cache.get(target)
    if sub is None:
        sub = _CalleeContext(ctx, analysis)
        cache[target] = sub
    return sub


def _argument_positions(ctx, call_address: int, origin) -> list[int]:
    """The register argument positions of a call that hold ``origin`` unchanged."""
    fx = _fx(ctx)
    out = []
    for position, family in enumerate(fx.ctx.convention.integer_argument_registers):
        found = _derive(ctx, call_address, family)
        if found is not None and found[0] == origin and found[1] == 0:
            out.append(position)
    return out


def _param_origin(sub, position: int):
    families = _fx(sub).ctx.convention.integer_argument_registers
    if position >= len(families):
        return None
    return ("param", families[position])


def _helper_compares(ctx, call_address: int, origin, accept) -> bool:
    """Whether a local callee handed ``origin`` compares that parameter as ``accept`` wants."""
    sub = _callee_context(ctx, call_address)
    if sub is None:
        return False
    fx = _fx(sub)
    for position in _argument_positions(ctx, call_address, origin):
        param = _param_origin(sub, position)
        if param is None:
            continue
        # A branch, or a select or set the helper computes its
        # verdict with.
        for block in sorted(fx.entry_states):
            first, last = fx.blocks[block]
            for index in range(first, last + 1):
                ins = fx.instructions[index]
                if ins.kind is InstructionKind.COND_BRANCH:
                    inside = _dominated_by(sub, block)
                elif ins.mnemonic.startswith(_SELECT_PREFIXES) and _reader_op(ins) is not None:
                    inside = None
                else:
                    continue
                for found, shape in _reader_shapes(sub, ins.address, inside):
                    if found == param and accept(shape):
                        return True
    return False


def _reader_checks(ctx, origin, address: int, accept, inside=None) -> bool:
    """Whether one branch or select compares ``origin`` as ``accept`` wants."""
    shapes = _reader_shapes(ctx, address, inside)
    for found, shape in shapes:
        if found == origin and accept(shape):
            return True
    # A branch on a local helper's result, the helper having compared
    # the value it was handed.
    for found, _shape in shapes:
        if isinstance(found, int) and found != origin and _helper_compares(ctx, found, origin, accept):
            return True
    return False


def _guarded(ctx, origin, sink: int, accept) -> bool:
    """Whether every path from ``origin`` to ``sink`` passes an accepted check.

    A conditional branch that compares the value as ``accept`` wants
    stops the walk; a conditional select fed by such a comparison in
    a block dominating the sink (the sink's own block, before the
    sink, included) guards it without a branch.
    """
    fx = _fx(ctx)
    if fx is None:
        return False
    sink_block = fx.block_of(sink)
    if sink_block is None:
        return False
    checks = _cache(ctx, "_return_checks")

    def is_check(block: int) -> bool:
        key = (origin, block, accept)
        if key not in checks:
            last = fx.instructions[fx.blocks[block][1]]
            checks[key] = last.kind is InstructionKind.COND_BRANCH and _reader_checks(
                ctx, origin, last.address, accept, _dominated_by(ctx, block)
            )
        return checks[key]

    reached = False
    if isinstance(origin, tuple):
        stack = [0]
    else:
        start = fx.block_of(origin)
        if start is None:
            return False
        if start == sink_block and fx.index_of.get(sink, 0) > fx.index_of.get(origin, 0):
            reached = True
            stack = []
        elif is_check(start):
            stack = []
        else:
            stack = [dst for dst, _kind in fx.successors.get(start, [])]
    seen: set[int] = set()
    while stack and not reached:
        block = stack.pop()
        if block in seen:
            continue
        seen.add(block)
        if block == sink_block:
            reached = True
            break
        if is_check(block):
            continue
        stack.extend(dst for dst, _kind in fx.successors.get(block, []))
    if not reached:
        return True
    dom = _dominator_map(ctx)
    sink_index = fx.index_of.get(sink)
    for other in sorted(dom.get(sink_block, {sink_block})):
        first, last = fx.blocks[other]
        stop = sink_index if other == sink_block and sink_index is not None else last + 1
        for index in range(first, min(stop, last + 1)):
            ins = fx.instructions[index]
            if ins.mnemonic.startswith(_SELECT_PREFIXES) and _reader_op(ins) is not None:
                if _reader_checks(ctx, origin, ins.address, accept):
                    return True
    return False


def _walk_accesses(ctx: FunctionContext):
    """Yield (instruction, memory operand, pointer) per settled access."""
    from blint.lib.memsafe.replay import _step_replay

    fx = _fx(ctx)
    if fx is None:
        return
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
                if mem.width is None and mem.count_register is None:
                    continue
                try:
                    ptr = _resolve_address(state, mem, fx.ctx)
                except Exception:
                    ptr = None
                yield ins, mem, ptr, state.copy(), block
            _step_replay(state, ins, fx, block, fx.call_names)


def _is_frame_base(ctx: FunctionContext, family: str) -> bool:
    """Whether a register family is the stack or frame pointer."""
    fx = _fx(ctx)
    if fx is None:
        return False
    if family == fx.ctx.convention.stack_pointer:
        return True
    return bool(ctx.frame is not None and ctx.frame.fp and ctx.frame.fp[0] == family)


def _plain_name(ctx: FunctionContext, observation) -> str | None:
    entry = _plain_entry(ctx, observation)
    return entry.name if entry is not None else common.bare(observation.call_name)


def _is_truncating(ctx: FunctionContext, observation) -> bool:
    entry = _plain_entry(ctx, observation)
    return bool(entry is not None and entry.returns.truncates)


def _is_size_query(ctx: FunctionContext, observation) -> bool:
    """``snprintf(NULL, 0, ...)``: the result is the full length, not truncated."""
    entry = _plain_entry(ctx, observation)
    if entry is None:
        return False
    read = common.readings(ctx, observation)
    for spec in entry.writes:
        if spec.length.argument is None:
            continue
        size = common.value_at(read, spec.length.argument)
        if size is not None and size.as_constant() == 0:
            return True
    return False


def _is_count_failure(ctx: FunctionContext, observation) -> bool:
    entry = _plain_entry(ctx, observation)
    return bool(
        entry is not None
        and entry.returns.kind == "count"
        and entry.returns.failure == "negative"
        and not entry.returns.truncates
    )


def _length_positions(entry) -> set[int]:
    """The argument positions an entry reads as a length, count or size."""
    positions: set[int] = set()
    for spec in entry.writes:
        if spec.length.argument is not None:
            positions.add(spec.length.argument)
    if entry.returns.size is not None and entry.returns.size.argument is not None:
        positions.add(entry.returns.size.argument)
    for position, role in entry.roles.items():
        if role in ("allocation_size", "length", "count"):
            positions.add(position)
    return positions


def _uses_of_producer(ctx: FunctionContext, producer, *, null_helpers: bool = False):
    """Call arguments and access bases derived from ``producer``.

    With ``null_helpers``, a pointer handed to a local callee that
    tests that parameter against zero before every use of it is no
    use.
    """
    uses: list[int] = []
    fx = _fx(ctx)
    if fx is None:
        return uses
    ret_family = fx.ctx.convention.integer_return_registers[0]
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        if observation.address == producer:
            continue
        entry = _plain_entry(ctx, observation)
        dealloc_positions: set[int] = set()
        if entry is not None and entry.deallocation is not None:
            dealloc_positions.update(entry.deallocation.positions)
        read = common.readings(ctx, observation)
        # A library call reads only the positions its entry names;
        # a register past them holds whatever the caller left there.
        # The entry lookup falls back to the resolved call name when
        # the import tables gave this call site no import name.
        if entry is None:
            name = common.bare(observation.call_name)
            if name:
                from blint.lib.memsafe.apis import table as api_table

                entry = api_table().lookup(name, common.provider_families(ctx), "")
        max_position = None
        if entry is not None:
            from blint.lib.memsafe.apis import _widest_named_position

            max_position = _widest_named_position(entry)
        for position in sorted(read):
            if position in dealloc_positions:
                continue
            if max_position is not None and position > max_position:
                continue
            family = common.argument_family(ctx, observation, position)
            if not family:
                continue
            # In the producer's own block, a register the caller
            # never wrote after the producer call holds the producer
            # result only by staleness: the call being invoked does
            # not read it as an argument it was handed. The producer
            # itself writes the return register, and a table entry
            # for the callee already vouches for its positions.
            if (
                entry is None
                and not isinstance(producer, tuple)
                and family != ret_family
                and fx.block_of(observation.address) == fx.block_of(producer)
            ):
                p_index = fx.index_of.get(producer, 0)
                o_index = fx.index_of.get(observation.address, 0)
                written_after = any(
                    any(
                        reg.family == family and not reg.implicit
                        for reg in fx.instructions[k].regs_written
                    )
                    for k in range(p_index + 1, o_index)
                )
                if not written_after:
                    continue
            found = _derive(ctx, observation.address, family)
            if found is None or found[0] != producer:
                continue
            if null_helpers and found[1] == 0 and _callee_null_checks(ctx, observation.address, position):
                continue
            uses.append(observation.address)
            break
    for ins, mem, _ptr, _state, _block in _walk_accesses(ctx):
        for reg in (mem.base, mem.index, mem.offset_register):
            if (
                reg is not None
                and not reg.implicit
                and not _is_frame_base(ctx, reg.family)
                and _origin(ctx, ins.address, reg.family) == producer
            ):
                uses.append(ins.address)
                break
    return uses


def _callee_null_checks(ctx, call_address: int, position: int) -> bool:
    """Whether a local callee tests one pointer parameter against zero before every use."""
    sub = _callee_context(ctx, call_address)
    if sub is None:
        return False
    param = _param_origin(sub, position)
    if param is None:
        return False
    uses = _uses_of_producer(sub, param)
    return all(_guarded(sub, param, use, _accept_zero) for use in uses)


def _finding(ctx, rule, cwe, message, severity, confidence, sink, producer, extra=()):
    trace = common.make_trace(
        ctx,
        sink,
        origin=producer,
        length=producer if rule.startswith("BLINT-MS-RET") else None,
        events=((producer, TraceRole.CALL),) + tuple(extra),
    )
    return common.make_finding(ctx, rule, cwe, message, severity, confidence, sink, trace)


# -- RET-001 -----------------------------------------------------------------------


def detect_ret_001(ctx: FunctionContext):
    """RET-001: a truncating snprintf result used without a buffer compare."""
    findings = []
    if _fx(ctx) is None:
        return findings
    obs_by_addr = common.observations_by_address(ctx)
    seen: set[int] = set()

    def consider(sink: int, producer):
        if sink in seen or not isinstance(producer, int) or producer not in obs_by_addr:
            return
        observation = obs_by_addr[producer]
        if not _is_truncating(ctx, observation) or _is_size_query(ctx, observation):
            return
        if _guarded(ctx, producer, sink, _accept_bound):
            return
        seen.add(sink)
        findings.append(
            _finding(
                ctx,
                "BLINT-MS-RET-001",
                787,
                "A snprintf result is used as an offset without a buffer-size check",
                Severity.HIGH,
                Confidence.HIGH,
                sink,
                producer,
            )
        )

    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        entry = _plain_entry(ctx, observation)
        if entry is None:
            continue
        positions = _length_positions(entry)
        if entry.returns.truncates:
            # The destination and size of a following snprintf.
            positions |= {0, 1}
        for position in sorted(positions):
            family = common.argument_family(ctx, observation, position)
            producer = _origin(ctx, observation.address, family)
            if producer is not None and producer != observation.address:
                consider(observation.address, producer)
    for ins, mem, _ptr, _state, _block in _walk_accesses(ctx):
        for reg in (mem.base, mem.index, mem.offset_register):
            if reg is None or reg.implicit or _is_frame_base(ctx, reg.family):
                continue
            producer = _origin(ctx, ins.address, reg.family)
            if producer is not None:
                consider(ins.address, producer)
    return findings


# -- RET-002 -----------------------------------------------------------------------


def detect_ret_002(ctx: FunctionContext):
    """RET-002: a read-family result used as a length or index unchecked."""
    findings = []
    if _fx(ctx) is None:
        return findings
    obs_by_addr = common.observations_by_address(ctx)
    seen: set[int] = set()

    def consider(sink: int, producer):
        if sink in seen or not isinstance(producer, int) or producer not in obs_by_addr:
            return
        if not _is_count_failure(ctx, obs_by_addr[producer]):
            return
        if _guarded(ctx, producer, sink, _accept_failure):
            return
        seen.add(sink)
        findings.append(
            _finding(
                ctx,
                "BLINT-MS-RET-002",
                252,
                "A read result is used as a length without a failure check",
                Severity.MEDIUM,
                Confidence.MEDIUM,
                sink,
                producer,
            )
        )

    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        entry = _plain_entry(ctx, observation)
        if entry is None:
            continue
        length_positions: set[int] = set()
        for spec in entry.writes:
            if spec.length.argument is not None:
                length_positions.add(spec.length.argument)
        if entry.returns.size is not None and entry.returns.size.argument is not None:
            length_positions.add(entry.returns.size.argument)
        for role_pos, role in entry.roles.items():
            if role == "allocation_size":
                length_positions.add(role_pos)
        for position in sorted(length_positions):
            family = common.argument_family(ctx, observation, position)
            producer = _origin(ctx, observation.address, family)
            if producer is not None and producer != observation.address:
                consider(observation.address, producer)
    for ins, mem, _ptr, _state, _block in _walk_accesses(ctx):
        for reg in (mem.index, mem.offset_register):
            if reg is None or reg.implicit:
                continue
            producer = _origin(ctx, ins.address, reg.family)
            if producer is not None:
                consider(ins.address, producer)
        base = mem.base
        if base is not None and not base.implicit and not _is_frame_base(ctx, base.family):
            # ``buf + n`` folded into the base: the count was added to
            # an address, not used as one.
            found = _derive(ctx, ins.address, base.family)
            if found is not None and found[1] is None:
                consider(ins.address, found[0])
    return findings


# -- UNINIT-002 ---------------------------------------------------------------------


def _scanf_outputs(ctx: FunctionContext, observation, read) -> list[Pointer]:
    entry = _plain_entry(ctx, observation)
    if entry is None:
        return []
    start = next(
        (pos for pos, role in sorted(entry.roles.items()) if role == "variadic"), None
    )
    if start is None:
        return []
    out = []
    for position in sorted(read):
        if position < start:
            continue
        ptr = common.pointer_at(read, observation, position)
        # Static storage starts zeroed: only a frame slot can be read
        # uninitialised.
        if ptr is not None and ptr.region.kind is RegionKind.FRAME:
            out.append(ptr)
    return out


def _slot_key(ptr: Pointer):
    offset = ptr.offset.signed_constant()
    if offset is None:
        return None
    if ptr.region.kind is RegionKind.FRAME:
        return ("frame", offset)
    if ptr.region.kind is RegionKind.DATA and isinstance(ptr.region.key, int):
        return ("data", ptr.region.key + offset)
    return None


def _call_written_keys(ctx, observation, state) -> set:
    """The frame bytes one library call writes through its arguments."""
    entry = _plain_entry(ctx, observation)
    keys: set = set()
    if entry is None:
        return keys
    read = common.readings(ctx, observation, state)
    for spec in entry.writes:
        ptr = common.pointer_at(read, observation, spec.position)
        if ptr is None or ptr.region.kind is not RegionKind.FRAME:
            continue
        key = _slot_key(ptr)
        if key is None:
            continue
        length = spec.length.constant
        if length is None and spec.length.argument is not None:
            value = common.value_at(read, spec.length.argument)
            length = value.as_constant() if value is not None else None
        span = int(length) if isinstance(length, int) and 0 < length <= 4096 else 1
        keys.update(("frame", key[1] + k) for k in range(span))
    return keys


def _select_guards_load(ctx, address: int, producer) -> bool:
    """A load in the call's block whose value reaches only a select on the call result."""
    fx = _fx(ctx)
    load = common.instruction_at(ctx, address)
    block = fx.block_of(address)
    if load is None or block is None:
        return False
    tainted = {reg.family for reg in load.regs_written if not reg.implicit}
    _first, last = fx.blocks[block]
    for index in range(fx.index_of[address] + 1, last + 1):
        ins = fx.instructions[index]
        if ins.kind is not InstructionKind.OTHER:
            return False
        reads = {reg.family for reg in ins.regs_read if not reg.implicit}
        writes = {reg.family for reg in ins.regs_written if not reg.implicit}
        if ins.mnemonic.startswith(_SELECT_PREFIXES) and _reader_op(ins) is not None and reads & tainted:
            return _reader_checks(ctx, producer, ins.address, _accept_any)
        if reads & tainted:
            if any(mem.direction is not MemoryDirection.READ for mem in ins.memory):
                return False
            tainted |= writes
        else:
            tainted -= writes
        if not tainted:
            return False
    return False


def detect_uninit_002(ctx: FunctionContext):
    """UNINIT-002: a scanf output read when the call result was never tested."""
    findings = []
    fx = _fx(ctx)
    if fx is None:
        return findings
    obs_by_addr = common.observations_by_address(ctx)
    has_scanf = any(
        _plain_name(ctx, obs) in _SCANF_NAMES for obs in ctx.analysis.observations  # type: ignore[union-attr]
    )
    if not has_scanf:
        return findings
    try:
        enumeration = replay_paths(fx, max_paths=_MAX_PATHS)
    except Exception:
        return findings
    if not enumeration.exhausted or not enumeration.paths:
        return findings
    ctx.budget.charge(sum(len(p.steps) for p in enumeration.paths))
    candidates: dict[tuple[int, int], tuple] = {}
    for path in enumeration.paths:
        active: dict[tuple, int] = {}
        written: set = set()
        for address, state in path.steps:
            ins = fx.instructions[fx.index_of[address]]
            obs = obs_by_addr.get(address)
            if obs is not None and _plain_name(ctx, obs) in _SCANF_NAMES:
                read = common.readings(ctx, obs, state)
                for ptr in _scanf_outputs(ctx, obs, read):
                    key = _slot_key(ptr)
                    # An output the path already initialised keeps
                    # that value when the call fails.
                    if key is not None and key not in written:
                        active[key] = address
                continue
            if obs is not None:
                written |= _call_written_keys(ctx, obs, state)
            for mem in ins.memory:
                if mem.direction not in (
                    MemoryDirection.READ,
                    MemoryDirection.WRITE,
                    MemoryDirection.READ_WRITE,
                ):
                    continue
                if mem.base is not None and mem.base.implicit:
                    # push/pop/call/ret slots are compiler stack traffic,
                    # not writes of a source local.
                    continue
                try:
                    ptr = _resolve_address(state, mem, fx.ctx)
                except Exception:
                    continue
                key = _slot_key(ptr)
                if key is None:
                    continue
                if mem.direction is MemoryDirection.WRITE:
                    written.add(key)
                    for k in range(1, int(mem.width or 1)):
                        written.add((key[0], key[1] + k))
                if key not in active:
                    continue
                if mem.direction is MemoryDirection.WRITE:
                    active.pop(key, None)
                elif mem.direction in (MemoryDirection.READ, MemoryDirection.READ_WRITE):
                    candidates[(address, active[key])] = key
    for (address, producer), _key in sorted(candidates.items()):
        if _guarded(ctx, producer, address, _accept_any):
            continue
        # A load the compiler hoisted above the compare, whose value
        # reaches only a conditional select on the call result.
        if _select_guards_load(ctx, address, producer):
            continue
        findings.append(
            _finding(
                ctx,
                "BLINT-MS-UNINIT-002",
                457,
                "A scanf output is read without testing the call result",
                Severity.MEDIUM,
                Confidence.MEDIUM,
                address,
                producer,
            )
        )
    return findings


# -- NULL-002 -----------------------------------------------------------------------


def _null_producers(ctx: FunctionContext):
    producers = []
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        entry = _plain_entry(ctx, observation)
        if entry is None:
            continue
        if not entry.returns.may_null:
            continue
        if entry.returns.kind == "allocation":
            # Allocations are NULL-001's ground.
            continue
        producers.append(observation.address)
    return producers


def detect_null_002(ctx: FunctionContext):
    """NULL-002: a may-NULL library result used before a zero comparison."""
    findings = []
    if _fx(ctx) is None:
        return findings
    for producer in _null_producers(ctx):
        for use in _uses_of_producer(ctx, producer, null_helpers=True):
            if _guarded(ctx, producer, use, _accept_zero):
                continue
            findings.append(
                _finding(
                    ctx,
                    "BLINT-MS-NULL-002",
                    690,
                    "A result that may be NULL is used before a NULL check",
                    Severity.MEDIUM,
                    Confidence.MEDIUM,
                    use,
                    producer,
                )
            )
    return findings


# -- NULL-003 -----------------------------------------------------------------------


def detect_null_003(ctx: FunctionContext):
    """NULL-003: an mmap result compared with NULL instead of MAP_FAILED."""
    findings = []
    fx = _fx(ctx)
    if fx is None:
        return findings
    producers = []
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        entry = _plain_entry(ctx, observation)
        if entry is not None and entry.returns.failure == "map_failed":
            producers.append(observation.address)
    if not producers:
        return findings
    dom = _dominator_map(ctx)
    successors = {b: list(edges) for b, edges in fx.successors.items()}
    reachable = set(dom)
    for producer in producers:
        uses = _uses_of_producer(ctx, producer)
        # A use the MAP_FAILED comparison already guards is safe
        # whatever NULL check sits beside it.
        uses = [use for use in uses if not _guarded(ctx, producer, use, _accept_map_failed)]
        if not uses:
            continue
        reported = False
        for block in sorted(fx.entry_states):
            if reported:
                break
            last = fx.blocks[block][1]
            ins = fx.instructions[last]
            if ins.kind is not InstructionKind.COND_BRANCH:
                continue
            ops = {
                shape[0]
                for found, shape in _reader_shapes(ctx, ins.address, _dominated_by(ctx, block))
                if found == producer and _accept_zero(shape) and shape[0] in ("==", "!=")
            }
            if len(ops) != 1:
                continue
            zero_taken = ops.pop() == "=="
            for dst, kind in fx.successors.get(block, []):
                holds_zero = (kind == "conditional") == zero_taken
                if not holds_zero:
                    continue
                without = _reachable_without(successors, (block, dst, kind), reachable)
                for use in uses:
                    use_block = fx.block_of(use)
                    if use_block is None or use_block not in without:
                        continue
                    if block not in dom.get(use_block, set()):
                        continue
                    findings.append(
                        _finding(
                            ctx,
                            "BLINT-MS-NULL-003",
                            253,
                            "An mmap result is compared with NULL instead of MAP_FAILED",
                            Severity.HIGH,
                            Confidence.HIGH,
                            ins.address,
                            producer,
                            ((ins.address, TraceRole.CHECK),),
                        )
                    )
                    reported = True
                    break
                break
    return findings


# -- FMT-002 ------------------------------------------------------------------------


_FP_CONVERSIONS = frozenset(b"fFeEgGaA")


def _format_arg_count(fmt: bytes) -> tuple[int, int] | None:
    """(integer, floating) variadic arguments a constant format needs.

    Floating conversions consume the FP argument registers on the
    64-bit targets, a sequence of their own beside the integer
    positions the layout names. None when a specifier shape the
    counter does not model appears. Positional forms count by their
    numbered argument in the integer sequence.
    """
    positional_max = 0
    sequential_int = 0
    sequential_fp = 0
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
            return None
        stars = fmt[index:match.end()].count(b"*")
        positional_stars = len(re.findall(rb"\*(\d+)\$", fmt[index:match.end()]))
        stars -= positional_stars
        positional = match.group(1)
        conversion = fmt[match.end() - 1:match.end()]
        if conversion and conversion[0] in _FP_CONVERSIONS and b"L" in fmt[index:match.end()]:
            # A long double argument travels on the stack on
            # x86-64 and in register pairs elsewhere; its setup
            # cannot be counted reliably here.
            return None
        if positional:
            positional_max = max(positional_max, int(positional))
            for star_pos in re.findall(rb"\*(\d+)\$", fmt[index:match.end()]):
                positional_max = max(positional_max, int(star_pos))
            sequential_int += stars
        elif conversion and conversion[0] in _FP_CONVERSIONS:
            sequential_fp += 1
            sequential_int += stars
        else:
            sequential_int += 1 + stars
        index = match.end()
    total_int = max(positional_max, sequential_int) if positional_max else sequential_int
    return total_int, sequential_fp


def detect_fmt_002(ctx: FunctionContext):
    """FMT-002: a constant format needing more arguments than the call sets up."""
    findings = []
    fx = _fx(ctx)
    if fx is None:
        return findings
    from blint.lib.memsafe.detectors.copy_rules import _const_string
    from blint.lib.memsafe.transfer import argument_layout

    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        entry = _plain_entry(ctx, observation)
        if entry is None or entry.format is None or entry.format.variadic_from is None:
            continue
        fmt_pos = entry.format.argument
        start = entry.format.variadic_from
        read = common.readings(ctx, observation)
        fmt = _const_string(ctx, common.pointer_at(read, observation, fmt_pos))
        if fmt is None:
            continue
        counted = _format_arg_count(fmt)
        if counted is None:
            continue
        needed, needed_fp = counted
        if needed <= 0 and needed_fp <= 0:
            continue
        block = fx.block_of(observation.address)
        if block is None:
            continue
        first, _last = fx.blocks[block]
        stop = fx.index_of[observation.address]

        def slots_written(first_i: int, last_i: int, stop_i: int | None = None) -> set[int]:
            slots: set[int] = set()
            for index in range(first_i, (last_i if stop_i is None else stop_i)):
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
                    off = ptr.offset.signed_constant()
                    if ptr.region.kind is not RegionKind.FRAME or off is None:
                        continue
                    # A pair store fills two slots at once.
                    parts = 2 if ins.mnemonic in ("stp", "stnp") else 1
                    size = (int(mem.width or 8) // parts) if parts else 8
                    for part in range(parts):
                        slots.add(off + part * size)
            return slots

        written_regs: set[str] = set()
        written_slots: set[int] = set()
        # An argument register the entry block spills is a real
        # parameter of this function, so a variadic position it
        # occupies counts as set up even when the call block never
        # writes it (the wrapper shape).
        spilled_regs: set[str] = set()
        entry_first, entry_last = fx.blocks[0]
        for index in range(entry_first, entry_last + 1):
            ins = fx.instructions[index]
            for mem in ins.memory:
                if mem.direction not in (MemoryDirection.WRITE, MemoryDirection.READ_WRITE):
                    continue
                address_regs = {
                    reg.family
                    for reg in (mem.base, mem.index, mem.offset_register)
                    if reg is not None
                }
                for reg in ins.regs_read:
                    if not reg.implicit and reg.family not in address_regs:
                        spilled_regs.add(reg.family)
        for index in range(first, stop):
            ins = fx.instructions[index]
            for reg in ins.regs_written:
                if not reg.implicit:
                    written_regs.add(reg.family)
        written_slots = slots_written(first, stop)
        import_name, _library = common.import_of(ctx, observation.address)
        layout = argument_layout(fx.ctx, None, callee_name=import_name or observation.call_name)
        # Registers written in a dominating block were set up on
        # every path, so they count as set. A needed register
        # written only on a non-dominating reaching path is
        # ambiguous and stays silent.
        dom = _dominator_map(ctx)
        dom_written: set[str] = set()
        for other in dom.get(block, {block}):
            ofirst, olast = fx.blocks[other]
            for index in range(ofirst, olast + 1):
                for reg in fx.instructions[index].regs_written:
                    if not reg.implicit:
                        dom_written.add(reg.family)
        reaching: set[int] = set()
        stack = list(fx.predecessors.get(block, ()))
        while stack:
            pred = stack.pop()
            if pred in reaching or pred == block:
                continue
            reaching.add(pred)
            stack.extend(fx.predecessors.get(pred, ()))
        reaching -= dom.get(block, set())
        reaching_written: set[str] = set()
        for pred in reaching:
            pfirst, plast = fx.blocks[pred]
            for index in range(pfirst, plast + 1):
                for reg in fx.instructions[index].regs_written:
                    if not reg.implicit:
                        reaching_written.add(reg.family)
        # A stack-variadic convention (Apple arm64) passes every
        # unnamed argument in memory: position ``start + k`` sits at
        # the stack rule's k-th slot from the call's stack pointer.
        convention = fx.ctx.convention
        stack_variadic = convention.variadic == VariadicRule.STACK
        dom_written_slots: set[int] = set()
        reaching_written_slots: set[int] = set()
        if stack_variadic:
            for other in dom.get(block, {block}):
                ofirst, olast = fx.blocks[other]
                dom_written_slots |= slots_written(ofirst, olast + 1)
            for pred in reaching:
                pfirst, plast = fx.blocks[pred]
                reaching_written_slots |= slots_written(pfirst, plast + 1)
        actual = 0
        ambiguous = False
        unnamed_total = needed + needed_fp if stack_variadic else needed
        call_state = state_before(fx, observation.address)
        sp_offset = (
            call_state.sp_frame_offset.signed_constant()
            if call_state is not None
            else None
        )
        if stack_variadic and sp_offset is None:
            continue
        for position in range(start, start + unnamed_total):
            is_set = False
            if stack_variadic:
                frame_offset = (
                    sp_offset
                    + convention.stack.first_offset
                    + (position - start) * convention.stack.slot_size
                )
                is_set = frame_offset in written_slots or frame_offset in dom_written_slots
                if not is_set and frame_offset in reaching_written_slots:
                    ambiguous = True
                    break
            else:
                slot = layout[position] if position < len(layout) else None
                if slot is not None and slot[0] == "reg":
                    is_set = (
                        str(slot[1]) in written_regs
                        or str(slot[1]) in spilled_regs
                        or str(slot[1]) in dom_written
                    )
                elif slot is not None and slot[0] == "stack" and sp_offset is not None:
                    # The layout's stack slot is relative to the stack
                    # pointer at the call; the written slots are frame
                    # offsets.
                    is_set = sp_offset + int(slot[1]) in written_slots
                else:
                    # A position the layout does not place (past the
                    # Win64 registers) cannot be told set or not.
                    ambiguous = True
                    break
                if is_set:
                    actual += 1
                    continue
                if block != 0 and slot is not None and slot[0] == "reg":
                    if str(slot[1]) in reaching_written:
                        ambiguous = True
                        break
                continue
            if is_set:
                actual += 1
        if ambiguous:
            continue
        actual_fp = needed_fp
        if stack_variadic:
            # Every unnamed argument, floating ones included, was
            # counted as a stack slot above.
            needed = unnamed_total
            needed_fp = 0
        elif needed_fp > 0 and fx.ctx.arch in ("x86_64", "aarch64"):
            fp_families = (
                [f"xmm{i}" for i in range(8)]
                if fx.ctx.arch == "x86_64"
                else [f"v{i}" for i in range(8)]
            )
            actual_fp = sum(
                1
                for fam in fp_families[:needed_fp]
                if fam in written_regs or fam in spilled_regs or fam in dom_written
            )
            if actual_fp < needed_fp and any(
                fam in reaching_written for fam in fp_families[:needed_fp]
            ):
                continue
        if actual >= needed and actual_fp >= needed_fp:
            continue
        trace = common.make_trace(
            ctx,
            observation.address,
            origin=observation.address,
            events=((observation.address, TraceRole.FORMAT),),
        )
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-FMT-002",
                685,
                "A format needs more arguments than the call sets up",
                Severity.LOW,
                Confidence.LOW,
                observation.address,
                trace,
            )
        )
    return findings
