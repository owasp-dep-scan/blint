"""The value domain for the memory-safety engine.

A value is a set of at most eight constants, a strided interval, or
unknown. Widening goes from set to interval to unknown. Every value
carries the bit width it was computed at and two flags: one for a value
derived from a function parameter, one for a value derived from a known
input source (the engine decides which calls are input sources elsewhere;
this module only carries the flag). ``param_source`` additionally records
which single parameter a value derives from when that is known: the
transfer functions use it to name the region a parameter points to when
the value is used as an address, so it survives only single-parameter
arithmetic and drops when two unknowns combine.

Intervals are kept in one of two bound readings. An interval with
``signed_bounds`` holds ``low`` and ``high`` as signed numbers of the
width; one without holds them as unsigned bit patterns. A comparison
chooses the reading its condition names, and an operation that cannot
restate its result in one reading widens to unknown. Arithmetic whose
result wraps past the width's range widens to unknown wherever the set
cannot name the wrapped values exactly: the domain never produces an
interval that crosses the wrap boundary, because such an interval reads
as a wrong range under either reading.

Every operation over-approximates: the result always contains every
value the concrete operation could produce. Where the exact result would
need more than eight constants it becomes an interval whose bounds and
stride cover the set, and where no sound interval exists it becomes
unknown.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from math import gcd
from typing import Literal

MAX_SET_ELEMENTS = 8

Comparison = Literal["<", "<=", ">", ">=", "==", "!="]


class ValueKind(str, Enum):
    """Which of the three domain shapes a value takes."""

    SET = "set"
    INTERVAL = "interval"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Value:
    """One abstract value of a fixed bit width.

    ``elements`` carries the sorted constants of a set, each an unsigned
    bit pattern below ``2**width``. ``low``, ``high`` and ``stride``
    carry an interval; ``stride`` is at least one and every value of the
    interval is congruent to ``low`` modulo ``stride``. ``low`` and
    ``high`` are signed numbers when ``signed_bounds`` is set and
    unsigned bit patterns otherwise. The constructor moves ``high`` down
    onto the stride grid, so ``high`` is always a value of the interval.
    An unknown value keeps only its width and flags.
    """

    kind: ValueKind
    width: int
    elements: tuple[int, ...] = ()
    low: int = 0
    high: int = 0
    stride: int = 1
    signed_bounds: bool = False
    from_param: bool = False
    from_input: bool = False
    param_source: int | None = None
    # ``from_input_call`` narrows ``from_input`` to bytes a known input
    # call filled (``read``, ``recv``, a scanf output), as opposed to a
    # value that is input only because an exported function received
    # it: a summary hands only the first kind on to its callers.
    from_input_call: bool = False
    # Set on a value the engine read from a cell a call such as
    # ``getline`` filled with the address of a buffer it read input
    # into: a load through it reads input bytes.
    points_to_input: bool = False

    def __post_init__(self) -> None:
        if self.kind is ValueKind.SET:
            if not self.elements or len(self.elements) > MAX_SET_ELEMENTS:
                raise ValueError(
                    f"a set holds 1 to {MAX_SET_ELEMENTS} elements, got {self.elements!r}"
                )
            if list(self.elements) != sorted(set(self.elements)):
                raise ValueError("set elements must be sorted and unique")
            limit = 1 << self.width
            if any(not 0 <= element < limit for element in self.elements):
                raise ValueError(f"set element outside the width-{self.width} range")
            if self.low or self.high:
                raise ValueError("a set carries no interval bounds")
        elif self.kind is ValueKind.INTERVAL:
            if self.stride < 1:
                raise ValueError("an interval stride is at least one")
            if self.low > self.high:
                raise ValueError(f"interval bounds crossed: {self.low} > {self.high}")
            span = self.high - self.low
            if span % self.stride:
                object.__setattr__(self, "high", self.high - span % self.stride)
            limit = 1 << self.width
            if self.signed_bounds:
                if not -(1 << (self.width - 1)) <= self.low <= self.high < limit >> 1:
                    raise ValueError("signed bounds outside the width's signed range")
            elif not 0 <= self.low <= self.high < limit:
                raise ValueError("unsigned bounds outside the width's range")

    # -- shape ---------------------------------------------------------------

    @property
    def is_unknown(self) -> bool:
        return self.kind is ValueKind.UNKNOWN

    @property
    def is_constant(self) -> bool:
        return self.kind is ValueKind.SET and len(self.elements) == 1

    def as_constant(self) -> int | None:
        """The single value of a constant as a bit pattern, else None."""
        if self.is_constant:
            return self.elements[0]
        return None

    def signed_constant(self) -> int | None:
        """The constant read as a signed number of its width, else None."""
        value = self.as_constant()
        if value is None:
            return None
        return sign_bit_pattern(value, self.width)

    # -- readings ------------------------------------------------------------

    def signed_reading(self) -> tuple[int, int, int] | None:
        """The value's ``(low, high, stride)`` read as signed bounds.

        A set reads as its signed hull. An interval with signed bounds
        reads as itself. An unsigned interval reads through the signed
        range when it lies wholly in the lower or the upper half of the
        width. None when no single signed range covers the value, and
        for unknown.
        """
        if self.kind is ValueKind.UNKNOWN:
            return None
        half = 1 << (self.width - 1)
        if self.kind is ValueKind.SET:
            values = [sign_bit_pattern(element, self.width) for element in self.elements]
            return min(values), max(values), _common_stride(values)
        if self.signed_bounds:
            return self.low, self.high, self.stride
        if self.high < half:
            return self.low, self.high, self.stride
        if self.low >= half:
            return self.low - (half << 1), self.high - (half << 1), self.stride
        return None

    def unsigned_reading(self) -> tuple[int, int, int] | None:
        """The value's ``(low, high, stride)`` read as unsigned bit patterns.

        A set reads as its hull. A signed interval reads as itself only
        when it never reaches below zero. None when the value takes
        negative numbers, where no single unsigned range covers it, and
        for unknown.
        """
        if self.kind is ValueKind.UNKNOWN:
            return None
        if self.kind is ValueKind.SET:
            return self.elements[0], self.elements[-1], _common_stride(self.elements)
        if not self.signed_bounds:
            return self.low, self.high, self.stride
        if self.low >= 0:
            return self.low, self.high, self.stride
        return None

    def contains(self, candidate: int) -> bool:
        """Whether the bit pattern ``candidate`` may be this value."""
        if self.kind is ValueKind.UNKNOWN:
            return True
        if self.kind is ValueKind.SET:
            return candidate in self.elements
        # The bounds are numbers of their reading; read the pattern the
        # same way before comparing.
        number = sign_bit_pattern(candidate, self.width) if self.signed_bounds else candidate
        return self.low <= number <= self.high and (number - self.low) % self.stride == 0

    def desc(self) -> str:
        """A short printed form for logs and the debug entry point.

        A pattern with its sign bit set prints as the negative number
        it reads as, so a frame offset shows as ``-40`` and not as a
        20-digit bit pattern.
        """
        if self.kind is ValueKind.UNKNOWN:
            return f"unknown{self.width}"
        if self.kind is ValueKind.SET:
            shown = [
                sign_bit_pattern(element, self.width) if element > signed_max(self.width) else element
                for element in self.elements
            ]
            return "{" + ",".join(str(v) for v in shown) + "}"
        reading = self.signed_reading() or self.unsigned_reading()
        low, high, stride = reading if reading else (self.low, self.high, self.stride)
        stride_text = f"/{stride}" if stride != 1 else ""
        return f"[{low},{high}]{stride_text}"


# -- constructors ------------------------------------------------------------


def unknown(
    width: int,
    *,
    from_param: bool = False,
    from_input: bool = False,
    param_source: int | None = None,
    from_input_call: bool = False,
    points_to_input: bool = False,
) -> Value:
    """The top value of a width."""
    return Value(
        ValueKind.UNKNOWN,
        width,
        from_param=from_param,
        from_input=from_input or from_input_call,
        param_source=param_source,
        from_input_call=from_input_call,
        points_to_input=points_to_input,
    )


def constant(value: int, width: int, **flags: int | bool | None) -> Value:
    """One constant given as a number taken as the bit pattern of its width."""
    return Value(ValueKind.SET, width, elements=(value & ((1 << width) - 1),), **flags)


def set_of(
    values: tuple[int, ...] | list[int], width: int, **flags: int | bool | None
) -> Value | None:
    """A set of constants, or None when there are more than the cap allows."""
    unique = sorted({value & ((1 << width) - 1) for value in values})
    if not unique or len(unique) > MAX_SET_ELEMENTS:
        return None
    return Value(ValueKind.SET, width, elements=tuple(unique), **flags)


def interval(
    low: int,
    high: int,
    width: int,
    *,
    stride: int = 1,
    signed: bool = False,
    **flags: int | bool | None,
) -> Value:
    """A strided interval; ``signed`` names the reading of the bounds."""
    return Value(
        ValueKind.INTERVAL,
        width,
        low=low,
        high=high,
        stride=stride,
        signed_bounds=signed,
        **flags,
    )


def parameter(
    width: int, index: int, *, from_input: bool = False, from_input_call: bool = False
) -> Value:
    """The value of one integer parameter: unknown, and derived from it.

    ``from_input`` marks a parameter of an exported function, whose
    caller sits outside the process and may hand it any value.
    ``from_input_call`` marks a parameter whose value the process read
    from outside itself, such as the program entry's argument count; it
    implies ``from_input``.
    """
    return Value(
        ValueKind.UNKNOWN,
        width,
        from_param=True,
        from_input=from_input or from_input_call,
        from_input_call=from_input_call,
        param_source=index,
    )


def unsigned_max(width: int) -> int:
    return (1 << width) - 1


def signed_min(width: int) -> int:
    return -(1 << (width - 1))


def signed_max(width: int) -> int:
    return (1 << (width - 1)) - 1


def sign_bit_pattern(pattern: int, width: int) -> int:
    """The signed number a bit pattern names at its width."""
    pattern &= (1 << width) - 1
    sign_bit = 1 << (width - 1)
    return pattern - (1 << width) if pattern & sign_bit else pattern


def _common_stride(values: list[int]) -> int:
    """The largest stride every value of ``values`` sits on."""
    base = values[0]
    stride = 0
    for value in values[1:]:
        stride = gcd(stride, value - base)
    return stride or 1


def _check_widths(a: Value, b: Value, operation: str) -> None:
    if a.width != b.width:
        raise ValueError(f"{operation} of widths {a.width} and {b.width}")


def _flags_merge(*values: Value) -> dict[str, bool | int | None]:
    """The flags a combined value carries.

    ``from_param`` and ``from_input`` are may-flags: either side having
    one keeps it. ``param_source`` survives only when every side names
    the same parameter, since a combination of values from different
    sources no longer names one.
    """
    sources = {value.param_source for value in values}
    return {
        "from_param": any(value.from_param for value in values),
        "from_input": any(value.from_input for value in values),
        "param_source": sources.pop() if len(sources) == 1 else None,
        "from_input_call": any(value.from_input_call for value in values),
        "points_to_input": any(value.points_to_input for value in values),
    }


def _flags_keep(value: Value) -> dict[str, bool | int | None]:
    return {
        "from_param": value.from_param,
        "from_input": value.from_input,
        "param_source": value.param_source,
        "from_input_call": value.from_input_call,
        "points_to_input": value.points_to_input,
    }


INPUT_FLAGS = ("from_input", "from_input_call", "points_to_input")


def input_flags(*values: object) -> dict[str, bool]:
    """The input flags any of ``values`` carries, as constructor keywords.

    Anything that is not a Value contributes nothing, so a caller can
    pass a register's content, a pointer or None alike.
    """
    out = dict.fromkeys(INPUT_FLAGS, False)
    for value in values:
        if isinstance(value, Value):
            out["from_input"] |= value.from_input
            out["from_input_call"] |= value.from_input_call
            out["points_to_input"] |= value.points_to_input
    return out


def has_input_flags(value: object) -> bool:
    """Whether ``value`` is a Value carrying any input flag."""
    return isinstance(value, Value) and (
        value.from_input or value.from_input_call or value.points_to_input
    )


def with_input_flags(value: Value, flags: dict[str, bool]) -> Value:
    """``value`` with the given input flags added; itself when none are new."""
    if not any(flags.values()):
        return value
    if all(getattr(value, name) or not flags.get(name) for name in INPUT_FLAGS):
        return value
    return replace(
        value,
        from_input=value.from_input or flags.get("from_input", False) or flags.get("from_input_call", False),
        from_input_call=value.from_input_call or flags.get("from_input_call", False),
        points_to_input=value.points_to_input or flags.get("points_to_input", False),
    )


def without_input_flags(value: Value) -> Value:
    """``value`` with every input flag cleared, for flag-blind comparisons."""
    if not (value.from_input or value.from_input_call or value.points_to_input):
        return value
    return replace(value, from_input=False, from_input_call=False, points_to_input=False)


def _arithmetic_flags(*values: Value) -> dict[str, bool | int | None]:
    """The flags an arithmetic result carries.

    Constants carry no parameter source, so the plain merge would drop
    the source of the one unknown operand in ``param + 4``. The source
    survives when every unknown operand and every bounded parameter
    names the same one, which is exactly the single-parameter arithmetic
    the transfer functions later read as a pointer into that parameter's
    object. A bounded parameter is a number, so only a constant leaves
    its source in place.
    """
    flags = _flags_merge(*values)
    bounded = not any(value.is_unknown for value in values)
    sources = {
        value.param_source
        for value in values
        if value.is_unknown or value.param_source is not None or (bounded and not value.is_constant)
    }
    if len(sources) == 1:
        flags["param_source"] = sources.pop()
    return flags


# -- lattice -----------------------------------------------------------------


def is_subset(inner: Value, outer: Value) -> bool:
    """Whether every value ``inner`` may take is also a value of ``outer``."""
    if inner.is_unknown or outer.is_unknown:
        return False
    if inner.kind is ValueKind.SET:
        return all(outer.contains(element) for element in inner.elements)
    if outer.kind is ValueKind.SET:
        if (inner.high - inner.low) // inner.stride >= MAX_SET_ELEMENTS:
            # An interval of more than eight values is never a subset of
            # an eight-element set.
            return False
        mask = unsigned_max(inner.width)
        return all(
            outer.contains(number & mask)
            for number in range(inner.low, inner.high + 1, inner.stride)
        )
    if inner.signed_bounds != outer.signed_bounds:
        return False
    low_i, high_i, stride_i = inner.low, inner.high, inner.stride
    low_o, high_o, stride_o = outer.low, outer.high, outer.stride
    if low_i < low_o or high_i > high_o:
        return False
    # Every inner value sits on the outer grid when the inner low does
    # and the inner steps are whole multiples of the outer stride.
    if (low_i - low_o) % stride_o:
        return False
    return low_i == high_i or stride_i % stride_o == 0


def join(a: Value, b: Value) -> Value:
    """The least value in the domain that contains both inputs.

    Two sets whose union fits the cap join to a set. Anything wider
    joins to the smallest interval of one reading that covers both, and
    when the readings disagree or no interval of one reading covers the
    union, to unknown. An unknown side joins to unknown.
    """
    if a.width != b.width:
        raise ValueError(f"join of widths {a.width} and {b.width}")
    if a.is_unknown or b.is_unknown:
        return unknown(a.width, **_flags_merge(a, b))
    flags = _flags_merge(a, b)
    if a == b:
        return replace(a, **flags)
    if a.kind is ValueKind.SET and b.kind is ValueKind.SET:
        merged = set_of([*a.elements, *b.elements], a.width, **flags)
        if merged is not None:
            return merged
    return _interval_hull(a, b, flags) or unknown(a.width, **flags)


def widen(a: Value, b: Value) -> Value:
    """The widening for a loop head: grow bounds to a stable point.

    ``b`` is the newly computed value of a variable whose earlier value
    was ``a``. When nothing grew, ``a`` stays. A bound that grew is
    pushed to the reading's limit, so repeated widening reaches the
    interval of the whole reading and then stops. A set widens to the
    interval of the unsigned reading; a signed-bounds interval widens in
    its own reading; mixed readings widen to unknown.
    """
    if a.width != b.width:
        raise ValueError(f"widen of widths {a.width} and {b.width}")
    if a.is_unknown or b.is_unknown:
        return unknown(a.width, **_flags_merge(a, b))
    flags = _flags_merge(a, b)
    if is_subset(b, a):
        return replace(a, **flags)
    signed = a.kind is ValueKind.INTERVAL and a.signed_bounds
    reading = a.signed_reading() if signed else a.unsigned_reading()
    if reading is None:
        return unknown(a.width, **flags)
    low, high, stride = reading
    b_reading = b.signed_reading() if signed else b.unsigned_reading()
    if b_reading is None:
        return unknown(a.width, **flags)
    if b_reading[0] < low:
        low = signed_min(a.width) if signed else 0
    if b_reading[1] > high:
        high = signed_max(a.width) if signed else unsigned_max(a.width)
    # The stride covers both grids: a's steps, b's steps and the distance
    # between their lows. A low pushed to the reading's limit keeps it
    # only when the limit sits on that grid; a pushed high is moved onto
    # the grid by the constructor.
    new_stride = gcd(stride, b_reading[2], b_reading[0] - reading[0])
    if (low - reading[0]) % new_stride:
        new_stride = 1
    if a.kind is ValueKind.SET and low == reading[0] and high == reading[1]:
        # The hull covers both sides exactly; keep the hull instead of
        # the whole reading.
        return _interval_hull(a, b, flags) or unknown(a.width, **flags)
    return interval(low, high, a.width, stride=new_stride, signed=signed, **flags)


def narrow(a: Value, b: Value) -> Value:
    """A post-fixpoint refinement: keep what both inputs agree on.

    Used after widening has run, to tighten a widened value back toward
    what the paths produce. It is the meet, flags merged from both sides.
    """
    return meet(a, b)


def meet(a: Value, b: Value) -> Value:
    """The intersection of two values of one width.

    The result is contained in both inputs. An empty intersection, or
    one that no single interval of one reading covers, returns unknown,
    which is the domain's way of saying the meet is not representable.
    Meeting unknown with a known value gives the known value back.
    """
    _check_widths(a, b, "meet")
    if a.is_unknown or b.is_unknown:
        known = b if a.is_unknown else a
        flags = _flags_merge(a, b)
        return Value(
            known.kind,
            known.width,
            elements=known.elements,
            low=known.low,
            high=known.high,
            stride=known.stride,
            signed_bounds=known.signed_bounds,
            **flags,
        )
    flags = _flags_merge(a, b)
    if a.kind is ValueKind.SET and b.kind is ValueKind.SET:
        shared = [value for value in a.elements if value in b.elements]
        return set_of(shared, a.width, **flags) or unknown(a.width, **flags)
    if a.kind is ValueKind.SET and b.kind is ValueKind.INTERVAL:
        inside = [value for value in a.elements if b.contains(value)]
        return set_of(inside, a.width, **flags) or unknown(a.width, **flags)
    if a.kind is ValueKind.INTERVAL and b.kind is ValueKind.SET:
        inside = [value for value in b.elements if a.contains(value)]
        return set_of(inside, a.width, **flags) or unknown(a.width, **flags)
    if a.signed_bounds != b.signed_bounds:
        # Two readings of the same bits agree on the values one of them
        # can state both bounds in: a value known not negative meets an
        # unsigned bound.
        for signed in (False, True):
            pair = [value.signed_reading() if signed else value.unsigned_reading() for value in (a, b)]
            if pair[0] is not None and pair[1] is not None:
                left, right = (
                    interval(low, high, a.width, stride=stride, signed=signed) for low, high, stride in pair
                )
                return replace(meet(left, right), **flags)
        return unknown(a.width, **flags)
    low = max(a.low, b.low)
    high = min(a.high, b.high)
    if low > high:
        return unknown(a.width, **flags)
    if a.stride == b.stride and (low - a.low) % a.stride == 0:
        stride = a.stride
    else:
        # Two different strides meet on points no single stride of the
        # original sequences names; a stride of one is the sound answer.
        stride = 1
    return interval(low, high, a.width, stride=stride, signed=a.signed_bounds, **flags)


def _interval_hull(a: Value, b: Value, flags: dict) -> Value | None:
    """The smallest interval of one reading covering ``a`` and ``b``, or None.

    The stride is the greatest common divisor of the two strides when
    every value of both sits on one congruence class of it, else one.
    """
    signed_a = a.kind is ValueKind.INTERVAL and a.signed_bounds
    signed_b = b.kind is ValueKind.INTERVAL and b.signed_bounds
    if signed_a != signed_b:
        return None
    reading_a = a.signed_reading() if signed_a else a.unsigned_reading()
    reading_b = b.signed_reading() if signed_b else b.unsigned_reading()
    if reading_a is None or reading_b is None:
        return None
    low = min(reading_a[0], reading_b[0])
    high = max(reading_a[1], reading_b[1])
    stride = gcd(reading_a[2], reading_b[2])
    if (reading_a[0] - low) % stride or (reading_b[0] - low) % stride:
        stride = 1
    return interval(low, high, a.width, stride=stride, signed=signed_a, **flags)


# -- comparisons -------------------------------------------------------------


def _matched_readings(
    a: Value, b: Value, *, signed: bool
) -> tuple[tuple[int, int, int], tuple[int, int, int]] | None:
    """Both values' bounds in the comparison's reading, or None."""
    reading = a.signed_reading if signed else a.unsigned_reading
    other = b.signed_reading if signed else b.unsigned_reading
    range_a = reading()
    range_b = other()
    if range_a is None or range_b is None:
        return None
    return range_a, range_b


def _ranges_overlap(
    range_a: tuple[int, int, int], range_b: tuple[int, int, int]
) -> bool:
    """Whether two ranges of one reading may share a stride point.

    The answer may be True for ranges that share no point (two grids
    that only meet outside the overlap of the hulls), never False for
    ranges that do share one.
    """
    low_a, high_a, stride_a = range_a
    low_b, high_b, stride_b = range_b
    if low_a > high_b or low_b > high_a:
        return False
    return (low_a - low_b) % gcd(stride_a, stride_b) == 0


def compare(a: Value, op: Comparison, b: Value, *, signed: bool) -> bool | None:
    """Whether ``a op b`` holds for every combination the two allow.

    True or False when the relation is decided for every combination,
    None when it depends on the actual values.
    """
    _check_widths(a, b, "compare")
    if a.is_unknown or b.is_unknown:
        return None
    if a.kind is ValueKind.SET and b.kind is ValueKind.SET and op in ("==", "!="):
        if a.is_constant and b.is_constant:
            equal = a.elements == b.elements
            return equal if op == "==" else not equal
        if not set(a.elements) & set(b.elements):
            return op == "!="
        return None
    ranges = _matched_readings(a, b, signed=signed)
    if ranges is None:
        # The readings disagree (a value taking negative numbers against
        # an unsigned comparison, say), so no ordering is decidable.
        return None
    if op in ("==", "!="):
        if _ranges_overlap(ranges[0], ranges[1]):
            return None
        return op == "!="
    (low_a, high_a, _), (low_b, high_b, _) = ranges
    always, may_hold = {
        "<": (high_a < low_b, low_a < high_b),
        "<=": (high_a <= low_b, low_a <= high_b),
        ">": (low_a > high_b, high_a > low_b),
        ">=": (low_a >= high_b, high_a >= low_b),
    }[op]
    if not may_hold:
        return False
    return True if always else None


_NEGATED_ORDERING: dict[str, Comparison] = {"<": ">=", "<=": ">", ">": "<=", ">=": "<"}


def narrow_by_condition(
    value: Value,
    op: Comparison,
    bound: Value,
    *,
    signed: bool,
    taken: bool,
) -> Value:
    """``value`` restricted by knowing whether ``value op bound`` held.

    The branch's taken edge passes ``taken=True`` and its fall-through
    edge ``taken=False``. The result always contains ``value``; when the
    condition would exclude everything the value may take, the edge is
    infeasible and the value comes back unchanged.
    """
    if value.width != bound.width:
        return value
    if op in ("==", "!="):
        equality_holds = taken if op == "==" else not taken
        if equality_holds:
            return _refine_or_keep(value, meet(value, bound))
        return _drop_constant(value, bound)
    if bound.is_unknown:
        return value
    reading = bound.signed_reading() if signed else bound.unsigned_reading()
    if reading is None:
        return value
    low_b, high_b, _ = reading
    if not taken:
        op = _NEGATED_ORDERING[op]
    # ``value op bound`` holds for at least one bound value, so the
    # implied range reaches to the bound's far end: ``x < y`` for some y
    # needs only ``x < high_b``, and ``x > y`` only ``x > low_b``.
    floor = signed_min(value.width) if signed else 0
    ceiling = signed_max(value.width) if signed else unsigned_max(value.width)
    if op == "<":
        implied_low, implied_high = floor, high_b - 1
    elif op == "<=":
        implied_low, implied_high = floor, high_b
    elif op == ">":
        implied_low, implied_high = low_b + 1, ceiling
    else:
        implied_low, implied_high = low_b, ceiling
    if implied_low > implied_high:
        return value
    fence = interval(implied_low, implied_high, value.width, signed=signed)
    return _refine_or_keep(value, meet(value, fence))


def _refine_or_keep(value: Value, refined: Value) -> Value:
    """The refinement when it is one, else the value itself.

    A meet that came back unknown either found nothing left (an
    infeasible edge, where the incoming value is vacuously sound) or
    found no representable answer; both keep the value. A bounded
    parameter is still that parameter, so its source stays.
    """
    if refined.is_unknown and not value.is_unknown:
        return value
    if value.param_source is not None and not refined.is_constant:
        return replace(refined, param_source=value.param_source)
    return refined


def _drop_constant(value: Value, bound: Value) -> Value:
    """A value that is known to differ from ``bound``'s constant.

    A set drops the matching elements. An interval shrinks when the
    excluded constant sits on one of its ends, and otherwise stays.
    """
    excluded = bound.as_constant()
    if excluded is None:
        return value
    if value.kind is ValueKind.SET:
        remaining = [element for element in value.elements if element != excluded]
        return set_of(remaining, value.width, **_flags_keep(value)) or unknown(
            value.width, **_flags_keep(value)
        )
    if value.kind is ValueKind.INTERVAL:
        low, high, stride = value.low, value.high, value.stride
        if value.signed_bounds:
            excluded = sign_bit_pattern(excluded, value.width)
        # ``high`` is on the grid, so either end is a value to drop.
        if excluded == low:
            low += stride
        elif excluded == high:
            high -= stride
        if low > high:
            return unknown(value.width, **_flags_keep(value))
        return replace(value, low=low, high=high)
    return value


# -- arithmetic --------------------------------------------------------------


def add(a: Value, b: Value) -> Value:
    """Addition over-approximated without wrapped intervals.

    Two constants add exactly, wrap included. A constant on either side
    shifts the other side; two sets add element-wise, wrapping exactly
    into the set; a wrap that only an interval could represent widens to
    unknown, and two intervals add as the hull of their sums when both
    share one reading.
    """
    _check_widths(a, b, "add")
    width = a.width
    flags = _arithmetic_flags(a, b)
    if a.is_unknown or b.is_unknown:
        return unknown(width, **flags)
    const_a, const_b = a.as_constant(), b.as_constant()
    if const_a is not None and const_b is not None:
        # Two constants add exactly, wrap included: the set names the
        # wrapped pattern.
        return constant(const_a + const_b, width, **flags)
    if const_b is not None:
        return _shift_value(a, const_b, flags)
    if const_a is not None:
        return _shift_value(b, const_a, flags)
    if a.kind is ValueKind.SET and b.kind is ValueKind.SET:
        sums = [x + y for x in a.elements for y in b.elements]
        merged = set_of(sums, width, **flags)
        if merged is not None:
            return merged
        if all(0 <= value <= unsigned_max(width) for value in sums):
            return _unsigned_hull(sums, width, flags)
        return unknown(width, **flags)
    # Two readings of the same bits add in the one both can state.
    orders = (bool(a.signed_bounds),) if a.signed_bounds == b.signed_bounds else (True, False)
    for signed in orders:
        range_a, range_b = (value.signed_reading() if signed else value.unsigned_reading() for value in (a, b))
        if range_a is not None and range_b is not None:
            break
    else:
        return unknown(width, **flags)
    low, high = range_a[0] + range_b[0], range_a[1] + range_b[1]
    stride = gcd(range_a[2], range_b[2])
    return _interval_or_unknown(low, high, stride, width, signed, flags)


def sub(a: Value, b: Value) -> Value:
    """Subtraction whose concrete results never wrap past the width.

    Any wrap widens the result to unknown. A constant on the right side
    shifts the left side; otherwise the right side is negated in its own
    reading and the addition runs on the negation.
    """
    _check_widths(a, b, "sub")
    width = a.width
    flags = _arithmetic_flags(a, b)
    if a.is_unknown or b.is_unknown:
        return unknown(width, **flags)
    const_b = b.as_constant()
    if const_b is not None:
        return _shift_value(a, -sign_bit_pattern(const_b, width), flags)
    if a.kind is ValueKind.INTERVAL and b.kind is ValueKind.INTERVAL:
        # Interval minus interval is the hull of the differences in one
        # reading both sides share.
        if a.signed_bounds == b.signed_bounds:
            low, high = a.low - b.high, a.high - b.low
            stride = gcd(a.stride, b.stride)
            return _interval_or_unknown(low, high, stride, width, a.signed_bounds, flags)
        reading_a = a.signed_reading()
        reading_b = b.signed_reading()
        if reading_a is not None and reading_b is not None:
            low, high = reading_a[0] - reading_b[1], reading_a[1] - reading_b[0]
            stride = gcd(reading_a[2], reading_b[2])
            return _interval_or_unknown(low, high, stride, width, True, flags)
        return unknown(width, **flags)
    negated = negate(b)
    if negated is None:
        return unknown(width, **flags)
    return add(a, negated)


def mul(a: Value, b: Value) -> Value:
    """Multiplication by a constant, or between small sets.

    Two non-constant intervals multiply to unknown: the hull of a
    product range is wrong whenever a factor's stride is not one.
    """
    _check_widths(a, b, "mul")
    width = a.width
    flags = _arithmetic_flags(a, b)
    const_a, const_b = a.as_constant(), b.as_constant()
    if const_b is None and const_a is not None:
        a, b = b, a
        const_a, const_b = const_b, const_a
    factor = const_b
    if factor is not None and sign_bit_pattern(factor, width) == 0:
        # Zero times anything is zero, an unknown factor included.
        return constant(0, width, **flags)
    if a.is_unknown or b.is_unknown:
        return unknown(width, **flags)
    if const_a is not None and const_b is not None:
        product = sign_bit_pattern(const_a, width) * sign_bit_pattern(const_b, width)
        return _signed_values([product], width, flags)
    if factor is not None:
        factor = sign_bit_pattern(factor, width)
        if a.kind is ValueKind.SET:
            products = [
                sign_bit_pattern(element, width) * factor for element in a.elements
            ]
            return _signed_values(products, width, flags)
        reading = a.signed_reading() if a.signed_bounds else a.unsigned_reading()
        if reading is None:
            return unknown(width, **flags)
        low, high, stride = reading
        scaled_low, scaled_high = low * factor, high * factor
        return _interval_or_unknown(
            min(scaled_low, scaled_high),
            max(scaled_low, scaled_high),
            stride * abs(factor),
            width,
            True,
            flags,
        )
    if a.kind is ValueKind.SET and b.kind is ValueKind.SET:
        products = [
            sign_bit_pattern(x, width) * sign_bit_pattern(y, width)
            for x in a.elements
            for y in b.elements
        ]
        return _signed_values(products, width, flags)
    return unknown(width, **flags)


def negate(a: Value) -> Value | None:
    """``-a``, or None when no reading of the domain covers it.

    A set negates element by element. An interval negates in its signed
    reading; one with no signed reading, or one holding the signed
    minimum (whose negation wraps back onto itself), gives None.
    """
    if a.is_unknown:
        return None
    if a.kind is ValueKind.SET:
        values = [-sign_bit_pattern(element, a.width) for element in a.elements]
        return _signed_values(values, a.width, _flags_keep(a))
    reading = a.signed_reading()
    if reading is None:
        return None
    low, high, stride = reading
    negated = _interval_or_unknown(-high, -low, stride, a.width, True, _flags_keep(a))
    return None if negated.is_unknown else negated


def shift_left(a: Value, bits: int) -> Value:
    """A left shift by a constant amount; overflow widens to unknown."""
    width = a.width
    if bits < 0 or bits >= width:
        return unknown(width, **_flags_keep(a))
    if a.is_unknown:
        return unknown(width, **_flags_keep(a))
    if a.kind is ValueKind.SET:
        shifted = [element << bits for element in a.elements]
        merged = set_of(shifted, width, **_flags_keep(a))
        if merged is not None:
            return merged
        if all(0 <= value <= unsigned_max(width) for value in shifted):
            return _unsigned_hull(shifted, width, _flags_keep(a))
        return unknown(width, **_flags_keep(a))
    # A range with negative numbers in it shifts in its signed reading,
    # as the scaled signed index it is.
    reading = a.unsigned_reading()
    signed = reading is None
    if signed:
        reading = a.signed_reading()
    if reading is None:
        return unknown(width, **_flags_keep(a))
    low, high, stride = reading
    return _interval_or_unknown(
        low << bits, high << bits, stride << bits, width, signed, _flags_keep(a)
    )


def complement(a: Value) -> Value:
    """Every bit of a value turned over: -1 less the value, which never wraps."""
    flags = {**_flags_keep(a), "param_source": None}
    if a.is_unknown:
        return unknown(a.width, **flags)
    top = unsigned_max(a.width)
    if a.kind is ValueKind.SET:
        return set_of([top - element for element in a.elements], a.width, **flags)
    start = -1 if a.signed_bounds else top
    return interval(start - a.high, start - a.low, a.width, stride=a.stride, signed=a.signed_bounds, **flags)


def shift_right(a: Value, bits: int, *, signed: bool) -> Value:
    """A right shift by a constant amount.

    An arithmetic shift of a value that may be negative widens to
    unknown, because a strided range of negatives does not shift to a
    strided range.
    """
    width = a.width
    if bits < 0 or bits >= width:
        return unknown(width, **_flags_keep(a))
    if a.is_unknown:
        return unknown(width, **_flags_keep(a))
    if a.kind is ValueKind.SET:
        if signed:
            shifted = [
                sign_bit_pattern(element, width) >> bits & unsigned_max(width)
                for element in a.elements
            ]
        else:
            shifted = [element >> bits for element in a.elements]
        merged = set_of(shifted, width, **_flags_keep(a))
        return merged if merged is not None else _unsigned_hull(shifted, width, _flags_keep(a))
    if signed:
        reading = a.signed_reading()
        if reading is None or reading[0] < 0:
            return unknown(width, **_flags_keep(a))
        low, high, stride = reading
        if low >> bits == high >> bits:
            return constant(low >> bits, width, **_flags_keep(a))
        return interval(
            low >> bits,
            high >> bits,
            width,
            stride=_shifted_stride(stride, bits),
            signed=True,
            **_flags_keep(a),
        )
    reading = _bit_patterns(a)
    if reading is None:
        return unknown(width, **_flags_keep(a))
    low, high, stride = reading
    if low >> bits == high >> bits:
        return constant(low >> bits, width, **_flags_keep(a))
    return interval(
        low >> bits,
        high >> bits,
        width,
        stride=_shifted_stride(stride, bits),
        **_flags_keep(a),
    )


def _shifted_stride(stride: int, bits: int) -> int:
    """The stride of a strided range shifted right by ``bits``.

    Shifting keeps the steps even only when the stride is a multiple of
    ``2**bits``: ``{0,5,10,15} >> 1`` is ``{0,2,5,7}``, which has no
    common step above one.
    """
    if stride % (1 << bits):
        return 1
    return max(stride >> bits, 1)


def bitwise_and(a: Value, b: Value) -> Value:
    """Bitwise AND: exact on sets, else bounded by a mask that is not negative."""
    return _bitwise(a, b, is_and=True)


def bitwise_or(a: Value, b: Value) -> Value:
    """Bitwise OR: exact on sets, else only for the zero and full masks."""
    return _bitwise(a, b, is_and=False)


def _bitwise(a: Value, b: Value, *, is_and: bool) -> Value:
    _check_widths(a, b, "and" if is_and else "or")
    combine = (lambda x, y: x & y) if is_and else (lambda x, y: x | y)
    width = a.width
    flags = _arithmetic_flags(a, b)
    if a.kind is ValueKind.SET and b.kind is ValueKind.SET:
        results = [combine(x, y) for x in a.elements for y in b.elements]
        merged = set_of(results, width, **flags)
        return merged if merged is not None else _unsigned_hull(results, width, flags)
    single, other = (a, b) if a.kind is ValueKind.SET else (b, a)
    if single.kind is ValueKind.SET:
        mask = single.as_constant()
        # The masks that decide alone work on an unknown other side too:
        # anything AND zero is zero, anything OR all-ones is all-ones,
        # zero OR x is x, and x AND the full mask is x.
        if is_and and mask == 0:
            return constant(0, width, **flags)
        if not is_and and mask == unsigned_max(width):
            return constant(unsigned_max(width), width, **flags)
        if mask == 0 and not is_and:
            return replace(other, **flags)
        if mask == unsigned_max(width) and is_and:
            return replace(other, **flags)
        if mask is not None and is_and and mask <= signed_max(width):
            # The result has no bit the mask lacks and never exceeds
            # the other side; it moves in steps of the lowest mask bit.
            reading = other.unsigned_reading()
            high = mask if reading is None else min(mask, reading[1])
            stride = mask & -mask
            return interval(0, high - high % stride, width, stride=stride, **flags)
    return unknown(width, **flags)


def _bit_patterns(a: Value) -> tuple[int, int, int] | None:
    """A value's unsigned reading, which numbers that are all negative have as well."""
    if a.kind is ValueKind.INTERVAL and a.signed_bounds and a.high < 0:
        return a.low + (1 << a.width), a.high + (1 << a.width), a.stride
    return a.unsigned_reading()


def zero_extend(a: Value, to_width: int) -> Value:
    """Read the same bits at a wider width, upper bits zero."""
    if to_width < a.width:
        raise ValueError("zero_extend needs a wider width")
    if a.is_unknown:
        return unknown(to_width, **_flags_keep(a))
    if a.kind is ValueKind.SET:
        return Value(ValueKind.SET, to_width, elements=a.elements, **_flags_keep(a))
    reading = _bit_patterns(a)
    if reading is None:
        return unknown(to_width, **_flags_keep(a))
    return interval(
        reading[0], reading[1], to_width, stride=reading[2], **_flags_keep(a)
    )


def sign_extend(a: Value, to_width: int) -> Value:
    """Read the same bits at a wider width, repeating the sign bit."""
    if to_width < a.width:
        raise ValueError("sign_extend needs a wider width")
    if a.is_unknown:
        return unknown(to_width, **_flags_keep(a))
    if a.kind is ValueKind.SET:
        # Each element re-signs at its own width: the 8-bit pattern 0xFF
        # is -1, which at 32 bits is 0xFFFFFFFF, not 0x000000FF.
        widened = [
            sign_bit_pattern(element, a.width) & unsigned_max(to_width)
            for element in a.elements
        ]
        merged = set_of(widened, to_width, **_flags_keep(a))
        return merged if merged is not None else unknown(to_width, **_flags_keep(a))
    reading = a.signed_reading()
    if reading is None:
        return unknown(to_width, **_flags_keep(a))
    return interval(reading[0], reading[1], to_width, stride=reading[2], signed=True, **_flags_keep(a))


def truncate(a: Value, to_width: int) -> Value:
    """Keep the low bits at a narrower width.

    Sound only while every value of the interval stays inside the
    narrower width's range, where truncation maps each value to itself;
    anything wider, including any wrap around the narrower width, widens
    to unknown.
    """
    if to_width > a.width:
        raise ValueError("truncate needs a narrower width")
    if a.is_unknown:
        return unknown(to_width, **_flags_keep(a))
    if a.kind is ValueKind.SET:
        reduced = [element & unsigned_max(to_width) for element in a.elements]
        return set_of(reduced, to_width, **_flags_keep(a)) or unknown(to_width, **_flags_keep(a))
    if a.signed_bounds:
        if -(1 << (to_width - 1)) <= a.low and a.high < (1 << (to_width - 1)):
            return Value(
                ValueKind.INTERVAL,
                to_width,
                low=a.low,
                high=a.high,
                stride=a.stride,
                signed_bounds=True,
                **_flags_keep(a),
            )
        return unknown(to_width, **_flags_keep(a))
    if a.high < (1 << to_width):
        return Value(
            ValueKind.INTERVAL,
            to_width,
            low=a.low,
            high=a.high,
            stride=a.stride,
            **_flags_keep(a),
        )
    return unknown(to_width, **_flags_keep(a))


# -- helpers -----------------------------------------------------------------


def _shift_value(value: Value, delta: int, flags: dict) -> Value:
    """A value shifted by a signed constant, wrap-checked.

    The shift runs in the value's unsigned reading while the results
    stay in it, and in its signed reading when they do not.
    """
    if value.kind is ValueKind.SET:
        shifted = [element + delta for element in value.elements]
        merged = set_of(shifted, value.width, **flags)
        if merged is not None:
            return merged
        if all(0 <= shifted_value <= unsigned_max(value.width) for shifted_value in shifted):
            return _unsigned_hull(shifted, value.width, flags)
        return _signed_values(
            [sign_bit_pattern(element, value.width) + delta for element in value.elements],
            value.width,
            flags,
        )
    reading = value.unsigned_reading()
    if reading is not None and reading[0] + delta >= 0 and reading[1] + delta > unsigned_max(value.width):
        # The delta is the bit pattern of a negative number, a frame
        # offset below the entry stack pointer: the sum is that much less.
        delta = sign_bit_pattern(delta & unsigned_max(value.width), value.width)
    if reading is not None and reading[0] + delta > unsigned_max(value.width):
        # Every value wraps, so the results are consecutive again.
        delta -= 1 << value.width
    if reading is not None and reading[0] + delta >= 0:
        return _interval_or_unknown(
            reading[0] + delta, reading[1] + delta, reading[2], value.width, False, flags
        )
    signed_reading = value.signed_reading()
    if signed_reading is not None:
        delta = sign_bit_pattern(delta, value.width)
        return _interval_or_unknown(
            signed_reading[0] + delta,
            signed_reading[1] + delta,
            signed_reading[2],
            value.width,
            True,
            flags,
        )
    return unknown(value.width, **flags)


def _unsigned_hull(values: list[int], width: int, flags: dict) -> Value:
    """The unsigned hull of bit patterns, all of which must fit the width."""
    stride = _common_stride(sorted(values))
    return interval(min(values), max(values), width, stride=stride, **flags)


def _signed_values(values: list[int], width: int, flags: dict) -> Value:
    """A value from signed numbers: a set when it fits, else a signed hull."""
    patterns = [value & unsigned_max(width) for value in values]
    merged = set_of(patterns, width, **flags)
    if merged is not None:
        return merged
    stride = _common_stride(sorted(values))
    low, high = min(values), max(values)
    return _interval_or_unknown(low, high, stride, width, True, flags)


def _interval_or_unknown(
    low: int,
    high: int,
    stride: int,
    width: int,
    signed: bool,
    flags: dict,
) -> Value:
    """An interval that stays in one reading, else unknown.

    A result whose bounds cross the wrap boundary of its reading widens
    to unknown: the domain keeps no wrapped intervals.
    """
    if signed:
        if low < signed_min(width) or high > signed_max(width) or low > high:
            return unknown(width, **flags)
    else:
        if low < 0 or high > unsigned_max(width) or low > high:
            return unknown(width, **flags)
    return interval(low, high, width, stride=max(stride, 1), signed=signed, **flags)
