"""The value domain, operation by operation.

Every expected value here was worked out by hand from the definitions in
``blint/lib/memsafe/domain.py``; nothing is printed from the code under
test. The boundary cases the engine depends on are covered one by one:
the smallest and largest signed and unsigned values, wrap-around on add
and sub, the set cap at eight elements, and narrowing on every signed
and unsigned comparison.
"""

import pytest

from blint.lib.memsafe import domain as d
from blint.lib.memsafe.domain import ValueKind


def test_constant_and_unknown_shapes() -> None:
    """A constant is a one-element set; unknown carries only width and flags."""
    five = d.constant(5, 64)
    assert five.kind is ValueKind.SET
    assert five.elements == (5,)
    assert five.is_constant
    assert five.as_constant() == 5
    top = d.unknown(32, from_param=True, from_input=True)
    assert top.is_unknown
    assert not top.is_constant
    assert top.as_constant() is None
    assert top.from_param and top.from_input


def test_parameter_value_carries_its_source() -> None:
    """The value of parameter 2 names parameter 2."""
    value = d.parameter(64, 2)
    assert value.is_unknown
    assert value.from_param
    assert value.param_source == 2
    assert not value.from_input


def test_set_rejects_more_than_eight_elements() -> None:
    """set_of refuses a ninth element instead of silently truncating."""
    assert d.set_of(range(8), 32) is not None
    assert d.set_of(range(9), 32) is None


def test_join_of_two_sets() -> None:
    """Two small sets join to the sorted union."""
    joined = d.join(d.constant(3, 32), d.constant(7, 32))
    assert joined.elements == (3, 7)
    same = d.join(d.constant(3, 32), d.constant(3, 32))
    assert same.elements == (3,)


def test_join_of_three_paths_keeps_the_set() -> None:
    """A set joined twice stays a set while the cap holds."""
    step = d.join(d.set_of([16, 32], 64), d.constant(48, 64))
    assert step.elements == (16, 32, 48)


def test_join_of_two_intervals() -> None:
    """Two adjacent intervals join to one hull with the shared stride."""
    left = d.interval(0, 10, 32, stride=2)
    right = d.interval(12, 20, 32, stride=2)
    joined = d.join(left, right)
    assert joined.kind is ValueKind.INTERVAL
    assert (joined.low, joined.high, joined.stride) == (0, 20, 2)


def test_join_with_unknown_is_unknown() -> None:
    """Any side being top makes the join top, with the flags kept."""
    joined = d.join(d.constant(5, 32), d.unknown(32, from_param=True))
    assert joined.is_unknown
    assert joined.from_param


def test_join_mixed_readings_is_unknown() -> None:
    """A negative signed interval and an unsigned interval share no reading."""
    negative = d.interval(-8, -4, 32, signed=True)
    plain = d.interval(4, 8, 32)
    assert d.join(negative, plain).is_unknown


def test_eight_value_set_growing_to_nine() -> None:
    """The ninth element pushes the set to an interval, never a truncation."""
    eight = d.set_of(range(1, 9), 32)
    assert eight is not None and len(eight.elements) == 8
    grown = d.join(eight, d.constant(9, 32))
    assert grown.kind is ValueKind.INTERVAL
    assert (grown.low, grown.high) == (1, 9)
    assert grown.contains(4) and grown.contains(6)


def test_widen_set_by_new_element() -> None:
    """A set whose successor arrives widens to the interval of the reading."""
    widened = d.widen(d.set_of([0, 1], 32), d.set_of([2], 32))
    assert widened.kind is ValueKind.INTERVAL
    assert widened.low == 0
    assert widened.high == d.unsigned_max(32)


def test_widen_stable_value_stays() -> None:
    """Widening a value by something it already contains is the identity."""
    value = d.interval(0, 100, 64)
    assert d.widen(value, d.constant(40, 64)) == value


def test_widen_interval_bounds_grow_to_the_reading_limit() -> None:
    """Each bound that grew goes to its reading's limit and then stops."""
    grown_high = d.widen(d.interval(0, 2, 64), d.constant(3, 64))
    assert (grown_high.low, grown_high.high) == (0, d.unsigned_max(64))
    stable = d.widen(grown_high, d.constant(1000, 64))
    assert stable == grown_high


def test_widen_signed_counter_grows_to_signed_max() -> None:
    """A signed-bounds interval widens within the signed reading."""
    widened = d.widen(d.interval(0, 2, 32, signed=True), d.interval(4, 5, 32, signed=True))
    assert (widened.low, widened.high) == (0, d.signed_max(32))
    assert widened.signed_bounds


def test_widen_on_loop_counter_by_hand() -> None:
    """The counter sequence of ``for (i = 0; i < n; i++)`` widens and stays.

    The loop body increments i, so the head sees {0}, then {1}, and the
    widening pushes the bound to the reading's limit. A fourth visit
    with a larger value changes nothing: the value is stable.
    """
    visits = [d.constant(0, 64), d.constant(1, 64), d.constant(2, 64), d.constant(9, 64)]
    state = visits[0]
    for arriving in visits[1:]:
        state = d.widen(state, d.join(state, arriving))
    assert state.kind is ValueKind.INTERVAL
    assert state.low == 0
    assert state.high == d.unsigned_max(64)
    assert d.widen(state, d.constant(10, 64)) == state


def test_narrow_unknown_by_signed_less_or_equal() -> None:
    """``len <= 64`` signed on an unknown 32-bit value gives the signed range."""
    narrowed = d.narrow_by_condition(
        d.unknown(32, from_param=True), "<=", d.constant(64, 32), signed=True, taken=True
    )
    assert narrowed.kind is ValueKind.INTERVAL
    assert (narrowed.low, narrowed.high) == (d.signed_min(32), 64)
    assert narrowed.signed_bounds
    assert narrowed.from_param


def test_narrow_unknown_by_signed_less() -> None:
    """``len < 64`` signed excludes the 64 itself."""
    narrowed = d.narrow_by_condition(d.unknown(32), "<", d.constant(64, 32), signed=True, taken=True)
    assert (narrowed.low, narrowed.high) == (d.signed_min(32), 63)


def test_narrow_unknown_by_unsigned_greater_or_equal() -> None:
    """``n >= 8`` unsigned on an unknown 64-bit value gives ``[8, UINT64_MAX]``."""
    narrowed = d.narrow_by_condition(d.unknown(64), ">=", d.constant(8, 64), signed=False, taken=True)
    assert (narrowed.low, narrowed.high) == (8, d.unsigned_max(64))


def test_narrow_unknown_by_unsigned_less_than_zero_stays_unknown() -> None:
    """``x < 0`` unsigned is never true, so the fall-through keeps the value.

    The taken edge has an empty implied range; the value comes back
    unchanged rather than fabricated.
    """
    value = d.unknown(64, from_input=True)
    assert d.narrow_by_condition(value, "<", d.constant(0, 64), signed=False, taken=True) == value
    fall_through = d.narrow_by_condition(value, "<", d.constant(0, 64), signed=False, taken=False)
    # The negated condition is ``x >= 0``, which unsigned is the whole
    # reading: narrowing an unknown to it carries no information.
    assert (fall_through.low, fall_through.high) == (0, d.unsigned_max(64))


def test_narrow_on_each_signed_comparison() -> None:
    """Every signed operator narrows an interval to the implied range."""
    value = d.interval(-100, 100, 32, signed=True)
    cases = {
        "<": (-100, 9),
        "<=": (-100, 10),
        ">": (11, 100),
        ">=": (10, 100),
    }
    for op, (low, high) in cases.items():
        narrowed = d.narrow_by_condition(value, op, d.constant(10, 32), signed=True, taken=True)
        assert (narrowed.low, narrowed.high) == (low, high), op
        flipped = d.narrow_by_condition(value, op, d.constant(10, 32), signed=True, taken=False)
        assert flipped.low <= value.low or flipped.high >= value.high, op


def test_narrow_on_each_unsigned_comparison() -> None:
    """Every unsigned operator narrows an interval to the implied range."""
    value = d.interval(0, 200, 32)
    cases = {
        "<": (0, 9),
        "<=": (0, 10),
        ">": (11, 200),
        ">=": (10, 200),
    }
    for op, (low, high) in cases.items():
        narrowed = d.narrow_by_condition(value, op, d.constant(10, 32), signed=False, taken=True)
        assert (narrowed.low, narrowed.high) == (low, high), op


def test_narrow_equality_on_a_set() -> None:
    """``x == 2`` keeps the matching element; the negative keeps the rest."""
    value = d.set_of([1, 2, 3], 32)
    taken = d.narrow_by_condition(value, "==", d.constant(2, 32), signed=False, taken=True)
    assert taken.elements == (2,)
    dropped = d.narrow_by_condition(value, "==", d.constant(2, 32), signed=False, taken=False)
    assert dropped.elements == (1, 3)


def test_narrow_not_equal_shrinks_interval_ends() -> None:
    """``x != 0`` on ``[0, 10]`` gives ``[1, 10]``; a hole in the middle stays."""
    shrunk = d.narrow_by_condition(d.interval(0, 10, 64), "!=", d.constant(0, 64), signed=False, taken=True)
    assert (shrunk.low, shrunk.high) == (1, 10)
    holey = d.narrow_by_condition(d.interval(0, 10, 64), "!=", d.constant(5, 64), signed=False, taken=True)
    assert (holey.low, holey.high) == (0, 10)


def test_narrow_after_widen_tightens_the_loop_bound() -> None:
    """Widening gives the whole reading; the loop condition gives the real range.

    This is the shape of ``for (i = 0; i < 10; i++)`` after the fixed
    point: the widened counter is ``[0, UINT64_MAX]``, and narrowing on
    the taken ``i < 10`` edge recovers ``[0, 9]``.
    """
    widened = d.widen(d.constant(0, 64), d.constant(1, 64))
    assert widened.high == d.unsigned_max(64)
    narrowed = d.narrow_by_condition(widened, "<", d.constant(10, 64), signed=False, taken=True)
    assert (narrowed.low, narrowed.high) == (0, 9)


@pytest.mark.parametrize(
    "op,signed,expected",
    [
        ("<", True, True),
        ("<=", True, True),
        (">", True, False),
        (">=", True, False),
        ("==", True, False),
        ("!=", True, True),
    ],
)
def test_compare_decided_signed(op: str, signed: bool, expected: bool) -> None:
    """3 op 5 is decided for every signed operator."""
    assert d.compare(d.constant(3, 32), op, d.constant(5, 32), signed=signed) is expected


@pytest.mark.parametrize(
    "op,expected",
    [("<", True), ("<=", True), (">", False), (">=", False), ("==", False), ("!=", True)],
)
def test_compare_decided_unsigned(op: str, expected: bool) -> None:
    """3 op 5 is decided unsigned as well."""
    assert d.compare(d.constant(3, 32), op, d.constant(5, 32), signed=False) is expected


def test_compare_undecided_leaves_none() -> None:
    """An overlap leaves ordered comparisons undecided."""
    left = d.interval(0, 10, 64)
    right = d.interval(5, 20, 64)
    for op in ("<", "<=", ">", ">=", "=="):
        assert d.compare(left, op, right, signed=False) is None
    assert d.compare(left, "!=", right, signed=False) is None


def test_compare_unknown_operand_is_none() -> None:
    """Either side unknown leaves every comparison undecided."""
    for op in ("<", "<=", ">", ">=", "==", "!="):
        assert d.compare(d.unknown(64), op, d.constant(1, 64), signed=False) is None
        assert d.compare(d.constant(1, 64), op, d.unknown(64), signed=False) is None


def test_compare_negative_against_zero_unsigned_has_no_reading() -> None:
    """An interval covering negatives is unreadable unsigned, so None."""
    negative = d.interval(-5, -1, 32, signed=True)
    assert d.compare(negative, "<", d.constant(0, 32), signed=True) is True
    assert d.compare(negative, "<", d.constant(0, 32), signed=False) is None


def test_compare_int_min_and_uint64_max_boundaries() -> None:
    """The extreme values compare exactly on both readings."""
    int_min = d.constant(d.signed_min(64) & d.unsigned_max(64), 64)
    int_max = d.constant(d.signed_max(64), 64)
    assert d.compare(int_min, "<", int_max, signed=True) is True
    assert d.compare(int_min, ">", int_max, signed=True) is False
    uint_max = d.constant(d.unsigned_max(64), 64)
    assert d.compare(uint_max, ">=", d.constant(0, 64), signed=False) is True
    assert d.compare(uint_max, "<", d.constant(0, 64), signed=False) is False
    # The same bits read signed are negative, so INT64_MIN <= them.
    assert d.compare(int_min, "<=", uint_max, signed=True) is True


def test_add_of_constants_wraps_exactly() -> None:
    """Constant addition wraps into the width and stays exact."""
    wrapped = d.add(d.constant(0xFFFFFFFF, 32), d.constant(1, 32))
    assert wrapped.elements == (0,)
    plain = d.add(d.constant(1, 32), d.constant(2, 32))
    assert plain.elements == (3,)


def test_add_interval_by_constant() -> None:
    """An interval plus a constant shifts bounds and stride."""
    shifted = d.add(d.interval(16, 48, 64, stride=16), d.constant(8, 64))
    assert (shifted.low, shifted.high, shifted.stride) == (24, 56, 16)


def test_add_interval_wrap_widens_to_unknown() -> None:
    """A shift that carries only part of an interval past the top is unknown.

    One that carries every value over gives consecutive values again.
    """
    high = d.interval(d.unsigned_max(64) - 4, d.unsigned_max(64) - 1, 64)
    assert d.add(high, d.constant(3, 64)).is_unknown
    assert d.add(high, d.constant(8, 64)).unsigned_reading()[:2] == (3, 6)


def test_add_two_intervals_shares_a_reading() -> None:
    """Two unsigned intervals add to the hull of the sums."""
    left = d.interval(0, 10, 64)
    right = d.interval(1, 2, 64)
    summed = d.add(left, right)
    assert (summed.low, summed.high) == (1, 12)
    negative = d.interval(-10, -5, 64, signed=True)
    mixed = d.add(left, negative)
    assert (mixed.low, mixed.high, mixed.signed_bounds) == (-10, 5, True)


def test_add_keeps_a_single_parameter_source() -> None:
    """``param + 4`` still names the parameter; two parameters name none."""
    shifted = d.add(d.parameter(64, 1), d.constant(4, 64))
    assert shifted.is_unknown
    assert shifted.param_source == 1
    assert shifted.from_param
    mixed = d.add(d.parameter(64, 1), d.parameter(64, 2))
    assert mixed.is_unknown
    assert mixed.param_source is None
    assert mixed.from_param


def test_sub_of_constant_shifts_down() -> None:
    """``param - 1`` stays unknown, derived from the parameter."""
    lowered = d.sub(d.parameter(64, 2), d.constant(1, 64))
    assert lowered.is_unknown
    assert lowered.from_param
    assert lowered.param_source == 2
    exact = d.sub(d.interval(16, 48, 64), d.constant(8, 64))
    assert (exact.low, exact.high) == (8, 40)


def test_sub_interval_wrap_widens_to_unknown() -> None:
    """A shift no reading of the value can represent widens to unknown.

    ``[0, 3] - 8`` reads exactly as the signed range ``[-8, -5]``, and
    the narrower test covers that; a range spanning both halves of the
    width has no reading a downward shift can keep, so it goes unknown.
    """
    wide = d.interval(0, d.unsigned_max(64), 64)
    assert d.sub(wide, d.constant(8, 64)).is_unknown
    exact_negative = d.sub(d.interval(0, 3, 64), d.constant(8, 64))
    assert exact_negative.signed_bounds
    assert (exact_negative.low, exact_negative.high) == (-8, -5)


def test_sub_negative_constant_is_addition() -> None:
    """Subtracting a negative constant shifts the interval up."""
    raised = d.sub(d.interval(16, 48, 64), d.constant(-8, 64))
    assert (raised.low, raised.high) == (24, 56)


def test_sub_of_intervals() -> None:
    """Two unsigned intervals subtract to a hull when both share a reading."""
    left = d.interval(100, 200, 64)
    right = d.interval(10, 20, 64)
    difference = d.sub(left, right)
    assert (difference.low, difference.high) == (80, 190)


def test_mul_constants_signed_and_unsigned() -> None:
    """Constant multiplication is exact, including a negative product."""
    assert d.mul(d.constant(12, 32), d.constant(3, 32)).elements == (36,)
    negative = d.mul(d.constant(3, 32), d.constant(0xFFFFFFFF, 32))
    assert negative.signed_constant() == -3


def test_mul_interval_by_constant_scales_stride() -> None:
    """A strided interval times four scales bounds and stride."""
    scaled = d.mul(d.interval(0, 10, 32, stride=2), d.constant(4, 32))
    assert (scaled.low, scaled.high, scaled.stride) == (0, 40, 8)


def test_mul_interval_by_negative_constant_flips_bounds() -> None:
    """A negative factor swaps the bounds and keeps them signed."""
    flipped = d.mul(d.interval(1, 3, 32), d.constant(0xFFFFFFFF, 32))
    assert flipped.signed_bounds
    assert (flipped.low, flipped.high) == (-3, -1)


def test_mul_two_intervals_is_unknown() -> None:
    """The hull of a product range lies when a stride is not one."""
    assert d.mul(d.interval(0, 10, 64), d.interval(1, 2, 64)).is_unknown


def test_mul_by_zero_is_zero() -> None:
    assert d.mul(d.unknown(32), d.constant(0, 32)).elements == (0,)
    assert d.mul(d.interval(1, 2, 32), d.constant(0, 32)).elements == (0,)


def test_shift_left_set_and_interval() -> None:
    """A shift by a constant moves sets and scales interval bounds."""
    from_set = d.shift_left(d.set_of([1, 2], 32), 4)
    assert from_set.elements == (16, 32)
    from_interval = d.shift_left(d.interval(1, 3, 64), 4)
    assert (from_interval.low, from_interval.high) == (16, 48)


def test_shift_left_overflow_widens_to_unknown() -> None:
    """A set wraps exactly; an interval whose shift leaves the width is unknown."""
    wrapped = d.shift_left(d.constant(1 << 62, 64), 3)
    assert wrapped.elements == (0,)
    assert d.shift_left(d.interval(1 << 60, 1 << 61, 64), 4).is_unknown


def test_shift_right_unsigned_and_signed() -> None:
    """A logical shift works on the unsigned reading, arithmetic on signed."""
    logical = d.shift_right(d.interval(16, 48, 64), 2, signed=False)
    assert (logical.low, logical.high) == (4, 12)
    signed = d.shift_right(d.interval(16, 48, 64, signed=True), 2, signed=True)
    assert (signed.low, signed.high) == (4, 12)
    negative = d.interval(-16, -4, 32, signed=True)
    assert d.shift_right(negative, 1, signed=True).is_unknown


def test_shift_by_width_or_more_is_unknown() -> None:
    """Shifting by the width or more destroys the value."""
    assert d.shift_left(d.constant(1, 64), 64).is_unknown
    assert d.shift_right(d.constant(1, 64), 64, signed=False).is_unknown


def test_bitwise_and_masks() -> None:
    """Sets AND exactly; a mask bounds anything else from zero to the mask."""
    exact = d.bitwise_and(d.constant(0xFF, 32), d.constant(0x0F, 32))
    assert exact.elements == (15,)
    assert d.bitwise_and(d.unknown(32), d.constant(0, 32)).elements == (0,)
    kept = d.bitwise_and(d.interval(4, 8, 64), d.constant(d.unsigned_max(64), 64))
    assert (kept.low, kept.high) == (4, 8)
    masked = d.bitwise_and(d.interval(4, 8, 64), d.constant(0xF, 64))
    assert (masked.low, masked.high, masked.stride) == (0, 8, 1)
    aligned = d.bitwise_and(d.unknown(64), d.constant(0x1F0, 64))
    assert (aligned.low, aligned.high, aligned.stride) == (0, 0x1F0, 16)
    # A mask with the sign bit bounds nothing below the whole reading.
    assert d.bitwise_and(d.unknown(64), d.constant(d.unsigned_max(64) - 15, 64)).as_constant() is None


def test_bitwise_or_masks() -> None:
    """Sets OR exactly; a zero mask keeps the other side, a full one saturates."""
    exact = d.bitwise_or(d.constant(0xF0, 32), d.constant(0x0F, 32))
    assert exact.elements == (255,)
    kept = d.bitwise_or(d.interval(4, 8, 64), d.constant(0, 64))
    assert (kept.low, kept.high) == (4, 8)
    assert d.bitwise_or(d.unknown(32), d.constant(d.unsigned_max(32), 32)).elements == (
        d.unsigned_max(32),
    )


def test_zero_extend_keeps_bit_patterns() -> None:
    """Zero extension moves a value to a wider width unchanged in bits."""
    widened = d.zero_extend(d.constant(0xFF, 8), 32)
    assert widened.width == 32 and widened.elements == (0xFF,)
    interval_wide = d.zero_extend(d.interval(0, 100, 8), 32)
    assert (interval_wide.low, interval_wide.high) == (0, 100)


def test_zero_extend_of_a_negative_interval_keeps_its_bit_patterns() -> None:
    """-4 to -1 at 32 bits are the patterns 0xfffffffc to 0xffffffff."""
    negative = d.interval(-4, -1, 32, signed=True)
    widened = d.zero_extend(negative, 64)
    assert (widened.low, widened.high, widened.signed_bounds) == (0xFFFFFFFC, 0xFFFFFFFF, False)
    # A range on both sides of zero has patterns at both ends.
    assert d.zero_extend(d.interval(-4, 1, 32, signed=True), 64).is_unknown


def test_shift_and_complement_of_a_negative_interval() -> None:
    """The top bit of every negative number is one, and its complement is not negative."""
    negative = d.interval(-(2**31), -1, 32, signed=True)
    assert d.shift_right(negative, 31, signed=False).elements == (1,)
    turned = d.complement(negative)
    assert (turned.low, turned.high) == (0, 2**31 - 1)
    assert d.complement(d.interval(3, 9, 8)).unsigned_reading()[:2] == (246, 252)


def test_sign_extend_keeps_signed_bounds() -> None:
    """Sign extension keeps the signed range and the width changes."""
    widened = d.sign_extend(d.interval(-8, 7, 8, signed=True), 32)
    assert widened.width == 32
    assert (widened.low, widened.high, widened.signed_bounds) == (-8, 7, True)
    upper = d.interval(0x8000, 0x9000, 16)
    extended = d.sign_extend(upper, 32)
    assert extended.signed_bounds
    assert (extended.low, extended.high) == (-0x8000, -0x7000)


def test_sign_extend_set_resigns_elements() -> None:
    """Each set element re-signs at its own width.

    The 8-bit pattern 0xFF is -1; sign-extended to 32 bits it is
    0xFFFFFFFF, not 0x000000FF.
    """
    widened = d.sign_extend(d.constant(0xFF, 8), 32)
    assert widened.elements == (d.unsigned_max(32),)
    assert widened.signed_constant() == -1
    positive = d.sign_extend(d.constant(0x7F, 8), 32)
    assert positive.elements == (0x7F,)


def test_truncate_fitting_interval_keeps_bounds() -> None:
    """A truncation whose values all fit the narrower width keeps them."""
    narrowed = d.truncate(d.interval(0, 100, 32), 8)
    assert narrowed.width == 8
    assert (narrowed.low, narrowed.high) == (0, 100)
    signed = d.truncate(d.interval(-100, 100, 32, signed=True), 8)
    assert signed.signed_bounds and (signed.low, signed.high) == (-100, 100)


def test_truncate_past_the_narrow_width_widens_to_unknown() -> None:
    """Truncation of a range that wraps the narrower width is unknown."""
    assert d.truncate(d.interval(0, 300, 32), 8).is_unknown
    assert d.truncate(d.interval(0, d.unsigned_max(64), 64), 32).is_unknown


def test_truncate_set_wraps_elementwise() -> None:
    """A set truncates exactly, element by element."""
    reduced = d.truncate(d.set_of([0x1FF, 0x2FF], 32), 8)
    assert reduced.elements == (0xFF,)


def test_truncate_too_few_elements_widens() -> None:
    """A truncation collapsing nine distinct values to wrapped ones is unknown."""
    nine = d.join(d.set_of(range(0x100, 0x108), 32), d.constant(0x108, 32))
    assert d.truncate(nine, 8).is_unknown


def test_signed_reading_of_hull_and_halves() -> None:
    """The signed reading hulls sets and reads unsigned halves correctly."""
    hull = d.set_of([0, 5, 3], 32)
    assert hull.signed_reading() == (0, 5, 1)
    upper = d.interval(0x80000000, 0x80000004, 32, stride=4)
    assert upper.signed_reading() == (-0x80000000, -0x7FFFFFFC, 4)
    spanning = d.interval(0x7FFFFFFF, 0x80000001, 32)
    assert spanning.signed_reading() is None
    assert spanning.unsigned_reading() == (0x7FFFFFFF, 0x80000001, 1)


def test_contains_and_desc() -> None:
    """contains decides membership; desc prints the three shapes."""
    assert d.interval(0, 10, 64, stride=2).contains(4)
    assert not d.interval(0, 10, 64, stride=2).contains(5)
    assert d.unknown(64).contains(123456)
    assert d.constant(256, 32).desc() == "{256}"
    assert d.interval(0, 9, 32).desc() == "[0,9]"
    assert d.interval(0, 9, 32, stride=3).desc() == "[0,9]/3"
    assert d.unknown(16).desc() == "unknown16"


def test_meet_of_intervals_and_sets() -> None:
    """The meet is the intersection, in sets and intervals alike."""
    sets = d.meet(d.set_of([1, 2, 3], 32), d.set_of([2, 3, 4], 32))
    assert sets.elements == (2, 3)
    intervals = d.meet(d.interval(0, 10, 64), d.interval(5, 20, 64))
    assert (intervals.low, intervals.high) == (5, 10)
    with_unknown = d.meet(d.unknown(64), d.interval(5, 20, 64))
    assert (with_unknown.low, with_unknown.high) == (5, 20)
    empty = d.meet(d.interval(0, 10, 64), d.interval(50, 60, 64))
    assert empty.is_unknown


def test_is_subset() -> None:
    """Subset decides loop stability and join stability."""
    assert d.is_subset(d.constant(4, 64), d.interval(0, 10, 64))
    assert d.is_subset(d.interval(2, 6, 64), d.interval(0, 10, 64))
    assert not d.is_subset(d.interval(0, 10, 64), d.interval(2, 6, 64))
    assert not d.is_subset(d.unknown(64), d.interval(0, 10, 64))
    assert d.is_subset(d.constant(4, 64), d.set_of([2, 4, 6], 64))
    assert not d.is_subset(d.constant(5, 64), d.set_of([2, 4, 6], 64))


# -- soundness cases from a brute-force check at width 8 ---------------------
#
# Each case below is a minimal input where an earlier version of the
# domain returned a value missing a concrete result, raised, or dropped a
# flag. The expected values were worked out by enumerating the concrete
# 8-bit values by hand.


def test_contains_reads_a_signed_interval_through_the_sign() -> None:
    """The pattern 0xFC is -4, which a signed [-4,4] holds."""
    signed = d.interval(-4, 4, 8, signed=True)
    assert signed.contains(0xFC)
    assert not signed.contains(0x80)
    # {1, 2, 200, 255} read signed is {1, 2, -56, -1}; the even values
    # -56 and 2 are on the grid of [-128,126]/2.
    met = d.meet(d.set_of([1, 2, 200, 255], 8), d.interval(-128, 126, 8, stride=2, signed=True))
    assert met.elements == (2, 200)


def test_ordering_narrow_keeps_values_below_the_largest_bound() -> None:
    """``x < y`` for y in {2, 254} allows every x below 254."""
    below = d.narrow_by_condition(
        d.interval(0, 20, 8), "<", d.set_of([2, 254], 8), signed=False, taken=True
    )
    assert (below.low, below.high) == (0, 20)
    # ``x > y`` for y in [1,6] allows every x above 1.
    above = d.narrow_by_condition(
        d.interval(0, 10, 8, stride=2), ">", d.interval(1, 6, 8), signed=False, taken=True
    )
    assert all(above.contains(x) for x in (2, 4, 6, 8, 10))
    # The fall-through of ``x <= y`` is ``x > y`` for some y.
    not_at_most = d.narrow_by_condition(
        d.interval(0, 124, 8, stride=4, signed=True),
        "<=",
        d.interval(-9, 1, 8, stride=2, signed=True),
        signed=True,
        taken=False,
    )
    assert not_at_most.contains(0)


def test_compare_of_two_sets_decides_only_constants_and_disjoint_sets() -> None:
    """{1,2} == {2,3} holds for x=y=2 and fails for x=1."""
    one_two = d.set_of([1, 2], 8)
    assert d.compare(one_two, "==", d.set_of([2, 3], 8), signed=False) is None
    assert d.compare(one_two, "==", one_two, signed=False) is None
    assert d.compare(one_two, "!=", one_two, signed=False) is None
    assert d.compare(one_two, "==", d.set_of([3, 4], 8), signed=False) is False
    assert d.compare(one_two, "!=", d.set_of([3, 4], 8), signed=False) is True


def test_compare_equality_of_two_grids_that_share_a_point() -> None:
    """[0,100]/2 and [50,60]/3 share 54, so neither == nor != is decided."""
    evens = d.interval(0, 100, 8, stride=2)
    threes = d.interval(50, 60, 8, stride=3)
    assert d.compare(evens, "==", threes, signed=False) is None
    assert d.compare(evens, "!=", threes, signed=False) is None


def test_is_subset_needs_the_inner_steps_on_the_outer_grid() -> None:
    """[0,5] holds 1, which the even [0,254]/2 does not."""
    assert not d.is_subset(d.interval(0, 5, 8), d.interval(0, 254, 8, stride=2))
    assert d.is_subset(d.interval(4, 8, 8, stride=4), d.interval(0, 254, 8, stride=2))
    widened = d.widen(d.interval(0, 10, 8, stride=2), d.interval(1, 6, 8))
    assert all(widened.contains(x) for x in range(11))


def test_widen_stride_covers_the_new_values_grid() -> None:
    """Widening the multiples of 4 by the odd [-9,1]/2 keeps the odd values."""
    grown = d.widen(
        d.interval(0, 124, 8, stride=4, signed=True), d.interval(-9, 1, 8, stride=2, signed=True)
    )
    assert grown.contains(1)
    assert grown.contains(0xF7)  # -9
    up = d.widen(
        d.interval(-49, -45, 8, stride=4, signed=True), d.interval(1, 41, 8, stride=4, signed=True)
    )
    assert up.contains(1)
    assert up.contains(41)


def test_shift_right_of_a_stride_that_is_not_a_power_of_two() -> None:
    """{0,5,10,15,20} >> 1 is {0,2,5,7,10}, which has no step above one."""
    logical = d.shift_right(d.interval(0, 20, 8, stride=5), 1, signed=False)
    assert all(logical.contains(x) for x in (0, 2, 5, 7, 10))
    arithmetic = d.shift_right(d.interval(0, 28, 8, stride=7, signed=True), 1, signed=True)
    assert all(arithmetic.contains(x) for x in (0, 3, 7, 10, 14))


def test_negate_of_the_signed_minimum_does_not_raise() -> None:
    """-(-128) wraps to -128 at 8 bits; no signed interval names it."""
    assert d.negate(d.interval(-128, 0, 8, signed=True)) is None
    difference = d.sub(d.set_of([0, 1], 8), d.interval(-128, -120, 8, signed=True))
    assert difference.contains(128)  # 0 - (-128)
    assert difference.contains(121)  # 1 - (-120)


def test_negate_and_sub_keep_the_flags_of_a_zero_interval() -> None:
    """Negating [0,0] keeps its flags, and so does subtracting it."""
    negated = d.negate(d.interval(0, 0, 8, from_param=True))
    assert negated is not None and negated.from_param
    assert d.sub(d.constant(5, 8), d.interval(0, 0, 8, from_input=True)).from_input


def test_identity_masks_keep_the_masks_flags() -> None:
    """``0 | x`` and ``-1 & x`` are x, still derived from the mask's source."""
    ored = d.bitwise_or(d.constant(0, 8, from_input=True), d.interval(1, 5, 8))
    assert (ored.low, ored.high) == (1, 5)
    assert ored.from_input
    anded = d.bitwise_and(d.constant(255, 8, from_param=True), d.interval(1, 5, 8))
    assert anded.from_param


def test_widen_of_a_contained_value_keeps_the_new_flags() -> None:
    """A loop value that gains an input source keeps the flag at the head."""
    widened = d.widen(d.interval(0, 10, 8), d.interval(1, 2, 8, from_input=True))
    assert (widened.low, widened.high) == (0, 10)
    assert widened.from_input


def test_narrow_merges_the_flags_of_both_sides() -> None:
    """Narrowing a parameter value by {3} keeps the parameter flag."""
    narrowed = d.narrow(d.parameter(8, 0), d.set_of([3], 8))
    assert narrowed.elements == (3,)
    assert narrowed.from_param


def test_join_of_equal_values_from_two_parameters_names_neither() -> None:
    """The constant 1 from parameter 0 joined with 1 from parameter 1."""
    joined = d.join(d.constant(1, 8, param_source=0), d.constant(1, 8, param_source=1))
    assert joined.elements == (1,)
    assert joined.param_source is None


def test_interval_high_is_moved_onto_the_stride_grid() -> None:
    """[0,7]/2 is {0,2,4,6}; the constructor stores high as 6."""
    evens = d.interval(0, 7, 8, stride=2)
    assert evens.high == 6
    # Excluding 7, which the interval does not hold, keeps 6.
    assert d.narrow_by_condition(
        evens, "!=", d.constant(7, 8), signed=False, taken=True
    ).contains(6)
    # [1,6]/2 is {1,3,5}; its negation is {-5,-3,-1}.
    negated = d.negate(d.interval(1, 6, 8, stride=2))
    assert all(negated.contains(x & 0xFF) for x in (-5, -3, -1))
    # {0,2,4,6} times -1 is {-6,-4,-2,0}.
    product = d.mul(evens, d.constant(255, 8))
    assert all(product.contains(x & 0xFF) for x in (-6, -4, -2, 0))


@pytest.mark.parametrize(
    "operation",
    [
        lambda a, b: d.add(a, b),
        lambda a, b: d.sub(a, b),
        lambda a, b: d.mul(a, b),
        lambda a, b: d.bitwise_and(a, b),
        lambda a, b: d.bitwise_or(a, b),
        lambda a, b: d.compare(a, "<", b, signed=False),
        lambda a, b: d.meet(a, b),
    ],
    ids=["add", "sub", "mul", "and", "or", "compare", "meet"],
)
def test_two_operand_operations_reject_mixed_widths(operation) -> None:
    """An 8-bit value never combines silently with a 16-bit one."""
    with pytest.raises(ValueError):
        operation(d.constant(1, 8), d.constant(300, 16))


def test_drop_constant_reads_a_signed_interval_through_the_sign() -> None:
    """[-5,5] known to differ from the pattern of -5 starts at -4."""
    narrowed = d.narrow_by_condition(
        d.interval(-5, 5, 8, signed=True), "!=", d.constant(-5, 8), signed=True, taken=True
    )
    assert (narrowed.low, narrowed.high) == (-4, 5)
