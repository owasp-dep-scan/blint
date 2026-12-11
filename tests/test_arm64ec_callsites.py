"""Call-site recovery rules that only ARM64EC and variadic callees need.

The ARM64EC call checker (``blr x9``) preserves the argument registers, so a
value set before it reaches the real call after it. A variadic callee reads
only its named arguments from registers when the convention passes the
variadic ones elsewhere: Apple arm64 puts them on the stack, and ARM64EC
passes x0-x3 and the rest through the pointer in x4 and the size in x5.
Each case has a plain AArch64 control that shows the value the rule removes
or keeps.
"""

import pytest

from blint.lib.abi import (
    AAPCS64,
    APPLE_ARM64,
    ARM64EC,
    variadic_named_parameters,
    variadic_register_positions,
)
from blint.lib.absint import (
    ARM64_MODEL,
    ARM64EC_MODEL,
    model_for_target,
    recover_call_site_arguments_with_method,
)
from blint.lib.memsafe.isa.decode import normalize_arch


def _func(assembly: str, callee: str | None, kind: str = "direct", operand: str = "#64") -> dict:
    lines = assembly.split("\n")
    return {
        "name": "f",
        "address": "0x1000",
        "assembly": assembly,
        "instruction_count": len(lines),
        "cfg": {"blocks": [{"instructions": len(lines)}], "edges": []},
        "direct_call_targets": [{"target_name": callee, "raw_operand": operand, "kind": kind}],
    }


def _arguments(func: dict, triple: str, fmt: str) -> list[list]:
    records, method = recover_call_site_arguments_with_method(func, triple, fmt)
    assert method == "dataflow"
    return [record["arguments"] for record in records]


# Microsoft's ARM64EC variadic shape: x4 points at the stack arguments and x5
# holds their size, so the 8 in x5 is not an argument of printf.
PRINTF_VARIADIC = "mov x0, #1\nmov x4, sp\nmov x5, #8\nbl #64"


def test_arm64ec_variadic_size_register_is_not_an_argument():
    (arguments,) = _arguments(_func(PRINTF_VARIADIC, "printf"), "arm64ec-pc-windows-msvc", "PE")
    assert arguments[0] == 1
    assert arguments[4:] == [None] * 4


def test_aapcs64_variadic_arguments_stay_in_registers():
    (arguments,) = _arguments(_func(PRINTF_VARIADIC, "printf"), "aarch64-unknown-linux-gnu", "ELF")
    assert arguments[5] == 8


def test_apple_arm64_variadic_arguments_are_on_the_stack():
    func = _func("mov x1, #64\nmov x3, #7\nbl #64", "_snprintf")
    (apple,) = _arguments(func, "aarch64-apple-macosx", "MachO")
    # snprintf names three parameters; x3 is not where the fourth goes.
    assert apple[1] == 64
    assert apple[3] is None
    (linux,) = _arguments(
        _func("mov x1, #64\nmov x3, #7\nbl #64", "snprintf"), "aarch64-unknown-linux-gnu", "ELF"
    )
    assert linux[3] == 7


CHECKER = "mov x0, #5\nmov x9, x16\nblr x9\nblr x11"


def test_arm64ec_call_checker_is_not_a_call_site_and_preserves_arguments():
    func = _func(CHECKER, None, kind="indirect", operand="x11")
    records, _ = recover_call_site_arguments_with_method(func, "arm64ec-pc-windows-msvc", "PE")
    assert [record["instruction"] for record in records] == ["blr x11"]
    assert records[0]["arguments"][0] == 5


def test_plain_aarch64_blr_x9_is_a_call_that_clobbers():
    func = _func(CHECKER, None, kind="indirect", operand="x11")
    records, _ = recover_call_site_arguments_with_method(func, "aarch64-pc-windows-msvc", "PE")
    assert [record["instruction"] for record in records] == ["blr x9", "blr x11"]
    assert records[1]["arguments"][0] is None


def test_arm64ec_model_and_isa_selection():
    assert model_for_target("arm64ec-pc-windows-msvc") is ARM64EC_MODEL
    assert model_for_target("aarch64-pc-windows-msvc") is ARM64_MODEL
    assert normalize_arch("arm64ec-pc-windows-msvc") == "aarch64"
    # The ARM64X image triple names no single instruction set.
    assert normalize_arch("arm64x-pc-windows-msvc") is None


@pytest.mark.parametrize(
    "callee,expected",
    [
        ("printf", 1),
        ("_snprintf", 3),
        ("msvcrt.dll::fprintf", 2),
        ("__imp_sprintf", 2),
        ("open@GLIBC_2.2.5", 2),
        ("memcpy", None),
    ],
)
def test_variadic_named_parameters_spellings(callee, expected):
    assert variadic_named_parameters(callee) == expected


def test_variadic_register_positions_per_convention():
    assert variadic_register_positions(APPLE_ARM64, "snprintf") == 3
    assert variadic_register_positions(ARM64EC, "printf") == 4
    assert variadic_register_positions(AAPCS64, "printf") is None
    assert variadic_register_positions(ARM64EC, "memcpy") is None
