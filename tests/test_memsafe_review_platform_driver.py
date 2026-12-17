"""Driver IRP input sources at the WDK wdm.h offsets.

``wdk_layout_driver.c`` declares IO_STACK_LOCATION the way wdm.h does: the
DeviceIoControl members after the first carry POINTER_ALIGNMENT, which is
DECLSPEC_ALIGN(8) on _WIN64 and empty on x86, and the x86 structure is
packed to four bytes. Its static assertions pin OutputBufferLength,
InputBufferLength, IoControlCode and Type3InputBuffer at 0x08, 0x10, 0x18
and 0x20 on x64 and ARM64 (structure size 0x48) and at 0x04, 0x08, 0x0C and
0x10 on x86 (structure size 0x24). The three .sys files are that source
built with Homebrew clang 23.1.7 and lld-link 23.1.7:

    clang --target=<arch>-pc-windows-msvc -O1 -c wdk_layout_driver.c
    lld-link /driver /subsystem:native /entry:DriverEntry /nodefaultlib

The dispatch routine is the first function in each image. The load
addresses below are read from ``llvm-objdump -d`` of each image.
"""

from __future__ import annotations

from pathlib import Path

import lief
import pytest

from blint.lib.memsafe.engine import analyze_function
from blint.lib.memsafe.replay import state_after
from blint.lib.memsafe.state import Pointer

pytestmark = pytest.mark.needs_disassembler

DRIVER_DIR = Path(__file__).resolve().parent / "data" / "memory-safety" / "driver"

# (image, arch target, dispatch start, dispatch end, destination register,
#  {load address: field})
CASES = [
    (
        "wdk_layout_driver_x86_64.sys",
        "x86_64-pc-windows-msvc",
        0x140001000,
        0x140001045,
        "rax",
        {
            0x140001007: "OutputBufferLength",  # mov eax, [rcx+0x8]
            0x140001010: "InputBufferLength",  # mov eax, [rcx+0x10]
            0x140001019: "IoControlCode",  # mov eax, [rcx+0x18]
            0x140001032: "Type3InputBuffer",  # mov rax, [rcx+0x20]
            0x140001036: "Type3InputBuffer byte",  # movzx eax, byte [rax]
        },
    ),
    (
        "wdk_layout_driver_aarch64.sys",
        "aarch64-pc-windows-msvc",
        0x140001000,
        0x140001058,
        "x9",
        {
            0x140001008: "OutputBufferLength",  # ldr w9, [x8, #0x8]
            0x140001014: "InputBufferLength",  # ldr w9, [x8, #0x10]
            0x140001020: "IoControlCode",  # ldr w9, [x8, #0x18]
        },
    ),
    (
        "wdk_layout_driver_aarch64.sys",
        "aarch64-pc-windows-msvc",
        0x140001000,
        0x140001058,
        "x8",
        {
            0x140001038: "Type3InputBuffer",  # ldr x8, [x8, #0x20]
            0x140001044: "Type3InputBuffer byte",  # ldrb w8, [x8]
        },
    ),
    (
        "wdk_layout_driver_i686.sys",
        "i386-pc-windows-msvc",
        0x401000,
        0x401040,
        "eax",
        {
            0x401007: "OutputBufferLength",  # mov eax, [ecx+0x4]
            0x40100F: "InputBufferLength",  # mov eax, [ecx+0x8]
            0x401017: "IoControlCode",  # mov eax, [ecx+0xc]
            0x40102F: "Type3InputBuffer",  # mov eax, [ecx+0x10]
            0x401032: "Type3InputBuffer byte",  # movzx eax, byte [eax]
        },
    ),
]


@pytest.mark.parametrize(
    "image, arch, start, end, register, loads",
    CASES,
    ids=[f"{case[0]}-{case[4]}" for case in CASES],
)
def test_dispatch_routine_reads_request_fields_as_input(image, arch, start, end, register, loads):
    parsed = lief.parse(str(DRIVER_DIR / image))
    analysis = analyze_function(
        parsed,
        address=start,
        size=end - start,
        arch_target=arch,
        driver_irp=True,
        function_end=end,
    )
    assert analysis.converged, analysis.reason
    fx = analysis.fixed_point
    for address, field in loads.items():
        state = state_after(fx, address)
        assert state is not None, f"{field} load at {address:#x} not reached"
        value = state.registers.get(register)
        if field == "Type3InputBuffer":
            # The pointer the request carries for METHOD_NEITHER: a load
            # through it reads input bytes.
            assert isinstance(value, Pointer), f"{field} at {address:#x}: {value}"
        else:
            assert value is not None and not isinstance(value, Pointer), (
                f"{field} at {address:#x}: {value}"
            )
            assert value.from_input, f"{field} at {address:#x} is not input: {value}"
