"""The Windows no-return functions that count only for PE imports."""

import pytest

from blint.lib.call_names import (
    PE_IMPORT_NORETURN,
    ImportName,
    is_noreturn_call_name,
    is_noreturn_import,
    noreturn_calls,
)
from blint.lib.disassembler import fill_noreturn_calls
from blint.lib.memsafe.apis import table
from blint.lib.memsafe.isa.model import Instruction, InstructionKind

NEVER_RETURN = [
    ("KERNEL32.dll", "ExitThread"),
    ("KERNEL32.dll", "FreeLibraryAndExitThread"),
    ("api-ms-win-core-errorhandling-l1-1-3.dll", "RaiseFailFastException"),
    ("ntoskrnl.exe", "KeBugCheck"),
    ("ntoskrnl.exe", "KeBugCheckEx"),
    ("msvcrt.dll", "_endthread"),
    ("api-ms-win-crt-runtime-l1-1-0.dll", "_endthreadex"),
    ("api-ms-win-crt-runtime-l1-1-0.dll", "_invalid_parameter_noinfo_noreturn"),
    ("ucrtbase.dll", "_invoke_watson"),
    ("api-ms-win-crt-runtime-l1-1-0.dll", "terminate"),
    ("MSVCR100.dll", "?terminate@@YAXXZ"),
]

# Each of these can return to its caller, or no Microsoft page says it cannot.
MAY_RETURN = [
    ("KERNEL32.dll", "TerminateProcess"),
    ("KERNEL32.dll", "RaiseException"),
    ("KERNEL32.dll", "FatalAppExitA"),
    ("KERNEL32.dll", "FatalAppExitW"),
    ("ntoskrnl.exe", "PsTerminateSystemThread"),
    ("ntoskrnl.exe", "ExRaiseStatus"),
    ("VCRUNTIME140.dll", "_CxxThrowException"),
    ("msvcrt.dll", "_amsg_exit"),
    ("ntdll.dll", "RtlExitUserProcess"),
    ("ntdll.dll", "RtlExitUserThread"),
]


@pytest.mark.parametrize("library,name", NEVER_RETURN)
def test_pe_import_never_returns(library, name):
    for source in ("import_table", "delay_load"):
        assert is_noreturn_import(ImportName(name=name, library=library, source=source))


@pytest.mark.parametrize("library,name", MAY_RETURN)
def test_pe_import_keeps_its_fall_through(library, name):
    assert not is_noreturn_import(ImportName(name=name, library=library, source="import_table"))


@pytest.mark.parametrize("library,name", NEVER_RETURN)
def test_same_name_elsewhere_is_not_evidence(library, name):
    assert not is_noreturn_call_name(name)
    assert not is_noreturn_call_name(f"_{name}")
    # ELF and Mach-O bindings, and a PE import from some other DLL.
    assert not is_noreturn_import(ImportName(name=name, source="relocation"))
    assert not is_noreturn_import(ImportName(name=name, library=library, source="binding"))
    assert not is_noreturn_import(
        ImportName(name=name, library="vendor.dll", source="import_table")
    )


def test_names_without_a_dll_restriction_still_count():
    for source in ("import_table", "relocation", "binding", ""):
        assert is_noreturn_import(ImportName(name="abort", source=source))
    assert is_noreturn_import(
        ImportName(name="ExitProcess", library="KERNEL32.dll", source="import_table")
    )


def test_every_restricted_name_has_a_cited_table_entry():
    assert set(PE_IMPORT_NORETURN) <= noreturn_calls()
    assert set(PE_IMPORT_NORETURN) <= table().noreturn_names


def _call(address, target):
    return Instruction(
        address=address,
        size=5,
        bytes=b"\xe8\x00\x00\x00\x00",
        mnemonic="call",
        operand_text=hex(target),
        arch="x86_64",
        parsed=True,
        kind=InstructionKind.CALL,
        target=target,
    )


def test_only_the_pe_import_ends_the_block():
    lookup = {
        0x2000: ImportName(name="KeBugCheckEx", library="ntoskrnl.exe", source="import_table"),
        0x2100: ImportName(name="KeBugCheckEx", source="relocation"),
    }
    records = [_call(0x1000, 0x2000), _call(0x1005, 0x2100)]
    fill_noreturn_calls(records, lookup, thumb=False)
    assert records[0].noreturn is True
    assert records[1].noreturn is None
