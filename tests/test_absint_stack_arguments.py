"""Which stack slots a call record may report as arguments.

The record cannot see a prototype, so the stack positions it reports are
bounded by what the caller shows: only slots written since the previous
call count (the callee owns the slots it was passed, and saved registers
or locals written earlier are not this call's arguments), a convention
with argument registers reads the stack only when the caller set up every
one of them, trailing unknown slots name nothing, and an i386 PE callee
whose decoration states its argument bytes is read no further. On i386 PE
a callee may pop its own arguments (stdcall), so the stack pointer after
a call moves by the count the Windows API table states for the import, and
is rebased rather than assumed when nothing states one. Writes the models do
not decode (x87 and SSE stores, read-modify-write instructions, VFP stores, sp moved
by a register) forget the bytes or the stack pointer instead of leaving
an earlier value behind.
"""

from blint.lib.abi import AbiEvidence
from blint.lib.absint import recover_call_site_arguments_with_method

ARMHF = AbiEvidence(elf_flags=0x05000400, elf_class="32")
RISCV = AbiEvidence(elf_flags=0x5, elf_class="64")
O32 = AbiEvidence(elf_flags=0x50001007, elf_class="32")
PPC = AbiEvidence(elf_flags=0x2, elf_class="64")


def _func(assembly: str, targets: list[tuple[str, str]]) -> dict:
    lines = assembly.split("\n")
    return {
        "name": "caller",
        "address": "0x1000",
        "assembly": assembly,
        "instruction_count": len(lines),
        "cfg": {"blocks": [{"instructions": len(lines)}], "edges": []},
        "direct_call_targets": [
            {"target_name": name, "raw_operand": operand, "kind": "direct"}
            for name, operand in targets
        ],
    }


def _arguments(assembly, targets, triple, binary_format="ELF", evidence=None) -> dict:
    records, method = recover_call_site_arguments_with_method(
        _func(assembly, targets), triple, binary_format, evidence=evidence
    )
    assert method == "dataflow"
    return {record["callee"]: record["arguments"] for record in records}


# -- i386 ------------------------------------------------------------------------


def test_i386_saved_registers_are_not_arguments():
    arguments = _arguments(
        "push ebp\nmov ebp, esp\npush esi\npush ebx\npush 1\ncall 0x100",
        [("f", "0x100")],
        "i686-unknown-linux-gnu",
    )
    assert arguments["f"] == [1]


def test_i386_slots_from_an_earlier_call_are_not_reused():
    arguments = _arguments(
        "sub esp, 24\nmov dword ptr [esp + 8], 256\nmov dword ptr [esp + 4], 2\n"
        "mov dword ptr [esp], 1\ncall 0x100\nmov dword ptr [esp], 9\ncall 0x200",
        [("memcpy", "0x100"), ("free", "0x200")],
        "i686-unknown-linux-gnu",
    )
    assert arguments["memcpy"] == [1, 2, 256]
    assert arguments["free"] == [9]


def test_i386_pe_callee_pop_does_not_shift_later_arguments():
    # A __stdcall callee pops its own 8 bytes; without that, bar would read
    # _Foo@8's two arguments as its second and third.
    # CloseHandle takes one parameter, so the other pushed word is not its own.
    for callee, own in (("KERNEL32.dll::_Foo@8", [1, 2]), ("KERNEL32.dll::CloseHandle", [1])):
        arguments = _arguments(
            "push 2\npush 1\ncall 0x100\npush 3\ncall 0x200",
            [(callee, "0x100"), ("bar", "0x200")],
            "i686-pc-windows-msvc",
            "PE",
        )
        assert arguments["bar"] == [3], callee
        assert arguments[callee] == own, callee


def test_i386_decorated_byte_count_bounds_the_read():
    arguments = _arguments(
        "push 7\npush 2\npush 1\ncall 0x100",
        [("KERNEL32.dll::_Foo@8", "0x100")],
        "i686-pc-windows-msvc",
        "PE",
    )
    assert arguments["KERNEL32.dll::_Foo@8"] == [1, 2]


def test_i386_fastcall_decoration_applies_to_pe_only():
    assembly = "mov ecx, 5\nmov edx, 6\npush 7\ncall 0x100"
    pe = _arguments(assembly, [("x.dll::@fc@12", "0x100")], "i686-pc-windows-msvc", "PE")
    assert pe["x.dll::@fc@12"] == [5, 6, 7]
    elf = _arguments(assembly, [("@fc@12", "0x100")], "i686-unknown-linux-gnu")
    assert elf["@fc@12"] == [7]


def test_i386_unmodelled_stores_forget_the_bytes():
    arguments = _arguments(
        "sub esp, 24\nmov dword ptr [esp + 4], 66\nmov dword ptr [esp + 8], 77\n"
        "fstp qword ptr [esp + 4]\nmov dword ptr [esp], 4096\ncall 0x100",
        [("printf", "0x100")],
        "i686-unknown-linux-gnu",
    )
    assert arguments["printf"] == [4096]
    arguments = _arguments(
        "sub esp, 24\nmov dword ptr [esp + 4], 66\nadd dword ptr [esp + 4], 1\n"
        "mov dword ptr [esp], 1\ncall 0x100",
        [("f", "0x100")],
        "i686-unknown-linux-gnu",
    )
    assert arguments["f"] == [1]


def test_i386_sp_moved_by_a_register_is_unknown():
    arguments = _arguments(
        "sub esp, 8\nmov dword ptr [esp], 7\nsub esp, eax\ncall 0x100",
        [("f", "0x100")],
        "i686-unknown-linux-gnu",
    )
    assert arguments["f"] == []


# -- ARM32 -----------------------------------------------------------------------


def test_arm32_saved_registers_and_locals_are_not_arguments():
    arguments = _arguments(
        "push {r4, lr}\nsub sp, #8\nmovs r4, #42\nstr r4, [sp]\nmovs r0, #1\nmovs r1, #2\nbl 0x100",
        [("f", "0x100")],
        "arm-unknown-linux-gnueabihf",
        evidence=ARMHF,
    )
    assert arguments["f"] == [1, 2, None, None]


def test_arm32_fifth_argument_when_every_register_is_set():
    arguments = _arguments(
        "sub sp, #8\nmovs r4, #5\nstr r4, [sp]\nmovs r0, #1\nmovs r1, #2\nmovs r2, #3\n"
        "movs r3, #4\nbl 0x100",
        [("f", "0x100")],
        "arm-unknown-linux-gnueabihf",
        evidence=ARMHF,
    )
    assert arguments["f"] == [1, 2, 3, 4, 5]


def test_arm32_vfp_store_forgets_the_slot():
    arguments = _arguments(
        "sub sp, #8\nmovs r4, #9\nstr r4, [sp]\nvstr d0, [sp]\nmovs r0, #1\nmovs r1, #2\n"
        "movs r2, #3\nmovs r3, #4\nbl 0x100",
        [("f", "0x100")],
        "arm-unknown-linux-gnueabihf",
        evidence=ARMHF,
    )
    assert arguments["f"] == [1, 2, 3, 4]


def test_arm32_sp_moved_by_a_register_is_unknown():
    arguments = _arguments(
        "sub sp, #8\nmovs r4, #9\nstr r4, [sp]\nsub.w sp, sp, r5\nmovs r0, #1\nmovs r1, #2\n"
        "movs r2, #3\nmovs r3, #4\nbl 0x100",
        [("f", "0x100")],
        "arm-unknown-linux-gnueabihf",
        evidence=ARMHF,
    )
    assert arguments["f"] == [1, 2, 3, 4]


# -- register conventions with a stack local at the first stack slot --------------


def test_riscv_local_at_sp_is_not_a_ninth_argument():
    arguments = _arguments(
        "addi sp, sp, -32\nli t0, 7\nsd t0, 0(sp)\nli a0, 1\nli a1, 2\nli a2, 64\njal 0x100",
        [("memcpy", "0x100")],
        "riscv64-unknown-linux-gnu",
        evidence=RISCV,
    )
    assert arguments["memcpy"][:3] == [1, 2, 64]
    assert len(arguments["memcpy"]) == 8


def test_mips_o32_local_above_the_home_area_is_not_a_fifth_argument():
    arguments = _arguments(
        "addiu $sp, $sp, -32\naddiu $2, $zero, 5\nsw $2, 16($sp)\naddiu $4, $zero, 1\n"
        "addiu $5, $zero, 2\njal 0x100\naddiu $6, $zero, 64",
        [("memcpy", "0x100")],
        "mipsel-unknown-linux-gnu",
        evidence=O32,
    )
    assert arguments["memcpy"] == [1, 2, 64, None]


def test_ppc64_local_past_the_save_area_is_not_a_ninth_argument():
    arguments = _arguments(
        "stdu 1, -128(1)\nli 9, 7\nstd 9, 96(1)\nli 3, 1\nli 4, 2\nli 5, 64\nbl 0x100",
        [("memcpy", "0x100")],
        "ppc64le-unknown-linux-gnu",
        evidence=PPC,
    )
    assert arguments["memcpy"][:3] == [1, 2, 64]
    assert len(arguments["memcpy"]) == 8
