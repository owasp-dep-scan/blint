"""The frame-layout tracker, against instruction sequences the assembler wrote.

Every case assembles a small prologue with the real assembler, decodes
it through the structured builder, and runs the layout recovery on the
decoded instructions. The assertions name what a prologue states: the
saved-register slots and their widths, the frame pointer's offset, the
frame size, the return-address slot, the dynamic stack adjustments,
the addresses the code takes as object bases, and the saved-register
distance that bounds an object when no other source agrees on its
extent. Nothing here hands the tracker a hand-built instruction
record; the bugs that hid behind those in the review of the previous
task are what the real decoder is for.

The cases need the disassembler and carry ``needs_disassembler``.
"""

import pytest

from blint.lib.abi import AAPCS32_BASE, AAPCS64, I386_CDECL, SYSV_X86_64
from blint.lib.disassembler import Nyxstone
from blint.lib.memsafe.cfa import CallFrameInfo, Fde
from blint.lib.memsafe.frames import (
    _REGNUM_TABLES,
    SOURCE_SAVED_REGISTER,
    recover_frame_layout,
    track_prologue,
)
from blint.lib.memsafe.isa import decode_function_bytes

pytestmark = pytest.mark.needs_disassembler

ENTRY = 0x1000


def decoded(arch_target: str, assembly: str, cpu: str = "", mode: str | None = None):
    """One assembled sequence, decoded through the structured builder."""
    raw = Nyxstone(arch_target, cpu=cpu).assemble(assembly, address=ENTRY)
    return decode_function_bytes(bytes(raw), address=ENTRY, arch_target=arch_target, mode=mode)


def layout(arch_target, assembly, arch, convention, cpu: str = "", mode: str | None = None):
    instructions = decoded(arch_target, assembly, cpu, mode)
    return (
        recover_frame_layout(
            None,
            instructions,
            arch=arch,
            convention=convention,
            ranges=[(ENTRY, ENTRY + 0x400)],
            cfi=CallFrameInfo([], []),
        ),
        instructions,
    )


def slots(layout_result):
    return [(s.family, s.offset, s.width, s.kind) for s in layout_result.saved_slots]


def objects(layout_result):
    return [(o.start, o.extent, o.bound, o.source) for o in layout_result.objects]


def test_x86_64_frame_pointer_and_parameter_spill():
    result, _ = layout(
        "x86_64-linux-gnu",
        "push rbp\nmov rbp, rsp\nsub rsp, 0x40\nmov qword ptr [rbp-8], rdi",
        "x86_64",
        SYSV_X86_64,
    )
    assert result.frame_bottom == -72
    assert result.saved_bottom == -8
    assert result.ra_slot == 0
    assert result.fp == ("rbp", -8)
    # The saved registers are rbp below the return address; the spill
    # of the first parameter is not a saved register.
    assert slots(result) == [("rbp", -8, 8, "callee-saved")]
    # The parameter spill at rbp-8 (entry -16) is an accessed offset
    # below the saved area, so it partitions the frame and its bytes
    # run to the saved registers. The objects come out in descending
    # order, the highest address first.
    assert objects(result) == [(-16, None, 8, SOURCE_SAVED_REGISTER)]


def test_x86_64_taken_address_starts_an_object():
    result, _ = layout(
        "x86_64-linux-gnu",
        "push rbp\nmov rbp, rsp\nsub rsp, 0x40\n"
        "lea rax, [rbp-0x30]\nmov qword ptr [rbp-0x10], rdi",
        "x86_64",
        SYSV_X86_64,
    )
    # The taken address at rbp-0x30 (entry -56) starts an object; the
    # parameter spill at rbp-0x10 (entry -24) is another partition
    # point above it. With no second source, the extent stands at the
    # saved-register distance and is marked as that fallback.
    assert objects(result) == [
        (-24, None, 16, SOURCE_SAVED_REGISTER),
        (-56, None, 48, SOURCE_SAVED_REGISTER),
    ]
    # With no second source the bound is the saved-register distance.
    assert result.bound_for(-56) == (48, SOURCE_SAVED_REGISTER)
    # An address partway into the object names the same object and
    # reads the bytes left above it.
    assert result.bound_for(-48) == (40, SOURCE_SAVED_REGISTER)
    assert result.object_containing(-48).start == -56


def test_x86_64_call_next_push_and_pop_do_not_drift():
    # The position-independent i386 prologue reaches for the GOT with
    # a call to the next instruction and a pop. The push the call
    # makes and the pop cancel, and the frame size stays what the sub
    # states.
    result, instructions = layout(
        "i386-linux-gnu",
        "push ebp\nmov ebp, esp\ncall next\nnext:\npop ebx\nsub esp, 0x20",
        "i386",
        I386_CDECL,
    )
    assert [ins.address for ins in instructions] == [0x1000, 0x1001, 0x1003, 0x1008, 0x1009]
    assert result.frame_bottom == -36
    assert result.saved_bottom == -4
    assert result.ra_slot == 0
    assert result.fp == ("ebp", -4)
    assert slots(result) == [("ebp", -4, 4, "callee-saved")]


def test_x86_64_dynamic_stack_adjustment_is_an_alloca_site():
    result, instructions = layout(
        "x86_64-linux-gnu",
        "push rbp\nmov rbp, rsp\nsub rsp, rax",
        "x86_64",
        SYSV_X86_64,
    )
    assert [(site.address, site.direction) for site in result.alloca_sites] == [
        (instructions[-1].address, "sub")
    ]
    assert result.frame_bottom is None or result.frame_bottom == -8


def test_x86_64_alloca_by_register_keeps_the_constant_shape_out():
    result, instructions = layout(
        "x86_64-linux-gnu",
        "push rbp\nmov rbp, rsp\nsub rsp, 0x48",
        "x86_64",
        SYSV_X86_64,
    )
    assert result.alloca_sites == []
    assert result.frame_bottom == -80


def test_aarch64_pair_store_with_writeback():
    result, _ = layout(
        "aarch64-linux-gnu",
        "stp x29, x30, [sp, #-64]!\nmov x29, sp\nsub sp, sp, #32\nadd x0, sp, #8",
        "aarch64",
        AAPCS64,
    )
    assert result.frame_bottom == -96
    assert result.saved_bottom == -64
    assert result.ra_slot == -56
    assert result.fp == ("x29", -64)
    # The slots come out in descending order, so the return address
    # first.
    assert slots(result) == [
        ("x30", -56, 8, "return-address"),
        ("x29", -64, 8, "callee-saved"),
    ]
    # The taken address sp+8 names entry -88, below the saved area,
    # and its bound is the distance to the saved registers.
    assert objects(result) == [(-88, None, 24, SOURCE_SAVED_REGISTER)]
    assert result.bound_for(-88) == (24, SOURCE_SAVED_REGISTER)


def test_aarch64_pair_store_at_a_positive_offset():
    result, _ = layout(
        "aarch64-linux-gnu",
        "sub sp, sp, #80\nstp x29, x30, [sp, #64]\nadd x29, sp, #64\nadd x0, sp, #8",
        "aarch64",
        AAPCS64,
    )
    assert result.frame_bottom == -80
    assert result.saved_bottom == -16
    assert result.ra_slot == -8
    assert result.fp == ("x29", -16)
    assert slots(result) == [
        ("x30", -8, 8, "return-address"),
        ("x29", -16, 8, "callee-saved"),
    ]
    assert objects(result) == [(-72, None, 56, SOURCE_SAVED_REGISTER)]


def test_arm32_push_and_frame_pointer():
    result, _ = layout(
        "arm-linux-gnueabihf",
        "push {r11, lr}\nadd r11, sp, #0\nsub sp, sp, #32\nadd r4, sp, #8",
        "arm32",
        AAPCS32_BASE,
    )
    assert result.frame_bottom == -40
    assert result.saved_bottom == -8
    assert result.ra_slot == -4
    assert result.fp == ("r11", -8)
    assert slots(result) == [
        ("lr", -4, 4, "return-address"),
        ("r11", -8, 4, "callee-saved"),
    ]
    assert objects(result) == [(-32, None, 24, SOURCE_SAVED_REGISTER)]
    assert result.bound_for(-32) == (24, SOURCE_SAVED_REGISTER)


def test_arm32_stmdb_saves_a_register_list():
    result, _ = layout(
        "arm-linux-gnueabihf",
        "push {r11, lr}\nadd r11, sp, #0\nstmdb sp!, {r4, r5, r8}",
        "arm32",
        AAPCS32_BASE,
    )
    # The list stores its lowest register at the lowest address, and
    # the slots come out in descending order.
    assert slots(result) == [
        ("lr", -4, 4, "return-address"),
        ("r11", -8, 4, "callee-saved"),
        ("r8", -12, 4, "callee-saved"),
        ("r5", -16, 4, "callee-saved"),
        ("r4", -20, 4, "callee-saved"),
    ]
    assert result.frame_bottom == -20
    assert result.saved_bottom == -20


def test_arm32_vpush_saves_a_vector_pair():
    result, _ = layout(
        "arm-linux-gnueabihf",
        "push {r11, lr}\nadd r11, sp, #0\nvpush {d8}",
        "arm32",
        AAPCS32_BASE,
        cpu="cortex-a9",
    )
    assert (None, -16, 8, "vector") in slots(result)
    assert result.frame_bottom == -16


def test_arm32_dynamic_stack_adjustment_is_an_alloca_site():
    result, instructions = layout(
        "arm-linux-gnueabihf",
        "push {r11, lr}\nadd r11, sp, #0\nsub sp, sp, r4",
        "arm32",
        AAPCS32_BASE,
    )
    assert [(site.address, site.direction) for site in result.alloca_sites] == [
        (instructions[-1].address, "sub")
    ]


def test_aarch64_dynamic_stack_adjustment_is_an_alloca_site():
    result, instructions = layout(
        "aarch64-linux-gnu",
        "stp x29, x30, [sp, #-16]!\nsub sp, sp, x0",
        "aarch64",
        AAPCS64,
    )
    assert [(site.address, site.direction) for site in result.alloca_sites] == [
        (instructions[-1].address, "sub")
    ]


def test_i386_push_frame_pointer_and_callee_saved():
    result, _ = layout(
        "i386-linux-gnu",
        "push ebp\nmov ebp, esp\npush ebx\npush esi\nsub esp, 0x10\nlea eax, [ebp-0x18]",
        "i386",
        I386_CDECL,
    )
    assert result.frame_bottom == -28
    assert result.saved_bottom == -12
    assert result.ra_slot == 0
    assert result.fp == ("ebp", -4)
    # The slots come out in descending order.
    assert slots(result) == [
        ("ebp", -4, 4, "callee-saved"),
        ("ebx", -8, 4, "callee-saved"),
        ("esi", -12, 4, "callee-saved"),
    ]
    assert objects(result) == [(-28, None, 16, SOURCE_SAVED_REGISTER)]


def test_saved_slot_after_control_flow_is_not_a_saved_slot():
    # A callee-saved register stored after the prologue has already
    # transferred control, with slots recorded, is a body spill: the
    # tracker stops with the prologue's slots and the store does not
    # join them.
    result, _ = layout(
        "x86_64-linux-gnu",
        "push rbp\nmov rbp, rsp\ncall helper\nmov qword ptr [rbp-0x10], rbx\nhelper: ret",
        "x86_64",
        SYSV_X86_64,
    )
    assert slots(result) == [("rbp", -8, 8, "callee-saved")]


@pytest.mark.parametrize(
    ("arch_target", "arch", "convention", "assembly", "saved"),
    [
        # clang's AArch64 shape: x19 is copied from x0 and then stored
        # into the buffer right below the saved pair. It no longer holds
        # the caller's value, so the store is not a save.
        (
            "aarch64-linux-gnu",
            "aarch64",
            AAPCS64,
            (
                "sub sp, sp, #64\nstp x29, x30, [sp, #48]\nstp x20, x19, [sp, #32]\nadd x29, sp, #48\n"
                "mov x19, x0\nadd x0, sp, #8\nstr x19, [sp, #24]\nbl ext\nldp x20, x19, [sp, #32]\n"
                "ldp x29, x30, [sp, #48]\nadd sp, sp, #64\nret\next:\nret"
            ),
            [("x30", -8), ("x29", -16), ("x19", -24), ("x20", -32)],
        ),
        # The same in a leaf: no call closes the prologue, the
        # overwritten register still makes the store a body store.
        (
            "aarch64-linux-gnu",
            "aarch64",
            AAPCS64,
            (
                "sub sp, sp, #64\nstp x20, x19, [sp, #48]\nmov x19, x0\nstr xzr, [sp, #16]\nstr x19, [sp, #40]\n"
                "add x0, sp, #16\nldr x0, [x0]\nldp x20, x19, [sp, #48]\nadd sp, sp, #64\nret"
            ),
            [("x19", -8), ("x20", -16)],
        ),
        # GCC's shape, frame record at the bottom: the store of the
        # overwritten x19 above its own slot is a local, not a second
        # save bridged across a pad.
        (
            "aarch64-linux-gnu",
            "aarch64",
            AAPCS64,
            (
                "stp x29, x30, [sp, #-64]!\nmov x29, sp\nstr x19, [sp, #16]\nmov x19, x0\nstr x19, [sp, #32]\n"
                "add x0, sp, #24\nbl ext\nldr x19, [sp, #16]\nldp x29, x30, [sp], #64\nret\next:\nret"
            ),
            [("x19", -48), ("x30", -56), ("x29", -64)],
        ),
        # Shrink-wrapping lays a path with a call out before the other
        # path's pushes. The call closes the save phase on its own path
        # only, so both pushes are saves.
        (
            "x86_64-linux-gnu",
            "x86_64",
            SYSV_X86_64,
            (
                "test rdi, rdi\njne L2\nsub rsp, 8\ncall qword ptr [rip+0x100]\nxor eax, eax\nadd rsp, 8\nret\n"
                "L2:\npush rbx\npush r12\nsub rsp, 24\nlea rdi, [rsp]\ncall qword ptr [rip+0x200]\n"
                "add rsp, 24\npop r12\npop rbx\nret"
            ),
            [("rbx", -8), ("r12", -16)],
        ),
    ],
    ids=[
        "aarch64-body-store",
        "aarch64-leaf-body-store",
        "aarch64-gcc-store-above",
        "x86_64-call-on-another-path",
    ],
)
def test_saves_are_the_stores_of_entry_values_before_a_call_on_their_path(
    arch_target, arch, convention, assembly, saved
):
    result, _ = layout(arch_target, assembly, arch, convention)
    assert (
        sorted(((s.family, s.offset) for s in result.saved_slots), key=lambda slot: -slot[1])
        == saved
    )


@pytest.mark.parametrize(
    "assembly",
    [
        "mov qword ptr [rsp-8], rbp\nmov qword ptr [rsp-16], rbx\nsub rsp, 40",
        "mov qword ptr [rsp-16], rbx\nmov qword ptr [rsp-8], rbp\nsub rsp, 40",
    ],
    ids=["rbp-first", "rbx-first"],
)
def test_x86_64_saves_into_the_red_zone_count_in_either_order(assembly):
    result, _ = layout(
        "x86_64-linux-gnu",
        assembly
        + "\nlea rdi, [rsp]\ncall qword ptr [rip+0x100]\nmov rbx, [rsp+24]\nmov rbp, [rsp+32]\nadd rsp, 40\nret",
        "x86_64",
        SYSV_X86_64,
    )
    assert sorted(
        (s.family, s.offset) for s in result.saved_slots if s.kind == "callee-saved"
    ) == [
        ("rbp", -8),
        ("rbx", -16),
    ]


def test_arm32_predicated_push_is_not_a_save():
    result, _ = layout(
        "armv7-linux-gnueabihf",
        "cmp r0, #0\npushne {r4, lr}\nmov r0, sp\nbl ext\nbx lr\next:\nbx lr",
        "arm32",
        AAPCS32_BASE,
        mode="arm",
    )
    assert result.saved_slots == []


@pytest.mark.parametrize(
    ("arch_target", "assembly", "mode"),
    [
        (
            "armv7-linux-gnueabihf",
            (
                "push {r4, lr}\nsub sp, sp, #16\ncmp r0, #0\naddne sp, sp, #8\nmov r0, sp\nbl ext\n"
                "add sp, sp, #16\npop {r4, pc}\next:\nbx lr"
            ),
            "arm",
        ),
        (
            "thumbv7-linux-gnueabihf",
            "push {r4, lr}\ncmp r0, #0\nit ne\nsubne sp, #16\nmov r0, sp\nbl ext\npop {r4, pc}\next:\nbx lr",
            "thumb",
        ),
    ],
    ids=["arm-addne", "thumb-subne"],
)
def test_a_predicated_stack_adjustment_leaves_the_offset_unknown(arch_target, assembly, mode):
    # The adjustment runs on one outcome of the condition only: the
    # offset after it is unknown, and it is no dynamic allocation.
    instructions = decoded(arch_target, assembly, mode=mode)
    facts = track_prologue(instructions, "arm32", AAPCS32_BASE)
    (mov,) = [ins for ins in instructions if ins.mnemonic == "mov"]
    assert facts.sp_deltas[mov.address] is None
    assert facts.alloca_sites == []


@pytest.mark.parametrize(
    ("arch", "regnum", "family"),
    [
        ("x86_64", 3, "rbx"),
        ("x86_64", 6, "rbp"),
        ("x86_64", 8, "r8"),
        ("x86_64", 12, "r12"),
        ("x86_64", 15, "r15"),
        ("x86_64", 16, "rip"),
        ("x86_64", 17, "xmm0"),
        ("x86_64", 32, "xmm15"),
        ("i386", 5, "ebp"),
        ("i386", 8, "eip"),
        ("i386", 21, "xmm0"),
        ("aarch64", 29, "x29"),
        ("aarch64", 31, "sp"),
        ("aarch64", 72, "v8"),
        ("arm32", 11, "r11"),
        ("arm32", 14, "lr"),
        ("arm32", 15, "pc"),
        ("arm32", 264, "q4"),
    ],
)
def test_dwarf_register_numbers_follow_each_psabi(arch, regnum, family):
    assert _REGNUM_TABLES[arch][regnum] == family


def _rsp_fde(rows, end):
    """An x86-64 FDE whose program gives one CFA offset per address."""
    program = b""
    at = ENTRY
    for address, offset, saved in rows:
        program += bytes([0x40 | (address - at)]) + bytes([0x0E, offset])
        for regnum, slot in saved:
            program += bytes([0x80 | regnum, -slot // 8])
        at = address
    return Fde(
        start=ENTRY,
        end=end,
        source="eh_frame",
        cie_version=1,
        code_alignment=1,
        data_alignment=-8,
        ra_column=16,
        address_size=8,
        initial_instructions=bytes([0x0C, 7, 8, 0x80 | 16, 1]),
        instructions=program,
        machine="X86_64",
    )


@pytest.mark.parametrize(("last_offset", "agrees"), [(8, True), (24, False)])
def test_every_unwind_row_is_compared_past_the_first_shrinking_one(last_offset, agrees):
    # The row after `add rsp` shrinks the frame; the row after `pop rbx`
    # is compared as well, so a wrong offset there is a disagreement.
    instructions = decoded(
        "x86_64-linux-gnu",
        "push rbx\nsub rsp, 16\nlea rdi, [rsp]\ncall f\nadd rsp, 16\npop rbx\nret\nf: ret",
    )
    by_mnemonic = {}
    for ins in instructions:
        by_mnemonic.setdefault(ins.mnemonic, []).append(ins.address)
    after = {name: by_mnemonic[name][0] for name in ("sub", "lea", "pop")}
    end = by_mnemonic["ret"][1]
    add = by_mnemonic["add"][0]
    rows = [
        (after["sub"], 16, [(3, -16)]),
        (after["lea"], 32, []),
        (by_mnemonic["pop"][0], 16, []),
        (by_mnemonic["ret"][0], last_offset, []),
    ]
    assert add < after["pop"]
    cfi = CallFrameInfo([_rsp_fde(rows, end)], [])
    result = recover_frame_layout(
        None,
        [ins for ins in instructions if ins.address < end],
        arch="x86_64",
        convention=SYSV_X86_64,
        ranges=[(ENTRY, end)],
        cfi=cfi,
    )
    assert result.cfa_agrees is agrees


def test_a_frame_without_a_frame_pointer_still_has_a_size():
    result, _ = layout(
        "x86_64-linux-gnu",
        "push rbx\nsub rsp, 0x28\nmov qword ptr [rsp+0x8], rdi",
        "x86_64",
        SYSV_X86_64,
    )
    assert result.frame_bottom == -48
    assert result.saved_bottom == -8
    assert result.fp is None
    assert slots(result) == [("rbx", -8, 8, "callee-saved")]
    # The sp-relative store names entry -32; the taken-address rule
    # does not apply to it, and the store's offset is a base the same
    # as any accessed offset.
    assert objects(result) == [(-40, None, 32, SOURCE_SAVED_REGISTER)]


def test_vector_store_widths_carry_their_size():
    result, _ = layout(
        "x86_64-linux-gnu",
        "push rbp\nmov rbp, rsp\nsub rsp, 0x30\nmovaps xmmword ptr [rbp-0x20], xmm0",
        "x86_64",
        SYSV_X86_64,
    )
    # A 16-byte store names its whole width, so the partition point
    # and any slot under it read at 16 bytes, not 8.
    assert -40 in result.bases


def deltas(arch_target, assembly, arch, convention, cpu: str = "", mode: str | None = None):
    """The tracker's facts and the offset before each instruction, by mnemonic order."""
    instructions = decoded(arch_target, assembly, cpu, mode)
    facts = track_prologue(instructions, arch, convention)
    return facts, [(ins.mnemonic, facts.sp_deltas[ins.address]) for ins in instructions]


def test_aarch64_shifted_immediate_moves_the_stack_pointer_by_the_shifted_amount():
    # "#1, lsl #12" is 4096 bytes; read unshifted it would be 1.
    result, _ = layout(
        "aarch64-linux-gnu",
        "sub sp, sp, #1, lsl #12\nstr x30, [sp, #-16]!\nmov x0, sp\nbl ext\n"
        "ldr x30, [sp], #16\nadd sp, sp, #1, lsl #12\nret\next:\nret",
        "aarch64",
        AAPCS64,
    )
    assert result.frame_bottom == -4112
    assert result.ra_slot == -4112
    assert slots(result) == [("x30", -4112, 8, "return-address")]


def test_aarch64_shifted_immediate_sets_the_frame_pointer():
    result, _ = layout(
        "aarch64-linux-gnu",
        "stp x29, x30, [sp, #-16]!\nsub sp, sp, #1, lsl #12\nadd x29, sp, #1, lsl #12\n"
        "mov x0, sp\nbl ext\nret\next:\nret",
        "aarch64",
        AAPCS64,
    )
    assert result.fp == ("x29", -16)
    assert objects(result) == [(-4112, None, 4096, SOURCE_SAVED_REGISTER)]


@pytest.mark.parametrize(
    "arch_target, assembly, arch, convention, mode, restore, offset",
    [
        (
            "aarch64-linux-gnu",
            ("stp x29, x30, [sp, #-32]!\nmov x29, sp\nstr x19, [sp, #16]\nsub sp, sp, #48\n"
            "add x0, sp, #8\nbl ext\nsub sp, x29, #0\nldr x19, [sp, #16]\n"
            "ldp x29, x30, [sp], #32\nret\next:\nret"),
            "aarch64",
            AAPCS64,
            None,
            "ldr",
            -32,
        ),
        (
            "arm-linux-gnueabihf",
            ("push {r4, r11, lr}\nadd r11, sp, #4\nsub sp, sp, #16\nmov r0, sp\nbl ext\n"
            "sub sp, r11, #4\npop {r4, r11, pc}\next:\nmov pc, lr"),
            "arm32",
            AAPCS32_BASE,
            "arm",
            "pop",
            -12,
        ),
        (
            "x86_64-linux-gnu",
            ("push rbp\nmov rbp, rsp\npush rbx\nsub rsp, 0x28\nlea rax, [rbp-0x30]\n"
            "call qword ptr [rip+0x100]\nlea rsp, [rbp-8]\npop rbx\npop rbp\nret"),
            "x86_64",
            SYSV_X86_64,
            None,
            "pop",
            -16,
        ),
    ],
    ids=["aarch64-sub-x29", "arm32-sub-r11", "x86_64-lea-rbp"],
)
def test_stack_pointer_restored_from_the_frame_pointer(arch_target, assembly, arch, convention, mode, restore, offset):
    # The restore computes the stack pointer from the frame pointer's
    # known offset; it is neither an unknown write nor a dynamic
    # allocation.
    result, _ = layout(arch_target, assembly, arch, convention, mode=mode)
    assert result.alloca_sites == []
    facts, by_mnemonic = deltas(arch_target, assembly, arch, convention, mode=mode)
    assert next(d for m, d in by_mnemonic if m == restore) == offset
    assert facts.notes == []


def test_x86_64_enter_and_leave():
    assembly = "enter 0x20, 0\nlea rax, [rbp-0x10]\ncall qword ptr [rip+0x100]\nleave\nret"
    result, _ = layout("x86_64-linux-gnu", assembly, "x86_64", SYSV_X86_64)
    assert result.fp == ("rbp", -8)
    assert slots(result) == [("rbp", -8, 8, "callee-saved")]
    assert result.body_sp_delta == -40
    assert objects(result) == [(-24, None, 16, SOURCE_SAVED_REGISTER)]
    _, by_mnemonic = deltas("x86_64-linux-gnu", assembly, "x86_64", SYSV_X86_64)
    assert by_mnemonic == [("enter", 0), ("lea", -40), ("call", -40), ("leave", -40), ("ret", 0)]


def test_x86_64_leave_restores_the_entry_offset():
    assembly = "push rbp\nmov rbp, rsp\nsub rsp, rax\ncall qword ptr [rip+0x100]\nleave\nret"
    _, by_mnemonic = deltas("x86_64-linux-gnu", assembly, "x86_64", SYSV_X86_64)
    assert by_mnemonic[-1] == ("ret", 0)


def test_x86_64_body_after_an_early_epilogue_keeps_its_offset():
    # The early exit's epilogue sits before the body in address order.
    # A linear walk carries its "add rsp; pop" into the body; the body
    # is reached by the jne with the frame still allocated.
    assembly = (
        "push rbx\nsub rsp, 0x20\ntest edi, edi\njne L2\nadd rsp, 0x20\npop rbx\nret\n"
        "L2:\nlea rdi, [rsp+8]\ncall qword ptr [rip+0x100]\nadd rsp, 0x20\npop rbx\nret"
    )
    result, _ = layout("x86_64-linux-gnu", assembly, "x86_64", SYSV_X86_64)
    facts, by_mnemonic = deltas("x86_64-linux-gnu", assembly, "x86_64", SYSV_X86_64)
    assert by_mnemonic[7] == ("lea", -40)
    assert facts.body_sp_delta == -40
    assert objects(result) == [(-32, None, 24, SOURCE_SAVED_REGISTER)]


def test_aarch64_body_after_an_early_epilogue_keeps_its_offset():
    assembly = (
        "stp x29, x30, [sp, #-48]!\nmov x29, sp\ncbnz x0, L2\nldp x29, x30, [sp], #48\nret\n"
        "L2:\nadd x0, sp, #16\nbl ext\nldp x29, x30, [sp], #48\nret\next:\nret"
    )
    result, _ = layout("aarch64-linux-gnu", assembly, "aarch64", AAPCS64)
    _, by_mnemonic = deltas("aarch64-linux-gnu", assembly, "aarch64", AAPCS64)
    assert by_mnemonic[5] == ("add", -48)
    assert objects(result) == [(-32, None, 32, SOURCE_SAVED_REGISTER)]


def test_arm32_body_after_an_early_epilogue_keeps_its_offset():
    assembly = (
        "push {r4, lr}\nsub sp, sp, #16\ncmp r0, #0\nbne L1\nadd sp, sp, #16\npop {r4, pc}\n"
        "L1:\nadd r0, sp, #4\nbl ext\nadd sp, sp, #16\npop {r4, pc}\next:\nmov pc, lr"
    )
    # ARM-state code decodes with its mode named, as the binary path
    # does from the mapping symbols; without it the branches are not
    # parsed and the graph has no edge to the body.
    result, _ = layout("arm-linux-gnueabihf", assembly, "arm32", AAPCS32_BASE, mode="arm")
    _, by_mnemonic = deltas("arm-linux-gnueabihf", assembly, "arm32", AAPCS32_BASE, mode="arm")
    assert by_mnemonic[6] == ("add", -24)
    assert objects(result) == [(-20, None, 12, SOURCE_SAVED_REGISTER)]


def test_paths_that_disagree_leave_the_offset_unknown():
    # One path pushes, the other does not; where they meet the offset
    # is unknown rather than either path's value.
    assembly = "test edi, edi\nje L1\npush rbx\nL1:\nmov eax, 1\nret"
    _, by_mnemonic = deltas("x86_64-linux-gnu", assembly, "x86_64", SYSV_X86_64)
    assert by_mnemonic[3] == ("mov", None)


def test_aarch64_vector_callee_saved_registers_are_saved_slots():
    result, _ = layout(
        "aarch64-linux-gnu",
        "stp d9, d8, [sp, #-48]!\nstp x29, x30, [sp, #16]\nstr x19, [sp, #32]\nadd x29, sp, #16\n"
        "add x0, sp, #40\nbl ext\nret\next:\nret",
        "aarch64",
        AAPCS64,
    )
    assert result.saved_bottom == -48
    assert (None, -48, 16, "vector") in slots(result)
    assert result.fp == ("x29", -32)
    assert objects(result) == [(-8, None, 8, SOURCE_SAVED_REGISTER)]


def test_x86_64_push_of_memory_is_not_a_save():
    # "push qword ptr [rbx+8]" stores what it loads; rbx only forms
    # the address it loads from.
    result, _ = layout(
        "x86_64-linux-gnu",
        "push qword ptr [rbx+8]\npush 5\npop rax\npop rax\nret",
        "x86_64",
        SYSV_X86_64,
    )
    assert slots(result) == []
    assert result.saved_bottom == 0


def test_x86_64_frame_pointer_overwritten_by_a_parameter_names_no_base():
    facts, _ = deltas(
        "x86_64-linux-gnu",
        "push rbp\nmov rbp, rsp\npush rbx\nsub rsp, 24\nmov rbp, rdi\nlea rax, [rbp-0x18]\n"
        "mov rsp, rbp\npop rbx\npop rbp\nret",
        "x86_64",
        SYSV_X86_64,
    )
    # Only the frame pointer's own value is a stack address; rbp-0x18
    # after "mov rbp, rdi" points into the caller's object.
    assert sorted(facts.address_bases) == [-8]


@pytest.mark.parametrize(
    "assembly, bottom, obj",
    [
        (
            ("push {r7, lr}\nmov r7, sp\nsubw sp, sp, #1000\nadd r0, sp, #8\nbl ext\nmov sp, r7\n"
            "pop {r7, pc}\next:\nbx lr"),
            -1008,
            (-1000, None, 992, SOURCE_SAVED_REGISTER),
        ),
        (
            ("push {r7, lr}\nmov r7, sp\nsub.w sp, sp, #4096\nadd r0, sp, #8\nbl ext\nmov sp, r7\n"
            "pop {r7, pc}\next:\nbx lr"),
            -4104,
            (-4096, None, 4088, SOURCE_SAVED_REGISTER),
        ),
    ],
    ids=["subw", "sub.w"],
)
def test_thumb_wide_subtract_allocates_the_frame(assembly, bottom, obj):
    result, _ = layout("thumbv7-linux-gnueabihf", assembly, "arm32", AAPCS32_BASE, mode="thumb")
    assert result.frame_bottom == bottom
    assert result.fp == ("r7", -8)
    assert objects(result) == [obj]
    assert result.alloca_sites == []


def test_thumb_restore_through_a_computed_register_is_not_an_alloca():
    assembly = (
        "push {r4, r5, r7, lr}\nadd r7, sp, #8\nsub sp, #16\nmov r0, sp\nbl ext\n"
        "sub.w r4, r7, #8\nmov sp, r4\npop {r4, r5, r7, pc}\next:\nbx lr"
    )
    result, _ = layout("thumbv7-linux-gnueabihf", assembly, "arm32", AAPCS32_BASE, mode="thumb")
    assert result.alloca_sites == []
    facts, by_mnemonic = deltas("thumbv7-linux-gnueabihf", assembly, "arm32", AAPCS32_BASE, mode="thumb")
    assert by_mnemonic[7] == ("pop", -16)


def test_implicit_stack_slots_are_not_object_bases():
    # The push, the call's return address and the pop name the stack
    # but no object the code takes.
    facts, _ = deltas(
        "x86_64-linux-gnu",
        "push rbx\ncall f\npop rbx\nret\nf:\nret",
        "x86_64",
        SYSV_X86_64,
    )
    assert facts.address_bases == set()


def test_i386_calls_at_different_offsets_leave_no_body_offset():
    result, _ = layout(
        "i386-linux-gnu",
        "push ebp\nmov ebp, esp\npush ebx\npush dword ptr [ebp+8]\ncall dword ptr [0x2000]\n"
        "add esp, 4\nsub esp, 32\nlea eax, [ebp-40]\npush eax\ncall dword ptr [0x2004]\n"
        "add esp, 36\npop ebx\npop ebp\nret",
        "i386",
        I386_CDECL,
    )
    assert result.body_sp_delta is None
    assert slots(result) == [("ebp", -4, 4, "callee-saved"), ("ebx", -8, 4, "callee-saved")]


def test_aarch64_gcc_frame_object_is_bounded_by_the_canonical_frame_address():
    # GCC puts the frame record at the bottom of the frame; the buffer
    # above it reaches the incoming stack pointer.
    result, _ = layout(
        "aarch64-linux-gnu",
        "stp x29, x30, [sp, #-64]!\nmov x29, sp\nstr x19, [sp, #16]\nadd x0, sp, #32\nbl ext\n"
        "ldr x19, [sp, #16]\nldp x29, x30, [sp], #64\nret\next:\nret",
        "aarch64",
        AAPCS64,
    )
    assert slots(result) == [
        ("x19", -48, 8, "callee-saved"),
        ("x30", -56, 8, "return-address"),
        ("x29", -64, 8, "callee-saved"),
    ]
    assert objects(result) == [(-32, None, 32, SOURCE_SAVED_REGISTER)]


def test_x86_64_alloca_site_names_its_size_register():
    result, instructions = layout(
        "x86_64-linux-gnu",
        "push rbp\nmov rbp, rsp\nsub rsp, rax\nmov rdi, rsp\ncall qword ptr [rip+0x100]\n"
        "mov rsp, rbp\npop rbp\nret",
        "x86_64",
        SYSV_X86_64,
    )
    # The restore "mov rsp, rbp" after the allocation is not a second site.
    assert [(s.address, s.size_register, s.size_address) for s in result.alloca_sites] == [
        (instructions[2].address, "rax", instructions[2].address)
    ]


def test_aarch64_alloca_through_a_scratch_register_names_the_size():
    # clang computes the new stack pointer in x8 and moves it in; the
    # size is the register the subtraction took.
    result, instructions = layout(
        "aarch64-linux-gnu",
        "stp x29, x30, [sp, #-16]!\nmov x29, sp\nsub sp, sp, #16\nadd x8, x0, #15\n"
        "and x8, x8, #-16\nmov x9, sp\nsub x8, x9, x8\nmov sp, x8\nmov x0, x8\nbl ext\n"
        "sub x0, x29, #8\nmov sp, x29\nldp x29, x30, [sp], #16\nret\next:\nret",
        "aarch64",
        AAPCS64,
    )
    assert [(s.address, s.size_register, s.size_address) for s in result.alloca_sites] == [
        (instructions[7].address, "x8", instructions[6].address)
    ]
    # "sub x0, x29, #8" computes an address from the frame pointer.
    assert -24 in result.bases
