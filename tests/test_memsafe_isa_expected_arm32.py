"""Hand-checked rows for the arm32 operand model, run through both builders.

Each row is a reproducer from the reviews or a form a fix touches, with its
fields checked against the Arm Architecture Reference Manual (see
``test_memsafe_isa_expected``). Rows the structured builder refuses are
listed in ``EXPECTED_REFUSALS`` there, and the text builder must still
parse them to the values below.
"""

from __future__ import annotations

import pytest

from blint.lib.memsafe.isa import decode_function_bytes
from tests.test_memsafe_isa_arm import (
    ADDR,
    POST,
    PRE,
    K,
    Mem,
    Row,
    W,
    arm,
    thumb,
)

_ARM = "armv7-linux-gnueabihf"

ROWS: tuple[Row, ...] = (
    # NEON structure transfers: the width is the register count times 8
    # bytes, and the `!` writeback advances the base by that width.
    arm(
        "vst1_64_four_regs_wb",
        "fd0200f4",
        "vst1.64 {d0, d1, d2, d3}, [r0:256]!",
        reads=("r0", "q0", "q1"),
        writes=("r0",),
        mem=(Mem("r0", width=32, direction=W, wb=POST, wb_offset=32),),
        read_regs=("d0:64", "d1:64", "d2:64", "d3:64", "r0:32"),
        write_regs=("r0:32",),
        imms=(),
    ),
    thumb(
        "vst1_64_four_regs_wb_thumb",
        "00f9fd02",
        "vst1.64 {d0, d1, d2, d3}, [r0:256]!",
        reads=("r0", "q0", "q1"),
        writes=("r0",),
        mem=(Mem("r0", width=32, direction=W, wb=POST, wb_offset=32),),
        read_regs=("d0:64", "d1:64", "d2:64", "d3:64", "r0:32"),
        write_regs=("r0:32",),
        imms=(),
    ),
    arm(
        "vld1_8_three_regs",
        "0f0620f4",
        "vld1.8 {d0, d1, d2}, [r0]",
        reads=("r0",),
        writes=("q0", "q1"),
        mem=(Mem("r0", width=24),),
        read_regs=("r0:32",),
        write_regs=("d0:64", "d1:64", "d2:64"),
        imms=(),
    ),
    # d1 and d2 d3 d4 sit in q0, q1 and q2.
    arm(
        "vld1_8_four_regs_odd_start",
        "0f1220f4",
        "vld1.8 {d1, d2, d3, d4}, [r0]",
        reads=("r0",),
        writes=("q0", "q1", "q2"),
        mem=(Mem("r0", width=32),),
        read_regs=("r0:32",),
        write_regs=("d1:64", "d2:64", "d3:64", "d4:64"),
        imms=(),
    ),
    # A register post-index names the offset register and reads it.
    arm(
        "vld1_16_pair_post_reg",
        "439a20f4",
        "vld1.16 {d9, d10}, [r0], r3",
        reads=("r0", "r3"),
        writes=("q4", "q5", "r0"),
        mem=(Mem("r0", width=16, wb=POST, offset_register="r3"),),
        read_regs=("r0:32", "r3:32"),
        write_regs=("d10:64", "d9:64", "r0:32"),
        imms=(),
    ),
    arm(
        "vld2_8_stride_post_reg",
        "2a992ef4",
        "vld2.8 {d9, d11}, [lr:128], r10",
        reads=("lr", "r10"),
        writes=("q4", "q5", "lr"),
        mem=(Mem("lr", width=16, wb=POST, offset_register="r10"),),
        read_regs=("lr:32", "r10:32"),
        write_regs=("d11:64", "d9:64", "lr:32"),
        imms=(),
    ),
    arm(
        "vld1_8_pair_wb_fixed",
        "0d0a60f4",
        "vld1.8 {d16, d17}, [r0]!",
        reads=("r0",),
        writes=("q8", "r0"),
        mem=(Mem("r0", width=16, wb=POST, wb_offset=16),),
        read_regs=("r0:32",),
        write_regs=("d16:64", "d17:64", "r0:32"),
        imms=(),
    ),
    thumb(
        "vld1_16_pair_post_reg_thumb",
        "20f9539a",
        "vld1.16 {d9, d10}, [r0:64], r3",
        reads=("r0", "r3"),
        writes=("q4", "q5", "r0"),
        mem=(Mem("r0", width=16, wb=POST, offset_register="r3"),),
        read_regs=("r0:32", "r3:32"),
        write_regs=("d10:64", "d9:64", "r0:32"),
        imms=(),
    ),
    thumb(
        "vld1_16_pair_high_post_reg_thumb",
        "63f940ba",
        "vld1.16 {d27, d28}, [r3], r0",
        reads=("r3", "r0"),
        writes=("q13", "q14", "r3"),
        mem=(Mem("r3", width=16, wb=POST, offset_register="r0"),),
        read_regs=("r0:32", "r3:32"),
        write_regs=("d27:64", "d28:64", "r3:32"),
        imms=(),
    ),
    thumb(
        "vld2_32_stride_post_reg_thumb",
        "66f98579",
        "vld2.32 {d23, d25}, [r6], r5",
        reads=("r6", "r5"),
        writes=("q11", "q12", "r6"),
        mem=(Mem("r6", width=16, wb=POST, offset_register="r5"),),
        read_regs=("r5:32", "r6:32"),
        write_regs=("d23:64", "d25:64", "r6:32"),
        imms=(),
    ),
    thumb(
        "vst2_16_stride_wb_thumb",
        "02f95df9",
        "vst2.16 {d15, d17}, [r2:64]!",
        reads=("q7", "q8", "r2"),
        writes=("r2",),
        mem=(Mem("r2", width=16, direction=W, wb=POST, wb_offset=16),),
        read_regs=("d15:64", "d17:64", "r2:32"),
        write_regs=("r2:32",),
        imms=(),
    ),
    # A lane load keeps the other lanes of the register, so it reads it.
    arm(
        "vld1_lane_16_post_reg",
        "05a4a6f4",
        "vld1.16 {d10[0]}, [r6], r5",
        reads=("q5", "r5", "r6"),
        writes=("q5", "r6"),
        mem=(Mem("r6", width=2, wb=POST, offset_register="r5"),),
        read_regs=("d10:64", "r5:32", "r6:32"),
        write_regs=("d10:64", "r6:32"),
        imms=(),
    ),
    thumb(
        "vld1_lane_16_post_reg_thumb",
        "a6f905a4",
        "vld1.16 {d10[0]}, [r6], r5",
        reads=("q5", "r5", "r6"),
        writes=("q5", "r6"),
        mem=(Mem("r6", width=2, wb=POST, offset_register="r5"),),
        read_regs=("d10:64", "r5:32", "r6:32"),
        write_regs=("d10:64", "r6:32"),
        imms=(),
    ),
    # Table lookups read every table register; vtbx also keeps the
    # destination bytes an out-of-range index leaves alone.
    arm(
        "vtbl_8_two_table_regs",
        "0309b1f3",
        "vtbl.8 d0, {d1, d2}, d3",
        reads=("q0", "q1"),
        writes=("q0",),
        read_regs=("d1:64", "d2:64", "d3:64"),
        write_regs=("d0:64",),
        imms=(),
    ),
    thumb(
        "vtbx_8_three_table_regs",
        "fcff6d1a",
        "vtbx.8 d17, {d12, d13, d14}, d29",
        reads=("q8", "q6", "q7", "q14"),
        writes=("q8",),
        read_regs=("d12:64", "d13:64", "d14:64", "d17:64", "d29:64"),
        write_regs=("d17:64",),
        imms=(),
    ),
    # Status registers: the manual names the register each form reads or
    # writes, and a conditional form also reads the flags.
    arm(
        "mrs_apsr",
        "00000fe1",
        "mrs r0, apsr",
        reads=("flags",),
        writes=("r0",),
        read_regs=("cpsr:0",),
        write_regs=("r0:32",),
        imms=(),
    ),
    arm(
        "mrs_spsr",
        "00004fe1",
        "mrs r0, spsr",
        reads=("spsr",),
        writes=("r0",),
        read_regs=("spsr:0",),
        write_regs=("r0:32",),
        imms=(),
    ),
    arm(
        "msr_cpsr_imm_conditional",
        "17f72bd3",
        "msrle CPSR_fxc, #6029312",
        reads=("flags",),
        writes=("flags",),
        condition="le",
        imms=(6029312,),
        read_regs=("flags*:0",),
        write_regs=("cpsr:0",),
    ),
    # The saved status register is not the flags the current one holds.
    arm(
        "msr_spsr_imm_rotated_pair",
        "54f76d83",
        "msrhi SPSR_fsc, #84, #14",
        reads=("flags",),
        writes=("spsr",),
        condition="hi",
        imms=(22020096,),
        read_regs=("flags*:0",),
        write_regs=("spsr:0",),
    ),
    # The lsb and the width are two operands; the width is not repeated.
    arm(
        "ubfx_lt",
        "5243e8b7",
        "ubfxlt r4, r2, #6, #9",
        reads=("r2", "flags"),
        writes=("r4",),
        condition="lt",
        imms=(6, 9),
        read_regs=("flags*:0", "r2:32"),
        write_regs=("r4:32",),
    ),
    arm(
        "msr_spsr_reg",
        "00f06fe1",
        "msr SPSR_fsxc, r0",
        reads=("r0",),
        writes=("spsr",),
        read_regs=("r0:32",),
        write_regs=("spsr:0",),
        imms=(),
    ),
    # The register form of msr carries the field mask in the opcode; it is
    # not an immediate.
    thumb(
        "msr_apsr_nzcvq_reg",
        "80f30088",
        "msr APSR_nzcvq, r0",
        reads=("r0",),
        writes=("flags",),
        read_regs=("r0:32",),
        write_regs=("cpsr:0",),
        imms=(),
    ),
    thumb(
        "msr_apsr_g_reg",
        "80f30084",
        "msr APSR_g, r0",
        reads=("r0",),
        writes=("flags",),
        read_regs=("r0:32",),
        write_regs=("cpsr:0",),
        imms=(),
    ),
    # The rotated immediate is a field mask value, unsigned: 0xc0000005.
    arm(
        "msrgt_rotated_immediate",
        "5cf22ac3",
        "msrgt CPSR_fx, #92, #4",
        reads=("flags",),
        writes=("flags",),
        condition="gt",
        imms=(3221225477,),
        read_regs=("flags*:0",),
        write_regs=("cpsr:0",),
    ),
    # A flag-setting shift that writes pc is SUBS PC, LR style: an exception
    # return that copies SPSR to CPSR, guarded by the condition.
    arm(
        "lsrsmi_pc_lr",
        "aef1b041",
        "lsrsmi pc, lr, #3",
        reads=("lr", "flags", "spsr"),
        writes=("pc", "flags"),
        kind=K.RETURN,
        conditional=True,
        condition="mi",
        imms=(3,),
        read_regs=("flags*:0", "lr:32", "spsr*:0"),
        write_regs=("flags*:0", "pc:32"),
    ),
    # VCVTB to half precision writes the low half of Sd and keeps the high
    # half, so it reads Sd.
    arm(
        "vcvtbge_f16_f32",
        "68caf3ae",
        "vcvtbge.f16.f32 s25, s17",
        reads=("q6", "q4", "flags"),
        writes=("q6",),
        condition="ge",
        read_regs=("flags*:0", "s17:32", "s25:32"),
        write_regs=("s25:32",),
        imms=(),
    ),
    # Saturating arithmetic and the accumulating halfword multiplies set APSR.Q.
    thumb(
        "qadd",
        "82fa81f0",
        "qadd r0, r1, r2",
        reads=("r1", "r2"),
        writes=("r0", "flags"),
        read_regs=("r1:32", "r2:32"),
        write_regs=("flags*:0", "r0:32"),
        imms=(),
    ),
    thumb(
        "qdadd",
        "82fa91f0",
        "qdadd r0, r1, r2",
        reads=("r1", "r2"),
        writes=("r0", "flags"),
        read_regs=("r1:32", "r2:32"),
        write_regs=("flags*:0", "r0:32"),
        imms=(),
    ),
    thumb(
        "smlabb",
        "11fb0230",
        "smlabb r0, r1, r2, r3",
        reads=("r1", "r2", "r3"),
        writes=("r0", "flags"),
        read_regs=("r1:32", "r2:32", "r3:32"),
        write_regs=("flags*:0", "r0:32"),
        imms=(),
    ),
    # ADC without the s suffix reads the carry and writes no flags.
    thumb(
        "adc_w",
        "41eb0200",
        "adc.w r0, r1, r2",
        reads=("r1", "r2", "flags"),
        writes=("r0",),
        read_regs=("flags*:0", "r1:32", "r2:32"),
        write_regs=("r0:32",),
        imms=(),
    ),
    arm(
        "adc_immediate",
        "26aaa9e2",
        "adc r10, r9, #155648",
        reads=("r9", "flags"),
        writes=("r10",),
        read_regs=("flags*:0", "r9:32"),
        write_regs=("r10:32",),
        imms=(155648,),
    ),
    # An aligned pair of table registers comes from the fork as one q register.
    thumb(
        "vtbl_8_aligned_pair",
        "f4ff2d49",
        "vtbl.8 d20, {d4, d5}, d29",
        reads=("q2", "q14"),
        writes=("q10",),
        read_regs=("d29:64", "d4:64", "d5:64"),
        write_regs=("d20:64",),
        imms=(),
    ),
    # VLDR literal reads memory at the aligned pc plus the offset (ARM: pc is
    # the address + 8; Thumb: Align(address + 4, 4)).
    arm(
        "vldr_literal_d",
        "010b9fed",
        "vldr d0, [pc, #4]",
        reads=("pc",),
        writes=("q0",),
        pc_relative_target=4108,
        mem=(Mem("pc", disp=4, width=8, pcrel=4108),),
        read_regs=("pc:32",),
        write_regs=("d0:64",),
        imms=(),
    ),
    arm(
        "vldr_literal_s",
        "010a9fed",
        "vldr s0, [pc, #4]",
        reads=("pc",),
        writes=("q0",),
        pc_relative_target=4108,
        mem=(Mem("pc", disp=4, width=4, pcrel=4108),),
        read_regs=("pc:32",),
        write_regs=("s0:32",),
        imms=(),
    ),
    thumb(
        "vldr_literal_d_thumb",
        "9fed014b",
        "vldr d4, [pc, #4]",
        reads=("pc",),
        writes=("q2",),
        pc_relative_target=4104,
        mem=(Mem("pc", disp=4, width=8, pcrel=4104),),
        read_regs=("pc:32",),
        write_regs=("d4:64",),
        imms=(),
    ),
    # RRX shifts the carry flag into bit 31, so it reads the flags.
    arm(
        "add_rrx",
        "620081e0",
        "add r0, r1, r2, rrx",
        reads=("r1", "r2", "flags"),
        writes=("r0",),
        implicit_reads=("flags",),
        read_regs=("flags*:0", "r1:32", "r2:32"),
        write_regs=("r0:32",),
        imms=(),
    ),
    arm(
        "subs_rrx",
        "674051e0",
        "subs r4, r1, r7, rrx",
        reads=("r1", "r7", "flags"),
        writes=("r4", "flags"),
        implicit_reads=("flags",),
        implicit_writes=("flags",),
        read_regs=("flags*:0", "r1:32", "r7:32"),
        write_regs=("flags*:0", "r4:32"),
        imms=(),
    ),
    arm(
        "strb_post_reg_rrx",
        "633047e6",
        "strb r3, [r7], -r3, rrx",
        reads=("r3", "r7", "flags"),
        writes=("r7",),
        mem=(
            Mem(
                "r7",
                width=1,
                direction=W,
                wb=POST,
                offset_register="r3",
                offset_subtract=True,
                shift_op="rrx",
            ),
        ),
        read_regs=("flags*:0", "r3:32", "r7:32"),
        write_regs=("r7:32",),
        imms=(),
    ),
    # A rotated modified immediate is the byte rotated right by twice the
    # rotation field: 116 ROR 26 is 7424, 21 ROR 30 is 84.
    arm(
        "movlt_rotated_immediate",
        "74dda0b3",
        "movlt sp, #116, #26",
        reads=("flags",),
        writes=("sp",),
        condition="lt",
        imms=(7424,),
        read_regs=("flags*:0",),
        write_regs=("sp:32",),
    ),
    arm(
        "mvnlo_rotated_immediate",
        "157fe033",
        "mvnlo r7, #21, #30",
        reads=("flags",),
        writes=("r7",),
        condition="lo",
        imms=(84,),
        read_regs=("flags*:0",),
        write_regs=("r7:32",),
    ),
    # Coprocessor register numbers select the register: they are not
    # general registers and not immediates the model records.
    arm(
        "mcr_p15_selectors",
        "ba0f07ee",
        "mcr p15, #0, r0, c7, c10, #5",
        reads=("r0",),
        imms=(0, 5),
        read_regs=("r0:32",),
        write_regs=(),
    ),
    arm(
        "mrc_p15_selectors",
        "700f1dee",
        "mrc p15, #0, r0, c13, c0, #3",
        writes=("r0",),
        imms=(0, 3),
        read_regs=(),
        write_regs=("r0:32",),
    ),
    # The generic coprocessor forms (cdp, and ldc/stc for coprocessors other
    # than 14) are ARMv7 encodings the ARMv8 decode features reject; the
    # decode retries them without those features, so they keep their ARMv7
    # forms beside the CP14 and CP15 ones.
    arm(
        "cdp_selectors",
        "831712ee",
        "cdp p7, #1, c1, c2, c3, #4",
        imms=(1, 4),
        read_regs=(),
        write_regs=(),
    ),
    arm(
        "mrrc_selectors",
        "172f53ec",
        "mrrc p15, #1, r2, r3, c7",
        writes=("r2", "r3"),
        imms=(1,),
        read_regs=(),
        write_regs=("r2:32", "r3:32"),
    ),
    # blx through lr reads lr by name and writes the return address into
    # lr implicitly, in both states.
    arm(
        "blx_lr",
        "3eff2fe1",
        "blx lr",
        reads=("lr",),
        writes=("lr",),
        kind=K.INDIRECT_CALL,
        implicit_reads=(),
        implicit_writes=("lr",),
        read_regs=("lr:32",),
        write_regs=("lr*:32",),
        imms=(),
    ),
    thumb(
        "blx_lr_thumb",
        "f047",
        "blx lr",
        reads=("lr",),
        writes=("lr",),
        kind=K.INDIRECT_CALL,
        implicit_reads=(),
        implicit_writes=("lr",),
        read_regs=("lr:32",),
        write_regs=("lr*:32",),
        imms=(),
    ),
    # blx #imm in ARM state: the target is PC + 8 + 256 in Thumb state.
    arm(
        "blx_imm",
        "400000fa",
        "blx #256",
        writes=("lr",),
        kind=K.CALL,
        target=ADDR + 8 + 256,
        imms=(256,),
        implicit_writes=("lr",),
        read_regs=(),
        write_regs=("lr*:32",),
    ),
    # The VFP status register is named by the instruction, so it is an
    # explicit operand of vmrs and vmsr.
    arm(
        "vmrs_fpscr",
        "100af1ee",
        "vmrs r0, fpscr",
        reads=("fpscr",),
        writes=("r0",),
        implicit_reads=(),
        read_regs=("fpscr:0",),
        write_regs=("r0:32",),
        imms=(),
    ),
    arm(
        "vmsr_fpscr",
        "100ae1ee",
        "vmsr fpscr, r0",
        reads=("r0",),
        writes=("fpscr",),
        implicit_writes=(),
        read_regs=("r0:32",),
        write_regs=("fpscr:0",),
        imms=(),
    ),
    arm(
        "vmrs_apsr_nzcv",
        "10faf1ee",
        "vmrs APSR_nzcv, fpscr",
        reads=("fpscr",),
        writes=("flags",),
        implicit_reads=(),
        implicit_writes=(),
        read_regs=("fpscr:0",),
        write_regs=("cpsr:0",),
        imms=(),
    ),
    # mov pc, lr is the return; a data-processing write to pc under a
    # condition is a conditional indirect jump.
    arm(
        "mov_pc_lr",
        "0ef0a0e1",
        "mov pc, lr",
        reads=("lr",),
        writes=("pc",),
        kind=K.RETURN,
        read_regs=("lr:32",),
        write_regs=("pc:32",),
        imms=(),
    ),
    arm(
        "addle_pc",
        "04f082d2",
        "addle pc, r2, #4",
        reads=("r2", "flags"),
        writes=("pc",),
        kind=K.INDIRECT_JUMP,
        conditional=True,
        condition="le",
        imms=(4,),
        read_regs=("flags*:0", "r2:32"),
        write_regs=("pc:32",),
    ),
    # Register pairs name both registers.
    arm(
        "ldrexd_pair",
        "9f0fb2e1",
        "ldrexd r0, r1, [r2]",
        reads=("r2",),
        writes=("r0", "r1"),
        mem=(Mem("r2", width=8),),
        read_regs=("r2:32",),
        write_regs=("r0:32", "r1:32"),
        imms=(),
    ),
    arm(
        "strexd_pair",
        "904fa2e1",
        "strexd r4, r0, r1, [r2]",
        reads=("r0", "r1", "r2"),
        writes=("r4",),
        mem=(Mem("r2", width=8, direction=W),),
        read_regs=("r0:32", "r1:32", "r2:32"),
        write_regs=("r4:32",),
        imms=(),
    ),
    # Coprocessor loads and stores transfer at least the first word; the
    # coprocessor decides how many more.
    arm(
        "ldc_pre_zero_negative_p14",
        "004e35ed",
        "ldc p14, c4, [r5, #-0]!",
        reads=("r5",),
        writes=("r5",),
        mem=(Mem("r5", width=4, wb=PRE, wb_offset=0),),
        read_regs=("r5:32",),
        write_regs=("r5:32",),
        imms=(),
    ),
    arm(
        "stc_offset",
        "a74e81ed",
        "stc p14, c4, [r1, #668]",
        reads=("r1",),
        mem=(Mem("r1", disp=668, width=4, direction=W),),
        read_regs=("r1:32",),
        write_regs=(),
        imms=(),
    ),
    arm(
        "ldcl_post_negative",
        "705e72ec",
        "ldcl p14, c5, [r2], #-448",
        reads=("r2",),
        writes=("r2",),
        mem=(Mem("r2", width=4, wb=POST, wb_offset=-448),),
        read_regs=("r2:32",),
        write_regs=("r2:32",),
        imms=(),
    ),
    arm(
        "ldcl_pre_negative_p14",
        "705e72ed",
        "ldcl p14, c5, [r2, #-448]!",
        reads=("r2",),
        writes=("r2",),
        mem=(Mem("r2", disp=-448, width=4, wb=PRE, wb_offset=-448),),
        read_regs=("r2:32",),
        write_regs=("r2:32",),
        imms=(),
    ),
    arm(
        "ldc_unindexed_option_p14",
        "dd4e97ec",
        "ldc p14, c4, [r7], {221}",
        reads=("r7",),
        mem=(Mem("r7", width=4),),
        read_regs=("r7:32",),
        write_regs=(),
        imms=(),
    ),
    thumb(
        "ldc_offset_thumb_p14",
        "95ed024e",
        "ldc p14, c4, [r5, #8]",
        reads=("r5",),
        mem=(Mem("r5", disp=8, width=4),),
        read_regs=("r5:32",),
        write_regs=(),
        imms=(),
    ),
    arm(
        "ldc_pre_zero_negative",
        "003635ed",
        "ldc p6, c3, [r5, #-0]!",
        reads=("r5",),
        writes=("r5",),
        mem=(Mem("r5", width=4, wb=PRE, wb_offset=0),),
        read_regs=("r5:32",),
        write_regs=("r5:32",),
        imms=(),
    ),
    arm(
        "stc_pc_literal",
        "a7458fed",
        "stc p5, c4, [pc, #668]",
        reads=("pc",),
        mem=(Mem("pc", disp=668, width=4, direction=W, pcrel=ADDR + 8 + 668),),
        read_regs=("pc:32",),
        write_regs=(),
        imms=(),
    ),
    arm(
        "stcl_post_negative",
        "68656c6c",
        "stclvs p5, c6, [r12], #-416",
        reads=("r12", "flags"),
        writes=("r12",),
        condition="vs",
        mem=(Mem("r12", width=4, direction=W, wb=POST, wb_offset=-416),),
        read_regs=("flags*:0", "r12:32"),
        write_regs=("r12:32",),
        imms=(),
    ),
    arm(
        "ldcl_pre_negative",
        "7065722d",
        "ldclhs p5, c6, [r2, #-448]!",
        reads=("r2", "flags"),
        writes=("r2",),
        condition="hs",
        mem=(Mem("r2", disp=-448, width=4, wb=PRE, wb_offset=-448),),
        read_regs=("flags*:0", "r2:32"),
        write_regs=("r2:32",),
        imms=(),
    ),
    arm(
        "ldc_unindexed_option",
        "dde297ec",
        "ldc p2, c14, [r7], {221}",
        reads=("r7",),
        mem=(Mem("r7", width=4),),
        read_regs=("r7:32",),
        write_regs=(),
        imms=(),
    ),
    thumb(
        "ldc_offset_thumb",
        "95ed0236",
        "ldc p6, c3, [r5, #8]",
        reads=("r5",),
        mem=(Mem("r5", disp=8, width=4),),
        read_regs=("r5:32",),
        write_regs=(),
        imms=(),
    ),
    # Unprivileged loads access memory like the plain forms.
    thumb(
        "ldrt_offset_thumb",
        "51f8040e",
        "ldrt r0, [r1, #4]",
        reads=("r1",),
        writes=("r0",),
        mem=(Mem("r1", disp=4, width=4),),
        read_regs=("r1:32",),
        write_regs=("r0:32",),
        imms=(),
    ),
    thumb(
        "ldrbt_offset_thumb",
        "11f8040e",
        "ldrbt r0, [r1, #4]",
        reads=("r1",),
        writes=("r0",),
        mem=(Mem("r1", disp=4, width=1),),
        read_regs=("r1:32",),
        write_regs=("r0:32",),
        imms=(),
    ),
    # tbb and tbh read the table byte or halfword and branch through it.
    thumb(
        "tbb_regs",
        "d0e801f0",
        "tbb [r0, r1]",
        reads=("r0", "r1"),
        kind=K.INDIRECT_JUMP,
        mem=(Mem("r0", index="r1", width=1),),
        read_regs=("r0:32", "r1:32"),
        write_regs=(),
        imms=(),
    ),
    thumb(
        "tbh_regs",
        "d0e811f0",
        "tbh [r0, r1, lsl #1]",
        reads=("r0", "r1"),
        kind=K.INDIRECT_JUMP,
        mem=(Mem("r0", index="r1", scale=2, width=2, shift_op="lsl"),),
        read_regs=("r0:32", "r1:32"),
        write_regs=(),
        imms=(),
    ),
    # adr adds the immediate to Align(PC, 4); Thumb reads PC as address + 4.
    thumb(
        "adr_thumb",
        "04a0",
        "adr r0, #16",
        writes=("r0",),
        pc_relative_target=ADDR + 4 + 16,
        imms=(16,),
        read_regs=(),
        write_regs=("r0:32",),
    ),
    thumb(
        "adr_w_negative",
        "aff21000",
        "adr.w r0, #-16",
        writes=("r0",),
        pc_relative_target=ADDR + 4 - 16,
        imms=(-16,),
        read_regs=(),
        write_regs=("r0:32",),
    ),
    # ARM-state post-index forms: the base is the address, and the update
    # adds or subtracts the immediate or the (shifted) offset register.
    arm(
        "ldr_post_imm",
        "040091e4",
        "ldr r0, [r1], #4",
        reads=("r1",),
        writes=("r0", "r1"),
        mem=(Mem("r1", width=4, wb=POST, wb_offset=4),),
        read_regs=("r1:32",),
        write_regs=("r0:32", "r1:32"),
        imms=(),
    ),
    arm(
        "ldr_pc_post_sp_return",
        "04f09de4",
        "ldr pc, [sp], #4",
        reads=("sp",),
        writes=("pc", "sp"),
        kind=K.RETURN,
        mem=(Mem("sp", width=4, wb=POST, wb_offset=4),),
        read_regs=("sp:32",),
        write_regs=("pc:32", "sp:32"),
        imms=(),
    ),
    arm(
        "ldrb_post_imm_negative",
        "010051e4",
        "ldrb r0, [r1], #-1",
        reads=("r1",),
        writes=("r0", "r1"),
        mem=(Mem("r1", width=1, wb=POST, wb_offset=-1),),
        read_regs=("r1:32",),
        write_regs=("r0:32", "r1:32"),
        imms=(),
    ),
    arm(
        "ldrh_post_imm_negative",
        "b60051e0",
        "ldrh r0, [r1], #-6",
        reads=("r1",),
        writes=("r0", "r1"),
        mem=(Mem("r1", width=2, wb=POST, wb_offset=-6),),
        read_regs=("r1:32",),
        write_regs=("r0:32", "r1:32"),
        imms=(),
    ),
    arm(
        "ldrd_post_imm",
        "d800c2e0",
        "ldrd r0, r1, [r2], #8",
        reads=("r2",),
        writes=("r0", "r1", "r2"),
        mem=(Mem("r2", width=8, wb=POST, wb_offset=8),),
        read_regs=("r2:32",),
        write_regs=("r0:32", "r1:32", "r2:32"),
        imms=(),
    ),
    arm(
        "ldrht_post_imm",
        "b410f2e0",
        "ldrht r1, [r2], #4",
        reads=("r2",),
        writes=("r1", "r2"),
        mem=(Mem("r2", width=2, wb=POST, wb_offset=4),),
        read_regs=("r2:32",),
        write_regs=("r1:32", "r2:32"),
        imms=(),
    ),
    arm(
        "ldrsh_post_neg_reg",
        "f20011e0",
        "ldrsh r0, [r1], -r2",
        reads=("r1", "r2"),
        writes=("r0", "r1"),
        mem=(
            Mem(
                "r1",
                width=2,
                wb=POST,
                offset_register="r2",
                offset_subtract=True,
                signed=True,
            ),
        ),
        read_regs=("r1:32", "r2:32"),
        write_regs=("r0:32", "r1:32"),
        imms=(),
    ),
    arm(
        "strh_post_reg",
        "b42083e0",
        "strh r2, [r3], r4",
        reads=("r2", "r3", "r4"),
        writes=("r3",),
        mem=(Mem("r3", width=2, direction=W, wb=POST, offset_register="r4"),),
        read_regs=("r2:32", "r3:32", "r4:32"),
        write_regs=("r3:32",),
        imms=(),
    ),
    arm(
        "ldr_post_neg_reg_shifted",
        "020111e6",
        "ldr r0, [r1], -r2, lsl #2",
        reads=("r1", "r2"),
        writes=("r0", "r1"),
        mem=(
            Mem(
                "r1",
                width=4,
                wb=POST,
                offset_register="r2",
                offset_subtract=True,
                scale=4,
                shift_op="lsl",
            ),
        ),
        read_regs=("r1:32", "r2:32"),
        write_regs=("r0:32", "r1:32"),
        imms=(),
    ),
    # A shift by 32 is encoded as 0 for lsr and asr.
    arm(
        "ldr_index_asr_32",
        "420011e7",
        "ldr r0, [r1, -r2, asr #32]",
        reads=("r1", "r2"),
        writes=("r0",),
        mem=(Mem("r1", index="r2", width=4, offset_subtract=True, shift_op="asr #32"),),
        read_regs=("r1:32", "r2:32"),
        write_regs=("r0:32",),
        imms=(),
    ),
    # Exception return: ldm with pc in the list and ``^`` loads the current
    # registers and copies SPSR to CPSR.
    arm(
        "ldm_exception_return",
        "0180f6e8",
        "ldm r6!, {r0, pc} ^",
        reads=("r6", "spsr"),
        writes=("r6", "r0", "pc", "flags"),
        kind=K.RETURN,
        implicit_reads=("spsr",),
        implicit_writes=("flags",),
        mem=(Mem("r6", width=8, wb=POST, wb_offset=8),),
        read_regs=("r6:32", "spsr*:0"),
        write_regs=("flags*:0", "pc:32", "r0:32", "r6:32"),
        imms=(),
    ),
    # Block transfers: stmda stores below the base and moves it down.
    arm(
        "stmda_writeback",
        "060029e8",
        "stmda r9!, {r1, r2}",
        reads=("r1", "r2", "r9"),
        writes=("r9",),
        mem=(Mem("r9", disp=-4, width=8, direction=W, wb=POST, wb_offset=-8),),
        read_regs=("r1:32", "r2:32", "r9:32"),
        write_regs=("r9:32",),
        imms=(),
    ),
)

# User-bank block transfers (the ``^`` suffix without pc in the list) load
# the registers of another mode, which the operand model cannot name, so
# neither builder parses them.
USER_BANK_BLOCK_TRANSFERS: tuple[tuple[str, str], ...] = (
    ("0300d6e8", "ldm r6, {r0, r1} ^"),
    ("030046e9", "stmdb r6, {r0, r1} ^"),
    ("03007669", "ldmdbvs r6!, {r0, r1} ^"),
)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ("text", "structured"))
@pytest.mark.parametrize(("raw_hex", "text"), USER_BANK_BLOCK_TRANSFERS)
def test_user_bank_block_transfers_are_refused(raw_hex: str, text: str, source: str) -> None:
    decoded = decode_function_bytes(
        bytes.fromhex(raw_hex),
        address=ADDR,
        arch_target=_ARM,
        mode="arm",
        source=source,
    )
    assert len(decoded) == 1
    ins = decoded[0]
    assert " ".join(f"{ins.mnemonic} {ins.operand_text}".split()) == text
    assert ins.parsed is False


SOURCE_DIFFERENCES: dict[tuple[str, str], tuple[dict, str]] = {}

# No form is refused by the structured builder alone; the UNPREDICTABLE
# encodings below are refused by both paths.
REFUSALS: dict[str, tuple[str, str]] = {}

# Encodings the manual calls UNPREDICTABLE, the forms the builders know
# (see ``arm32_unpredictable``): a base update with the pc as base, an ldrd
# or load-exclusive that writes the pc, a multiply that writes the pc, the pc
# as the base of a block or NEON structure transfer, as an offset register or
# as the operand of blx, a store-exclusive whose status register is also a
# source, a load with writeback into its own base, a Thumb ldm with lr and
# pc, and a vtbl list past d31. Neither builder models them, and both give
# the same reason.
UNPREDICTABLE_ENCODINGS: tuple[tuple[str, str, str], ...] = (
    ("be537f00", "arm", "ldrhteq r5, [pc], #-62"),
    ("d5d1ffd1", "arm", "ldrsble sp, [pc, #21]!"),
    ("d8e86c41", "arm", "ldrdmi lr, pc, [r12, #-136]!"),
    ("90f2f670", "arm", "smlalsvc pc, r6, r0, r2"),
    ("94fab990", "arm", "umlalsls pc, r9, r4, r10"),
    ("2ff91db5", "thumb", "vld3.8 {d11, d13, d15}, [pc:64]!"),
    # n == 15 for a block transfer and a NEON structure transfer, t == 15 for
    # a load-exclusive, m == 15 for an offset register, m == 15 for blx,
    # d == t for a store-exclusive, a load with writeback whose target is
    # its base (n == t), and lr together with pc in a Thumb ldm.
    ("03009fe8", "arm", "ldm pc, {r0, r1}"),
    ("0f072ff4", "arm", "vld1.8 {d0}, [pc]"),
    ("2ff90f07", "thumb", "vld1.8 {d0}, [pc]"),
    ("eff92f65", "thumb", "vld2.16 {d22[0], d24[0]}, [pc]"),
    ("9fff90e1", "arm", "ldrex pc, [r0]"),
    ("0f0091e7", "arm", "ldr r0, [r1, pc]"),
    ("3fff2fe1", "arm", "blx pc"),
    ("900f81e1", "arm", "strex r0, r0, [r1]"),
    ("50f8040b", "thumb", "ldr r0, [r0], #4"),
    ("90e800c0", "thumb", "ldm.w r0, {lr, pc}"),
    # The data register is the base for the unprivileged halfword load and
    # for strd with writeback.
    ("bc2ff270", "arm", "ldrhtvc r2, [r2], #252"),
    ("6be8255b", "thumb", "strd r5, r11, [r11], #-148"),
    # Thumb ldrd with one register for both targets, or for a target and the base.
    ("f4e80766", "thumb", "ldrd r6, r6, [r4], #28"),
    ("d2e9a988", "thumb", "ldrd r8, r8, [r2, #676]"),
    ("fce88acc", "thumb", "ldrd r12, r12, [r12], #552"),
    # The pc as base of a transfer that updates it, of stm, and of a NEON
    # structure store.
    ("eb3d3fed", "arm", "ldc p13, c3, [pc, #-940]!"),
    ("62428f88", "arm", "stmhi pc, {r1, r5, r6, r9, lr}"),
    ("5d942fe9", "arm", "stmdb pc!, {r0, r2, r3, r4, r6, r10, r12, pc}"),
    ("cff9e3a2", "thumb", "vst3.8 {d26[7], d27[7], d28[7]}, [pc], r3"),
    ("ffffa59b", "thumb", "vtbl.8 d25, {d31, fpinst2, mvfr0, mvfr1}, d21"),
)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ("text", "structured"))
@pytest.mark.parametrize(("raw_hex", "mode", "text"), UNPREDICTABLE_ENCODINGS)
def test_unpredictable_encodings_are_refused_with_one_reason(
    raw_hex: str, mode: str, text: str, source: str
) -> None:
    (ins,) = decode_function_bytes(
        bytes.fromhex(raw_hex),
        address=ADDR,
        arch_target=_ARM,
        mode=mode,
        source=source,
    )
    assert " ".join(f"{ins.mnemonic} {ins.operand_text}".split()) == text
    assert ins.parsed is False
    assert "UNPREDICTABLE" in (ins.not_parsed_detail or "")


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ("text", "structured"))
def test_arm32_fuzz_findings_agree_on_both_paths(source: str) -> None:
    def one(raw_hex: str, mode: str, address: int = ADDR):
        (ins,) = decode_function_bytes(
            bytes.fromhex(raw_hex),
            address=address,
            arch_target=_ARM,
            mode=mode,
            source=source,
        )
        assert ins.parsed
        return ins

    # msr prints its modified immediate unsigned.
    assert [i.value for i in one("fbf46f33", "arm").immediates] == [4211081216]
    # vpadal accumulates into its destination, so it reads it.
    assert "d3" in {r.name for r in one("b8ff8d36", "thumb").regs_read}
    # sub rd, pc, #imm, #rot is the ADR calculation: PC + 8 - ROR(imm, rot).
    adr = one("5c574f82", "arm", address=0x40000010)
    assert adr.pc_relative_target == 0x40000018 - (92 << 18)


def test_every_row_states_its_registers_and_immediates() -> None:
    """Rows name every register use and give the immediates, so a dropped one fails."""
    for row in ROWS:
        assert row.read_regs is not None, row.label
        assert row.write_regs is not None, row.label
        assert row.imms is not None, row.label


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("raw_hex", "detail"),
    [
        ("64657669", "the user-bank block transfers name registers the model does not carry"),
        ("75746638", "the user-bank block transfers name registers the model does not carry"),
        ("74655f69", "the encoding is UNPREDICTABLE"),
        ("4e535f38", "the encoding is UNPREDICTABLE"),
    ],
)
def test_user_bank_refusals_give_the_same_detail_on_both_paths(raw_hex: str, detail: str) -> None:
    for source in ("text", "structured"):
        (ins,) = decode_function_bytes(
            bytes.fromhex(raw_hex),
            address=0x1000,
            arch_target="armv7-unknown-linux-gnueabihf",
            source=source,
        )
        assert not ins.parsed
        assert ins.not_parsed_detail == detail


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ("text", "structured"))
def test_arm_branch_below_zero_wraps_the_target_in_32_bits(source: str) -> None:
    """7e1ca5ea at 0x10000 branches by -23825928 from pc = address + 8."""
    (ins,) = decode_function_bytes(
        bytes.fromhex("7e1ca5ea"), address=0x10000, arch_target=_ARM, mode="arm", source=source
    )
    assert ins.parsed
    assert ins.immediates[0].value == -23825928
    assert ins.immediates[0].resolved_address == (0x10000 + 8 - 23825928) % (1 << 32)
