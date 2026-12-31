// A function in two parts whose exception table counts its landing pads from
// the second part (an explicit LPStart), as split functions do.
	.text
	.globl	split_pads
	.type	split_pads, %function
split_pads:
	.cfi_startproc
	.cfi_personality 0x9b, DW.ref.__gxx_personality_v0
	.cfi_lsda 0x1b, .LLSDA0
.LFB0:
	stp	x29, x30, [sp, -32]!
	.cfi_def_cfa_offset 32
	.cfi_offset 29, -32
	.cfi_offset 30, -24
	str	x19, [sp, 16]
	.cfi_offset 19, -16
	mov	w19, w0
.LEHB0:
	bl	may_throw
.LEHE0:
	mov	w0, w19
.LEHB1:
	bl	may_throw
.LEHE1:
.Lback:
	mov	w0, w19
	ldr	x19, [sp, 16]
	ldp	x29, x30, [sp], 32
	ret
	.cfi_endproc
	.size	split_pads, .-split_pads
	.section	.text.unlikely, "ax", %progbits
	.type	split_pads.cold, %function
split_pads.cold:
	.cfi_startproc
	.cfi_def_cfa_offset 32
	.cfi_offset 29, -32
	.cfi_offset 30, -24
	.cfi_offset 19, -16
.LCOLD:
	nop
.LPAD0:
	bl	__cxa_begin_catch
	bl	__cxa_end_catch
	b	.Lback
.LPAD1:
	bl	_Unwind_Resume
	.cfi_endproc
	.size	split_pads.cold, .-split_pads.cold
	.section	.gcc_except_table, "a", %progbits
	.p2align 2
.LLSDA0:
	.byte	0x1b
	.word	.LCOLD-.
	.byte	0xff
	.byte	0x1
	.uleb128 .LLSDACSE0-.LLSDACSB0
.LLSDACSB0:
	.uleb128 .LEHB0-.LFB0
	.uleb128 .LEHE0-.LEHB0
	.uleb128 .LPAD0-.LCOLD
	.uleb128 0
	.uleb128 .LEHB1-.LFB0
	.uleb128 .LEHE1-.LEHB1
	.uleb128 .LPAD1-.LCOLD
	.uleb128 0
.LLSDACSE0:
	.hidden	DW.ref.__gxx_personality_v0
	.weak	DW.ref.__gxx_personality_v0
	.section	.data.rel.local.DW.ref.__gxx_personality_v0, "awG", %progbits, DW.ref.__gxx_personality_v0, comdat
	.p2align 3
	.type	DW.ref.__gxx_personality_v0, %object
	.size	DW.ref.__gxx_personality_v0, 8
DW.ref.__gxx_personality_v0:
	.xword	__gxx_personality_v0
	.section	.note.GNU-stack, "", %progbits
