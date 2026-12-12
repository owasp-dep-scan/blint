# A shrink-wrapped x86-64 function: the early path calls g before the
# address-order point where the other path pushes rbx and r12, so the
# save phase must close per path, not at the first call in address
# order.
	.text
	.globl	cbp
	.type	cbp,@function
cbp:
	.cfi_startproc
	testq	%rdi, %rdi
	jne	.L2
	subq	$8, %rsp
	.cfi_def_cfa_offset 16
	call	g@PLT
	xorl	%eax, %eax
	addq	$8, %rsp
	.cfi_def_cfa_offset 8
	ret
.L2:
	.cfi_def_cfa_offset 8
	pushq	%rbx
	.cfi_def_cfa_offset 16
	.cfi_offset %rbx, -16
	pushq	%r12
	.cfi_def_cfa_offset 24
	.cfi_offset %r12, -24
	subq	$24, %rsp
	.cfi_def_cfa_offset 48
	movq	%rsp, %rdi
	call	use@PLT
	addq	$24, %rsp
	.cfi_def_cfa_offset 24
	popq	%r12
	.cfi_def_cfa_offset 16
	popq	%rbx
	.cfi_def_cfa_offset 8
	ret
	.cfi_endproc
	.size	cbp, .-cbp
