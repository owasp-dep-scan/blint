"""One table of calling conventions.

Every reader of a calling convention (the abstract interpreter's argument
registers and call clobbers, the disassembler's call metrics, the block
graph's preserved-register logic) gets its facts from the records in this
module. A record's values come from the ABI document named on it; register
names are the operand model's families (``rdi``, ``x0``, ``r3``, ``a0`` is
``x10``, ``$a0`` is ``r4``). The caller-saved set is everything a call may
leave changed: the volatile general-purpose, floating-point and vector
registers, and the link register the call instruction itself writes.

:func:`resolve_convention` maps a binary's format, architecture and the
evidence the binary itself carries (the ELF ``e_flags`` float-ABI and ABI
bits, the ELF class) to one record. A binary whose convention cannot be
decided gets ``None`` with the reason :data:`ABI_NOT_MODELLED`, never
another architecture's or another convention's record.

Documents cited per record:

- System V Application Binary Interface, AMD64 Architecture Processor
  Supplement (SysV x86-64).
- Microsoft, "x64 Software Conventions: Argument passing and naming
  conventions" and "Calling conventions" (Win64, __stdcall, __fastcall).
- System V ABI, Intel386 Architecture Processor Supplement (i386 cdecl).
- ARM IHI 0042, "Procedure Call Standard for the ARM Architecture" (AAPCS32)
  and ARM "ELF for the ARM Architecture" (the EF_ARM float-ABI bits).
- ARM IHI 0055, "Procedure Call Standard for the ARM 64-bit Architecture"
  (AAPCS64); Apple's arm64 variadic rule from Apple's arm64 function
  calling conventions documentation.
- RISC-V psABI, "Calling Convention" (riscv-cc.adoc).
- "System V Application Binary Interface, MIPS RISC Processor Supplement"
  (o32) and SGI 007-2816-004, "MIPSpro N32/N64 ABI" chapter 2 (n64).
- Power Architecture 64-Bit ELF V2 ABI Specification, section 2.2.
- Microsoft, "Understanding Arm64EC ABI and assembly code" (ARM64EC).
"""

from __future__ import annotations

import contextlib
import re
from dataclasses import dataclass
from enum import Enum

# The one reason a lookup refuses: the binary's convention is not in the
# table (unknown architecture, or a variant this module does not model, such
# as MIPS n32, RISC-V soft-float or big-endian PowerPC ELFv1). Callers
# record it verbatim; an unmodelled architecture is never analysed with
# another architecture's or convention's record.
ABI_NOT_MODELLED = "abi_not_modelled"


class VariadicRule(str, Enum):
    """Where a call's unnamed (``...``) arguments go.

    ``AS_NAMED`` keeps the base rules (SysV x86-64 still classifies an
    unnamed float into an SSE register, AAPCS64 into v0-v7).
    ``INTEGER_CONVENTION`` passes unnamed arguments by the integer rules
    even when they are floats: Win64, RISC-V, PowerPC ELFv2, AAPCS32
    hard-float and the MIPS ABIs all do this, each for its own reason, and a
    float argument is never read from a float register at such a call.
    ``STACK`` puts every unnamed argument in memory (Apple arm64).
    """

    AS_NAMED = "as-named"
    INTEGER_CONVENTION = "integer-convention"
    STACK = "stack"


@dataclass(frozen=True)
class StackRule:
    """How arguments beyond the registers reach the callee.

    ``first_offset`` is where the first stack-passed argument sits relative
    to the stack pointer at the call, ``slot_size`` the slot width in bytes.
    ``home_area_bytes``/``home_area_offset`` name a reserved area the caller
    must provide even when no argument lands in it: the Win64 32-byte
    shadow space at sp+0, the o32 16-byte home area for the four register
    arguments at sp+0, and the PowerPC ELFv2 64-byte parameter save area at
    sp+32 (whose eight doublewords mirror r3-r10; stack arguments begin
    after it, at sp+96). MIPS n64 reserves nothing caller-side: the callee
    of a variadic call spills the argument registers itself.
    """

    first_offset: int
    slot_size: int
    home_area_bytes: int = 0
    home_area_offset: int = 0

    @property
    def home_area(self) -> bool:
        return self.home_area_bytes > 0


@dataclass(frozen=True)
class CallingConvention:
    """One calling convention's register and stack facts.

    ``integer_return_registers`` lists the pair a 64-bit value takes on a
    32-bit target (``("eax", "edx")``, ``("r0", "r1")``). Float register
    names are the operand model's families (``xmm0``, ``v0``, ``fa0`` is
    ``f10``, ``$f12`` is ``f12``, PowerPC ``f1`` is ``vs1``). ``link_register``
    is None where the call pushes the return address on the stack.
    """

    name: str
    integer_argument_registers: tuple[str, ...]
    stack: StackRule
    integer_return_registers: tuple[str, ...]
    float_argument_registers: tuple[str, ...] = ()
    float_return_registers: tuple[str, ...] = ()
    caller_saved: frozenset[str] = frozenset()
    callee_saved: frozenset[str] = frozenset()
    stack_pointer: str = ""
    frame_pointer: str | None = None
    link_register: str | None = None
    stack_alignment: int = 0
    variadic: VariadicRule = VariadicRule.AS_NAMED
    # The register set a variadic call may use for parameters, where it is
    # narrower than the base rules (ARM64EC variadic: only x0-x3, whatever
    # the parameter). None means "the integer argument registers" and every
    # reader must fall back to those.
    variadic_argument_registers: tuple[str, ...] | None = None
    # The callee pops the argument bytes on return (i386 __stdcall).
    callee_pops_arguments: bool = False
    # The register that carries the caller's address for a returned
    # structure too large for the return registers (AAPCS64 x8). It is
    # a pointer argument the integer argument registers do not list.
    indirect_result_register: str | None = None
    notes: tuple[str, ...] = ()

    def argument_position_is_stack(self, position: int) -> bool:
        """True when argument ``position`` (0-based) is passed on the stack."""
        return position >= len(self.integer_argument_registers)


# -- x86-64 ------------------------------------------------------------------

# System V ABI, AMD64 Architecture Processor Supplement, draft v1.0,
# section 3.2.3: rdi, rsi, rdx, rcx, r8, r9 for integers, xmm0-xmm7 for
# floats, stack arguments in 8-byte slots at rsp+0, 16-byte alignment
# before the call, rax (+rdx for 128-bit) and xmm0 back. Section 3.2.1:
# rcx, rdx, rsi, rdi, r8-r11 and xmm0-xmm15 are caller-saved. Variadic
# arguments keep the base classification; al states the number of SSE
# registers used (section 3.2.3, "Variable Argument Lists").
SYSV_X86_64 = CallingConvention(
    name="sysv-x86_64",
    integer_argument_registers=("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
    stack=StackRule(first_offset=0, slot_size=8),
    integer_return_registers=("rax", "rdx"),
    float_argument_registers=tuple(f"xmm{i}" for i in range(8)),
    float_return_registers=("xmm0", "xmm1"),
    caller_saved=frozenset(
        {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}
        | {f"xmm{i}" for i in range(16)}
    ),
    callee_saved=frozenset({"rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"}),
    stack_pointer="rsp",
    frame_pointer="rbp",
    link_register=None,
    stack_alignment=16,
    variadic=VariadicRule.AS_NAMED,
    notes=("AL holds the count of vector registers used at a variadic call.",),
)

# Microsoft x64: "x64 Software Conventions: Argument passing and naming
# conventions" (learn.microsoft.com): rcx, rdx, r8, r9, then the stack; the
# caller always reserves 32 bytes of shadow space at rsp+0 for those four
# registers, so the fifth argument sits at rsp+0x20; rax returns; rax, rcx,
# rdx, r8-r11 and xmm0-xmm5 are volatile, xmm6-xmm15 and rbx, rbp, rdi,
# rsi, r12-r15, rsp are not; 16-byte alignment. Variadic: unnamed arguments
# are never passed in XMM registers, the integer rules apply instead.
WIN64 = CallingConvention(
    name="win64",
    integer_argument_registers=("rcx", "rdx", "r8", "r9"),
    stack=StackRule(first_offset=0x20, slot_size=8, home_area_bytes=32, home_area_offset=0),
    integer_return_registers=("rax",),
    float_argument_registers=tuple(f"xmm{i}" for i in range(4)),
    float_return_registers=("xmm0",),
    caller_saved=frozenset({"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"} | {
        f"xmm{i}" for i in range(6)
    }),
    callee_saved=frozenset(
        {"rbx", "rbp", "rdi", "rsi", "rsp", "r12", "r13", "r14", "r15"}
        | {f"xmm{i}" for i in range(6, 16)}
    ),
    stack_pointer="rsp",
    frame_pointer="rbp",
    link_register=None,
    stack_alignment=16,
    variadic=VariadicRule.INTEGER_CONVENTION,
    notes=("The 32-byte shadow space at rsp is reserved for the callee's spill of rcx, rdx, r8, r9.",),
)

# -- i386 --------------------------------------------------------------------

# Intel386 psABI section 2.2.2 (and Microsoft's "Calling conventions" for
# the Windows forms): eax, ecx and edx, every SSE register and the x87
# stack belong to the caller, so a call may change any of them.
_I386_CALLER_SAVED = frozenset({"eax", "ecx", "edx"} | {f"xmm{i}" for i in range(8)})

# System V ABI, Intel386 Architecture Processor Supplement, section 2.2.2:
# every argument on the stack in 4-byte slots at esp+0 at the call, eax
# (+edx for 64-bit) returns, eax/ecx/edx are caller-saved, ebx/esi/edi/ebp/
# esp survive. The base alignment is 4 bytes; modern compilers keep the
# stack 16-byte aligned where SSE code may run, which a reader must not
# depend on. Doubles return on the x87 stack (st0), which is why
# float_return_registers stays empty.
I386_CDECL = CallingConvention(
    name="i386-cdecl",
    integer_argument_registers=(),
    stack=StackRule(first_offset=0, slot_size=4),
    integer_return_registers=("eax", "edx"),
    caller_saved=_I386_CALLER_SAVED,
    callee_saved=frozenset({"ebx", "esi", "edi", "ebp", "esp"}),
    stack_pointer="esp",
    frame_pointer="ebp",
    link_register=None,
    stack_alignment=4,
    variadic=VariadicRule.AS_NAMED,
    notes=("The caller pops the argument bytes on return.", "Doubles return on the x87 stack (st0)."),
)

# Microsoft "Calling conventions": __stdcall decorates the callee as
# _name@N and the callee pops the N argument bytes with `ret N`. Arguments
# themselves are laid out exactly as cdecl's (Intel386 psABI section 2.2.2);
# what the decoration names is the cleanup.
I386_STDCALL = CallingConvention(
    name="i386-stdcall",
    integer_argument_registers=(),
    stack=StackRule(first_offset=0, slot_size=4),
    integer_return_registers=("eax", "edx"),
    caller_saved=_I386_CALLER_SAVED,
    callee_saved=frozenset({"ebx", "esi", "edi", "ebp", "esp"}),
    stack_pointer="esp",
    frame_pointer="ebp",
    link_register=None,
    stack_alignment=4,
    variadic=VariadicRule.AS_NAMED,
    callee_pops_arguments=True,
    notes=(
        "Evidence: a PE import decorated _name@N, or a `ret N` that pops the argument bytes.",
        "Doubles return on the x87 stack (st0).",
    ),
)

# Microsoft "Calling conventions": __fastcall passes the first two integer
# arguments in ecx and edx (decorated @name@N), the rest on the stack at
# esp+0 exactly as cdecl.
I386_FASTCALL = CallingConvention(
    name="i386-fastcall",
    integer_argument_registers=("ecx", "edx"),
    stack=StackRule(first_offset=0, slot_size=4),
    integer_return_registers=("eax", "edx"),
    caller_saved=_I386_CALLER_SAVED,
    callee_saved=frozenset({"ebx", "esi", "edi", "ebp", "esp"}),
    stack_pointer="esp",
    frame_pointer="ebp",
    link_register=None,
    stack_alignment=4,
    variadic=VariadicRule.AS_NAMED,
    callee_pops_arguments=True,
    notes=(
        "Evidence: a PE import decorated @name@N.",
        "Doubles return on the x87 stack (st0).",
    ),
)

# -- 32-bit ARM (AAPCS32) ------------------------------------------------------

# ARM IHI 0042, "Procedure Call Standard for the ARM Architecture":
# section 6.1.2 allocates r0-r3 to the first four word-sized arguments and
# section 5.5 sends the rest to the stack in word slots at sp+0, with the
# stack double-word aligned at public interfaces; r0 (+r1 for 64-bit)
# returns; r0-r3 and r12 are caller-saved, r4-r11 survive, lr is the link
# register. Variadic calls use the base (core-register) rules even in the
# hard-float build, so an unnamed float travels in r0-r3 or on the stack
# (the AAEPCS hard-float companion document states the base standard
# applies to variadic and unprototyped calls).
# ARM IHI 0042 section 6.1.2.1, "VFP register usage conventions": s16-s31
# (d8-d15, the operand model's q4-q7) must be preserved by the callee;
# s0-s15 (d0-d7, q0-q3) and d16-d31 (q8-q15) need not be. This holds in
# both float ABIs, since it is about what a subroutine may change, not how
# arguments travel.
_AAPCS32_CALLER_SAVED = frozenset(
    {"r0", "r1", "r2", "r3", "r12", "lr"} | {f"q{i}" for i in range(4)} | {f"q{i}" for i in range(8, 16)}
)
_AAPCS32_CALLEE_SAVED = frozenset({f"r{i}" for i in range(4, 12)} | {"sp"} | {f"q{i}" for i in range(4, 8)})

AAPCS32_BASE = CallingConvention(
    name="aapcs32",
    integer_argument_registers=("r0", "r1", "r2", "r3"),
    stack=StackRule(first_offset=0, slot_size=4),
    integer_return_registers=("r0", "r1"),
    caller_saved=_AAPCS32_CALLER_SAVED,
    callee_saved=_AAPCS32_CALLEE_SAVED,
    stack_pointer="sp",
    frame_pointer=None,  # r7 in Thumb code, r11 in ARM code; both are callee-saved
    link_register="lr",
    stack_alignment=8,
    variadic=VariadicRule.INTEGER_CONVENTION,
    notes=("Variadic and unprototyped calls use the core-register rules.",),
)

# The hard-float variant (ARM "ELF for the ARM Architecture", AAELF32,
# EF_ARM_ABI_FLOAT_HARD / Tag_ABI_VFP_args=1): the first float arguments
# travel in s0-s15 (d0-d7) instead of core registers, everything else as
# AAPCS32_BASE. The float argument registers are listed by their
# single-precision names, the allocation unit section 6.1.2 back-fills
# into; the operand model folds them into the families q0-q3.
AAPCS32_HARD = CallingConvention(
    name="aapcs32-hard",
    integer_argument_registers=("r0", "r1", "r2", "r3"),
    stack=StackRule(first_offset=0, slot_size=4),
    integer_return_registers=("r0", "r1"),
    float_argument_registers=tuple(f"s{i}" for i in range(16)),
    float_return_registers=("s0", "s1"),
    caller_saved=_AAPCS32_CALLER_SAVED,
    callee_saved=_AAPCS32_CALLEE_SAVED,
    stack_pointer="sp",
    frame_pointer=None,
    link_register="lr",
    stack_alignment=8,
    variadic=VariadicRule.INTEGER_CONVENTION,
    notes=(
        "Evidence: ELF e_flags EF_ARM_ABI_FLOAT_HARD (0x400), or Tag_ABI_VFP_args=1.",
        "Named floats go in s0-s15 (d0-d7); variadic floats go in core registers.",
    ),
)

# The soft-float variant (EF_ARM_ABI_FLOAT_SOFT, 0x200, or the base standard
# when neither float bit is set): floats travel in core registers under the
# same rules as integers.
AAPCS32_SOFT = CallingConvention(
    name="aapcs32-soft",
    integer_argument_registers=("r0", "r1", "r2", "r3"),
    stack=StackRule(first_offset=0, slot_size=4),
    integer_return_registers=("r0", "r1"),
    caller_saved=_AAPCS32_CALLER_SAVED,
    callee_saved=_AAPCS32_CALLEE_SAVED,
    stack_pointer="sp",
    frame_pointer=None,
    link_register="lr",
    stack_alignment=8,
    variadic=VariadicRule.INTEGER_CONVENTION,
    notes=("Evidence: ELF e_flags EF_ARM_ABI_FLOAT_SOFT (0x200), or no float bit set.",),
)

# -- 64-bit ARM (AAPCS64) -----------------------------------------------------

# ARM IHI 0055, "Procedure Call Standard for the ARM 64-bit Architecture":
# section 6.1.2 allocates x0-x7 (w0-w7) to integer arguments and v0-v7 to
# floats; section 6.4.2 passes the rest on the stack in 8-byte slots at
# sp+0; x0 (+x1) and v0 return; x0-x17 are caller-saved, x19-x29 survive,
# sp must be 16-byte aligned at a public interface. x18 is the platform
# register (section 5.1.1): its use is platform-defined, and treating it as
# caller-saved matches both Linux (unreserved) and Apple (reserved). The
# call writes x30 (lr). Section 6.1.2 (SIMD and floating-point registers):
# only the bottom 64 bits of v8-v15 (d8-d15) survive a call, so no whole v
# register is preserved and all 32 are caller-saved here.
_AAPCS64_CALLER_SAVED = frozenset({f"x{i}" for i in range(19)} | {"x30"} | {f"v{i}" for i in range(32)})
_AAPCS64_CALLEE_SAVED = frozenset({f"x{i}" for i in range(19, 30)} | {"sp"})

AAPCS64 = CallingConvention(
    name="aapcs64",
    integer_argument_registers=tuple(f"x{i}" for i in range(8)),
    stack=StackRule(first_offset=0, slot_size=8),
    integer_return_registers=("x0", "x1"),
    float_argument_registers=tuple(f"v{i}" for i in range(8)),
    float_return_registers=("v0", "v1"),
    caller_saved=_AAPCS64_CALLER_SAVED,
    callee_saved=_AAPCS64_CALLEE_SAVED,
    stack_pointer="sp",
    frame_pointer="x29",
    link_register="x30",
    stack_alignment=16,
    indirect_result_register="x8",
    variadic=VariadicRule.AS_NAMED,
    notes=("x18 is the platform register: reserved on Apple, caller-saved elsewhere.",),
)

# Apple's arm64 function calling conventions take AAPCS64 unchanged except
# for variadic calls, where every unnamed argument is passed on the stack
# (Apple Developer, "ARM64 Function Calling Conventions" / the iOS arm64
# ABI notes). Apple also reserves x18 outright.
APPLE_ARM64 = CallingConvention(
    name="apple-arm64",
    integer_argument_registers=tuple(f"x{i}" for i in range(8)),
    stack=StackRule(first_offset=0, slot_size=8),
    integer_return_registers=("x0", "x1"),
    float_argument_registers=tuple(f"v{i}" for i in range(8)),
    float_return_registers=("v0", "v1"),
    caller_saved=_AAPCS64_CALLER_SAVED,
    callee_saved=_AAPCS64_CALLEE_SAVED,
    stack_pointer="sp",
    frame_pointer="x29",
    link_register="x30",
    stack_alignment=16,
    indirect_result_register="x8",
    variadic=VariadicRule.STACK,
    notes=(
        "Evidence: a Mach-O arm64 slice or an *-apple-* triple.",
        "Every variadic argument is passed on the stack, floats included.",
        "x18 is reserved by Apple and never holds an argument.",
    ),
)

# -- RISC-V ---------------------------------------------------------------------

# RISC-V psABI, "Calling Convention" (riscv-cc.adoc): the integer calling
# convention allocates a0-a7 (x10-x17) and passes the rest on the stack in
# XLEN slots at sp+0 ("The first argument passed on the stack is located at
# offset zero of the stack pointer"); a0 (+a1) returns; the hardware
# floating-point convention (LP64D: EF_RISCV_FLOAT_ABI_DOUBLE) adds fa0-fa7
# (f10-f17) for named floats and fa0 for float results; ra, t0-t6 and the a
# registers are caller-saved, s0-s11, sp, gp and tp survive (gp and tp are
# not allocatable at all, so no call changes them); ft0-ft11 (f0-f7,
# f28-f31) and fa0-fa7 are caller-saved, fs0-fs11 (f8-f9, f18-f27) survive; the stack is
# 16-byte aligned at procedure entry. "Variadic arguments are passed
# according to the integer calling convention", so an unnamed float travels
# in a0-a7 or on the stack, never in fa0-fa7.
RISCV_LP64D = CallingConvention(
    name="riscv-lp64d",
    integer_argument_registers=tuple(f"x{i}" for i in range(10, 18)),
    stack=StackRule(first_offset=0, slot_size=8),
    integer_return_registers=("x10", "x11"),
    float_argument_registers=tuple(f"f{i}" for i in range(10, 18)),
    float_return_registers=("f10", "f11"),
    caller_saved=frozenset(
        {"x1"}
        | {f"x{i}" for i in range(5, 8)}
        | {f"x{i}" for i in range(10, 18)}
        | {f"x{i}" for i in range(28, 32)}
        | {f"f{i}" for i in range(8)}
        | {f"f{i}" for i in range(10, 18)}
        | {f"f{i}" for i in range(28, 32)}
    ),
    callee_saved=frozenset(
        {"x2", "x3", "x4", "x8", "x9"}
        | {f"x{i}" for i in range(18, 28)}
        | {"f8", "f9"}
        | {f"f{i}" for i in range(18, 28)}
    ),
    stack_pointer="x2",
    frame_pointer="x8",
    link_register="x1",
    stack_alignment=16,
    variadic=VariadicRule.INTEGER_CONVENTION,
    notes=(
        "Evidence: ELF e_flags EF_RISCV_FLOAT_ABI_DOUBLE (0x4).",
        "Variadic arguments follow the integer convention; fa0-fa7 carry named floats only.",
    ),
)

# -- MIPS -----------------------------------------------------------------------

# "System V Application Binary Interface, MIPS RISC Processor Supplement":
# the first four words of arguments go in $4-$7 (r4-r7) and the caller
# always reserves a 16-byte home area at sp+0 for them, so stack arguments
# begin at sp+16 in 4-byte slots; $2 (+$3) returns; $1-$15, $24, $25 and
# hi/lo are caller-saved, $16-$23, $28 (gp), $29 (sp) and $30 (fp)
# survive; $31 (ra) is the link register, which the call writes; $f20-$f31
# survive and $f0-$f19 do not; the stack is 8-byte aligned at a call. In the hard-float o32 build named floats go in $f12 and $f14 (the
# even/odd pairs $f12/$f13, $f14/$f15 for doubles); variadic and
# unprototyped calls pass floats under the integer rules.
#
# The fixed-role registers carry two spellings: the memory-safety operand
# model names $28, $29, $30 and $31 by their roles (gp, sp, fp, ra) while
# the call-argument model numbers them (r28 to r31), so both sets stand
# and each reader clobbers or preserves the registers its own model
# produces.
MIPS_O32 = CallingConvention(
    name="mips-o32",
    integer_argument_registers=("r4", "r5", "r6", "r7"),
    stack=StackRule(first_offset=16, slot_size=4, home_area_bytes=16, home_area_offset=0),
    integer_return_registers=("r2", "r3"),
    float_argument_registers=("f12", "f14"),
    float_return_registers=("f0", "f2"),
    caller_saved=frozenset(
        {f"r{i}" for i in range(1, 16)} | {"r24", "r25", "r31", "ra", "hi", "lo"} | {f"f{i}" for i in range(20)}
    ),
    callee_saved=frozenset(
        {f"r{i}" for i in range(16, 24)} | {"r28", "r29", "r30", "gp", "sp", "fp"} | {f"f{i}" for i in range(20, 32)}
    ),
    stack_pointer="sp",
    frame_pointer="fp",
    link_register="ra",
    stack_alignment=8,
    variadic=VariadicRule.INTEGER_CONVENTION,
    notes=(
        "The 16-byte home area at sp is reserved for the first four arguments even when they stay in registers.",
        "Evidence: ELF class 32, or e_flags EF_MIPS_ABI_O32 (0x1000).",
    ),
)

# SGI 007-2816-004, "MIPSpro N32/N64 ABI", chapter 2: "Up to eight integer
# registers ($4 .. $11) may be used to pass integer arguments" and "the
# portion of the argument structure beyond the initial eight doublewords is
# passed in memory on the stack and pointed to by the stack pointer at the
# time of call"; the caller reserves nothing ("The caller does not reserve
# space for the register arguments; the callee is responsible for reserving
# it if required"), so a variadic callee spills its own argument registers;
# $f12-$f19 carry named floats; $2 (+$3) returns and $f0 returns floats;
# $2-$11, $24, $25 are caller-saved, $16-$23, $28, $29, $30 survive, and
# the call writes $31; under n64 $f24-$f31 are callee-saved and $f0-$f23
# are not; the stack is 16-byte aligned. The fixed-role registers carry
# both spellings, as on o32.
MIPS_N64 = CallingConvention(
    name="mips-n64",
    integer_argument_registers=tuple(f"r{i}" for i in range(4, 12)),
    stack=StackRule(first_offset=0, slot_size=8),
    integer_return_registers=("r2", "r3"),
    float_argument_registers=tuple(f"f{i}" for i in range(12, 20)),
    float_return_registers=("f0", "f2"),
    caller_saved=frozenset(
        {f"r{i}" for i in range(1, 16)} | {"r24", "r25", "r31", "ra", "hi", "lo"} | {f"f{i}" for i in range(24)}
    ),
    callee_saved=frozenset(
        {f"r{i}" for i in range(16, 24)} | {"r28", "r29", "r30", "gp", "sp", "fp"} | {f"f{i}" for i in range(24, 32)}
    ),
    stack_pointer="sp",
    frame_pointer="fp",
    link_register="ra",
    stack_alignment=16,
    variadic=VariadicRule.INTEGER_CONVENTION,
    notes=(
        "Evidence: ELF class 64 with no EF_MIPS_ABI2 bit (e_flags & 0x20).",
        "A variadic callee spills $4-$11 and $f12-$f19 into its own frame; the caller reserves nothing.",
    ),
)

# -- PowerPC 64 (ELFv2) -----------------------------------------------------------

# Power Architecture 64-Bit ELF V2 ABI Specification, section 2.2: r3-r10
# carry the first eight integer arguments, f1-f13 the floats; the minimal
# frame is the 32-byte linkage area (back chain at sp+0, CR save word at
# sp+8, LR save doubleword at sp+16, TOC save doubleword at sp+24) and the
# caller-allocated Parameter Save Area starts "at a fixed offset of 32
# bytes from the stack pointer" with "at least 8 doublewords", mirroring
# r3-r10; arguments beyond the registers are stored in it, so the ninth
# argument word sits at sp+0x60. r3 returns (+r4), f1 returns floats; r0,
# r2 (the TOC, saved by the caller at sp+24 and reloaded after the call),
# r3-r12, f0-f13, v0-v19, lr and ctr are caller-saved, r1 (sp), r13-r31,
# f14-f31 and v20-v31 survive (the operand model folds f<n> into vs<n> and
# v<n> into vs<32+n>); the stack is quadword aligned. "If a parameter corresponds to an unnamed parameter
# that corresponds to the ellipsis, the parameter shall be passed in a GPR
# or in the Parameter Save Area", so variadic floats never use f1-f13.
PPC64_ELFV2 = CallingConvention(
    name="ppc64-elfv2",
    integer_argument_registers=tuple(f"r{i}" for i in range(3, 11)),
    stack=StackRule(first_offset=0x60, slot_size=8, home_area_bytes=64, home_area_offset=0x20),
    integer_return_registers=("r3", "r4"),
    float_argument_registers=tuple(f"vs{i}" for i in range(1, 14)),
    float_return_registers=("vs1", "vs2"),
    caller_saved=frozenset(
        {"r0", "r2", "lr", "ctr"}
        | {f"r{i}" for i in range(3, 13)}
        | {f"vs{i}" for i in range(14)}
        | {f"vs{i}" for i in range(32, 52)}
    ),
    callee_saved=frozenset(
        {f"r{i}" for i in range(13, 32)} | {"r1"} | {f"vs{i}" for i in range(14, 32)} | {f"vs{i}" for i in range(52, 64)}
    ),
    stack_pointer="r1",
    frame_pointer=None,  # r31 or none; the ABI does not mandate one
    link_register="lr",
    stack_alignment=16,
    variadic=VariadicRule.INTEGER_CONVENTION,
    notes=(
        "Evidence: e_flags 0x2 (the ELF V2 ABI level); every little-endian PowerPC 64 system uses ELFv2.",
        "The linkage area holds the saved LR at sp+16 and the saved TOC at sp+24.",
        "r2 is the TOC: the caller saves it at sp+24 and reloads it after each call.",
        "The 64-byte parameter save area at sp+32 mirrors r3-r10; stack arguments follow it.",
    ),
)

# -- ARM64EC (Windows on ARM hybrid) ----------------------------------------------

# Microsoft, "Understanding Arm64EC ABI and assembly code"
# (learn.microsoft.com/en-us/windows/arm/arm64ec-abi): "Arm64EC is mostly
# additive to the Classic Arm64 ABI" and the parameters of a non-variadic
# call follow the Classic Arm64 rules (the document's fB example assigns
# int/double/int/int/int to x0, d0, x1, x2, x3 exactly as ARM64 does; the
# x64 forms are produced by exit thunks, not by the convention). What
# changes is which registers exist: the x64 CONTEXT structure has no slot
# for x13, x14, x23, x24, x28 or v16-v31, so "these registers can't be used
# in Arm64EC" - they are neither caller-saved nor callee-saved here, simply
# absent. Variadic calls are the one parameter-passing difference: "only the
# first four registers are used for parameter passing: x0, x1, x2, x3" with
# floating-point parameters in the general-purpose register (x64-style
# integer rules), and the caller also hands over the first stack-argument
# pointer in x4 and its size in x5; the record states the restricted set,
# and the two sidecar values stay in the notes because the table has no
# field for them. The instructions themselves decode as AArch64, which is
# why the instruction model for an arm64ec target is the AArch64 one.
ARM64EC = CallingConvention(
    name="arm64ec",
    integer_argument_registers=tuple(f"x{i}" for i in range(8)),
    stack=StackRule(first_offset=0, slot_size=8),
    integer_return_registers=("x0", "x1"),
    float_argument_registers=tuple(f"v{i}" for i in range(8)),
    float_return_registers=("v0", "v1"),
    caller_saved=frozenset(
        {f"x{i}" for i in range(13)} | {"x15", "x16", "x17", "x30"} | {f"v{i}" for i in range(16)}
    ),
    callee_saved=frozenset({"x19", "x20", "x21", "x22", "x25", "x26", "x27", "x29", "sp"}),
    stack_pointer="sp",
    frame_pointer="x29",
    link_register="x30",
    stack_alignment=16,
    variadic=VariadicRule.INTEGER_CONVENTION,
    variadic_argument_registers=("x0", "x1", "x2", "x3"),
    notes=(
        "Evidence: a PE ARM64EC code range, or the CHPE load configuration of an ARM64EC/ARM64X image.",
        "Non-variadic calls follow the Classic Arm64 parameter rules; x64 forms are thunk-produced.",
        "x13, x14, x23, x24, x28 and v16-v31 have no x64 CONTEXT representation and are unusable.",
        "A variadic call also passes the first stack-argument pointer in x4 and its size in x5.",
        "Variadic floats travel in general-purpose registers, never in v registers.",
    ),
)

# Microsoft's ARM64EC document, "Call checkers": an indirect call loads the
# target into x11 and calls the checker (__os_arm64x_check_icall and its
# relatives) through x9 before calling x11; the checkers "always preserve"
# x0-x8, x15 and q0-q7, so the call through x9 must not clobber the
# arguments the real call that follows it receives.
ARM64EC_CALL_CHECKER_REGISTER = "x9"
ARM64EC_CALL_CHECKER_PRESERVED = frozenset({f"x{i}" for i in range(9)} | {"x15"} | {f"v{i}" for i in range(8)})

# -- Swift's calling convention -------------------------------------------------

# Swift's calling convention (the Swift ABI document "Calling Convention
# Summary") keeps the platform's C argument registers and stack rules,
# returns up to four integer and four vector values in registers, and
# gives three registers a fixed role: on x86-64 r13 holds self (the
# context), r12 the error result and r14 the async context; on arm64 x20,
# x21 and x22. Self and the async context stay callee-saved. The error
# register is an in/out value: the caller zeroes it before a throwing
# call and the callee leaves the thrown error there, so a call does not
# preserve it.
SWIFT_X86_64 = CallingConvention(
    name="swift-x86_64",
    integer_argument_registers=("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
    stack=StackRule(first_offset=0, slot_size=8),
    integer_return_registers=("rax", "rdx", "rcx", "r8"),
    float_argument_registers=tuple(f"xmm{i}" for i in range(8)),
    float_return_registers=("xmm0", "xmm1", "xmm2", "xmm3"),
    caller_saved=frozenset(
        {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12"}
        | {f"xmm{i}" for i in range(16)}
    ),
    callee_saved=frozenset({"rbx", "rbp", "rsp", "r13", "r14", "r15"}),
    stack_pointer="rsp",
    frame_pointer="rbp",
    link_register=None,
    stack_alignment=16,
    variadic=VariadicRule.AS_NAMED,
    notes=(
        "Evidence: a Swift function attributed from its Swift symbol or Swift sections.",
        "r13 holds self and r14 the async context, both callee-saved; r12 carries the thrown error back from a call.",
        "AL holds the count of vector registers used at a variadic call.",
    ),
)

SWIFT_ARM64 = CallingConvention(
    name="swift-arm64",
    integer_argument_registers=tuple(f"x{i}" for i in range(8)),
    stack=StackRule(first_offset=0, slot_size=8),
    integer_return_registers=("x0", "x1", "x2", "x3"),
    float_argument_registers=tuple(f"v{i}" for i in range(8)),
    float_return_registers=("v0", "v1", "v2", "v3"),
    caller_saved=_AAPCS64_CALLER_SAVED | {"x21"},
    callee_saved=_AAPCS64_CALLEE_SAVED - {"x21"},
    stack_pointer="sp",
    frame_pointer="x29",
    link_register="x30",
    stack_alignment=16,
    indirect_result_register="x8",
    variadic=VariadicRule.STACK,
    notes=(
        "Evidence: a Swift function attributed from its Swift symbol or Swift sections.",
        "x20 holds self and x22 the async context, both callee-saved; x21 carries the thrown error back from a call.",
        "Every variadic argument is passed on the stack, floats included.",
    ),
)

# -- Go's two ABIs ----------------------------------------------------------------

# The Go compiler, "Register-based calling convention" (the ABIInternal
# design note in the Go runtime's internal ABI spec, go.dev/ref/internal-abi).
# Go 1.17 and later compile every function written in Go with ABIInternal;
# assembly and the wrappers the toolchain emits for ABI0 compatibility (the
# ``.abi0`` suffix its naming carries) pass everything on the stack. R14
# (amd64) and R28 (arm64) hold the current goroutine pointer ``g`` for the
# whole run: the runtime treats them as invariant, so a call leaves them as
# they came. The frame pointer (RBP, X29) is preserved too; every other
# general register is scratch across a call. The nine integer registers
# carry results as well as arguments.
GO_ABIINTERNAL_AMD64 = CallingConvention(
    name="go-abiinternal-amd64",
    integer_argument_registers=("rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11"),
    stack=StackRule(first_offset=0, slot_size=8),
    integer_return_registers=("rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11"),
    float_argument_registers=tuple(f"xmm{i}" for i in range(15)),
    float_return_registers=("xmm0", "xmm1"),
    caller_saved=frozenset(
        {"rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11", "r12", "r13"}
        | {f"xmm{i}" for i in range(15)}
    ),
    callee_saved=frozenset({"rsp", "rbp", "r14", "r15"}),
    stack_pointer="rsp",
    frame_pointer="rbp",
    link_register=None,
    stack_alignment=8,
    variadic=VariadicRule.AS_NAMED,
    notes=(
        "Evidence: the function's own Go code: the pclntab names it, and neither an .abi0 symbol suffix nor the pclntab's ABI0 marks (the assembly flag, the wrapper funcID, a cgo call shim) say it is the stack-based copy. Never an architecture-level guess.",
        "R14 holds the goroutine pointer g, R15 is runtime-reserved and RBP is the frame pointer; all three survive calls.",
        "The stack-guard prologue compares rsp with g.stackguard0 and calls runtime.morestack_noctxt when the frame does not fit; that branch is the runtime growing the stack, not a defect path.",
    ),
)

GO_ABIINTERNAL_ARM64 = CallingConvention(
    name="go-abiinternal-arm64",
    integer_argument_registers=tuple(f"x{i}" for i in range(16)),
    stack=StackRule(first_offset=0, slot_size=8),
    integer_return_registers=tuple(f"x{i}" for i in range(16)),
    float_argument_registers=tuple(f"v{i}" for i in range(16)),
    float_return_registers=("v0", "v1"),
    caller_saved=frozenset(
        {f"x{i}" for i in range(18)}
        | {f"x{i}" for i in (19, 20, 21, 22, 23, 24, 25, 26, 27, 30)}
        | {f"v{i}" for i in range(32)}
    ),
    callee_saved=frozenset({"sp", "x28", "x29"}),
    stack_pointer="sp",
    frame_pointer="x29",
    link_register="x30",
    stack_alignment=16,
    variadic=VariadicRule.AS_NAMED,
    notes=(
        "Evidence: the function's own Go code: the pclntab names it, and neither an .abi0 symbol suffix nor the pclntab's ABI0 marks (the assembly flag, the wrapper funcID, a cgo call shim) say it is the stack-based copy. Never an architecture-level guess.",
        "X28 holds the goroutine pointer g; X29 is the frame pointer; both survive calls.",
        "The stack-guard prologue compares sp with g.stackguard0 and calls runtime.morestack_noctxt when the frame does not fit.",
    ),
)

# ABI0: everything passes on the stack and results come back there; the
# register lists stay empty so an argument position can never be read from
# a register the ABI does not use.
GO_ABI0_AMD64 = CallingConvention(
    name="go-abi0-amd64",
    integer_argument_registers=(),
    stack=StackRule(first_offset=0, slot_size=8),
    integer_return_registers=("rax",),
    caller_saved=frozenset(
        {"rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11", "r12", "r13"}
        | {f"xmm{i}" for i in range(15)}
    ),
    callee_saved=frozenset({"rsp", "rbp", "r14", "r15"}),
    stack_pointer="rsp",
    frame_pointer="rbp",
    link_register=None,
    stack_alignment=8,
    notes=(
        "Evidence: the .abi0 suffix the Go toolchain gives its stack-based compatibility wrappers, or in a stripped or PE build the pclntab's ABI0 marks for the function (the assembly flag, the wrapper record).",
        "Results sit on the stack, not in registers; the return register is listed so a result value the code reads back stays modelled.",
    ),
)

GO_ABI0_ARM64 = CallingConvention(
    name="go-abi0-arm64",
    integer_argument_registers=(),
    stack=StackRule(first_offset=0, slot_size=8),
    integer_return_registers=("x0",),
    caller_saved=frozenset(
        {f"x{i}" for i in range(18)}
        | {f"x{i}" for i in (19, 20, 21, 22, 23, 24, 25, 26, 27, 29, 30)}
        | {f"v{i}" for i in range(32)}
    ),
    callee_saved=frozenset({"sp", "x28", "x29"}),
    stack_pointer="sp",
    frame_pointer="x29",
    link_register="x30",
    stack_alignment=16,
    notes=(
        "Evidence: the .abi0 suffix the Go toolchain gives its stack-based compatibility wrappers, or in a stripped or PE build the pclntab's ABI0 marks for the function (the assembly flag, the wrapper record).",
    ),
)

CONVENTIONS: tuple[CallingConvention, ...] = (
    SYSV_X86_64,
    WIN64,
    I386_CDECL,
    I386_STDCALL,
    I386_FASTCALL,
    AAPCS32_BASE,
    AAPCS32_HARD,
    AAPCS32_SOFT,
    AAPCS64,
    APPLE_ARM64,
    RISCV_LP64D,
    MIPS_O32,
    MIPS_N64,
    PPC64_ELFV2,
    ARM64EC,
    SWIFT_X86_64,
    SWIFT_ARM64,
    GO_ABIINTERNAL_AMD64,
    GO_ABIINTERNAL_ARM64,
    GO_ABI0_AMD64,
    GO_ABI0_ARM64,
)

BY_NAME: dict[str, CallingConvention] = {record.name: record for record in CONVENTIONS}

# ELF e_flags bits the lookups read (ARM "ELF for the ARM Architecture",
# the MIPS ABI supplements, the RISC-V psABI, the PowerPC ELFv2 spec).
EF_ARM_ABI_FLOAT_HARD = 0x400
EF_ARM_ABI_FLOAT_SOFT = 0x200
EF_MIPS_ABI = 0xF000
EF_MIPS_ABI_O32 = 0x1000
EF_MIPS_ABI2 = 0x20
EF_RISCV_FLOAT_ABI_MASK = 0x6
EF_RISCV_FLOAT_ABI_DOUBLE = 0x4
EF_PPC64_ABI = 0x3
EF_PPC64_ABI_V2 = 0x2


@dataclass(frozen=True)
class AbiEvidence:
    """What the binary itself says about its convention.

    ``elf_flags`` is the raw ELF ``e_flags`` word and ``elf_class`` the
    string "32" or "64"; both are None for PE and Mach-O, whose format and
    triple carry everything the lookup needs.
    """

    elf_flags: int | None = None
    elf_class: str | None = None

    def to_dict(self) -> dict[str, int | str | None]:
        return {"elf_flags": self.elf_flags, "elf_class": self.elf_class}


def extract_evidence(parsed_obj) -> AbiEvidence:
    """Read the convention evidence a parsed binary carries.

    LIEF is imported here, not at module scope, so the table itself stays a
    pure-data module that the abstract interpreter can import without a
    parser dependency. Anything unreadable yields None, and a None evidence
    field simply contributes nothing to the lookup.
    """
    try:
        import lief
    except ImportError:  # pragma: no cover - lief is a hard blint dependency
        return AbiEvidence()
    if not isinstance(parsed_obj, lief.ELF.Binary):
        return AbiEvidence()
    header = parsed_obj.header
    flags = None
    with contextlib.suppress(Exception):
        flags = int(header.processor_flag)
    elf_class = str(getattr(header, "identity_class", "")).upper().replace("ELF", "").replace("CLASS.", "")
    return AbiEvidence(elf_flags=flags, elf_class=elf_class or None)


def _arch_token(arch_target: str) -> str:
    return (arch_target or "").lower().split("-", 1)[0]


def _is_x86_64(arch_target: str) -> bool:
    lowered = (arch_target or "").lower()
    return any(marker in lowered for marker in ("x86_64", "x86-64", "amd64", "x64"))


def _is_i386(arch_target: str) -> bool:
    return _arch_token(arch_target).startswith(("i386", "i486", "i586", "i686"))


def format_family(binary_format: str | None) -> str:
    """The lowercase format name whose conventions a binary follows.

    A COFF object holds the code a PE is linked from, so it answers as one.
    """
    lowered = (binary_format or "").lower()
    return "pe" if lowered == "coff" else lowered


def resolve_convention(
    binary_format: str,
    arch_target: str,
    evidence: AbiEvidence | None = None,
) -> tuple[CallingConvention | None, str | None]:
    """Pick the convention for one binary, or refuse with a reason.

    Returns ``(record, None)`` on success and ``(None, ABI_NOT_MODELLED)``
    when the combination has no record. Format and architecture decide most
    of it; the ELF ``e_flags`` word and the ELF class settle the variants
    (ARM32 float ABI, MIPS o32 against n64, RISC-V float ABI, PowerPC
    ELFv1 against ELFv2).
    """
    lowered_format = format_family(binary_format)
    lowered_target = (arch_target or "").lower()
    arch = _arch_token(arch_target)
    flags = evidence.elf_flags if evidence else None
    elf_class = evidence.elf_class if evidence else None

    # x86-64: the OS (the format) picks Win64 against SysV.
    if _is_x86_64(arch_target):
        if "pe" in lowered_format:
            return WIN64, None
        if "elf" in lowered_format or "macho" in lowered_format:
            return SYSV_X86_64, None
        return None, ABI_NOT_MODELLED

    # ARM64EC, the Windows on ARM hybrid: its own record, never folded into
    # the plain AArch64 branch the substring "arm64" would otherwise reach.
    # The instructions decode as AArch64, the calls do not follow AAPCS64.
    if "arm64ec" in lowered_target:
        if "pe" in lowered_format:
            return ARM64EC, None
        return None, ABI_NOT_MODELLED

    # AArch64: one convention everywhere, with Apple's variadic variant.
    if "aarch64" in lowered_target or "arm64" in lowered_target:
        if "apple" in lowered_target or "macho" in lowered_format:
            return APPLE_ARM64, None
        return AAPCS64, None

    # 32-bit ARM: the float ABI comes from the ELF e_flags float bits; the
    # base standard (no bit set) passes floats in core registers. Apple's
    # "iOS ABI Function Call Guide" (ARMv6 and ARMv7) uses the base
    # standard, floats in core registers; watchOS armv7k is the VFP
    # (hard-float) variant.
    if arch.startswith(("arm", "thumb")):
        if "pe" in lowered_format:
            return None, ABI_NOT_MODELLED
        if "macho" in lowered_format:
            return (AAPCS32_HARD, None) if arch.endswith("v7k") else (AAPCS32_BASE, None)
        if flags is not None and flags & EF_ARM_ABI_FLOAT_HARD:
            return AAPCS32_HARD, None
        if flags is None:
            # No e_flags to read: the integer rules are identical either
            # way, but the record must not guess about floats.
            return AAPCS32_BASE, None
        return AAPCS32_SOFT, None

    # i386: PE images are cdecl unless a decorated import names another
    # convention at a specific call site (convention_for_callee).
    if _is_i386(arch_target):
        return I386_CDECL, None

    # RISC-V: only LP64D (the double-float ABI) is modelled.
    if arch.startswith("riscv64"):
        if flags is not None and (flags & EF_RISCV_FLOAT_ABI_MASK) != EF_RISCV_FLOAT_ABI_DOUBLE:
            return None, ABI_NOT_MODELLED
        if flags is None:
            return None, ABI_NOT_MODELLED
        return RISCV_LP64D, None
    if arch.startswith("riscv"):
        return None, ABI_NOT_MODELLED

    # MIPS: the e_flags ABI field (bits 12-15) names o32, o64 and the two
    # EABIs, and EF_MIPS_ABI2 names n32; a 64-bit ELF with neither is n64.
    if arch.startswith("mips"):
        abi_field = (flags & EF_MIPS_ABI) if flags is not None else 0
        if abi_field == EF_MIPS_ABI_O32:
            return MIPS_O32, None
        if abi_field or (flags is not None and flags & EF_MIPS_ABI2):
            return None, ABI_NOT_MODELLED
        if elf_class == "64" or "64" in arch:
            return MIPS_N64, None
        if elf_class == "32" or flags is not None:
            return MIPS_O32, None
        return None, ABI_NOT_MODELLED

    # PowerPC 64: the e_flags ABI level (bits 0-1) is 2 for ELFv2 and 1 for
    # ELFv1 (big-endian function descriptors), which is not modelled.
    if "ppc64" in arch or "powerpc64" in arch:
        abi_level = (flags & EF_PPC64_ABI) if flags is not None else 0
        if abi_level == EF_PPC64_ABI_V2:
            return PPC64_ELFV2, None
        if abi_level:
            return None, ABI_NOT_MODELLED
        # e_flags 0 leaves the ABI level unspecified; little-endian
        # PowerPC 64 has only ever used ELFv2.
        if arch.endswith("le"):
            return PPC64_ELFV2, None
        return None, ABI_NOT_MODELLED

    return None, ABI_NOT_MODELLED


# i386 PE import decorations (Microsoft "Calling conventions"): _name@N is
# __stdcall and @name@N is __fastcall.
_STDCALL_DECORATION_RE = re.compile(r"^_\S+@\d+$")
_FASTCALL_DECORATION_RE = re.compile(r"^@\S+@\d+$")


def convention_for_callee(
    default: CallingConvention, callee_name: str | None
) -> CallingConvention:
    """Refine an i386 PE call site's convention from its callee's decoration.

    A PE import named ``_ReadFile@20`` or ``@pcrel@8`` states its own
    convention, per function rather than per binary. Every other name keeps
    the caller's default; on PE that default is cdecl, the convention the
    format's own tools fall back to.
    """
    if not callee_name:
        return default
    bare = callee_name.rsplit("::", 1)[-1]
    if default.name == "i386-cdecl" and _FASTCALL_DECORATION_RE.match(bare):
        return I386_FASTCALL
    if default.name in ("i386-cdecl", "i386-stdcall") and _STDCALL_DECORATION_RE.match(bare):
        return I386_STDCALL
    return default


def decorated_argument_bytes(callee_name: str | None) -> int | None:
    """The argument byte count ``N`` a ``_name@N`` or ``@name@N`` decoration states."""
    if not callee_name:
        return None
    bare = callee_name.rsplit("::", 1)[-1]
    if not (_STDCALL_DECORATION_RE.match(bare) or _FASTCALL_DECORATION_RE.match(bare)):
        return None
    return int(bare.rsplit("@", 1)[1])


# The C library's variadic functions and how many named parameters each
# declares before its ``...``, from their prototypes in ISO C (stdio.h) and
# POSIX (fcntl.h, sys/ioctl.h, unistd.h). Library functions are known by
# the names the binary's imports and symbols give them; the count bounds
# which argument positions a variadic call passes by the named rules.
VARIADIC_NAMED_PARAMETERS: dict[str, int] = {
    "printf": 1,
    "fprintf": 2,
    "dprintf": 2,
    "sprintf": 2,
    "snprintf": 3,
    "asprintf": 2,
    "scanf": 1,
    "fscanf": 2,
    "sscanf": 2,
    "wprintf": 1,
    "fwprintf": 2,
    "swprintf": 3,
    "open": 2,
    "openat": 3,
    "fcntl": 2,
    "ioctl": 2,
    "execl": 2,
    "execlp": 2,
    "execle": 2,
    "syslog": 2,
}


def variadic_named_parameters(callee_name: str | None) -> int | None:
    """The named-parameter count of a known variadic C library callee.

    Accepts the spellings call naming produces: a Mach-O leading underscore,
    a PE ``__imp_`` slot name, an ELF ``@`` version or ``@plt`` suffix.
    """
    if not callee_name:
        return None
    bare = callee_name.rsplit("::", 1)[-1].split("@", 1)[0]
    bare = bare.removeprefix("__imp_")
    if bare not in VARIADIC_NAMED_PARAMETERS:
        bare = bare.removeprefix("_")
    return VARIADIC_NAMED_PARAMETERS.get(bare)


def variadic_register_positions(
    convention: CallingConvention, callee_name: str | None
) -> int | None:
    """How many register argument positions carry arguments at a variadic call.

    None when the callee is not a known variadic function or the convention
    passes unnamed arguments by the named rules. Under ``STACK`` (Apple
    arm64) only the named parameters are in registers; under a narrower
    ``variadic_argument_registers`` set (ARM64EC: x0-x3) only that many
    registers carry arguments, whatever else the caller leaves in the rest
    (ARM64EC puts a stack pointer in x4 and a size in x5).
    """
    named = variadic_named_parameters(callee_name)
    if named is None:
        return None
    if convention.variadic == VariadicRule.STACK:
        return named
    if convention.variadic_argument_registers is not None:
        return len(convention.variadic_argument_registers)
    return None


def x86_64_union_caller_saved() -> frozenset[str]:
    """The x86-64 caller-saved superset both OS conventions need.

    Used where a reader holds x86-64 code but not the binary's format (the
    stack-string pass): the union is the conservative set, correct for
    either convention and never claiming a register survives that one of
    the two lets a call change.
    """
    return SYSV_X86_64.caller_saved | WIN64.caller_saved


def mips_callee_saved_tokens() -> frozenset[str]:
    """The MIPS callee-saved registers as nyxstone prints them.

    ``$16``-``$23``, ``$28`` (gp), ``$29`` (sp) and ``$30`` (fp) keep their
    values across a call, under both the o32 and n64 conventions; the
    spelling includes the ABI names because a listing can print either.
    The convention carries both spellings of the fixed-role registers
    (the numbered r28 to r30 and the roles gp, sp, fp), so a numbered
    family becomes its ``$number`` and a role its ``$role``.
    """
    tokens: set[str] = set()
    for record in (MIPS_O32, MIPS_N64):
        for family in record.callee_saved:
            number = family[1:]
            if number.isdigit():
                tokens.add(f"${number}")
            else:
                tokens.add(f"${family}")
    tokens.update({"$gp", "$sp", "$fp", "$s8"})
    return frozenset(tokens)
