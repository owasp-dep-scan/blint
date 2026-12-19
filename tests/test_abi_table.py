"""The calling-convention table, checked field by field against the ABI documents.

Every expected value in this module is written from the document named on
the record in ``blint/lib/abi.py``, never printed from the table itself.
The lookup tests run against real binaries where the repository has them:
the ELF ``e_flags`` word of a committed fixture is the evidence the product
reads, so a fixture that changes toolchains changes this test's evidence,
not its expectations.
"""

from pathlib import Path

import lief
import pytest

from blint.lib.abi import (
    AAPCS32_HARD,
    AAPCS32_SOFT,
    AAPCS64,
    ABI_NOT_MODELLED,
    APPLE_ARM64,
    I386_CDECL,
    I386_FASTCALL,
    I386_STDCALL,
    MIPS_N64,
    MIPS_O32,
    PPC64_ELFV2,
    RISCV_LP64D,
    SYSV_X86_64,
    WIN64,
    VariadicRule,
    convention_for_callee,
    extract_evidence,
    resolve_convention,
)

DATA = Path(__file__).parent / "data"


# ---------------------------------------------------------------------------
# Per-convention field checks, from the documents.
# ---------------------------------------------------------------------------


def test_sysv_x86_64_fields():
    # System V ABI, AMD64 psABI v1.0, section 3.2.3.
    assert SYSV_X86_64.integer_argument_registers == (
        "rdi", "rsi", "rdx", "rcx", "r8", "r9",
    )
    assert SYSV_X86_64.stack.first_offset == 0
    assert SYSV_X86_64.stack.slot_size == 8
    assert not SYSV_X86_64.stack.home_area
    assert SYSV_X86_64.integer_return_registers[:1] == ("rax",)
    assert SYSV_X86_64.stack_alignment == 16
    assert SYSV_X86_64.variadic is VariadicRule.AS_NAMED
    # Section 3.2.1: rcx, rdx, rsi, rdi, r8-r11 volatile; rbx, rbp, r12-r15
    # and rsp are not.
    assert {"rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"} <= SYSV_X86_64.caller_saved
    assert {"rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"} <= SYSV_X86_64.callee_saved


def test_win64_fields():
    # Microsoft x64: rcx, rdx, r8, r9; the fifth argument at rsp+0x20 behind
    # the 32-byte shadow space; xmm6-xmm15 nonvolatile.
    assert WIN64.integer_argument_registers == ("rcx", "rdx", "r8", "r9")
    assert WIN64.stack.first_offset == 0x20
    assert WIN64.stack.home_area_bytes == 32
    assert WIN64.stack.home_area_offset == 0
    assert WIN64.stack.slot_size == 8
    assert WIN64.stack_alignment == 16
    assert WIN64.variadic is VariadicRule.INTEGER_CONVENTION
    assert "xmm6" in WIN64.callee_saved and "xmm5" in WIN64.caller_saved
    # The SysV argument registers rsi/rdi survive a Win64 call.
    assert "rsi" not in WIN64.caller_saved
    assert "rdi" not in WIN64.caller_saved
    assert "rsi" in WIN64.callee_saved


def test_i386_cdecl_stdcall_fastcall_fields():
    # Intel386 psABI section 2.2.2: every argument in a 4-byte stack slot at
    # esp+0 at the call, eax (+edx) returns; Microsoft's "Calling
    # conventions" decorate __stdcall as _name@N with a callee-pop ret N and
    # __fastcall as @name@N with ecx/edx first.
    assert I386_CDECL.integer_argument_registers == ()
    assert I386_CDECL.stack.first_offset == 0
    assert I386_CDECL.stack.slot_size == 4
    assert I386_CDECL.integer_return_registers == ("eax", "edx")
    assert not I386_CDECL.callee_pops_arguments
    assert I386_STDCALL.callee_pops_arguments
    assert I386_STDCALL.stack.first_offset == 0
    assert I386_FASTCALL.integer_argument_registers == ("ecx", "edx")
    assert I386_FASTCALL.stack.first_offset == 0
    assert I386_FASTCALL.callee_pops_arguments
    for record in (I386_CDECL, I386_STDCALL, I386_FASTCALL):
        assert record.caller_saved == {"eax", "ecx", "edx"} | {f"xmm{i}" for i in range(8)}
        assert record.callee_saved == {"ebx", "esi", "edi", "ebp", "esp"}


def test_aapcs32_hard_and_soft_fields():
    # ARM IHI 0042 sections 6.1.2 and 5.5: r0-r3, then the stack at sp+0 in
    # word slots, 8-byte alignment at public interfaces; the hard-float
    # build (AAELF EF_ARM_ABI_FLOAT_HARD) adds s0-s15 for named floats while
    # variadic calls keep the base core-register rules.
    for record in (AAPCS32_HARD, AAPCS32_SOFT):
        assert record.integer_argument_registers == ("r0", "r1", "r2", "r3")
        assert record.stack.first_offset == 0
        assert record.stack.slot_size == 4
        assert record.stack_alignment == 8
        assert record.integer_return_registers == ("r0", "r1")
        assert record.link_register == "lr"
        assert record.stack_pointer == "sp"
        assert record.variadic is VariadicRule.INTEGER_CONVENTION
    assert AAPCS32_HARD.float_argument_registers[:2] == ("s0", "s1")
    assert AAPCS32_HARD.float_argument_registers[-1] == "s15"
    assert AAPCS32_SOFT.float_argument_registers == ()
    # Section 6.1.2.1: s16-s31 (d8-d15, the operand model's q4-q7) are
    # preserved, s0-s15 and d16-d31 (q0-q3, q8-q15) are not; the call
    # writes lr.
    for record in (AAPCS32_HARD, AAPCS32_SOFT):
        assert record.caller_saved == {"r0", "r1", "r2", "r3", "r12", "lr"} | {
            f"q{i}" for i in (0, 1, 2, 3, *range(8, 16))
        }
        assert record.callee_saved == {f"r{i}" for i in range(4, 12)} | {"sp"} | {
            f"q{i}" for i in range(4, 8)
        }


def test_aapcs64_and_apple_arm64_fields():
    # ARM IHI 0055 sections 6.1.2 and 6.4.2: x0-x7, stack at sp+0 in 8-byte
    # slots, 16-byte alignment; Apple's variant puts every variadic argument
    # on the stack and reserves x18.
    for record in (AAPCS64, APPLE_ARM64):
        assert record.integer_argument_registers == tuple(f"x{i}" for i in range(8))
        assert record.stack.first_offset == 0
        assert record.stack.slot_size == 8
        assert record.stack_alignment == 16
        assert record.integer_return_registers[:1] == ("x0",)
        assert record.stack_pointer == "sp"
        assert record.link_register == "x30"
        # x0-x18 and the link register the call writes; only the low halves
        # of v8-v15 survive, so every v register is caller-saved.
        assert record.caller_saved == {f"x{i}" for i in range(19)} | {"x30"} | {
            f"v{i}" for i in range(32)
        }
        assert record.callee_saved == {f"x{i}" for i in range(19, 30)} | {"sp"}
    assert AAPCS64.variadic is VariadicRule.AS_NAMED
    assert APPLE_ARM64.variadic is VariadicRule.STACK


def test_riscv_lp64d_fields():
    # RISC-V psABI: a0-a7 (x10-x17), stack at sp+0 in 8-byte slots, 16-byte
    # alignment at entry, "variadic arguments are passed according to the
    # integer calling convention".
    assert RISCV_LP64D.integer_argument_registers == tuple(f"x{i}" for i in range(10, 18))
    assert RISCV_LP64D.stack.first_offset == 0
    assert RISCV_LP64D.stack.slot_size == 8
    assert RISCV_LP64D.stack_alignment == 16
    assert RISCV_LP64D.integer_return_registers == ("x10", "x11")
    assert RISCV_LP64D.link_register == "x1"
    assert RISCV_LP64D.stack_pointer == "x2"
    assert RISCV_LP64D.variadic is VariadicRule.INTEGER_CONVENTION
    assert RISCV_LP64D.float_argument_registers[:1] == ("f10",)
    assert RISCV_LP64D.float_argument_registers[-1] == ("f17")
    # s0-s11, sp, gp, tp and fs0-fs11 survive; ra, the t and a registers,
    # ft0-ft11 and fa0-fa7 do not.
    assert RISCV_LP64D.callee_saved == (
        {"x2", "x3", "x4", "x8", "x9"}
        | {f"x{i}" for i in range(18, 28)}
        | {"f8", "f9"}
        | {f"f{i}" for i in range(18, 28)}
    )
    assert RISCV_LP64D.caller_saved == (
        {"x1", "x5", "x6", "x7"}
        | {f"x{i}" for i in range(10, 18)}
        | {f"x{i}" for i in range(28, 32)}
        | {f"f{i}" for i in range(8)}
        | {f"f{i}" for i in range(10, 18)}
        | {f"f{i}" for i in range(28, 32)}
    )


def test_mips_o32_and_n64_fields():
    # MIPS o32: $4-$7 with a 16-byte home area at sp+0, so stack arguments
    # begin at sp+16, 4-byte slots, 8-byte alignment. N64 (SGI MIPSpro
    # N32/N64 ABI chapter 2): $4-$11, stack at sp+0 in 8-byte slots, the
    # caller reserves no save area, 16-byte alignment.
    assert MIPS_O32.integer_argument_registers == ("r4", "r5", "r6", "r7")
    assert MIPS_O32.stack.first_offset == 16
    assert MIPS_O32.stack.home_area_bytes == 16
    assert MIPS_O32.stack.home_area_offset == 0
    assert MIPS_O32.stack.slot_size == 4
    assert MIPS_O32.stack_alignment == 8
    assert MIPS_O32.integer_return_registers == ("r2", "r3")
    assert MIPS_O32.float_argument_registers == ("f12", "f14")
    # The link register and the fixed-role registers carry the role
    # spellings the memory-safety operand model prints ($29 is sp, $31
    # is ra); the numbered spellings stand beside them so one table
    # serves the call-argument model too.
    assert MIPS_O32.link_register == "ra"
    assert MIPS_O32.stack_pointer == "sp"
    assert MIPS_N64.integer_argument_registers == tuple(f"r{i}" for i in range(4, 12))
    assert MIPS_N64.stack.first_offset == 0
    assert MIPS_N64.stack.slot_size == 8
    assert not MIPS_N64.stack.home_area
    assert MIPS_N64.stack_alignment == 16
    assert MIPS_N64.float_argument_registers == tuple(f"f{i}" for i in range(12, 20))
    for record in (MIPS_O32, MIPS_N64):
        assert record.variadic is VariadicRule.INTEGER_CONVENTION
    # o32: $f20-$f31 survive; n64: $f24-$f31 survive. $31 is written by the
    # call; hi and lo are caller-saved. $28, $29 and $30 survive under both
    # spellings, numbered (r28 to r30) and by role (gp, sp, fp).
    gprs_saved = {f"r{i}" for i in range(16, 24)} | {"r28", "r29", "r30", "gp", "sp", "fp"}
    gprs_volatile = {f"r{i}" for i in range(1, 16)} | {"r24", "r25", "r31", "ra", "hi", "lo"}
    assert MIPS_O32.callee_saved == gprs_saved | {f"f{i}" for i in range(20, 32)}
    assert MIPS_O32.caller_saved == gprs_volatile | {f"f{i}" for i in range(20)}
    assert MIPS_N64.callee_saved == gprs_saved | {f"f{i}" for i in range(24, 32)}
    assert MIPS_N64.caller_saved == gprs_volatile | {f"f{i}" for i in range(24)}


def test_ppc64_elfv2_fields():
    # Power Architecture 64-Bit ELF V2 ABI, section 2.2: r3-r10, the 32-byte
    # linkage area (LR save at sp+16, TOC save at sp+24), the 64-byte
    # parameter save area at sp+32, arguments past r10 from sp+0x60, quadword
    # stack alignment, unnamed parameters in GPRs or the save area.
    assert PPC64_ELFV2.integer_argument_registers == tuple(f"r{i}" for i in range(3, 11))
    assert PPC64_ELFV2.stack.first_offset == 0x60
    assert PPC64_ELFV2.stack.slot_size == 8
    assert PPC64_ELFV2.stack.home_area_bytes == 64
    assert PPC64_ELFV2.stack.home_area_offset == 0x20
    assert PPC64_ELFV2.stack_alignment == 16
    assert PPC64_ELFV2.integer_return_registers == ("r3", "r4")
    assert PPC64_ELFV2.float_argument_registers[:2] == ("vs1", "vs2")
    assert PPC64_ELFV2.link_register == "lr"
    assert PPC64_ELFV2.stack_pointer == "r1"
    assert PPC64_ELFV2.variadic is VariadicRule.INTEGER_CONVENTION
    # The TOC register is volatile: the caller saves it at sp+24 and reloads
    # it after the call.
    # r0, r2-r12, f0-f13 (vs0-vs13), v0-v19 (vs32-vs51), lr and ctr are
    # volatile; r1, r13-r31, f14-f31 and v20-v31 survive.
    assert PPC64_ELFV2.caller_saved == (
        {"r0", "r2", "lr", "ctr"}
        | {f"r{i}" for i in range(3, 13)}
        | {f"vs{i}" for i in range(14)}
        | {f"vs{i}" for i in range(32, 52)}
    )
    assert PPC64_ELFV2.callee_saved == (
        {"r1"} | {f"r{i}" for i in range(13, 32)} | {f"vs{i}" for i in range(14, 32)}
        | {f"vs{i}" for i in range(52, 64)}
    )


# ---------------------------------------------------------------------------
# The lookup: format, architecture and evidence.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("binary_format", "arch_target", "expected"),
    [
        ("ELF", "x86_64-unknown-linux-gnu", "sysv-x86_64"),
        ("MachO", "x86_64-apple-macos", "sysv-x86_64"),
        ("PE", "x86_64-pc-windows-msvc", "win64"),
        ("MachO", "aarch64-apple-macosx", "apple-arm64"),
        ("ELF", "aarch64-unknown-linux-gnu", "aapcs64"),
        ("PE", "aarch64-pc-windows-msvc", "aapcs64"),
        ("ELF", "i686-unknown-linux-gnu", "i386-cdecl"),
        ("PE", "i686-pc-windows-msvc", "i386-cdecl"),
        # Apple's iOS ABI Function Call Guide: ARMv6/ARMv7 use the base
        # standard (floats in core registers); watchOS armv7k uses VFP.
        ("MachO", "armv7-apple-ios", "aapcs32"),
        ("MachO", "thumbv7k-apple-watchos", "aapcs32-hard"),
        # Little-endian PowerPC 64 has only ever used ELFv2.
        ("ELF", "ppc64le-unknown-linux-gnu", "ppc64-elfv2"),
    ],
)
def test_lookup_by_format_and_architecture(binary_format, arch_target, expected):
    record, reason = resolve_convention(binary_format, arch_target)
    assert record is not None and record.name == expected
    assert reason is None


def test_arm32_float_abi_from_real_e_flags():
    # The committed NDK armeabi-v7a fixture is softfp and carries
    # EF_ARM_ABI_FLOAT_SOFT (0x200) in its e_flags word; the gcc armhf
    # corpus builds carry the hard bit (0x400, EABI5 | FLOAT_HARD); no
    # float bit at all means the base standard, which passes floats in
    # core registers.
    evidence = extract_evidence(lief.parse(str(DATA / "call-forms/arm32-thumb-plt.so")))
    assert evidence.elf_flags is not None and evidence.elf_flags & 0x200
    record, _ = resolve_convention("ELF", "arm-unknown-linux-android", evidence)
    assert record is AAPCS32_SOFT
    hard, _ = resolve_convention(
        "ELF", "arm-unknown-linux-gnu", _evidence(flags=0x05000000 | 0x400)
    )
    assert hard is AAPCS32_HARD
    base, _ = resolve_convention(
        "ELF", "arm-unknown-linux-gnu", _evidence(flags=0x05000000)
    )
    assert base is AAPCS32_SOFT
    # No e_flags evidence at all: the integer rules are identical either way,
    # but the record must not guess about floats.
    none_evidence, _ = resolve_convention("ELF", "arm-unknown-linux-gnu", None)
    assert none_evidence is not None
    assert none_evidence.float_argument_registers == ()


def _evidence(flags: int, elf_class: str = "32"):
    from blint.lib.abi import AbiEvidence

    return AbiEvidence(elf_flags=flags, elf_class=elf_class)


def test_mips_abi_bits_from_real_e_flags():
    # The committed o32 fixture (ELF32) sets EF_MIPS_ABI_O32 and the n64
    # fixture (ELF64) sets no ABI bit, which is what n64 does; n32's
    # EF_MIPS_ABI2 bit is refused rather than read as either.
    o32 = extract_evidence(lief.parse(str(DATA / "call-forms/mips-o32-gp-disp.so")))
    assert o32.elf_flags & 0x1000
    record, _ = resolve_convention("ELF", "mipsel-unknown-linux-gnu", o32)
    assert record is MIPS_O32
    n64 = extract_evidence(lief.parse(str(DATA / "call-forms/mips64el-got.so")))
    assert not n64.elf_flags & 0x1000 and not n64.elf_flags & 0x20
    record, _ = resolve_convention("ELF", "mips64el-unknown-linux-gnu", n64)
    assert record is MIPS_N64
    # An ELF32 with no ABI bit is o32 (the default for MIPS ELF32); an
    # ELF64 with the n32 bit is not modelled.
    record, _ = resolve_convention("ELF", "mipsel-unknown-linux-gnu", _evidence(flags=0))
    assert record is MIPS_O32
    record, reason = resolve_convention(
        "ELF", "mips64el-unknown-linux-gnu", _evidence(flags=0x20, elf_class="64")
    )
    assert record is None and reason == ABI_NOT_MODELLED
    # The ABI field is bits 12-15, not single bits: o64 (0x2000), EABI32
    # (0x3000, which shares the o32 bit) and EABI64 (0x4000) are refused.
    for abi_field, elf_class in ((0x2000, "64"), (0x3000, "32"), (0x4000, "64")):
        record, reason = resolve_convention(
            "ELF", "mips64el-unknown-linux-gnu", _evidence(flags=abi_field, elf_class=elf_class)
        )
        assert record is None and reason == ABI_NOT_MODELLED, hex(abi_field)


def test_riscv_float_abi_from_real_e_flags():
    # The committed RISC-V fixture's e_flags is RVC | FLOAT_ABI_DOUBLE (0x5);
    # the soft-float encoding (0x1) is not modelled.
    evidence = extract_evidence(lief.parse(str(DATA / "call-forms/riscv64-plt.so")))
    assert evidence.elf_flags & 0x6 == 0x4
    record, _ = resolve_convention("ELF", "riscv64-unknown-linux-gnu", evidence)
    assert record is RISCV_LP64D
    record, reason = resolve_convention(
        "ELF", "riscv64-unknown-linux-gnu", _evidence(flags=0x1, elf_class="64")
    )
    assert record is None and reason == ABI_NOT_MODELLED
    # Without e_flags evidence the float ABI is not decidable.
    record, reason = resolve_convention("ELF", "riscv64-unknown-linux-gnu", None)
    assert record is None and reason == ABI_NOT_MODELLED


def test_ppc64_abi_level_from_real_e_flags():
    # The committed ppc64le fixture's e_flags is 0x2, the ELF V2 ABI level;
    # 0x1 is the big-endian ELFv1 function-descriptor ABI, which is not
    # modelled, and so is a big-endian binary with no level stated.
    evidence = extract_evidence(lief.parse(str(DATA / "call-forms/ppc64le-thunks.so")))
    assert evidence.elf_flags == 0x2
    record, _ = resolve_convention("ELF", "ppc64le-unknown-linux-gnu", evidence)
    assert record is PPC64_ELFV2
    record, reason = resolve_convention(
        "ELF", "ppc64-unknown-linux-gnu", _evidence(flags=0x1, elf_class="64")
    )
    assert record is None and reason == ABI_NOT_MODELLED
    record, reason = resolve_convention("ELF", "ppc64-unknown-linux-gnu", None)
    assert record is None and reason == ABI_NOT_MODELLED
    # Level 0 (unspecified) on little-endian is ELFv2; on big-endian it is
    # not decidable.
    record, _ = resolve_convention("ELF", "ppc64le-unknown-linux-gnu", _evidence(flags=0, elf_class="64"))
    assert record is PPC64_ELFV2
    record, reason = resolve_convention("ELF", "ppc64-unknown-linux-gnu", _evidence(flags=0, elf_class="64"))
    assert record is None and reason == ABI_NOT_MODELLED


@pytest.mark.parametrize(
    ("binary_format", "arch_target"),
    [
        ("ELF", "systemz-unknown-linux-gnu"),
        ("ELF", "sparcv9-sun-solaris"),
        ("ELF", "hexagon-unknown-linux"),
        ("MachO", "unknown-unknown"),
        ("PE", "armv7-pc-windows-msvc"),
        ("", "x86_64-unknown-linux-gnu"),
        ("raw", "x86_64-unknown-linux-gnu"),
        # An empty triple names no architecture, whatever the format.
        ("PE", ""),
        ("ELF", ""),
    ],
)
def test_undecidable_combinations_refuse(binary_format, arch_target):
    record, reason = resolve_convention(binary_format, arch_target)
    assert record is None and reason == ABI_NOT_MODELLED


def test_stdcall_and_fastcall_imports_refine_the_call_site():
    # Microsoft decoration: _ReadFileEx@20 is __stdcall, @imp_ordinal@8 is
    # __fastcall, and an undecorated name keeps the binary's cdecl default.
    assert convention_for_callee(I386_CDECL, "KERNEL32.dll::_ReadFileEx@20") is I386_STDCALL
    assert convention_for_callee(I386_CDECL, "fast.dll::@cleanup@8") is I386_FASTCALL
    assert convention_for_callee(I386_CDECL, "msvcrt.dll::memcpy") is I386_CDECL
    assert convention_for_callee(I386_CDECL, None) is I386_CDECL


def test_decorated_argument_bytes():
    from blint.lib.abi import decorated_argument_bytes

    assert decorated_argument_bytes("KERNEL32.dll::_ReadFileEx@20") == 20
    assert decorated_argument_bytes("fast.dll::@cleanup@8") == 8
    assert decorated_argument_bytes("msvcrt.dll::memcpy") is None
    assert decorated_argument_bytes("libc.so.6::memcpy@GLIBC_2.14") is None
    assert decorated_argument_bytes(None) is None


def test_call_metric_volatile_set_is_x86_only():
    # The instruction metric counts x86 register writes at a call; PowerPC
    # and MIPS r8-r15 share spellings with x86-64's and must not leak in.
    from blint.lib.disassembler import _get_abi_volatile_regs

    ppc = lief.parse(str(DATA / "call-forms/ppc64le-thunks.so"))
    assert _get_abi_volatile_regs(ppc, "ppc64le-unknown-linux-gnu") == frozenset()
    i386 = lief.parse(str(DATA / "call-forms/i386-plt.so"))
    assert _get_abi_volatile_regs(i386, "i686-unknown-linux-gnu") == {"eax", "ecx", "edx"}
