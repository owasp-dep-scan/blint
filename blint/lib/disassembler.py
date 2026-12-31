import bisect
import contextlib
import hashlib
import re
import struct
from collections import deque
from collections.abc import Iterable, Iterator
from dataclasses import replace
from functools import cache, lru_cache
from typing import TYPE_CHECKING, NamedTuple

import lief

if TYPE_CHECKING:
    from blint.lib.call_names import ImportName
    from blint.lib.memsafe.isa.model import LayoutPage

from blint.config import (
    APPLE_PROPRIETARY_INSTRUCTION_RANGES,
    APPLE_PROPRIETARY_SREGS,
    IMPLICIT_REGS_ARM64,
    IMPLICIT_REGS_MIPS,
    IMPLICIT_REGS_X64,
    IMPLICIT_REGS_X86,
    MIPS_ARITH_LOGIC_2_OP_IMM,
    MIPS_ARITH_LOGIC_3_OP,
    MIPS_BRANCH_2_OP,
    MIPS_CALL_INST,
    MIPS_LOAD_STORE,
    MIPS_MOVE,
    MIPS_MULT_DIV,
    MIPS_SHIFT_2_OP_IMM,
    MIPS_SHIFT_3_OP,
    SORTED_ALL_REGS_MIPS,
)
from blint.lib.abi import (
    I386_CDECL,
    SYSV_X86_64,
    extract_evidence,
    mips_callee_saved_tokens,
    resolve_convention,
)
from blint.lib.cfg import build_function_cfg, not_modelled_cfg
from blint.lib.control_flow_evidence import analyze_control_flow
from blint.lib.decoded_strings import recover_decoded_strings
from blint.lib.funcdisc.complete import (
    MAX_PROMOTED_FUNCTIONS,
    PROLOGUE_SCAN_MIN_FUNCTIONS,
    executable_ranges,
    find_pe_gap_candidates,
    find_prologue_candidates,
    promotable_call_target,
)
from blint.lib.funcdisc.unwind import MACHO_INSTRUCTION_ATTRIBUTES
from blint.lib.indicators import (
    CRYPTO_INDICATORS,
    GPU_RUNTIME_API_PREFIXES,
    SECURITY_INDICATORS,
    SYSCALL_INDICATORS,
)
from blint.lib.landing_pads import add_landing_pads, read_landing_pads
from blint.lib.record_facts import record_facts
from blint.lib.utils import demangle_symbolic_name
from blint.logger import LOG

FUNCTION_SYMBOLS = (
    "functions",
    "ctor_functions",
    "dtor_functions",
    "exception_functions",
    "unwind_functions",
    "exports",
    "imports",
    "symtab_symbols",
    "dynamic_symbols",
    "exceptions",
)


def _is_macos_system_symbol_name(symbol_name: str) -> bool:
    """Return True for symbol names that clearly belong to macOS system dylibs."""
    if not symbol_name:
        return False
    name = symbol_name.strip()
    lib_part = name.split("::", 1)[0]
    return lib_part.startswith(("/usr/lib/", "/System/Library/"))


# The VM_PROT_EXECUTE bit of a segment's initial protection.
_MACHO_VM_PROT_EXECUTE = 0x4


def _macho_layout(parsed_obj) -> tuple[list[tuple], list[tuple]]:
    """Sorted segment and section ranges of a Mach-O image.

    Segments are ``(start, end, executable, has_sections)`` and sections are
    ``(start, end, has_instructions)``.
    """
    segments, sections = [], []
    with contextlib.suppress(AttributeError, TypeError, ValueError):
        for segment in parsed_obj.segments:
            start = int(segment.virtual_address)
            owned = list(segment.sections)
            executable = bool(int(segment.init_protection) & _MACHO_VM_PROT_EXECUTE)
            segments.append((start, start + int(segment.virtual_size), executable, bool(owned)))
            for section in owned:
                low = int(section.virtual_address)
                code = bool(int(section.flags) & MACHO_INSTRUCTION_ATTRIBUTES)
                sections.append((low, low + int(section.size), code))
    return sorted(segments), sorted(sections)


def _macho_names_no_code(layout: tuple[list[tuple], list[tuple]], address: int) -> bool:
    """True when a Mach-O address cannot be the start of a function.

    That is an address in a segment that lies between its sections, such as
    ``__mh_execute_header`` naming the header, or one in a section without
    instructions in a segment that cannot execute, such as a data symbol.
    Code in an executable segment is kept whatever its section says, because a
    custom section need not be marked as holding instructions. An address no
    segment covers is kept, as nothing is known about it.
    """
    segments, sections = layout
    index = bisect.bisect_right(segments, (address, float("inf"))) - 1
    if index < 0 or address >= segments[index][1]:
        return False
    _start, _end, executable, has_sections = segments[index]
    if not has_sections:
        return not executable
    index = bisect.bisect_right(sections, (address, float("inf"))) - 1
    if index < 0 or address >= sections[index][1]:
        return True
    return not (sections[index][2] or executable)


def _should_skip_symbol_list_for_disassembly(parsed_obj, func_list_key: str) -> bool:
    """Skip symbol buckets that are usually non-local to this binary."""
    if isinstance(parsed_obj, lief.PE.Binary) and func_list_key in ("imports",):
        return True
    return bool(
        isinstance(parsed_obj, lief.MachO.Binary)
        and func_list_key in ("imports", "symtab_symbols", "dynamic_symbols")
    )


OPERAND_DELIMITERS_PATTERN = re.compile(r"[^a-zA-Z0-9_$]+")

ARITH_INST = [
    "add",
    "sub",
    "imul",
    "mul",
    "div",
    "idiv",
    "inc",
    "dec",
    "neg",
    "not",
    "and",
    "or",
    "xor",
    "adc",
    "sbb",
    "xadd",
    "cmpxchg",
]
SHIFT_INST = [
    "shl",
    "shr",
    "sal",
    "sar",
    "rol",
    "ror",
    "rcl",
    "rcr",
    "psll",
    "psrl",
    "psra",
    "vpsll",
    "vpsrl",
    "vpsra",
]
CONDITIONAL_JMP_INST_X86 = [
    "je",
    "jne",
    "jz",
    "jnz",
    "jg",
    "jge",
    "jl",
    "jle",
    "ja",
    "jae",
    "jb",
    "jbe",
    "jp",
    "jnp",
    "jo",
    "jno",
    "js",
    "jns",
    "loop",
    "loopz",
    "loopnz",
    "jcxz",
    "jecxz",
    "jrcxz",
]
X86_CALL_INST = {"call"}
X86_UNCONDITIONAL_JMP_INST = {"jmp", "jmpq", "jmpl"}
X86_RET_INST = {"ret", "retn", "retf", "iret", "iretd", "iretq"}
# Every AArch64 condition code. LLVM prints a conditional branch as `b.eq` or
# `bc.eq`; the joined spellings are the aliases other listings use.
_ARM64_CONDITIONS = (
    "eq",
    "ne",
    "hs",
    "cs",
    "lo",
    "cc",
    "mi",
    "pl",
    "vs",
    "vc",
    "hi",
    "ls",
    "ge",
    "lt",
    "gt",
    "le",
    "al",
    "nv",
)
ARM64_B_COND_INST = [
    "beq",
    "bne",
    "bge",
    "bgt",
    "ble",
    "blt",
    "bhs",
    "bcs",
    "blo",
    "bcc",
    "bvs",
    "bvc",
    "bmi",
    "bpl",
    "bhi",
    "bls",
    *(f"{prefix}.{condition}" for prefix in ("b", "bc") for condition in _ARM64_CONDITIONS),
]
ARM64_CB_TB_INST = ["cbz", "cbnz", "tbz", "tbnz"]
ARM64_CONDITIONAL_JMP_INST = ARM64_B_COND_INST + ARM64_CB_TB_INST
CONDITIONAL_JMP_INST = CONDITIONAL_JMP_INST_X86 + ARM64_CONDITIONAL_JMP_INST

ARM64_GENERAL_REGS_64 = {f"x{i}" for i in range(31)}
ARM64_GENERAL_REGS_32 = {f"w{i}" for i in range(31)}
ARM64_SPECIAL_REGS = {"sp", "xzr", "wzr"}
ARM64_VFP_NEON_REGS = (
    {f"v{i}" for i in range(32)}
    | {f"s{i}" for i in range(32)}
    | {f"d{i}" for i in range(32)}
    | {f"q{i}" for i in range(32)}
)
ARM64_ALL_REGS = (
    ARM64_GENERAL_REGS_64 | ARM64_GENERAL_REGS_32 | ARM64_SPECIAL_REGS | ARM64_VFP_NEON_REGS
)
ARM64_CALL_INST = {"bl", "blr", "blraa", "blrab"}
ARM64_UNCONDITIONAL_JMP_INST = {"b", "br", "braa", "brab"}
ARM64_RET_INST = {"ret", "eret"}
ARM64_PAC_INST = {
    "pacia",
    "pacib",
    "pacda",
    "pacdb",
    "autia",
    "autib",
    "autda",
    "autdb",
    "pacibsp",
    "autibsp",
    "pacia1716",
    "autia1716",
    "xpaci",
    "xpacd",
    "retaa",
    "retab",
    "braa",
    "brab",
    "blraa",
    "blrab",
    "ldra",
    "ldrab",
}
# Mapping of ARM64 HINT immediate values to PAC meanings
# 25=paciasp, 27=pacibsp, 29=autiasp, 31=autibsp
ARM64_PAC_HINTS = {"25", "27", "29", "31"}
MIPS_RET_INST = {"jr"}
MIPS_UNCONDITIONAL_JMP_INST = {"j", "jalr", "jalx", "b"}
# Ceiling on one function's disassembly window. The size comes from the
# binary's own metadata (ELF st_size, unwind tables — attacker-controlled
# header fields), and the window is materialized several times over (text,
# parsed instructions, register lists), so a symbol claiming a multi-GB
# size must not drive a multi-GB read. Real functions are kilobytes; this
# only ever clips crafted sizes.
MAX_DISASSEMBLY_WINDOW = 16 * 1024 * 1024
# The most instructions decoded for one function, which is what the memory
# depends on. The window holds this many four-byte instructions, so only a
# run of shorter ones, such as padding or data, reaches it first.
MAX_FUNCTION_INSTRUCTIONS = MAX_DISASSEMBLY_WINDOW // 4
# How many instructions one nyxstone call decodes, and the longest encoding of
# any instruction set, rounded up.
_DECODE_CHUNK = 4096
_MAX_INSTRUCTION_BYTES = 16
# Address ranges that each decode as one instruction set, used to split the
# disassembly input of a hybrid image: an ARM64EC or ARM64X PE carries
# AArch64 code (its ARM64 and ARM64EC ranges) beside real x86-64 code (its
# AMD64 ranges), named by the CHPE code range map. The disassembler is run
# once per instruction set with a ``range_kind`` filter, so no function is
# ever decoded with the wrong architecture; callers build the list from the
# image's own metadata.
CodeRange = tuple[int, int, str]
# 32-bit ARM mnemonic tables. nyxstone prints branch/call immediates as
# PC-relative signed deltas ("bl #50", "b #-12"); the target is
# addr + 4 + imm in Thumb state and addr + 8 + imm in ARM state (measured
# against the NDK r28c llvm-objdump oracle over the A4a fixtures; see
# docs/DISASSEMBLE.md). The .w suffixed spellings are Thumb wide encodings.
ARM32_CALL_INST = {"bl", "bl.w", "blx", "blx.w"}
# Names at a stub address that carry no evidence of their own: the
# synthesized sub_<addr> and the linkers' local thunk spellings. An import
# name decoded from the stub's own GOT reference replaces them. GNU ld
# spells its PowerPC stubs "0000001e.plt_call.strcpy", with the thunk
# marker mid-name.
_STUB_NAME_TO_REPLACE = ("sub_", "__plt_", ".plt_call.")
_STUB_NAME_MARKER = ".plt_call."
ARM32_UNCONDITIONAL_JMP_INST = {"b", "b.w"}
# RISC-V, PowerPC 64, s390x and MIPS control flow, as nyxstone prints it.
# These sets feed the per-function metrics; call naming has its own operand
# rules in _resolve_direct_calls.
#
# RISC-V: `jal off` and `jalr off(rs)` are the link-register forms (calls);
# `j` and `jr` the zero-register forms. A `jalr`/`jr` whose base register
# the previous `auipc` set is a direct PC-relative transfer, any other is
# indirect. Branch targets print as offsets from the branch itself.
RISCV_CALL_INST = {"jal", "jalr"}
RISCV_UNCONDITIONAL_JMP_INST = {"j", "jr"}
RISCV_RET_INST = {"ret"}
RISCV_CONDITIONAL_JMP_INST = frozenset(
    {
        "beq", "bne", "blt", "bge", "bltu", "bgeu",
        "beqz", "bnez", "blez", "bgez", "bltz", "bgtz",
        "bgt", "ble", "bgtu", "bleu",
    }
)  # fmt: skip
# PowerPC 64: transfers through CTR (`bctr`, `bctrl` and their conditional
# forms) are indirect. Conditional branches print as `bt`/`bf`/`bdnz` with
# an optional `+`/`-` hint and a `.+N` target; conditional returns print as
# `bclr`. Every combination of condition, LR/CTR target, link bit, absolute
# bit and hint is listed so membership needs no parsing.
PPC64_CALL_INST = {"bl", "bla", "bctrl", "blrl"}
PPC64_UNCONDITIONAL_JMP_INST = {"b", "ba", "bctr"}
PPC64_RET_INST = {"blr"}
_PPC64_BRANCH_CONDITIONS = (
    "c", "t", "f", "dnz", "dz", "dnzt", "dnzf", "dzt", "dzf",
    "eq", "ne", "lt", "gt", "le", "ge", "nl", "ng", "so", "ns", "un", "nu",
)  # fmt: skip
PPC64_CONDITIONAL_JMP_INST = frozenset(
    f"b{cond}{target}{link}{absolute}{hint}"
    for cond in _PPC64_BRANCH_CONDITIONS
    for target in ("", "lr", "ctr")
    for link in ("", "l")
    for absolute in ("", "a")
    for hint in ("", "+", "-")
    if not (target and absolute)
)
# s390x: `brasl`/`bras` are direct calls, `basr`/`bas` indirect ones; `br`
# is the return (GCC also returns through `br %r4` after restoring the
# return address there). Conditional forms take a mask suffix: `jne`,
# `jgne`, `ber`, and the compare-and-branch family (`cijlh`, `clgrjh`).
# The raw-mask `bc`/`bcr` spellings are left out: nyxstone prints them only
# for masks with no alias, `bcr 0` being the common no-op.
S390X_CALL_INST = {"brasl", "bras", "basr", "bas"}
S390X_UNCONDITIONAL_JMP_INST = {"j", "jg", "b"}
S390X_RET_INST = {"br"}
_S390X_MASKS = (
    "o", "h", "p", "nle", "l", "m", "nhe", "lh", "ne", "nz",
    "e", "z", "nlh", "he", "nl", "nm", "le", "nh", "np", "no",
)  # fmt: skip
S390X_CONDITIONAL_JMP_INST = frozenset(
    [f"j{mask}" for mask in _S390X_MASKS]
    + [f"jg{mask}" for mask in _S390X_MASKS]
    + [f"b{mask}" for mask in _S390X_MASKS]
    + [f"b{mask}r" for mask in _S390X_MASKS]
    + [
        f"{compare}{form}{mask}"
        for compare in ("c", "cg", "cl", "clg")
        for form in ("rj", "ij", "rb", "ib")
        for mask in ("", *_S390X_MASKS)
    ]
    + ["brc", "brcl", "brct", "brctg", "brcth", "bct", "bctg", "bctr", "bctgr"]
    + ["brxh", "brxle", "brxhg", "brxlg"]
)
# MIPS: config.MIPS_CALL_INST holds the PC-relative calls; the register
# forms are calls too (`jalr $t9` is how PIC code calls every import).
MIPS_REGISTER_CALL_INST = {"jalr", "jalrc", "jalx", "jialc"}
MIPS_CONDITIONAL_JMP_INST = frozenset(
    {
        "beq", "bne", "blez", "bgtz", "bltz", "bgez", "beqz", "bnez",
        "beql", "bnel", "blezl", "bgtzl", "bltzl", "bgezl",
        "bltzal", "bgezal", "bc1t", "bc1f", "bc1tl", "bc1fl",
        "beqc", "bnec", "bltc", "bgec", "bltuc", "bgeuc",
        "beqzc", "bnezc", "blezc", "bgtzc", "bltzc", "bgezc",
    }
)  # fmt: skip
ARM32_COND_SUFFIXES = (
    "eq",
    "ne",
    "cs",
    "hs",
    "cc",
    "lo",
    "mi",
    "pl",
    "vs",
    "vc",
    "hi",
    "ls",
    "ge",
    "lt",
    "gt",
    "le",
)
ARM32_CONDITIONAL_JMP_INST = {f"b{s}" for s in ARM32_COND_SUFFIXES} | {
    f"b{s}.w" for s in ARM32_COND_SUFFIXES
}
# Jump-table dispatch reads its destination from memory: tbb/tbh index a
# PC-relative byte/halfword table, and `ldr pc, [pc, rN, lsl #2]` indexes a
# word table. These are intra-function control flow, never calls.
ARM32_TABLE_DISPATCH_INST = {"tbb", "tbh"}
ARM32_BX_RE = re.compile(r"^bx(" + "|".join(ARM32_COND_SUFFIXES) + r")?$")
ARM32_GPR_TOKEN_RE = re.compile(r"^(r\d\d?|sp|lr|pc|ip|fp|sl)$")
TERMINATING_INST = X86_RET_INST | ARM64_RET_INST | MIPS_RET_INST
UNCONDITIONAL_JMP_INST_ALL = (
    X86_UNCONDITIONAL_JMP_INST | ARM64_UNCONDITIONAL_JMP_INST | MIPS_UNCONDITIONAL_JMP_INST
)
SORTED_ARM64_ALL_REGS = sorted(ARM64_ALL_REGS, key=len, reverse=True)

COMMON_REGS_64 = {
    "rax",
    "rbx",
    "rcx",
    "rdx",
    "rsi",
    "rdi",
    "rbp",
    "rsp",
    "r8",
    "r9",
    "r10",
    "r11",
    "r12",
    "r13",
    "r14",
    "r15",
}
COMMON_REGS_32 = {
    "eax",
    "ebx",
    "ecx",
    "edx",
    "esi",
    "edi",
    "ebp",
    "esp",
    "r8d",
    "r9d",
    "r10d",
    "r11d",
    "r12d",
    "r13d",
    "r14d",
    "r15d",
}
COMMON_REGS_16 = {
    "ax",
    "bx",
    "cx",
    "dx",
    "si",
    "di",
    "bp",
    "sp",
    "r8w",
    "r9w",
    "r10w",
    "r11w",
    "r12w",
    "r13w",
    "r14w",
    "r15w",
}
COMMON_REGS_8l = {
    "al",
    "bl",
    "cl",
    "dl",
    "sil",
    "dil",
    "bpl",
    "spl",
    "r8b",
    "r9b",
    "r10b",
    "r11b",
    "r12b",
    "r13b",
    "r14b",
    "r15b",
}
COMMON_REGS_8h = {"ah", "bh", "ch", "dh"}
READ_WRITE_BOTH_OPS_INST = {"xadd", "cmpxchg", "cmpxchg8b", "cmpxchg16b"}
BIT_MANIPULATION_INST = {
    "bt",
    "bts",
    "bsf",
    "bsr",
    "btr",
    "btc",
    "popcnt",
    "lzcnt",
    "tzcnt",
}
READ_WRITE_ONE_OP_INST = {
    "inc",
    "dec",
    "not",
    "neg",
    "rol",
    "ror",
    "rcl",
    "rcr",
    "shl",
    "shr",
    "sal",
    "sar",
}
WRITE_DST_READ_SRC_INST = {
    "add",
    "adc",
    "sub",
    "sbb",
    "imul",
    "and",
    "or",
    "xor",
    "mov",
    "movzx",
    "movsx",
    "movsxd",
    "lea",
    "cmove",
    "cmovne",
    "cmovz",
    "cmovnz",
    "cmova",
    "cmovnbe",
    "cmovae",
    "cmovnb",
    "cmovb",
    "cmovnae",
    "cmovbe",
    "cmovna",
    "cmovg",
    "cmovnle",
    "cmovge",
    "cmovnl",
    "cmovl",
    "cmovnge",
    "cmovle",
    "cmovng",
    "cmovc",
    "cmovnc",
    "cmovo",
    "cmovno",
    "cmovs",
    "cmovns",
    "cmovp",
    "cmovpe",
    "cmovnp",
    "cmovpo",
}

SEGMENT_REGS = {"cs", "ds", "es", "fs", "gs", "ss"}
FPU_REGS = {f"st({i})" for i in range(8)}
MMX_REGS = {f"mm{i}" for i in range(8)}
XMM_REGS = {f"xmm{i}" for i in range(32)}
YMM_REGS = {f"ymm{i}" for i in range(32)}
ZMM_REGS = {f"zmm{i}" for i in range(32)}
ALL_SIMD_REGS = FPU_REGS | MMX_REGS | XMM_REGS | YMM_REGS | ZMM_REGS
ALL_REGS_X86 = (
    COMMON_REGS_64
    | COMMON_REGS_32
    | COMMON_REGS_16
    | COMMON_REGS_8l
    | COMMON_REGS_8h
    | ALL_SIMD_REGS
    | SEGMENT_REGS
)
SORTED_ALL_REGS_X86 = sorted(ALL_REGS_X86, key=len, reverse=True)
ARCH_REG_SET_ARM64 = frozenset(ARM64_ALL_REGS)
ARCH_REG_SET_MIPS = frozenset(SORTED_ALL_REGS_MIPS)
ARCH_REG_SET_X86 = frozenset(ALL_REGS_X86)

# Call-clobber and return registers come from the ABI table
# (blint.lib.abi), one record per calling convention; only the
# general-purpose names land in these metrics, whose SIMD registers the
# per-instruction analysis already reads from the operands themselves.
_X86_GPR_FAMILIES = frozenset(
    {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"}
    | {f"r{index}" for index in range(8, 16)}
    | {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}
)
X64_RETURN_REGS = frozenset(SYSV_X86_64.integer_return_registers[:1])
X86_RETURN_REGS = frozenset(I386_CDECL.integer_return_registers[:1])

_SREG_TO_CATEGORY_MAP = {
    sreg.lower(): category for category, sregs in APPLE_PROPRIETARY_SREGS.items() for sreg in sregs
}

# A universal superset of padding, trap, and disassembler artifact mnemonics
PADDING_TRAP_MNEMONICS = {
    "nop",
    "int3",
    "ud2",
    "hlt",
    "pause",
    "brk",
    "udf",
    "trap",
    "break",
    "align",
    "invalid",
    "unallocated",
}

try:
    from nyxstone import Nyxstone

    NYXSTONE_AVAILABLE = True
except ImportError:
    LOG.debug(
        "Nyxstone not found. Disassembly features will be unavailable. Install with 'pip install blint[extended]'."
    )
    NYXSTONE_AVAILABLE = False


@cache
def _normalize_arch_target(arch_target: str) -> str:
    return (arch_target or "").lower()


# LLVM decodes an extension's instructions only when the feature is on, and
# nyxstone starts from the generic CPU, so every extension a shipped binary
# uses has to be named. Disassembly of an existing binary never needs to
# withhold an instruction - llvm-objdump enables all AArch64 extensions for
# the same reason - so each list is every extension LLVM decodes for that
# architecture, minus the ones whose encodings collide with another
# extension's. Measured on shipped binaries (macOS 27 arm64e/arm64e.x1,
# Android system and app libraries, the wasm-tools fixtures): without these,
# LSE atomics, AES/SHA/CRC, SVE/SME, MTE, CSSC, CPA and RCPC3 instructions
# failed to decode, and a riscv64 build lost 85% of its functions to
# compressed instructions alone.
AARCH64_DISASSEMBLY_FEATURES = (
    "+v9.5a,+pauth,+pauth-lr,+lse,+rcpc,+rcpc-immo,+rcpc3,+crc,+aes,+sha2,+sha3,+sm4,"
    "+fullfp16,+fp16fml,+dotprod,+bf16,+i8mm,+rdm,+jsconv,+complxnum,+sve,+sve2,"
    "+sve2-bitperm,+sve2-aes,+sve2-sha3,+sve2-sm4,+sve2p1,+sme,+sme2,+sme2p1,+sme-f64f64,"
    "+sme-i16i64,+sme-f16f16,+mte,+mops,+cssc,+cpa,+d128,+the,+lse128,+gcs,+ls64,+hbc,"
    "+rand,+spe,+fp8,+faminmax,+lut,+sve-aes2"
)
# Zcmp/Zcmt reuse the compressed double-precision load/store encodings and
# XTheadVector the V encodings, so they stay off: with D and V on, those
# words mean c.fld/c.fsd and RVV.
RISCV_DISASSEMBLY_FEATURES = (
    "+m,+a,+f,+d,+c,+zicsr,+zifencei,+v,+zba,+zbb,+zbc,+zbs,+zfh,+zfa,+zcb,+zicond,"
    "+zihintpause,+zicbom,+zicboz,+zicbop,+zawrs,+zvbb,+zvbc,+zvkn,+zvksh,+zkn,+zks,"
    "+zvksed,+zvkg"
)

# An ARM triple with no CPU gives LLVM's generic ARM core, which has no NEON,
# VFP or multiprocessing extensions, so NEON loads and stores, VFPv4 and pldw
# decode as data. Whether a given LLVM build fills these in by default
# differs, so they are named here. The ARMv8 Crypto Extension only decodes on
# an armv7 triple with +v8 alongside it, which is what the last three features
# are for: without them every aese, sha1c or vmull.p64 word in ARMv8 AArch32
# code fails, the listing drops the word and the operand-model decode ends
# the function at it.
ARM32_DISASSEMBLY_FEATURES = (
    "+neon,+vfp4,+d32,+fp16,+mp,+virtualization,+trustzone,+hwdiv,+hwdiv-arm,+crc,"
    "+v8,+aes,+sha2"
)
# The ARMv8 features turn some ARMv7 encodings away: ARMv8 AArch32 dropped
# swp/swpb and the generic coprocessor transfers (ldc/stc to coprocessors
# other than 14), so with +v8 LLVM fails those words. A span decode retries
# such a word with this pre-v8 set before skipping it.
ARM32_PRE_V8_FEATURES = "-v8,-aes,-sha2"

# EF_MIPS_ARCH values (the top four bits of e_flags) and the LLVM CPU that
# decodes each. Without a CPU LLVM decodes as MIPS32r1/MIPS64r1, which
# rejects the r2 instructions GCC emits by default (dext, ins, seb, wsbh),
# and the rest of the function then fails with them.
_MIPS_EFLAGS_CPU = {
    0x50000000: "mips32",
    0x60000000: "mips64",
    0x70000000: "mips32r2",
    0x80000000: "mips64r2",
    0x90000000: "mips32r6",
    0xA0000000: "mips64r6",
}

# EF_MIPS_MACH values (the middle byte of e_flags, as GCC and LLVM write
# them) for the Cavium and Marvell Octeon cores: EF_MIPS_MACH_OCTEON
# (0x8b), EF_MIPS_MACH_OCTEON2 (0x8d) and EF_MIPS_MACH_OCTEON3 (0x8e).
# Their hash, cipher and GF multiply units sit behind coprocessor 2, reached
# with dmtc2/dmfc2 selector forms that LLVM only decodes with an Octeon CPU,
# so the machine value decides the CPU instead of the ISA level alone. LLVM
# knows octeon and octeon+ (the saa/saad additions of the later cores), and
# octeon+ is the closer of the two for Octeon II and III.
_MIPS_MACHINE_CPU = {
    0x008B0000: "octeon",
    0x008D0000: "octeon+",
    0x008E0000: "octeon+",
}


def mips_cpu_from_elf(parsed_obj) -> str:
    """The LLVM CPU name for a MIPS ELF file, or "" if unknown.

    The Octeon machine value wins over the ISA level: an Octeon kernel module
    declares MIPS64r2 and still needs the octeon CPU for its COP2 forms.
    """
    header = getattr(parsed_obj, "header", None)
    try:
        eflags = int(getattr(header, "processor_flag", 0) or 0)
    except (TypeError, ValueError):
        return ""
    machine_cpu = _MIPS_MACHINE_CPU.get(eflags & 0x00FF0000)
    if machine_cpu:
        return machine_cpu
    return _MIPS_EFLAGS_CPU.get(eflags & 0xF0000000, "")


# The CPUs blint decodes the two featureless backends at. On s390x, LLVM's
# generic CPU rejects every Message-Security-Assist instruction from
# extension 3 on, which ends the rest of the function; z17 is the newest the
# linked LLVM knows and decodes all of them, including the MSA 12 option
# forms of kimd/klmd. On PowerPC 64 the ISA 2.07/3.0 crypto instructions
# decode without a CPU, but the Power10 prefixed forms (pli, pld, plwz and
# the rest of the 8-byte instructions) need pwr10 in either byte order.
_FEATURELESS_BACKEND_CPUS = {
    "s390x": "z17",
    "ppc64le": "pwr10",
    "powerpc64le": "pwr10",
    "ppc64": "pwr10",
    "powerpc64": "pwr10",
}


def decode_cpu_for_arch(arch_target: str) -> str:
    """The CPU blint decodes this architecture at when the caller names none."""
    return _FEATURELESS_BACKEND_CPUS.get((arch_target or "").lower().split("-", 1)[0], "")


def _default_disassembly_features(arch_target: str) -> str:
    """The extension set blint enables for decoding this architecture."""
    arch = (arch_target or "").lower().split("-", 1)[0]
    if arch in ("aarch64", "arm64", "arm64e", "aarch64_be"):
        return AARCH64_DISASSEMBLY_FEATURES
    if arch.startswith("riscv"):
        return RISCV_DISASSEMBLY_FEATURES
    if arch.startswith(("arm", "thumb")):
        return ARM32_DISASSEMBLY_FEATURES
    return ""


def _merge_features(defaults: str, requested: str) -> str:
    """Caller features win: they are appended, so a '-feat' can turn one off."""
    seen, merged = set(), []
    for feature in [*defaults.split(","), *(requested or "").split(",")]:
        feature = feature.strip()
        if feature and feature not in seen:
            seen.add(feature)
            merged.append(feature)
    return ",".join(merged)


@cache
def _has_supported_nyxstone_target(arch_target: str) -> bool:
    normalized_target = (arch_target or "").strip()
    if not normalized_target:
        return False
    return normalized_target.split("-", 1)[0].lower() not in ("", "unknown")


# Object-format / OS markers that Nyxstone's LLVM backend rejects because it
# only initializes the ELF streamer. Instruction decoding itself is identical
# across object formats, so we remap these triples onto an ELF-compatible OS
# while preserving the architecture (and any endianness/sub-arch suffix).
_NON_ELF_TRIPLE_MARKERS = (
    "apple",
    "macos",
    "macosx",
    "darwin",
    "ios",
    "tvos",
    "watchos",
    "bridgeos",
    "driverkit",
    "windows",
    "msvc",
    "macho",
    "coff",
    "win32",
    "uefi",
)


@cache
def _to_nyxstone_triple(arch_target: str) -> str:
    """Return an ELF-compatible target triple that Nyxstone can initialize.

    Nyxstone only supports the ELF object format, so MachO (``*-apple-*``) and
    PE/COFF (``*-windows-msvc``) triples fail to initialize even though the
    underlying instruction set is fully supported. For those, we substitute an
    ELF triple that keeps the architecture component intact. ELF triples (and
    bare architectures) are returned unchanged.
    """
    normalized = (arch_target or "").strip()
    if not normalized:
        return normalized
    lowered = normalized.lower()
    if not any(marker in lowered for marker in _NON_ELF_TRIPLE_MARKERS):
        return normalized
    arch = normalized.split("-", 1)[0]
    return f"{arch}-unknown-linux-gnu"


# RISC-V mnemonics whose first operand is read, not written: stores,
# branches and the jumps that link nothing.
_RISCV_NO_DESTINATION = frozenset(
    {"sb", "sh", "sw", "sd", "fsh", "fsw", "fsd", "c.sw", "c.sd", "j", "jr", "ret"}
    # A call's printed operand is its target register; what the call
    # clobbers is cleared once the call has been read.
    | {"jal", "jalr"}
    | set(RISCV_CONDITIONAL_JMP_INST)
)
# MIPS registers a call preserves, from the ABI table ($s0-$s7, $gp, $sp,
# $fp), in both spellings a listing prints.
_MIPS_CALLEE_SAVED = mips_callee_saved_tokens()
_MIPS_NO_DESTINATION = frozenset(
    {"sb", "sh", "sw", "sd", "swl", "swr", "sdl", "sdr", "swc1", "sdc1", "sc", "scd"}
    | {"j", "jr", "jal", "jalr", "bal", "b", "nop", "sync", "syscall", "break", "teq", "tne"}
    | set(MIPS_CONDITIONAL_JMP_INST)
)


def _mips_track(mnemonic: str, operand_text: str, values: dict[str, int], mask: int) -> None:
    """Keep the MIPS registers whose value is a known address up to date.

    `lui` loads a sign-extended high half, `addiu`/`daddiu` and
    `addu`/`daddu` add known values, `move` copies; every other write
    forgets the destination.
    """
    parts = [part.strip() for part in operand_text.split(",")]
    if not parts or mnemonic in _MIPS_NO_DESTINATION:
        return
    dst = parts[0]
    result = None
    if mnemonic == "lui" and len(parts) == 2:
        immediate = _parse_immediate_token(parts[1])
        if immediate is not None:
            result = (immediate & 0xFFFF) << 16
            if result & 0x80000000:
                result -= 1 << 32
    elif mnemonic in ("addiu", "daddiu", "addi", "daddi") and len(parts) == 3:
        immediate = _parse_immediate_token(parts[2])
        if parts[1] in values and immediate is not None:
            result = values[parts[1]] + immediate
    elif mnemonic in ("addu", "daddu", "add", "dadd") and len(parts) == 3:
        if parts[1] in values and parts[2] in values:
            result = values[parts[1]] + values[parts[2]]
    elif mnemonic == "move" and len(parts) == 2:
        result = values.get(parts[1])
    if result is None:
        values.pop(dst, None)
        if dst == "$25":
            values.pop("$t9", None)
    else:
        values[dst] = result & mask


def _branch_family(lower_arch: str) -> str | None:
    """Name the branch-printing family of RISC-V, PowerPC 64 and s390x.

    These targets have their own call, branch and return spellings and
    their own way of printing branch targets; every other target returns
    None and keeps the x86, AArch64, ARM32 or MIPS handling.
    """
    if "riscv" in lower_arch:
        return "riscv"
    if "ppc64" in lower_arch or "powerpc64" in lower_arch:
        return "ppc64"
    if "s390" in lower_arch or "systemz" in lower_arch:
        return "s390x"
    return None


_RISCV_BASE_REGISTER_RE = re.compile(r"\(\s*([a-z0-9]+)\s*\)")


def _branch_family_target(family: str, address: int, operand_text: str) -> int | None:
    """Return the target of a branch whose operand nyxstone printed.

    RISC-V and MIPS print the offset from the branch itself (`bnez a0, -4`),
    PowerPC 64 prints it as `.+N`/`.-N`, and s390x prints the offset from
    the branch as well (`brasl %r14, -426`). An s390x operand in hex is
    read as the absolute target, which is how LLVM printed it before
    release 23. The target is the last operand.
    """
    token = (operand_text or "").rsplit(",", 1)[-1].strip()
    if not token:
        return None
    try:
        if family == "s390x":
            if token.lower().startswith("0x"):
                return int(token, 16)
            return address + int(token, 0)
        if family == "ppc64":
            return address + int(token[1:], 0) if token.startswith(".") else None
        return address + int(token, 0)
    except ValueError:
        return None


def _is_family_indirect_transfer(family: str, mnemonic: str, operand_text: str, previous) -> bool:
    """Say whether a RISC-V, PowerPC 64 or s390x transfer goes through a register.

    RISC-V `jalr`/`jr` is indirect unless the previous instruction is the
    `auipc` that set its base register: that pair is a PC-relative call or
    tail call. PowerPC 64 transfers through CTR are indirect. s390x
    `basr`/`bas` and the RX-form `b` take their target from a register.
    """
    if family == "riscv":
        if mnemonic not in ("jalr", "jr"):
            return False
        operands = (operand_text or "").lower()
        match = _RISCV_BASE_REGISTER_RE.search(operands)
        base = match.group(1) if match else operands.split(",")[-1].strip()
        if previous is not None and previous.mnemonic == "auipc":
            previous_operands = previous.operands_lower
            if previous_operands and previous_operands[0] == base:
                return False
        return True
    if family == "ppc64":
        bare = mnemonic.rstrip("+-")
        return bare.endswith(("ctr", "ctrl"))
    if family == "s390x":
        return mnemonic in ("basr", "bas", "b")
    return False


def _is_arm32_target(arch_target: str) -> bool:
    """True for 32-bit ARM triples (arm*/thumb*, never aarch64/arm64)."""
    arch = (arch_target or "").lower().split("-", 1)[0]
    return arch.startswith(("arm", "thumb")) and not arch.startswith(("aarch64", "arm64"))


def _arm32_mode_triples(arch_target: str) -> tuple[str, str]:
    """The (arm, thumb) triple pair that decodes a 32-bit ARM binary.

    nyxstone initializes ``arm-unknown-linux-android`` (the tuple blint
    constructs for armeabi-v7a) but then fails to decode core instructions in
    it — ``bx lr`` among them — while the ``armv7``/``thumbv7`` spellings of
    the same environment decode correctly (measured against nyxstone 0.1.8 /
    LLVM 18 and the NDK r28c llvm-objdump oracle; see docs/DISASSEMBLE.md).
    The arch token is therefore upgraded to v7 with the rest of the tuple
    kept intact; big-endian ``armeb``/``thumbeb`` stay on today's single
    instance (no fixture exercises them).
    """
    parts = (arch_target or "").split("-", 1)
    rest = f"-{parts[1]}" if len(parts) > 1 else ""
    return f"armv7{rest}", f"thumbv7{rest}"


# ARM ELF mapping symbols ($a code-ARM, $t code-Thumb, $d data; the assembler
# appends .N suffixes per section). They are STT_NOTYPE, so nothing else in
# blint's symbol pipeline looks at them.
_ARM32_MAPPING_SYMBOL_RE = re.compile(r"^\$[atd](\.\d+)?$")
_ARM32_MAPPING_MODES = {"a": "arm", "t": "thumb", "d": "data"}
# Linker and assembler local labels: GNU ld names its RISC-V PLT entries
# ".L0 " and LLVM emits ".Lpcrel_hi0" or ".Lline_table_start0" spellings.
# Like the ARM32 mapping symbols they mark positions, never callees.
_LOCAL_LABEL_PREFIX = ".L"


def _arm32_mapping_symbol_modes(parsed_obj) -> dict[int, list[tuple[int, str]]]:
    """Per-section sorted ``{shndx: [(address, mode)]}`` from ``$a/$t/$d``.

    Mapping labels are section-local: a ``.text`` label says nothing about
    ``.plt`` bytes, so the table is keyed by section index and mode lookup
    uses only the function's own section. Only ELF symtabs carry these
    symbols, so a stripped binary gets an empty table and mode selection
    falls back to the symbol's Thumb bit.
    """
    modes = {}
    with contextlib.suppress(AttributeError, TypeError, ValueError):
        symbols = parsed_obj.symtab_symbols
        if symbols and not isinstance(symbols, lief.lief_errors):
            for symbol in symbols:
                name = symbol.name or ""
                if _ARM32_MAPPING_SYMBOL_RE.match(name):
                    modes.setdefault(int(symbol.shndx), []).append(
                        (int(symbol.value) & ~1, _ARM32_MAPPING_MODES[name[1]])
                    )
    for section_modes in modes.values():
        section_modes.sort()
    return modes


def _arm32_mode_at(modes: list[tuple[int, str]], address: int) -> str | None:
    """The mapping-symbol mode covering ``address``, or None when absent."""
    index = bisect.bisect_right(modes, (address, "zz")) - 1
    if index >= 0:
        return modes[index][1]
    return None


def _arm32_section_for_address(parsed_obj, address: int) -> int | None:
    """The section index containing ``address`` (mapping labels are scoped).

    LIEF exposes no shndx on sections, but its ``sections`` list follows the
    section-header table, so the enumeration index is the section index the
    symbol table's shndx values refer to.
    """
    with contextlib.suppress(AttributeError, TypeError, ValueError):
        for shndx, section in enumerate(parsed_obj.sections):
            start = int(section.virtual_address)
            size = int(section.size)
            if start and size and start <= address < start + size:
                return shndx
    return None


def _arm32_function_mode(
    original_func_addr: int,
    modes: list[tuple[int, str]],
    has_symbol: bool,
    call_modes: dict[int, str] | None = None,
    pointer_modes: dict[int, str] | None = None,
) -> tuple[str | None, str | None]:
    """Per-function ARM32 instruction set state, or ``(None, None)`` when unknown.

    Mapping symbols are the stronger source (the assembler states the mode
    per range, which survives where a symbol's parity cannot be recorded);
    otherwise the ELF convention that ``st_value & 1`` marks a Thumb function
    decides. A stripped binary has neither for its unwinding-table
    discoveries, so two weaker sources follow (docs/DISASSEMBLE.md): a call
    or tail branch into the function from already-decoded code, and a data
    pointer whose bit 0 is the interworking Thumb bit (``.init_array`` /
    ``.fini_array`` entries and other linker-relocated pointer slots). The
    second return value names the source that decided the mode, for
    ``instruction_mode_source`` on the function record.
    """
    addr = original_func_addr & ~1
    mapped = _arm32_mode_at(modes, addr)
    if mapped is not None:
        return mapped, "mapping_symbol"
    if has_symbol:
        return ("thumb" if original_func_addr & 1 else "arm"), "symbol_parity"
    if call_modes and addr in call_modes:
        return call_modes[addr], "call"
    if pointer_modes and addr in pointer_modes:
        return pointer_modes[addr], "data_pointer"
    return None, None


def _arm32_data_pointer_modes(parsed_obj, candidate_starts: set[int]) -> dict[int, str]:
    """Mode evidence from function pointers in data: ``{addr: mode}``.

    The interworking convention sets bit 0 on a Thumb function pointer and
    leaves it clear on an ARM one, so every word the linker treats as a
    function address states its target's mode. Read from the two array
    sections the loader walks (``.init_array``/``.fini_array``) and from
    every ``R_ARM_RELATIVE`` slot (whose stored word is the pre-link
    pointer). Only words naming a known function start contribute; a
    coincidental data value cannot invent evidence for an address that is
    not a function. Packed relocations LIEF cannot decode are simply absent
    from the walk — evidence is missed, never guessed.
    """
    pointer_modes: dict[int, str] = {}
    if not candidate_starts or not isinstance(parsed_obj, lief.ELF.Binary):
        return pointer_modes

    def _record_word(word: int) -> None:
        target = word & ~1
        if word and target in candidate_starts and target not in pointer_modes:
            pointer_modes[target] = "thumb" if word & 1 else "arm"

    for section in parsed_obj.sections:
        try:
            section_type = section.type
        except (AttributeError, TypeError):
            continue
        if section_type not in (
            lief.ELF.Section.TYPE.INIT_ARRAY,
            lief.ELF.Section.TYPE.FINI_ARRAY,
        ):
            continue
        try:
            content = bytes(section.content)
        except (AttributeError, TypeError, ValueError):
            continue
        for offset in range(0, len(content) - 3, 4):
            _record_word(struct.unpack_from("<I", content, offset)[0])
    for relocation in parsed_obj.relocations:
        try:
            if relocation.type != lief.ELF.Relocation.TYPE.ARM_RELATIVE:
                continue
            word = _read_u32_at(parsed_obj, int(relocation.address))
        except (AttributeError, TypeError, ValueError):
            continue
        if word is not None:
            _record_word(word)
    return pointer_modes


def _read_u32_at(parsed_obj, address: int) -> int | None:
    """The 4-byte little-endian word at ``address``, or None."""
    try:
        content = parsed_obj.get_content_from_virtual_address(address, 4)
        if content and not isinstance(content, lief.lief_errors):
            return struct.unpack("<I", bytes(content))[0]
    except (SystemError, Exception):
        pass
    return None


def _is_arm32_return(mnemonic: str, operand_text: str) -> bool:
    """True for the ARM32 return forms: ``bx lr`` (with any condition code),
    ``pop {…, pc}`` and the post-indexed stack-slot form ``ldr pc, [sp], #4``.

    A ``bx`` to any register other than ``lr`` is a tail branch, not a
    return; ``ldr pc, [pc, …]`` forms are table dispatches, handled
    separately.
    """
    if ARM32_BX_RE.match(mnemonic):
        return operand_text.split(",")[0].strip().lower() == "lr"
    if mnemonic in ("pop", "pop.w", "ldm", "ldmia", "ldmfd"):
        return "pc" in (operand_text or "")
    if mnemonic in ("ldr", "ldr.w"):
        compact = (operand_text or "").replace(" ", "")
        return compact.startswith("pc,[sp")
    return False


def _is_arm32_table_dispatch(mnemonic: str, operand_text: str) -> bool:
    """True for intra-function jump-table dispatch: ``tbb``/``tbh`` and the
    word-table form ``ldr pc, [pc, rN, lsl #2]``."""
    if mnemonic in ARM32_TABLE_DISPATCH_INST:
        return True
    if mnemonic in ("ldr", "ldr.w"):
        compact = (operand_text or "").replace(" ", "")
        return compact.startswith("pc,[pc")
    return False


def _arm32_parse_immediate(token: str) -> int | None:
    """Parse one ARM32 immediate token in every IntegerBase style nyxstone
    can print: ``#50`` (Dec), ``#0x32`` (HexPrefix), ``#32h`` (HexSuffix)."""
    token = (token or "").strip().lstrip("#")
    if not token:
        return None
    negative = token.startswith("-")
    if negative:
        token = token[1:]
    lowered = token.lower()
    value = None
    with contextlib.suppress(ValueError):
        if lowered.startswith("0x"):
            value = int(lowered, 16)
        elif lowered.endswith("h"):
            value = int(lowered[:-1], 16)
        elif lowered.isdigit():
            value = int(lowered, 10)
    return -value if (value is not None and negative) else value


def _arm32_pc_base(address: int, mode: str | None, mnemonic: str = "") -> int:
    """The PC value a PC-relative ARM32 operand is relative to.

    Thumb state: ``addr+4``, except ``blx #imm`` whose immediate is relative
    to ``Align(addr+4, 4)`` — the interworking form always targets a 4-byte
    aligned ARM address and the architecture rounds the base (measured:
    ``blx #88`` at 0x13da targets 0x13dc+88 = 0x1434, not 0x13de+88).
    ARM state: ``addr+8``.
    """
    if mode == "arm":
        return address + 8
    base = address + 4
    if mnemonic in ("blx", "blx.w"):
        base &= ~3
    return base


def _arm32_branch_target(instr, operand: str, mode: str | None, mnemonic: str = "") -> int | None:
    """Resolve ``bl``/``blx``/``b #imm`` to the absolute target address."""
    imm = _arm32_parse_immediate(operand)
    if imm is None:
        return None
    return _arm32_pc_base(instr.address, mode, mnemonic) + imm


def _arm32_literal_address(instr, operand: str, mode: str | None) -> int | None:
    """Resolve ``ldr rN, [pc, #imm]`` to the address the literal word lives at.

    Thumb's PC is Align(addr+4, 4); ARM's is addr+8 (instructions are
    4-aligned so no rounding is needed there).
    """
    match = re.match(r"^\[pc\s*,\s*(#[^\]]+)\]$", (operand or "").strip())
    if not match:
        return None
    offset = _arm32_parse_immediate(match.group(1))
    if offset is None:
        return None
    base = _arm32_pc_base(instr.address, mode)
    if mode != "arm":
        base &= ~3
    return base + offset


def _arm32_record_call_evidence(
    truncated_instr_list: list,
    parsed_instrs: list,
    line_modes: list,
    default_mode: str | None,
    call_modes: dict[int, str],
) -> None:
    """Feed ``call_modes`` with target modes stated by already-decoded code.

    ``bl`` never changes instruction set state, so its target shares the
    caller's mode; ``blx #imm`` exists to switch state, so its target takes
    the opposite. Tail ``b`` shares the caller's mode like ``bl`` (a state
    change needs ``bx``/``blx``). The per-line mode comes from the decode
    itself, so evidence recorded here is only as good as the caller's own
    mode decision — mapping symbols and symbol parity recorded theirs
    exactly; an arbiter decision propagates with its uncertainty.
    """
    for index, instr in enumerate(truncated_instr_list):
        parsed = parsed_instrs[index] if index < len(parsed_instrs) else None
        if not parsed:
            continue
        mnemonic = parsed.mnemonic
        is_blx = mnemonic in ("blx", "blx.w")
        if not is_blx and mnemonic not in ARM32_CALL_INST | ARM32_UNCONDITIONAL_JMP_INST:
            continue
        operand = parsed.operands_lower[0] if parsed.operands_lower else ""
        if not operand.startswith("#"):
            # Register forms (``blx rN``) have no static target.
            continue
        mode = line_modes[index] if index < len(line_modes) else default_mode
        if mode is None:
            continue
        target = _arm32_branch_target(instr, operand, mode, mnemonic)
        if target is None:
            continue
        target &= ~1
        if target not in call_modes:
            call_modes[target] = ("arm" if mode == "thumb" else "thumb") if is_blx else mode


class ParsedInstruction(NamedTuple):
    mnemonic: str
    operand_text: str
    operand_text_lower: str
    operands: tuple[str, ...]
    operands_lower: tuple[str, ...]


def _split_instruction_operands(operand_text: str) -> tuple[str, ...]:
    if not operand_text:
        return ()
    operands = []
    current = []
    square_depth = 0
    paren_depth = 0
    angle_depth = 0
    for ch in operand_text:
        if ch == "[":
            square_depth += 1
        elif ch == "]" and square_depth:
            square_depth -= 1
        elif ch == "(":
            paren_depth += 1
        elif ch == ")" and paren_depth:
            paren_depth -= 1
        elif ch == "<":
            angle_depth += 1
        elif ch == ">" and angle_depth:
            angle_depth -= 1
        elif ch == "," and not (square_depth or paren_depth or angle_depth):
            operand = "".join(current).strip().rstrip(",")
            if operand:
                operands.append(operand)
            current = []
            continue
        current.append(ch)
    operand = "".join(current).strip().rstrip(",")
    if operand:
        operands.append(operand)
    return tuple(operands)


@lru_cache(maxsize=32768)
def _parse_instruction_text(instr_assembly: str) -> ParsedInstruction:
    assembly = (instr_assembly or "").strip()
    if not assembly:
        return ParsedInstruction("", "", "", (), ())
    parts = assembly.split(None, 1)
    mnemonic = parts[0].lower().rstrip(":")
    operand_text = parts[1].strip() if len(parts) > 1 else ""
    operands = _split_instruction_operands(operand_text)
    return ParsedInstruction(
        mnemonic,
        operand_text,
        operand_text.lower(),
        operands,
        tuple(op.lower() for op in operands),
    )


def _extract_bracket_contents(operand: str) -> tuple[str, int]:
    operand = operand or ""
    start = operand.find("[")
    if start == -1:
        return "", -1
    depth = 0
    inner_start = -1
    for idx, ch in enumerate(operand[start:], start=start):
        if ch == "[":
            depth += 1
            if depth == 1:
                inner_start = idx + 1
        elif ch == "]" and depth:
            depth -= 1
            if depth == 0 and inner_start != -1:
                return operand[inner_start:idx], idx
    return "", -1


def _raw_operand_text(operand: str) -> str:
    return (operand or "").split("<", 1)[0].strip()


def _hex_list(candidate_addrs: list[int]) -> list[str]:
    return [hex(addr) for addr in candidate_addrs]


def _lookup_target_name(candidate_addrs: list[int], addr_to_name_map: dict) -> str:
    for candidate_addr in candidate_addrs:
        target_name = (
            addr_to_name_map.get(candidate_addr) or addr_to_name_map.get(candidate_addr & ~1) or ""
        )
        if target_name:
            return target_name
    return ""


def _find_immediate_token(text: str) -> str:
    token_chars = []
    for ch in text or "":
        if ch.isalnum() or ch in "#+-%":
            token_chars.append(ch)
            continue
        if token_chars:
            token = "".join(token_chars)
            token_chars = []
            if _parse_immediate_token(token) is not None:
                return token
    if token_chars:
        token = "".join(token_chars)
        if _parse_immediate_token(token) is not None:
            return token
    return ""


def _build_reg_target(
    *,
    target_name: str = "",
    target_addrs: list[int] | None = None,
    inferred_addrs: list[int] | None = None,
    raw_operand: str = "",
    chain_hops: int = 0,
) -> dict:
    target_addrs = target_addrs or []
    inferred_addrs = inferred_addrs or []
    return {
        "target_name": target_name,
        "target_address": hex(target_addrs[0]) if target_addrs else "",
        "target_address_candidates": _hex_list(target_addrs),
        "_target_address_candidates_int": list(target_addrs),
        "inferred_address_candidates": _hex_list(inferred_addrs),
        "_inferred_address_candidates_int": list(inferred_addrs),
        "raw_operand": raw_operand,
        "chain_hops": chain_hops,
    }


def _append_call_target(
    direct_call_targets: list[dict],
    *,
    kind: str,
    target_name: str = "",
    target_addr: int | None = None,
    target_addrs: list[int] | None = None,
    raw_operand: str = "",
    site_index: int | None = None,
    operand_address: int | None = None,
):
    target_addrs = target_addrs or []
    # Only the reader of a COFF object asks for it, and takes it out again.
    origin = {} if operand_address is None else {"operand_address": operand_address}
    direct_call_targets.append(
        {
            **origin,
            "target_name": target_name,
            "target_address": hex(target_addr) if target_addr is not None else "",
            "target_address_candidates": _hex_list(target_addrs),
            "raw_operand": raw_operand,
            "kind": kind,
            # The emitting line in the function's assembly. ARM branch operands
            # are pc-relative, so the operand text alone cannot name a site.
            "site_index": site_index,
        }
    )


@cache
def get_arch_reg_set(arch_target: str) -> frozenset[str]:
    """Returns the appropriate set of registers based on the architecture."""
    lower_arch = _normalize_arch_target(arch_target)
    if "aarch64" in lower_arch or "arm64" in lower_arch:
        return ARCH_REG_SET_ARM64
    if "mips" in lower_arch:
        return ARCH_REG_SET_MIPS
    return ARCH_REG_SET_X86


@cache
def _get_implicit_regs_map(arch_target: str) -> dict[str, dict[str, set[str]]]:
    """Selects the appropriate implicit registers map based on architecture."""
    lower_arch = _normalize_arch_target(arch_target)
    if "64" in lower_arch and "aarch64" not in lower_arch:
        return IMPLICIT_REGS_X64
    if "aarch64" in lower_arch or "arm64" in lower_arch:
        return IMPLICIT_REGS_ARM64
    if "mips" in lower_arch:
        return IMPLICIT_REGS_MIPS
    return IMPLICIT_REGS_X86


def _exec_range_end(addr: int, exec_ranges: list) -> int | None:
    """The end of the executable range holding ``addr``, or None."""
    for start, end in exec_ranges:
        if start <= addr < end:
            return end
    return None


def _addr_in_exec_ranges(addr: int, exec_ranges: list) -> bool:
    """Return True when addr falls inside one of the executable ranges."""
    return any(start <= addr < end for start, end in exec_ranges)


def code_range_kind(code_ranges: list[CodeRange] | None, addr: int) -> str | None:
    """The instruction set one address belongs to, or None when none names it.

    ``code_ranges`` is the sorted, non-overlapping ``(start, end, kind)``
    list the caller derived from the image's own metadata (the CHPE code
    range map of an ARM64EC/ARM64X PE). An address no range covers is not
    classified: the caller decides whether that means code it cannot place.
    """
    if not code_ranges:
        return None
    index = bisect.bisect_right(code_ranges, (addr, float("inf"), "")) - 1
    if index >= 0:
        start, end, kind = code_ranges[index]
        if start <= addr < end:
            return kind
    return None


def _find_function_end_index(
    instr_list: list, has_exact_size: bool = False, arch_target: str = ""
) -> int:
    """
    Scans a list of instructions to find the true end of a function.
    If exact size is known, it strips trailing compiler padding/traps.
    If guessed, it uses heuristics to find the first likely boundary.
    """
    if not instr_list:
        return -1
    end = _find_function_end_before_slot(instr_list, has_exact_size, arch_target)
    if end + 1 < len(instr_list) and "mips" in arch_target.lower():
        # A MIPS branch, jump or call runs the next instruction before it
        # transfers: the trailing ``nop`` in its delay slot belongs to the
        # function, not to the padding after it.
        from blint.lib.memsafe.isa.mips_tables import MIPS_SPECS

        spec = MIPS_SPECS.get(instr_list[end].assembly.split(None, 1)[0].lower())
        if spec is not None and spec.has_delay_slot:
            return end + 1
    return end


def _find_function_end_before_slot(
    instr_list: list, has_exact_size: bool, arch_target: str
) -> int:
    """The last instruction of the function, not counting a MIPS delay slot."""
    if has_exact_size:
        for i in range(len(instr_list) - 1, 0, -1):
            mnemonic = instr_list[i].assembly.split(None, 1)[0].lower()
            if mnemonic not in PADDING_TRAP_MNEMONICS:
                return i
        return 0

    is_arm32 = _is_arm32_target(arch_target)

    def _parts(index: int) -> tuple[str, str]:
        pieces = instr_list[index].assembly.split(None, 1)
        return pieces[0].lower(), pieces[1] if len(pieces) > 1 else ""

    def _terminates(index: int) -> bool:
        mnemonic, operand = _parts(index)
        if mnemonic in TERMINATING_INST or mnemonic in UNCONDITIONAL_JMP_INST_ALL:
            return True
        if is_arm32:
            # ARM32 returns (`bx lr`, `pop {…, pc}`, `ldr pc, [sp], #4`) are
            # not in the shared terminating set; without them a size-less
            # window keeps the next function's leading bytes as trailing
            # junk on real libraries.
            return _is_arm32_return(mnemonic, operand)
        return False

    # Fallback heuristic: the size was a blind guess (e.g., 4096 bytes),
    for i, instr in enumerate(instr_list):
        if _terminates(i):
            if i + 1 >= len(instr_list):
                return i
            next_mnemonic = instr_list[i + 1].assembly.split(None, 1)[0].lower()
            if next_mnemonic in PADDING_TRAP_MNEMONICS:
                return i

    return len(instr_list) - 1


def _get_abi_volatile_regs(parsed_obj, arch_target: str) -> frozenset[str]:
    """
    Determines the set of volatile (caller-saved) registers from the ABI
    table, which resolves the binary's convention from its format,
    architecture and ELF evidence. Only the general-purpose names are
    returned: this metric counts integer register writes. A binary whose
    convention is not modelled yields an empty set rather than another
    convention's.
    """
    if isinstance(parsed_obj, lief.PE.Binary):
        binary_format = "PE"
    elif isinstance(parsed_obj, lief.MachO.Binary):
        binary_format = "MachO"
    else:
        binary_format = "ELF"
    convention, _ = resolve_convention(binary_format, arch_target, extract_evidence(parsed_obj))
    if convention is None or convention.stack_pointer not in ("rsp", "esp"):
        # The metric counts x86 register writes; other architectures'
        # register names (PowerPC and MIPS r8-r15) must not be read as x86's.
        return frozenset()
    return frozenset(convention.caller_saved & _X86_GPR_FAMILIES)


def extract_regs_from_operand(
    op: str, sorted_arch_regs: frozenset[str] = ARCH_REG_SET_X86
) -> set[str]:
    if not op:
        return set()
    return {
        token
        for token in OPERAND_DELIMITERS_PATTERN.split(op.lower())
        if token and token in sorted_arch_regs
    }


def _extract_register_usage(
    instr_assembly: str,
    parsed_obj=None,
    arch_target: str = "",
    sorted_arch_regs: frozenset[str] | None = None,
    parsed_instr=None,
) -> tuple[list[str], list[str]]:
    """
    Performs a first-pass analysis to extract approximate register read/write usage
    from the instruction assembly string.
    """
    lower_arch = _normalize_arch_target(arch_target)
    implicit_regs_map = _get_implicit_regs_map(lower_arch)
    regs_read: set[str] = set()
    regs_written: set[str] = set()
    if parsed_instr is None:
        parsed_instr = _parse_instruction_text(instr_assembly)
    if not parsed_instr.mnemonic:
        return sorted(regs_read), sorted(regs_written)
    is_aarch64 = "aarch64" in lower_arch or "arm64" in lower_arch
    is_mips = "mips" in lower_arch
    if not sorted_arch_regs:
        sorted_arch_regs = get_arch_reg_set(lower_arch)
    mnemonic = parsed_instr.mnemonic
    operands = parsed_instr.operands_lower
    num_operands = len(operands)
    has_rep_prefix = False
    if mnemonic.startswith(("rep", "repe", "repne")):
        has_rep_prefix = True
        mnemonic = mnemonic[4:] if len(mnemonic) > 3 and mnemonic[3] == "e" else mnemonic[3:]
    if mnemonic in implicit_regs_map:
        regs_read.update(implicit_regs_map[mnemonic].get("read", set()))
        regs_written.update(implicit_regs_map[mnemonic].get("write", set()))
    if has_rep_prefix:
        is_64bit = "64" in lower_arch
        counter_reg = "rcx" if is_64bit else "ecx"
        regs_read.add(counter_reg)
        regs_written.add(counter_reg)
    if is_aarch64:
        if mnemonic in (
            "add",
            "adds",
            "sub",
            "subs",
            "neg",
            "negs",
            "mul",
            "umull",
            "smull",
            "smulh",
            "umulh",
            "div",
            "udiv",
        ):
            if num_operands >= 2:
                dst_regs = extract_regs_from_operand(operands[0], sorted_arch_regs)
                src1_regs = extract_regs_from_operand(operands[1], sorted_arch_regs)
                regs_written.update(dst_regs)
                regs_read.update(src1_regs)
                if num_operands >= 3:
                    src2_regs = extract_regs_from_operand(operands[2], sorted_arch_regs)
                    regs_read.update(src2_regs)
        elif mnemonic in ("mov", "movz", "movk", "movn", "fmov", "fmov immediate"):
            if num_operands >= 1:
                dst_regs = extract_regs_from_operand(operands[0], sorted_arch_regs)
                regs_written.update(dst_regs)
                if num_operands >= 2 and not operands[1].startswith("#"):
                    src_regs = extract_regs_from_operand(operands[1], sorted_arch_regs)
                    regs_read.update(src_regs)
        elif mnemonic in ("csel", "csinc", "csinv", "cset", "csetm", "cinc", "cinv"):
            if num_operands >= 3:
                dst_regs = extract_regs_from_operand(operands[0], sorted_arch_regs)
                src1_regs = extract_regs_from_operand(operands[1], sorted_arch_regs)
                src2_regs = extract_regs_from_operand(operands[2], sorted_arch_regs)
                regs_written.update(dst_regs)
                regs_read.update(src1_regs)
                regs_read.update(src2_regs)
                if mnemonic in ("cinc", "cinv"):
                    regs_read.update(dst_regs)
        elif mnemonic in ("cmp", "cmn", "tst"):
            if num_operands >= 2:
                src1_regs = extract_regs_from_operand(operands[0], sorted_arch_regs)
                src2_regs = extract_regs_from_operand(operands[1], sorted_arch_regs)
                regs_read.update(src1_regs)
                regs_read.update(src2_regs)
        elif mnemonic.startswith(("ldr", "str")):
            if num_operands >= 2:
                data_reg = extract_regs_from_operand(operands[0], sorted_arch_regs)
                addr_parts = extract_regs_from_operand(operands[1], sorted_arch_regs)
                if "str" in mnemonic:
                    regs_read.update(data_reg)
                    regs_read.update(addr_parts)
                else:  # ldr
                    regs_written.update(data_reg)
                    regs_read.update(addr_parts)
        elif mnemonic.startswith(("ldp", "stp")):
            if num_operands >= 3:
                data_reg1 = extract_regs_from_operand(operands[0], sorted_arch_regs)
                data_reg2 = extract_regs_from_operand(operands[1], sorted_arch_regs)
                mem_operand = ",".join(operands[2:]).strip()
                addr_parts = extract_regs_from_operand(mem_operand, sorted_arch_regs)
                if "!" in mem_operand:
                    base_reg = next(iter(addr_parts), None)
                    if base_reg:
                        regs_written.add(base_reg)
                if mnemonic.startswith("stp"):
                    regs_read.update(data_reg1)
                    regs_read.update(data_reg2)
                    regs_read.update(addr_parts)
                else:
                    regs_written.update(data_reg1)
                    regs_written.update(data_reg2)
                    regs_read.update(addr_parts)
        elif mnemonic.startswith(("cb", "tb")):
            if num_operands >= 1:
                src_regs = extract_regs_from_operand(operands[0], sorted_arch_regs)
                regs_read.update(src_regs)
        elif mnemonic.startswith("b") and mnemonic not in (
            "bl",
            "blr",
            "blraa",
            "blrab",
            "br",
            "braa",
            "brab",
        ):
            pass
        elif mnemonic in ("bl", "blr", "blraa", "blrab", "br", "braa", "brab"):
            if num_operands >= 1 and mnemonic != "bl":
                target_op = operands[0]
                if not target_op.startswith("#") and not target_op.isdigit():
                    target_regs = extract_regs_from_operand(target_op, sorted_arch_regs)
                    regs_read.update(target_regs)
        elif mnemonic in ("ret", "eret"):
            pass
        elif (
            mnemonic in ("and", "orr", "eor", "bic", "tst")
            or mnemonic
            in (
                "lsl",
                "lsr",
                "asr",
                "ror",
                "uxtw",
                "sxtw",
                "sxtx",
                "uxtb",
                "uxth",
                "sxtb",
                "sxth",
            )
        ) and num_operands >= 2:
            dst_regs = extract_regs_from_operand(operands[0], sorted_arch_regs)
            src1_regs = extract_regs_from_operand(operands[1], sorted_arch_regs)
            regs_written.update(dst_regs)
            regs_read.update(src1_regs)
            if num_operands >= 3:
                src2_regs = extract_regs_from_operand(operands[2], sorted_arch_regs)
                regs_read.update(src2_regs)
    elif is_mips:
        if mnemonic in MIPS_ARITH_LOGIC_3_OP or mnemonic in MIPS_SHIFT_3_OP:
            if num_operands >= 3:
                regs_written.update(extract_regs_from_operand(operands[0], sorted_arch_regs))
                regs_read.update(extract_regs_from_operand(operands[1], sorted_arch_regs))
                regs_read.update(extract_regs_from_operand(operands[2], sorted_arch_regs))
        elif mnemonic in MIPS_ARITH_LOGIC_2_OP_IMM or mnemonic in MIPS_SHIFT_2_OP_IMM:
            if num_operands >= 2:
                regs_written.update(extract_regs_from_operand(operands[0], sorted_arch_regs))
                regs_read.update(extract_regs_from_operand(operands[1], sorted_arch_regs))
        elif mnemonic in MIPS_LOAD_STORE:
            if num_operands >= 2:
                data_reg_op = operands[0]
                mem_op = operands[1]
                data_regs = extract_regs_from_operand(data_reg_op, sorted_arch_regs)
                base_addr_regs = extract_regs_from_operand(mem_op, sorted_arch_regs)
                if mnemonic.startswith("s"):
                    regs_read.update(data_regs)
                    regs_read.update(base_addr_regs)
                else:
                    regs_written.update(data_regs)
                    regs_read.update(base_addr_regs)
        elif mnemonic in MIPS_BRANCH_2_OP:
            if num_operands >= 2:
                regs_read.update(extract_regs_from_operand(operands[0], sorted_arch_regs))
                regs_read.update(extract_regs_from_operand(operands[1], sorted_arch_regs))
        elif mnemonic in MIPS_MOVE:
            if num_operands >= 2:
                regs_written.update(extract_regs_from_operand(operands[0], sorted_arch_regs))
                regs_read.update(extract_regs_from_operand(operands[1], sorted_arch_regs))
        elif mnemonic in ("mfhi", "mflo"):
            if num_operands >= 1:
                regs_written.update(extract_regs_from_operand(operands[0], sorted_arch_regs))
        elif mnemonic in MIPS_MULT_DIV:
            if num_operands >= 2:
                regs_read.update(extract_regs_from_operand(operands[0], sorted_arch_regs))
                regs_read.update(extract_regs_from_operand(operands[1], sorted_arch_regs))
        elif mnemonic == "jr":
            if num_operands >= 1:
                regs_read.update(extract_regs_from_operand(operands[0], sorted_arch_regs))
        elif mnemonic in ("jalr", "bal") and num_operands >= 1:
            if num_operands == 2:
                regs_written.update(extract_regs_from_operand(operands[0], sorted_arch_regs))
                regs_read.update(extract_regs_from_operand(operands[1], sorted_arch_regs))
            else:
                regs_read.update(extract_regs_from_operand(operands[0], sorted_arch_regs))
    else:
        if mnemonic in WRITE_DST_READ_SRC_INST or mnemonic.startswith("cmov"):
            if num_operands >= 2:
                dst_regs = extract_regs_from_operand(operands[0], sorted_arch_regs)
                src_regs = extract_regs_from_operand(operands[1], sorted_arch_regs)
                regs_written.update(dst_regs)
                regs_read.update(src_regs)
                if mnemonic not in (
                    "mov",
                    "movzx",
                    "movsx",
                    "movsxd",
                    "lea",
                ) and not mnemonic.startswith("cmov"):
                    regs_read.update(dst_regs)
        elif mnemonic in READ_WRITE_BOTH_OPS_INST:
            if num_operands >= 2:
                op1_regs = extract_regs_from_operand(operands[0], sorted_arch_regs)
                op2_regs = extract_regs_from_operand(operands[1], sorted_arch_regs)
                regs_read.update(op1_regs)
                regs_written.update(op1_regs)
                regs_read.update(op2_regs)
                if mnemonic != "cmpxchg":
                    regs_written.update(op2_regs)
        elif mnemonic in BIT_MANIPULATION_INST:
            if num_operands >= 2:
                dst_regs = extract_regs_from_operand(operands[0], sorted_arch_regs)
                src_regs = extract_regs_from_operand(operands[1], sorted_arch_regs)
                regs_written.update(dst_regs)
                regs_read.update(src_regs)
                if mnemonic not in ("bsf", "bsr", "lzcnt", "tzcnt", "popcnt"):
                    regs_read.update(dst_regs)
        elif mnemonic in READ_WRITE_ONE_OP_INST:
            if num_operands >= 1:
                op_regs = extract_regs_from_operand(operands[0], sorted_arch_regs)
                regs_read.update(op_regs)
                regs_written.update(op_regs)
        elif mnemonic in ("cmp", "test"):
            if num_operands >= 2:
                regs_read.update(extract_regs_from_operand(operands[0], sorted_arch_regs))
                regs_read.update(extract_regs_from_operand(operands[1], sorted_arch_regs))
        elif mnemonic in ("push", "pop"):
            is_64bit = "64" in lower_arch
            stack_reg = "rsp" if is_64bit else "esp"
            regs_read.add(stack_reg)
            regs_written.add(stack_reg)
            if num_operands >= 1:
                op_regs = extract_regs_from_operand(operands[0], sorted_arch_regs)
                if mnemonic == "push":
                    regs_read.update(op_regs)
                else:
                    regs_written.update(op_regs)
        elif mnemonic == "call":
            volatile_regs = _get_abi_volatile_regs(parsed_obj, lower_arch)
            regs_written.update(volatile_regs)
            if num_operands >= 1:
                op = operands[0]
                if not op.startswith("0x") and not op.isdigit():
                    op_regs = extract_regs_from_operand(op, sorted_arch_regs)
                    regs_read.update(op_regs)
        elif mnemonic in TERMINATING_INST:
            is_64bit = "64" in lower_arch or "aarch64" in lower_arch
            if is_64bit:
                regs_read.update(X64_RETURN_REGS)
            else:
                regs_read.update(X86_RETURN_REGS)
            stack_reg = "rsp" if is_64bit else "esp"
            regs_read.add(stack_reg)
            regs_written.add(stack_reg)
        elif mnemonic.startswith("j"):
            if num_operands >= 1:
                op = operands[0]
                if not op.startswith("0x") and not op.isdigit():
                    op_regs = extract_regs_from_operand(op, sorted_arch_regs)
                    regs_read.update(op_regs)
        elif mnemonic == "xchg" and num_operands >= 2:
            op1_regs = extract_regs_from_operand(operands[0], sorted_arch_regs)
            op2_regs = extract_regs_from_operand(operands[1], sorted_arch_regs)
            regs_read.update(op1_regs)
            regs_written.update(op1_regs)
            regs_read.update(op2_regs)
            regs_written.update(op2_regs)
        if mnemonic in ("mul", "imul", "div", "idiv") and num_operands == 1:
            op_regs = extract_regs_from_operand(operands[0], sorted_arch_regs)
            regs_read.update(op_regs)

    return sorted(regs_read), sorted(regs_written)


def _printed_branch_target(
    instr, operand_text: str, family: str | None, is_aarch64: bool, mode: str | None
) -> int | None:
    """The address a direct branch names, read from the printed instruction.

    nyxstone prints every direct branch relative: x86 gives the distance from
    the end of the instruction (``jne -12``), AArch64 from its start (the last
    operand of ``cbz x0, #8``), ARM32 from the pipeline PC, and the other
    families are read by :func:`_branch_family_target`. A register or memory
    operand names no address and returns None.
    """
    if family is not None:
        return _branch_family_target(family, instr.address, operand_text)
    token = operand_text.rsplit(",", 1)[-1].strip()
    if mode is not None:
        return _arm32_branch_target(instr, token, mode) if token.startswith("#") else None
    try:
        if is_aarch64:
            return instr.address + int(token[1:], 0) if token.startswith("#") else None
        return instr.address + len(instr.bytes) + int(token, 0)
    except ValueError:
        return None


def _analyze_instructions(
    instr_list: list,
    func_addr: int,
    next_func_addr_in_sec: int,
    instr_addresses: list,
    parsed_obj=None,
    arch_target: str = "",
    parsed_instrs: list | None = None,
    arm32_context: dict | None = None,
) -> tuple[
    dict,
    list[str],
    bool,
    bool,
    list[str],
    list[str],
    list,
    list[str],
    list[str],
    list[str],
    bool,
]:
    """Analyzes the list of instructions for metrics, loops, and indirect calls."""
    lower_arch = _normalize_arch_target(arch_target)
    is_aarch64 = "aarch64" in lower_arch or "arm64" in lower_arch
    is_mips = "mips" in lower_arch
    is_arm32 = _is_arm32_target(lower_arch)
    branch_family = _branch_family(lower_arch)
    uses_own_branch_sets = bool(branch_family) or is_mips
    if is_aarch64:
        CALL_INST = ARM64_CALL_INST
        UNCONDITIONAL_JMP_INST = ARM64_UNCONDITIONAL_JMP_INST
        RET_INST = ARM64_RET_INST
        CONDITIONAL_JMP_SET = set(ARM64_CONDITIONAL_JMP_INST)
    elif is_mips:
        CALL_INST = set(MIPS_CALL_INST) | MIPS_REGISTER_CALL_INST
        UNCONDITIONAL_JMP_INST = MIPS_UNCONDITIONAL_JMP_INST - MIPS_REGISTER_CALL_INST
        RET_INST = MIPS_RET_INST
        CONDITIONAL_JMP_SET = MIPS_CONDITIONAL_JMP_INST
    elif is_arm32:
        CALL_INST = ARM32_CALL_INST
        UNCONDITIONAL_JMP_INST = ARM32_UNCONDITIONAL_JMP_INST
        # ARM32 returns are operand-shaped (`bx lr`, `pop {…, pc}`), so the
        # mnemonic-set check below consults the helper instead of RET_INST.
        RET_INST = frozenset()
        CONDITIONAL_JMP_SET = ARM32_CONDITIONAL_JMP_INST
    elif branch_family == "riscv":
        CALL_INST = RISCV_CALL_INST
        UNCONDITIONAL_JMP_INST = RISCV_UNCONDITIONAL_JMP_INST
        RET_INST = RISCV_RET_INST
        CONDITIONAL_JMP_SET = RISCV_CONDITIONAL_JMP_INST
    elif branch_family == "ppc64":
        CALL_INST = PPC64_CALL_INST
        UNCONDITIONAL_JMP_INST = PPC64_UNCONDITIONAL_JMP_INST
        RET_INST = PPC64_RET_INST
        CONDITIONAL_JMP_SET = PPC64_CONDITIONAL_JMP_INST
    elif branch_family == "s390x":
        CALL_INST = S390X_CALL_INST
        UNCONDITIONAL_JMP_INST = S390X_UNCONDITIONAL_JMP_INST
        RET_INST = S390X_RET_INST
        CONDITIONAL_JMP_SET = S390X_CONDITIONAL_JMP_INST
    else:
        CALL_INST = X86_CALL_INST
        UNCONDITIONAL_JMP_INST = X86_UNCONDITIONAL_JMP_INST
        RET_INST = X86_RET_INST
        CONDITIONAL_JMP_SET = set(CONDITIONAL_JMP_INST_X86)
    arm32_line_modes = arm32_context.get("modes") if arm32_context else None
    instruction_mnemonics = []
    instruction_metrics = {
        "call_count": 0,
        "conditional_jump_count": 0,
        "xor_count": 0,
        "shift_count": 0,
        "arith_count": 0,
        "ret_count": 0,
        "jump_count": 0,
        "simd_fpu_count": 0,
    }
    has_indirect_call = False
    has_loop = False
    has_pac = False
    all_regs_read: set[str] = set()
    all_regs_written: set[str] = set()
    used_simd_reg_types: set[str] = set()
    simd_register_types = (
        (("NEON/VFP", ARM64_VFP_NEON_REGS),)
        if is_aarch64
        else (
            ("FPU", FPU_REGS),
            ("MMX", MMX_REGS),
            ("SSE/AVX", XMM_REGS),
            ("AVX/AVX2", YMM_REGS),
            ("AVX-512", ZMM_REGS),
        )
    )
    instructions_with_registers = []
    arch_reg_set = get_arch_reg_set(lower_arch)
    instr_address_set = set(instr_addresses)
    proprietary_instr_found = set()
    sreg_interactions = set()
    is_apple_silicon = "aarch64" in lower_arch and isinstance(parsed_obj, lief.MachO.Binary)
    if parsed_instrs is None:
        parsed_instrs = [_parse_instruction_text(instr.assembly) for instr in instr_list]
    target_family = branch_family or ("mips" if is_mips else None)

    def _closes_loop(index: int, instr, operand_text: str) -> bool:
        """True when a direct branch goes back to an instruction of this function."""
        mode = None
        if is_arm32:
            if not arm32_line_modes or len(arm32_line_modes) != len(instr_list):
                mode = (arm32_context or {}).get("default_mode") or "thumb"
            else:
                mode = arm32_line_modes[index]
        target = _printed_branch_target(instr, operand_text, target_family, is_aarch64, mode)
        return (
            target is not None
            and func_addr <= target <= instr.address
            and target < next_func_addr_in_sec
            and target in instr_address_set
        )

    # What a text says about registers, once per distinct text. The lists are
    # shared by every line with that text.
    register_usage: dict[str, tuple[list[str], list[str], frozenset[str]]] = {}
    for line_index, (instr, parsed_instr) in enumerate(zip(instr_list, parsed_instrs)):
        instr_assembly = instr.assembly
        if not parsed_instr.mnemonic:
            continue
        operand_text = parsed_instr.operand_text
        if is_apple_silicon and len(instr.bytes) == 4:
            opcode = int.from_bytes(instr.bytes, "little")
            for name, (start, end) in APPLE_PROPRIETARY_INSTRUCTION_RANGES.items():
                if start <= opcode <= end:
                    proprietary_instr_found.add(name)
                    break
        mnemonic = parsed_instr.mnemonic
        if is_apple_silicon and mnemonic in ("mrs", "msr") and operand_text:
            operands = parsed_instr.operands_lower
            sreg_operand = None
            try:
                if mnemonic == "mrs":
                    sreg_operand = operands[1]
                elif mnemonic == "msr":
                    sreg_operand = operands[0]
            except IndexError:
                pass
            if sreg_operand and sreg_operand in _SREG_TO_CATEGORY_MAP:
                sreg_interactions.add(_SREG_TO_CATEGORY_MAP[sreg_operand])
        instruction_mnemonics.append(mnemonic)
        if mnemonic in ARM64_PAC_INST:
            has_pac = True
        elif mnemonic == "hint" and operand_text:
            operand = operand_text.strip().replace("#", "")
            if operand in ARM64_PAC_HINTS:
                has_pac = True
        if mnemonic in CALL_INST:
            instruction_metrics["call_count"] += 1
        elif is_arm32 and _is_arm32_table_dispatch(mnemonic, operand_text):
            # tbb/tbh and `ldr pc, [pc, rN, lsl #2]` dispatch within the
            # function; they are control flow, never calls.
            instruction_metrics["conditional_jump_count"] += 1
        elif mnemonic in CONDITIONAL_JMP_SET or (
            # s390x `jg` is an unconditional jump and MIPS has no x86 or
            # AArch64 mnemonics, so only the other targets also consult the
            # shared x86 + AArch64 list.
            not uses_own_branch_sets and mnemonic in CONDITIONAL_JMP_INST
        ):
            instruction_metrics["conditional_jump_count"] += 1
            if operand_text and _closes_loop(line_index, instr, operand_text):
                has_loop = True
        elif mnemonic in UNCONDITIONAL_JMP_INST:
            instruction_metrics["jump_count"] += 1
            # MIPS `j` names a region address rather than a distance.
            if (
                operand_text
                and not (is_mips and mnemonic != "b")
                and _closes_loop(line_index, instr, operand_text)
            ):
                has_loop = True
        elif mnemonic == "xor":
            instruction_metrics["xor_count"] += 1
        elif mnemonic in SHIFT_INST:
            instruction_metrics["shift_count"] += 1
        elif mnemonic in ARITH_INST:
            instruction_metrics["arith_count"] += 1
        elif mnemonic in RET_INST or (is_arm32 and _is_arm32_return(mnemonic, operand_text)):
            instruction_metrics["ret_count"] += 1
        # Check for indirect calls and jumps
        if branch_family:
            if _is_family_indirect_transfer(
                branch_family,
                mnemonic,
                operand_text,
                parsed_instrs[line_index - 1] if line_index else None,
            ):
                has_indirect_call = True
        elif mnemonic in (CALL_INST | UNCONDITIONAL_JMP_INST):
            is_indirect = False
            if operand_text:
                operand = parsed_instr.operand_text_lower
                reg_token = _extract_register_token(operand, arch_reg_set)
                if reg_token or "[" in operand and "]" in operand:
                    is_indirect = True
                elif is_arm32 and ARM32_GPR_TOKEN_RE.match(operand.split(",")[0].strip()):
                    # `blx rN` (and `bx rN`): the callee is in a register.
                    is_indirect = True
            if is_indirect:
                has_indirect_call = True
        usage = register_usage.get(instr_assembly)
        if usage is None:
            regs_read, regs_written = _extract_register_usage(
                instr_assembly,
                parsed_obj,
                lower_arch,
                arch_reg_set,
                parsed_instr=parsed_instr,
            )
            all_regs_read.update(regs_read)
            all_regs_written.update(regs_written)
            simd_types = frozenset(
                name
                for name, registers in simd_register_types
                if not registers.isdisjoint(regs_read) or not registers.isdisjoint(regs_written)
            )
            used_simd_reg_types |= simd_types
            usage = register_usage[instr_assembly] = (regs_read, regs_written, simd_types)
        regs_read, regs_written, simd_types = usage
        if simd_types:
            instruction_metrics["simd_fpu_count"] += 1
        if regs_read or regs_written:
            reg_data: dict = {"position": len(instruction_mnemonics) - 1}
            if regs_read:
                reg_data["regs_read"] = regs_read
            if regs_written:
                reg_data["regs_written"] = regs_written
            instructions_with_registers.append(reg_data)
        instruction_metrics["unique_regs_read_count"] = len(all_regs_read)
        instruction_metrics["unique_regs_written_count"] = len(all_regs_written)
    return (
        instruction_metrics,
        instruction_mnemonics,
        has_indirect_call,
        has_loop,
        sorted(all_regs_read),
        sorted(all_regs_written),
        instructions_with_registers,
        sorted(used_simd_reg_types),
        sorted(proprietary_instr_found),
        sorted(sreg_interactions),
        has_pac,
    )


def _elf_plt_stub_names(parsed_obj) -> dict[int, str]:
    """Map each ELF PLT stub entry address to the symbol it transfers to.

    The decoding lives in ``call_names`` so the memory-safety engine reads
    the same names: every stub section (`.plt`, `.plt.sec`, `.plt.got`, the
    MIPS, PowerPC, s390x and RISC-V forms) on every architecture, each
    stub named by decoding its own reference to its GOT slot.
    """
    from blint.lib.call_names import elf_stub_names

    return {
        address: import_name.name
        for address, import_name in elf_stub_names(parsed_obj).items()
    }


def build_addr_to_name_map(metadata: dict, parsed_obj=None) -> dict[int, str]:
    """Builds a lookup map from address (int) to name from metadata functions."""
    addr_to_name_map = {}
    for func_list_key in FUNCTION_SYMBOLS:
        for func_entry in metadata.get(func_list_key, []):
            addr_str = func_entry.get("address", "")
            name = func_entry.get("name", "")
            if _ARM32_MAPPING_SYMBOL_RE.match(name or ""):
                # $a/$t/$d are mode labels; a callee named "$a.3" names
                # nothing. They share symtab buckets with real symbols.
                continue
            if (name or "").startswith(_LOCAL_LABEL_PREFIX):
                # A .L label at a PLT entry must not shadow the import name
                # the stub decoder places there, and at a function start it
                # must not shadow the function's own symbol.
                continue
            if addr_str and name:
                try:
                    addr_int = int(addr_str, 16)
                    addr_to_name_map[addr_int] = name
                except ValueError:
                    continue
            if name:
                value = func_entry.get("value")
                if isinstance(value, int) and value >= 0:
                    addr_to_name_map[value] = name
                elif isinstance(value, str):
                    with contextlib.suppress(ValueError):
                        addr_to_name_map[int(value, 16)] = name
            # IAT absolute addresses for resolving indirect RIP calls
            iat_addr = func_entry.get("iat_address")
            if iat_addr and name:
                addr_to_name_map[iat_addr] = name

    # For ELF binaries, GOT/PLT relocation slots carry imported symbol names.
    if isinstance(parsed_obj, lief.ELF.Binary):
        for reloc_list in (
            getattr(parsed_obj, "pltgot_relocations", []),
            getattr(parsed_obj, "dynamic_relocations", []),
        ):
            for reloc in reloc_list:
                with contextlib.suppress(AttributeError, TypeError, ValueError):
                    if not reloc.has_symbol:
                        continue
                    sym_name = (reloc.symbol.name or "").strip()
                    if not sym_name:
                        continue
                    addr_to_name_map[int(reloc.address)] = sym_name
        # MIPS binds no JUMP_SLOT relocations: one GOT entry per dynamic
        # symbol, ordered by the dynamic tags. A call through such a slot
        # (``ld $t9, disp($gp)`` then ``jalr $t9``) names from the slot.
        with contextlib.suppress(Exception):
            from blint.lib.call_names import mips_got_slots

            for slot_addr, import_name in mips_got_slots(parsed_obj).items():
                addr_to_name_map.setdefault(slot_addr, import_name.name)
        # A call to an import lands on its PLT stub, whose address is not a
        # relocation address; without the stub names such calls name no callee.
        # A synthesized `sub_<addr>` entry (eh_frame and unwind tables hand
        # out those names) or a linker-local thunk name (`__plt_memcpy`)
        # may already sit at the stub address; the import name is the
        # better evidence and replaces it.
        for stub_addr, sym_name in _elf_plt_stub_names(parsed_obj).items():
            existing = addr_to_name_map.get(stub_addr)
            if not existing or str(existing).startswith(
                _STUB_NAME_TO_REPLACE
            ) or _STUB_NAME_MARKER in str(existing):
                addr_to_name_map[stub_addr] = sym_name
    elif isinstance(parsed_obj, lief.MachO.Binary):
        import_map = metadata.get("import_call_addresses")
        if not isinstance(import_map, dict):
            import_map = build_macho_import_address_map(parsed_obj)
        for addr_str, name in import_map.items():
            with contextlib.suppress(ValueError, TypeError):
                address = int(addr_str, 16)
                existing = addr_to_name_map.get(address)
                if not existing or str(existing).startswith("sub_"):
                    addr_to_name_map[address] = name
    elif isinstance(parsed_obj, lief.PE.Binary):
        # The import table's IAT entries arrive through the imports metadata
        # above; delay-load entries live in a second list this flow does not
        # read, and calls also land on the `.text` thunks that jump through
        # the IAT. Both name from the tables, never from a symbol's name.
        for entry in metadata.get("delay_imports") or []:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name") or ""
            iat_addr = entry.get("iat_address")
            if name and iat_addr:
                addr_to_name_map.setdefault(iat_addr, name)
        with contextlib.suppress(Exception):
            from blint.lib.call_names import pe_import_slots, pe_thunk_names

            slots = pe_import_slots(parsed_obj)
            slot_of = {import_name: address for address, import_name in slots.items()}
            for address, import_name in slots.items():
                addr_to_name_map.setdefault(address, _pe_qualified_name(import_name))
            # A thunk takes the name its IAT slot already has, so a call
            # through the thunk and a call through the slot read the same.
            for thunk_addr, import_name in pe_thunk_names(parsed_obj, slots).items():
                slot_name = addr_to_name_map.get(slot_of.get(import_name, -1))
                addr_to_name_map.setdefault(
                    thunk_addr, slot_name or _pe_qualified_name(import_name)
                )
    return addr_to_name_map


def _pe_qualified_name(import_name) -> str:
    """The ``dll::function`` spelling the PE imports metadata uses."""
    if import_name.library:
        return f"{import_name.library}::{import_name.name}"
    return import_name.name


def build_macho_import_address_map(parsed_obj) -> dict:
    """Map MachO __stubs and GOT/binding slot addresses to imported symbol names.

    MachO has no ELF-style PLT/GOT relocations, so imported calls otherwise land
    on anonymous ``sub_*`` stub nodes. Two address families are resolved here:

    * GOT / lazy-symbol-pointer slots, via the dyld binding table. Swift code on
      AArch64 calls imports through authenticated indirect branches that load the
      target from one of these slots (``adrp x16, got; ldr x16, [x16]; blraa``),
      which the register tracker resolves to the slot address.
    * ``__stubs`` entries, via the indirect symbol table indexed by the section's
      ``reserved1`` field, for the ``bl <stub>`` direct-call form.

    Names are demangled so Swift/C++ call sites surface readable APIs. Returns a
    dict mapping hex slot/stub address strings to demangled imported names.
    """
    import_map: dict[str, str] = {}
    # Binding table: slot address -> imported symbol name (covers __got and
    # lazy/non-lazy symbol pointer sections).
    with contextlib.suppress(AttributeError, TypeError):
        for binding in parsed_obj.bindings:
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                symbol = binding.symbol
                if symbol is None:
                    continue
                sym_name = (symbol.name or "").strip()
                if not sym_name:
                    continue
                import_map[hex(int(binding.address))] = demangle_symbolic_name(sym_name)

    # Selector stubs in __objc_stubs carry the selector in their linker
    # symbol name (_objc_msgSend$copy); a direct call to the stub reaches
    # objc_msgSend with that selector, so the call names it.
    with contextlib.suppress(AttributeError, TypeError, ValueError):
        stubs_section = next(
            (section for section in parsed_obj.sections if section.name == "__objc_stubs"),
            None,
        )
        if stubs_section is not None:
            start = int(stubs_section.virtual_address)
            end = start + int(stubs_section.size)
            for symbol in parsed_obj.symbols:
                name = (symbol.name or "").strip()
                value = int(symbol.value)
                plain = name.removeprefix("_")
                if start <= value < end and plain.startswith(
                    ("objc_msgSend$", "objc_msgSend_stret$", "objc_msgSendSuper2$")
                ):
                    import_map.setdefault(hex(value), plain)
    # __stubs sections: stub N maps to indirect_symbols[reserved1 + N].
    indirect_symbols = []
    with contextlib.suppress(AttributeError, TypeError):
        indirect_symbols = list(parsed_obj.dynamic_symbol_command.indirect_symbols)
    if not indirect_symbols:
        return import_map
    for section in parsed_obj.sections:
        with contextlib.suppress(AttributeError, TypeError, ValueError):
            if section.type != lief.MachO.Section.TYPE.SYMBOL_STUBS:
                continue
            entry_size = section.reserved2 or 0
            if entry_size <= 0:
                continue
            base_index = section.reserved1
            stub_count = section.size // entry_size
            for i in range(stub_count):
                idx = base_index + i
                if idx >= len(indirect_symbols):
                    break
                sym_name = (indirect_symbols[idx].name or "").strip()
                if not sym_name:
                    continue
                stub_addr = hex(section.virtual_address + i * entry_size)
                import_map.setdefault(stub_addr, demangle_symbolic_name(sym_name))
    return import_map


def _append_unique_target_addr(target_addrs: list[int], addr_val) -> None:
    if isinstance(addr_val, int) and addr_val >= 0 and addr_val not in target_addrs:
        target_addrs.append(addr_val)


# Branch and address-forming mnemonics whose single immediate operand LLVM
# prints as a byte offset from the instruction's own address.
AARCH64_PC_RELATIVE_MNEMONICS = frozenset({"b", "bl", "adr", "bc"})


def _resolve_operand_target_addresses(
    mnemonic: str,
    operand: str,
    instr,
    is_aarch64: bool,
    is_mips: bool,
    is_windows: bool,
    is_riscv: bool = False,
    is_ppc64: bool = False,
    is_s390x: bool = False,
) -> list[int]:
    """Parse operand forms and return normalized numeric target candidates."""
    operand = (operand or "").strip().rstrip(",")
    target_addrs = []
    try:
        lower_operand = operand.lower()
        if "rip" in lower_operand:
            base_reg, displacement = _parse_x86_memory_operand_base_disp(
                lower_operand, ARCH_REG_SET_X86
            )
            if base_reg == "rip":
                _append_unique_target_addr(
                    target_addrs, instr.address + len(instr.bytes) + displacement
                )
        else:
            whole_operand_is_immediate = _parse_immediate_token(operand) is not None
            immediate_token = (
                operand if whole_operand_is_immediate else _find_immediate_token(operand)
            )
            val = _parse_immediate_token(immediate_token)
            is_hex_token = immediate_token.lower().lstrip("#").startswith(("0x", "+0x", "-0x"))
            if val is not None and is_ppc64 and operand.startswith("."):
                # nyxstone prints PowerPC branch targets as `.-delta` or
                # `.+delta` from the instruction's own address.
                _append_unique_target_addr(target_addrs, instr.address + val)
                return target_addrs
            if val is not None and is_riscv and whole_operand_is_immediate:
                # RISC-V branch and call immediates are deltas from the
                # instruction's own address.
                _append_unique_target_addr(target_addrs, instr.address + val)
                return target_addrs
            if val is not None and is_s390x and not is_hex_token:
                # The SystemZ printer renders PC-relative branch and `larl`
                # operands as the offset from the instruction's own address.
                # A hex operand is an absolute target and takes the hex path
                # below.
                _append_unique_target_addr(target_addrs, instr.address + val)
                return target_addrs
            if val is not None and is_aarch64 and whole_operand_is_immediate:
                # LLVM's AArch64 printer (nyxstone) renders these operands
                # PC-relative in every immediate style: adrp as a delta from
                # the instruction's 4 KiB page, b/bl/adr from its address.
                # That exact target goes first; the guesses below remain as
                # fallbacks for other disassembly text.
                if mnemonic == "adrp":
                    _append_unique_target_addr(target_addrs, (instr.address & ~0xFFF) + val)
                elif mnemonic in AARCH64_PC_RELATIVE_MNEMONICS or mnemonic.startswith("b."):
                    _append_unique_target_addr(target_addrs, instr.address + val)
            if val is not None and is_hex_token:
                _append_unique_target_addr(target_addrs, val)
            elif val is not None:
                if mnemonic == "bal":
                    _append_unique_target_addr(target_addrs, instr.address + 4 + val)
                elif is_aarch64:
                    # Some AArch64 disassembly styles emit branch immediates as
                    # hex-like digits without a 0x prefix (for example #410212).
                    # Try that interpretation first for larger operands, then keep
                    # decimal as fallback.
                    stripped_token = immediate_token.lstrip("#")
                    if stripped_token.isdigit() and len(stripped_token) >= 5:
                        with contextlib.suppress(ValueError):
                            _append_unique_target_addr(target_addrs, int(stripped_token, 16))
                    if whole_operand_is_immediate and immediate_token.startswith(("+", "-")):
                        _append_unique_target_addr(target_addrs, instr.address + val)
                        _append_unique_target_addr(target_addrs, instr.address + 4 + val)
                    elif whole_operand_is_immediate:
                        # Unsigned AArch64 branch immediates are frequently emitted
                        # as PC-relative decimal deltas.
                        _append_unique_target_addr(target_addrs, instr.address + val)
                        _append_unique_target_addr(target_addrs, instr.address + 4 + val)
                    _append_unique_target_addr(target_addrs, val)
                elif (
                    whole_operand_is_immediate
                    and not is_mips
                    and (
                        mnemonic.startswith("call")
                        # nyxstone prints an x86 `jmp imm` as the same
                        # end-relative delta as `call`, on every format.
                        or mnemonic in X86_UNCONDITIONAL_JMP_INST
                        or (is_windows and mnemonic.startswith("j"))
                    )
                ):
                    _append_unique_target_addr(
                        target_addrs, instr.address + len(instr.bytes) + val
                    )
                    # Keep absolute fallback for call-like operands where disassembly style
                    # can vary between relative and absolute textual forms.
                    if mnemonic.startswith("call"):
                        _append_unique_target_addr(target_addrs, val)
                else:
                    _append_unique_target_addr(target_addrs, val)
    except (ValueError, IndexError, AttributeError):
        return []
    return target_addrs


@lru_cache(maxsize=65536)
def _extract_symbol_from_operand_cached(operand: str, arch_reg_set: frozenset[str]) -> str:
    """Symbol extraction fallback for cases where numeric resolution fails."""
    operand = (operand or "").strip()
    if not operand:
        return ""

    def _normalize_symbol(symbol_text: str) -> str:
        symbol_text = symbol_text.strip()
        if not symbol_text:
            return ""
        at_idx = symbol_text.find("@")
        if at_idx != -1:
            symbol_text = symbol_text[:at_idx]
        plus_idx = symbol_text.find("+")
        if plus_idx != -1:
            symbol_text = symbol_text[:plus_idx]
        symbol_text = symbol_text.strip()
        if not symbol_text:
            return ""
        lowered = symbol_text.lower().lstrip("%")
        return "" if lowered in arch_reg_set else symbol_text

    lt_idx = operand.find("<")
    if lt_idx != -1:
        gt_idx = operand.find(">", lt_idx + 1)
        if gt_idx != -1:
            inside = _normalize_symbol(operand[lt_idx + 1 : gt_idx])
            if inside:
                return inside

    if "[" in operand:
        return ""
    cleaned = _normalize_symbol(operand)
    if (
        cleaned
        and not cleaned.startswith(("0x", "#"))
        and not _is_pure_immediate(cleaned)
        and not _is_operand_text(cleaned)
    ):
        return cleaned
    return ""


_IMMEDIATE_RE = re.compile(r"^[.]?[+-]?(0x[0-9a-fA-F]+|\d+)$")


def _is_pure_immediate(text: str) -> bool:
    """True for a bare number: a displacement is not a symbol name.

    Branch operands the resolver could not place (``call -149``, the
    PowerPC ``.-268``) used to reach this fallback and their number
    travelled as the call's callee name, landing in callgraph nodes and
    reviews as a symbol that exists nowhere in the binary.
    """
    return bool(_IMMEDIATE_RE.match(text.strip()))


def _is_operand_text(text: str) -> bool:
    """True for text that still reads as a disassembly operand.

    An unresolvable multi-operand text (``%r14, 0xac8``) is not a symbol;
    letting it through named calls with the operand string itself.
    """
    return "," in text or "(" in text or "%" in text


def _extract_symbol_from_operand(operand: str, arch_reg_set: frozenset[str] | set[str]) -> str:
    return _extract_symbol_from_operand_cached(operand or "", frozenset(arch_reg_set))


@lru_cache(maxsize=65536)
def _parse_immediate_token(token: str) -> int | None:
    token = (token or "").strip().lstrip("#")
    if not token:
        return None
    with contextlib.suppress(ValueError):
        if token.lower().startswith(("-0x", "+0x", "0x")):
            return int(token, 16)
        if token.startswith(("+", "-")) or token.isdigit():
            return int(token, 10)
    return None


def _parse_x86_memory_operand_base_disp(
    operand: str, arch_reg_set: frozenset[str] | set[str]
) -> tuple[str, int]:
    """Parse simple x86 memory operands like [rax + 72] or [r12 + 0x48]."""
    operand = (operand or "").strip().lower()
    inner, _ = _extract_bracket_contents(operand)
    if not inner:
        return "", 0
    compact = "".join(inner.split())
    if not compact:
        return "", 0
    split_idx = -1
    for idx, ch in enumerate(compact[1:], start=1):
        if ch in "+-":
            split_idx = idx
            break
    if split_idx == -1:
        base_reg = compact.lstrip("%")
        if "*" not in base_reg and (base_reg == "rip" or base_reg in arch_reg_set):
            return base_reg, 0
        return "", 0
    base_reg = compact[:split_idx].lstrip("%")
    if "*" in base_reg or (base_reg != "rip" and base_reg not in arch_reg_set):
        return "", 0
    displacement = _parse_immediate_token(compact[split_idx:])
    if displacement is None:
        return "", 0
    return base_reg, displacement


def _parse_arm64_memory_operand_base_disp(
    operand: str, arch_reg_set: frozenset[str] | set[str]
) -> tuple[str, int, bool]:
    """Parse ARM64 memory operands like [x8, #0x18], [x8], or [x8], #0x20."""
    operand = (operand or "").strip().lower()
    inner, end_idx = _extract_bracket_contents(operand)
    if end_idx == -1:
        return "", 0, False

    inner_parts = [part.strip() for part in inner.split(",") if part.strip()]
    if not inner_parts:
        return "", 0, True

    base_reg = inner_parts[0].lstrip("%")
    if base_reg not in arch_reg_set:
        return "", 0, True

    displacement = 0
    if len(inner_parts) >= 2:
        imm = _parse_immediate_token(inner_parts[1])
        if imm is not None:
            displacement = imm

    # Post-index form: ldr x0, [x1], #0x20
    tail = operand[end_idx + 1 :].strip().lstrip(",").strip()
    if tail:
        imm = _parse_immediate_token(tail)
        if imm is not None:
            displacement += imm

    return base_reg, displacement, True


def _extract_reg_target_candidate_addrs(reg_target: dict) -> list[int]:
    out = []
    for inferred_candidate in reg_target.get("_inferred_address_candidates_int", []):
        _append_unique_target_addr(out, inferred_candidate)
    for candidate in reg_target.get("_target_address_candidates_int", []):
        _append_unique_target_addr(out, candidate)
    if out:
        return out
    for inferred_candidate in reg_target.get("inferred_address_candidates", []):
        with contextlib.suppress(ValueError, TypeError):
            _append_unique_target_addr(out, int(inferred_candidate, 16))
    for candidate in reg_target.get("target_address_candidates", []):
        with contextlib.suppress(ValueError, TypeError):
            _append_unique_target_addr(out, int(candidate, 16))
    if not out and (target_addr_str := reg_target.get("target_address")):
        with contextlib.suppress(ValueError, TypeError):
            _append_unique_target_addr(out, int(target_addr_str, 16))
    return out


def _adjust_candidate_addrs(candidate_addrs: list[int], displacement: int) -> list[int]:
    out = []
    for addr in candidate_addrs:
        _append_unique_target_addr(out, addr + displacement)
    return out


def _get_chain_hops(reg_target: dict) -> int:
    with contextlib.suppress(TypeError, ValueError):
        return int(reg_target.get("chain_hops", 0))
    return 0


def _extract_register_token(operand: str, arch_reg_set: frozenset[str] | set[str]) -> str:
    return _extract_register_token_cached(operand or "", frozenset(arch_reg_set))


@lru_cache(maxsize=65536)
def _extract_register_token_cached(operand: str, arch_reg_set: frozenset[str]) -> str:
    cleaned = operand.strip().lower().rstrip(",")
    if not cleaned or "[" in cleaned or "]" in cleaned:
        return ""
    comma_idx = cleaned.find(",")
    if comma_idx != -1:
        cleaned = cleaned[:comma_idx].strip()
    cleaned = cleaned.lstrip("*#")
    if " " in cleaned:
        cleaned = cleaned.rsplit(None, 1)[-1]
    token = cleaned.lstrip("%")
    return token if token in arch_reg_set else ""


def _arm64_memory_operand_uses_index_register(
    operand: str, arch_reg_set: frozenset[str] | set[str]
) -> bool:
    """Return True when ARM64 memory operand address depends on an index register."""
    operand = (operand or "").strip().lower()
    inner, end_idx = _extract_bracket_contents(operand)
    if end_idx == -1:
        return False
    inner_parts = [part.strip() for part in inner.split(",") if part.strip()]
    if len(inner_parts) < 2:
        return False
    if _parse_immediate_token(inner_parts[1]) is not None:
        return False
    return inner_parts[1].lstrip("%") in arch_reg_set


def _filter_windows_arm64_indirect_candidates(
    candidate_addrs: list[int], is_windows: bool, is_aarch64: bool
) -> list[int]:
    if not (is_windows and is_aarch64):
        return candidate_addrs
    # Keep only canonical low virtual addresses for Windows ARM64 indirect hints.
    return [addr for addr in candidate_addrs if 0 <= addr <= 0x0000FFFFFFFFFFFF]


# AArch64 loads that write two registers.
AARCH64_PAIR_LOADS = frozenset({"ldp", "ldnp", "ldpsw", "ldxp", "ldaxp", "ldiapp"})
# Mnemonics whose first register operand is only read. Stores name their
# source first; compares, tests and branches write no general register.
_AARCH64_FIRST_OPERAND_READ_PREFIXES = ("st", "cmp", "cmn", "tst", "cb", "tb", "b", "prfm", "ret")
_X86_FIRST_OPERAND_READ = frozenset(
    {"cmp", "test", "push", "bt", "call", "jmp", "ret", "out", "outs", "verr", "verw"}
)


def _writes_first_operand(mnemonic: str, is_aarch64: bool) -> bool:
    if is_aarch64:
        return not mnemonic.startswith(_AARCH64_FIRST_OPERAND_READ_PREFIXES) or mnemonic in {
            "bic",
            "bics",
            "bfi",
            "bfm",
            "bfxil",
            "bsl",
            "bit",
            "bif",
        }
    return mnemonic not in _X86_FIRST_OPERAND_READ and not mnemonic.startswith(("j", "cmp"))


def _is_constant_operand(layout, instr, operand: str, is_aarch64: bool) -> bool:
    """Whether an x86 operand of a COFF object states a number that is no address.

    ``layout`` is the ``CoffImage`` of the object, None for a linked file. In
    an object, only a relocation makes an address out of a stated number.
    """
    return (
        layout is not None
        and not is_aarch64
        and "rip" not in operand.lower()
        and not layout.states_address(instr.address, instr.address + len(instr.bytes))
    )


def _update_register_target(
    instr,
    reg_targets: dict,
    arch_reg_set: frozenset[str] | set[str],
    is_aarch64: bool,
    is_mips: bool,
    is_windows: bool,
    chain_hop_limit: int = 2,
    parsed_instr=None,
    layout=None,
):
    """Track register assignments used later for indirect call hints."""
    if parsed_instr is None:
        parsed_instr = _parse_instruction_text(instr.assembly)
    if not parsed_instr.operand_text:
        return
    mnemonic = parsed_instr.mnemonic
    operands = parsed_instr.operands
    if not operands:
        return
    dst_reg = _extract_register_token(operands[0], arch_reg_set)
    if not dst_reg:
        return
    if not _writes_first_operand(mnemonic, is_aarch64):
        return
    if is_aarch64 and mnemonic in AARCH64_PAIR_LOADS and len(operands) >= 2:
        # Both destinations are written by a pair load; the tracker models
        # neither (the loaded values are memory, not addresses it knows).
        reg_targets.pop(dst_reg, None)
        if second := _extract_register_token(operands[1], arch_reg_set):
            reg_targets.pop(second, None)
        return

    if is_aarch64 and mnemonic.startswith(("ldr", "ldur")) and len(operands) >= 2:
        src = ",".join(part.strip() for part in operands[1:])
        src_base_reg, src_displacement, has_mem_operand = _parse_arm64_memory_operand_base_disp(
            src, arch_reg_set
        )
        if has_mem_operand:
            if _arm64_memory_operand_uses_index_register(src, arch_reg_set):
                reg_targets.pop(dst_reg, None)
                return
            if src_base_reg and src_base_reg in reg_targets:
                base_target = reg_targets[src_base_reg]
                next_hops = _get_chain_hops(base_target) + 1
                if next_hops > chain_hop_limit:
                    reg_targets.pop(dst_reg, None)
                    return
                adjusted_addrs = _adjust_candidate_addrs(
                    _extract_reg_target_candidate_addrs(base_target), src_displacement
                )
                adjusted_addrs = _filter_windows_arm64_indirect_candidates(
                    adjusted_addrs, is_windows, is_aarch64
                )
                if adjusted_addrs:
                    reg_targets[dst_reg] = _build_reg_target(
                        target_addrs=adjusted_addrs,
                        raw_operand=_raw_operand_text(src),
                        chain_hops=next_hops,
                    )
                    return
            # A pointer loaded from memory the tracker cannot place (a vtable
            # slot off a heap object). No address is known, but the load is
            # the evidence a later blr through this register should report
            # as unresolved rather than drop.
            reg_targets[dst_reg] = _build_reg_target(raw_operand=_raw_operand_text(src))
            return

    if is_mips and mnemonic == "move" and len(operands) == 2:
        # `move $25, $2` carries the GOT slot target a load resolved, which
        # is how an imported call reaches its `jalr $25`.
        src_reg = _extract_register_token(operands[1], arch_reg_set)
        if src_reg and src_reg in reg_targets:
            base_target = reg_targets[src_reg]
            next_hops = _get_chain_hops(base_target) + 1
            if next_hops > chain_hop_limit:
                reg_targets.pop(dst_reg, None)
                return
            reg_targets[dst_reg] = _build_reg_target(
                target_name=base_target.get("target_name", ""),
                target_addrs=_extract_reg_target_candidate_addrs(base_target),
                raw_operand=base_target.get("raw_operand", ""),
                chain_hops=next_hops,
            )
            return
        reg_targets.pop(dst_reg, None)
        return
    if mnemonic in {"mov", "movq", "movabs", "lea", "adr", "adrp"} and len(operands) >= 2:
        src = operands[1]
        src_base_reg, src_displacement = _parse_x86_memory_operand_base_disp(src, arch_reg_set)
        if is_windows and src_base_reg and src_base_reg != "rip" and src_base_reg in reg_targets:
            base_target = reg_targets[src_base_reg]
            next_hops = _get_chain_hops(base_target) + 1
            if next_hops > chain_hop_limit:
                reg_targets.pop(dst_reg, None)
                return
            adjusted_addrs = _adjust_candidate_addrs(
                _extract_reg_target_candidate_addrs(base_target), src_displacement
            )
            if adjusted_addrs:
                reg_targets[dst_reg] = _build_reg_target(
                    inferred_addrs=adjusted_addrs,
                    chain_hops=next_hops,
                )
                return
            reg_targets.pop(dst_reg, None)
            return

        if is_windows and src_base_reg and src_base_reg != "rip":
            # Avoid treating `[reg + imm]` immediates as absolute constants when
            # chain state is unavailable.
            reg_targets.pop(dst_reg, None)
            return

        addrs = _resolve_operand_target_addresses(
            mnemonic, src, instr, is_aarch64, is_mips, is_windows
        )
        addrs = _filter_windows_arm64_indirect_candidates(addrs, is_windows, is_aarch64)
        name = _extract_symbol_from_operand(src, arch_reg_set)
        raw = _raw_operand_text(src)
        is_constant = _is_constant_operand(layout, instr, src, is_aarch64)
        if is_constant:
            addrs, name = [], ""
        if addrs or name or is_constant:
            reg_targets[dst_reg] = _build_reg_target(
                target_name=name,
                target_addrs=addrs,
                raw_operand=raw,
            )
            if layout is not None:
                reg_targets[dst_reg]["operand_address"] = instr.address
            return
        reg_targets.pop(dst_reg, None)
        return
    if mnemonic in {"add", "sub"} and len(operands) >= 3:
        src_reg = _extract_register_token(operands[1], arch_reg_set)
        imm = _parse_immediate_token(operands[2])
        if src_reg and imm is not None and src_reg in reg_targets:
            base = reg_targets[src_reg]
            base_candidates = []
            for candidate in base.get("target_address_candidates", []):
                with contextlib.suppress(ValueError):
                    base_candidates.append(int(candidate, 16))
            if not base_candidates and base.get("target_address"):
                with contextlib.suppress(ValueError):
                    base_candidates.append(int(base["target_address"], 16))
            if base_candidates:
                adjusted = [
                    val + imm if mnemonic == "add" else val - imm for val in base_candidates
                ]
                adjusted = _filter_windows_arm64_indirect_candidates(
                    adjusted, is_windows, is_aarch64
                )
                if not adjusted:
                    reg_targets.pop(dst_reg, None)
                    return
                reg_targets[dst_reg] = _build_reg_target(
                    target_name=base.get("target_name", ""),
                    target_addrs=adjusted,
                    raw_operand=base.get("raw_operand", ""),
                    chain_hops=_get_chain_hops(base),
                )
                return
        reg_targets.pop(dst_reg, None)
        return
    # Any other instruction that writes its first register operand (csel,
    # orr, ldur, pop, xor, ...) leaves a value the tracker does not model;
    # keeping the old target would resolve a later indirect call through a
    # register that no longer holds it.
    reg_targets.pop(dst_reg, None)


def _arm32_extract_literals(
    truncated_instr_list: list,
    parsed_instrs: list,
    line_modes: list[str | None],
    default_mode: str | None,
    parsed_obj,
    base_delta: int,
) -> dict[str, int]:
    """Read the PC-relative literal words a function's ``ldr rN, [pc, #imm]``
    instructions point at, as ``{hex(address): signed_value}``.

    The values are the offset halves of position-independent address
    materialisation (`ldr rN, [pc, #x]` + `add rN, pc`), so the register
    tracker in the call resolver can complete them. Reads go through LIEF
    with the same rebased lookup the function bytes used.
    """
    literals: dict[str, int] = {}
    for index, (instr, parsed) in enumerate(zip(truncated_instr_list, parsed_instrs)):
        mnemonic = parsed.mnemonic
        if mnemonic not in ("ldr", "ldr.w") or len(parsed.operands_lower) < 2:
            continue
        mode = (
            line_modes[index]
            if line_modes and len(line_modes) == len(truncated_instr_list)
            else default_mode
        )
        literal_addr = _arm32_literal_address(instr, parsed.operands_lower[1], mode)
        if literal_addr is None or hex(literal_addr) in literals:
            continue
        with contextlib.suppress(Exception):
            content = parsed_obj.get_content_from_virtual_address(literal_addr + base_delta, 4)
            if content is None or isinstance(content, lief.lief_errors):
                content = parsed_obj.get_content_from_virtual_address(literal_addr, 4)
            if content is None or isinstance(content, lief.lief_errors):
                continue
            raw = bytes(content)
            if len(raw) < 4:
                continue
            value = struct.unpack("<I", raw[:4])[0]
            if value >= 0x80000000:
                value -= 1 << 32
            literals[hex(literal_addr)] = value
    return literals


def _resolve_direct_calls(
    instr_list: list,
    addr_to_name_map: dict[int, str],
    arch_target: str = "",
    parsed_instrs: list | None = None,
    arm32_context: dict | None = None,
    mips_gp_base: int | None = None,
    layout=None,
) -> tuple[list, list]:
    """Identifies direct calls and returns both legacy names and rich call targets.

    ``layout`` is the ``CoffImage`` of an object, which knows which numbers
    are addresses. Each target then has the ``operand_address`` of the line
    that its operand is from.
    """
    potential_callees: list[str] = []
    direct_call_targets: list[dict] = []
    lower_arch = _normalize_arch_target(arch_target)
    is_aarch64 = "aarch64" in lower_arch or "arm64" in lower_arch
    is_mips = "mips" in lower_arch
    is_windows = "windows" in lower_arch
    is_arm32 = _is_arm32_target(lower_arch)
    is_riscv = "riscv" in lower_arch
    is_ppc64 = "ppc64" in lower_arch or "powerpc64" in lower_arch
    is_s390x = "s390" in lower_arch or "systemz" in lower_arch
    arch_reg_set = get_arch_reg_set(lower_arch)
    reg_targets: dict = {}
    arm32_line_modes = arm32_context.get("modes") if arm32_context else None
    arm32_literals = arm32_context.get("literals") if arm32_context else None
    arm32_reg_state: dict[str, tuple[str, int]] = {}
    # RISC-V call state: the page an `auipc rd, imm` computes (the direct-call
    # pair is `auipc ra, hi` then `jalr lo(ra)`), and the GOT slot a
    # `ld rd, off(auipc-base)` load filled for the -fno-plt indirect form.
    riscv_pages: dict[str, int] = {}
    riscv_slots: dict[str, int] = {}
    # MIPS PIC state: registers whose value is known. $gp holds the module's
    # _gp, $t9 ($25) the function's own address on entry, and clang's o32
    # code builds the GOT pointer in a saved register from both
    # (`lui`/`addiu` of _gp_disp, then `addu $16, $2, $25`).
    mips_values: dict[str, int] = {}
    mips_address_mask = 0xFFFFFFFFFFFFFFFF if "mips64" in lower_arch else 0xFFFFFFFF
    if is_mips:
        if mips_gp_base:
            mips_values["$gp"] = mips_gp_base
        if instr_list:
            mips_values["$25"] = mips_values["$t9"] = instr_list[0].address
    # A call clobbers the caller-saved registers once it has been read.
    clear_after_call = False
    if parsed_instrs is None:
        parsed_instrs = [_parse_instruction_text(instr.assembly) for instr in instr_list]

    def _line_mode(index: int) -> str | None:
        if arm32_line_modes and len(arm32_line_modes) == len(instr_list):
            return arm32_line_modes[index]
        return arm32_context.get("default_mode") if arm32_context else None

    def _arm32_track(line_index: int, instr, parsed) -> None:
        """Track the ARM32 pointer-materialisation idioms textually.

        ``ldr rN, [pc, #imm]`` loads a PC-relative literal (the offset half
        of a symbol address), ``add rN, pc`` completes it, and ``ldr rM,
        [rN, #off]`` loads through the completed base — the shape
        position-independent ARM32 code uses for GOT-resolved callees. Any
        other write to a tracked register clears it.
        """
        mnemonic = parsed.mnemonic
        operands = parsed.operands_lower
        if mnemonic in ("ldr", "ldr.w") and len(operands) >= 2:
            dst = operands[0].strip()
            if ARM32_GPR_TOKEN_RE.match(dst):
                literal_addr = _arm32_literal_address(instr, operands[1], _line_mode(line_index))
                if literal_addr is not None and arm32_literals:
                    value = arm32_literals.get(hex(literal_addr))
                    if value is not None:
                        arm32_reg_state[dst] = ("literal_offset", value)
                        return
                # A load through a completed base (the GOT-slot read of the
                # ldr+add pc idiom): the slot address is known even though
                # the loaded pointer is not.
                match = re.match(r"^\[([a-z0-9]+)\s*(?:,\s*(#[^\]]+))?\]$", operands[1].strip())
                if match and match.group(1) in arm32_reg_state:
                    base_state = arm32_reg_state[match.group(1)]
                    if base_state[0] == "absolute":
                        offset = _arm32_parse_immediate(match.group(2) or "#0") or 0
                        arm32_reg_state[dst] = ("memory", base_state[1] + offset)
                        return
                arm32_reg_state.pop(dst, None)
            return
        if mnemonic in ("add", "add.w", "adds", "adds.w") and operands:
            dst = operands[0].strip()
            if ARM32_GPR_TOKEN_RE.match(dst):
                src = operands[1].strip() if len(operands) > 1 else ""
                if src == "pc":
                    state = arm32_reg_state.get(dst)
                    if state and state[0] == "literal_offset":
                        arm32_reg_state[dst] = (
                            "absolute",
                            state[1] + _arm32_pc_base(instr.address, _line_mode(line_index)),
                        )
                        return
                elif src in arm32_reg_state and len(operands) > 2:
                    imm = _arm32_parse_immediate(operands[2])
                    state = arm32_reg_state[src]
                    if imm is not None and state[0] == "absolute":
                        arm32_reg_state[dst] = (
                            "absolute",
                            state[1] + (imm if mnemonic.startswith("add") else -imm),
                        )
                        return
                arm32_reg_state.pop(dst, None)
            return
        # First-operand write outside the tracked idioms clears the register.
        if operands:
            dst = operands[0].strip()
            if ARM32_GPR_TOKEN_RE.match(dst):
                arm32_reg_state.pop(dst, None)

    for line_index, (instr, parsed_instr) in enumerate(zip(instr_list, parsed_instrs)):
        if not parsed_instr.mnemonic:
            continue
        mnemonic = parsed_instr.mnemonic
        operand_text = parsed_instr.operand_text
        _update_register_target(
            instr,
            reg_targets,
            arch_reg_set,
            is_aarch64=is_aarch64,
            is_mips=is_mips,
            is_windows=is_windows,
            parsed_instr=parsed_instr,
            layout=layout,
        )
        if is_arm32:
            _arm32_track(line_index, instr, parsed_instr)
        if clear_after_call:
            clear_after_call = False
            riscv_pages.clear()
            riscv_slots.clear()
            for register in list(mips_values):
                if register not in _MIPS_CALLEE_SAVED:
                    del mips_values[register]
        if is_riscv and operand_text:
            # The register state a RISC-V call needs: the auipc page (the
            # direct-call pair's high half) and the GOT slot a load through
            # such a page filled (-fno-plt's jalr form). Any other write to
            # the register invalidates both.
            parts = [part.strip() for part in operand_text.split(",")]
            dst = parts[0]
            writes_dst = mnemonic not in _RISCV_NO_DESTINATION
            if mnemonic == "auipc" and len(parts) == 2:
                imm = _parse_immediate_token(parts[1])
                riscv_slots.pop(dst, None)
                if imm is not None:
                    # nyxstone prints the 20-bit immediate unsigned.
                    imm &= 0xFFFFF
                    if imm & 0x80000:
                        imm -= 0x100000
                    riscv_pages[dst] = instr.address + (imm << 12)
                else:
                    riscv_pages.pop(dst, None)
            elif mnemonic in ("ld", "lw", "lwu") and len(parts) == 2:
                offset_text, paren, base_reg = parts[1].partition("(")
                base_reg = base_reg.rstrip(")").strip()
                page = riscv_pages.get(base_reg) if paren else None
                offset = _parse_immediate_token(offset_text)
                riscv_pages.pop(dst, None)
                if page is not None and offset is not None:
                    riscv_slots[dst] = page + offset
                else:
                    riscv_slots.pop(dst, None)
            elif writes_dst and dst:
                riscv_pages.pop(dst, None)
                riscv_slots.pop(dst, None)
            if mnemonic in ("jal", "jalr"):
                clear_after_call = True
        if is_mips and operand_text:
            _mips_track(mnemonic, operand_text, mips_values, mips_address_mask)
            if mnemonic in ("ld", "lw"):
                # `lw $t9, disp(base)` loads the GOT slot an imported call goes
                # through when the base holds the GOT pointer.
                parts = operand_text.split(",")
                if len(parts) == 2:
                    dst = _extract_register_token(parts[0], arch_reg_set)
                    offset_text, paren, base_reg = parts[1].strip().partition("(")
                    base_value = mips_values.get(base_reg.rstrip(")").strip()) if paren else None
                    disp = _parse_immediate_token(offset_text)
                    if dst and base_value is not None and disp is not None:
                        reg_targets[dst] = _build_reg_target(
                            target_addrs=[(base_value + disp) & mips_address_mask],
                            raw_operand=_raw_operand_text(operand_text),
                        )
            if mnemonic in MIPS_REGISTER_CALL_INST or mnemonic in MIPS_CALL_INST:
                clear_after_call = True
        is_direct_call = False
        is_indirect_call = False
        if (
            (is_aarch64 and mnemonic == "bl")
            or (is_mips and mnemonic in MIPS_CALL_INST)
            or (is_ppc64 and mnemonic == "bl")
            or (is_s390x and mnemonic == "brasl")
            or (is_riscv and mnemonic == "jal")
            or (not is_aarch64 and not is_mips and mnemonic.startswith("call"))
            or (
                is_arm32
                and mnemonic in ARM32_CALL_INST
                and (operand_text or "").lstrip().startswith("#")
            )
        ):
            is_direct_call = True
        if operand_text:
            operand_reg = _extract_register_token(operand_text, arch_reg_set)
            has_memory_operand = "[" in operand_text and "]" in operand_text
            if (is_aarch64 and mnemonic in {"blr", "blraa", "blrab"}) or (
                is_mips
                and mnemonic == "jalr"
                and _extract_register_token(operand_text, arch_reg_set)
            ):
                # MIPS `jalr $t9`: the imported call goes through the GOT
                # slot the preceding load filled.
                is_indirect_call = True
                is_direct_call = False
            elif (
                not is_aarch64
                and not is_mips
                and mnemonic.startswith("call")
                and (operand_reg or has_memory_operand)
            ):
                is_indirect_call = True
                is_direct_call = False
            elif (
                is_arm32
                and mnemonic in ARM32_CALL_INST
                and ARM32_GPR_TOKEN_RE.match(operand_text.split(",")[0].strip().lower())
            ):
                # blx rN: interworking call through a register.
                is_indirect_call = True
                is_direct_call = False

        if is_arm32 and is_direct_call and operand_text:
            target_addr = _arm32_branch_target(
                instr, operand_text, _line_mode(line_index), mnemonic
            )
            if target_addr is not None:
                # A Thumb callee's address carries the interworking bit;
                # the callgraph node is the aligned start.
                target_addr &= ~1
                target_addrs = [target_addr]
                target_name = _lookup_target_name(target_addrs, addr_to_name_map)
                if target_name:
                    potential_callees.append(target_name)
                if not target_name:
                    target_name = _extract_symbol_from_operand(operand_text, arch_reg_set)
                    if target_name:
                        potential_callees.append(target_name)
                _append_call_target(
                    direct_call_targets,
                    kind="direct",
                    target_name=target_name,
                    target_addr=target_addr,
                    target_addrs=target_addrs,
                    raw_operand=_raw_operand_text(operand_text),
                    site_index=line_index,
                )
            continue

        if is_arm32 and is_indirect_call and operand_text:
            reg = operand_text.split(",")[0].strip().lower()
            state = arm32_reg_state.get(reg)
            if state and state[0] == "absolute":
                target_addrs = [state[1]]
                target_name = _lookup_target_name(target_addrs, addr_to_name_map)
                _append_call_target(
                    direct_call_targets,
                    kind="indirect_hint",
                    target_name=target_name,
                    target_addr=state[1],
                    target_addrs=target_addrs,
                    raw_operand=reg,
                    site_index=line_index,
                )
                continue
            if state and state[0] == "memory":
                target_name = _lookup_target_name([state[1]], addr_to_name_map)
                _append_call_target(
                    direct_call_targets,
                    kind="indirect_hint",
                    target_name=target_name,
                    raw_operand=reg,
                    site_index=line_index,
                )
                continue
            _append_call_target(
                direct_call_targets,
                kind="indirect_hint",
                target_name="",
                raw_operand=reg,
                site_index=line_index,
            )
            continue

        if (
            is_riscv
            and mnemonic == "jr"
            and operand_text
            and instr_list
            and "(" in operand_text
        ):
            # The tail-call pair: `auipc t1, hi` then `jr lo(t1)`. A target
            # inside this function's own window is a far jump, not a call.
            offset_text, _paren, base_reg = operand_text.strip().partition("(")
            page = riscv_pages.get(base_reg.rstrip(")").strip())
            offset = _parse_immediate_token(offset_text)
            if page is not None and offset is not None:
                target_addr = page + offset
                if not instr_list[0].address <= target_addr <= instr_list[-1].address:
                    target_name = _lookup_target_name([target_addr], addr_to_name_map)
                    if target_name:
                        potential_callees.append(target_name)
                    _append_call_target(
                        direct_call_targets,
                        kind="tailcall",
                        target_name=target_name,
                        target_addr=target_addr,
                        target_addrs=[target_addr],
                        raw_operand=_raw_operand_text(operand_text),
                        site_index=line_index,
                    )
                    continue
        if is_riscv and mnemonic == "jalr" and operand_text:
            # Two shapes reach an import. The direct-call pair the linkers
            # emit for a PLT stub: `auipc ra, hi` then `jalr lo(ra)` — the
            # destination register is the base, or implied when nyxstone
            # prints only `jalr lo(ra)`. The -fno-plt form: `auipc a5, hi`;
            # `ld a5, lo(a5)`; `jalr ra, a5` — named from the loaded slot.
            operand = operand_text.strip()
            parts = [p.strip() for p in operand.split(",")]
            rd = parts[0] if len(parts) == 2 else ""
            last = parts[-1]
            offset_text, paren, base_reg = last.partition("(")
            base_reg = base_reg.rstrip(")").strip()
            offset = _parse_immediate_token(offset_text)
            page = riscv_pages.get(base_reg) if paren else None
            if paren and page is not None and offset is not None and (not rd or rd == base_reg):
                target_addr = page + offset
                target_name = _lookup_target_name([target_addr], addr_to_name_map)
                if target_name:
                    potential_callees.append(target_name)
                _append_call_target(
                    direct_call_targets,
                    kind="direct",
                    target_name=target_name,
                    target_addr=target_addr,
                    target_addrs=[target_addr],
                    raw_operand=_raw_operand_text(operand),
                    site_index=line_index,
                )
                continue
            # The register the call goes through: the base of `jalr off(rs)`
            # with a zero offset, or the bare `jalr rs`.
            through = base_reg if paren and offset == 0 else ("" if paren else last)
            if through or (rd and rd != "zero"):
                slot = riscv_slots.get(through) if through else None
                target_name = _lookup_target_name([slot], addr_to_name_map) if slot else ""
                _append_call_target(
                    direct_call_targets,
                    kind="indirect_hint",
                    target_name=target_name,
                    target_addr=slot,
                    target_addrs=[slot] if slot else [],
                    raw_operand=_raw_operand_text(operand),
                    site_index=line_index,
                )
                continue
            _append_call_target(
                direct_call_targets,
                kind="indirect_hint",
                target_name="",
                raw_operand=_raw_operand_text(operand),
                site_index=line_index,
            )
            continue

        if is_indirect_call and operand_text:
            operand = operand_text.strip()
            reg_token = _extract_register_token(operand, arch_reg_set)
            if reg_token and reg_token in reg_targets:
                reg_target = reg_targets[reg_token]
                reg_target_candidate_addrs = _extract_reg_target_candidate_addrs(reg_target)
                target_name = reg_target.get("target_name", "")
                if not target_name:
                    target_name = _lookup_target_name(
                        reg_target_candidate_addrs,
                        addr_to_name_map,
                    )
                exposed_target_addrs = list(reg_target.get("_target_address_candidates_int", []))
                exposed_target_addr = exposed_target_addrs[0] if exposed_target_addrs else None
                _append_call_target(
                    direct_call_targets,
                    kind="indirect_hint",
                    target_name=target_name,
                    target_addr=exposed_target_addr,
                    target_addrs=exposed_target_addrs,
                    raw_operand=reg_target.get("raw_operand", reg_token),
                    site_index=line_index,
                    operand_address=reg_target.get("operand_address"),
                )
                continue

            # Preserve memory-indirect and annotated-symbol evidence for
            # unresolved bucketing without pretending the pointer slot is callee VA.
            if "[" in operand and "]" in operand:
                target_name = ""
                base_reg, displacement = _parse_x86_memory_operand_base_disp(operand, arch_reg_set)
                if base_reg and base_reg in reg_targets:
                    reg_target = reg_targets[base_reg]
                    target_name = _lookup_target_name(
                        _adjust_candidate_addrs(
                            _extract_reg_target_candidate_addrs(reg_target),
                            displacement,
                        ),
                        addr_to_name_map,
                    )
                    if not target_name and displacement == 0:
                        target_name = reg_target.get("target_name", "")

                target_addrs = _resolve_operand_target_addresses(
                    mnemonic, operand, instr, is_aarch64, is_mips, is_windows
                )
                if _is_constant_operand(layout, instr, operand, is_aarch64):
                    target_addrs = []
                if not target_name:
                    target_name = _lookup_target_name(target_addrs, addr_to_name_map)
                if not target_name:
                    target_name = _extract_symbol_from_operand(operand, arch_reg_set)
                raw_operand = _raw_operand_text(operand)
                if target_name or raw_operand:
                    _append_call_target(
                        direct_call_targets,
                        kind="indirect_hint",
                        target_name=target_name,
                        raw_operand=raw_operand,
                        site_index=line_index,
                        operand_address=instr.address if layout is not None else None,
                    )
            continue

        if is_direct_call and operand_text:
            operand = operand_text.strip()
            target_addrs = _resolve_operand_target_addresses(
                mnemonic,
                operand,
                instr,
                is_aarch64,
                is_mips,
                is_windows,
                is_riscv=is_riscv,
                is_ppc64=is_ppc64,
                is_s390x=is_s390x,
            )
            target_addr = target_addrs[0] if target_addrs else None
            target_name = _lookup_target_name(target_addrs, addr_to_name_map)
            if target_name:
                potential_callees.append(target_name)
            if not target_name:
                target_name = _extract_symbol_from_operand(operand, arch_reg_set)
                if target_name:
                    potential_callees.append(target_name)
            raw_operand = _raw_operand_text(operand)
            _append_call_target(
                direct_call_targets,
                kind="direct",
                target_name=target_name,
                target_addr=target_addr,
                target_addrs=target_addrs,
                raw_operand=raw_operand,
                site_index=line_index,
            )

    # This recovers common compiler-emitted tail dispatch patterns that would
    # otherwise appear as disconnected terminal blocks.
    if instr_list:
        tail_instr = instr_list[-1]
        parsed_tail = parsed_instrs[-1]
        if parsed_tail.mnemonic:
            mnemonic = parsed_tail.mnemonic
            jump_set = (
                ARM64_UNCONDITIONAL_JMP_INST
                if is_aarch64
                else MIPS_UNCONDITIONAL_JMP_INST
                if is_mips
                else ARM32_UNCONDITIONAL_JMP_INST
                if is_arm32
                else {"b"}
                if is_ppc64
                else X86_UNCONDITIONAL_JMP_INST
            )
            if is_arm32 and mnemonic in ARM32_UNCONDITIONAL_JMP_INST and parsed_tail.operand_text:
                # A trailing unconditional `b #imm` whose target lies outside
                # the function is a tail call (PLT thunks and -Oz tail
                # merging); a target inside the extent is a local branch.
                operand = parsed_tail.operand_text.strip()
                target_addr = _arm32_branch_target(
                    tail_instr, operand, _line_mode(len(instr_list) - 1), mnemonic
                )
                func_start = instr_list[0].address
                last = instr_list[-1]
                func_end = last.address + len(last.bytes)
                if target_addr is not None:
                    target_addr &= ~1
                if target_addr is not None and not (func_start <= target_addr < func_end):
                    target_name = _lookup_target_name([target_addr], addr_to_name_map)
                    _append_call_target(
                        direct_call_targets,
                        kind="tailcall",
                        target_name=target_name,
                        target_addr=target_addr,
                        target_addrs=[target_addr],
                        raw_operand=_raw_operand_text(operand),
                        site_index=line_index,
                    )
            elif mnemonic in jump_set and parsed_tail.operand_text:
                operand = parsed_tail.operand_text.strip()
                reg_token = _extract_register_token(operand, arch_reg_set)
                if reg_token and reg_token in reg_targets:
                    reg_target = reg_targets[reg_token]
                    target_addrs = _extract_reg_target_candidate_addrs(reg_target)
                    target_addr = target_addrs[0] if target_addrs else None
                    target_name = reg_target.get("target_name", "")
                    if not target_name:
                        target_name = _lookup_target_name(target_addrs, addr_to_name_map)
                    raw_operand = _raw_operand_text(operand)
                    if target_name or target_addr is not None or raw_operand:
                        _append_call_target(
                            direct_call_targets,
                            kind="tailcall",
                            target_name=target_name,
                            target_addr=target_addr,
                            target_addrs=target_addrs,
                            raw_operand=raw_operand,
                            site_index=line_index,
                        )
                elif not is_aarch64 and not is_mips and "[" in operand and "]" in operand:
                    # Tail jump through a pointer slot - jmp qword ptr
                    # [rip + N] is the PLT, -fno-plt and PE import-thunk
                    # shape. Named from the slot, like a call through one;
                    # the slot's address is never offered as the callee's.
                    slot_addrs = _resolve_operand_target_addresses(
                        mnemonic, operand, tail_instr, is_aarch64, is_mips, is_windows
                    )
                    if _is_constant_operand(layout, tail_instr, operand, is_aarch64):
                        slot_addrs = []
                    target_name = _lookup_target_name(slot_addrs, addr_to_name_map)
                    if target_name:
                        _append_call_target(
                            direct_call_targets,
                            kind="tailcall",
                            target_name=target_name,
                            raw_operand=_raw_operand_text(operand),
                            site_index=line_index,
                            operand_address=(
                                tail_instr.address if layout is not None else None
                            ),
                        )
                elif not any(ch in operand for ch in ("[", "]")):
                    target_addrs = _resolve_operand_target_addresses(
                        mnemonic,
                        operand,
                        tail_instr,
                        is_aarch64,
                        is_mips,
                        is_windows,
                        is_riscv=is_riscv,
                        is_ppc64=is_ppc64,
                    )
                    target_addr = target_addrs[0] if target_addrs else None
                    target_name = _lookup_target_name(target_addrs, addr_to_name_map)
                    if not target_name:
                        target_name = _extract_symbol_from_operand(operand, arch_reg_set)
                    raw_operand = _raw_operand_text(operand)
                    if target_name or target_addr is not None or raw_operand:
                        _append_call_target(
                            direct_call_targets,
                            kind="tailcall",
                            target_name=target_name,
                            target_addr=target_addr,
                            target_addrs=target_addrs,
                            raw_operand=raw_operand,
                            site_index=line_index,
                        )
    return potential_callees, direct_call_targets


def _promote_call_targets(
    direct_call_targets: list,
    visited_addrs: set,
    known_starts: list,
    disassembled_spans: list[tuple[int, int]],
    exec_ranges_stored: list[tuple[int, int]],
    imagebase: int,
    is_aarch64: bool = False,
) -> list[int]:
    """Return stored-space addresses worth promoting into new functions.

    A resolved direct call whose target sits in an executable range outside
    every known extent proves called code the discovery tables missed, so the
    target becomes a worklist entry. Only the resolver's primary
    ``target_address`` — the displacement-corrected absolute target — is
    consulted. The raw operand and alternate candidates are skipped on
    purpose: nyxstone renders branch operands as signed displacements, so
    reinterpreting them as addresses promotes garbage, and the alternate
    candidates encode other resolution hypotheses rather than the call's
    destination. Everything already visited, already a known start, inside a
    known extent (unwind tables provide exact sizes, disassembly provides the
    rest), or not in executable memory is declined; ARM64 targets must
    additionally be word-aligned. Bounded by the caller's promotion cap.
    """
    promoted: list[int] = []
    promoted_set: set[int] = set()
    for target in direct_call_targets or []:
        if not isinstance(target, dict) or target.get("kind") != "direct":
            continue
        target_addr = target.get("target_address")
        if not target_addr:
            continue
        with contextlib.suppress(ValueError):
            absolute_addr = int(target_addr, 16)
            stored_addr = absolute_addr - imagebase
            if is_aarch64 and stored_addr % 4:
                continue
            if stored_addr in visited_addrs or stored_addr in promoted_set:
                continue
            if (
                promotable_call_target(
                    stored_addr,
                    known_starts,
                    disassembled_spans,
                    exec_ranges_stored,
                )
                is None
            ):
                continue
            promoted.append(stored_addr)
            promoted_set.add(stored_addr)
    return promoted


def _classify_function(
    instruction_metrics: dict,
    instruction_count: int,
    plain_assembly_text: str,
    has_system_call: bool,
    has_indirect_call: bool,
) -> str:
    """Classifies the function based on metrics and other flags."""
    function_type = ""
    if (
        instruction_metrics["jump_count"] > 0
        and instruction_count <= 5
        and all(
            mnem in ("jmp", "push", "sub")
            for mnem in [
                i.split(None, 1)[0].lower() for i in plain_assembly_text.split("\n") if i.strip()
            ]
        )
    ):
        function_type = "PLT_Thunk"
    elif instruction_count == 1 and instruction_metrics["ret_count"] == 1:
        function_type = "Simple_Return"
    elif has_system_call:
        function_type = "Has_Syscalls"
    elif has_indirect_call:
        function_type = "Has_Indirect_Calls"
    elif instruction_metrics["conditional_jump_count"] > 0:
        function_type = "Has_Conditional_Jumps"
    return function_type


def _mem_bytes_len(b) -> int | None:
    if isinstance(b, list):
        return len(b)
    if hasattr(b, "nbytes"):
        return b.nbytes
    return None


def _try_disassemble(
    instance, byte_list, address: int, inst_count: int = 0, *, structured: bool = False
) -> list | None:
    """Helper to safely call Nyxstone and handle immediate failures.

    With ``structured`` the call goes to ``disassemble_to_structured``.
    Both entry points share the LLVM decode layer, so boundaries and
    failures are identical and the helpers below work on either record
    shape: they only read ``len(ins.bytes)``.
    """
    try:
        if structured:
            instructions = instance.disassemble_to_structured(byte_list, address, inst_count)
        else:
            instructions = instance.disassemble_to_instructions(byte_list, address, inst_count)
        return instructions if instructions else None
    except ValueError:
        return None


def _longest_decodable_prefix(
    instance, byte_list, address: int, *, structured: bool = False, limit: int = 1 << 20
) -> list:
    """The largest instruction prefix of ``byte_list`` nyxstone can decode.

    ``limit`` is the number of instructions after which the search stops.

    A full-call failure hides how far decoding got, so probe with rising
    instruction counts (the call succeeds whenever the bad word sits beyond
    the requested count) and binary-search the boundary they bracket.
    """
    lower, upper = 0, 1
    instructions = []
    while True:
        probe = _try_disassemble(instance, byte_list, address, upper, structured=structured)
        if probe is None or len(probe) < upper:
            instructions = probe or []
            break
        if upper >= limit:
            return probe
        lower, upper = upper, upper * 2
    if len(instructions) == upper:
        return instructions
    good = _try_disassemble(instance, byte_list, address, lower, structured=structured) or []
    # Binary search the largest count that still decodes cleanly.
    while lower + 1 < upper:
        mid = (lower + upper) // 2
        probe = _try_disassemble(instance, byte_list, address, mid, structured=structured)
        if probe is not None and len(probe) == mid:
            lower, good = mid, probe
        else:
            upper = mid
    return good


class ListedInstruction(NamedTuple):
    """One line of a listing: what blint keeps of nyxstone's instruction record."""

    address: int
    assembly: str
    bytes: bytes


def _outside_it_block(instructions: list) -> int:
    """How many leading instructions can be kept without ending in an IT block.

    A Thumb ``it`` makes up to four following instructions conditional, and
    the decoder has to see it together with them.
    """
    for back in range(1, min(len(instructions) - 1, 4) + 1):
        if instructions[-back].assembly.lstrip().startswith("it"):
            return len(instructions) - back
    return len(instructions)


def _decode_listing(
    instance, byte_list, address: int, limit: int | None = None
) -> tuple[list[ListedInstruction], bool]:
    """Decode ``byte_list`` from the start, and say whether all of it decoded.

    The bytes go to nyxstone in pieces of at most ``_DECODE_CHUNK``
    instructions, so its own records exist for one piece at a time, and an
    undecodable word costs a search in its piece and not in the whole
    function. The instructions are those that one call for all the bytes
    returns, or the longest prefix that decodes when there is no such call.
    Decoding stops at ``limit``, ``MAX_FUNCTION_INSTRUCTIONS`` by default.
    """
    limit = MAX_FUNCTION_INSTRUCTIONS if limit is None else limit
    view = byte_list if isinstance(byte_list, memoryview) else memoryview(bytes(byte_list))
    listing: list[ListedInstruction] = []
    # Equal texts and equal encodings are one object each.
    texts: dict[str, str] = {}
    encodings: dict[bytes, bytes] = {}
    total = view.nbytes
    offset = 0
    while offset < total and len(listing) < limit:
        window = view[offset : offset + _DECODE_CHUNK * _MAX_INSTRUCTION_BYTES]
        decoded = _try_disassemble(instance, window, address + offset, _DECODE_CHUNK)
        failed = decoded is None
        if decoded is None:
            decoded = _longest_decodable_prefix(
                instance, window, address + offset, limit=_DECODE_CHUNK
            )
        elif offset + sum(len(ins.bytes) for ins in decoded) < total:
            del decoded[_outside_it_block(decoded) :]
        for ins in decoded[: limit - len(listing)]:
            text, encoding = ins.assembly, bytes(ins.bytes)
            listing.append(
                ListedInstruction(
                    ins.address,
                    texts.setdefault(text, text),
                    encodings.setdefault(encoding, encoding),
                )
            )
            offset += len(encoding)
        if failed:
            return listing, False
    return listing, True


def _disassemble_arm32_span(
    instance, byte_list, address: int, pre_v8=None, limit: int | None = None
) -> list:
    """Decode one code span, resuming past words nyxstone cannot decode.

    ARM32 functions carry literal pools and jump tables inline; objdump
    prints those as ``.word``/``<unknown>`` and carries on, while a nyxstone
    call raises and would otherwise truncate the function at the pool. The
    resume skips one 4-byte word (pool entries are word-sized in both
    states). Every iteration advances the cursor, and eight consecutive
    undecodable words end the span. ``pre_v8``, an instance of the same
    state without the ARMv8 features, gets one try at a word before it is
    skipped, so the ARMv7 encodings ARMv8 removed (swp, swpb, generic
    coprocessor transfers) decode as they do without the crypto features.
    ``limit`` is the number of instructions the function has left.
    """
    limit = MAX_FUNCTION_INSTRUCTIONS if limit is None else limit
    instructions: list = []
    cursor = 0
    total = len(byte_list)
    skips = 0
    while cursor < total and len(instructions) < limit:
        prefix, complete = _decode_listing(
            instance, byte_list[cursor:], address + cursor, limit - len(instructions)
        )
        if prefix:
            instructions.extend(prefix)
            cursor = prefix[-1].address + len(prefix[-1].bytes) - address
        if complete:
            break
        older = (
            _try_disassemble(pre_v8, byte_list[cursor : cursor + 4], address + cursor, 1)
            if pre_v8 is not None
            else None
        )
        if older:
            instructions.extend(older)
            cursor += sum(len(instr.bytes) for instr in older)
            skips = 0
            continue
        if not prefix:
            if skips >= 8:
                break
            skips += 1
            cursor += 4
            continue
        cursor += 4
        skips = 1
    return instructions


# Trailing words both states decode as filler, so an evidence-less span's
# terminator search skips past them: the shared padding set and ARM's
# zero/pool word (``andeq …``, the ARM NOP idiom). Thumb's zero halfword
# (``movs r0, r0``) matches by operand below; other ``movs`` are real code.
_ARM32_ARBITER_SKIP_MNEMONICS = PADDING_TRAP_MNEMONICS | {"andeq"}


def _arm32_stream_terminates(instrs: list, span_start: int, span_end: int, mode: str) -> bool:
    """True when the instruction stream ends like a function in ``mode``.

    The last non-filler instruction must be a return (``bx lr``, ``pop {…,
    pc}``, ``ldr pc, [sp], #4``), an indirect tail branch (``bx rN``, a
    ``ldr pc, [rN, …]``/``ldm``-to-pc form such as a PLT slot), or an
    immediate ``b``/``blx``/``bl``-style branch whose target leaves the span
    (a tail call). A wrong-mode decode of the same bytes ends in whatever
    the mis-decode produced — NEON moves, data-processing writes to pc —
    and loses the comparison.
    """
    index = len(instrs) - 1
    while index >= 0:
        mnemonic, operand = _split_arm32_instruction(instrs[index].assembly)
        if mnemonic not in _ARM32_ARBITER_SKIP_MNEMONICS and not (
            mnemonic == "movs" and operand.strip() == "r0, r0"
        ):
            break
        index -= 1
    if index < 0:
        return False
    mnemonic, operand = _split_arm32_instruction(instrs[index].assembly)
    if _is_arm32_return(mnemonic, operand):
        return True
    if ARM32_BX_RE.match(mnemonic):
        return True  # bx rN with N != lr: an indirect tail branch
    compact = (operand or "").replace(" ", "")
    if mnemonic in ("ldr", "ldr.w") and compact.startswith("pc,["):
        # `ldr pc, [pc, …]` is a dispatch; `ldr pc, [sp…]` a return (both
        # classified above); any other base is an indirect tail branch -
        # the PLT slot shape.
        return not compact.startswith("pc,[pc")
    if _is_arm32_table_dispatch(mnemonic, operand):
        return False
    if mnemonic in ARM32_UNCONDITIONAL_JMP_INST or mnemonic in ("blx", "blx.w", "bl", "bl.w"):
        target = _arm32_branch_target(instrs[index], operand.split(",")[0].strip(), mode, mnemonic)
        return target is None or not (span_start <= target < span_end)
    return False


def _split_arm32_instruction(assembly: str) -> tuple[str, str]:
    """``mnemonic, operand_text`` from one nyxstone assembly line."""
    pieces = (assembly or "").split(None, 1)
    return pieces[0].lower(), pieces[1] if len(pieces) > 1 else ""


def _arm32_branch_plausibility(
    instrs: list,
    mode: str,
    span_start: int,
    exec_ranges: list,
    known_starts: set[int],
) -> int:
    """Score one mode's immediate branches: coherent code vs mis-decode.

    Every immediate ``b``/``bl``/``blx`` votes: +1 when its target is a
    known function start (calls and tail calls land on entries), −1 when it
    leaves the executable ranges entirely (no real branch does that), 0 for
    the in-exec-but-unknown middle. A wrong-mode decode of ARM code as
    Thumb (or the reverse) misreads halfwords into a spray of branches
    whose targets are mostly nonsense addresses, so the sums separate the
    states on real library code where a single function's own shape may
    not.
    """
    score = 0
    for instr in instrs:
        parsed = _parse_instruction_text(instr.assembly)
        mnemonic = parsed.mnemonic
        if mnemonic not in ARM32_CALL_INST | ARM32_UNCONDITIONAL_JMP_INST:
            continue
        operand = parsed.operands_lower[0] if parsed.operands_lower else ""
        if not operand.startswith("#"):
            continue
        target = _arm32_branch_target(instr, operand, mode, mnemonic)
        if target is None:
            continue
        target &= ~1
        if target in known_starts and target != span_start:
            score += 1
        elif not _addr_in_exec_ranges(target, exec_ranges):
            score -= 1
    return score


def _arm32_arbiter_pick(
    decoded: list[tuple[str, list]],
    span_va: int,
    span_len: int,
    exec_ranges: list,
    known_starts: set[int],
) -> tuple[str, list] | None:
    """Choose the instruction set state for an evidence-less span.

    Both states' decodes are scored: +2 when the stream (minus trailing
    filler) ends on a terminator — a return or a tail branch out of the
    span, the shape a real function ends in; the immediate-branch
    plausibility sum (known-start targets vs addresses outside the
    executable ranges); and +1 when the raw stream lands exactly on the
    span end, the previous A4a rule. Ties keep the caller's order (Thumb
    first, the NDK armeabi-v7a default), so the new score only changes a
    decision the old rule could not make.
    """
    best: tuple[int, str, list] | None = None
    for mode_name, candidate in decoded:
        if not candidate:
            continue
        score = _arm32_branch_plausibility(
            candidate,
            mode_name,
            span_va,
            exec_ranges,
            known_starts,
        )
        last = candidate[-1]
        if last.address + len(last.bytes) == span_va + span_len:
            score += 1
        if _arm32_stream_terminates(candidate, span_va, span_va + span_len, mode_name):
            score += 2
        if best is None or score > best[0]:
            best = (score, mode_name, candidate)
    if best is None:
        return None
    return best[1], best[2]


def _arm32_code_spans(
    start: int, size: int, mapping_modes: list[tuple[int, str]]
) -> list[tuple[int, int]]:
    """Code sub-spans of ``[start, start+size)``, from ``$a``/``$t`` labels.

    With mapping symbols present, only labeled code regions are decoded -
    the same rule objdump applies with mapping-symbol knowledge - so ``$d``
    islands and un-labeled filler (the bytes between sections and before the
    first label) are never disassembled. A span's label also names its
    instruction set state, so ARM and Thumb islands inside one function each
    decode in their own mode. An empty mapping table yields the whole extent
    as one span.
    """
    end = start + size
    if size <= 0:
        return []
    if not mapping_modes:
        return [(start, size)]
    spans: list[tuple[int, int]] = []
    # The label covering the extent start (a function usually begins inside
    # the region its own opening label named, not at a fresh label).
    covering_index = bisect.bisect_right(mapping_modes, (start, "zz")) - 1
    if covering_index >= 0:
        covering_addr, covering_mode = mapping_modes[covering_index]
        if covering_mode != "data" and covering_addr <= start < end:
            next_label = (
                mapping_modes[covering_index + 1][0]
                if covering_index + 1 < len(mapping_modes)
                else end
            )
            span_end = min(next_label, end)
            if span_end > start:
                spans.append((start, span_end - start))
    for index, (addr, mode) in enumerate(mapping_modes):
        if mode == "data" or addr <= start or addr >= end:
            continue
        next_label = mapping_modes[index + 1][0] if index + 1 < len(mapping_modes) else end
        span_end = min(next_label, end)
        if span_end > addr:
            spans.append((addr, span_end - addr))
    if not spans:
        # No code label covers or intersects the extent (an exidx start
        # pointing into label-less filler, or hand-built code); the
        # parity/arbiter path takes over rather than dropping the function.
        return [(start, size)]
    return spans


def _arm32_skipped_regions(
    start: int, size: int, code_spans: list[tuple[int, int]]
) -> list[tuple[int, int]]:
    """Byte ranges inside ``[start, start+size)`` no code span covers."""
    regions: list[tuple[int, int]] = []
    cursor = start
    for span_start, span_len in code_spans:
        if span_start > cursor:
            regions.append((cursor, span_start - cursor))
        cursor = max(cursor, span_start + span_len)
    if start + size > cursor:
        regions.append((cursor, start + size - cursor))
    return regions


class _CfgMemoryView:
    """The binary bytes and memory permissions the CFG jump-table readers use.

    ``read_memory`` reads through LIEF with the same virtual addresses the
    disassembly uses. ``is_read_only`` answers from the format's own
    permissions: a range is read-only only when one loaded, non-writable
    region covers all of it. An address in no loaded region is never
    read-only, so a table outside mapped data stays unresolved.
    """

    def __init__(self, parsed_obj) -> None:
        self.parsed_obj = parsed_obj
        self._read_only: list[tuple[int, int]] = []
        self._writable: list[tuple[int, int]] = []
        # The ELF ranges the loader write-protects once it has applied
        # the relocations (PT_GNU_RELRO), and the words a dynamic
        # relocation other than a plain REL relative one rewrites at
        # load time, whose file bytes are not what the program reads.
        self._relro: list[tuple[int, int]] = []
        self._relocated: list[tuple[int, int]] = []
        # The ELF ``.got`` section: writable for the loader, which fills
        # it through the relocations above, and stored to by no compiled
        # code. ``.got.plt`` is not here: lazy binding rewrites it.
        self._got: list[tuple[int, int]] = []
        with contextlib.suppress(Exception):
            self._collect(parsed_obj)
        self._read_only.sort()
        self._writable.sort()

    def __deepcopy__(self, memo) -> "_CfgMemoryView":
        # The view is read-only over the binary it was built from, so
        # copies of an analysis share it instead of copying the binary.
        return self

    def _add(self, start: int, size: int, writable: bool) -> None:
        if size <= 0:
            return
        (self._writable if writable else self._read_only).append((start, start + size))

    def _collect(self, parsed_obj) -> None:
        if isinstance(parsed_obj, lief.ELF.Binary):
            # Sections give the precise extent of loaded data; the PT_LOAD
            # segment flags are checked as well, so a section a writable
            # segment maps is never read-only.
            for segment in parsed_obj.segments:
                if segment.type == lief.ELF.Segment.TYPE.LOAD and segment.has(
                    lief.ELF.Segment.FLAGS.W
                ):
                    self._add(int(segment.virtual_address), int(segment.virtual_size), True)
            for segment in parsed_obj.segments:
                if segment.type == lief.ELF.Segment.TYPE.GNU_RELRO:
                    start = int(segment.virtual_address)
                    self._relro.append((start, start + int(segment.virtual_size)))
            for reloc in parsed_obj.relocations:
                if reloc.purpose not in (
                    lief.ELF.Relocation.PURPOSE.DYNAMIC,
                    lief.ELF.Relocation.PURPOSE.PLTGOT,
                ):
                    continue
                if str(reloc.type).endswith("_RELATIVE") and reloc.is_rel:
                    # A REL relative relocation adds the load bias to
                    # the link-time address the word already holds, the
                    # address frame every other reading uses.
                    continue
                start = int(reloc.address)
                self._relocated.append((start, start + max(int(reloc.size) // 8, 1)))
            for section in parsed_obj.sections:
                flags = int(section.flags)
                if not flags & int(lief.ELF.Section.FLAGS.ALLOC):
                    continue
                if section.type == lief.ELF.Section.TYPE.NOBITS:
                    continue
                writable = bool(flags & int(lief.ELF.Section.FLAGS.WRITE))
                self._add(int(section.virtual_address), int(section.size), writable)
                if section.name == ".got":
                    start = int(section.virtual_address)
                    self._got.append((start, start + int(section.size)))
        elif isinstance(parsed_obj, lief.PE.Binary):
            imagebase = int(parsed_obj.optional_header.imagebase)
            for section in parsed_obj.sections:
                start = int(section.virtual_address) + imagebase
                size = min(int(section.virtual_size) or int(section.size), int(section.size))
                writable = section.has_characteristic(lief.PE.Section.CHARACTERISTICS.MEM_WRITE)
                self._add(start, size, writable)
        elif isinstance(parsed_obj, lief.MachO.Binary):
            # Mach-O sections carry no permission bits; the segment's
            # maximum protection decides, so a segment that may ever be
            # made writable (``__DATA_CONST`` included) is writable.
            # ``__PAGEZERO`` maps nothing.
            for segment in parsed_obj.segments:
                if not int(segment.max_protection) & 0x1:
                    continue
                writable = bool(int(segment.max_protection) & 0x2)
                self._add(int(segment.virtual_address), int(segment.file_size), writable)

    def read_memory(self, address: int, size: int) -> bytes | None:
        try:
            content = self.parsed_obj.get_content_from_virtual_address(address, size)
            if content is None or isinstance(content, lief.lief_errors):
                return None
            data = bytes(content)
        except Exception:
            return None
        return data if len(data) == size else None

    def is_read_only(self, address: int, size: int = 1) -> bool:
        end = address + max(size, 1)
        for start, stop in self._writable:
            if start < end and address < stop:
                return False
        return any(start <= address and end <= stop for start, stop in self._read_only)

    def immutable_bytes(self, address: int, size: int) -> bytes | None:
        """The bytes at ``address`` when the program can never see others.

        A read-only range qualifies, and so does a RELRO range, which
        the loader protects once relocation is done, and the ``.got``,
        which only the loader writes; a word any
        dynamic relocation other than a REL relative one rewrites does
        not, because its file bytes are a placeholder the loader
        replaces. Writable data, ``.bss`` included, never qualifies:
        the program may have changed it before any read.
        """
        end = address + max(size, 1)
        relro = any(start <= address and end <= stop for start, stop in (*self._relro, *self._got))
        if not (relro or self.is_read_only(address, size)):
            return None
        if any(start < end and address < stop for start, stop in self._relocated):
            return None
        return self.read_memory(address, size)

    def maps(self, address: int) -> bool:
        """Whether ``address`` falls in a range the binary loads."""
        return any(start <= address < stop for start, stop in self._read_only) or any(
            start <= address < stop for start, stop in self._writable
        )



class _WithoutStrayNumbers:
    """The memory of a COFF object as one function may read it.

    A number of the program that happens to be an address of the layout is no
    address, so nothing is read there.
    """

    def __init__(self, memory: _CfgMemoryView, stray: frozenset[int]) -> None:
        self._memory = memory
        self._stray = stray

    def __deepcopy__(self, memo) -> "_WithoutStrayNumbers":
        return self

    def __getattr__(self, name: str):
        return getattr(self._memory, name)

    def read_memory(self, address: int, size: int):
        return None if address in self._stray else self._memory.read_memory(address, size)

    def is_read_only(self, address: int, size: int) -> bool:
        return address not in self._stray and self._memory.is_read_only(address, size)


def cfg_memory_view(parsed_obj) -> _CfgMemoryView:
    """The memory view the CFG builder reads one binary's jump tables through."""
    return _CfgMemoryView(parsed_obj)

# The instruction sets whose record for an encoding depends on nothing but the
# encoding and the address. Thumb instructions also depend on the IT block
# they are in, and a RISC-V record on the ``auipc`` in front of it.
_TEMPLATE_ISAS = frozenset({"x86_64", "i386", "aarch64"})
_MAX_TEMPLATES = 1 << 16


def _structured_chunks(instance, run: list, fallback) -> Iterator[list]:
    """The structured decode of a contiguous listing, one piece at a time.

    It ends at a word that neither ``instance`` nor ``fallback`` decodes.
    """
    if instance is None:
        return
    start = 0
    while start < len(run):
        piece = run[start : start + _DECODE_CHUNK]
        if start + len(piece) < len(run):
            del piece[_outside_it_block(piece) :]
        start += len(piece)
        data = memoryview(b"".join(bytes(instruction.bytes) for instruction in piece))
        address = piece[0].address
        offset = 0
        while offset < len(data):
            decoded = _try_disassemble(instance, data[offset:], address + offset, structured=True)
            if decoded is None:
                decoded = _longest_decodable_prefix(
                    instance, data[offset:], address + offset, structured=True
                )
            offset += sum(len(ins.bytes) for ins in decoded)
            if decoded:
                yield decoded
            if offset < len(data):
                older = (
                    _try_disassemble(
                        fallback, data[offset : offset + 4], address + offset, 1, structured=True
                    )
                    if fallback is not None
                    else None
                )
                if not older:
                    return
                offset += sum(len(ins.bytes) for ins in older)
                yield older


def _states_address(record) -> bool:
    """Whether anything in an operand-model record follows from its address."""
    return (
        record.target is not None
        or record.pc_relative_target is not None
        or record.extras.pc_value is not None
        or any(immediate.resolved_address is not None for immediate in record.immediates)
        or any(
            access is not None and access.pc_relative_address is not None
            for access in (*record.memory, record.address_operand)
        )
    )


def _record_at(template, address: int):
    """A copy of an operand-model record at another address.

    ``dataclasses.replace`` runs the checks of a new record again, which costs
    eight times as much, and the fields it would check are the same objects.
    """
    record = object.__new__(type(template))
    record.__dict__.update(template.__dict__)
    record.__dict__["address"] = address
    return record


def _share_parts(record, parts: dict) -> None:
    """Make equal register lists, accesses and extras of records one object."""
    for name in ("regs_read", "regs_written", "memory", "extras"):
        part = getattr(record, name)
        if part in parts or len(parts) < _MAX_TEMPLATES:
            record.__dict__[name] = parts.setdefault(part, part)


def _records_from_templates(
    decoded: Iterable[list], triple: str, mode: str | None, templates: dict
) -> Iterator:
    """The operand-model records of structured instructions, in order.

    Code repeats a small number of encodings. A record that states no address
    is built once, and each further instruction with the same bytes and text
    gets a copy that shares everything but the address.
    """
    from blint.lib.memsafe.isa.structured import build_instructions
    from blint.lib.memsafe.isa.x86_parser import apply_x86_prefix_records

    parts: dict = {}
    previous = None
    for chunk in decoded:
        for ins in chunk:
            key = (triple, mode, bytes(ins.bytes), ins.assembly)
            template = templates.get(key)
            if template is not None:
                record = _record_at(template, ins.address)
            else:
                record = build_instructions([(ins, mode)], arch=triple, mode=mode)[0]
                _share_parts(record, parts)
                if len(templates) < _MAX_TEMPLATES and not _states_address(record):
                    templates[key] = record
            if previous is not None and previous.mnemonic == "lock":
                record = apply_x86_prefix_records([previous, record])[1]
            yield record
            previous = record


def _operand_model_records(
    truncated_instr_list: list,
    *,
    instance_for,
    arm32_line_modes: list[str | None] | None,
    default_mode: str | None,
    pre_v8_for=None,
    templates: dict | None = None,
) -> list:
    """Operand-model records aligned one to one with a truncated listing.

    Each contiguous run of the listing (a data island such as an ARM32
    ``$d`` span splits the runs) is re-decoded through the structured
    builder with the nyxstone instance that produced the listing, so the
    records carry the same boundaries and per-instruction modes.
    ``instance_for(mode)`` names that instance (and its triple) for the
    run's instruction set state. An instruction whose record does not line
    up with the listing (a run the structured decoder stops early on, or
    a record that covers different bytes) gets a not-parsed record, so the
    graph ends a block there and says it is incomplete instead of
    inventing boundaries. ``pre_v8_for(instance)``, when given, names the
    ARM32 instance without the ARMv8 features that the listing fell back to
    for a word the main instance rejects (see ``_disassemble_arm32_span``);
    the records follow the same fallback and carry on past that word.
    ``templates`` keeps records for reuse across the functions of one binary
    (see ``_records_from_templates``).
    """
    if not truncated_instr_list:
        return []
    from blint.lib.memsafe.isa.decode import normalize_arch
    from blint.lib.memsafe.isa.model import Instruction
    from blint.lib.memsafe.isa.structured import build_instructions

    records: list = []
    run: list = []
    run_mode = None
    line_modes = (
        arm32_line_modes
        if arm32_line_modes and len(arm32_line_modes) == len(truncated_instr_list)
        else None
    )

    def flush() -> None:
        if not run:
            return
        instance, triple = instance_for(run_mode)
        fallback = pre_v8_for(instance) if (pre_v8_for and instance is not None) else None
        decoded = _structured_chunks(instance, run, fallback)
        if normalize_arch(triple) in _TEMPLATE_ISAS:
            built = _records_from_templates(
                decoded, triple, run_mode, {} if templates is None else templates
            )
        else:
            built = iter(
                build_instructions(
                    ((ins, run_mode) for chunk in decoded for ins in chunk),
                    arch=triple,
                    mode=run_mode,
                )
            )
        candidate = next(built, None)
        for instruction in run:
            while candidate is not None and candidate.address < instruction.address:
                candidate = next(built, None)
            record = candidate
            if (
                record is None
                or record.address != instruction.address
                or record.bytes != bytes(instruction.bytes)
            ):
                mnemonic, _, operands = str(instruction.assembly).strip().partition(" ")
                record = Instruction.not_parsed(
                    address=instruction.address,
                    size=len(instruction.bytes),
                    raw_bytes=bytes(instruction.bytes),
                    mnemonic=mnemonic,
                    operand_text=operands.strip(),
                    arch=triple,
                    detail="structured decode does not match the listing",
                    isa_mode=run_mode,
                    source="structured",
                )
            records.append(record)
        run.clear()

    for index, instruction in enumerate(truncated_instr_list):
        previous = truncated_instr_list[index - 1] if index else None
        contiguous = (
            previous is not None
            and instruction.address == previous.address + len(previous.bytes)
        )
        mode = (line_modes[index] or default_mode) if line_modes else None
        if run and (not contiguous or mode != run_mode):
            flush()
        if not run:
            run_mode = mode
        run.append(instruction)
    flush()
    return records


_ADR_OPERAND_RE = re.compile(r"^\s*([a-z]\d+)\s*,\s*#?\s*(-?(?:0x[0-9a-fA-F]+|\d+))")
_PC_REGISTER_FAMILIES = ("rip", "pc")


def _slot_of_access(base: "int | LayoutPage", access) -> int | None:
    """The address an access reaches from the page or address in its base register.

    In an unlinked object the register holds the page of a symbol, and the
    operand the low 12 bits of an address. Neither is a number on its own.
    """
    part = access.layout_part
    if not isinstance(base, int):
        return base.address_with(part) if part is not None else None
    return base + int(access.displacement or 0) if part is None else None


def _track_slot_load(
    record,
    carriers: dict[str, int],
    address_registers: "dict[str, int | LayoutPage] | None" = None,
) -> None:
    """Remember the import slot a pc-relative or page-relative load fills.

    ``mov rax, qword ptr [rip + X]`` reads the GOT slot at X into rax;
    a following ``call rax`` names its callee from that slot. On AArch64
    ``adrp x8, page`` followed by ``ldr x8, [x8, #off]`` computes the
    slot address across two instructions, and a following ``blr x8``
    names it the same way. Only a single full-width read into a single
    register counts, and any other write to the register forgets the
    slot it carried.
    """
    from blint.lib.memsafe.isa.model import MemoryDirection

    mnemonic = str(getattr(record, "mnemonic", "") or "").lower()
    if address_registers is not None and mnemonic in ("adrp", "adr"):
        for reg in record.regs_written:
            carriers.pop(reg.family, None)
            address_registers.pop(reg.family, None)
        written = [w for w in record.regs_written if w.width >= 32 and not w.implicit]
        match = _ADR_OPERAND_RE.match(str(getattr(record, "operand_text", "") or ""))
        if len(written) == 1 and match:
            immediate = int(match.group(2), 0)
            address = int(getattr(record, "address", 0) or 0)
            page = (address & ~0xFFF) if mnemonic == "adrp" else address
            operand = record.address_operand
            part = operand.layout_part if operand is not None else None
            address_registers[written[0].family] = part or page + immediate
        return
    if address_registers is not None:
        reads = [
            access
            for access in record.memory
            if access.direction == MemoryDirection.READ
            and access.index is None
            and access.base is not None
            and access.base.family in address_registers
        ]
        if len(reads) == 1:
            slot = _slot_of_access(address_registers[reads[0].base.family], reads[0])
            for reg in record.regs_written:
                carriers.pop(reg.family, None)
                address_registers.pop(reg.family, None)
            written = [w for w in record.regs_written if w.width >= 32 and not w.implicit]
            if len(written) == 1 and slot is not None:
                carriers[written[0].family] = slot
            return
    if mnemonic == "mov" and not record.memory:
        # A full-width register copy (``mov rax, rbx`` before ``jmp rax``,
        # ``mov x16, x19``) hands the slot the source carried to the copy.
        sources = [r for r in record.regs_read if not r.implicit]
        targets = [w for w in record.regs_written if not w.implicit]
        carried = (
            carriers.get(sources[0].family)
            if len(sources) == 1
            and len(targets) == 1
            and sources[0].width >= 32
            and sources[0].width == targets[0].width
            else None
        )
        for reg in record.regs_written:
            carriers.pop(reg.family, None)
            if address_registers is not None:
                address_registers.pop(reg.family, None)
        if carried is not None:
            carriers[targets[0].family] = carried
        return
    for reg in record.regs_written:
        carriers.pop(reg.family, None)
        if address_registers is not None:
            address_registers.pop(reg.family, None)
    reads = [
        access
        for access in record.memory
        if access.direction == MemoryDirection.READ
        and access.pc_relative_address is not None
        and access.index is None
        and (access.base is None or access.base.family in _PC_REGISTER_FAMILIES)
    ]
    if len(reads) != 1:
        return
    written = [w for w in record.regs_written if w.width >= 32 and not w.implicit]
    if len(written) == 1:
        carriers[written[0].family] = reads[0].pc_relative_address


def import_name_of_call_or_carrier(record, carriers: dict[str, int], import_name_lookup: dict, thumb: bool = False):
    """The import a call reaches, through its own slot or a loaded register.

    A shared library reaches an import in two forms: the slot named in
    the call itself (``call [rip+X]``) and a register the slot was
    loaded into (``mov rax, [rip+X]`` then ``call rax``). The second
    form names its callee the way the first does, from the slot the
    register carried when nothing else had overwritten it.
    """
    from blint.lib.call_names import lookup_address
    from blint.lib.memsafe.isa.model import InstructionKind, MemoryDirection

    found = import_name_of_call(record, import_name_lookup, thumb)
    if found is not None or record.target is not None:
        return found
    if record.kind not in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL, InstructionKind.INDIRECT_JUMP):
        return None
    if any(access.direction is MemoryDirection.READ for access in record.memory):
        # The call reads its target through memory, so the register holds
        # a memory address rather than the target the load itself named.
        return None
    for reg in record.regs_read:
        slot = carriers.get(reg.family)
        if slot is not None:
            found = lookup_address(import_name_lookup, slot, thumb=thumb)
            if found is not None:
                return found
    return None


# The registers every C calling convention of an architecture preserves
# across a call: System V and Win64 both keep rbx, rbp and r12-r15; cdecl,
# stdcall and fastcall keep ebx, esi, edi and ebp; AAPCS64 (Linux, Apple
# and Windows alike) keeps x19-x28; AAPCS32 keeps r4-r11.
_CARRIER_CALLEE_SAVED = {
    "x86_64": frozenset({"rbx", "rbp", "r12", "r13", "r14", "r15"}),
    "i386": frozenset({"ebx", "esi", "edi", "ebp"}),
    "aarch64": frozenset(f"x{i}" for i in range(19, 29)),
    "arm32": frozenset(f"r{i}" for i in range(4, 12)),
}
# Win64 also preserves rdi and rsi (Microsoft Learn, "x64 ABI conventions":
# RBX, RBP, RDI, RSI, RSP and R12-R15 are nonvolatile). A lookup built from
# PE import tables marks the image as one that follows it.
_WIN64_CARRIER_CALLEE_SAVED = _CARRIER_CALLEE_SAVED["x86_64"] | {"rdi", "rsi"}
_PE_IMPORT_SOURCES = frozenset({"import_table", "delay_load"})


def _default_carrier_callee_saved(records, import_name_lookup) -> "frozenset[str]":
    """The registers a call preserves for these records, from the arch and image."""
    from blint.lib.memsafe.isa.decode import normalize_arch

    arch = normalize_arch(str(getattr(records[0], "arch", "") or "")) if records else None
    if arch == "x86_64" and any(
        getattr(found, "source", "") in _PE_IMPORT_SOURCES
        for found in (import_name_lookup or {}).values()
    ):
        return _WIN64_CARRIER_CALLEE_SAVED
    return _CARRIER_CALLEE_SAVED.get(arch or "", frozenset())


_SURFACED_DISCOVERIES = frozenset({"callsite", "prologue", "pdata-gap", "import-thunk"})


def _thunk_run_sizes(thunks: dict, arch_target: str) -> dict[int, int]:
    """The import thunks that start where the previous thunk ends, with sizes.

    A lone jump through an import slot may be a tail call that ends a function.
    A second one right behind it is a thunk of its own. x86 thunks are one
    six-byte jump and AArch64 thunks are three instructions.
    """
    lower_arch = arch_target.lower()
    size = 12 if "aarch64" in lower_arch or "arm64" in lower_arch else 6
    return {address: size for address in thunks if address - size in thunks}


def _pe_function_extents(metadata: dict) -> list[tuple[int, int]]:
    """Image-relative ``[start, end)`` ranges of the PE functions with a known end.

    Fragments count too, so the code of a joined fragment is not a gap.
    """
    extents = []
    for key in ("functions", "exception_functions", "exceptions"):
        for entry in metadata.get(key) or []:
            with contextlib.suppress(TypeError, ValueError):
                start = int(entry.get("address") or entry.get("rva_start"), 16)
                if entry.get("rva_end"):
                    end = int(entry["rva_end"], 16)
                else:
                    end = start + int(entry.get("size") or 0)
                if end > start:
                    extents.append((start, end))
    return extents


def _mips_entry_values(records, gp_base: int | None) -> dict[str, int]:
    """The register values MIPS PIC code starts from, by model family.

    ``$t9`` (family r25) carries the callee's own address on entry, the
    duty the caller owes this ABI and the seed the prologue's ``gp``
    computation adds to; ``$gp`` holds the module's ``_gp``, which
    ``gp_base`` states. Empty for other architectures and for a MIPS
    binary with no GOT to anchor ``$gp`` on.
    """
    if not records:
        return {}
    from blint.lib.memsafe.isa.decode import normalize_arch

    if normalize_arch(str(getattr(records[0], "arch", "") or "")) not in ("mips32", "mips64"):
        return {}
    values: dict[str, int] = {"r25": int(getattr(records[0], "address", 0) or 0)}
    if gp_base:
        values["gp"] = int(gp_base)
    return values


def _track_mips_values(record, values: dict[str, int], carriers: dict[str, int]) -> None:
    """Follow the MIPS register values a record computes, and name its slots.

    ``lui`` writes the shifted immediate the model stores, the add and
    move forms combine the values their sources carry, and every other
    write of a tracked register forgets it. A load of one full word
    through a register whose value is known reads a GOT slot the binary
    may name: the slot address rides on ``carriers`` for the ``jalr``
    that calls through it, the way the pc-relative carriers do. The
    prologues that pass their computed ``$gp`` through a frame slot and
    load it back lose the thread there, and the calls past that reload
    run under the conservative effect: a slot's bytes the tracker
    cannot account for name no call.
    """
    from blint.lib.memsafe.isa.model import MemoryDirection

    mnemonic = str(getattr(record, "mnemonic", "") or "").lower()
    if not record.parsed:
        return
    written = [w for w in record.regs_written if not w.implicit and w.width >= 32]
    reads = [r for r in record.regs_read if not r.implicit]
    result: int | None = None
    if mnemonic == "lui" and len(written) == 1 and record.immediates:
        result = int(record.immediates[0].value)
    elif mnemonic in ("addiu", "daddiu", "addi", "daddi") and len(written) == 1 and record.immediates and reads:
        base = values.get(reads[0].family)
        if base is not None:
            result = (base + int(record.immediates[-1].value)) & 0xFFFFFFFFFFFFFFFF
    elif mnemonic in ("addu", "daddu", "add", "dadd") and len(written) == 1 and len(reads) >= 2:
        first, second = values.get(reads[0].family), values.get(reads[1].family)
        if first is not None and second is not None:
            result = (first + second) & 0xFFFFFFFFFFFFFFFF
    elif mnemonic == "li" and len(written) == 1 and record.immediates:
        result = int(record.immediates[-1].value)
    elif mnemonic == "move" and len(written) == 1 and len(reads) == 1:
        result = values.get(reads[0].family)
    if result is not None:
        values[written[0].family] = result
    else:
        for reg in written:
            values.pop(reg.family, None)
        if mnemonic in ("ld", "lw") and len(written) == 1 and len(record.memory) == 1:
            access = record.memory[0]
            base = values.get(access.base.family) if access.base is not None else None
            if (
                access.direction is MemoryDirection.READ
                and access.index is None
                and base is not None
                and written[0].width == access.width * 8
            ):
                carriers[written[0].family] = (base + access.displacement) & 0xFFFFFFFFFFFFFFFF


def import_names_of_calls(
    records,
    import_name_lookup: dict,
    thumb: bool = False,
    callee_saved: "frozenset[str] | None" = None,
    mips_gp_base: int | None = None,
) -> "dict[int, ImportName]":
    """The import at every call record's address, register-carried forms included.

    The per-address import name the engine's context carries: a call that
    lands on a stub or reads its target from a named slot, and a call
    whose target a pc-relative load fetched from such a slot. The
    register that carries the slot is tracked in address order, which is
    the order the compiler emits the load and the call in.

    A call returns to the next instruction on the same path, and the
    registers the convention preserves still hold the slot they carried,
    so a slot loaded once into a callee-saved register names every later
    call through it (an optimiser hoists ``mov rbx, [rip+IAT]`` above two
    ``call rbx``). ``callee_saved`` names those registers; None reads the
    set the records' architecture preserves, Win64's when the lookup came
    from PE import tables. Any other control transfer, and an instruction
    a branch in the function targets, starts a path on which no carried
    register is known.

    MIPS names its calls the same way through ``mips_gp_base``: position-
    independent code loads the call's GOT slot into a register with
    ``ld rd, disp($gp)`` (or through a register the prologue built from
    ``$t9``), and ``jalr rd`` calls through it. The tracker seeds ``$t9``
    with the function's own address, the caller's duty on this ABI, and
    ``$gp`` with the value ``mips_gp_base`` states, then follows the
    arithmetic the prologue runs, so the load's slot address is known
    where the seed and the code agree. A value a path merge or a call
    could have changed is dropped, and an address the lookup does not
    name leaves the call unnamed.
    """
    from blint.lib.memsafe.isa.model import InstructionKind

    records = list(records)
    if callee_saved is None:
        callee_saved = _default_carrier_callee_saved(records, import_name_lookup)
    branch_targets = {
        record.target
        for record in records
        if record.kind
        in (InstructionKind.JUMP, InstructionKind.COND_BRANCH, InstructionKind.INDIRECT_JUMP)
        and record.target is not None
    }
    names: dict[int, ImportName] = {}
    carriers: dict[str, int] = {}
    address_registers: dict[str, int | LayoutPage] = {}
    mips_values = _mips_entry_values(records, mips_gp_base)
    for record in records:
        if record.address in branch_targets:
            carriers.clear()
            address_registers.clear()
            mips_values.clear()
        _track_slot_load(record, carriers, address_registers)
        _track_mips_values(record, mips_values, carriers)
        found = import_name_of_call_or_carrier(record, carriers, import_name_lookup, thumb)
        if found is not None:
            names[record.address] = found
        if record.kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL):
            # The call returns here on the same path; only the registers the
            # callee preserves keep what they carried. The tracker's own
            # values drop what a call could change ($t9 is caller-saved),
            # so a later prologue cannot add a stale address into a slot.
            mips_values.pop("r25", None)
            for table in (carriers, address_registers):
                for family in [family for family in table if family not in callee_saved]:
                    del table[family]
        elif record.kind is not InstructionKind.OTHER:
            # The next instruction is on another path, where no register
            # keeps the value this block loaded.
            carriers.clear()
            address_registers.clear()
    return names


def import_name_of_call(record, import_name_lookup: dict, thumb: bool):
    """The import a call lands on, or None when the import tables name none.

    Only an address the binary's own import tables name counts: the stub
    a direct call lands on, or the slot (GOT, IAT) an indirect call reads
    its target from. A local function whose name resembles a library
    function is never named here.
    """
    from blint.lib.call_names import lookup_address
    from blint.lib.memsafe.isa.model import InstructionKind, MemoryDirection

    if not record.parsed:
        return None
    address = None
    if record.kind == InstructionKind.CALL:
        address = record.target
    elif record.kind in (InstructionKind.INDIRECT_CALL, InstructionKind.INDIRECT_JUMP):
        # The slot read; an x86 call also lists the return-address push.
        # A jump through an import slot (``jmp [rip+__imp_free]``) is the
        # tail call a PE toolchain emits for an import.
        reads = [
            access
            for access in record.memory
            if access.direction == MemoryDirection.READ and access.index is None
        ]
        if len(reads) == 1:
            access = reads[0]
            if access.pc_relative_address is not None:
                address = access.pc_relative_address
            elif access.base is None:
                address = access.displacement
    if address is None:
        return None
    return lookup_address(import_name_lookup, address, thumb=thumb)


def fill_noreturn_calls(
    model_records: list, import_name_lookup: dict, thumb: bool
) -> None:
    """Mark the calls the import tables name as no-return.

    Only a call :func:`import_name_of_call` names counts, so a local
    function whose name resembles a no-return library function is never
    evidence. The model's ``noreturn`` field is reserved for this, and
    the block graph drops the fall-through edge of an unconditional call
    marked here.
    """
    from blint.lib.call_names import is_noreturn_import
    from blint.lib.memsafe.isa.model import InstructionKind

    carriers: dict[str, int] = {}
    address_registers: dict[str, int | LayoutPage] = {}
    for index, record in enumerate(model_records):
        _track_slot_load(record, carriers, address_registers)
        import_name = import_name_of_call_or_carrier(record, carriers, import_name_lookup, thumb)
        if import_name is not None and is_noreturn_import(import_name):
            model_records[index] = replace(record, noreturn=True)
        if record.kind is not InstructionKind.OTHER:
            carriers.clear()
            address_registers.clear()


def _graph_has_loop(cfg: dict, printed_has_loop: bool) -> bool:
    """Whether the function loops, with the block graph as the authority.

    A back edge is a loop even in a partial graph. The absence of one only
    means something when the graph is complete and reaches every block;
    otherwise the answer read from the printed branches stands.
    """
    if cfg.get("loop_count", 0) > 0:
        return True
    if cfg.get("complete") and not cfg.get("unreachable_block_count"):
        return False
    return printed_has_loop


def disassemble_functions(
    parsed_obj,
    metadata: dict,
    arch_target: str = "",
    cpu: str = "",
    features: str = "",
    immediate_style: int = 0,
    code_ranges: list[CodeRange] | None = None,
    range_kind: str = "",
    layout=None,
) -> dict:
    """
    Disassembles functions found in the metadata dictionary using Nyxstone.
    Retrieves section content directly from the parsed_obj.

    Args:
        parsed_obj: The original lief parsed object (lief.ELF.Binary, lief.PE.Binary, lief.MachO.Binary).
        metadata (dict): The metadata dictionary containing parsed binary info (for function addresses/names).
        arch_target (str): The LLVM target triple or architecture (e.g., "x86_64", "aarch64").
        cpu (str): The LLVM CPU specifier (optional).
        features (str): The LLVM feature string (optional).
        immediate_style (int): IntegerBase enum value for immediate printing style (0=Dec, 1=HexPrefix, 2=HexSuffix).
        code_ranges (list): Sorted ``(start, end, kind)`` address ranges naming
            the instruction set of each code region (a hybrid image's split).
            When given together with ``range_kind``, only functions inside a
            range of that kind are decoded: this call decodes one instruction
            set of the image and the caller runs it again for the others.
        range_kind (str): The kind of ``code_ranges`` this call owns.
        layout (CoffImage): Given when ``parsed_obj`` is the layout of a COFF
            object. It knows which numbers in the code are addresses.

    Returns:
        dict: A dictionary mapping function names/addresses to their disassembly results.
    """
    disassembly_results: dict = {}
    if not NYXSTONE_AVAILABLE:
        LOG.debug("Nyxstone is not available. Cannot perform disassembly.")
        return disassembly_results
    if not arch_target:
        arch_target = str(metadata.get("llvm_target_tuple") or "")
    arch_target = (arch_target or "").strip()
    if not _has_supported_nyxstone_target(arch_target):
        LOG.debug(
            "Skipping disassembly because the LLVM target triple is missing or has an unknown architecture: %s",
            arch_target or "<empty>",
        )
        return disassembly_results
    # MIPS names its imported calls through the GOT layout, so the $gp base
    # the loads are relative to is resolved once for the whole binary.
    mips_gp_base = None
    if "mips" in arch_target.lower():
        with contextlib.suppress(Exception):
            from blint.lib.call_names import mips_gp_base as _mips_gp_base

            mips_gp_base = _mips_gp_base(parsed_obj)
    features = _merge_features(_default_disassembly_features(arch_target), features)
    # Nyxstone's LLVM backend only supports the ELF object format, so MachO and
    # PE triples must be remapped to an ELF-compatible triple for initialization.
    # The original arch_target is retained for the architecture-specific decode
    # heuristics below (and isinstance(parsed_obj, ...) format checks).
    nyxstone_triple = _to_nyxstone_triple(arch_target)
    if not cpu:
        if "mips" in arch_target.lower():
            cpu = mips_cpu_from_elf(parsed_obj)
        elif not cpu:
            cpu = decode_cpu_for_arch(arch_target)
    try:
        LOG.debug(
            f"Attempting to disassemble functions using Nyxstone for target: {arch_target}"
            f" (nyxstone triple: {nyxstone_triple})"
        )
        nyxstone_instance = Nyxstone(
            target_triple=nyxstone_triple,
            cpu=cpu,
            features=features,
            immediate_style=immediate_style,
        )
    except ValueError as e:
        LOG.error(f"Failed to initialize Nyxstone for target '{nyxstone_triple}': {e}")
        return disassembly_results
    mips16_nyxstone_instance = None
    micromips_nyxstone_instance = None
    is_mips = "mips" in arch_target.lower()
    if is_mips:
        try:
            mips16_features = (features + ",+mips16").strip(",")
            mips16_nyxstone_instance = Nyxstone(
                target_triple=nyxstone_triple,
                cpu=cpu,
                features=mips16_features,
                immediate_style=immediate_style,
            )
        except ValueError as e:
            LOG.warning(
                f"Failed to initialize MIPS16 disassembler, fallback will be unavailable: {e}"
            )
        try:
            micromips_features = (features + ",+micromips").strip(",")
            micromips_nyxstone_instance = Nyxstone(
                target_triple=nyxstone_triple,
                cpu=cpu,
                features=micromips_features,
                immediate_style=immediate_style,
            )
        except ValueError as e:
            LOG.warning(f"Failed to initialize microMIPS disassembler: {e}")
    # 32-bit ARM binaries mix ARM and Thumb functions (and NDK-built
    # armeabi-v7a code is mostly Thumb), so a second instance decodes the
    # other instruction set state; per-function mode selection happens in the
    # worklist loop below.
    arm32_thumb_nyxstone_instance = None
    # The pre-v8 instances of each state, keyed by the id of the instance
    # they back up (see ARM32_PRE_V8_FEATURES).
    arm32_pre_v8_instances: dict[int, object] = {}
    is_arm32 = _is_arm32_target(arch_target)
    if is_arm32:
        arm_triple, thumb_triple = _arm32_mode_triples(nyxstone_triple)
        arm_state_triple = nyxstone_triple
        if thumb_triple != nyxstone_triple:
            try:
                arm32_thumb_nyxstone_instance = Nyxstone(
                    target_triple=thumb_triple,
                    cpu=cpu,
                    features=features,
                    immediate_style=immediate_style,
                )
                # The ARM-state instance must also come from the decode-capable
                # v7 spelling: nyxstone accepts the plain ``arm-`` tuple but
                # then fails core instructions (bx lr) mid-stream.
                nyxstone_instance = Nyxstone(
                    target_triple=arm_triple,
                    cpu=cpu,
                    features=features,
                    immediate_style=immediate_style,
                )
                arm_state_triple = arm_triple
            except ValueError as e:
                LOG.warning(
                    f"Failed to initialize Thumb disassembler for '{thumb_triple}', "
                    f"ARM-mode fallback only: {e}"
                )
        pre_v8_features = _merge_features(features, ARM32_PRE_V8_FEATURES)
        for state_instance, state_triple in (
            (nyxstone_instance, arm_state_triple),
            (arm32_thumb_nyxstone_instance, thumb_triple),
        ):
            if state_instance is None:
                continue
            with contextlib.suppress(ValueError):
                arm32_pre_v8_instances[id(state_instance)] = Nyxstone(
                    target_triple=state_triple,
                    cpu=cpu,
                    features=pre_v8_features,
                    immediate_style=immediate_style,
                )
    arm32_mapping_modes = _arm32_mapping_symbol_modes(parsed_obj) if is_arm32 else {}
    arm32_function_symbols: set[int] = set()
    if is_arm32:
        for entry in metadata.get("symtab_symbols") or ():
            if not isinstance(entry, dict) or not entry.get("is_function"):
                continue
            value = entry.get("value")
            try:
                address = int(value, 16) if isinstance(value, str) else int(value or 0)
            except (TypeError, ValueError):
                continue
            if address:
                arm32_function_symbols.add(address & ~1)
    # Call evidence grows during the worklist pass (a decoded function states
    # its targets' modes); pointer evidence is static, from data words. Both
    # only ever name functions the discovery pass already found.
    arm32_call_modes: dict[int, str] = {}
    arm32_pointer_modes: dict[int, str] = {}
    # Resolve MachO import slot/stub addresses once and surface them on the
    # metadata so the callgraph builder can classify these as external import
    # edges instead of misattributing them to internal range-containment nodes.
    if isinstance(parsed_obj, lief.MachO.Binary) and "import_call_addresses" not in metadata:
        metadata["import_call_addresses"] = build_macho_import_address_map(parsed_obj)
    addr_to_name_map = build_addr_to_name_map(metadata, parsed_obj)
    # The CFG names no-return calls from the binary's own import and stub
    # tables only; a local function's name never names it.
    import_name_lookup: dict = {}
    with contextlib.suppress(Exception):
        from blint.lib.call_names import call_name_lookup

        import_name_lookup = call_name_lookup(parsed_obj, metadata)
    cfg_memory = _CfgMemoryView(parsed_obj)
    landing_pads = read_landing_pads(parsed_obj) if isinstance(parsed_obj, lief.ELF.Binary) else None
    if landing_pads is not None:
        metadata["exception_tables"] = landing_pads.summary()
    record_templates: dict = {}
    # An architecture the operand model does not cover gets no block
    # graph; the function record states cfg_not_modelled instead of
    # running under another architecture's rules.
    from blint.lib.memsafe.isa.decode import CFG_MODELLED_ISAS, normalize_arch

    cfg_model_supported = normalize_arch(arch_target) in CFG_MODELLED_ISAS
    cfg_thumb_triple = None
    if is_arm32:
        with contextlib.suppress(Exception):
            cfg_thumb_triple = _arm32_mode_triples(nyxstone_triple)[1]

    def _cfg_instance_for(mode: str | None) -> tuple:
        """The disassembler (and its triple) that decoded one mode's runs."""
        if mode == "thumb" and arm32_thumb_nyxstone_instance is not None:
            return arm32_thumb_nyxstone_instance, cfg_thumb_triple or arch_target
        return used_nyxstone_instance, used_nyxstone_triple

    all_func_addrs = []
    for func_list_key in FUNCTION_SYMBOLS:
        for func_entry in metadata.get(func_list_key, []):
            # ARM32 mapping symbols are mode labels, not function starts;
            # symtab buckets carry them, and letting them into this set
            # truncates the size-less windows at every literal pool.
            if is_arm32 and _ARM32_MAPPING_SYMBOL_RE.match(func_entry.get("name") or ""):
                continue
            if str(func_entry.get("name") or "").startswith(_LOCAL_LABEL_PREFIX):
                continue
            if func_entry.get("fragment_of"):
                continue
            addr_str = func_entry.get("address") or func_entry.get("rva_start")
            if addr_str:
                try:
                    addr = int(addr_str, 16)
                    # ARM32 identity is the aligned address: symbols carry
                    # the Thumb bit in st_value, resolved call targets do
                    # not, and mixing the two makes every Thumb callee look
                    # unknown to promotion and the window index.
                    addr = addr & ~1 if is_arm32 else addr
                    # A range-filtered run (one instruction set of a hybrid
                    # image) leaves the other kinds' starts to those runs;
                    # their addresses would decode as garbage here.
                    if code_ranges and code_range_kind(code_ranges, addr) != range_kind:
                        continue
                    all_func_addrs.append(addr)
                except ValueError:
                    pass
    # A thunk that directly follows another one, and its size in bytes.
    thunk_run_sizes: dict[int, int] = {}
    if isinstance(parsed_obj, lief.PE.Binary):
        # Import thunks carry no symbol and often sit straight after the last
        # function; a thunk something branches to is a routine boundary.
        # Stored PE function addresses are image-relative.
        with contextlib.suppress(Exception):
            from blint.lib.call_names import pe_import_slots, pe_thunk_names, pe_thunk_starts

            imagebase = int(parsed_obj.optional_header.imagebase)
            thunks = pe_thunk_names(parsed_obj, pe_import_slots(parsed_obj))
            thunk_addrs = [address - imagebase for address in pe_thunk_starts(parsed_obj, thunks)]
            run_sizes = _thunk_run_sizes(thunks, arch_target)
            thunk_run_sizes = {
                address - imagebase: size for address, size in run_sizes.items()
            }
            thunk_addrs += thunk_run_sizes
            if code_ranges:
                thunk_addrs = [
                    addr
                    for addr in thunk_addrs
                    if code_range_kind(code_ranges, addr) == range_kind
                ]
            all_func_addrs.extend(thunk_addrs)
    all_func_addrs_sorted = sorted(set(all_func_addrs))
    if is_arm32:
        arm32_pointer_modes = _arm32_data_pointer_modes(parsed_obj, set(all_func_addrs_sorted))
    # Call targets render as absolute virtual addresses, while stored function
    # addresses are image-relative for PE. Mach-O function metadata is
    # normalized to the virtual space where the list is built, so its
    # stored space *is* the virtual space and the rebase delta is zero. All
    # discovery work below happens in stored space, so executable ranges are
    # rebased once here.
    imagebase = 0
    if isinstance(parsed_obj, lief.PE.Binary):
        imagebase = int(parsed_obj.optional_header.imagebase)
    exec_ranges_true = executable_ranges(parsed_obj)
    exec_ranges_stored = [(start - imagebase, end - imagebase) for start, end in exec_ranges_true]
    addr_to_index = {addr: i for i, addr in enumerate(all_func_addrs_sorted)}
    base_delta = 0
    if isinstance(parsed_obj, lief.ELF.Binary):
        code_segment = None
        for seg in parsed_obj.segments:
            if seg.type == lief.ELF.Segment.TYPE.LOAD and seg.has(lief.ELF.Segment.FLAGS.X):
                code_segment = seg
                break
        if code_segment and all_func_addrs_sorted:
            min_func_addr = all_func_addrs_sorted[0]
            # The delta is a hypothesis that symbol addresses live in a foreign
            # space offset from LIEF's virtual addresses. It is only supported
            # when the lowest function address is not executable memory in its
            # own right: "lowest function above the X segment start" is the
            # normal layout of any binary whose first symbol is not exactly at
            # the segment start, and shifting those reads decodes a *different
            # function's* bytes (x86 decodes almost anything, so the wrong read
            # succeeds and the correct one is never tried).
            # One stray low address is not evidence either: LIEF reports a
            # nameless "function" at 0x1 for gcc MIPS64 builds, and shifting
            # every read by -1 decoded each function from the wrong byte. The
            # shift must put more function starts into executable memory than
            # the unshifted addresses already are.
            candidate_delta = code_segment.virtual_address - min_func_addr
            if (
                code_segment.virtual_address != min_func_addr
                and not _addr_in_exec_ranges(min_func_addr, exec_ranges_true)
                and sum(
                    _addr_in_exec_ranges(addr + candidate_delta, exec_ranges_true)
                    for addr in all_func_addrs_sorted
                )
                > sum(
                    _addr_in_exec_ranges(addr, exec_ranges_true) for addr in all_func_addrs_sorted
                )
            ):
                base_delta = candidate_delta
                LOG.debug(
                    f"Detected address delta. LIEF VA: {hex(code_segment.virtual_address)}, Symbol VA: {hex(min_func_addr)}. Applying delta: {hex(base_delta)}"
                )
    inst_count = 0
    num_failures = 0
    num_success = 0
    all_funcs = []
    for func_list_key in FUNCTION_SYMBOLS:
        if _should_skip_symbol_list_for_disassembly(parsed_obj, func_list_key):
            continue
        bucket = metadata.get(func_list_key, [])
        if is_arm32:
            bucket = [
                entry
                for entry in bucket
                if not _ARM32_MAPPING_SYMBOL_RE.match(entry.get("name") or "")
            ]
        bucket = [
            entry
            for entry in bucket
            if not str(entry.get("name") or "").startswith(_LOCAL_LABEL_PREFIX)
            and not entry.get("fragment_of")
        ]
        if code_ranges:
            kept = []
            for entry in bucket:
                addr_str = entry.get("address") or entry.get("rva_start")
                try:
                    addr = int(addr_str, 16) if addr_str else None
                except ValueError:
                    addr = None
                if addr is None or code_range_kind(code_ranges, addr) == range_kind:
                    kept.append(entry)
            bucket = kept
        all_funcs.extend(bucket)
    # A binary whose symbol + unwind discovery produced almost nothing gets a
    # prologue scan so stripped Go ELF binaries and export-less PEs still gain
    # a function set; dense binaries are left untouched.
    if len(all_func_addrs_sorted) < PROLOGUE_SCAN_MIN_FUNCTIONS:
        prologue_addrs = find_prologue_candidates(parsed_obj, arch_target, exec_ranges_stored)
        known_addr_set = set(all_func_addrs_sorted)
        new_addrs = [a for a in prologue_addrs if a not in known_addr_set]
        if code_ranges:
            # Candidates outside this run's instruction set belong to another
            # run; decoding them here would read the wrong architecture.
            new_addrs = [a for a in new_addrs if code_range_kind(code_ranges, a) == range_kind]
        if new_addrs:
            LOG.debug(f"Prologue scan discovered {len(new_addrs)} candidate function starts.")
            all_func_addrs_sorted = sorted(known_addr_set | set(new_addrs))
            addr_to_index = {addr: i for i, addr in enumerate(all_func_addrs_sorted)}
            # Prologue discoveries feed the worklist directly; they surface in
            # metadata["discovered_functions"] after the loop, exactly like
            # call-site promotions, instead of mutating the function lists.
            all_funcs.extend(
                {
                    "name": f"sub_{a:x}",
                    "address": f"0x{a:x}",
                    "size": 0,
                    "discovered": "prologue",
                }
                for a in new_addrs
            )
    if isinstance(parsed_obj, lief.PE.Binary):
        # Leaf functions carry no .pdata entry; the padding-separated code in
        # the gaps between .pdata extents names their starts.
        gap_addrs = find_pe_gap_candidates(
            parsed_obj, arch_target, _pe_function_extents(metadata), set(all_func_addrs_sorted)
        )
        if code_ranges:
            gap_addrs = [a for a in gap_addrs if code_range_kind(code_ranges, a) == range_kind]
        if gap_addrs:
            all_func_addrs_sorted = sorted(set(all_func_addrs_sorted) | set(gap_addrs))
            addr_to_index = {addr: i for i, addr in enumerate(all_func_addrs_sorted)}
            all_funcs.extend(
                {
                    "name": f"sub_{a:x}",
                    "address": f"0x{a:x}",
                    "size": 0,
                    "discovered": "pdata-gap",
                }
                for a in gap_addrs
            )
    # Every thunk split off a run is listed, so that none of them drops out of
    # the disassembly with the end of the function before it.
    all_funcs.extend(
        {"name": f"sub_{a:x}", "address": f"0x{a:x}", "size": size, "discovered": "import-thunk"}
        for a, size in sorted(thunk_run_sizes.items())
        if not code_ranges or code_range_kind(code_ranges, a) == range_kind
    )
    macho_layout = (
        _macho_layout(parsed_obj) if isinstance(parsed_obj, lief.MachO.Binary) else None
    )
    non_code_names: dict[int, str] = {}
    visited_addrs = set()
    # Named symbol entries first (stable): several buckets can claim one
    # address (a dynsym FUNC and a nameless unwind-table row), and after
    # ARM32 alignment merges them into one identity the first processed
    # entry's name wins - it must be the real symbol, not the sub_ twin.
    if is_arm32:
        all_funcs.sort(
            key=lambda entry: (
                0 if entry.get("name") and not str(entry.get("name")).startswith("sub_") else 1
            )
        )
    # Worklist instead of a plain list so direct-call promotion can append
    # newly discovered functions; initial entries keep their existing order.
    worklist: deque = deque(all_funcs)
    promoted_count = 0
    known_starts = list(all_func_addrs_sorted)
    # The arbiter's plausibility score needs membership tests, not order.
    known_start_set = set(known_starts)
    # Sorted, non-overlapping extents of known code: unwind tables contribute
    # exact per-function sizes up front, and every completed disassembly adds
    # its own. Promotion treats these as the ground truth for what is already
    # a function body, so interior call targets are never promoted.
    disassembled_spans: list[tuple[int, int]] = []
    for discovered in metadata.get("discovered_functions") or []:
        with contextlib.suppress(TypeError, ValueError):
            size = int(discovered.get("size") or 0)
            if size > 0:
                disassembled_spans.append(
                    (int(discovered["address"], 16), int(discovered["address"], 16) + size)
                )
    disassembled_spans.sort()
    while worklist:
        func_entry = worklist.popleft()
        func_addr_str = func_entry.get("address") or func_entry.get("rva_start")
        if not func_addr_str:
            continue
        func_name = func_entry.get("name")
        try:
            original_func_addr = int(func_addr_str, 16)
        except ValueError:
            LOG.debug(
                f"Could not parse address '{func_addr_str}' for function '{func_name}'. Skipping."
            )
            continue
        # The raw address carries ARM32's Thumb parity evidence; identity,
        # windows and byte reads use the aligned address.
        arm32_raw_func_addr = original_func_addr
        if is_arm32:
            original_func_addr &= ~1
        if original_func_addr in visited_addrs:
            continue
        visited_addrs.add(original_func_addr)
        if not func_name:
            func_name = f"sub_{original_func_addr:x}"
        if isinstance(parsed_obj, lief.MachO.Binary) and _is_macos_system_symbol_name(func_name):
            continue
        # A decoded call into an address is evidence of code that a name in a
        # table is not.
        if (
            macho_layout
            and func_entry.get("discovered") != "callsite"
            and _macho_names_no_code(macho_layout, original_func_addr)
        ):
            non_code_names[original_func_addr] = func_name
            # A call decoded later may still promote the address.
            visited_addrs.discard(original_func_addr)
            continue
        func_addr = original_func_addr
        if (is_mips or is_arm32) and (func_addr & 1):
            func_addr = func_addr & ~1
        # ARM32: which instruction set state this function decodes in. A
        # mapping symbol naming a data island says the entry is not code at
        # all (a literal pool or jump table the symbol pipeline offered as a
        # function) and is skipped rather than decoded as garbage.
        arm32_mode = None
        arm32_data_spans: list[tuple[int, int]] = []
        arm32_section_modes: list[tuple[int, str]] = []
        if is_arm32:
            func_shndx = _arm32_section_for_address(parsed_obj, func_addr)
            if func_shndx is None and isinstance(parsed_obj, lief.ELF.Binary):
                # An exidx entry can name the inter-section padding after
                # .text; bytes in no section are not code and decoding them
                # reads into the neighbour section's stubs.
                LOG.debug(
                    f"Skipping '{func_name}' at {func_addr_str}: address lies in no section."
                )
                continue
            # Mapping labels are section-local; only this function's section
            # has a say in its modes and spans.
            arm32_section_modes = arm32_mapping_modes.get(func_shndx, [])
            # Synthetic sub_ names (the merge's readability rename for
            # nameless claims) are not symbol evidence: trusting them makes
            # even-aligned exidx rows decode as ARM and produces garbage.
            real_name = func_entry.get("name")
            if real_name and str(real_name).startswith("sub_"):
                real_name = None
            has_symbol = bool(real_name and not func_entry.get("discovered")) or bool(
                arm32_raw_func_addr & 1
            )
            arm32_mode, arm32_mode_source = _arm32_function_mode(
                arm32_raw_func_addr,
                arm32_section_modes,
                has_symbol=has_symbol,
                call_modes=arm32_call_modes,
                pointer_modes=arm32_pointer_modes,
            )
            if arm32_mode == "data":
                if func_addr in arm32_function_symbols:
                    # Some linkers leave a stale $d mapping state over generated
                    # code; a real STT_FUNC symbol at the entry is code evidence
                    # and the symbol's parity gives the mode.
                    arm32_mode = "thumb" if arm32_raw_func_addr & 1 else "arm"
                    arm32_mode_source = "symbol_parity"
                else:
                    LOG.debug(
                        f"Skipping '{func_name}' at {func_addr_str}: mapping symbol marks a data island."
                    )
                    continue
        size_to_disasm = (
            func_entry.get("size")
            or func_entry.get("function_length")
            or func_entry.get("length")
        )
        has_exact_size = True
        states_size = isinstance(size_to_disasm, int) and size_to_disasm > 0
        if not states_size:
            current_index = addr_to_index.get(func_addr)
            if current_index is not None and current_index + 1 < len(all_func_addrs_sorted):
                next_func_addr = all_func_addrs_sorted[current_index + 1]
                size_to_disasm = next_func_addr - func_addr
            elif is_arm32 and func_entry.get("discovered") == "callsite":
                # An ARM32 promoted mid-function entry: window to the next
                # known start (promotions included), never the 4096-byte
                # blind window that swallows the following functions whole.
                # Other architectures keep the blind window their KPI
                # baselines were calibrated against (measured: bounding
                # them here cost PE 48 direct edges).
                next_index = bisect.bisect_right(known_starts, func_addr)
                if next_index < len(known_starts):
                    size_to_disasm = known_starts[next_index] - func_addr
                else:
                    size_to_disasm = 4096
                has_exact_size = False
            else:
                size_to_disasm = 4096
                has_exact_size = False
            # A window measured to the next known start (or the blind
            # window) never runs past the code range the function starts
            # in: after the last function of Mach-O __text that would read
            # __stubs, __stub_helper and __cstring as code.
            range_end = _exec_range_end(func_addr, exec_ranges_stored)
            if range_end is not None and func_addr + size_to_disasm > range_end:
                size_to_disasm = range_end - func_addr
        if size_to_disasm <= 0:
            LOG.debug(f"Function '{func_name}' has a size of 0. Skipping.")
            continue
        claimed_size = size_to_disasm
        if size_to_disasm > MAX_DISASSEMBLY_WINDOW:
            # A declared size beyond any real function is a crafted header
            # claim; clamp it so the read (and the per-instruction objects
            # built from it) stay bounded.
            LOG.debug(
                f"Function '{func_name}' declares {size_to_disasm} bytes; "
                f"clamping the disassembly window to {MAX_DISASSEMBLY_WINDOW}."
            )
            size_to_disasm = MAX_DISASSEMBLY_WINDOW
            has_exact_size = False
        func_addr_va = func_addr
        if isinstance(parsed_obj, lief.PE.Binary):
            func_addr_va = func_addr + imagebase
        lief_lookup_va = func_addr + base_delta
        func_addr_va_hex = hex(func_addr_va)
        is_executable = True
        if isinstance(parsed_obj, lief.PE.Binary) and hasattr(parsed_obj, "sections"):
            is_executable = False
            for sec in parsed_obj.sections:
                sec_start = sec.virtual_address
                sec_size = getattr(sec, "virtual_size", sec.size)
                if sec_size == 0:
                    sec_size = sec.size
                if sec_start <= func_addr < (sec_start + sec_size):
                    if sec.has_characteristic(lief.PE.Section.CHARACTERISTICS.MEM_EXECUTE):
                        is_executable = True
                    break
        if not is_executable:
            LOG.debug(
                f"Address {func_addr_va_hex} for '{func_name}' is not in an executable section. Skipping disassembly."
            )
            continue
        rebased_bytes_mv = None
        try:
            result = parsed_obj.get_content_from_virtual_address(lief_lookup_va, size_to_disasm)
            if not isinstance(result, lief.lief_errors):
                rebased_bytes_mv = result
        except (SystemError, Exception):
            pass
        original_bytes_mv = None
        try:
            result = parsed_obj.get_content_from_virtual_address(func_addr_va, size_to_disasm)
            if not isinstance(result, lief.lief_errors):
                original_bytes_mv = result
        except (SystemError, Exception):
            pass
        if rebased_bytes_mv is None and original_bytes_mv is None:
            LOG.debug(
                f"Could not get bytes for function '{func_name}' at {func_addr_str} using any method."
            )
            continue
        rebased_bytes_list = rebased_bytes_mv.toreadonly() if rebased_bytes_mv is not None else []
        original_bytes_list = (
            original_bytes_mv.toreadonly() if original_bytes_mv is not None else []
        )
        try:
            instr_list = None
            used_arm32_mode = None
            # The instance (and its triple) that produced the listing: the
            # operand-model records the CFG consumes are re-decoded with
            # the same one, so both paths see identical boundaries.
            used_nyxstone_instance = nyxstone_instance
            used_nyxstone_triple = arch_target
            arm32_line_modes: list[str | None] = []
            disassemblers_to_try = [(nyxstone_instance, arch_target)]
            if mips16_nyxstone_instance:
                disassemblers_to_try.append((mips16_nyxstone_instance, "MIPS16"))
            if micromips_nyxstone_instance:
                disassemblers_to_try.append((micromips_nyxstone_instance, "MicroMIPS"))
            # The byte source whose address is executable memory is tried
            # first. The rebased read only wins when the symbol address
            # itself is not executable (a genuinely foreign symbol address
            # space); when both or neither qualify, the symbol's own address
            # is the honest choice. With a spurious base_delta both can be
            # readable, and x86 decodes almost anything, so rebased-first
            # would silently win with another function's bytes.
            prefer_rebased = not _addr_in_exec_ranges(
                func_addr_va, exec_ranges_true
            ) and _addr_in_exec_ranges(lief_lookup_va, exec_ranges_true)
            bytes_sets = (
                [(rebased_bytes_list, "rebased"), (original_bytes_list, "original")]
                if prefer_rebased
                else [(original_bytes_list, "original"), (rebased_bytes_list, "rebased")]
            )
            if is_arm32 and arm32_thumb_nyxstone_instance:
                # ARM32 decodes through its own path: per-span modes (a
                # function may interleave ARM and Thumb islands), $d data
                # islands never disassembled, and recovery past words nyxstone
                # cannot decode instead of the count-based truncation.
                instr_list = []
                arm32_line_modes: list[str | None] = []
                arm32_spans = _arm32_code_spans(func_addr, size_to_disasm, arm32_section_modes)
                arm32_data_spans = _arm32_skipped_regions(func_addr, size_to_disasm, arm32_spans)
                for span_start, span_len in arm32_spans:
                    instructions_left = MAX_FUNCTION_INSTRUCTIONS - len(instr_list)
                    if instructions_left <= 0:
                        break
                    span_offset = span_start - func_addr
                    span_bytes = None
                    for byte_source, _source_name in bytes_sets:
                        source_len = _mem_bytes_len(byte_source)
                        if source_len is not None and span_offset < source_len:
                            span_bytes = byte_source[span_offset : span_offset + span_len]
                            break
                    if not span_bytes:
                        continue
                    span_va = func_addr_va + span_offset
                    span_mode = _arm32_mode_at(arm32_section_modes, span_start) or arm32_mode
                    if span_mode == "data":
                        span_mode = arm32_mode
                    if span_mode == "arm":
                        instance_order = [
                            (nyxstone_instance, "arm"),
                            (arm32_thumb_nyxstone_instance, "thumb"),
                        ]
                    else:
                        instance_order = [
                            (arm32_thumb_nyxstone_instance, "thumb"),
                            (nyxstone_instance, "arm"),
                        ]
                    span_instrs: list | None = None
                    span_used = None
                    if span_mode is None and len(instance_order) == 2:
                        # No stated mode: the arbiter decodes both states and
                        # keeps the one whose stream ends like a function
                        # (terminator beats lands-on-span-end; ties keep this
                        # order, Thumb first — the NDK armeabi-v7a default).
                        picked = _arm32_arbiter_pick(
                            [
                                (
                                    mode_name,
                                    _disassemble_arm32_span(
                                        instance,
                                        span_bytes,
                                        span_va,
                                        arm32_pre_v8_instances.get(id(instance)),
                                        instructions_left,
                                    ),
                                )
                                for instance, mode_name in instance_order
                            ],
                            span_va,
                            span_len,
                            exec_ranges_true,
                            known_start_set,
                        )
                        if picked:
                            span_used, span_instrs = picked
                    else:
                        for instance, mode_name in instance_order:
                            candidate = _disassemble_arm32_span(
                                instance,
                                span_bytes,
                                span_va,
                                arm32_pre_v8_instances.get(id(instance)),
                                instructions_left,
                            )
                            if candidate:
                                span_instrs, span_used = candidate, mode_name
                                break
                    if span_instrs:
                        instr_list.extend(span_instrs)
                        arm32_line_modes.extend([span_used] * len(span_instrs))
                        if used_arm32_mode is None:
                            used_arm32_mode = span_used
                LOG.debug(
                    f"Disassembled '{func_name}' in {used_arm32_mode or 'unknown'} mode"
                    f" across {len(instr_list)} instructions."
                )
            else:
                # ARM32 starts are 2-byte aligned (Thumb) or 4-byte (ARM), so the
                # 1-3 byte probes that recover misaligned symbols elsewhere would
                # decode mid-instruction garbage here.
                for offset in range(1 if is_arm32 else 4):
                    original_len = _mem_bytes_len(original_bytes_list)
                    rebased_len = _mem_bytes_len(rebased_bytes_list)
                    if (
                        original_len is not None
                        and rebased_len is not None
                        and offset >= original_len
                        and offset >= rebased_len
                    ):
                        break
                    addr_to_try = func_addr_va + offset
                    for instance, mode_name in disassemblers_to_try:
                        for byte_source, source_name in bytes_sets:
                            source_len = _mem_bytes_len(byte_source)
                            if source_len is not None and offset >= source_len:
                                continue
                            bytes_to_try = byte_source[offset:]
                            # One undecodable word fails a whole nyxstone
                            # call: padding or data in the tail, or GCC's
                            # PowerPC 64 traceback table, which is inside
                            # st_size after the final blr. The longest prefix
                            # that decodes is the function then.
                            instr_list, _ = _decode_listing(instance, bytes_to_try, addr_to_try)
                            if instr_list:
                                used_nyxstone_instance = instance
                                used_nyxstone_triple = mode_name
                                LOG.debug(
                                    f"Disassembled '{func_name}' in {mode_name} mode at offset +{offset} using {source_name} bytes."
                                )
                                break
                        if instr_list:
                            break
                    if instr_list:
                        break
            if not instr_list:
                LOG.debug(
                    f"Could not find valid instructions for function '{func_name}' {func_addr_va} {inst_count}."
                )
                continue
            # Where the code of the function would end without a limit.
            code_end = func_addr + claimed_size
            section_end = _exec_range_end(func_addr, exec_ranges_stored)
            if section_end is not None:
                code_end = min(code_end, section_end)
            if is_arm32 and arm32_section_modes:
                # A literal pool behind the code is not cut code.
                spans = _arm32_code_spans(func_addr, code_end - func_addr, arm32_section_modes)
                code_end = max((start + length for start, length in spans), default=code_end)
            decoded_size = (
                instr_list[-1].address + len(instr_list[-1].bytes) - func_addr_va
            )
            decode_limit_reached = decoded_size < code_end - func_addr and (
                len(instr_list) >= MAX_FUNCTION_INSTRUCTIONS
                or decoded_size > MAX_DISASSEMBLY_WINDOW - _MAX_INSTRUCTION_BYTES
            )
            end_index = _find_function_end_index(instr_list, has_exact_size, arch_target)
            truncated_instr_list = instr_list[: end_index + 1] if end_index != -1 else instr_list
            if len(truncated_instr_list) < len(instr_list) and not states_size:
                # The function ends in front of the limit.
                decode_limit_reached = False
            if is_arm32 and arm32_line_modes:
                arm32_line_modes = arm32_line_modes[: len(truncated_instr_list)]
            if not truncated_instr_list:
                LOG.debug(
                    f"Instruction list for '{func_name}' became empty after truncation. Skipping."
                )
                continue
            # This function's instructions only. The disassembler reads a
            # fixed-size window that can run well past the function end, and
            # every consumer of this text (fuzzy hashing, stack-string
            # recovery, dispatch-table detection) would otherwise read
            # instructions belonging to later functions. instruction_count
            # and the CFG are already truncated the same way.
            plain_assembly_text = "\n".join(i.assembly for i in truncated_instr_list)
            lower_assembly = plain_assembly_text.lower()
            assembly_hash = hashlib.sha256(plain_assembly_text.encode("utf-8")).hexdigest()
            instruction_count = len(truncated_instr_list)
            # Per-line instruction lengths, aligned one-to-one with the
            # assembly lines. nyxstone hands these back with the text, so
            # this costs nothing to produce; it is what lets a metadata
            # reader reconstruct each line's address (prefix sum from the
            # CFG block's start VA) without re-disassembling. The arm64
            # fixed 4-byte stride needs no array, but exporting it keeps
            # every architecture on one address-reconstruction path.
            instruction_lengths = [len(i.bytes) for i in truncated_instr_list]
            parsed_instrs = [
                _parse_instruction_text(instr.assembly) for instr in truncated_instr_list
            ]
            instr_addresses = [instr.address for instr in truncated_instr_list]
            arm32_context = None
            if is_arm32:
                arm32_context = {
                    "modes": arm32_line_modes or None,
                    "default_mode": used_arm32_mode,
                    "literals": _arm32_extract_literals(
                        truncated_instr_list,
                        parsed_instrs,
                        arm32_line_modes,
                        used_arm32_mode,
                        parsed_obj,
                        base_delta,
                    ),
                }
            next_func_boundary = func_addr_va + size_to_disasm
            (
                instruction_metrics,
                instruction_mnemonics,
                has_indirect_call,
                has_loop,
                regs_read,
                regs_written,
                instructions_with_registers,
                used_simd_reg_types,
                proprietary_instructions,
                sreg_interactions,
                has_pac,
            ) = _analyze_instructions(
                truncated_instr_list,
                func_addr_va,
                next_func_boundary,
                instr_addresses,
                parsed_obj,
                arch_target,
                parsed_instrs,
                arm32_context if is_arm32 else None,
            )
            direct_calls, direct_call_targets = _resolve_direct_calls(
                truncated_instr_list,
                addr_to_name_map,
                arch_target,
                parsed_instrs,
                arm32_context if is_arm32 else None,
                mips_gp_base=mips_gp_base,
                layout=layout,
            )
            if is_arm32:
                _arm32_record_call_evidence(
                    truncated_instr_list,
                    parsed_instrs,
                    arm32_line_modes,
                    used_arm32_mode,
                    arm32_call_modes,
                )
            joined_mnemonics = "\n".join(instruction_mnemonics)
            instruction_hash = hashlib.sha256(joined_mnemonics.encode("utf-8")).hexdigest()
            has_system_call = any(
                syscall_pattern in lower_assembly for syscall_pattern in SYSCALL_INDICATORS
            )
            has_security_feature = any(
                feature_pattern in lower_assembly for feature_pattern in SECURITY_INDICATORS
            )
            has_crypto_call = any(
                f"{indicator} " in lower_assembly
                for indicator in CRYPTO_INDICATORS
                if len(indicator) > 3
            )
            # A GPU launch is a call into the GPU runtime APIs, named by
            # the resolved call targets. The device instruction mnemonics
            # are no longer a test here: ordinary host code spells those
            # short words by accident, and the device code itself is
            # identified from the nested code objects instead.
            has_gpu_call = any(
                any(name.startswith(GPU_RUNTIME_API_PREFIXES) for name in callee_names)
                for callee_names in (
                    [str(c) for c in direct_calls],
                    [str(t.get("name") or "") for t in direct_call_targets],
                )
            )
            function_type = _classify_function(
                instruction_metrics,
                instruction_count,
                plain_assembly_text,
                has_system_call,
                has_indirect_call,
            )
            function_result = {
                "name": func_name,
                "address": func_addr_va_hex,
                "rvaOrAddress": func_addr_str,
                "assembly": plain_assembly_text,
                "assembly_hash": assembly_hash,
                "instruction_hash": instruction_hash,
                "instruction_count": instruction_count,
                "instruction_lengths": instruction_lengths,
                "instruction_metrics": instruction_metrics,
                "direct_calls": direct_calls,
                "direct_call_targets": direct_call_targets,
                "has_indirect_call": has_indirect_call,
                "has_pac": has_pac,
                "has_system_call": has_system_call,
                "has_security_feature": has_security_feature,
                "has_crypto_call": has_crypto_call,
                "has_gpu_call": has_gpu_call,
                "has_loop": has_loop,
                "regs_read": regs_read,
                "regs_written": regs_written,
                "used_simd_reg_types": used_simd_reg_types,
                "instructions_with_registers": instructions_with_registers,
                "function_type": function_type,
                "proprietary_instructions": proprietary_instructions,
                "sreg_interactions": sreg_interactions,
            }
            if is_arm32:
                # The instruction set state these bytes were decoded in
                # ("thumb"/"arm"), from the mapping symbol or the symbol's
                # st_value parity (docs/DISASSEMBLE.md); when neither source
                # states a mode, the fallback order's winning instance lands
                # here. Absent on every other architecture.
                function_result["instruction_mode"] = used_arm32_mode
                # What decided that mode: mapping_symbol, symbol_parity,
                # call (a decoded caller's bl/blx), data_pointer
                # (.init_array/.fini_array/relative-relocation words), or
                # arbiter (both-state decode comparison). Absent on every
                # other architecture.
                function_result["instruction_mode_source"] = (
                    (arm32_mode_source or "arbiter") if used_arm32_mode else None
                )
                if arm32_data_spans:
                    # $d islands skipped inside the extent. The
                    # instruction_lengths prefix sum no longer reconstructs
                    # line addresses on its own: these spans sit between the
                    # instructions, and a reader must add their sizes once
                    # the running offset passes each span's address.
                    function_result["data_spans"] = [
                        {"address": hex(region_start), "size": region_len}
                        for region_start, region_len in arm32_data_spans
                    ]
            if decode_limit_reached:
                function_result["decode_limit_reached"] = True
            disassembly_results[f"{func_addr_va_hex}::{func_name}"] = function_result
            # Operand-model records for the block graph, from the same
            # bytes and instruction set states the listing was decoded
            # with. One structured decode per contiguous run of the
            # listing; everything the CFG states comes from these
            # records, never from a second reading of the printed text.
            model_records = []
            stray_numbers = layout.stray_numbers(truncated_instr_list) if layout else None
            if cfg_model_supported:
                # A record builder failure must not cost the function its
                # listing: the graph then records why it is missing.
                try:
                    model_records = _operand_model_records(
                        truncated_instr_list,
                        instance_for=_cfg_instance_for,
                        arm32_line_modes=arm32_line_modes or None,
                        default_mode=used_arm32_mode,
                        pre_v8_for=(
                            (lambda inst: arm32_pre_v8_instances.get(id(inst)))
                            if arm32_pre_v8_instances
                            else None
                        ),
                        templates=record_templates,
                    )
                    if model_records and import_name_lookup:
                        names = import_name_lookup
                        if stray_numbers:
                            names = {a: n for a, n in names.items() if a not in stray_numbers}
                        fill_noreturn_calls(model_records, names, is_arm32)
                except Exception as exc:
                    LOG.debug(f"Operand-model records failed for '{func_name}': {exc}")
                    model_records = []
            last_instr = truncated_instr_list[-1]
            function_end = last_instr.address + len(last_instr.bytes)
            function_memory = (
                _WithoutStrayNumbers(cfg_memory, stray_numbers) if stray_numbers else cfg_memory
            )
            # Nothing below reads the listing, and the graph of a large
            # function needs the memory it takes.
            del instr_list, truncated_instr_list, parsed_instrs, instr_addresses
            del plain_assembly_text, lower_assembly, instruction_mnemonics, joined_mnemonics
            # Structural block graph for the truncated instruction list. This
            # is computed after the flat metrics above and is additive: it
            # describes the function's shape without altering any of them.
            # The graph is built from the operand-model records; an
            # architecture without a model, or whose records did not line
            # up with the listing, gets the reason-only record instead.
            with contextlib.suppress(Exception):
                if not cfg_model_supported or not model_records:
                    reason = "cfg_not_modelled" if not cfg_model_supported else "records_unavailable"
                    function_cfg = not_modelled_cfg(reason)
                else:
                    function_cfg = build_function_cfg(
                        model_records, func_addr_va, memory=function_memory
                    )
                    with contextlib.suppress(Exception):
                        add_landing_pads(function_cfg, model_records, landing_pads)
                if function_cfg:
                    function_result["cfg"] = function_cfg
                    function_result["has_loop"] = _graph_has_loop(function_cfg, has_loop)
            if model_records and function_result.get("cfg"):
                try:
                    function_result.update(
                        record_facts(model_records, function_result["cfg"], exec_ranges_true)
                    )
                except Exception as exc:
                    LOG.debug(f"Record facts failed for '{func_name}': {exc}")
            if model_records and function_result.get("cfg"):
                # Both read the finished graph and the same records. A failure
                # in either costs its own field and nothing else.
                for field, analyze in (
                    ("control_flow_evidence", analyze_control_flow),
                    ("decoded_strings", recover_decoded_strings),
                ):
                    try:
                        if found := analyze(model_records, function_result["cfg"], function_memory):
                            function_result[field] = found
                    except Exception as exc:
                        LOG.debug(f"{field} failed for '{func_name}': {exc}")
            if func_entry.get("discovered"):
                disassembly_results[f"{func_addr_va_hex}::{func_name}"]["discovered"] = func_entry[
                    "discovered"
                ]
            if promoted_count < MAX_PROMOTED_FUNCTIONS:
                span_end = function_end - func_addr_va + func_addr
                bisect.insort(disassembled_spans, (func_addr, span_end))
                promoted = _promote_call_targets(
                    direct_call_targets,
                    visited_addrs,
                    known_starts,
                    disassembled_spans,
                    exec_ranges_stored,
                    imagebase,
                    is_aarch64="aarch64" in arch_target.lower() or "arm64" in arch_target.lower(),
                )
                if code_ranges:
                    # A call can reach the other instruction set of a hybrid
                    # image; that target belongs to the run that owns it.
                    promoted = [
                        addr
                        for addr in promoted
                        if code_range_kind(code_ranges, addr) == range_kind
                    ]
                for promoted_addr in promoted:
                    # Promoted starts join known_starts: they bound each
                    # other's windows (a promoted mid-function entry runs to
                    # the next known thing) without shrinking the
                    # discovery-derived windows of the functions containing
                    # them.
                    bisect.insort(known_starts, promoted_addr)
                    worklist.append(
                        {
                            "name": f"sub_{promoted_addr:x}",
                            "address": f"0x{promoted_addr:x}",
                            "size": 0,
                            "discovered": "callsite",
                        }
                    )
                promoted_count += len(promoted)
            if inst_count == 0:
                num_success += 1
            if num_failures < 10 or num_success > 10:
                inst_count = 0
        except ValueError as e:
            LOG.debug(f"Failed to disassemble function '{func_name}' at {func_addr_va_hex}: {e}")
    if not disassembly_results:
        LOG.debug("Disassembly was not successful.")
    if promoted_count or any(
        isinstance(func, dict) and func.get("discovered") in _SURFACED_DISCOVERIES
        for func in disassembly_results.values()
    ):
        # Surface call-site, prologue and .pdata-gap discoveries in the
        # metadata record so downstream consumers (the coverage record's
        # functions_known among them) can tell symbol-derived functions from
        # discovered ones. For Mach-O the stored space is the virtual space,
        # so the unwind and discovery records share one address space; PE
        # keeps its image-relative stored space.
        promoted_entries = [
            {
                "name": func.get("name", key.split("::", 1)[1]),
                "address": f"0x{int(key.split('::', 1)[0], 16) - imagebase:x}",
                "source": func["discovered"],
            }
            for key, func in disassembly_results.items()
            if isinstance(func, dict) and func.get("discovered") in _SURFACED_DISCOVERIES
        ]
        if promoted_entries:
            merged_records = list(metadata.get("discovered_functions") or []) + promoted_entries
            # Sort numerically; sorting the hex strings would interleave
            # addresses of different lengths lexicographically.
            merged_records.sort(key=lambda entry: int(entry.get("address", "0x0"), 16))
            metadata["discovered_functions"] = merged_records
    # A reader that counts functions must not count these as missed.
    if non_code_names:
        metadata["non_code_names"] = [
            {"name": name, "address": hex(address)}
            for address, name in sorted(non_code_names.items())
            if address not in visited_addrs
        ]
    return disassembly_results
