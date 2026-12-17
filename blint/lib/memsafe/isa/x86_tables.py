"""Register and instruction semantics tables for x86 (i386) and x86_64."""

from __future__ import annotations

from dataclasses import dataclass

from blint.lib.memsafe.isa.model import InstructionKind, RegisterUse

# Register table entry: (canonical_family, bit_width, high_byte).
RegEntry = tuple[str, int, bool]

X86_SIZE_KEYWORDS: dict[str, int] = {
    "byte": 1,
    "word": 2,
    "dword": 4,
    "fword": 6,
    "qword": 8,
    "tbyte": 10,
    "xword": 10,
    "oword": 16,
    "xmmword": 16,
    "ymmword": 32,
    "zmmword": 64,
}

X86_SEGMENTS: frozenset[str] = frozenset({"cs", "ds", "es", "fs", "gs", "ss"})

X86_REP_PREFIXES: frozenset[str] = frozenset({"rep", "repe", "repz", "repne", "repnz"})

# Pseudo-registers printed for a SIB byte that encodes no index register.
X86_NO_INDEX_REGISTERS: frozenset[str] = frozenset({"riz", "eiz"})

# The legacy SSE compares take a predicate in imm8[2:0] and reserve the rest
# (the AVX forms define the bits up to imm8[4]); the printer shows the full
# byte when it exceeds the named predicates.
X86_LEGACY_SSE_COMPARES: frozenset[str] = frozenset({"cmpps", "cmppd", "cmpss", "cmpsd"})
X86_RESERVED_IMM8_DETAIL = "the encoding is UNPREDICTABLE (reserved imm8 bits)"

# The families of the destination pointer of the string instructions, which
# always addresses ``es:`` (the printer shows the segment without an override).
X86_STRING_ES_BASES: tuple[str, ...] = ("rdi", "edi")

# Families of the x86_64 general-purpose registers.
X86_64_GPR_FAMILIES: frozenset[str] = frozenset(
    {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"} | {f"r{i}" for i in range(8, 16)}
)

# ``int n`` vectors that end the program rather than enter the kernel: 3 is
# the breakpoint trap and 0x29 is the Windows ``__fastfail`` vector.
X86_TRAP_INT_VECTORS: frozenset[int] = frozenset({3, 0x29})

X86_PREFIXES: frozenset[str] = frozenset(
    {
        "lock",
        "rep",
        "repe",
        "repz",
        "repne",
        "repnz",
        "bnd",
        "notrack",
        "data16",
        "addr16",
        "data32",
        "addr32",
        "rex",
        "rex64",
        "cs",
        "ds",
        "es",
        "fs",
        "gs",
        "ss",
    }
)


def is_x86_64_arch(arch: str) -> bool:
    """Return True when ``arch`` refers to 64-bit x86."""
    low = (arch or "").strip().lower()
    return low in ("x86_64", "amd64", "x64")


def _build_common_regs() -> dict[str, RegEntry]:
    regs: dict[str, RegEntry] = {}
    for i in range(32):
        fam = f"xmm{i}"
        regs[f"xmm{i}"] = (fam, 128, False)
        regs[f"ymm{i}"] = (fam, 256, False)
        regs[f"zmm{i}"] = (fam, 512, False)
    for i in range(8):
        regs[f"mm{i}"] = (f"mm{i}", 64, False)
        regs[f"k{i}"] = (f"k{i}", 64, False)
        regs[f"st({i})"] = (f"st{i}", 80, False)
        regs[f"st{i}"] = (f"st{i}", 80, False)
    regs["st"] = ("st0", 80, False)
    for seg in X86_SEGMENTS:
        regs[seg] = (seg, 16, False)
    for i in range(4):
        regs[f"bnd{i}"] = (f"bnd{i}", 128, False)
    return regs


_COMMON_REGS: dict[str, RegEntry] = _build_common_regs()


def _build_x64_regs() -> dict[str, RegEntry]:
    regs: dict[str, RegEntry] = dict(_COMMON_REGS)
    abcd = (
        ("rax", "eax", "ax", "al", "ah"),
        ("rbx", "ebx", "bx", "bl", "bh"),
        ("rcx", "ecx", "cx", "cl", "ch"),
        ("rdx", "edx", "dx", "dl", "dh"),
    )
    for r64, r32, r16, r8l, r8h in abcd:
        regs[r64] = (r64, 64, False)
        regs[r32] = (r64, 32, False)
        regs[r16] = (r64, 16, False)
        regs[r8l] = (r64, 8, False)
        regs[r8h] = (r64, 8, True)
    spbp = (
        ("rsi", "esi", "si", "sil"),
        ("rdi", "edi", "di", "dil"),
        ("rbp", "ebp", "bp", "bpl"),
        ("rsp", "esp", "sp", "spl"),
    )
    for r64, r32, r16, r8l in spbp:
        regs[r64] = (r64, 64, False)
        regs[r32] = (r64, 32, False)
        regs[r16] = (r64, 16, False)
        regs[r8l] = (r64, 8, False)
    for i in range(8, 16):
        fam = f"r{i}"
        regs[fam] = (fam, 64, False)
        regs[f"{fam}d"] = (fam, 32, False)
        regs[f"{fam}w"] = (fam, 16, False)
        regs[f"{fam}b"] = (fam, 8, False)
    regs["rip"] = ("rip", 64, False)
    regs["eip"] = ("rip", 32, False)
    regs["ip"] = ("rip", 16, False)
    # ``riz``/``eiz`` are printed for a SIB byte with no index; they name no
    # register, and the memory parser drops them.
    regs["riz"] = ("riz", 64, False)
    regs["eiz"] = ("riz", 32, False)
    regs["rflags"] = ("flags", 0, False)
    regs["eflags"] = ("flags", 0, False)
    regs["flags"] = ("flags", 0, False)
    for i in range(16):
        regs[f"cr{i}"] = (f"cr{i}", 64, False)
    for i in range(8):
        regs[f"dr{i}"] = (f"dr{i}", 64, False)
    return regs


def _build_i386_regs() -> dict[str, RegEntry]:
    regs: dict[str, RegEntry] = dict(_COMMON_REGS)
    abcd = (
        ("eax", "ax", "al", "ah"),
        ("ebx", "bx", "bl", "bh"),
        ("ecx", "cx", "cl", "ch"),
        ("edx", "dx", "dl", "dh"),
    )
    for r32, r16, r8l, r8h in abcd:
        regs[r32] = (r32, 32, False)
        regs[r16] = (r32, 16, False)
        regs[r8l] = (r32, 8, False)
        regs[r8h] = (r32, 8, True)
    for r32, r16 in (("esi", "si"), ("edi", "di"), ("ebp", "bp"), ("esp", "sp")):
        regs[r32] = (r32, 32, False)
        regs[r16] = (r32, 16, False)
    regs["eip"] = ("eip", 32, False)
    regs["ip"] = ("eip", 16, False)
    regs["eiz"] = ("eiz", 32, False)
    regs["eflags"] = ("flags", 0, False)
    regs["flags"] = ("flags", 0, False)
    for i in range(8):
        regs[f"cr{i}"] = (f"cr{i}", 32, False)
        regs[f"dr{i}"] = (f"dr{i}", 32, False)
    return regs


X64_REGS: dict[str, RegEntry] = _build_x64_regs()
I386_REGS: dict[str, RegEntry] = _build_i386_regs()


def lookup_x86_register(token: str, arch: str) -> RegisterUse | None:
    """Resolve an x86 or x86_64 register spelling to a ``RegisterUse``."""
    name = (token or "").strip().lower()
    if not name:
        return None
    table = X64_REGS if is_x86_64_arch(arch) else I386_REGS
    entry = table.get(name)
    if entry is None:
        return None
    family, width, high_byte = entry
    if family.startswith("st") and family[2:].isdigit():
        # The printer spells ST0 both ``st`` and ``st(0)`` for one register.
        name = f"st({family[2:]})"
    return RegisterUse(name=name, family=family, width=width, high_byte=high_byte)


_ARCH_ROLES_X64: dict[str, str] = {
    "@sp": "rsp",
    "@bp": "rbp",
    "@ax": "rax",
    "@bx": "rbx",
    "@cx": "rcx",
    "@dx": "rdx",
    "@si": "rsi",
    "@di": "rdi",
    "@flags": "rflags",
    "st0": "st(0)",
    "st1": "st(1)",
}

_ARCH_ROLES_I386: dict[str, str] = {
    "@sp": "esp",
    "@bp": "ebp",
    "@ax": "eax",
    "@bx": "ebx",
    "@cx": "ecx",
    "@dx": "edx",
    "@si": "esi",
    "@di": "edi",
    "@flags": "eflags",
    "st0": "st(0)",
    "st1": "st(1)",
}


def make_implicit_x86_reg(role: str, arch: str) -> RegisterUse:
    """Build an implicit ``RegisterUse`` from an abstract role or concrete name."""
    roles = _ARCH_ROLES_X64 if is_x86_64_arch(arch) else _ARCH_ROLES_I386
    reg_name = roles.get(role, role)
    reg = lookup_x86_register(reg_name, arch)
    if reg is None:
        return RegisterUse(name=reg_name, family=reg_name, width=0, implicit=True)
    return RegisterUse(
        name=reg.name,
        family=reg.family,
        width=reg.width,
        implicit=True,
        high_byte=reg.high_byte,
    )


# LLVM register spellings the x86 operand model does not carry. The
# structured result reports them on instructions whose text form blint
# already models without them (the direction flag of the string
# instructions, the x87 and MXCSR status words).
X86_UNMODELLED_LLVM_REGS: frozenset[str] = frozenset({"dirflag", "fpsr", "fpcr", "mxcsr"})


def lookup_x86_structured_register(
    asm_name: str, arch: str, *, implicit: bool = False
) -> RegisterUse | None:
    """Map a register of nyxstone's structured result to the operand model.

    ``asm_name`` is the register spelling the instruction printer uses, the
    same spelling the text parsers key on. Returns None for registers the
    model does not carry (see ``X86_UNMODELLED_LLVM_REGS``); the structured
    builder drops those.
    """
    name = (asm_name or "").strip().lower()
    if not name:
        return None
    if name in X86_UNMODELLED_LLVM_REGS:
        return None
    if name in ("flags", "eflags"):
        # EFLAGS is spelled ``flags`` in LLVM's register table; blint models
        # it under the arch-specific role spelling with width 0.
        reg = make_implicit_x86_reg("@flags", arch)
        return RegisterUse(name=reg.name, family=reg.family, width=0, implicit=implicit)
    reg = lookup_x86_register(name, arch)
    if reg is None:
        return None
    return RegisterUse(
        name=reg.name,
        family=reg.family,
        width=reg.width,
        implicit=implicit,
        high_byte=reg.high_byte,
    )


@dataclass(frozen=True)
class X86Spec:
    """Semantics entry for a single x86/x86_64 mnemonic."""

    pattern: str
    kind: InstructionKind = InstructionKind.OTHER
    implicit_reads: tuple[str, ...] = ()
    implicit_writes: tuple[str, ...] = ()
    default_mem_width: int | None = None
    # The width under a 0x66 prefix, for the x87 state images (``fnstenv``,
    # ``fnsave``) whose size follows the operand size.
    prefixed_mem_width: int | None = None
    reads_flags: bool = False
    writes_flags: bool = False
    string_width: int | None = None
    # With identical source registers the result does not depend on their
    # value (``xor eax, eax``, ``pxor xmm0, xmm0``, ``vpxor xmm0, xmm1, xmm1``),
    # so the instruction reads no register.
    zero_idiom: bool = False


# The eight block registers the wide Key Locker forms read and write; they
# print no operand, the memory operand names only the wrapped-key block.
_KEY_LOCKER_BLOCK_REGS: tuple[str, ...] = tuple(f"xmm{i}" for i in range(8))


def _build_x86_specs() -> dict[str, X86Spec]:
    specs: dict[str, X86Spec] = {}

    def add(names: tuple[str, ...], spec: X86Spec) -> None:
        for name in names:
            specs[name] = spec

    # No-op / hint / barrier instructions (no register or memory side effects).
    add(
        (
            "nop",
            "endbr64",
            "endbr32",
            "wait",
            "fwait",
            "pause",
            "fnop",
            "fninit",
            "finit",
            "fnclex",
            "fclex",
            "lfence",
            "mfence",
            "sfence",
        ),
        X86Spec(pattern="nop"),
    )
    add(("emms", "femms"), X86Spec(pattern="nop"))
    add(("clflush", "clflushopt", "clwb"), X86Spec(pattern="prefetch"))
    add(
        (
            "prefetcht0",
            "prefetcht1",
            "prefetcht2",
            "prefetchnta",
            "prefetchw",
            "prefetchwt1",
            "prefetchit0",
            "prefetchit1",
        ),
        X86Spec(pattern="prefetch"),
    )
    # vzeroupper keeps bits 127:0 of each vector register and clears the
    # rest, so it reads and writes them; vzeroall clears them entirely.
    specs["vzeroupper"] = X86Spec(pattern="vzero")
    specs["vzeroall"] = X86Spec(pattern="vzero")

    # Control-flow instructions.
    specs["call"] = X86Spec(pattern="call", kind=InstructionKind.CALL)
    specs["jmp"] = X86Spec(pattern="jmp", kind=InstructionKind.JUMP)
    add(("ret", "retn"), X86Spec(pattern="ret", kind=InstructionKind.RETURN))
    add(("retf", "retfw", "retfq"), X86Spec(pattern="retf", kind=InstructionKind.RETURN))
    add(
        ("iret", "iretd", "iretq"),
        X86Spec(pattern="iret", kind=InstructionKind.RETURN, writes_flags=True),
    )
    # sysret loads rip from rcx, rflags from r11 and the code and stack
    # selectors.
    add(
        ("sysret", "sysretq"),
        X86Spec(
            pattern="no_ops",
            kind=InstructionKind.RETURN,
            implicit_reads=("rcx", "r11"),
            implicit_writes=("rip", "cs", "ss"),
            writes_flags=True,
        ),
    )

    # Conditional branches (read flags).
    jcc_names = (
        "ja",
        "jae",
        "jb",
        "jbe",
        "jc",
        "je",
        "jg",
        "jge",
        "jl",
        "jle",
        "jna",
        "jnae",
        "jnb",
        "jnbe",
        "jnc",
        "jne",
        "jng",
        "jnge",
        "jnl",
        "jnle",
        "jno",
        "jnp",
        "jns",
        "jnz",
        "jo",
        "jp",
        "jpe",
        "jpo",
        "js",
        "jz",
    )
    add(
        jcc_names,
        X86Spec(pattern="cond_branch", kind=InstructionKind.COND_BRANCH, reads_flags=True),
    )
    specs["loop"] = X86Spec(
        pattern="cond_branch",
        kind=InstructionKind.COND_BRANCH,
        implicit_reads=("@cx",),
        implicit_writes=("@cx",),
    )
    add(
        ("loope", "loopz", "loopne", "loopnz"),
        X86Spec(
            pattern="cond_branch",
            kind=InstructionKind.COND_BRANCH,
            implicit_reads=("@cx",),
            implicit_writes=("@cx",),
            reads_flags=True,
        ),
    )
    specs["jcxz"] = X86Spec(
        pattern="cond_branch", kind=InstructionKind.COND_BRANCH, implicit_reads=("cx",)
    )
    specs["jecxz"] = X86Spec(
        pattern="cond_branch", kind=InstructionKind.COND_BRANCH, implicit_reads=("ecx",)
    )
    specs["jrcxz"] = X86Spec(
        pattern="cond_branch", kind=InstructionKind.COND_BRANCH, implicit_reads=("rcx",)
    )

    # Traps and interrupts.
    add(
        ("ud2", "int3", "int1", "icebp", "hlt"),
        X86Spec(pattern="no_ops", kind=InstructionKind.TRAP),
    )
    # ud0/ud1 raise #UD before their ModRM operands are evaluated
    # (``ud1 eax, dword ptr [rax + 2]`` from -fsanitize-trap), so the operands
    # are neither read nor accessed.
    add(("ud1", "ud0"), X86Spec(pattern="trap_ops", kind=InstructionKind.TRAP))
    # ``int n`` is a trap for the vectors in X86_TRAP_INT_VECTORS and a system
    # call otherwise; the parser picks the kind.
    specs["int"] = X86Spec(pattern="int")
    specs["into"] = X86Spec(pattern="no_ops", kind=InstructionKind.TRAP, reads_flags=True)

    # Stack and frame instructions.
    specs["push"] = X86Spec(pattern="push")
    specs["pop"] = X86Spec(pattern="pop")
    specs["leave"] = X86Spec(pattern="leave")
    specs["enter"] = X86Spec(pattern="enter")
    add(("pushf", "pushfw", "pushfd", "pushfq"), X86Spec(pattern="pushf", reads_flags=True))
    add(("popf", "popfw", "popfd", "popfq"), X86Spec(pattern="popf", writes_flags=True))
    add(("pusha", "pushaw", "pushad", "pushal"), X86Spec(pattern="pusha"))
    add(("popa", "popaw", "popad", "popal"), X86Spec(pattern="popa"))

    # Effective address calculation.
    specs["lea"] = X86Spec(pattern="lea")

    # Sign/zero extension and accumulator conversion (0-operand).
    specs["cbw"] = X86Spec(pattern="no_ops", implicit_reads=("al",), implicit_writes=("ax",))
    specs["cwde"] = X86Spec(pattern="no_ops", implicit_reads=("ax",), implicit_writes=("eax",))
    specs["cdqe"] = X86Spec(pattern="no_ops", implicit_reads=("eax",), implicit_writes=("rax",))
    specs["cwd"] = X86Spec(pattern="no_ops", implicit_reads=("ax",), implicit_writes=("dx",))
    specs["cdq"] = X86Spec(pattern="no_ops", implicit_reads=("eax",), implicit_writes=("edx",))
    specs["cqo"] = X86Spec(pattern="no_ops", implicit_reads=("rax",), implicit_writes=("rdx",))

    # Flag and BCD/misc 0-operand instructions.
    add(("clc", "stc", "cld", "std", "cli", "sti"), X86Spec(pattern="no_ops", writes_flags=True))
    specs["cmc"] = X86Spec(pattern="no_ops", reads_flags=True, writes_flags=True)
    specs["sahf"] = X86Spec(pattern="no_ops", implicit_reads=("ah",), writes_flags=True)
    specs["lahf"] = X86Spec(pattern="no_ops", implicit_writes=("ah",), reads_flags=True)
    # aaa and aas adjust AX (AH changes with the carry); daa and das work
    # on AL alone.
    add(
        ("aaa", "aas"),
        X86Spec(
            pattern="no_ops",
            implicit_reads=("ax",),
            implicit_writes=("ax",),
            reads_flags=True,
            writes_flags=True,
        ),
    )
    add(
        ("daa", "das"),
        X86Spec(
            pattern="no_ops",
            implicit_reads=("al",),
            implicit_writes=("al",),
            reads_flags=True,
            writes_flags=True,
        ),
    )
    # aam divides AL into AH and AL, aad folds AH into AL.
    specs["aad"] = X86Spec(
        pattern="opt_imm",
        implicit_reads=("ax",),
        implicit_writes=("ax",),
        writes_flags=True,
    )
    specs["aam"] = X86Spec(
        pattern="opt_imm",
        implicit_reads=("al",),
        implicit_writes=("ax",),
        writes_flags=True,
    )
    specs["salc"] = X86Spec(pattern="no_ops", implicit_writes=("al",), reads_flags=True)
    add(("xlat", "xlatb"), X86Spec(pattern="xlat"))
    specs["cpuid"] = X86Spec(
        pattern="no_ops",
        implicit_reads=("eax", "ecx"),
        implicit_writes=("eax", "ebx", "ecx", "edx"),
    )
    specs["rdtsc"] = X86Spec(pattern="no_ops", implicit_writes=("eax", "edx"))
    specs["rdtscp"] = X86Spec(pattern="no_ops", implicit_writes=("eax", "edx", "ecx"))
    specs["xgetbv"] = X86Spec(
        pattern="no_ops", implicit_reads=("ecx",), implicit_writes=("eax", "edx")
    )
    # syscall saves rip in rcx and rflags in r11, then masks rflags; rax holds
    # the call number on entry and the result once the kernel returns.
    specs["syscall"] = X86Spec(
        pattern="no_ops",
        implicit_reads=("rax",),
        implicit_writes=("rax", "rcx", "r11"),
        reads_flags=True,
        writes_flags=True,
    )
    # sysenter loads rsp from an MSR and clears IF and VM.
    specs["sysenter"] = X86Spec(
        pattern="no_ops",
        implicit_reads=("@ax",),
        implicit_writes=("@sp",),
        writes_flags=True,
    )
    specs["swapgs"] = X86Spec(pattern="no_ops")

    # Plain moves and conversions (write op0, read op1).
    add(
        (
            "mov",
            "movabs",
            "movzx",
            "movsx",
            "movbe",
            "movnti",
            "lar",
            "lsl",
        ),
        X86Spec(pattern="mov"),
    )
    specs["movsxd"] = X86Spec(pattern="mov", default_mem_width=4)
    # Far-pointer loads: offset (operand size) followed by a 2-byte selector.
    add(("lds", "les", "lfs", "lgs", "lss"), X86Spec(pattern="load_far"))
    specs["movd"] = X86Spec(pattern="mov", default_mem_width=4)
    add(("movq", "movddup"), X86Spec(pattern="mov", default_mem_width=8))
    # Register-to-register movss/movsd replace only the low element and keep
    # the rest of the destination; the load form zeroes the upper elements.
    specs["movss"] = X86Spec(pattern="mov_scalar", default_mem_width=4)
    specs["movsd"] = X86Spec(pattern="mov_scalar", default_mem_width=8)
    add(
        (
            "movaps",
            "movups",
            "movapd",
            "movupd",
            "movdqa",
            "movdqu",
            "movntdq",
            "movntdqa",
            "movntps",
            "movntpd",
            "lddqu",
            "movsldup",
            "movshdup",
            "sqrtps",
            "sqrtpd",
            "rcpps",
            "rsqrtps",
            "pabsb",
            "pabsw",
            "pabsd",
            "aesimc",
            "vaesimc",
        ),
        X86Spec(pattern="mov", default_mem_width=16),
    )
    add(
        ("movlps", "movhps", "movlpd", "movhpd"),
        X86Spec(pattern="mov_half", default_mem_width=8),
    )
    add(("movmskps", "movmskpd", "pmovmskb"), X86Spec(pattern="mov"))

    # SSE/SSE2/SSE4 conversions (write op0, read op1).
    add(("cvtss2si", "cvttss2si"), X86Spec(pattern="mov", default_mem_width=4))
    # Legacy SSE scalar conversions write the low element and keep the rest
    # of the destination register, so they also read it.
    add(("cvtsi2ss", "cvtsi2sd", "cvtss2sd"), X86Spec(pattern="rmw_2", default_mem_width=4))
    specs["cvtsd2ss"] = X86Spec(pattern="rmw_2", default_mem_width=8)
    # cvtpi2ps converts into the low two floats and keeps the high two.
    specs["cvtpi2ps"] = X86Spec(pattern="rmw_2", default_mem_width=8)
    add(
        (
            "cvtsd2si",
            "cvttsd2si",
            "cvtdq2pd",
            "cvtps2pd",
            "cvtpi2pd",
            "cvtps2pi",
            "cvttps2pi",
        ),
        X86Spec(pattern="mov", default_mem_width=8),
    )
    add(
        (
            "cvtdq2ps",
            "cvtpd2dq",
            "cvttpd2dq",
            "cvtpd2ps",
            "cvtps2dq",
            "cvttps2dq",
            "cvtpd2pi",
            "cvttpd2pi",
            "pmovsxbw",
            "pmovsxbd",
            "pmovsxbq",
            "pmovsxwd",
            "pmovsxwq",
            "pmovsxdq",
            "pmovzxbw",
            "pmovzxbd",
            "pmovzxbq",
            "pmovzxwd",
            "pmovzxwq",
            "pmovzxdq",
        ),
        X86Spec(pattern="mov", default_mem_width=16),
    )

    # Bit scan / count (write op0, read op1, write flags).
    add(
        ("bsf", "bsr", "tzcnt", "lzcnt", "popcnt"),
        X86Spec(pattern="mov", writes_flags=True),
    )

    # Conditional moves (read op0 + op1 + flags, write op0).
    cmov_names = tuple(f"cmov{c[1:]}" for c in jcc_names)
    add(cmov_names, X86Spec(pattern="rmw_2", reads_flags=True))

    # Set-byte-on-condition (write op0, read flags).
    set_names = tuple(f"set{c[1:]}" for c in jcc_names)
    add(set_names, X86Spec(pattern="write_only", default_mem_width=1, reads_flags=True))

    # Comparisons and tests (read all explicit operands, write flags, never write op0).
    add(("cmp", "test", "bt"), X86Spec(pattern="read_only", writes_flags=True))
    add(
        ("ucomiss", "comiss"), X86Spec(pattern="read_only", default_mem_width=4, writes_flags=True)
    )
    add(
        ("ucomisd", "comisd"), X86Spec(pattern="read_only", default_mem_width=8, writes_flags=True)
    )
    add(("ptest",), X86Spec(pattern="read_only", default_mem_width=16, writes_flags=True))

    # Port I/O and bounds check.
    specs["in"] = X86Spec(pattern="mov")
    specs["out"] = X86Spec(pattern="read_only")
    specs["bound"] = X86Spec(pattern="bound")

    # 1-operand read-modify-write.
    add(("inc", "dec", "neg"), X86Spec(pattern="rmw_1", writes_flags=True))
    specs["not"] = X86Spec(pattern="rmw_1", writes_flags=False)
    specs["bswap"] = X86Spec(pattern="rmw_1", writes_flags=False)
    add(("rdrand", "rdseed"), X86Spec(pattern="write_only", writes_flags=True))
    add(("blsi", "blsmsk", "blsr"), X86Spec(pattern="mov", writes_flags=True))

    # 2-operand read-modify-write integer ALU.
    add(
        ("add", "and", "or", "btc", "btr", "bts", "arpl"),
        X86Spec(pattern="rmw_2", writes_flags=True),
    )
    add(("sub", "xor"), X86Spec(pattern="rmw_2", writes_flags=True, zero_idiom=True))
    add(
        ("adc", "sbb", "adcx", "adox"),
        X86Spec(pattern="rmw_2", reads_flags=True, writes_flags=True),
    )
    specs["crc32"] = X86Spec(pattern="rmw_2")

    # Shifts and rotates (1 or 2 operands).
    add(("shl", "shr", "sal", "sar", "rol", "ror"), X86Spec(pattern="shift", writes_flags=True))
    add(("rcl", "rcr"), X86Spec(pattern="shift", reads_flags=True, writes_flags=True))
    add(("shld", "shrd"), X86Spec(pattern="shift_double", writes_flags=True))

    # Multiply and divide. The implicit accumulator registers depend on the
    # operand width (al/ax for byte forms, ax:dx, eax:edx or rax:rdx
    # otherwise), so the parser adds them.
    add(("mul", "div", "idiv"), X86Spec(pattern="mul_div", writes_flags=True))
    specs["imul"] = X86Spec(pattern="imul", writes_flags=True)

    # Atomic exchange / compare-and-exchange.
    specs["xchg"] = X86Spec(pattern="xchg", writes_flags=False)
    specs["xadd"] = X86Spec(pattern="xchg", writes_flags=True)
    # The accumulator is as wide as the operands; the parser picks it.
    specs["cmpxchg"] = X86Spec(pattern="cmpxchg", writes_flags=True)
    specs["cmpxchg8b"] = X86Spec(
        pattern="rmw_1",
        implicit_reads=("eax", "edx", "ebx", "ecx"),
        implicit_writes=("eax", "edx"),
        default_mem_width=8,
        writes_flags=True,
    )
    specs["cmpxchg16b"] = X86Spec(
        pattern="rmw_1",
        implicit_reads=("rax", "rdx", "rbx", "rcx"),
        implicit_writes=("rax", "rdx"),
        default_mem_width=16,
        writes_flags=True,
    )

    # String instructions (with or without explicit operands and rep* prefix).
    specs["movsb"] = X86Spec(pattern="string_movs", string_width=1, reads_flags=True)
    specs["movsw"] = X86Spec(pattern="string_movs", string_width=2, reads_flags=True)
    specs["movsq"] = X86Spec(pattern="string_movs", string_width=8, reads_flags=True)
    specs["stosb"] = X86Spec(pattern="string_stos", string_width=1, reads_flags=True)
    specs["stosw"] = X86Spec(pattern="string_stos", string_width=2, reads_flags=True)
    specs["stosd"] = X86Spec(pattern="string_stos", string_width=4, reads_flags=True)
    specs["stosq"] = X86Spec(pattern="string_stos", string_width=8, reads_flags=True)
    specs["lodsb"] = X86Spec(pattern="string_lods", string_width=1, reads_flags=True)
    specs["lodsw"] = X86Spec(pattern="string_lods", string_width=2, reads_flags=True)
    specs["lodsd"] = X86Spec(pattern="string_lods", string_width=4, reads_flags=True)
    specs["lodsq"] = X86Spec(pattern="string_lods", string_width=8, reads_flags=True)
    specs["scasb"] = X86Spec(
        pattern="string_scas", string_width=1, reads_flags=True, writes_flags=True
    )
    specs["scasw"] = X86Spec(
        pattern="string_scas", string_width=2, reads_flags=True, writes_flags=True
    )
    specs["scasd"] = X86Spec(
        pattern="string_scas", string_width=4, reads_flags=True, writes_flags=True
    )
    specs["scasq"] = X86Spec(
        pattern="string_scas", string_width=8, reads_flags=True, writes_flags=True
    )
    specs["cmpsb"] = X86Spec(
        pattern="string_cmps", string_width=1, reads_flags=True, writes_flags=True
    )
    specs["cmpsw"] = X86Spec(
        pattern="string_cmps", string_width=2, reads_flags=True, writes_flags=True
    )
    specs["cmpsd"] = X86Spec(
        pattern="string_cmps", string_width=4, reads_flags=True, writes_flags=True
    )
    specs["cmpsq"] = X86Spec(
        pattern="string_cmps", string_width=8, reads_flags=True, writes_flags=True
    )
    specs["insb"] = X86Spec(pattern="string_ins", string_width=1, reads_flags=True)
    specs["insw"] = X86Spec(pattern="string_ins", string_width=2, reads_flags=True)
    specs["insd"] = X86Spec(pattern="string_ins", string_width=4, reads_flags=True)
    specs["outsb"] = X86Spec(pattern="string_outs", string_width=1, reads_flags=True)
    specs["outsw"] = X86Spec(pattern="string_outs", string_width=2, reads_flags=True)
    specs["outsd"] = X86Spec(pattern="string_outs", string_width=4, reads_flags=True)

    # SSE/SSE2/SSSE3/SSE4 2-operand read-modify-write ops.
    add(
        (
            "addss",
            "subss",
            "mulss",
            "divss",
            "minss",
            "maxss",
            "sqrtss",
            "rcpss",
            "rsqrtss",
            "cmpeqss",
            "cmpltss",
            "cmpless",
            "cmpunordss",
            "cmpneqss",
            "cmpnltss",
            "cmpnless",
            "cmpordss",
        ),
        X86Spec(pattern="rmw_2", default_mem_width=4),
    )
    add(
        (
            "addsd",
            "subsd",
            "mulsd",
            "divsd",
            "minsd",
            "maxsd",
            "sqrtsd",
            "cmpeqsd",
            "cmpltsd",
            "cmplesd",
            "cmpunordsd",
            "cmpneqsd",
            "cmpnltsd",
            "cmpnlesd",
            "cmpordsd",
        ),
        X86Spec(pattern="rmw_2", default_mem_width=8),
    )
    add(
        (
            "addps",
            "addpd",
            "subps",
            "subpd",
            "mulps",
            "mulpd",
            "divps",
            "divpd",
            "minps",
            "minpd",
            "maxps",
            "maxpd",
            "andps",
            "andpd",
            "orps",
            "orpd",
            "haddps",
            "haddpd",
            "hsubps",
            "hsubpd",
            "addsubps",
            "addsubpd",
            "cmpeqps",
            "cmpeqpd",
            "cmpltps",
            "cmpltpd",
            "cmpleps",
            "cmplepd",
            "cmpunordps",
            "cmpunordpd",
            "cmpneqps",
            "cmpneqpd",
            "cmpnltps",
            "cmpnltpd",
            "cmpnleps",
            "cmpnlepd",
            "cmpordps",
            "cmpordpd",
            "movlhps",
            "movhlps",
            "unpcklps",
            "unpckhps",
            "unpcklpd",
            "unpckhpd",
            "packsswb",
            "packssdw",
            "packuswb",
            "packusdw",
            "paddb",
            "paddw",
            "paddd",
            "paddq",
            "paddsb",
            "paddsw",
            "paddusb",
            "paddusw",
            "psubsb",
            "psubsw",
            "psubusb",
            "psubusw",
            "pmullw",
            "pmulhw",
            "pmulhuw",
            "pmuludq",
            "pmulld",
            "pmuldq",
            "pmaddwd",
            "pmaddubsw",
            "pand",
            "por",
            "pminub",
            "pminsw",
            "pminsb",
            "pminuw",
            "pminsd",
            "pminud",
            "pmaxub",
            "pmaxsw",
            "pmaxsb",
            "pmaxuw",
            "pmaxsd",
            "pmaxud",
            "pavgb",
            "pavgw",
            "psadbw",
            "pshufb",
            "phaddw",
            "phaddd",
            "phsubw",
            "phsubd",
            "punpcklbw",
            "punpcklwd",
            "punpckldq",
            "punpcklqdq",
            "punpckhbw",
            "punpckhwd",
            "punpckhdq",
            "punpckhqdq",
            "psllw",
            "pslld",
            "psllq",
            "pslldq",
            "psrlw",
            "psrld",
            "psrlq",
            "psrldq",
            "psraw",
            "psrad",
            "aesenc",
            "aesenclast",
            "aesdec",
            "aesdeclast",
            # The SHA-512 and SM3 extensions' two-operand message-schedule
            # forms read and write their destination like the SSE originals.
            "vsha512msg1",
            "vsha512msg2",
            "sha1nexte",
            "sha1msg1",
            "sha1msg2",
            "sha256msg1",
            "sha256msg2",
        ),
        X86Spec(pattern="rmw_2", default_mem_width=16),
    )
    # sha256rnds2 takes the W+K sum through xmm0, which LLVM prints as an
    # explicit third operand; the instruction reads it either way. The
    # SHA-512 rounds and SM3's message forms read the state in their first
    # operand and print all three operands.
    specs["sha256rnds2"] = X86Spec(
        pattern="rmw_r_r", default_mem_width=16, implicit_reads=("xmm0",)
    )
    add(
        ("vsha512rnds2", "vsm3msg1", "vsm3msg2"),
        X86Spec(pattern="rmw_r_r", default_mem_width=16),
    )
    # The VEX and EVEX forms of AES-NI, PCLMULQDQ and GFNI are
    # non-destructive: the state comes from the second operand and the
    # result goes to a first operand they do not read (Intel SDM, VAESENC,
    # VPCLMULQDQ, VGF2P8AFFINEQB, VGF2P8MULB). The immediate of the
    # carry-less multiply and the affine forms prints last.
    add(
        (
            "vaesenc",
            "vaesenclast",
            "vaesdec",
            "vaesdeclast",
            "vpclmulqdq",
            "vgf2p8affineqb",
            "vgf2p8affineinvqb",
            "vgf2p8mulb",
        ),
        X86Spec(pattern="vex_alu", default_mem_width=16),
    )
    # vpternlogd/q AND-NOT their destination into the result, so the
    # destination is read; the AVX-512 lane-rotate forms of ChaCha and
    # friends write a fresh register and take an immediate.
    add(
        ("vpternlogd", "vpternlogq"),
        X86Spec(pattern="rmw_r_r", default_mem_width=64),
    )
    add(
        ("vprold", "vprolq", "vprord", "vprorq"),
        X86Spec(pattern="w_r_r", default_mem_width=64),
    )
    # The Key Locker AES forms run a whole 10 or 14 rounds from a wrapped-key
    # handle in memory and report failure through flags.
    add(
        ("aesenc128kl", "aesdec128kl"),
        X86Spec(pattern="rmw_2", default_mem_width=48, writes_flags=True),
    )
    add(
        ("aesenc256kl", "aesdec256kl"),
        X86Spec(pattern="rmw_2", default_mem_width=64, writes_flags=True),
    )
    # The wide forms operate on all eight block registers at once and load the
    # same wrapped-key handle as the single-block forms, 384 bits (m384) for
    # the 128-bit key and 512 bits (m512) for the 256-bit key; only the
    # memory operand prints.
    add(
        ("aesencwide128kl", "aesdecwide128kl"),
        X86Spec(
            pattern="mem_read_1",
            default_mem_width=48,
            writes_flags=True,
            implicit_reads=(_KEY_LOCKER_BLOCK_REGS),
            implicit_writes=(_KEY_LOCKER_BLOCK_REGS),
        ),
    )
    add(
        ("aesencwide256kl", "aesdecwide256kl"),
        X86Spec(
            pattern="mem_read_1",
            default_mem_width=64,
            writes_flags=True,
            implicit_reads=(_KEY_LOCKER_BLOCK_REGS),
            implicit_writes=(_KEY_LOCKER_BLOCK_REGS),
        ),
    )
    add(
        (
            "xorps",
            "xorpd",
            "andnps",
            "andnpd",
            "pxor",
            "pandn",
            "psubb",
            "psubw",
            "psubd",
            "psubq",
            "pcmpeqb",
            "pcmpeqw",
            "pcmpeqd",
            "pcmpeqq",
            "pcmpgtb",
            "pcmpgtw",
            "pcmpgtd",
            "pcmpgtq",
        ),
        X86Spec(pattern="rmw_2", default_mem_width=16, zero_idiom=True),
    )

    # 3-operand write op0, read op1 & op2 (SSE/BMI).
    add(
        (
            "pshufd",
            "pshuflw",
            "pshufhw",
            "roundps",
            "roundpd",
            "aeskeygenassist",
            "vaeskeygenassist",
            # SM4's key-schedule and cipher rounds overwrite their
            # destination; the round keys come from op1 and op2.
            "vsm4key4",
            "vsm4rnds4",
        ),
        X86Spec(pattern="w_r_r", default_mem_width=16),
    )
    # ENCODEKEY128/256 print two operands (error-bits destination, key GPR)
    # and write the wrapped key across the block registers; the fork also
    # lists the first block registers as read.
    specs["encodekey128"] = X86Spec(
        pattern="mov",
        writes_flags=True,
        implicit_reads=("xmm0",),
        implicit_writes=("xmm0", "xmm1", "xmm2", "xmm4", "xmm5", "xmm6"),
    )
    specs["encodekey256"] = X86Spec(
        pattern="mov",
        writes_flags=True,
        implicit_reads=("xmm0", "xmm1"),
        implicit_writes=("xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6"),
    )
    # LOADIWKEY loads the internal wrapping key from its two register
    # operands and XMM0, with the key source and flags in EAX (Intel SDM,
    # LOADIWKEY xmm1, xmm2, <EAX>, <XMM0>); nothing in the register file is
    # written.
    specs["loadiwkey"] = X86Spec(
        pattern="read_only",
        writes_flags=True,
        implicit_reads=("eax", "xmm0"),
    )
    # BMI forms take their memory width from the general-purpose operands.
    add(("andn", "bextr", "bzhi"), X86Spec(pattern="w_r_r", writes_flags=True))
    add(("pdep", "pext", "rorx", "sarx", "shlx", "shrx"), X86Spec(pattern="w_r_r"))
    specs["pextrb"] = X86Spec(pattern="w_r_r", default_mem_width=1)
    specs["pextrw"] = X86Spec(pattern="w_r_r", default_mem_width=2)
    add(("pextrd", "extractps"), X86Spec(pattern="w_r_r", default_mem_width=4))
    specs["pextrq"] = X86Spec(pattern="w_r_r", default_mem_width=8)
    specs["mulx"] = X86Spec(pattern="mulx", implicit_reads=("@dx",))

    # 3-operand read-modify-write op0, read op1 & op2.
    add(
        (
            "shufps",
            "shufpd",
            "blendps",
            "blendpd",
            "pblendw",
            "palignr",
            "dpps",
            "dppd",
            "mpsadbw",
            "pclmulqdq",
            "cmpps",
            "cmppd",
            "cmpss",
            "sha1rnds4",
            # The SSE GFNI affine transforms, SM3's round form and the
            # AVX-512 IFMA pair read their first operand.
            "vsm3rnds2",
            "gf2p8affineqb",
            "gf2p8affineinvqb",
            "vpmadd52luq",
            "vpmadd52huq",
        ),
        X86Spec(pattern="rmw_r_r", default_mem_width=16),
    )
    # The SSE form of GFNI's byte multiply reads its destination like the
    # affine forms read theirs.
    specs["gf2p8mulb"] = X86Spec(pattern="rmw_2", default_mem_width=16)
    # VIA PadLock: the xcrypt block-cipher forms walk a buffer whose
    # descriptors live in the fixed registers, the SHA forms read and update
    # the state registers, and montmul and the RNG store follow the same
    # calling convention. None of them prints an operand. The forms run
    # under a rep prefix whose count is in RCX (blocks for xcrypt, the byte
    # total for xsha), and the chaining modes take the IV pointer in RAX and
    # leave it pointing at the last IV, as the Linux padlock drivers'
    # register constraints state.
    add(
        ("xcryptecb",),
        X86Spec(
            pattern="no_ops",
            implicit_reads=("rbx", "rcx", "rdx", "rsi", "rdi"),
            implicit_writes=("rsi", "rdi"),
        ),
    )
    add(
        ("xcryptcbc", "xcryptctr", "xcryptcfb", "xcryptofb"),
        X86Spec(
            pattern="no_ops",
            implicit_reads=("rax", "rbx", "rcx", "rdx", "rsi", "rdi"),
            implicit_writes=("rax", "rsi", "rdi"),
        ),
    )
    add(
        ("xsha1", "xsha256"),
        X86Spec(
            pattern="no_ops",
            implicit_reads=("rax", "rcx", "rsi", "rdi"),
            implicit_writes=("rax", "rsi", "rdi"),
        ),
    )
    specs["montmul"] = X86Spec(
        pattern="no_ops",
        implicit_reads=("rax", "rsi"),
        implicit_writes=("rax", "rdx", "rsi"),
    )
    specs["xstorerng"] = X86Spec(
        pattern="no_ops",
        implicit_reads=("rdx", "rdi"),
        implicit_writes=("rax", "rdi"),
    )
    specs["pinsrb"] = X86Spec(pattern="rmw_r_r", default_mem_width=1)
    specs["pinsrw"] = X86Spec(pattern="rmw_r_r", default_mem_width=2)
    add(("pinsrd", "insertps"), X86Spec(pattern="rmw_r_r", default_mem_width=4))
    specs["pinsrq"] = X86Spec(pattern="rmw_r_r", default_mem_width=8)
    # Legacy SSE scalar rounding keeps the upper elements of the destination.
    specs["roundss"] = X86Spec(pattern="rmw_r_r", default_mem_width=4)
    specs["roundsd"] = X86Spec(pattern="rmw_r_r", default_mem_width=8)

    # x87 FPU instructions.
    add(
        (
            "fabs",
            "fchs",
            "fsqrt",
            "fsin",
            "fcos",
            "fsincos",
            "fptan",
            "fpatan",
            "f2xm1",
            "fyl2x",
            "frndint",
            "fscale",
            "fprem",
            "fprem1",
            "fdecstp",
            "fincstp",
        ),
        X86Spec(pattern="no_ops", implicit_reads=("st0",), implicit_writes=("st0",)),
    )
    # The double-pop compares read ST0 and ST1 and write only status bits.
    add(
        ("fcompp", "fucompp"),
        X86Spec(pattern="no_ops", implicit_reads=("st0", "st1")),
    )
    # ftst and fxam only set the condition codes from ST0.
    add(("ftst", "fxam"), X86Spec(pattern="no_ops", implicit_reads=("st0",)))
    add(
        ("fld1", "fldz", "fldpi", "fldl2e", "fldl2t", "fldlg2", "fldln2"),
        X86Spec(pattern="no_ops", implicit_writes=("st0",)),
    )
    add(
        ("fld", "fild", "fbld"),
        X86Spec(pattern="read_only", implicit_writes=("st0",), default_mem_width=8),
    )
    add(
        ("fst", "fstp", "fist", "fistp", "fisttp"),
        X86Spec(pattern="write_only", implicit_reads=("st0",), default_mem_width=8),
    )
    specs["fxch"] = X86Spec(pattern="fxch", implicit_reads=("st0",), implicit_writes=("st0",))
    add(
        (
            "fadd",
            "faddp",
            "fsub",
            "fsubp",
            "fsubr",
            "fsubrp",
            "fmul",
            "fmulp",
            "fdiv",
            "fdivp",
            "fdivr",
            "fdivrp",
        ),
        X86Spec(pattern="fpu_arith", default_mem_width=8),
    )
    add(
        ("fiadd", "fisub", "fisubr", "fimul", "fidiv", "fidivr"),
        X86Spec(pattern="fpu_arith", default_mem_width=4),
    )
    add(
        ("fcmovb", "fcmove", "fcmovbe", "fcmovu", "fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu"),
        X86Spec(pattern="rmw_2", reads_flags=True),
    )
    add(
        ("fcomi", "fcompi", "fucomi", "fucompi"),
        X86Spec(pattern="fpu_cmp", writes_flags=True),
    )
    add(
        ("fcom", "fcomp", "fucom", "fucomp", "ficom", "ficomp"),
        X86Spec(pattern="fpu_cmp", default_mem_width=4),
    )
    specs["fldcw"] = X86Spec(pattern="read_only", default_mem_width=2)
    add(("fnstcw", "fstcw", "fnstsw", "fstsw"), X86Spec(pattern="write_only", default_mem_width=2))
    specs["fldenv"] = X86Spec(pattern="read_only", default_mem_width=28, prefixed_mem_width=14)
    specs["frstor"] = X86Spec(pattern="read_only", default_mem_width=108, prefixed_mem_width=94)
    add(
        ("fstenv", "fnstenv"),
        X86Spec(pattern="write_only", default_mem_width=28, prefixed_mem_width=14),
    )
    add(
        ("fsave", "fnsave"),
        X86Spec(pattern="write_only", default_mem_width=108, prefixed_mem_width=94),
    )
    add(("fxrstor", "fxrstor64"), X86Spec(pattern="read_only", default_mem_width=512))
    add(("fxsave", "fxsave64"), X86Spec(pattern="write_only", default_mem_width=512))
    # The XSAVE area size depends on the EDX:EAX component mask and on the
    # processor, so these record the area's address with no width.
    add(
        ("xsave", "xsave64", "xsavec", "xsavec64", "xsaveopt", "xsaveopt64", "xsaves", "xsaves64"),
        X86Spec(pattern="xstate_save", implicit_reads=("eax", "edx")),
    )
    add(
        ("xrstor", "xrstor64", "xrstors", "xrstors64"),
        X86Spec(pattern="xstate_restore", implicit_reads=("eax", "edx")),
    )
    specs["ldmxcsr"] = X86Spec(pattern="read_only", default_mem_width=4)
    specs["stmxcsr"] = X86Spec(pattern="write_only", default_mem_width=4)

    # AVX / VEX 2-, 3-, and 4-operand common mnemonics.
    add(
        (
            "vmovaps",
            "vmovups",
            "vmovapd",
            "vmovupd",
            "vmovdqa",
            "vmovdqu",
            "vmovdqa32",
            "vmovdqa64",
            "vmovdqu32",
            "vmovdqu64",
            "vmovd",
            "vmovq",
            "vmovss",
            "vmovsd",
            "vbroadcastss",
            "vbroadcastsd",
            "vpbroadcastb",
            "vpbroadcastw",
            "vpbroadcastd",
            "vpbroadcastq",
        ),
        X86Spec(pattern="vex_move"),
    )
    add(
        (
            "vaddps",
            "vaddpd",
            "vaddss",
            "vaddsd",
            "vsubps",
            "vsubpd",
            "vsubss",
            "vsubsd",
            "vmulps",
            "vmulpd",
            "vmulss",
            "vmulsd",
            "vdivps",
            "vdivpd",
            "vdivss",
            "vdivsd",
            "vandps",
            "vandpd",
            "vorps",
            "vorpd",
            "vpand",
            "vpor",
            "vpaddb",
            "vpaddw",
            "vpaddd",
            "vpaddq",
            "vpshufb",
            "vpshufd",
            "vpunpcklbw",
            "vpunpcklwd",
            "vpunpckldq",
            "vpunpcklqdq",
            "vpunpckhbw",
            "vpunpckhwd",
            "vpunpckhdq",
            "vpunpckhqdq",
            "vshufps",
            "vshufpd",
            "vperm2i128",
            "vperm2f128",
            "vpermd",
            "vpermq",
        ),
        X86Spec(pattern="vex_alu"),
    )
    add(
        ("vpxor", "vxorps", "vxorpd", "vpandn", "vandnps", "vandnpd")
        + tuple(f"vpsub{s}" for s in "bwdq")
        + tuple(f"vpcmp{c}{s}" for c in ("eq", "gt") for s in "bwdq"),
        X86Spec(pattern="vex_alu", zero_idiom=True),
    )
    # FMA forms accumulate into the destination, which is also a source.
    fma_names: list[str] = []
    for op in ("vfmadd", "vfmsub", "vfnmadd", "vfnmsub", "vfmaddsub", "vfmsubadd"):
        suffixes = ("ps", "pd") if op in ("vfmaddsub", "vfmsubadd") else ("ps", "pd", "ss", "sd")
        for order in ("132", "213", "231"):
            fma_names.extend(f"{op}{order}{sfx}" for sfx in suffixes)
    add(tuple(fma_names), X86Spec(pattern="fma"))
    add(
        ("vucomiss", "vcomiss"),
        X86Spec(pattern="read_only", default_mem_width=4, writes_flags=True),
    )
    add(
        ("vucomisd", "vcomisd"),
        X86Spec(pattern="read_only", default_mem_width=8, writes_flags=True),
    )

    return specs


X86_SPECS: dict[str, X86Spec] = _build_x86_specs()
