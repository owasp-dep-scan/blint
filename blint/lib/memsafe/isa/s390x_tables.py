"""Register and instruction semantics tables for IBM z/Architecture (s390x).

The table is deliberately small: the cipher-message (CPACF) instructions,
whose buffer and parameter-block registers the printer leaves out, and the
few ordinary forms a crypto function's prologue and epilogue are built
from. Every other mnemonic stays not parsed, which is the safe default.
"""

from __future__ import annotations

from dataclasses import dataclass

from blint.lib.memsafe.isa.model import InstructionKind, MemoryDirection, RegisterUse


def _build_s390x_registers() -> dict[str, tuple[str, int]]:
    regs: dict[str, tuple[str, int]] = {}
    for idx in range(16):
        # The printer spells the registers with the percent prefix (%r0);
        # the bare spellings are accepted so hand-written assembly parses too.
        regs[f"%r{idx}"] = (f"r{idx}", 64)
        regs[f"r{idx}"] = (f"r{idx}", 64)
    return regs


S390X_REGISTERS: dict[str, tuple[str, int]] = _build_s390x_registers()

# The address space of the machine: every computed target wraps here.
S390X_MASK = (1 << 64) - 1


def make_implicit_s390x_reg(family: str) -> RegisterUse:
    """Construct an implicit ``RegisterUse`` for a z/Architecture general register."""
    return RegisterUse(name=family, family=family, width=64, implicit=True)


def lookup_s390x_register(token: str) -> RegisterUse | None:
    """Resolve a z/Architecture register name (``%r2`` or ``r2``) to ``RegisterUse``.

    The model records the register without the printer's percent prefix,
    the way the PowerPC model records ``3`` as ``r3``.
    """
    key = (token or "").strip().lower()
    entry = S390X_REGISTERS.get(key)
    if entry is None:
        return None
    family, width = entry
    return RegisterUse(name=family, family=family, width=width)


def lookup_s390x_structured_register(
    asm_name: str, *, implicit: bool = False
) -> RegisterUse | None:
    """Map a register of nyxstone's structured result to the operand model.

    The fork names the registers as the printer prints them (``%r2``).
    The condition code (``%cc``) is outside the model, so the fork's
    implicit condition-code accesses drop, as they do on the text path.
    """
    reg = lookup_s390x_register(asm_name)
    if reg is None:
        return None
    return RegisterUse(name=reg.name, family=reg.family, width=reg.width, implicit=implicit)


@dataclass(frozen=True)
class S390xSpec:
    """Semantics entry for one z/Architecture mnemonic.

    ``implicit_reads`` and ``implicit_writes`` name the general registers
    the instruction uses without printing them. On the CPACF instructions
    the function code lives in general register 0 and the parameter block
    pointer in general register 1. Both are inputs only: the instructions
    update the parameter block in memory, not the pointer to it, and LLVM's
    descriptors list the two as uses alone. ``kmac`` is the exception for
    register 0, whose flag bits the HMAC functions update (the Linux
    ``_cpacf_kmac`` helper reads register 0 back after the loop).

    ``pair_operands`` lists the printed operands that name an even-odd
    register pair (Principles of Operation, the R fields that must be
    even): the even register holds an address and the odd one a length,
    and the instruction reads both and, when it updates the even register,
    updates the length beside it. The printer names only the even register.

    ``may_write_operands`` lists the printed operands the instruction may
    update depending on the function code in register 0, which the decoder
    cannot see; they are recorded as written so no analysis assumes them
    preserved.

    ``memory_incomplete`` marks the forms whose structured result carries
    ``memory_incomplete`` on purpose: the CPACF instructions reach through
    the parameter block without a decomposable address, and the
    displacement loads and stores whose access the fork leaves
    undecomposed but whose base register and displacement the operands
    carry in full. The builders take the flag and fill what the operands
    say instead of refusing the instruction.
    """

    pattern: str
    kind: InstructionKind = InstructionKind.OTHER
    implicit_reads: tuple[str, ...] = ()
    implicit_writes: tuple[str, ...] = ()
    mem_width: int | None = None
    mem_direction: MemoryDirection = MemoryDirection.READ
    memory_incomplete: bool = False
    pair_operands: tuple[int, ...] = ()
    may_write_operands: tuple[int, ...] = ()


# The condition-code masks of the z/Architecture branch instructions, as
# the printer spells them in the mnemonic suffix (the same set blint's
# disassembler metrics use). The raw-mask `bc`/`bcr` spellings stay out:
# nyxstone prints them only for masks with no alias.
S390X_MASKS: tuple[str, ...] = (
    "o", "h", "p", "nle", "l", "m", "nhe", "lh", "ne", "nz",
    "e", "z", "nlh", "he", "nl", "nm", "le", "nh", "np", "no",
)  # fmt: skip


def _build_s390x_semantics() -> dict[str, S390xSpec]:
    specs: dict[str, S390xSpec] = {}

    # CPACF buffer forms: every printed register names a buffer the
    # instruction both reads and writes. The first operand of the cipher
    # forms is the destination address alone; the second is the source
    # address and length pair. The three-register forms add the counter
    # address (kmctr) or the additional-data pair (kma). The random number
    # forms (ppno, and prno, its MSA 7 name) take two pairs.
    cpacf_reads = ("r0", "r1")
    for name in ("km", "kmc", "kmf", "kmo"):
        specs[name] = S390xSpec(
            pattern="cpacf_buffers",
            implicit_reads=cpacf_reads,
            memory_incomplete=True,
            pair_operands=(1,),
        )
    for name in ("ppno", "prno"):
        specs[name] = S390xSpec(
            pattern="cpacf_buffers",
            implicit_reads=cpacf_reads,
            memory_incomplete=True,
            pair_operands=(0, 1),
        )
    specs["kmctr"] = S390xSpec(
        pattern="cpacf_buffers3",
        implicit_reads=cpacf_reads,
        memory_incomplete=True,
        pair_operands=(1,),
    )
    specs["kma"] = S390xSpec(
        pattern="cpacf_buffers3",
        implicit_reads=cpacf_reads,
        memory_incomplete=True,
        pair_operands=(1, 2),
    )
    # kimd/klmd print two registers, of which the second names the operand
    # pair the instruction reads and updates. The MSA 12 option forms
    # (``kimd %r2, %r4, 1``) add an immediate function selection and write
    # both registers. kmac and kdsa keep the two-register shape.
    for name in ("kimd", "kdsa"):
        specs[name] = S390xSpec(
            pattern="cpacf_pair",
            implicit_reads=cpacf_reads,
            memory_incomplete=True,
            pair_operands=(1,),
        )
    # klmd's SHAKE functions write the digest through the first operand: R1
    # names an even-odd pair holding the output address and length, and the
    # instruction advances the address and reduces the length as it stores
    # (Principles of Operation, COMPUTE LAST MESSAGE DIGEST, the SHAKE
    # function codes). The other functions ignore R1, and the function code
    # sits in register 0, so the R1 pair is recorded as read and possibly
    # written on every klmd.
    specs["klmd"] = S390xSpec(
        pattern="cpacf_pair",
        implicit_reads=cpacf_reads,
        memory_incomplete=True,
        pair_operands=(0, 1),
        may_write_operands=(0,),
    )
    specs["kmac"] = S390xSpec(
        pattern="cpacf_pair",
        implicit_reads=cpacf_reads,
        implicit_writes=("r0",),
        memory_incomplete=True,
        pair_operands=(1,),
    )
    # pcc and pckmo run from the parameter block alone; pckmo sets no
    # condition code.
    specs["pcc"] = S390xSpec(
        pattern="cpacf_none",
        implicit_reads=cpacf_reads,
        memory_incomplete=True,
    )
    specs["pckmo"] = S390xSpec(pattern="cpacf_none", implicit_reads=cpacf_reads)

    # Control flow. `br %r14` is the return; any other register makes it an
    # indirect branch (the branch_reg pattern decides in the parser). The
    # branch-and-save forms write the link information into their first
    # register (Principles of Operation, BRANCH AND SAVE), which LLVM's
    # descriptors list as a use.
    specs["br"] = S390xSpec(pattern="branch_reg", kind=InstructionKind.INDIRECT_JUMP)
    for name in ("brasl", "bras"):
        specs[name] = S390xSpec(pattern="branch_target", kind=InstructionKind.CALL)
    specs["basr"] = S390xSpec(pattern="branch_reg2", kind=InstructionKind.INDIRECT_CALL)
    for name in ("j", "jg"):
        specs[name] = S390xSpec(pattern="branch_target", kind=InstructionKind.JUMP)
    for mask in S390X_MASKS:
        specs[f"j{mask}"] = S390xSpec(pattern="branch_target", kind=InstructionKind.COND_BRANCH)
        specs[f"jg{mask}"] = S390xSpec(pattern="branch_target", kind=InstructionKind.COND_BRANCH)

    # Displacement loads and stores. The address operand prints as
    # disp(base), whose register and displacement reach the structured
    # result undecomposed.
    specs["lg"] = S390xSpec(
        pattern="load_disp",
        mem_width=8,
        mem_direction=MemoryDirection.READ,
        memory_incomplete=True,
    )
    for name, width in (("st", 4), ("stg", 8)):
        specs[name] = S390xSpec(
            pattern="store_disp",
            mem_width=width,
            mem_direction=MemoryDirection.WRITE,
            memory_incomplete=True,
        )

    # Register and immediate moves.
    specs["lghi"] = S390xSpec(pattern="dst_imm")
    specs["llihf"] = S390xSpec(pattern="dst_imm")
    specs["llilh"] = S390xSpec(pattern="dst_imm")
    specs["aghi"] = S390xSpec(pattern="dst_rw_imm")
    specs["agr"] = S390xSpec(pattern="dst_rw_src")
    for name in ("lgr", "ltgr"):
        specs[name] = S390xSpec(pattern="dst_src")
    # The 32-bit lr replaces bits 32-63 and keeps the high word of the
    # 64-bit register, so the register is read as well as written.
    specs["lr"] = S390xSpec(pattern="dst_low_src")
    specs["tmhh"] = S390xSpec(pattern="src_imm")

    # The compiler's no-ops: the BC mask 0 form prints as `nop` and the
    # BCR mask 0 form as `nopr`.
    for name in ("nop", "nopr"):
        specs[name] = S390xSpec(pattern="none")

    return specs


S390X_SEMANTICS: dict[str, S390xSpec] = _build_s390x_semantics()


def s390x_pair_halves(
    spec: S390xSpec, operand_text: str, written: set[str]
) -> tuple[list[RegisterUse], list[RegisterUse]]:
    """The odd registers of the printed pair operands, as (reads, writes).

    Each pair operand prints its even register; the odd register beside it
    is read, and written when the even register is.
    """
    reads: list[RegisterUse] = []
    writes: list[RegisterUse] = []
    tokens = [tok.strip() for tok in (operand_text or "").split(",")]
    for index in spec.pair_operands:
        if index >= len(tokens):
            continue
        even = lookup_s390x_register(tokens[index])
        if even is None or not even.family[1:].isdigit():
            continue
        number = int(even.family[1:])
        if number % 2 or number >= 15:
            continue
        odd = f"r{number + 1}"
        reads.append(RegisterUse(name=odd, family=odd, width=64))
        if even.family in written:
            writes.append(RegisterUse(name=odd, family=odd, width=64))
    return reads, writes


def lookup_s390x_spec(mnemonic: str) -> S390xSpec | None:
    """Look up a z/Architecture mnemonic."""
    return S390X_SEMANTICS.get((mnemonic or "").strip().lower())
