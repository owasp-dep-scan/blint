"""Build the operand model for AArch64 from nyxstone's structured result.

The structured result carries the registers, the decomposed memory
accesses (post-index offsets, tag accesses, ``dc`` blocks, prefetches), the
resolved branch, ``adr`` and ``adrp`` targets and the decoded value of the
operands LLVM keeps in the encoding: the condition, a logical immediate, a
shift or extend modifier, the bitfield fields, the movz/movn shift, the
flags and the system register. The builder takes those values as they come.

What the fork does not give is read from other places, each with its
reason:

* The printed spelling of each explicit register (``v0.16b`` where LLVM
  names the register ``q0``, ``w3`` where it names ``x3``): the fork gives
  the register, not how it prints. The operands are aligned with the
  printed registers.
* The zero register an alias hides (``tst``, ``cmp``, ``mvn``, ``neg``,
  ``mov``): the fork still lists the operand.
* The SVE logical immediate, the SVE ``imm8`` with its shift and the SVE
  floating-point immediates: no decoded value.
* The integer compare against zero (``cmeq v0.4s, v1.4s, #0``): no operand
  for the zero.
* The immediates an alias prints differently from the encoded fields:
  ``mov`` with a bitmask prints it signed at the register width,
  ``mov x0, sp`` (an ``add`` of zero) prints none, the extend aliases
  (``uxtb``, ``sxtw``) print no bitfield value, and ``mov`` with
  ``movz``/``movn`` prints the shifted value as one signed number. The
  fork decodes the fields of the instruction, not the alias rendering, so
  the builder keys on the printed mnemonic.
* The aliases that print the inverse of the encoded condition (``cset``,
  ``cinc``), and ``lsl`` for the default extend of an ``sp`` operand: how
  the alias prints is not in the operand.

The semantics table in ``aarch64_tables`` layers the facts the structured
result does not carry: the load sign extension, the ``w``-register and
partial vector writes that zero the rest of the register, and the flag
accesses (LLVM's descriptors list NZCV and SP conservatively).
"""

from __future__ import annotations

import re
from dataclasses import replace
from typing import Any

from blint.lib.memsafe.isa._common import (
    dedup_regs,
    split_mnemonic_and_operands,
    split_operands_balanced,
)
from blint.lib.memsafe.isa.aarch64_fields import decode_logical_immediate
from blint.lib.memsafe.isa.aarch64_parser import _parse_reg_list
from blint.lib.memsafe.isa.aarch64_tables import (
    AARCH64_SPECS,
    AArch64Spec,
    lookup_aarch64_register,
    lookup_aarch64_structured_register,
    make_implicit_aarch64_reg,
)
from blint.lib.memsafe.isa.model import (
    Immediate,
    Instruction,
    MemoryAccess,
    MemoryDirection,
    RegisterUse,
    WritebackMode,
)
from blint.lib.memsafe.isa.structured import (
    STRUCTURED_SOURCE,
    NotMapped,
    build_or_not_parsed,
    extras_for,
    map_explicit_registers,
    map_implicit_registers,
    map_kind,
    memory_direction,
    memory_registers,
    memory_writeback,
    not_parsed,
    sign_extend,
)

_OPCODE_WIDTH = re.compile(r"^([A-Z0-9]+?)([XW])(ri|rs|rx64|rx|i)$")


def build_aarch64(sins: Any, *, arch: str) -> Instruction:
    """Build the model record for one structured AArch64 instruction."""
    mnemonic, operand_text = split_mnemonic_and_operands(sins.assembly)
    spec = AARCH64_SPECS.get(mnemonic)
    if spec is None:
        return not_parsed(sins, arch=arch, mode=None, detail=f"unsupported mnemonic: {mnemonic}")
    return build_or_not_parsed(
        sins,
        arch=arch,
        mode=None,
        build=lambda: _build(sins, spec=spec, mnemonic=mnemonic, operand_text=operand_text),
        mnemonic=mnemonic,
        operand_text=operand_text,
    )


_SVE_LOGICAL_IMMEDIATE = frozenset({"AND_ZI", "ORR_ZI", "EOR_ZI", "DUPM_ZI"})
_ELEMENT_BITS = {"b": 8, "h": 16, "s": 32, "d": 64}


def _element_bits(regs: list[RegisterUse]) -> int | None:
    """The element size of the first destination printed as ``z8.s``."""
    for reg in regs:
        if reg.family.startswith("z") and "." in reg.name:
            return _ELEMENT_BITS.get(reg.name.split(".", 1)[1][:1])
    return None


def _operand_bits(opcode_name: str) -> tuple[str, int, str] | None:
    """The ``(base, bits, form)`` of an opcode name such as ``ANDSXri``."""
    match = _OPCODE_WIDTH.match(opcode_name)
    if match is None:
        return None
    base, width, form = match.groups()
    return base, 64 if width == "X" else 32, form


_SVE_UNSIGNED_IMM8 = re.compile(r"^(ADD|SUB|SUBR|SQADD|SQSUB|UQADD|UQSUB)_ZI_")
_SVE_SIGNED_IMM8 = re.compile(r"^(DUP_ZI|CPY_ZP[zm]I)_")
# SVE floating-point immediates arrive as the raw encoding.
_SVE_FP_IMMEDIATE = re.compile(r"^(FCPY|FDUP|F[A-Z0-9]+_ZPmI)")
_HIDDEN_ZERO_SOURCE = frozenset({"mvn", "neg", "negs", "ngc", "ngcs", "mov"})
# The multiply aliases hide the zero accumulator, the last source operand.
_MOVI_64_BIT = frozenset({"MOVID", "MOVIv2d_ns"})
_HIDDEN_ZERO_ACCUMULATOR = frozenset({"mul", "mneg", "smull", "smnegl", "umull", "umnegl"})
_INVERTED_CONDITION_ALIASES = frozenset({"cset", "csetm", "cinc", "cinv", "cneg"})
# The integer compare against zero has no immediate operand in the result.
_ZERO_COMPARE = re.compile(r"^CM(EQ|GE|GT|LE|LT)v\w*rz$")
_EXTEND_ALIASES = frozenset({"uxtb", "uxth", "sxtb", "sxth", "sxtw"})
_INVERSE_CONDITION = {
    "eq": "ne",
    "ne": "eq",
    "hs": "lo",
    "lo": "hs",
    "mi": "pl",
    "pl": "mi",
    "vs": "vc",
    "vc": "vs",
    "hi": "ls",
    "ls": "hi",
    "ge": "lt",
    "lt": "ge",
    "gt": "le",
    "le": "gt",
    "al": "nv",
    "nv": "al",
}


def _alu_immediates(
    sins: Any,
    mnemonic: str,
    plain: list[Any],
    element_bits: int | None,
    sp_involved: bool,
) -> tuple[list[int], tuple[str, int] | None]:
    """The immediates and the register modifier of an arithmetic form.

    The fork decodes the value of the operands whose encoding packs fields
    (``value_meaning``); the SVE immediates that carry no value are the
    exception and are decoded here.
    """
    imms = [op.imm for op in plain]
    if sins.opcode_name in _SVE_LOGICAL_IMMEDIATE and imms:
        # The SVE logical immediate has no decoded value: it is a 64-bit
        # pattern printed at the element size of the destination.
        value = decode_logical_immediate(imms[0], 64)
        if value is None or element_bits is None:
            raise NotMapped(f"{mnemonic}: undecodable logical immediate {imms[0]}")
        value &= (1 << element_bits) - 1
        if sins.opcode_name == "DUPM_ZI":
            # The ``mov z.h, #imm`` alias prints a bitmask that fits 16
            # signed bits as a signed value and any other one in hex.
            signed = sign_extend(value, element_bits)
            if -32768 <= signed <= 32767:
                value = signed
        return [value], None
    if _SVE_FP_IMMEDIATE.match(sins.opcode_name):
        return [], None
    if len(imms) == 2 and imms[1] in (0, 8):
        # SVE ``imm8`` with an optional ``lsl #8`` carries no decoded value:
        # the printer shows it shifted, signed for the copy forms.
        if _SVE_UNSIGNED_IMM8.match(sins.opcode_name):
            return [imms[0] << imms[1]], None
        if _SVE_SIGNED_IMM8.match(sins.opcode_name):
            return [sign_extend(imms[0], 8) << imms[1]], None
    if _ZERO_COMPARE.match(sins.opcode_name):
        return [0], None
    parsed = _operand_bits(sins.opcode_name)
    if parsed is None:
        values: list[int] = []
        shift: tuple[str, int] | None = None
        for op in plain:
            if op.value_meaning == "float_bits":
                continue
            if op.value_meaning == "shift_amount":
                # The shift of a vector immediate prints only when not zero.
                shift = (op.shift, op.value) if op.value else None
                continue
            if sins.opcode_name in _MOVI_64_BIT:
                # The 64-bit forms print the expanded constant in hex.
                values.append(op.value & ((1 << 64) - 1))
                continue
            values.append(op.imm)
        return values, shift
    base, bits, form = parsed
    if form in ("rs", "rx", "rx64"):
        if not plain or not plain[-1].has_value:
            return [], None
        kind, amount = plain[-1].shift, plain[-1].value
        if form == "rs":
            return [], (kind, amount) if kind != "lsl" or amount else None
        # With sp as an operand, the default extend prints as ``lsl`` and
        # nothing at all for an amount of zero.
        if sp_involved and kind == ("uxtx" if form == "rx64" else "uxtw" if bits == 32 else None):
            return [], ("lsl", amount) if amount else None
        return [], (kind, amount)
    if form == "ri":
        if base in ("AND", "ANDS", "ORR", "EOR") and plain and plain[0].has_value:
            value = plain[0].value
            # The printer shows the bitmask of ``mov`` as a signed value
            # and every other one at the width of the register.
            return [
                sign_extend(value, bits) if mnemonic == "mov" else value & ((1 << bits) - 1)
            ], None
        if base == "ADD" and mnemonic == "mov":
            # ``mov x0, sp`` is ``add x0, sp, #0`` and prints no immediate.
            return [], None
        if base in ("ADD", "ADDS", "SUB", "SUBS") and len(imms) == 2:
            return [imms[0]], ("lsl", imms[1]) if imms[1] else None
        if base in ("UBFM", "SBFM", "BFM"):
            if mnemonic in _EXTEND_ALIASES:
                return [], None
            valued = [op.value for op in plain if op.has_value]
            return (valued if valued else imms), None
    if form == "i" and base in ("MOVZ", "MOVN", "MOVK") and len(imms) == 2:
        shift_amount = plain[1].value if plain[1].has_value else imms[1]
        if mnemonic == "mov":
            value = imms[0] << shift_amount
            # The printer shows the value as a signed number of the register width.
            return [sign_extend(~value if base == "MOVN" else value, bits)], None
        return [imms[0]], ("lsl", shift_amount) if shift_amount else None
    return imms, None


# ---------------------------------------------------------------------------
# Register spelling


def _spelling_key(reg: RegisterUse) -> tuple:
    """The register a spelling names: ``z12`` and ``s12`` are both register 12."""
    family = reg.family
    if family[:1] in ("v", "z") and family[1:].isdigit():
        return ("v", int(family[1:]))
    return (family,)


def _printed_registers(printed_ops: list[str]) -> list[RegisterUse]:
    """The registers the printed operands name, outside the address and its offset."""
    names: list[RegisterUse] = []
    after_address = False
    for token in printed_ops:
        text = token.strip()
        if text.startswith("["):
            after_address = True
            continue
        if after_address:
            after_address = False
            continue
        if text.startswith("{"):
            parsed = _parse_reg_list(text)
            if parsed is not None:
                names.extend(parsed[0])
            continue
        reg = lookup_aarch64_register(text.lstrip("#"))
        if reg is not None:
            names.append(reg)
    return names


def _align(operands: list[tuple], printed: list[RegisterUse]) -> dict[int, RegisterUse]:
    """Pair operand registers with printed spellings, keeping the order.

    The printer drops operands the alias hides (the zero register of
    ``mov`` and ``cmp``) and the tied copies LLVM lists twice, so the
    operand list is longer than the printed one. A longest common
    subsequence over the register each side names pairs them; ties go
    to the later operand, which leaves the hidden zero register of
    ``cmp xzr, x1`` unmatched, not the one it prints.
    """
    keys_a = [item[2] for item in operands]
    keys_b = [_spelling_key(reg) for reg in printed]
    n, m = len(keys_a), len(keys_b)
    table = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(1, n + 1):
        for j in range(1, m + 1):
            if keys_a[i - 1] == keys_b[j - 1]:
                table[i][j] = table[i - 1][j - 1] + 1
            else:
                table[i][j] = max(table[i - 1][j], table[i][j - 1])
    pairs: dict[int, RegisterUse] = {}
    i, j = n, m
    while i > 0 and j > 0:
        if keys_a[i - 1] == keys_b[j - 1]:
            pairs[i - 1] = printed[j - 1]
            i -= 1
            j -= 1
        elif table[i - 1][j] >= table[i][j - 1]:
            i -= 1
        else:
            j -= 1
    return pairs


class _Spellings:
    """The printed spelling of each explicit register operand."""

    def __init__(self, sins: Any, printed_ops: list[str], *, hidden: str | None = None) -> None:
        items: list[tuple] = []  # (op index, member, key, is_def, is_use, op id)
        # The base register a writeback form defines is not printed apart
        # from the address (``str w25, [x25, #-44]!`` shows w25 once).
        writeback_base = (
            sins.memory[0].base.id
            if sins.memory and sins.memory[0].writeback.name != "NONE"
            else None
        )
        for index, op in enumerate(sins.operands):
            if op.kind.name != "Register" or not op.reg.id:
                continue
            if op.role in ("base", "index", "writeback_offset"):
                continue
            if (
                writeback_base is not None
                and op.is_def
                and not op.is_use
                and op.reg.id == writeback_base
            ):
                writeback_base = None
                continue
            parts = op.reg.asm_name.split("_") if "_" in op.reg.asm_name else [op.reg.asm_name]
            for member, part in enumerate(parts):
                reg = lookup_aarch64_structured_register(part)
                if reg is None:
                    continue
                items.append((index, member, _spelling_key(reg), op.is_def, op.is_use, op.reg.id))
        printed = _printed_registers(printed_ops)
        # The aliases ``tst``/``cmp`` hide a zero destination and ``mvn``/
        # ``neg``/``mov`` a zero source, and the fork still lists the
        # operand: the first pure zero destination (or source) is the
        # hidden one.
        zero_items = [item for item in items if item[2] == ("xzr",) and item[1] == 0]
        if hidden == "dest":
            candidates = [item for item in zero_items if item[3] and not item[4]]
        else:
            candidates = [item for item in zero_items if item[4] and not item[3]]
        if hidden == "accumulator":
            candidates = candidates[-1:]
        printed_zeros = sum(1 for reg in printed if _spelling_key(reg) == ("xzr",))
        if hidden and len(zero_items) > printed_zeros:
            items = [item for item in items if item not in candidates[:1]]
        # The first use of a register the instruction also defines is the
        # tie LLVM lists after the destination; it prints once.
        defs = {(item[5], item[1]): position for position, item in enumerate(items) if item[3]}
        tied: dict[int, int] = {}
        tie_op: int | None = None
        for position, item in enumerate(items):
            if len(items) <= len(printed):
                break
            if item[3] or not item[4] or (item[5], item[1]) not in defs:
                continue
            if tie_op is None:
                tie_op = item[0]
            if item[0] == tie_op:
                tied[position] = defs[(item[5], item[1])]
        free = [position for position in range(len(items)) if position not in tied]
        aligned = _align([items[position] for position in free], printed)
        by_position: dict[int, RegisterUse] = {free[k]: reg for k, reg in aligned.items()}
        for position, target in tied.items():
            if target in by_position:
                by_position[position] = by_position[target]
        # An operand the printer shows once stands for every operand that
        # names the same register (``mov v0.16b, v1.16b`` lists v1 twice).
        printed_by_key = {_spelling_key(reg): reg for reg in by_position.values()}
        self.lane_ops: list[int] = []
        self.zero_ops: dict[int, RegisterUse | None] = {}
        self.reads: list[tuple[tuple, RegisterUse]] = []
        self.writes: list[tuple[tuple, RegisterUse]] = []
        for position, item in enumerate(items):
            spelled = by_position.get(position)
            if spelled is None and item[2] not in (("xzr",),):
                spelled = printed_by_key.get(item[2])
            elif spelled is None and item[1] == 0:
                # The operand order of an atomic differs from the printed
                # order, so the alignment can miss a zero register that
                # the text shows (``ldsminal wzr, w25, [x22]``).
                spelled = next(
                    (
                        reg
                        for reg in printed
                        if reg.family == "xzr" and reg not in by_position.values()
                    ),
                    None,
                )
            if item[2] == ("xzr",) and item[1] == 0:
                self.zero_ops[item[0]] = spelled
            if spelled is not None and "[" in spelled.name and position not in tied:
                self.lane_ops.append(item[0])
            if spelled is None:
                continue
            if item[3]:
                self.writes.append((item[2], spelled))
            if item[4]:
                self.reads.append((item[2], spelled))

    def zero_op(self, op: Any, index: int) -> RegisterUse | None:
        if op.role == "index":
            # A zero index register prints inside the address.
            return lookup_aarch64_structured_register(op.reg.asm_name)
        return self.zero_ops.get(index)

    def apply(
        self, regs: list[RegisterUse], records: list[tuple[tuple, RegisterUse]]
    ) -> list[RegisterUse]:
        """Replace each explicit register by its printed spelling."""
        pool = list(records)
        out: list[RegisterUse] = []
        for reg in regs:
            replaced = reg
            if not reg.implicit and not reg.name.startswith(("xzr", "wzr")):
                key = _spelling_key(reg)
                for position, (record_key, spelled) in enumerate(pool):
                    if record_key == key:
                        replaced = spelled
                        del pool[position]
                        break
            out.append(replaced)
        return out


# ---------------------------------------------------------------------------
# The instruction


def _build(
    sins: Any,
    *,
    spec: AArch64Spec,
    mnemonic: str,
    operand_text: str,
) -> Instruction:
    printed_ops = split_operands_balanced(operand_text) or []
    memory: list[MemoryAccess] = []
    immediates: list[Immediate] = []
    kind = map_kind(sins)
    target: int | None = None
    pc_relative_target: int | None = None
    condition = spec.condition
    operand_shift: tuple[str, int] | None = None
    spellings = _Spellings(
        sins,
        printed_ops,
        hidden="dest"
        if spec.pattern == "cmp"
        else "source"
        if mnemonic in _HIDDEN_ZERO_SOURCE
        else "accumulator"
        if mnemonic in _HIDDEN_ZERO_ACCUMULATOR
        else None,
    )
    # The lane index of an element operand (``v27.s[1]``) is part of the
    # register's spelling, not an immediate of the model.
    lane_indexes = {
        next(
            (i for i, op in enumerate(sins.operands) if i > lane and op.kind.name == "Immediate"),
            -1,
        )
        for lane in spellings.lane_ops
    }
    plain = [
        op
        for i, op in enumerate(sins.operands)
        if op.kind.name in ("Immediate", "PcRelative")
        and op.memory_index < 0
        and i not in lane_indexes
    ]
    regs_read, regs_written = map_explicit_registers(
        sins,
        lookup_aarch64_structured_register,
        zero_op=spellings.zero_op,
    )
    regs_read = spellings.apply(regs_read, spellings.reads)
    regs_written = spellings.apply(regs_written, spellings.writes)
    implicit_reads, implicit_writes = map_implicit_registers(
        sins, lookup_aarch64_structured_register
    )
    regs_read.extend(implicit_reads)
    regs_written.extend(implicit_writes)
    pattern = spec.pattern
    if pattern in ("adr", "adrp"):
        if not plain or not plain[-1].has_target:
            raise NotMapped(f"{mnemonic} has no resolved target")
        resolved = plain[-1].target
        base = sins.address & ~0xFFF if pattern == "adrp" else sins.address
        pc_relative_target = resolved
        immediates.append(
            Immediate(value=sign_extend(resolved - base, 64), resolved_address=resolved)
        )

    elif pattern == "load" or pattern in (
        "load_pair",
        "store",
        "store_pair",
        "store_excl",
        "store_excl_pair",
        "atomic_ldop",
        "atomic_stop",
        "atomic_cas",
        "atomic_casp",
        "load_struct",
        "load_struct_rep",
        "store_struct",
        "sve_load",
        "sve_store",
        "prefetch",
    ):
        mem = _memory(sins, spec=spec)
        if mem is None:
            raise NotMapped(f"unmapped {mnemonic} memory operand")
        if mem.pc_relative_address is not None:
            pc_relative_target = mem.pc_relative_address
        memory.append(mem)
        if spec.reads_dest and regs_written:
            regs_read.append(regs_written[0])
        _record_literal_base(mem, regs_read)
        if pattern == "prefetch" and plain:
            immediates.append(Immediate(value=plain[0].imm))

    elif pattern == "dc":
        # ``dc zva`` and its tag variants write a block whose size sits in
        # DCZID_EL0: the fork reports the access without a width. The other
        # cache operations carry no access.
        if sins.memory:
            mem = _memory(sins, spec=spec)
            if mem is not None:
                memory.append(mem)

    elif pattern in ("sys", "sysl"):
        # The op1 and op2 fields are the two immediates the model records.
        if len(plain) != 4:
            raise NotMapped(f"{mnemonic} has {len(plain)} immediates, not the four system fields")
        immediates.extend((Immediate(value=plain[0].imm), Immediate(value=plain[3].imm)))

    elif pattern in ("cbz", "tbz", "branch_imm"):
        if not sins.has_branch_target:
            raise NotMapped(f"{mnemonic} has no resolved target")
        target = sins.branch_target
        immediates.append(
            Immediate(value=sign_extend(target - sins.address, 64), resolved_address=target)
        )
        if pattern == "tbz":
            if not plain:
                raise NotMapped(f"{mnemonic} has no bit immediate")
            immediates.insert(0, Immediate(value=plain[0].imm))

    elif pattern == "ret":
        # LLVM never prints ``x30``: the alias without an operand names
        # the link register implicitly.
        regs_read = [
            replace(reg, implicit=True) if reg.family == "x30" else reg for reg in regs_read
        ]

    elif pattern in ("csel", "cset", "cinc", "ccmp"):
        if not plain:
            raise NotMapped(f"{mnemonic} has no condition field")
        field = plain[-1]
        if field.value_meaning != "condition":
            raise NotMapped(f"{mnemonic} has no decoded condition")
        # The aliases ``cset``, ``cinc`` and the like print the inverse of
        # the condition the instruction encodes.
        condition = (
            _INVERSE_CONDITION[field.value_name]
            if mnemonic in _INVERTED_CONDITION_ALIASES
            else field.value_name
        )
        if pattern == "ccmp":
            immediates.extend(Immediate(value=op.imm) for op in plain[:-1])

    elif pattern in ("alu", "rmw_alu", "cmp"):
        values, operand_shift = _alu_immediates(
            sins,
            mnemonic,
            plain,
            _element_bits(regs_written),
            any(r.family == "sp" and not r.implicit for r in regs_read + regs_written),
        )
        immediates.extend(Immediate(value=value) for value in values)

    elif pattern == "barrier" or pattern == "opt_imm":
        if plain:
            immediates.append(Immediate(value=plain[0].imm))

    elif pattern in ("mrs", "msr") and any(
        op.value_meaning == "system_register" and op.value_name == "nzcv" for op in sins.operands
    ):
        # The NZCV system register is the flags the model names explicitly.
        flags = lookup_aarch64_structured_register("nzcv")
        if flags is not None:
            (regs_read if pattern == "mrs" else regs_written).append(flags)

    elif pattern == "msr":
        # ``msr <pstatefield>, #imm`` carries the field then the value.
        if not any(op.kind.name == "Register" and op.is_use for op in sins.operands) and plain:
            immediates.append(Immediate(value=plain[-1].imm))

    for family in spec.implicit_reads:
        reg = lookup_aarch64_structured_register(family, implicit=True)
        if reg is not None and reg not in regs_read:
            regs_read.append(reg)
    for family in spec.implicit_writes:
        reg = lookup_aarch64_structured_register(family, implicit=True)
        if reg is not None and reg not in regs_written:
            regs_written.append(reg)
    # ``al`` and ``nv`` hold without reading NZCV (ConditionHolds).
    if spec.reads_flags and condition not in ("al", "nv"):
        flags = lookup_aarch64_structured_register("nzcv", implicit=True)
        if flags is not None and flags not in regs_read:
            regs_read.append(flags)
    if spec.writes_flags:
        flags = lookup_aarch64_structured_register("nzcv", implicit=True)
        if flags is not None and flags not in regs_written:
            regs_written.append(flags)

    # A lane destination (``fmov v0.d[1], x1``) keeps the other lanes of
    # the register, so the write is also a read of the lane it names; the
    # descriptor of some of these forms lists no tie.
    for reg in regs_written:
        if "[" in reg.name and not any(r.family == reg.family for r in regs_read):
            regs_read.append(reg)

    # A single-lane structure load keeps the other lanes of its registers.
    lane_load = pattern in ("load_struct", "load_struct_rep") and any(
        op.kind.name == "Immediate" and op.memory_index < 0 for op in sins.operands
    )
    partial_writes = (
        {reg.name for reg in regs_written if reg.family.startswith(("v", "z"))}
        if lane_load
        else set()
    )
    regs_written = [_with_zero_extension(reg, partial_writes) for reg in regs_written]

    return Instruction(
        address=sins.address,
        size=len(sins.bytes),
        bytes=bytes(sins.bytes),
        mnemonic=mnemonic,
        operand_text=operand_text,
        arch="aarch64",
        parsed=True,
        source=STRUCTURED_SOURCE,
        kind=kind,
        regs_read=dedup_regs(regs_read),
        regs_written=dedup_regs(regs_written),
        memory=tuple(memory),
        immediates=tuple(immediates),
        target=target,
        pc_relative_target=pc_relative_target,
        extras=extras_for(sins, condition=condition, operand_shift=operand_shift),
    )


def _memory(sins: Any, *, spec: AArch64Spec) -> MemoryAccess | None:
    """Map the structured memory access of a load or store."""
    if not sins.memory:
        return None
    acc = sins.memory[0]
    direction = memory_direction(acc, prefetch=spec.pattern == "prefetch")
    base, index = memory_registers(acc, lookup_aarch64_structured_register)
    if base is None and acc.pc_relative:
        # A literal load (``ldr x0, #64``) addresses through the program
        # counter; the model records the implicit pc read.
        base = make_implicit_aarch64_reg("pc")
    if index is None:
        # The extended-register forms the fork decomposes keep the index
        # on its ``index``-roled operand rather than on the access.
        for op in sins.operands:
            if op.role == "index" and op.reg.id:
                index = lookup_aarch64_structured_register(op.reg.asm_name)
                if index is None:
                    raise NotMapped(f"the index register {op.reg.asm_name} is not modelled")
                break
    writeback = memory_writeback(acc)
    writeback_offset: int | None = None
    offset_register: RegisterUse | None = None
    if writeback == WritebackMode.PRE:
        writeback_offset = acc.displacement
    elif writeback == WritebackMode.POST:
        if acc.has_writeback_offset:
            writeback_offset = acc.writeback_offset
        else:
            for op in sins.operands:
                if op.role == "writeback_offset" and op.reg.id:
                    offset_register = lookup_aarch64_structured_register(op.reg.asm_name)
                    break
        if writeback_offset is None and offset_register is None:
            raise NotMapped("the structured result carries no post-index offset")
    # A displacement counted in vector lengths scales with the run-time
    # vector length: the model keeps the unit count and the divisor
    # rather than a byte displacement, and the engine reads the access
    # as a known-unknown width.
    vl_displacement = bool(acc.displacement_in_vl_units and acc.displacement != 0)
    extend = acc.index_extend.lower()
    shift_flag = any(op.role == "shift" and op.imm for op in sins.operands)
    # The SVE addressing forms carry the shift on the access (``index_extend``
    # ``lsl`` with ``index_shift``) and list no shift operand.
    shift_op: str | None = (
        extend
        if extend and extend != "lsl"
        else ("lsl" if shift_flag or (extend == "lsl" and acc.index_shift) else None)
    )
    return MemoryAccess(
        base=base,
        index=index,
        scale=acc.scale if index is not None else 1,
        displacement=0
        if (writeback == WritebackMode.POST or vl_displacement)
        else acc.displacement,
        width=None
        if acc.vl_scaled or direction == MemoryDirection.PREFETCH
        else acc.width_bytes or spec.mem_width,
        direction=direction,
        writeback=writeback,
        writeback_offset=writeback_offset,
        pc_relative_address=acc.address if acc.pc_relative and acc.has_address else None,
        shift_op=shift_op,
        offset_register=offset_register,
        signed=spec.signed,
        tag_only=acc.allocation_tags_only,
        vl_scaled=bool(acc.vl_scaled),
        vl_unit_divisor=int(getattr(acc, "vl_unit_divisor", 1) or 1),
        vl_unit_count=int(getattr(acc, "vl_unit_count", 1) or 1),
        displacement_in_vl_units=vl_displacement,
        vl_displacement=acc.displacement if vl_displacement else 0,
        element_addressed=bool(acc.element_addressed),
        base_is_vector=bool(getattr(acc, "base_is_vector", False)),
        index_is_vector=bool(getattr(acc, "index_is_vector", False)),
        element_container_bytes=int(getattr(acc, "element_container_bytes", 0) or 0),
    )


def _record_literal_base(mem: MemoryAccess, regs_read: list[RegisterUse]) -> None:
    """A literal load reads the implicit ``pc``; no operand names it."""
    if (
        mem.base is not None
        and mem.base.family == "pc"
        and not any(reg.family == "pc" for reg in regs_read)
    ):
        regs_read.append(mem.base)


def _with_zero_extension(reg: RegisterUse, partial: set[str]) -> RegisterUse:
    """Mark register writes that clear the rest of the register family.

    Every write to a ``w`` register zeroes bits 63:32 of the ``x``
    register (LLVM's ``clears_upper`` covers the x86 writes only), and a
    write to a SIMD register through a partial name clears the rest of
    the 128-bit register. Lane writes keep the other lanes.
    """
    if reg.implicit or reg.name in partial or "[" in reg.name:
        return reg
    fam = reg.family
    if (fam.startswith("x") and fam != "xzr") or fam == "sp":
        return replace(reg, zero_extends=True) if reg.width == 32 else reg
    if fam.startswith("v") and 0 < reg.width < 128:
        return replace(reg, zero_extends=True)
    if fam.startswith("z") and 0 < reg.width < 128:
        return replace(reg, zero_extends=True)
    return reg
