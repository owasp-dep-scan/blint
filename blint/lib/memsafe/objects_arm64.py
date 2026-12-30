"""What relocations mean in the instructions of an unlinked ARM64 object.

An ARM64 instruction holds a part of an address, not the whole of it. The usual
pair is an ``adrp``, which computes the 4 KiB page of a symbol, and an ``add``,
``ldr`` or ``str`` with the low 12 bits. Both parts follow from where blint's
layout put the symbol, so neither is a number that the program sees.
``resolve`` replaces them with operands that say what they are part of, and the
engine forms an address only from a page and an offset that belong together.
``rewrite`` prints the symbol or the section and offset in their place.
"""

from __future__ import annotations

import re
from dataclasses import replace

from blint.lib.coff_image import CoffImage, FieldForm, RelocatedField
from blint.lib.memsafe.isa.model import (
    Immediate,
    Instruction,
    InstructionKind,
    LayoutAddress,
    LayoutPage,
    LayoutPageOffset,
    MemoryAccess,
    RegisterUse,
)

_BRANCHES = (InstructionKind.CALL, InstructionKind.JUMP, InstructionKind.COND_BRANCH)
_PAGE_SIZE = 0x1000
_UNKNOWN = MemoryAccess(address_unknown=True)
_POINTER_WIDTH = 64

# Mnemonics whose last operand is printed as a distance. A load from a literal
# pool is one when it has no brackets.
_RELATIVE_RE = re.compile(r"bl?|b\.\w+|bc\.\w+|cbn?z|tbn?z|adrp?")
_LITERAL_RE = re.compile(r"(?:ldr\w*|prfm)")
_NUMBER_RE = re.compile(r"#(-?(?:0x[0-9a-f]+|\d+))")
_BASE_ONLY_RE = re.compile(r"\[(\w+)\]")


def resolve(ins: Instruction, field: RelocatedField | None, image: CoffImage) -> Instruction:
    """The instruction with every part of a layout address marked as one.

    A branch keeps its target, which the call graph needs. A number of an
    absolute symbol is a number and stays one.
    """
    if ins.kind in _BRANCHES:
        return ins
    if field is not None and field.constant:
        return _with_number(ins, field)
    if field is None:
        return _with_unrelocated_target(ins)
    if field.form is FieldForm.PAGE and ins.mnemonic == "adrp":
        target = field.target.address + (field.offset or 0)
        page = MemoryAccess(layout_part=LayoutPage(target, field.symbol))
        return _computing(ins, page if field.inside else _UNKNOWN)
    if field.form in (FieldForm.ADR, FieldForm.BRANCH):
        address = LayoutAddress(field.target.address + (field.offset or 0))
        if ins.mnemonic == "adr":
            operand = MemoryAccess(pc_relative_address=address)
            return _computing(ins, operand if field.inside else _UNKNOWN)
        if any(mem.pc_relative_address is not None for mem in ins.memory):
            return ins if field.inside else _with_unknown_literal(ins)
    if field.form is FieldForm.PAGE_OFFSET:
        low = (field.target.address + (field.offset or 0)) % _PAGE_SIZE
        return _with_offset(ins, LayoutPageOffset(low, image.last_address_of(field), field.symbol))
    if field.form in (FieldForm.SECTION_RELATIVE_LOW, FieldForm.SECTION_RELATIVE_HIGH):
        return _with_offset(ins, None)
    # The field covers the whole word, so these bytes are data.
    return Instruction.not_parsed(
        address=ins.address,
        size=ins.size,
        raw_bytes=ins.bytes,
        mnemonic=ins.mnemonic,
        operand_text=ins.operand_text,
        arch=ins.arch,
        detail="a relocation replaces the whole instruction",
        source=ins.source,
    )


def _with_number(ins: Instruction, field: RelocatedField) -> Instruction:
    """An ``adrp`` or ``adr`` of an absolute symbol as a move of its number.

    The linker stores the distance to the symbol's own value, or to the 4 KiB
    page of it, so that is the result in an image at its preferred address.
    Other instructions already have the number as their immediate.
    """
    value = field.target.address + (field.offset or 0)
    if field.form is FieldForm.PAGE and ins.mnemonic == "adrp":
        value &= -_PAGE_SIZE
    elif field.form is not FieldForm.ADR or ins.mnemonic != "adr":
        return ins
    number = Immediate(value & (1 << _POINTER_WIDTH) - 1)
    return replace(ins, mnemonic="mov", immediates=(number,), pc_relative_target=None)


def _computing(ins: Instruction, operand: MemoryAccess) -> Instruction:
    """The instruction as one that computes the address of an operand."""
    return replace(ins, immediates=(), pc_relative_target=None, address_operand=operand)


def _with_unknown_literal(ins: Instruction) -> Instruction:
    """A load from a literal pool whose entry the object does not name."""
    unknown = tuple(replace(m, pc_relative_address=None, address_unknown=True) for m in ins.memory)
    return replace(ins, pc_relative_target=None, memory=unknown)


def _with_unrelocated_target(ins: Instruction) -> Instruction:
    """An ``adr`` or ``adrp`` that names a place in its own section by its distance.

    A load from a literal pool stays as it is, because the address that it
    reads from does not become a value of the program.
    """
    if ins.mnemonic in ("adr", "adrp") and ins.pc_relative_target is not None:
        address = LayoutAddress(ins.pc_relative_target)
        if ins.mnemonic == "adrp":
            return _computing(ins, MemoryAccess(layout_part=LayoutPage(address)))
        return _computing(ins, MemoryAccess(pc_relative_address=address))
    return ins


def _with_offset(ins: Instruction, part: LayoutPageOffset | None) -> Instruction:
    """The instruction with a part of an address as its immediate, or an unknown one."""
    if ins.memory:
        return replace(
            ins,
            memory=tuple(
                replace(mem, displacement=0, layout_part=part, address_unknown=part is None)
                for mem in ins.memory
            ),
        )
    base = next((reg for reg in ins.regs_read if reg.width and not reg.implicit), None)
    if part is not None and base is not None and ins.mnemonic == "add":
        return _computing(ins, MemoryAccess(base=base, layout_part=part))
    # Nothing ever writes this register, so its content is not known.
    width = next((reg.width for reg in ins.regs_written if reg.width), _POINTER_WIDTH)
    unknown = RegisterUse(name="relocated", family="relocated", width=width)
    return replace(ins, immediates=(), regs_read=(*ins.regs_read, unknown))


def rewrite(text: str, address: int, field: RelocatedField | None, image: CoffImage) -> str:
    """Instruction text without the numbers that follow from the layout.

    A branch, an ``adr``, an ``adrp`` and a load from a literal pool print a
    distance, which always follows from it. Any other number is the program's
    own unless the instruction has a relocated field.
    """
    mnemonic, _, operands = text.partition(" ")
    is_literal = "[" not in operands and _LITERAL_RE.fullmatch(mnemonic)
    numbers = list(_NUMBER_RE.finditer(operands))
    if _RELATIVE_RE.fullmatch(mnemonic) or is_literal:
        if not numbers:
            return text
        number = numbers[-1]
        if field is not None:
            place = image.describe_field(field)
        else:
            page = mnemonic == "adrp"
            target = (address & -_PAGE_SIZE if page else address) + int(number[1], 0)
            described = image.describe_address(target)
            if described is None:
                return text
            place = f"page({described})" if page else described
        return f"{mnemonic} {operands[: number.start()]}{place}{operands[number.end() :]}"
    if field is None or field.constant:
        return text
    place = image.describe_field(field)
    if field.form not in (
        FieldForm.PAGE_OFFSET,
        FieldForm.SECTION_RELATIVE_LOW,
        FieldForm.SECTION_RELATIVE_HIGH,
    ):
        return place
    if numbers:
        number = numbers[0]
        return f"{mnemonic} {operands[: number.start()]}{place}{operands[number.end() :]}"
    # A zero offset is not printed, and which offset is zero is up to the layout.
    return f"{mnemonic} {_BASE_ONLY_RE.sub(lambda m: f'[{m[1]}, {place}]', operands)}"
