"""The frame locals of one function, read from DWARF without the frame module.

The frame tests compare what ``blint.lib.memsafe.frames`` recovers with
what the debug information states. Comparing a layout with its own
``dwarf_locals`` proves nothing: a local the recovery drops (an inlined
callee's buffer it cannot type, a slot a variable holds in only one
range of its location list) is missing from both sides. This module
reads the locals straight from the ELF with pyelftools: every variable
and parameter nested under the subprogram whose range holds the
function's entry, inlined subroutines included, with the name and type
resolved through ``DW_AT_abstract_origin`` and ``DW_AT_specification``,
and every frame location its location list names.

A location counted from a register resolves through the call-frame
information alone where it can: the row in force where the location
starts, when that row counts the CFA from the same register, gives the
register's value as the entry CFA minus the row's offset. A stack
pointer the rows do not count from (the body of a frame-pointer frame)
takes the one value the rows give it at the function's calls, or else
the deepest value any stack-pointer row gives it. Nothing here reads
the layout under test.
"""

from __future__ import annotations

from typing import Any

from elftools.dwarf.descriptions import set_global_machine_arch
from elftools.dwarf.dwarf_expr import DWARFExprParser
from elftools.dwarf.locationlists import (
    BaseAddressEntry,
    LocationEntry,
    LocationExpr,
    LocationParser,
)
from elftools.elf.elffile import ELFFile

# Where the CFA sits relative to the entry stack pointer: above the
# return address the call pushed on x86, at the entry stack pointer on
# the link-register targets.
CFA_AT_ENTRY = {"x86_64": 8, "i386": 4, "aarch64": 0, "arm32": 0}
SP_REGNUM = {"x86_64": 7, "i386": 4, "aarch64": 31, "arm32": 13}

_QUALIFIERS = {
    "DW_TAG_typedef",
    "DW_TAG_const_type",
    "DW_TAG_volatile_type",
    "DW_TAG_restrict_type",
    "DW_TAG_atomic_type",
}


class DwarfFile:
    """One ELF's DWARF, opened once."""

    def __init__(self, path: str) -> None:
        self._handle = open(path, "rb")  # noqa: SIM115 - kept open for the lazy DIE reads
        elf = ELFFile(self._handle)
        set_global_machine_arch(elf.get_machine_arch())
        self.dwarf = elf.get_dwarf_info() if elf.has_dwarf_info() else None
        self.locations = (
            LocationParser(self.dwarf.location_lists()) if self.dwarf is not None else None
        )
        self._subprograms: list[tuple[int, int, Any, Any]] | None = None

    def subprogram_at(self, entry: int) -> tuple[Any, Any] | None:
        """The concrete subprogram whose low and high pc hold ``entry``, and its unit."""
        if self.dwarf is None:
            return None
        if self._subprograms is None:
            self._subprograms = []
            for cu in self.dwarf.iter_CUs():
                for die in cu.iter_DIEs():
                    if die.tag != "DW_TAG_subprogram":
                        continue
                    low = die.attributes.get("DW_AT_low_pc")
                    high = die.attributes.get("DW_AT_high_pc")
                    if low is None or high is None:
                        continue
                    end = high.value if high.form == "DW_FORM_addr" else low.value + high.value
                    self._subprograms.append((low.value, end, die, cu))
        for low, end, die, cu in self._subprograms:
            if low <= entry < end:
                return die, cu
        return None


def _origin_holding(die: Any, name: str) -> Any | None:
    for _ in range(8):
        if name in die.attributes:
            return die
        ref = next(
            (r for r in ("DW_AT_abstract_origin", "DW_AT_specification") if r in die.attributes),
            None,
        )
        if ref is None:
            return None
        die = die.get_DIE_from_attribute(ref)
    return None


_POINTERS = {"DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type"}


def _type_size(die: Any) -> int | None:
    for _ in range(16):
        if die.tag in _POINTERS and "DW_AT_byte_size" not in die.attributes:
            return die.cu.header.address_size
        if die.tag in _QUALIFIERS:
            if "DW_AT_type" not in die.attributes:
                return None
            die = die.get_DIE_from_attribute("DW_AT_type")
            continue
        if die.tag == "DW_TAG_array_type":
            if "DW_AT_byte_size" in die.attributes:
                return die.attributes["DW_AT_byte_size"].value
            element = _type_size(die.get_DIE_from_attribute("DW_AT_type"))
            if element is None:
                return None
            count = 1
            for sub in die.iter_children():
                if sub.tag != "DW_TAG_subrange_type":
                    continue
                if "DW_AT_count" in sub.attributes:
                    count *= sub.attributes["DW_AT_count"].value
                elif "DW_AT_upper_bound" in sub.attributes:
                    lower = (
                        sub.attributes["DW_AT_lower_bound"].value
                        if "DW_AT_lower_bound" in sub.attributes
                        else 0
                    )
                    count *= sub.attributes["DW_AT_upper_bound"].value - lower + 1
                else:
                    return None
            return element * count
        size = die.attributes.get("DW_AT_byte_size")
        return size.value if size is not None and isinstance(size.value, int) else None
    return None


def _decode(parser: DWARFExprParser, expression: bytes) -> tuple[str, int | None, int] | None:
    """A location as ("breg", register, offset), ("fbreg", None, offset) or ("cfa", None, offset)."""
    ops = parser.parse_expr(bytes(expression))
    if not ops:
        return None
    first = ops[0]
    rest = ops[1:]
    extra = 0
    if len(rest) == 1 and rest[0].op_name == "DW_OP_plus_uconst":
        extra = rest[0].args[0]
    elif rest:
        return None
    if first.op_name == "DW_OP_fbreg":
        return "fbreg", None, first.args[0] + extra
    if first.op_name == "DW_OP_call_frame_cfa":
        return "cfa", None, extra
    if first.op_name == "DW_OP_bregx":
        return "breg", first.args[0], first.args[1] + extra
    if first.op_name.startswith("DW_OP_breg") and first.op_name[10:].isdigit():
        return "breg", int(first.op_name[10:]), (first.args[0] if first.args else 0) + extra
    if first.op_name.startswith("DW_OP_reg") and first.op_name[9:].isdigit() and not rest:
        return "reg", int(first.op_name[9:]), 0
    return None


def frame_locals(dwarf_file: DwarfFile, entry: int, arch: str, cfi: Any, instructions: list):
    """Every located local of the function at ``entry``, as ``(offset, size or None, name)``.

    Offsets are entry-relative bytes, as the layout counts them. A
    location this module cannot place is left out.
    """
    found = dwarf_file.subprogram_at(entry)
    if found is None:
        return []
    sub, cu = found
    parser = DWARFExprParser(cu.structs)
    fde = cfi.fde_covering(entry)
    cfa = CFA_AT_ENTRY[arch]
    sp = SP_REGNUM[arch]

    def row_value(regnum: int, address: int) -> int | None:
        row = cfi.row_at(fde, address) if fde is not None else None
        if row is None or row.cfa.expression or row.cfa.register != regnum:
            return None
        return cfa - row.cfa.offset

    def steady_value(regnum: int) -> int | None:
        if fde is None:
            return None
        if regnum == sp:
            readings = {
                row_value(sp, ins.address)
                for ins in instructions
                if ins.kind.name in ("CALL", "INDIRECT_CALL")
            }
            readings.discard(None)
            if len(readings) == 1:
                return readings.pop()
            if readings:
                return None
            # Otherwise the body runs at the deepest offset any row counts
            # the CFA from the stack pointer at: the last prologue row of
            # a frame without a frame pointer, or the epilogue's first
            # row of a frame with one.
            depths = [
                cfa - row.cfa.offset
                for row in cfi.rows(fde)
                if row.cfa.register == sp and not row.cfa.expression
            ]
            return min(depths) if depths else None
        readings = {
            cfa - row.cfa.offset
            for row in cfi.rows(fde)
            if row.cfa.register == regnum and not row.cfa.expression
        }
        return readings.pop() if len(readings) == 1 else None

    def register_value(regnum: int, address: int | None) -> int | None:
        if address is not None:
            value = row_value(regnum, address)
            if value is not None:
                return value
        return steady_value(regnum)

    frame_base = None
    if "DW_AT_frame_base" in sub.attributes:
        frame_base = _decode(parser, sub.attributes["DW_AT_frame_base"].value)

    def base_value(address: int | None) -> int | None:
        if frame_base is None:
            return None
        kind, regnum, offset = frame_base
        if kind == "cfa":
            return cfa + offset
        if kind in ("reg", "breg"):
            value = register_value(regnum, address)
            return None if value is None else value + offset
        return None

    def place(location: tuple[str, int | None, int], address: int | None) -> int | None:
        kind, regnum, offset = location
        if kind == "fbreg":
            base = base_value(address)
            return None if base is None else base + offset
        if kind == "cfa":
            return cfa + offset
        if kind == "breg":
            value = register_value(regnum, address)
            return None if value is None else value + offset
        return None

    cu_base = cu.get_top_DIE().attributes.get("DW_AT_low_pc")
    out: list[tuple[int, int | None, str | None]] = []

    def visit(die: Any) -> None:
        for child in die.iter_children():
            if child.tag in ("DW_TAG_lexical_block", "DW_TAG_inlined_subroutine"):
                visit(child)
                continue
            if child.tag not in ("DW_TAG_variable", "DW_TAG_formal_parameter"):
                continue
            attr = child.attributes.get("DW_AT_location")
            if attr is None:
                continue
            named = _origin_holding(child, "DW_AT_name")
            name = named.attributes["DW_AT_name"].value.decode() if named is not None else None
            typed = _origin_holding(child, "DW_AT_type")
            size = (
                _type_size(typed.get_DIE_from_attribute("DW_AT_type"))
                if typed is not None
                else None
            )
            parsed = dwarf_file.locations.parse_from_attribute(attr, cu.header.version, child)
            placed: set[int] = set()
            if isinstance(parsed, LocationExpr):
                decoded = _decode(parser, parsed.loc_expr)
                offset = place(decoded, None) if decoded is not None else None
                if offset is not None:
                    placed.add(offset)
            else:
                base = cu_base.value if cu_base is not None else 0
                for item in parsed:
                    if isinstance(item, BaseAddressEntry):
                        base = item.base_address
                        continue
                    if not isinstance(item, LocationEntry):
                        continue
                    start = item.begin_offset if item.is_absolute else base + item.begin_offset
                    decoded = _decode(parser, item.loc_expr)
                    offset = place(decoded, start) if decoded is not None else None
                    if offset is not None:
                        placed.add(offset)
            for offset in sorted(placed):
                out.append((offset, size, name))

    visit(sub)
    return out


def short_bounds(layout: Any, located: list[tuple[int, int | None, str | None]]) -> list[str]:
    """Every object start inside a sized local whose bound stops short of the local's end."""
    problems = []
    for obj in layout.objects:
        for offset, size, name in located:
            if size is None or not offset <= obj.start < offset + size:
                continue
            got, source = layout.bound_for(obj.start)
            need = offset + size - obj.start
            if got is not None and got < need:
                problems.append(
                    f"{name} at {offset}+{size}: object at {obj.start} bounded {got} ({source}), needs {need}"
                )
    return problems
