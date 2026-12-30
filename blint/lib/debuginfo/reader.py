"""The DWARF reader: compile units, line tables, functions, variables.

Sections come from sections.py, the model from model.py, and the decoding
from pyelftools, which reads DWARF 2 to 5 from the section bytes alone,
whatever container they came out of. One walk fills one DebugInfo:

- the line table rows exactly as the state machine emits them (statement
  flags, end-of-sequence rows), with file names resolved through the
  DWARF 4 and DWARF 5 file tables and the compilation directory;
- every concrete subprogram with its ranges (low/high pairs and
  DW_AT_ranges, .debug_ranges and .debug_rnglists alike), named through
  its linkage name, its name, or its abstract origin;
- every inlined subroutine range with its call site, resolved through the
  same file table;
- every local variable and parameter with a decoded frame location where
  the expression is a plain frame-base or register-relative offset, and
  the extent its type gives (array dimensions multiplied out, element
  size included);
- the language, producer and DWARF version of each compile unit.

Reading is bounded by budgets (compile units, DIEs, line rows). Hitting a
budget keeps what was read and records why. A malformed section is
recorded with its name and never stops the rest of the read, and a binary
with no debug information yields an empty result without a warning.
"""

from __future__ import annotations

import copy
import io
import os
import posixpath
import struct
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

import lief
from elftools.common.exceptions import DWARFError, ELFError
from elftools.common.utils import bytes2str
from elftools.construct import ConstructError
from elftools.dwarf.dwarf_expr import DWARFExprParser
from elftools.dwarf.dwarfinfo import DebugSectionDescriptor, DwarfConfig, DWARFInfo
from elftools.dwarf.enums import ENUM_DW_LANG

from blint.lib.debuginfo import debug_files, sections
from blint.lib.debuginfo.model import (
    CompileUnit,
    DebugInfo,
    FrameLocation,
    InlinedCall,
    LineRow,
    LocalVariable,
    Subprogram,
    TypeInfo,
)
from blint.logger import LOG

# The language name table pyelftools ships, reversed once.
_LANG_NAMES: dict[int, str] = {int(code): str(name) for name, code in ENUM_DW_LANG.items()}

# Tags between a variable and its type that rename or qualify it without
# changing its extent.
_TYPE_QUALIFIER_TAGS = frozenset(
    {
        "DW_TAG_typedef",
        "DW_TAG_const_type",
        "DW_TAG_volatile_type",
        "DW_TAG_restrict_type",
        "DW_TAG_atomic_type",
    }
)

# The exceptions a corrupt DWARF stream can raise at any step. pyelftools
# wraps its parser errors as ELFError subclasses, but a truncated section
# can also surface as KeyError, IndexError or AttributeError from a lookup
# on half-parsed data, TypeError from arithmetic on a missing value, and
# AssertionError when a section an attribute form needs (such as
# .debug_str_offsets or .debug_line_str) is absent. Each is caught where it happens, recorded, and never
# propagated: a malformed section costs its own information, not the run.
_DWARF_ERRORS = (
    DWARFError,
    ELFError,
    ConstructError,
    EOFError,
    ValueError,
    KeyError,
    IndexError,
    AttributeError,
    UnicodeDecodeError,
    NotImplementedError,
    struct.error,
    TypeError,
    AssertionError,
    OverflowError,
)

# Attribute forms of the constant class. Any other form of a count or bound
# (a reference to a variable, an expression) describes a value only known
# at run time.
_CONSTANT_FORMS = frozenset(
    {
        "DW_FORM_data1",
        "DW_FORM_data2",
        "DW_FORM_data4",
        "DW_FORM_data8",
        "DW_FORM_data16",
        "DW_FORM_sdata",
        "DW_FORM_udata",
        "DW_FORM_implicit_const",
    }
)

# Languages whose arrays start at 1 when DW_AT_lower_bound is absent (DWARF 5,
# table 7.17): Ada, Cobol, Fortran, Julia, Modula-2 and 3, Pascal and PL/I.
_LOWER_BOUND_ONE_LANGUAGES = frozenset(
    {0x03, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0D, 0x0E, 0x0F, 0x17, 0x1F, 0x22, 0x23, 0x2D, 0x2E, 0x2F}
)


@dataclass
class Budgets:
    """Caps that stop one binary's read before it dominates a run.

    A limit of 0 means unlimited. The environment spellings match blint's
    other BLINT_MAX_* variables.
    """

    max_compile_units: int = 4096
    max_dies: int = 1_000_000
    max_line_rows: int = 2_000_000

    @classmethod
    def from_env(cls) -> Budgets:
        def env_int(name: str, default: int) -> int:
            try:
                value = int(os.getenv(name, ""))
            except ValueError:
                return default
            return value if value >= 0 else default

        return cls(
            max_compile_units=env_int("BLINT_MAX_DEBUG_COMPILE_UNITS", 4096),
            max_dies=env_int("BLINT_MAX_DEBUG_DIES", 1_000_000),
            max_line_rows=env_int("BLINT_MAX_DEBUG_LINE_ROWS", 2_000_000),
        )


class _BudgetStop(Exception):
    """Raised internally when a budget ends the read."""


class _WalkState:
    """Budget counters and error collection for one DebugInfo read."""

    def __init__(self, info: DebugInfo, budgets: Budgets) -> None:
        self.info = info
        self.budgets = budgets
        self.die_count = 0
        self.row_count = 0

    def check_dies(self) -> None:
        if self.budgets.max_dies and self.die_count > self.budgets.max_dies:
            self.record_budget("dies", self.budgets.max_dies)

    def check_rows(self) -> None:
        if self.budgets.max_line_rows and self.row_count > self.budgets.max_line_rows:
            self.record_budget("line_rows", self.budgets.max_line_rows)

    def record_budget(self, budget: str, limit: int) -> None:
        if not any(b["budget"] == budget for b in self.info.budgets_exceeded):
            self.info.budgets_exceeded.append({"budget": budget, "limit": limit})
            LOG.debug(f"{self.info.path}: stopped reading at the {budget} budget ({limit})")
        raise _BudgetStop

    def record_error(self, section: str, error: BaseException | str) -> None:
        message = str(error) or type(error).__name__
        self.info.errors.append({"section": section, "error": message})
        LOG.debug(f"{self.info.path}: {section} not read: {message}")


def _build_dwarfinfo(extracted: sections.ExtractedSections) -> DWARFInfo | None:
    """A pyelftools DWARFInfo over extracted section bytes."""

    def descriptor(name: str):
        data = extracted.sections.get(name)
        if not data:
            return None
        return DebugSectionDescriptor(io.BytesIO(data), name, 0, len(data), 0)

    if not extracted.sections.get(".debug_info") or not extracted.sections.get(".debug_abbrev"):
        return None
    config = DwarfConfig(
        little_endian=extracted.little_endian,
        machine_arch=extracted.arch or "x64",
        default_address_size=extracted.address_size,
    )
    return DWARFInfo(
        config=config,
        debug_info_sec=descriptor(".debug_info"),
        debug_aranges_sec=descriptor(".debug_aranges"),
        debug_abbrev_sec=descriptor(".debug_abbrev"),
        debug_frame_sec=descriptor(".debug_frame"),
        eh_frame_sec=None,
        debug_str_sec=descriptor(".debug_str"),
        debug_loc_sec=descriptor(".debug_loc"),
        debug_ranges_sec=descriptor(".debug_ranges"),
        debug_line_sec=descriptor(".debug_line"),
        debug_pubtypes_sec=descriptor(".debug_pubtypes"),
        debug_pubnames_sec=descriptor(".debug_pubnames"),
        debug_addr_sec=descriptor(".debug_addr"),
        debug_str_offsets_sec=descriptor(".debug_str_offsets"),
        debug_line_str_sec=descriptor(".debug_line_str"),
        debug_loclists_sec=descriptor(".debug_loclists"),
        debug_rnglists_sec=descriptor(".debug_rnglists"),
        debug_sup_sec=None,
        gnu_debugaltlink_sec=None,
        debug_types_sec=descriptor(".debug_types"),
    )


def read_dwarf_sections(
    extracted: sections.ExtractedSections, info: DebugInfo, budgets: Budgets, units_only: bool = False
) -> None:
    """Fill info from extracted section bytes, bounded by budgets.

    units_only reads the compile units' own attributes and skips the line
    tables and the DIE walk, which is all the metadata needs.
    """
    info.format = extracted.format
    info.arch = extracted.arch or info.arch
    info.build_id = extracted.build_id or info.build_id
    if extracted.codeview:
        info.codeview = extracted.codeview
    if extracted.errors:
        info.errors.extend(extracted.errors)
    dwarfinfo = _build_dwarfinfo(extracted)
    if dwarfinfo is None or not dwarfinfo.has_debug_info:
        return
    info.status = "ok"
    info.source_file = extracted.source_file or info.path
    state = _WalkState(info, budgets)
    try:
        for cu in dwarfinfo.iter_CUs():
            if budgets.max_compile_units and len(info.compile_units) >= budgets.max_compile_units:
                state.record_budget("compile_units", budgets.max_compile_units)
            try:
                _read_compile_unit(dwarfinfo, cu, state, units_only)
            except _BudgetStop:
                raise
            except _DWARF_ERRORS as e:  # one corrupt unit must not stop the file
                state.record_error(".debug_info", e)
            finally:
                _release_dies(cu)
    except _BudgetStop:
        return
    except _DWARF_ERRORS as e:
        state.record_error(".debug_info", e)


def _release_dies(cu: Any) -> None:
    """Drop the entries pyelftools cached for a unit, keeping its top entry.

    pyelftools keeps every parsed entry of every unit alive for the life of
    the DWARFInfo. Everything the reader needs from a unit is copied out by
    the time the unit is done, and a later reference into the unit parses
    the entry again, so releasing them bounds memory to one unit at a time.
    """
    dielist = getattr(cu, "_dielist", None)
    diemap = getattr(cu, "_diemap", None)
    if isinstance(dielist, list) and isinstance(diemap, list) and len(dielist) == len(diemap):
        del dielist[1:]
        del diemap[1:]


def _read_compile_unit(dwarfinfo: DWARFInfo, cu: Any, state: _WalkState, units_only: bool = False) -> None:
    """One compile unit: its identity, its line table, then its DIEs."""
    info = state.info
    cu_unit = CompileUnit(dwarf_version=int(cu.header.version))
    try:
        top = cu.get_top_DIE()
    except _DWARF_ERRORS as e:
        state.record_error(".debug_info", e)
        return
    cu_unit.name = _attr_string(top, "DW_AT_name")
    cu_unit.comp_dir = _attr_string(top, "DW_AT_comp_dir")
    cu_unit.producer = _attr_string(top, "DW_AT_producer")
    lang = top.attributes.get("DW_AT_language")
    if lang is not None:
        try:
            cu_unit.language_code = int(lang.value)
            cu_unit.language = _LANG_NAMES.get(cu_unit.language_code)
        except (TypeError, ValueError):
            pass
    info.compile_units.append(cu_unit)
    cu_index = len(info.compile_units) - 1
    if units_only:
        return

    try:
        lineprogram = dwarfinfo.line_program_for_CU(cu)
    except _DWARF_ERRORS as e:
        state.record_error(".debug_line", e)
        lineprogram = None
    files: dict[int, str] = {}
    if lineprogram is not None:
        try:
            files = _file_table(lineprogram, top)
            _read_line_table(lineprogram, files, state)
        except _BudgetStop:
            raise
        except _DWARF_ERRORS as e:
            state.record_error(".debug_line", e)

    try:
        range_lists = dwarfinfo.range_lists()
    except _DWARF_ERRORS as e:
        state.record_error(".debug_ranges", e)
        range_lists = None
    try:
        location_lists = dwarfinfo.location_lists()
    except _DWARF_ERRORS as e:
        state.record_error(".debug_loc", e)
        location_lists = None
    expr_parser = DWARFExprParser(cu.structs)
    subprogram_ranges: dict[int, list[tuple[int, int]]] = {}

    try:
        for die in cu.iter_DIEs():
            state.die_count += 1
            state.check_dies()
            if die.is_null():
                continue
            tag = die.tag
            if tag == "DW_TAG_subprogram":
                for sub in _read_subprogram(die, range_lists, expr_parser, cu_unit.dwarf_version, cu_index):
                    info.functions.append(sub)
            elif tag == "DW_TAG_inlined_subroutine":
                for call in _read_inlined(die, range_lists, files, cu_unit):
                    info.inlined_calls.append(call)
            elif tag in ("DW_TAG_variable", "DW_TAG_formal_parameter"):
                var = _read_variable(die, location_lists, expr_parser, files)
                if var is not None:
                    parent = _enclosing_subprogram(die)
                    if parent is not None:
                        var.function = _die_linkage_or_name(parent)[0]
                        var.function_ranges = _subprogram_ranges(parent, range_lists, subprogram_ranges)
                    info.variables.append(var)
    except _BudgetStop:
        raise
    except _DWARF_ERRORS as e:
        state.record_error(".debug_info", e)


def _read_line_table(lineprogram: Any, files: dict[int, str], state: _WalkState) -> None:
    """The rows of one compile unit's line table, files resolved."""
    info = state.info
    for entry in lineprogram.get_entries():
        line_state = entry.state
        if line_state is None:
            continue
        state.row_count += 1
        state.check_rows()
        info.line_rows.append(
            LineRow(
                address=line_state.address,
                file=files.get(line_state.file),
                line=line_state.line,
                column=line_state.column,
                is_stmt=bool(line_state.is_stmt),
                end_sequence=line_state.end_sequence,
            )
        )


def _file_table(lineprogram: Any, top: Any) -> dict[int, str]:
    """Map a line table's raw file indexes to resolved paths.

    DWARF 2 to 4 number files from 1 (index 0 means the compile unit's own
    name) and directories from 1 with 0 meaning the compilation directory.
    DWARF 5 numbers both from 0 and carries the compilation directory as
    the first directory entry. Names are joined the way the producer wrote
    them: an absolute name wins, then an absolute directory, and a relative
    pair is joined onto the compilation directory.
    """
    header = lineprogram.header
    version = int(header["version"])
    comp_dir = _attr_string(top, "DW_AT_comp_dir") or ""
    unit_name = _attr_string(top, "DW_AT_name") or ""
    directories = [bytes2str(d) if isinstance(d, bytes) else str(d) for d in header.get("include_directory", [])]
    entries = header.get("file_entry", ())
    table: dict[int, str] = {}
    for index, entry in enumerate(entries):
        name = entry.name if isinstance(entry.name, str) else bytes2str(entry.name or b"")
        dir_index = getattr(entry, "dir_index", 0) or 0
        if version >= 5:
            directory = directories[dir_index] if dir_index < len(directories) else ""
        else:
            directory = (
                comp_dir
                if dir_index == 0
                else (directories[dir_index - 1] if dir_index <= len(directories) else "")
            )
        table[index if version >= 5 else index + 1] = _resolve_source_path(name, directory, comp_dir)
    if version < 5:
        table[0] = _resolve_source_path(unit_name, "", comp_dir)
    return table


def _resolve_source_path(name: str, directory: str, comp_dir: str) -> str:
    """Join a file table entry the way DWARF producers mean it."""
    if not name:
        return comp_dir
    if _is_absolute(name):
        return name
    if directory and _is_absolute(directory):
        return posixpath.join(directory, name)
    parts = [part for part in (comp_dir, directory, name) if part]
    return posixpath.join(*parts) if parts else name


def _is_absolute(path: str) -> bool:
    """True for the absolute forms DWARF uses on every host."""
    if path.startswith(("/", "\\\\")):
        return True
    # Windows drive letters, as mingw compilers record them.
    return len(path) >= 3 and path[1] == ":" and path[2] in ("\\", "/")


def _attr_string(die: Any, name: str) -> str | None:
    """A string attribute value, whatever form the producer chose."""
    attr = die.attributes.get(name)
    if attr is None:
        return None
    value = attr.value
    if value is None:
        return None
    if isinstance(value, bytes):
        return bytes2str(value)
    if isinstance(value, str):
        return value
    return str(value)


def _attr_int(die: Any, name: str) -> int | None:
    """An attribute's value when it is a constant, else None.

    A reference or expression form (a variable-length array's count points
    at the variable that holds it) has no value at compile time, and its
    raw value is an offset, not a number of anything.
    """
    attr = die.attributes.get(name)
    if attr is None or attr.form not in _CONSTANT_FORMS:
        return None
    try:
        return int(attr.value)
    except (TypeError, ValueError):
        return None


def _die_linkage_or_name(die: Any, _depth: int = 0) -> tuple[str | None, str | None]:
    """(name, linkage_name), following abstract origins and specifications.

    A concrete DIE of an inlined function often carries no name of its
    own; the name lives on the abstract instance it points at. The chain
    is walked with a depth bound and a guard against cycles.
    """
    if _depth > 8:
        return None, None
    linkage = _attr_string(die, "DW_AT_linkage_name") or _attr_string(die, "DW_AT_MIPS_linkage_name")
    name = _attr_string(die, "DW_AT_name")
    if name is not None or linkage is not None:
        return name, linkage
    for ref in ("DW_AT_abstract_origin", "DW_AT_specification"):
        if ref in die.attributes:
            try:
                origin = die.get_DIE_from_attribute(ref)
            except _DWARF_ERRORS:
                continue
            name, linkage = _die_linkage_or_name(origin, _depth + 1)
            if name is not None or linkage is not None:
                return name, linkage
    return None, None


def _die_ranges(die: Any, range_lists: Any) -> tuple[list[tuple[int, int]], int | None, int | None]:
    """The address ranges of a DIE: low/high pair plus any range list."""
    ranges: list[tuple[int, int]] = []
    low = high = None
    low_attr = die.attributes.get("DW_AT_low_pc")
    if low_attr is not None:
        try:
            low = int(low_attr.value)
        except (TypeError, ValueError):
            low = None
    high_attr = die.attributes.get("DW_AT_high_pc")
    if high_attr is not None:
        try:
            value = int(high_attr.value)
            # A constant form names a size relative to the low address; an
            # address form (addr, addrx and addrx1 to addrx4) names the end.
            if high_attr.form in _CONSTANT_FORMS:
                high = low + value if low is not None else None
            else:
                high = value
        except (TypeError, ValueError):
            high = None
    if low is not None and high is not None:
        ranges.append((low, high))
    ranges_attr = die.attributes.get("DW_AT_ranges")
    if ranges_attr is not None and range_lists is not None:
        try:
            offset = int(ranges_attr.value)
            entries = range_lists.get_range_list_at_offset(offset, die.cu)
            ranges.extend(_absolute_ranges(entries, die.cu))
        except _DWARF_ERRORS as e:
            LOG.debug(f"Range list at offset {ranges_attr.value} not read: {e}")
    return ranges, low, high


def _absolute_ranges(entries: list[Any], cu: Any) -> list[tuple[int, int]]:
    """Range entries made absolute, with the CU base as the default base.

    Zero-length entries are kept: llvm-dwarfdump lists them, and the start
    of an empty inlined range is still the address a source line claims.
    """
    base = None
    top_low = cu.get_top_DIE().attributes.get("DW_AT_low_pc")
    if top_low is not None:
        try:
            base = int(top_low.value)
        except (TypeError, ValueError):
            base = None
    out = []
    for entry in entries:
        if hasattr(entry, "base_address"):
            base = entry.base_address
            continue
        start, end = entry.begin_offset, entry.end_offset
        if not entry.is_absolute:
            if base is None:
                continue
            start, end = base + start, base + end
        if end >= start:
            out.append((start, end))
    return out


def _read_subprogram(
    die: Any,
    range_lists: Any,
    expr_parser: DWARFExprParser,
    dwarf_version: int,
    compile_unit_index: int | None = None,
) -> list[Subprogram]:
    """One record per range of a concrete subprogram.

    Declarations without addresses produce nothing. A subprogram with
    several ranges (a cold fragment the linker moved away) produces one
    record per range, which is what the truth files list and what an
    address lookup needs. The frame base is recorded with the ranges so
    a consumer can resolve the fbreg locations of the subprogram's own
    variables. ``compile_unit_index`` links each record to its compile
    unit, so an address can answer with the unit's ``DW_AT_language``.
    """
    try:
        ranges, _low, _high = _die_ranges(die, range_lists)
    except _DWARF_ERRORS as e:
        LOG.debug(f"Subprogram ranges not read: {e}")
        ranges = []
    if not ranges:
        return []
    name, linkage = _die_linkage_or_name(die)
    frame_base_attr = die.attributes.get("DW_AT_frame_base")
    frame_base = _frame_base_expression(frame_base_attr, expr_parser) if frame_base_attr is not None else None
    return [
        Subprogram(
            name=name,
            linkage_name=linkage,
            low=lo,
            high=hi,
            ranges=[(lo, hi)],
            frame_base=copy.deepcopy(frame_base),
            dwarf_version=dwarf_version,
            compile_unit_index=compile_unit_index,
        )
        for lo, hi in ranges
    ]


def _frame_base_expression(location_attr: Any, expr_parser: DWARFExprParser) -> FrameLocation | None:
    """The DW_AT_frame_base expression, decoded with the variable rules.

    A frame base the reader declines keeps its opcode names under kind
    "not_decoded"; it is never guessed into a concrete register.
    """
    frame_attr = SimpleNamespace(form=location_attr.form, value=location_attr.value)
    return _frame_location(None, frame_attr, None, expr_parser)


def _read_inlined(die: Any, range_lists: Any, files: dict[int, str], cu_unit: CompileUnit) -> list[InlinedCall]:
    """One record per range of an inlined subroutine instance."""
    try:
        ranges, _low, _high = _die_ranges(die, range_lists)
    except _DWARF_ERRORS as e:
        LOG.debug(f"Inlined ranges not read: {e}")
        ranges = []
    if not ranges:
        return []
    name, linkage = _die_linkage_or_name(die)
    call_file_index = _attr_int(die, "DW_AT_call_file")
    call_file = files.get(call_file_index) if call_file_index is not None else _attr_string(die, "DW_AT_call_file")
    return [
        InlinedCall(
            name=name,
            linkage_name=linkage,
            low=lo,
            high=hi,
            call_file=call_file,
            call_line=_attr_int(die, "DW_AT_call_line"),
            call_column=_attr_int(die, "DW_AT_call_column"),
            unit_file=cu_unit.name,
        )
        for lo, hi in ranges
    ]


def _subprogram_ranges(
    die: Any, range_lists: Any, cache: dict[int, list[tuple[int, int]]]
) -> list[tuple[int, int]]:
    """The address ranges of one subprogram DIE, read once per DIE."""
    if die.offset not in cache:
        try:
            cache[die.offset] = _die_ranges(die, range_lists)[0]
        except _DWARF_ERRORS as e:
            LOG.debug(f"Subprogram ranges not read: {e}")
            cache[die.offset] = []
    return cache[die.offset]


def _enclosing_subprogram(die: Any) -> Any | None:
    """The nearest subprogram above a variable DIE, parents bounded."""
    parent = die.get_parent()
    depth = 0
    while parent is not None and depth < 16:
        if parent.tag == "DW_TAG_subprogram":
            return parent
        parent = parent.get_parent()
        depth += 1
    return None


def _read_variable(
    die: Any, location_lists: Any, expr_parser: DWARFExprParser, files: dict[int, str]
) -> LocalVariable | None:
    """A local variable or parameter with location and type extent.

    DIEs without a location are declarations and parameters the optimiser
    folded away; they are still recorded, with the location left None,
    because the type extent stands on its own.
    """
    name, _linkage = _die_linkage_or_name(die)
    declared = _die_holding(die, "DW_AT_decl_line") or die
    var = LocalVariable(
        name=name,
        kind="parameter" if die.tag == "DW_TAG_formal_parameter" else "variable",
        decl_line=_attr_int(declared, "DW_AT_decl_line"),
    )
    # The declaration's file index counts in the unit the declaring DIE
    # belongs to; an origin in another unit names a file this unit's
    # table does not hold, so only a declaration in the same unit is
    # read through the table.
    decl_file_index = _attr_int(declared, "DW_AT_decl_file") if declared.cu is die.cu else None
    if decl_file_index is not None:
        var.decl_file = files.get(decl_file_index, str(decl_file_index))
    location_attr = die.attributes.get("DW_AT_location")
    if location_attr is not None:
        var.locations = _frame_locations(die, location_attr, location_lists, expr_parser)
        var.frame = var.locations[0] if var.locations else None
    typed = _die_holding(die, "DW_AT_type")
    if typed is not None:
        try:
            var.type = _type_extent(typed.get_DIE_from_attribute("DW_AT_type"), 0)
        except _DWARF_ERRORS:
            pass
    return var


def _die_holding(die: Any, name: str, _depth: int = 0) -> Any | None:
    """The DIE that carries one attribute: the DIE itself or an origin.

    A concrete variable of an inlined subroutine, or the definition of
    a declared one, often carries only its location; its type and its
    declaration live on the abstract instance or the declaration it
    points at. The chain is walked with a depth bound.
    """
    if _depth > 8:
        return None
    if name in die.attributes:
        return die
    for ref in ("DW_AT_abstract_origin", "DW_AT_specification"):
        if ref in die.attributes:
            try:
                origin = die.get_DIE_from_attribute(ref)
            except _DWARF_ERRORS:
                continue
            found = _die_holding(origin, name, _depth + 1)
            if found is not None:
                return found
    return None


def _frame_location(die: Any, location_attr: Any, location_lists: Any, expr_parser: DWARFExprParser) -> FrameLocation | None:
    """The first location a location attribute names, decoded.

    The first entry of a location list describes where the variable
    lives at the start of its range; :func:`_frame_locations` gives
    every entry.
    """
    found = _frame_locations(die, location_attr, location_lists, expr_parser)
    return found[0] if found else None


def _frame_locations(
    die: Any, location_attr: Any, location_lists: Any, expr_parser: DWARFExprParser
) -> list[FrameLocation]:
    """Every location a location attribute names, decoded, in list order.

    A single expression names one location. A location list names one
    per entry, since the optimiser may move a variable between the
    frame and registers, or between frame slots, over its lifetime; an
    entry that carries no expression (a base-address entry) is skipped.
    """
    form = location_attr.form
    if form in ("DW_FORM_exprloc", "DW_FORM_block", "DW_FORM_block1", "DW_FORM_block2", "DW_FORM_block4"):
        try:
            ops = expr_parser.parse_expr(bytes(location_attr.value))
        except _DWARF_ERRORS:
            return [FrameLocation(kind="not_decoded", opcodes=["unparseable"])]
        decoded = _decode_location(ops)
        return [decoded] if decoded is not None else []
    if location_lists is None or form not in ("DW_FORM_sec_offset", "DW_FORM_data4", "DW_FORM_data8", "DW_FORM_loclistx"):
        return []
    found: list[FrameLocation] = []
    try:
        offset = int(location_attr.value)
        entries = location_lists.get_location_list_at_offset(offset, die)
        for entry in entries:
            if not hasattr(entry, "loc_expr"):
                continue
            decoded = _decode_location(expr_parser.parse_expr(bytes(entry.loc_expr)))
            if decoded is not None:
                found.append(decoded)
    except _DWARF_ERRORS:
        # The entries read before the error still place the variable.
        return [*found, FrameLocation(kind="not_decoded", opcodes=["loclist_unreadable"])]
    return found


def _decode_location(ops: list[Any]) -> FrameLocation | None:
    """Decode one location expression when it is a simple frame offset.

    Recognised are a single frame-base offset (DW_OP_fbreg), the call
    frame address plus a constant (how compilers describe arguments), a
    register plus an offset, and a plain register. Anything else keeps its
    opcode names under kind "not_decoded": the expression is recorded, not
    guessed at.
    """
    if not ops:
        return None
    opcodes = [op.op_name for op in ops]
    if len(ops) == 1:
        op = ops[0]
        if op.op_name == "DW_OP_fbreg" and op.args:
            return FrameLocation("fbreg", offset=int(op.args[0]), opcodes=opcodes)
        if op.op_name == "DW_OP_bregx" and len(op.args) >= 2:
            return FrameLocation("breg", offset=int(op.args[1]), register=int(op.args[0]), opcodes=opcodes)
        if op.op_name.startswith("DW_OP_breg"):
            suffix = op.op_name[len("DW_OP_breg"):]
            if suffix.isdigit():
                return FrameLocation(
                    "breg", offset=int(op.args[0]) if op.args else 0, register=int(suffix), opcodes=opcodes
                )
        if op.op_name == "DW_OP_regx" and op.args:
            return FrameLocation("register", register=int(op.args[0]), opcodes=opcodes)
        if op.op_name.startswith("DW_OP_reg"):
            suffix = op.op_name[len("DW_OP_reg"):]
            if suffix.isdigit():
                return FrameLocation("register", register=int(suffix), opcodes=opcodes)
        if op.op_name == "DW_OP_call_frame_cfa":
            return FrameLocation("cfa", offset=0, opcodes=opcodes)
    if len(ops) == 2 and ops[0].op_name == "DW_OP_call_frame_cfa" and ops[1].op_name == "DW_OP_plus_uconst" and ops[1].args:
        return FrameLocation("cfa", offset=int(ops[1].args[0]), opcodes=opcodes)
    if (
        len(ops) == 2
        and ops[0].op_name.startswith("DW_OP_breg")
        and ops[0].op_name[len("DW_OP_breg"):].isdigit()
        and ops[1].op_name == "DW_OP_plus_uconst"
        and ops[1].args
    ):
        register = int(ops[0].op_name[len("DW_OP_breg"):])
        base = int(ops[0].args[0]) if ops[0].args else 0
        return FrameLocation("breg", offset=base + int(ops[1].args[0]), register=register, opcodes=opcodes)
    return FrameLocation("not_decoded", opcodes=opcodes)


def _type_extent(type_die: Any, depth: int) -> TypeInfo | None:
    """The extent a type DIE describes, with arrays multiplied out.

    Qualifiers and typedefs are walked through to the type they rename.
    An array's count is the product of its subrange counts (upper bound
    plus one, unless the entry carries a count or a non-zero lower bound),
    and the element size comes from the element type. A dimension the DIE
    cannot answer (a flexible or variable-length array) leaves the count
    unknown rather than guessing it.
    """
    if depth > 16:
        return None
    try:
        tag = type_die.tag
        name = _attr_string(type_die, "DW_AT_name")
        byte_size = _attr_int(type_die, "DW_AT_byte_size")
        if tag in _TYPE_QUALIFIER_TAGS:
            extent = None
            if "DW_AT_type" in type_die.attributes:
                extent = _type_extent(type_die.get_DIE_from_attribute("DW_AT_type"), depth + 1)
            if extent is None:
                return TypeInfo(kind=str(tag), name=name, byte_size=byte_size)
            if extent.name is None:
                extent.name = name
            if extent.byte_size is None:
                extent.byte_size = byte_size
            return extent
        if tag == "DW_TAG_array_type":
            count = 1
            known = True
            for child in type_die.iter_children():
                if child.tag == "DW_TAG_subrange_type":
                    dimension = _subrange_count(child, _default_lower_bound(type_die))
                    if dimension is None:
                        known = False
                    else:
                        count *= dimension
                elif child.tag == "DW_TAG_enumeration_type":
                    # An array indexed by an enumeration (Ada, Pascal): the
                    # dimension is the enumeration's range, not read here.
                    known = False
            element_size = None
            element_name = None
            if "DW_AT_type" in type_die.attributes:
                element = _type_extent(type_die.get_DIE_from_attribute("DW_AT_type"), depth + 1)
                if element is not None:
                    element_size = element.byte_size if element.byte_size is not None else element.element_size
                    element_name = element.name
            return TypeInfo(
                kind="array",
                name=element_name,
                byte_size=count * element_size if known and element_size is not None else None,
                array_count=count if known else None,
                element_size=element_size,
            )
        if tag in ("DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type"):
            inner = None
            if "DW_AT_type" in type_die.attributes:
                inner = _type_extent(type_die.get_DIE_from_attribute("DW_AT_type"), depth + 1)
            return TypeInfo(
                kind="pointer",
                name=inner.name if inner else name,
                byte_size=byte_size if byte_size is not None else int(type_die.cu.header.address_size),
                element_size=inner.byte_size if inner else None,
            )
        return TypeInfo(kind=str(tag), name=name, byte_size=byte_size)
    except _DWARF_ERRORS:
        return None


def _default_lower_bound(die: Any) -> int:
    """The lower bound an array dimension has when it names none."""
    try:
        lang = die.cu.get_top_DIE().attributes.get("DW_AT_language")
        code = int(lang.value) if lang is not None else None
    except _DWARF_ERRORS:
        code = None
    return 1 if code in _LOWER_BOUND_ONE_LANGUAGES else 0


def _subrange_count(subrange: Any, default_lower: int = 0) -> int | None:
    """The element count of one array dimension, or None when unknown.

    The count, upper bound and lower bound must be constants; any other
    form describes a variable-length dimension.
    """
    if "DW_AT_count" in subrange.attributes:
        count = _attr_int(subrange, "DW_AT_count")
        return count if count is not None and count >= 0 else None
    upper = _attr_int(subrange, "DW_AT_upper_bound")
    if upper is None:
        return None
    if "DW_AT_lower_bound" in subrange.attributes:
        lower = _attr_int(subrange, "DW_AT_lower_bound")
        if lower is None:
            return None
    else:
        lower = default_lower
    return upper - lower + 1 if upper >= lower else None


def read_debug_info(
    path: str,
    *,
    lief_obj: Any = None,
    debug_dirs: list[str] | None = None,
    budgets: Budgets | None = None,
    units_only: bool = False,
    extracted: sections.ExtractedSections | None = None,
) -> DebugInfo:
    """Read the debug information of one binary.

    lief_obj, when given, must be the parsed object blint already holds
    for the file (a lief.ELF.Binary, a slice of a Mach-O fat binary, or a
    lief.PE.Binary); it is reused so a scan parses each binary once. For a
    Mach-O fat binary that is the slice blint analyses, the fat image's
    first slice; the other slices are not read.

    debug_dirs are extra directories searched for separate debug files,
    after the binary's own directory. budgets default to the environment
    values (see Budgets). units_only reads just the compile units'
    language, producer and version, without line tables, functions or
    variables. extracted, when given, holds the debug sections of a file
    whose bytes cannot be used as they are, such as a COFF object, whose
    debug sections need their relocations applied; nothing is then read from
    path. The result is always a DebugInfo, empty and quiet when the binary
    carries no debug information.
    """
    budgets = budgets or Budgets.from_env()
    if extracted is not None:
        info = DebugInfo(path=path)
        extracted.source_file = path
        read_dwarf_sections(extracted, info, budgets, units_only)
        if info.status == "no_debug_info":
            info.source_file = None
        return info.finish()
    fmt = sections.detect_format(path)
    info = DebugInfo(path=path)
    if fmt == "unknown":
        return info.finish()
    if fmt == "wasm":
        extracted = sections.extract_wasm(path)
        extracted.source_file = path
        read_dwarf_sections(extracted, info, budgets, units_only)
        if info.status == "no_debug_info":
            info.source_file = None
        return info.finish()

    extracted, primary_obj = _extract_primary(path, fmt, lief_obj)
    extracted.source_file = path
    read_dwarf_sections(extracted, info, budgets, units_only)
    if info.status == "no_debug_info":
        _follow_debug_references(path, fmt, extracted, primary_obj, info, budgets, debug_dirs or [], units_only)
    return info.finish()


def _extract_primary(path: str, fmt: str, lief_obj: Any) -> tuple[sections.ExtractedSections, Any]:
    """Extract sections from the binary itself, reusing lief_obj."""
    if fmt == "elf":
        obj = lief_obj if isinstance(lief_obj, lief.ELF.Binary) else None
        return sections.extract_elf(path, obj, want_links=True), obj
    if fmt == "pe":
        obj = lief_obj if isinstance(lief_obj, lief.PE.Binary) else None
        return sections.extract_pe(path, obj), obj
    if fmt == "macho":
        obj = lief_obj if isinstance(lief_obj, lief.MachO.Binary) else None
        if obj is None:
            slices = debug_files.macho_slices(path)
            obj = slices[0] if slices else None
        if obj is None:
            out = sections.ExtractedSections()
            out.format = "macho"
            out.errors.append({"section": "__DWARF", "error": "lief parse failed"})
            return out, None
        return sections.extract_macho_slice(obj), obj
    out = sections.ExtractedSections()
    out.format = fmt
    return out, None


def _follow_debug_references(
    path: str,
    fmt: str,
    extracted: sections.ExtractedSections,
    primary_obj: Any,
    info: DebugInfo,
    budgets: Budgets,
    debug_dirs: list[str],
    units_only: bool = False,
) -> None:
    """Look for the binary's debug information elsewhere.

    ELF follows .gnu_debuglink and the build id into the user's debug
    directories and the binary's own directory. Mach-O looks at the .dSYM
    bundle beside the binary, whose UUID must match the binary's. Neither
    search runs when the binary itself carried debug information.
    """
    if fmt == "elf":
        if extracted.gnu_debuglink is None and extracted.build_id is None:
            return
        debug_file = debug_files.find_separate_debug_file(path, extracted.gnu_debuglink, extracted.build_id, debug_dirs)
        if not debug_file:
            return
        LOG.debug(f"{path}: reading debug information from {debug_file}")
        second = sections.extract_elf(debug_file, want_links=False)
        second.source_file = debug_file
        read_dwarf_sections(second, info, budgets, units_only)
        return
    if fmt == "macho":
        binary_uuid = extracted.uuid
        if binary_uuid is None and isinstance(primary_obj, lief.MachO.Binary):
            try:
                if primary_obj.uuid and getattr(primary_obj.uuid, "uuid", None):
                    binary_uuid = bytes(primary_obj.uuid.uuid)
            except (AttributeError, TypeError, ValueError):
                binary_uuid = None
        dsym = debug_files.find_dsym_image(path, binary_uuid)
        if not dsym:
            return
        for slice_obj in debug_files.macho_slices(dsym):
            uuid = None
            try:
                if slice_obj.uuid and getattr(slice_obj.uuid, "uuid", None):
                    uuid = bytes(slice_obj.uuid.uuid)
            except (AttributeError, TypeError, ValueError):
                uuid = None
            if binary_uuid is not None and uuid != binary_uuid:
                continue
            second = sections.extract_macho_slice(slice_obj)
            second.source_file = dsym
            read_dwarf_sections(second, info, budgets, units_only)
            break
        return
