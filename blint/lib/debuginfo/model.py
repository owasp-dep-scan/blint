"""Data model for the debug information reader.

The reader (see reader.py) fills one DebugInfo per binary. Everything the
later consumers need is here: the line table and the lookups over it
(address_to_line, function_at), subprogram and inlined-subroutine ranges,
local variables with their frame locations and type extents, and the
language and producer of every compile unit.

A binary without debug information yields an empty DebugInfo whose status
is "no_debug_info": no error, no source positions, nothing to report.
Malformed sections and budget overruns are recorded on the DebugInfo they
stopped, never raised.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
from typing import Any


def _running_max(values: Any) -> list[int]:
    """The running maximum of a sequence of integers."""
    out: list[int] = []
    top: int | None = None
    for value in values:
        top = value if top is None or value > top else top
        out.append(top)
    return out


def _last_segment(path: str | None) -> str:
    """A path's last segment, split on both host separators."""
    if not path:
        return ""
    return path.replace("\\", "/").rsplit("/", maxsplit=1)[-1]


@dataclass
class SourcePosition:
    """A source file position from the line table."""

    file: str
    line: int
    column: int


@dataclass
class LineRow:
    """One row of the line table, as llvm-dwarfdump --debug-line prints it.

    end_sequence rows carry the first address past their sequence and line 0;
    they bound the sequence rather than describing an instruction.
    """

    address: int
    file: str | None
    line: int
    column: int
    is_stmt: bool
    end_sequence: bool


@dataclass
class FrameLocation:
    """A decoded variable location, or the reason it was not decoded.

    kind is one of "fbreg" (offset from the DW_AT_frame_base expression),
    "cfa" (offset from the call frame address), "breg" (offset from the
    contents of a register), "register" (the value lives in the register)
    or "not_decoded". Every location expression keeps its opcode names, so
    a location the reader declines is still visible to the caller.
    """

    kind: str
    offset: int | None = None
    register: int | None = None
    opcodes: list[str] = field(default_factory=list)


@dataclass
class TypeInfo:
    """The extent information a type DIE gives.

    array_count is the total element count with nested arrays multiplied
    out, None when a dimension is unknown (flexible arrays, variable-length
    arrays). element_size is the byte size of the element type. byte_size is
    the size of the value itself when the DIE or the element arithmetic
    gives it.
    """

    kind: str
    name: str | None = None
    byte_size: int | None = None
    array_count: int | None = None
    element_size: int | None = None


@dataclass
class LocalVariable:
    """A local variable or parameter of a concrete subprogram."""

    name: str | None
    kind: str  # "variable" or "parameter"
    frame: FrameLocation | None = None
    type: TypeInfo | None = None
    decl_file: str | None = None
    decl_line: int | None = None
    function: str | None = None
    # Every location the variable's location list names, in list order;
    # ``frame`` is the first of them. A single expression gives one.
    locations: list[FrameLocation] = field(default_factory=list)
    # The address ranges of the concrete subprogram the variable is
    # nested in, which tell two functions of one name apart.
    function_ranges: list[tuple[int, int]] = field(default_factory=list)


@dataclass
class Subprogram:
    """A concrete subprogram instance with the addresses it occupies.

    frame_base is the DW_AT_frame_base expression, decoded with the same
    rules as a variable location; a consumer turns a variable's fbreg
    offset into a concrete location through it. dwarf_version is the
    version of the compile unit the subprogram was read from, which
    fixes the DWARF register numbering of its locations on x86-64.
    """

    name: str | None
    linkage_name: str | None
    low: int | None = None
    high: int | None = None
    ranges: list[tuple[int, int]] = field(default_factory=list)
    frame_base: FrameLocation | None = None
    dwarf_version: int = 0
    # The position of the compile unit this subprogram was read from in
    # DebugInfo.compile_units, which carries the unit's DW_AT_language.
    compile_unit_index: int | None = None


@dataclass
class InlinedCall:
    """One inlined subroutine instance and where it was called from.

    unit_file is the primary source of the compile unit the instance
    lives in, which tells a call site in the user's code from one in a
    header the unit included.
    """

    name: str | None
    linkage_name: str | None
    low: int
    high: int
    call_file: str | None = None
    call_line: int | None = None
    call_column: int | None = None
    unit_file: str | None = None


@dataclass
class CompileUnit:
    """Identity and origin of one compilation unit."""

    name: str | None = None
    comp_dir: str | None = None
    producer: str | None = None
    language: str | None = None
    language_code: int | None = None
    dwarf_version: int = 0


@dataclass
class DebugInfo:
    """Everything the reader found in one binary.

    status is "ok" when debug information was read (fully or up to a
    budget), "no_debug_info" when the binary carries none, and "error" when
    nothing could be read at all. errors records malformed sections with
    their names; budgets_exceeded records which budget stopped the walk and
    at what limit.
    """

    path: str
    format: str = "unknown"
    arch: str = ""
    status: str = "no_debug_info"
    # The file the debug information was actually read from: the binary
    # itself, its .dSYM bundle image, or a separate debug file found through
    # a debug directory.
    source_file: str | None = None
    build_id: str | None = None
    compile_units: list[CompileUnit] = field(default_factory=list)
    functions: list[Subprogram] = field(default_factory=list)
    inlined_calls: list[InlinedCall] = field(default_factory=list)
    variables: list[LocalVariable] = field(default_factory=list)
    line_rows: list[LineRow] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    budgets_exceeded: list[dict] = field(default_factory=list)
    # PE only: the CodeView record the debug directory names (path, GUID,
    # age). The PDB itself is not read.
    codeview: dict | None = None
    # Index state, built once by finish().
    _sequences: list[tuple[int, list[LineRow]]] = field(default_factory=list, repr=False, compare=False)
    _sorted_functions: list[Subprogram] = field(default_factory=list, repr=False, compare=False)
    _function_lows: list[int] = field(default_factory=list, repr=False, compare=False)
    _sorted_calls: list[InlinedCall] = field(default_factory=list, repr=False, compare=False)
    _call_lows: list[int] = field(default_factory=list, repr=False, compare=False)
    # Running maxima of the end addresses, in the same order as the sorted
    # lists: a backward scan stops once no earlier entry can reach the address.
    _call_reach: list[int] = field(default_factory=list, repr=False, compare=False)
    _function_reach: list[int] = field(default_factory=list, repr=False, compare=False)
    _sequence_order: list[int] = field(default_factory=list, repr=False, compare=False)
    _sequence_starts: list[int] = field(default_factory=list, repr=False, compare=False)
    _sequence_reach: list[int] = field(default_factory=list, repr=False, compare=False)

    def finish(self) -> DebugInfo:
        """Build the lookup indexes. Call once after filling the lists."""
        sequences: list[tuple[int, list[LineRow]]] = []
        current: list[LineRow] = []
        for row in self.line_rows:
            current.append(row)
            if row.end_sequence:
                sequences.append((row.address, current))
                current = []
        if current:
            # A truncated line table without an end_sequence row: the
            # sequence still covers up to just past its last row.
            sequences.append((current[-1].address + 1, current))
        self._sequences = sequences
        self._sequence_order = sorted(
            (i for i, (_end, rows) in enumerate(sequences) if rows), key=lambda i: sequences[i][1][0].address
        )
        self._sequence_starts = [sequences[i][1][0].address for i in self._sequence_order]
        self._sequence_reach = _running_max(sequences[i][0] for i in self._sequence_order)
        self._sorted_functions = sorted(
            (f for f in self.functions if f.low is not None and f.high is not None),
            key=lambda f: (f.low, f.high),
        )
        self._function_lows = [f.low for f in self._sorted_functions]
        self._function_reach = _running_max(f.high for f in self._sorted_functions)
        self._sorted_calls = sorted(
            (c for c in self.inlined_calls if c.call_file and c.call_line),
            key=lambda c: (c.low, c.high),
        )
        self._call_lows = [c.low for c in self._sorted_calls]
        self._call_reach = _running_max(c.high for c in self._sorted_calls)
        return self

    def _covering_calls(self, address: int) -> list[InlinedCall]:
        """Every inlined call that starts at or contains the address.

        A zero-length instance claims the address it starts at.
        """
        found: list[InlinedCall] = []
        i = bisect_right(self._call_lows, address)
        while i > 0:
            i -= 1
            call = self._sorted_calls[i]
            if call.low < address and self._call_reach[i] <= address:
                break
            if call.low == address or address < call.high:
                found.append(call)
        return found

    def address_to_line(self, address: int) -> SourcePosition | None:
        """The source position the line table gives for an address.

        Rows of one sequence cover the half-open interval from their address
        to the next row's address. When several rows share one address the
        last statement row wins, because a row that only marks a boundary is
        not what a source position means.

        Inlined code turns one address into several honest answers: the row
        the compiler recorded there, and the call site of every inlined
        subroutine covering it. The call site in the compile unit's own
        file wins over every row, because compilers record a header-file
        row inside inlined code from the caller's file and start inline
        ranges between rows, and the caller's line is the one a finding
        reports. A boundary row loses to any call site; a call site from
        another file loses to a statement row of the unit. lines_at gives
        every position the address carries. None when nothing covers the
        address.
        """
        row_position, row_is_statement = self._row_position(address)
        call = self._call_at(address)
        call_position = self._call_position(call)
        if call is None:
            return row_position
        if row_position is None or not row_is_statement:
            # A row that only marks a boundary is not an answer; the call
            # site of the inlined code the address belongs to is better.
            return call_position
        call_is_unit = _last_segment(call.call_file or "") == _last_segment(call.unit_file)
        if call_is_unit:
            return call_position
        return row_position

    def lines_at(self, address: int) -> list[SourcePosition]:
        """Every source position an address carries: the covering line row
        and the call site of every inlined subroutine that starts at or
        contains the address. Compilers legitimately give one address
        several lines (tail merging, shared cleanup code); a consumer that
        needs the full set reads this, one that needs the conventional
        single answer reads address_to_line."""
        positions: list[SourcePosition] = []
        row_position, _is_statement = self._row_position(address)
        if row_position is not None:
            positions.append(row_position)
        for call in self._covering_calls(address):
            positions.append(SourcePosition(call.call_file or "", call.call_line or 0, call.call_column or 0))
        return positions

    def _row_position(self, address: int) -> tuple[SourcePosition | None, bool]:
        """The covering line-table row as (position, is a statement row).

        Rows of one sequence cover the interval from their address to the
        sequence's end row, which the end_sequence row states and which an
        address may touch exactly (llvm-symbolizer answers a row that sits
        at the end address). When several rows share one address the last
        statement row wins; with no statement row the last row is the state
        the machine ended on, and an end_sequence row in that position means
        the address carries no line at all.
        """
        candidates: list[int] = []
        k = bisect_right(self._sequence_starts, address)
        while k > 0:
            k -= 1
            if self._sequence_reach[k] < address:
                break
            index = self._sequence_order[k]
            if self._sequences[index][0] >= address:
                candidates.append(index)
        # Overlapping sequences (code a linker discarded, left at address 0)
        # answer in the order the line table lists them.
        for index in sorted(candidates):
            rows = self._sequences[index][1]
            i = bisect_right(rows, address, key=lambda r: r.address) - 1
            if i < 0:
                continue
            best: LineRow | None = None
            first = rows[i].address
            last_in_run = i  # the run's last row in program order
            while i >= 0 and rows[i].address == first:
                if rows[i].is_stmt and not rows[i].end_sequence:
                    best = rows[i]
                    break
                i -= 1
            is_statement = best is not None
            if best is None:
                best = rows[last_in_run]
                if best.end_sequence:
                    # This sequence ends at the address; another sequence
                    # may begin exactly here, so let it answer.
                    continue
            if best.file is None or best.line <= 0:
                return None, False
            return SourcePosition(best.file, best.line, best.column), is_statement
        return None, False

    def _call_at(self, address: int) -> InlinedCall | None:
        """The inlined subroutine whose call site answers for an address.

        The innermost call that starts at or contains the address wins, and
        a call whose call site is in the compile unit's own file wins over a
        deeper call from a header the unit included: compilers nest a chain
        of library frames at one call site, and the outer frame's call site
        is the line in the code the user wrote.
        """
        best: InlinedCall | None = None
        best_is_unit = False
        for call in self._covering_calls(address):
            is_unit = _last_segment(call.call_file or "") == _last_segment(call.unit_file)
            if (
                best is None
                or (is_unit and not best_is_unit)
                or (is_unit == best_is_unit and (call.high - call.low) <= (best.high - best.low))
            ):
                best = call
                best_is_unit = is_unit
        return best

    def _call_position(self, call: InlinedCall | None) -> SourcePosition | None:
        """A call's site as a source position."""
        if call is None:
            return None
        return SourcePosition(call.call_file or "", call.call_line or 0, call.call_column or 0)

    def function_at(self, address: int) -> Subprogram | None:
        """The subprogram whose range holds the address, like the truth
        files pick one: the smallest range wins, and the first subprogram in
        address order wins a tie."""
        i = bisect_right(self._function_lows, address)
        best: Subprogram | None = None
        while i > 0:
            i -= 1
            func = self._sorted_functions[i]
            # No earlier entry reaches the address once the running maximum
            # of their ends stops short of it. Entries further back also
            # have lower addresses, so their ranges are at least as long as
            # the distance already covered; none of them can beat the best
            # once that distance reaches its size.
            if self._function_reach[i] <= address:
                break
            if best is not None and func.low <= address - (best.high - best.low):
                break
            if func.low <= address < func.high:
                if best is None or (func.high - func.low) <= (best.high - best.low):
                    best = func
        return best

    def compile_units_as_dicts(self) -> list[dict]:
        """The compile-unit records as plain dicts, for the metadata JSON."""
        return [
            {
                "name": cu.name,
                "comp_dir": cu.comp_dir,
                "producer": cu.producer,
                "language": cu.language,
                "language_code": cu.language_code,
                "dwarf_version": cu.dwarf_version,
            }
            for cu in self.compile_units
        ]
