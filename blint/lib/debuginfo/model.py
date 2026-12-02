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

from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field

# A hard bound on the backward scan in function_at: identical-code-folding
# can give many functions the same range, and a table with thousands of
# entries must not make one lookup quadratic. 64 covers every folding group
# a real linker produces.
_MAX_FUNCTION_SCAN = 64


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


@dataclass
class Subprogram:
    """A concrete subprogram instance with the addresses it occupies."""

    name: str | None
    linkage_name: str | None
    low: int | None = None
    high: int | None = None
    ranges: list[tuple[int, int]] = field(default_factory=list)


@dataclass
class InlinedCall:
    """One inlined subroutine instance and where it was called from."""

    name: str | None
    linkage_name: str | None
    low: int
    high: int
    call_file: str | None = None
    call_line: int | None = None
    call_column: int | None = None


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
        self._sorted_functions = sorted(
            (f for f in self.functions if f.low is not None and f.high is not None),
            key=lambda f: (f.low, f.high),
        )
        self._function_lows = [f.low for f in self._sorted_functions]
        return self

    def address_to_line(self, address: int) -> SourcePosition | None:
        """The source position the line table gives for an address.

        Rows of one sequence cover the half-open interval from their address
        to the next row's address. When several rows share one address the
        statement row wins, because a row that only marks a boundary is not
        what a source position means; the first such row in program order is
        returned. None when no sequence covers the address.
        """
        for end, rows in self._sequences:
            if not rows or address < rows[0].address or address >= end:
                continue
            i = bisect_right(rows, address, key=lambda r: r.address) - 1
            if i < 0:
                continue
            best: LineRow | None = None
            first = rows[i].address
            while i >= 0 and rows[i].address == first:
                if rows[i].is_stmt and not rows[i].end_sequence:
                    best = rows[i]
                    break
                i -= 1
            if best is None:
                best = rows[bisect_left(rows, first, key=lambda r: r.address)]
                if best.end_sequence:
                    return None
            if best.file is None or best.line <= 0:
                return None
            return SourcePosition(best.file, best.line, best.column)
        return None

    def function_at(self, address: int) -> Subprogram | None:
        """The subprogram whose range holds the address, like the truth
        files pick one: the smallest range wins, and the first subprogram in
        address order wins a tie."""
        i = bisect_right(self._function_lows, address)
        best: Subprogram | None = None
        scanned = 0
        while i > 0:
            func = self._sorted_functions[i - 1]
            i -= 1
            scanned += 1
            # Entries further back have lower addresses, so their ranges are
            # at least as long as the distance already covered; none of them
            # can beat the best once that distance reaches its size.
            if best is not None and func.low is not None:
                if func.low <= address - (best.high - best.low):
                    break
            if func.low is not None and func.high is not None and func.low <= address < func.high:
                if best is None or (func.high - func.low) <= (best.high - best.low):
                    best = func
            if scanned >= _MAX_FUNCTION_SCAN:
                break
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
