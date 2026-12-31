"""The library-function summary table and the summary provider it feeds.

``blint/data/memsafe/apis.yml`` describes the C and C++ library functions
a binary calls: the argument roles, the relations between arguments, the
return value, the allocation and deallocation families, the FORTIFY
variants and the functions that never return. One module reads it, so
the engine, the detectors and the metadata path all answer questions
about library functions through this table and never by a name of their
own. Adding an entry to the file needs no code change; the loader
validates the schema and rejects a malformed entry with the entry's
name in the error.

The provider turns an entry into a :class:`CallSummary` for the call
effect. It answers two questions: which entry describes this call, from
the import name, the import library and the platform families read from
the binary itself; and what the call does to the caller's state. A call
the import tables do not name gets no summary, and an entry marked
``effect: conservative`` gets none either, so the call takes the
conservative rule whole.

A format function writes through its variadic arguments only on ``%n``,
a callback the callee invokes can write anything the program can
reach, and functions such as ``setjmp`` return twice. A summary may
only narrow what the manual guarantees, so the provider checks each of
these before it hands a summary out: a ``printf`` call narrows only
when the caller's state proves its format argument points at a constant
string in read-only memory whose conversions are all standard ones that
write nothing; the entries for callbacks are conservative in the file,
and a function that returns twice forgets the caller's frame. A binary
that installs an allocation hook or defines its own allocator runs
program code inside the library's allocations, so its calls get no
promise that they write only their arguments.
"""

from __future__ import annotations

import contextlib
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml

from blint.lib.import_attribution import UNATTRIBUTED_LIBRARY
from blint.lib.memsafe.effects import CallSite, CallSummary, FormatPass, ReturnSpec, WriteLength

# The platform families an entry may name. The C families come from the
# binary itself: the ELF interpreter and needed libraries, the Mach-O
# format, or the imported PE DLLs. The C++ runtime families come from
# the same tables: a binary that needs libstdc++.so.6 has the libstdcxx
# family, one that imports msvcp*.dll has msvccxx, and every Mach-O has
# libcxx.
FAMILIES = (
    "glibc",
    "musl",
    "bionic",
    "darwin",
    "msvcrt",
    "ucrt",
    "mingw",
    "wasi",
    "win32",
    "libstdcxx",
    "libcxx",
    "msvccxx",
)

# The argument roles an entry may name. A position without a role is one
# the detectors read by position alone.
ROLES = (
    "destination",
    "source",
    "length",
    "count",
    "element_size",
    "format",
    "variadic",
    "descriptor",
    "stream",
    "allocation_size",
    "freed_pointer",
    "callback",
    "output_pointer",
    "options",
    "locale",
    "va_list",
    "mode",
    "path",
    "argc",
    "argv",
    "envp",
    "handler",
    "context",
    "signal",
    "action",
    "key",
    "value",
)

# The return kinds. The call effect maps only ``allocation``; the other
# kinds are facts for the detectors, which read them from the entry.
RETURN_KINDS = ("unknown", "allocation", "destination", "argument", "count", "descriptor", "resource")

# What ``realloc(p, 0)`` does, per family: glibc, bionic and the
# Microsoft runtimes free the block and return NULL; Apple's libSystem
# and musl free it and return a new minimum-sized block.
ZERO_SIZE_FREES = "frees_returns_null"
ZERO_SIZE_NEW = "new_block"

_APIS_FILENAME = "apis.yml"
_TABLE_CACHE: dict[str, ApiTable] = {}


class ApiTableError(Exception):
    """The table file does not follow the schema, with the entry named."""


@dataclass(frozen=True)
class LengthSpec:
    """The length one argument relation carries.

    ``argument`` names the position whose value holds the length,
    ``plus`` a small slack a function adds (``strncat`` appends its
    terminator after ``n`` bytes), ``constant`` a fixed count, and none
    of them an unknown length.
    """

    argument: int | None = None
    plus: int = 0
    constant: int | None = None

    @property
    def is_unknown(self) -> bool:
        return self.argument is None and self.constant is None


@dataclass(frozen=True)
class WriteSpec:
    """One argument a callee writes through, as the file describes it.

    ``length`` is the extent the manual gives, ``bound`` whether that
    extent is exact (``memcpy``) or an upper bound (``fgets``, which
    writes at most ``size`` bytes), and ``zeroed`` whether the bytes
    written are zero (``calloc``). The engine applies every bound as a
    store of that many unknown bytes, which over-approximates an upper
    bound soundly; the difference is kept for the detectors.
    """

    position: int
    length: LengthSpec
    bound: str = "at-most"
    zeroed: bool = False
    # A destination-size argument the callee checks before writing
    # (the ``_s`` secure CRT functions): the write happens only when
    # the length is within this limit, so a length above it is a
    # refused call, not an overflow.
    limit: LengthSpec | None = None


@dataclass(frozen=True)
class ReturnFacts:
    """What a call returns, as the file describes it.

    ``family`` pairs an allocation with the deallocations of the same
    family, ``may_null`` and ``moves`` are facts the detectors read,
    ``may_alias`` marks an allocation that may hand back memory the
    program already reaches (``mmap`` with ``MAP_FIXED``, a second view
    of one mapping), which the engine therefore never names as a fresh
    heap object,
    ``size`` names the position that holds the allocation size, and
    ``zero_size`` says what a zero size does (``realloc(p, 0)``
    differs by family).
    """

    kind: str = "unknown"
    family: str = ""
    may_null: bool = False
    may_alias: bool = False
    moves: bool = False
    size: LengthSpec | None = None
    zeroed: bool = False
    zero_size: str = ""
    # The failure sentinel the manual names: ``null`` for a NULL return,
    # ``negative`` for a -1 error return, ``map_failed`` for mmap's
    # all-ones failure pointer. Empty when the manual names none, or
    # when ``may_null`` alone carries the fact the detectors need.
    failure: str = ""
    # True when the returned count can exceed the buffer size the
    # caller passed (snprintf and its kin, which return the length
    # that would have been written).
    truncates: bool = False
    # True when the returned value is a byte or count read from outside
    # the process (``fgetc`` returns the byte it read).
    input: bool = False
    # True when the returned value is the address of a cell holding
    # input (``__p___argc`` returns the address of the argument count).
    input_object: bool = False
    # True when the returned value is a ``size_t`` count of the bytes or
    # characters some object holds (``strlen``). No object is larger
    # than PTRDIFF_MAX, so the count is from zero up read either way.
    object_count: bool = False
    # The position of the argument the returned number never exceeds
    # (``read`` returns at most the count it was asked for).
    at_most: int | None = None
    # True when that number is an ``int``, which leaves the upper half
    # of a 64-bit return register open.
    int_result: bool = False
    # The position of the string the call converts to the number it
    # returns (``atoi``), which is input whenever that string is.
    converts: int | None = None


@dataclass(frozen=True)
class DeallocationSpec:
    """The deallocation side of a family pair."""

    family: str
    positions: tuple[int, ...]
    null_ok: bool = False


@dataclass(frozen=True)
class FortifySpec:
    """The FORTIFY variant: the plain function it checks and the
    position of its object-size argument, None for a wrapper that
    checks no object."""

    checks: str
    object_size_argument: int | None


@dataclass(frozen=True)
class FormatSpec:
    """The format argument of a format function, and where the
    variadic arguments start."""

    argument: int
    variadic_from: int | None = None
    wide: bool = False


@dataclass(frozen=True)
class ApiEntry:
    """One library function, as the file describes it."""

    name: str
    families: tuple[str, ...]
    names: tuple[str, ...]
    roles: dict[int, str] = field(default_factory=dict)
    writes: tuple[WriteSpec, ...] = ()
    frees: tuple[int, ...] = ()
    returns: ReturnFacts = field(default_factory=ReturnFacts)
    never_returns: bool = False
    returns_twice: bool = False
    writes_only_arguments: bool = False
    format: FormatSpec | None = None
    callback_arguments: tuple[int, ...] = ()
    globals_written: tuple[str, ...] = ()
    fortify: FortifySpec | None = None
    deallocation: DeallocationSpec | None = None
    # The byte width of each argument where one is wider than the
    # platform word, which moves every later argument on the
    # conventions that pass a 64-bit value in a register pair. Word
    # where not named; an entry that names none is all word.
    argument_widths: tuple[int, ...] = ()
    # The prototype's parameter count where the entry's positions do not
    # name them all: a number, or 0 where the entry's names differ in it.
    # None where the positions give the count.
    parameters: int | None = None
    effect: str = "narrow"
    citation: str = ""
    library: str = ""
    allocation_hook: bool = False
    # Argument positions the call fills from outside the process
    # (``read`` fills its buffer argument; a ``scanf`` call fills the
    # pointers its format names). The bytes written through them carry
    # the engine's input flag. ``input_variadic`` marks the variadic
    # output pointers of a scanf-family entry, whose positions the
    # format, not the table, decides.
    input_arguments: tuple[int, ...] = ()
    input_variadic: bool = False
    # The argument whose bytes must hold input for the input writes to
    # count (``sscanf`` converts the string it is given), None when the
    # writes are input whatever the call is given.
    input_from: int | None = None
    # Argument positions holding the address of a pointer cell the call
    # fills with the address of a buffer it read input into
    # (``getline``'s ``char **lineptr``).
    input_deref: tuple[int, ...] = ()
    # Argument positions the call always leaves NUL-terminated when it
    # returns (strlcpy and its kin, snprintf into its buffer).
    terminates: tuple[int, ...] = ()
    overrides: dict[str, ApiEntry] = field(default_factory=dict)

    def for_family(self, families: tuple[str, ...]) -> ApiEntry | None:
        """The form of this entry one of ``families`` reads.

        A family override replaces the fields it names; an entry whose
        families do not intersect ``families`` does not apply.
        """
        if not set(self.families) & set(families):
            return None
        for family in families:
            override = self.overrides.get(family)
            if override is not None:
                return override
        return self


class ApiTable:
    """The validated entries, found by name spelling.

    Name spellings are unique across the file: two platforms that give
    one function different behaviour are one entry with a family
    override, so a person extending the file sees both forms side by
    side.
    """

    def __init__(self, entries: list[ApiEntry], path: str = "") -> None:
        self.path = path
        self.entries = tuple(entries)
        self._by_name: dict[str, ApiEntry] = {}
        for entry in entries:
            for spelling in entry.names:
                self._by_name[spelling] = entry

    def lookup(
        self, name: str, families: tuple[str, ...], library: str = ""
    ) -> ApiEntry | None:
        """The entry that describes this call, in the form one of
        ``families`` reads.

        An entry that pins a supplying library applies only when the
        import library matches; an import whose tables name no library
        matches any entry.
        """
        entry = self._by_name.get(name)
        if entry is None:
            return None
        if entry.library and library and not _library_matches(entry.library, library):
            return None
        return entry.for_family(families)

    @property
    def noreturn_names(self) -> frozenset[str]:
        """The plain names of the functions that never return."""
        return frozenset(
            spelling for entry in self.entries if entry.never_returns for spelling in entry.names
        )

    @property
    def allocator_names(self) -> frozenset[str]:
        """The plain names of the functions whose return is a fresh allocation."""
        return frozenset(
            spelling
            for entry in self.entries
            if entry.returns.kind == "allocation" and not entry.returns.may_alias
            for spelling in entry.names
        )

    @property
    def hook_names(self) -> frozenset[str]:
        """The imports that let a program run its own code inside an allocation."""
        return frozenset(spelling for entry in self.entries if entry.allocation_hook for spelling in entry.names)

    @property
    def heap_names(self) -> frozenset[str]:
        """The allocators and deallocators a binary may define in place of the library's."""
        return frozenset(
            spelling
            for entry in self.entries
            if entry.returns.kind == "allocation" or entry.deallocation is not None
            for spelling in entry.names
        )

    def entry_count(self) -> int:
        return len(self.entries)


def default_table_path() -> str:
    """The table file that ships with blint."""
    import importlib.resources

    return str(importlib.resources.files("blint.data.memsafe").joinpath(_APIS_FILENAME))


def load(path: str | None = None) -> ApiTable:
    """The validated table, read once per path and cached.

    ``path`` names a file to read instead of the one that ships with
    blint, which is how a test extends the table and shows the new
    entry takes effect with no code change. A file that breaks the
    schema raises :class:`ApiTableError` with the entry's name.
    """
    resolved = str(Path(path)) if path else default_table_path()
    cached = _TABLE_CACHE.get(resolved)
    if cached is not None:
        return cached
    with Path(resolved).open("r", encoding="utf-8") as handle:
        raw = yaml.safe_load(handle)
    parsed = _validate_document(raw, resolved)
    if not parsed:
        raise ApiTableError(f"{resolved}: the table holds no entries")
    table = ApiTable(parsed, path=resolved)
    _TABLE_CACHE[resolved] = table
    return table


def table() -> ApiTable:
    """The table that ships with blint."""
    return load()


# -- schema validation --------------------------------------------------------


def _validate_document(raw: Any, path: str) -> list[ApiEntry]:
    """Every entry of a table document, validated.

    The schema is documented in the file's header comment: a ``schema``
    word, and ``functions``, a list of entries whose fields this
    function checks one by one.
    """
    if not isinstance(raw, dict):
        raise ApiTableError(f"{path}: the table is a mapping with 'schema' and 'functions'")
    schema = raw.get("schema")
    if schema != "blint.memsafe.apis/1":
        raise ApiTableError(f"{path}: unknown schema {schema!r}, expected 'blint.memsafe.apis/1'")
    functions = raw.get("functions")
    if not isinstance(functions, list) or not functions:
        raise ApiTableError(f"{path}: 'functions' must be a non-empty list of entries")
    entries: list[ApiEntry] = []
    seen_names: dict[str, str] = {}
    canonical: set[str] = set()
    for index, raw_entry in enumerate(functions):
        name = raw_entry.get("name") if isinstance(raw_entry, dict) else None
        label = f"functions[{index}]" + (f" ({name})" if isinstance(name, str) and name else "")
        entry = _validate_entry(raw_entry, path, label)
        if entry.name in canonical:
            raise ApiTableError(f"{path}: {label}: the name {entry.name!r} is used by another entry")
        canonical.add(entry.name)
        for spelling in entry.names:
            previous = seen_names.get(spelling)
            if previous is not None:
                raise ApiTableError(
                    f"{path}: {entry.name}: name {spelling!r} already used by {previous}"
                )
            seen_names[spelling] = entry.name
        entries.append(entry)
    return entries


_FIELDS = (
    "name",
    "families",
    "names",
    "roles",
    "writes",
    "frees",
    "returns",
    "never_returns",
    "returns_twice",
    "writes_only_arguments",
    "format",
    "callback_arguments",
    "globals_written",
    "fortify",
    "deallocation",
    "argument_widths",
    "parameters",
    "effect",
    "citation",
    "library",
    "allocation_hook",
    "input",
    "input_from",
    "input_deref",
    "terminates",
    "overrides",
)
# Roles whose argument the callee writes through: a narrowing entry must
# name each of them in 'writes'. ``va_list`` is one, because the C
# standard leaves the caller's va_list indeterminate after a v*printf
# call, and on x86-64 and AArch64 the callee advances the structure the
# caller passed.
_WRITTEN_ROLES = ("destination", "output_pointer", "va_list")

_OVERRIDE_FIELDS = tuple(word for word in _FIELDS if word not in ("name", "names", "overrides", "allocation_hook"))


def _fail(where: str, message: str) -> None:
    raise ApiTableError(f"{where}: {message}")


def _validate_entry(raw: Any, path: str, label: str) -> ApiEntry:
    """One entry, validated against the schema."""
    where = f"{path}: {label}"
    if not isinstance(raw, dict):
        _fail(where, "an entry is a mapping")
    unknown = sorted(set(raw) - set(_FIELDS))
    if unknown:
        _fail(where, f"unknown fields {unknown}")
    name = raw.get("name")
    if not isinstance(name, str) or not name:
        _fail(where, "'name' must be a non-empty string")
    families = raw.get("families")
    if not isinstance(families, list) or not families:
        _fail(where, "'families' must be a non-empty list")
    for family in families:
        if family not in FAMILIES:
            _fail(where, f"unknown family {family!r}")
    citation = raw.get("citation")
    if not isinstance(citation, str) or not citation:
        _fail(where, "'citation' must name the manual page or header that defines the function")
    names = _validate_names(raw.get("names", [name]), name, where)
    roles = _validate_roles(raw.get("roles"), where)
    writes = _validate_writes(raw.get("writes"), where)
    frees = _validate_positions(raw.get("frees", []), "frees", where)
    returns = _validate_returns(raw.get("returns"), where)
    effect = raw.get("effect", "narrow")
    if effect not in ("narrow", "conservative"):
        _fail(where, f"'effect' must be 'narrow' or 'conservative', not {effect!r}")
    if effect == "conservative" and (writes or raw.get("writes_only_arguments")):
        _fail(where, "an entry with 'effect: conservative' names no writes")
    if effect != "conservative":
        # A narrowing entry lists every argument the callee writes
        # through, because an argument it leaves out keeps the object
        # it points to across the call.
        written = {spec.position for spec in writes}
        for position, role in sorted(roles.items()):
            if role in _WRITTEN_ROLES and position not in written:
                _fail(where, f"position {position} has role {role!r} but 'writes' does not name it")
        if raw.get("callback_arguments"):
            _fail(where, "a callee that invokes a callback may write anything: mark it 'effect: conservative'")
        if raw.get("returns_twice"):
            _fail(where, "a function that returns twice is 'effect: conservative'")
        if raw.get("globals_written") and raw.get("writes_only_arguments"):
            # A non-PIE executable copy-relocates libc's globals into its
            # own data, so writing one is writing the program's memory.
            _fail(where, "a callee that writes library globals cannot promise 'writes_only_arguments'")
    overrides: dict[str, ApiEntry] = {}
    for raw_override in raw.get("overrides", []) or []:
        if not isinstance(raw_override, dict) or "family" not in raw_override:
            _fail(where, "an override is a mapping with a 'family'")
        family = raw_override["family"]
        if family not in families:
            _fail(where, f"override family {family!r} is not one of the entry's families")
        patched = {key: value for key, value in raw.items() if key in _OVERRIDE_FIELDS}
        patched.update({key: value for key, value in raw_override.items() if key != "family"})
        patched["name"] = name
        patched["families"] = list(families)
        patched["citation"] = citation
        overrides[family] = _validate_entry(patched, path, f"{label} override {family}")
    return ApiEntry(
        name=name,
        families=tuple(families),
        names=names,
        roles=roles,
        writes=writes,
        frees=frees,
        returns=returns,
        never_returns=bool(raw.get("never_returns", False)),
        returns_twice=bool(raw.get("returns_twice", False)),
        writes_only_arguments=bool(raw.get("writes_only_arguments", False)),
        format=_validate_format(raw.get("format"), where),
        callback_arguments=tuple(
            _validate_positions(raw.get("callback_arguments", []), "callback_arguments", where)
        ),
        globals_written=tuple(str(word) for word in raw.get("globals_written", [])),
        fortify=_validate_fortify(raw.get("fortify"), where),
        deallocation=_validate_deallocation(raw.get("deallocation"), where),
        argument_widths=_validate_argument_widths(raw.get("argument_widths"), where),
        parameters=_validate_parameters(raw.get("parameters"), where),
        effect=effect,
        citation=citation,
        library=str(raw.get("library", "")),
        allocation_hook=bool(raw.get("allocation_hook", False)),
        input_arguments=_validate_input(raw.get("input"), where)[0],
        input_variadic=_validate_input(raw.get("input"), where)[1],
        input_from=_validate_input_from(raw.get("input_from"), where),
        input_deref=tuple(_validate_positions(raw.get("input_deref", []), "input_deref", where)),
        terminates=tuple(_validate_positions(raw.get("terminates", []), "terminates", where)),
        overrides=overrides,
    )


def _validate_names(raw: Any, name: str, where: str) -> tuple[str, ...]:
    """The spellings the call sites use for this function.

    A list applies to every family; a mapping names the extra spellings
    per family, which is where the C++ mangling of one function differs
    by ABI.
    """
    if raw is None:
        return (name,)
    if isinstance(raw, list):
        spellings = [str(word) for word in raw]
    elif isinstance(raw, dict):
        # The mapping form names the extra spellings per family and
        # carries no spelling of its own: a canonical name that is also
        # called by that spelling lists it under a family.
        spellings = []
        for family, words in raw.items():
            if family not in FAMILIES:
                _fail(where, f"names: unknown family {family!r}")
            if not isinstance(words, list):
                _fail(where, f"names for {family}: a list of strings")
            spellings.extend(str(word) for word in words)
    else:
        _fail(where, "'names' is a list or a family mapping")
    if not spellings or any(not word for word in spellings):
        _fail(where, "'names' holds non-empty strings")
    return tuple(dict.fromkeys(spellings))


def _validate_roles(raw: Any, where: str) -> dict[int, str]:
    """The argument positions and their role words."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        _fail(where, "'roles' maps a position to a role word")
    roles: dict[int, str] = {}
    for position, role in raw.items():
        try:
            index = int(position)
        except (TypeError, ValueError):
            _fail(where, f"roles: position {position!r} is not a number")
        if index < 0:
            _fail(where, f"roles: position {index} is negative")
        if role not in ROLES:
            _fail(where, f"roles: unknown role {role!r} at position {index}")
        roles[index] = role
    return roles


def _validate_positions(raw: Any, field_name: str, where: str) -> list[int]:
    """A list of argument positions."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        _fail(where, f"'{field_name}' is a list of positions")
    positions: list[int] = []
    for position in raw:
        try:
            index = int(position)
        except (TypeError, ValueError):
            _fail(where, f"{field_name}: position {position!r} is not a number")
        if index < 0:
            _fail(where, f"{field_name}: position {index} is negative")
        positions.append(index)
    return positions


def _validate_input_from(raw: Any, where: str) -> int | None:
    """The one argument position whose input the input writes depend on."""
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        _fail(where, f"input_from: {raw!r} is not an argument position")
    return int(raw)


def _validate_input(raw: Any, where: str) -> tuple[tuple[int, ...], bool]:
    """The input positions: buffer arguments, or the word ``variadic``.

    ``variadic`` names a scanf family's output pointers, whose
    positions the format argument decides; the provider reads the
    entry's format spec for where they start.
    """
    if raw is None:
        return (), False
    if not isinstance(raw, list):
        _fail(where, "'input' is a list of argument positions or ['variadic']")
    positions: list[int] = []
    variadic = False
    for item in raw:
        if item == "variadic":
            variadic = True
            continue
        try:
            index = int(item)
        except (TypeError, ValueError):
            _fail(where, f"input: position {item!r} is not a number or 'variadic'")
        if index < 0:
            _fail(where, f"input: position {index} is negative")
        positions.append(index)
    return tuple(positions), variadic


def _validate_length(raw: Any, where: str, what: str) -> LengthSpec:
    """A length: another argument's value, a constant, or unknown."""
    if raw == "unknown":
        return LengthSpec()
    if not isinstance(raw, dict):
        _fail(where, f"{what} is {{argument: N}}, {{argument: N, plus: M}}, {{constant: N}} or 'unknown'")
    unknown_keys = sorted(set(raw) - {"argument", "plus", "constant"})
    if unknown_keys:
        _fail(where, f"{what}: unknown keys {unknown_keys}")
    argument = raw.get("argument")
    constant = raw.get("constant")
    plus = raw.get("plus", 0)
    try:
        plus = int(plus)
    except (TypeError, ValueError):
        _fail(where, f"{what}: plus {plus!r} is not a number")
    if plus < 0:
        _fail(where, f"{what}: plus {plus} is negative")
    if argument is not None:
        try:
            argument = int(argument)
        except (TypeError, ValueError):
            _fail(where, f"{what}: argument {argument!r} is not a number")
        if argument < 0:
            _fail(where, f"{what}: argument {argument} is negative")
        if constant is not None:
            _fail(where, f"{what}: names an argument and a constant")
        return LengthSpec(argument=argument, plus=plus)
    if constant is not None:
        try:
            constant = int(constant)
        except (TypeError, ValueError):
            _fail(where, f"{what}: constant {constant!r} is not a number")
        if constant < 0:
            _fail(where, f"{what}: constant {constant} is negative")
        return LengthSpec(constant=constant)
    _fail(where, f"{what} names an argument or a constant")


def _validate_writes(raw: Any, where: str) -> tuple[WriteSpec, ...]:
    """The positions the callee writes through, with their extents."""
    if raw is None:
        return ()
    if not isinstance(raw, dict):
        _fail(where, "'writes' maps a position to its write")
    writes: list[WriteSpec] = []
    for position, spec in raw.items():
        try:
            index = int(position)
        except (TypeError, ValueError):
            _fail(where, f"writes: position {position!r} is not a number")
        if index < 0:
            _fail(where, f"writes: position {index} is negative")
        if not isinstance(spec, dict) or "length" not in spec:
            _fail(where, f"writes: position {index} needs a 'length'")
        unknown_keys = sorted(set(spec) - {"length", "bound", "zeroed", "limit"})
        if unknown_keys:
            _fail(where, f"writes: position {index}: unknown keys {unknown_keys}")
        bound = spec.get("bound", "at-most")
        if bound not in ("at-most", "exact"):
            _fail(where, f"writes: position {index}: bound is 'at-most' or 'exact'")
        limit_raw = spec.get("limit")
        limit = None
        if limit_raw is not None:
            limit = _validate_length(limit_raw, where, f"writes: position {index} limit")
            if limit.is_unknown:
                _fail(where, f"writes: position {index}: limit must name an argument or a constant")
        writes.append(
            WriteSpec(
                position=index,
                length=_validate_length(spec["length"], where, f"writes: position {index} length"),
                bound=bound,
                limit=limit,
                zeroed=bool(spec.get("zeroed", False)),
            )
        )
    return tuple(writes)


def _validate_returns(raw: Any, where: str) -> ReturnFacts:
    """The return value the manual describes."""
    if raw is None:
        return ReturnFacts()
    if not isinstance(raw, dict) or "kind" not in raw:
        _fail(where, "'returns' is a mapping with a 'kind'")
    unknown_keys = sorted(
        set(raw)
        - {
            "kind",
            "family",
            "may_null",
            "may_alias",
            "moves",
            "size",
            "zeroed",
            "zero_size",
            "failure",
            "truncates",
            "input",
            "input_object",
            "object_count",
            "at_most",
            "int",
            "converts",
        }
    )
    if unknown_keys:
        _fail(where, f"returns: unknown keys {unknown_keys}")
    kind = raw["kind"]
    if kind not in RETURN_KINDS:
        _fail(where, f"returns: unknown kind {kind!r}")
    failure = str(raw.get("failure", ""))
    if failure not in ("", "null", "negative", "map_failed"):
        _fail(where, f"returns: unknown failure value {failure!r}")
    family = str(raw.get("family", ""))
    if kind == "allocation" and not family:
        _fail(where, "returns: an allocation names the family it pairs with")
    size = raw.get("size")
    return ReturnFacts(
        kind=kind,
        family=family,
        may_null=bool(raw.get("may_null", False)),
        may_alias=bool(raw.get("may_alias", False)),
        moves=bool(raw.get("moves", False)),
        size=_validate_length(size, where, "returns: size") if size is not None else None,
        zeroed=bool(raw.get("zeroed", False)),
        zero_size=str(raw.get("zero_size", "")),
        failure=failure,
        truncates=bool(raw.get("truncates", False)),
        input=bool(raw.get("input", False)),
        input_object=bool(raw.get("input_object", False)),
        object_count=bool(raw.get("object_count", False)),
        at_most=_validate_positions([raw["at_most"]], "returns: at_most", where)[0]
        if "at_most" in raw
        else None,
        int_result=bool(raw.get("int", False)),
        converts=_validate_positions([raw["converts"]], "returns: converts", where)[0]
        if "converts" in raw
        else None,
    )


def _validate_deallocation(raw: Any, where: str) -> DeallocationSpec | None:
    """The deallocation side of a family pair."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        _fail(where, "'deallocation' is a mapping")
    unknown_keys = sorted(set(raw) - {"family", "positions", "null_ok"})
    if unknown_keys:
        _fail(where, f"deallocation: unknown keys {unknown_keys}")
    family = raw.get("family")
    if not isinstance(family, str) or not family:
        _fail(where, "deallocation: 'family' names the family it pairs with")
    positions = _validate_positions(raw.get("positions", []), "deallocation positions", where)
    if not positions:
        _fail(where, "deallocation: 'positions' holds at least one argument position")
    return DeallocationSpec(
        family=family, positions=tuple(positions), null_ok=bool(raw.get("null_ok", False))
    )


def _validate_argument_widths(raw: Any, where: str) -> tuple[int, ...]:
    """The declared argument widths, one byte count per position.

    A list applies to every family; positions past its end are word
    sized. Only a width wider than the platform word needs declaring,
    because a word-sized argument sits where the word count puts it on
    every convention this table describes.
    """
    if raw is None:
        return ()
    if not isinstance(raw, list) or any(isinstance(word, bool) or not isinstance(word, int) or word <= 0 for word in raw):
        _fail(where, "'argument_widths' is a list of positive byte widths")
    return tuple(raw)


def _validate_parameters(raw: Any, where: str) -> int | None:
    """The explicit parameter count, or -1 for 'unknown'."""
    if raw is None:
        return None
    if raw == "unknown":
        return -1
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        _fail(where, "'parameters' is a count or 'unknown'")
    return raw


def _validate_fortify(raw: Any, where: str) -> FortifySpec | None:
    """The FORTIFY check: the plain function and the object-size position."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        _fail(where, "'fortify' is a mapping")
    unknown_keys = sorted(set(raw) - {"checks", "object_size_argument"})
    if unknown_keys:
        _fail(where, f"fortify: unknown keys {unknown_keys}")
    checks = raw.get("checks")
    if not isinstance(checks, str) or not checks:
        _fail(where, "fortify: 'checks' names the plain function")
    if raw.get("object_size_argument") is None:
        # The printf, syslog, fdelt and open wrappers check a flag, a
        # descriptor range or the open mode, not an object size.
        return FortifySpec(checks=checks, object_size_argument=None)
    try:
        position = int(raw.get("object_size_argument"))
    except (TypeError, ValueError):
        _fail(where, "fortify: 'object_size_argument' is a position")
    if position < 0:
        _fail(where, "fortify: 'object_size_argument' is negative")
    return FortifySpec(checks=checks, object_size_argument=position)


def _validate_format(raw: Any, where: str) -> FormatSpec | None:
    """The format argument of a format function."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        _fail(where, "'format' is a mapping")
    unknown_keys = sorted(set(raw) - {"argument", "variadic_from", "wide"})
    if unknown_keys:
        _fail(where, f"format: unknown keys {unknown_keys}")
    try:
        argument = int(raw.get("argument"))
    except (TypeError, ValueError):
        _fail(where, "format: 'argument' is a position")
    if argument < 0:
        _fail(where, "format: 'argument' is negative")
    variadic_from = raw.get("variadic_from")
    if variadic_from is not None:
        try:
            variadic_from = int(variadic_from)
        except (TypeError, ValueError):
            _fail(where, "format: 'variadic_from' is a position")
        if variadic_from < 0:
            _fail(where, "format: 'variadic_from' is negative")
    return FormatSpec(argument=argument, variadic_from=variadic_from, wide=bool(raw.get("wide", False)))


# -- the platform families of one binary ---------------------------------------


def _elf_needed_libraries(parsed_obj: Any) -> tuple[str, list[str]]:
    """The interpreter and the needed libraries an ELF names."""
    interpreter = ""
    needed: list[str] = []
    with contextlib.suppress(Exception):
        interpreter = parsed_obj.interpreter or ""
    with contextlib.suppress(Exception):
        needed = [str(library) for library in parsed_obj.libraries]
    return interpreter, needed


def _has_android_note(parsed_obj: Any) -> bool:
    """Whether an ELF carries the Android ident note every NDK link adds."""
    with contextlib.suppress(Exception):
        for note in parsed_obj.notes:
            if str(note.name) == "Android":
                return True
        return any(section.name == ".note.android.ident" for section in parsed_obj.sections)
    return False


def _objc_selector_entry(
    call: CallSite, selector_strings: Mapping[int, str]
) -> str | None:
    """The selector entry name of an Objective-C message send, if known.

    A selector stub carries its selector in the symbol name the linker
    gives it (``objc_msgSend$copy``). A call to plain ``objc_msgSend``
    carries the selector pointer in its second argument; the engine
    resolves a load from ``__objc_selrefs`` to the string the table
    holds, so the argument address maps back to the selector name. A
    selector the table does not know returns None and the call stays
    conservative.
    """
    raw = (call.import_name or call.name or "").strip()
    plain = raw.removeprefix("_")
    if plain.startswith("objc_msgSend$"):
        return plain
    if plain not in ("objc_msgSend", "objc_msgSendSuper2"):
        # objc_msgSend_stret's selector sits after its hidden structure
        # return argument, and no selector stub uses it, so the call
        # keeps the conservative effect.
        return None
    if len(call.argument_addresses) > 1:
        address = call.argument_addresses[1]
        if isinstance(address, int):
            selector = selector_strings.get(address)
            if selector:
                if plain == "objc_msgSendSuper2" and selector not in ("alloc", "copy"):
                    # objc_msgSendSuper2's first argument is the
                    # objc_super structure, not the receiver, so the
                    # receiver-taking selectors cannot be summarised.
                    return None
                return f"objc_msgSend${selector}"
    return None


def platform_families(parsed_obj: Any) -> tuple[str, ...]:
    """The platform families a binary's own tables name.

    ELF reads the interpreter and the needed libraries. glibc is an
    ``ld-linux`` interpreter or a need for ``libc.so.6``; musl is an
    ``ld-musl`` interpreter, or a shared object that needs plain
    ``libc.so`` and carries no Android ident note; bionic is the
    Android linker, or ``libc.so`` with that note. Any other C library
    (the BSDs' ``libc.so.7`` and the like) names no family, so its calls
    keep the conservative rule. The C++ runtimes come from the same list.
    Mach-O is darwin, with libc++ as its C++ runtime. PE reads the
    imported DLLs: ``ucrtbase.dll`` and the ``api-ms-win-crt-*`` sets
    are the UCRT, ``msvcrt.dll`` is msvcrt, and the mingw-w64 startup
    imports name a mingw build. An import that names no library, as an
    undefined symbol of an unlinked object does, can come from any of the
    Windows C and C++ runtimes. No entry gives two of them different
    contracts, and an entry one of them lacks names only the others.
    """
    import lief

    if isinstance(parsed_obj, lief.ELF.Binary):
        interpreter, needed = _elf_needed_libraries(parsed_obj)
        families: list[str] = []
        android = "/system/bin/linker" in interpreter or _has_android_note(parsed_obj)
        if "ld-musl" in interpreter:
            families.append("musl")
        elif android:
            if "libc.so" in needed or interpreter:
                families.append("bionic")
        elif "/ld-linux" in interpreter or "libc.so.6" in needed:
            families.append("glibc")
        elif not interpreter and "libc.so" in needed:
            families.append("musl")
        if any(name.startswith("libstdc++.so") for name in needed):
            families.append("libstdcxx")
        if any(name.startswith(("libc++.so", "libc++_shared.so")) for name in needed):
            families.append("libcxx")
        return tuple(families)
    if isinstance(parsed_obj, lief.MachO.Binary):
        # libc++ is the one C++ runtime Apple ships, and a binary can
        # import its names with no libc++ load command of its own (a
        # dylib whose C++ runtime arrives through another image), so
        # every Mach-O reads the libc++ entries.
        return ("darwin", "libcxx")
    if isinstance(parsed_obj, lief.PE.Binary):
        families = []
        dlls: set[str] = set()
        names: set[str] = set()
        with contextlib.suppress(Exception):
            for imported in parsed_obj.imports:
                dlls.add(str(imported.name).lower())
                with contextlib.suppress(Exception):
                    for entry in imported.entries:
                        names.add(str(entry.name))
        if any(dll == "ucrtbase.dll" or dll.startswith("api-ms-win-crt-") for dll in dlls):
            families.append("ucrt")
        if "msvcrt.dll" in dlls:
            families.append("msvcrt")
        # The mingw-w64 startup imports these names from msvcrt.dll; an
        # MSVC-linked binary never does.
        if names & {"__getmainargs", "__set_app_type", "_amsg_exit"}:
            families.append("mingw")
        if any(dll.startswith("msvcp") for dll in dlls):
            families.append("msvccxx")
        if f"{UNATTRIBUTED_LIBRARY}.dll" in dlls:
            families = ["ucrt", "msvcrt", "mingw", "msvccxx", "libstdcxx", "libcxx"]
        return tuple(families)
    return ()


# -- the format gate ------------------------------------------------------------

_MAX_FORMAT_BYTES = 1024

# The conversion letters a format may use and still write nothing
# through its arguments. ``n`` is the one standard conversion that
# stores, and any letter outside this set may be a glibc
# register_printf_specifier conversion, whose handler is program code.
_SAFE_CONVERSIONS = frozenset(b"diouxXeEfFgGaAcspCSm")

# What may stand between the '%' and the conversion letter: flags, the
# width and precision with their '*' and positional '$' forms, and the
# length modifiers of C, POSIX, glibc (I, Z, w), Microsoft (I32, I64)
# and C23 (wN, wfN).
_SPEC_BYTES = frozenset(b"-+ #0'123456789.*$hlLqjztIZw")


def format_writes_memory(raw: bytes) -> bool:
    """Whether a format string may write memory or run program code.

    Each conversion is read from the '%' past every flag, width,
    precision and length byte to its letter. The format is safe only
    when every letter is a standard conversion that stores nothing; a
    ``%n`` in any spelling (``%hhn``, ``%1$*2$n``, ``%I64n``), an
    unknown letter, or a '%' with no letter after it all count as
    writing.
    """
    index = 0
    size = len(raw)
    while index < size:
        if raw[index] != 0x25:  # '%'
            index += 1
            continue
        index += 1
        if index < size and raw[index] == 0x25:  # '%%' is the literal sign
            index += 1
            continue
        while index < size and raw[index] in _SPEC_BYTES:
            # C23's wfN length modifier puts an 'f' after the 'w', which
            # is a length byte there and not the conversion.
            if raw[index] == 0x77 and index + 1 < size and raw[index + 1] == 0x66:  # 'wf'
                index += 1
            index += 1
        if index >= size or raw[index] not in _SAFE_CONVERSIONS:
            return True
        index += 1
    return False


class MemoryReader:
    """Bytes and their writability, read from the binary itself.

    A format string only proves a constant when it sits in memory
    nothing may write, so the reader also answers whether an address
    falls in a writable region. Addresses are virtual addresses, the
    form instruction operands carry.
    """

    def __init__(self, parsed_obj: Any, memory: Any | None = None) -> None:
        self.parsed_obj = parsed_obj
        # Answers whether a range holds a byte that only a linker knows. The
        # memory view of a linked binary does not have the question.
        self._holds_unknown = getattr(memory, "holds_unknown", None)
        self._readable_ranges: list[tuple[int, int, bool]] | None = None

    def __deepcopy__(self, memo: dict[int, Any]) -> MemoryReader:
        # The reader is read-only over the binary it was built from, so
        # copies of an analysis share it instead of copying the binary.
        return self

    def string_at(self, address: int, cap: int = _MAX_FORMAT_BYTES) -> bytes | None:
        """The NUL-terminated bytes at ``address`` in read-only memory, or None.

        An address in a writable region, or outside every region the
        binary maps, gives None, and so does a string with no NUL
        within ``cap`` bytes.
        """
        if address <= 0 or not self.is_read_only(address):
            return None
        with contextlib.suppress(Exception):
            raw = bytes(self.parsed_obj.get_content_from_virtual_address(address, cap))
            end = raw.find(b"\x00")
            if end >= 0:
                if self._holds_unknown is not None and self._holds_unknown(address, end + 1):
                    return None
                return raw[:end]
        return None

    def is_read_only(self, address: int) -> bool:
        """Whether ``address`` sits in a mapped region the program may not write."""
        if self._readable_ranges is None:
            self._readable_ranges = self._read_ranges()
        found = False
        for low, high, writable in self._readable_ranges:
            if low <= address < high:
                if writable:
                    return False
                found = True
        return found

    def _read_ranges(self) -> list[tuple[int, int, bool]]:
        """Each mapped region as (start, end, writable), in virtual addresses."""
        ranges: list[tuple[int, int, bool]] = []
        parsed = self.parsed_obj
        try:
            import lief

            if isinstance(parsed, lief.ELF.Binary):
                for segment in parsed.segments:
                    if segment.type == lief.ELF.Segment.TYPE.LOAD and segment.virtual_size > 0:
                        writable = bool(int(segment.flags) & 0x2)  # PF_W
                        ranges.append((segment.virtual_address, segment.virtual_address + segment.virtual_size, writable))
            elif isinstance(parsed, lief.PE.Binary):
                base = parsed.optional_header.imagebase
                for section in parsed.sections:
                    writable = bool(int(section.characteristics) & 0x80000000)  # IMAGE_SCN_MEM_WRITE
                    size = max(section.virtual_size, section.size)
                    start = base + section.virtual_address
                    ranges.append((start, start + size, writable))
            elif isinstance(parsed, lief.MachO.Binary):
                for segment in parsed.segments:
                    if segment.virtual_size <= 0:
                        continue
                    # VM_PROT_WRITE in either the initial or the maximum
                    # protection: the program may make it writable.
                    writable = bool((int(segment.init_protection) | int(segment.max_protection)) & 0x2)
                    ranges.append((segment.virtual_address, segment.virtual_address + segment.virtual_size, writable))
        except Exception:
            # Without the ranges no address is known read-only, so no
            # format string passes the gate: the call stays conservative.
            return []
        return ranges


# -- the provider ----------------------------------------------------------------

# Import libraries that are the UCRT under another name: the API sets
# forward to ucrtbase.dll.
_UCRT_FORWARDERS = ("api-ms-win-crt-",)


def _library_matches(pinned: str, library: str) -> bool:
    pinned = pinned.lower()
    library = library.lower()
    if pinned == library:
        return True
    return pinned == "ucrtbase.dll" and library.startswith(_UCRT_FORWARDERS)


def _imported_and_defined_names(parsed_obj: Any) -> tuple[set[str], set[str]]:
    """The symbol names a binary imports, and the function names it defines and exports."""
    imported: set[str] = set()
    defined: set[str] = set()
    try:
        import lief

        if isinstance(parsed_obj, lief.ELF.Binary):
            for symbol in parsed_obj.dynamic_symbols:
                if not symbol.name:
                    continue
                if symbol.shndx == 0:
                    imported.add(symbol.name)
                elif symbol.type == lief.ELF.Symbol.TYPE.FUNC and symbol.binding != lief.ELF.Symbol.BINDING.LOCAL:
                    defined.add(symbol.name)
        elif isinstance(parsed_obj, lief.MachO.Binary):
            for symbol in parsed_obj.imported_symbols:
                imported.add(symbol.name.removeprefix("_"))
            for symbol in parsed_obj.exported_symbols:
                defined.add(symbol.name.removeprefix("_"))
        elif isinstance(parsed_obj, lief.PE.Binary):
            for library in parsed_obj.imports:
                for entry in library.entries:
                    if entry.name:
                        imported.add(str(entry.name))
            if parsed_obj.has_exports:
                for entry in parsed_obj.get_export().entries:
                    if entry.name:
                        defined.add(str(entry.name))
    except Exception:
        # A binary whose tables cannot be read is treated as hooked:
        # the provider then makes no writes-only promise.
        return set(), {"\0unreadable"}
    return imported, defined


def prototype_count(entry: ApiEntry) -> tuple[int | None, bool]:
    """The parameter count one entry gives, and whether arguments may follow."""
    variadic = [position for position, role in entry.roles.items() if role == "variadic"]
    if entry.format is not None and entry.format.variadic_from is not None:
        variadic.append(entry.format.variadic_from)
    if entry.input_variadic and not variadic:
        return None, True
    if variadic:
        return min(variadic), True
    if entry.parameters is not None:
        return (None, True) if entry.parameters < 0 else (entry.parameters, False)
    named = _widest_named_position(entry) + 1
    return (named, False) if named else (None, True)


def _widest_named_position(entry: ApiEntry) -> int:
    """The highest argument position the entry names, or -1.

    The positions its roles, writes, frees, callbacks, format,
    fortify check and return size name together bound where the
    prototype's own parameters end, which is all a caller's layout
    needs past the widths the entry declares.
    """
    positions: list[int] = [
        *entry.roles,
        *[spec.position for spec in entry.writes],
        *entry.frees,
        *entry.callback_arguments,
        *entry.input_arguments,
        *entry.input_deref,
        *entry.terminates,
    ]
    if entry.input_from is not None:
        positions.append(entry.input_from)
    if entry.format is not None:
        positions.append(entry.format.argument)
        if entry.format.variadic_from is not None:
            positions.append(entry.format.variadic_from)
    if entry.fortify is not None and entry.fortify.object_size_argument is not None:
        positions.append(entry.fortify.object_size_argument)
    if entry.returns.size is not None and entry.returns.size.argument is not None:
        positions.append(entry.returns.size.argument)
    for spec in entry.writes:
        if spec.length.argument is not None:
            positions.append(spec.length.argument)
        if spec.limit is not None and spec.limit.argument is not None:
            positions.append(spec.limit.argument)
    return max(positions, default=-1)


def _format_pass(entry: ApiEntry) -> FormatPass:
    """The format fact one entry carries, with its va_list position."""
    va_list = next((index for index, role in sorted(entry.roles.items()) if role == "va_list"), None)
    return FormatPass(
        argument=entry.format.argument,
        variadic_from=entry.format.variadic_from,
        va_list_argument=va_list,
    )


def format_argument_is_constant(argument: int, call: CallSite, reader: MemoryReader) -> bool:
    """Whether one call's format argument is a constant string that writes nothing.

    The caller's state must prove the format register points into a
    data object at a constant offset; the string there must sit in
    read-only memory, be a narrow string, and use only conversions
    that store nothing. The gate reads the argument by position, which
    is how an entry's format spec and a function summary's format fact
    both reach it.
    """
    if not 0 <= argument < len(call.argument_addresses):
        return False
    address = call.argument_addresses[argument]
    if address is None:
        return False
    raw = reader.string_at(address)
    if raw is None:
        return False
    return not format_writes_memory(raw)


class ApiSummaryProvider:
    """The provider the engine runs with by default.

    It answers from the table, the import name and library of the call,
    and the platform families of the binary the call sits in. A call
    the import tables do not name, and an entry marked conservative,
    get None, which is the conservative rule whole.

    A call the binary's own tables bind to a function the binary defines
    (an exported local function reached through its PLT stub, whose slot
    relocation names a defined symbol) names that function, not the
    library's, so its entry never answers: the program's own code may do
    anything the library's contract does not hold for.

    ``hooked`` says the binary runs its own code inside the library's
    allocations: it imports an allocation hook the table marks
    (``set_new_handler``, ``__malloc_hook``) or defines a function the
    table names as an allocator or deallocator, which the library's own
    calls then reach. Such a binary gets no writes-only promise.
    """

    def __init__(
        self,
        table: ApiTable,
        families: tuple[str, ...],
        reader: MemoryReader,
        hooked: bool = False,
        defined_names: frozenset[str] = frozenset(),
        selector_strings: Mapping[int, str] | None = None,
    ) -> None:
        self._table = table
        self._families = families
        self._reader = reader
        self._hooked = hooked
        self._defined_names = defined_names
        self._selector_strings = dict(selector_strings or {})

    @property
    def reader(self) -> MemoryReader:
        """The read-only view of the binary's memory the format gate reads through."""
        return self._reader

    def __deepcopy__(self, memo: dict[int, Any]) -> ApiSummaryProvider:
        # Fixed after construction: copies of an analysis share it, the
        # way they share the reader it holds.
        return self

    @classmethod
    def for_binary(
        cls, parsed_obj: Any, table: ApiTable | None = None, memory: Any | None = None
    ) -> ApiSummaryProvider:
        """The provider for one binary, built from its own tables."""
        table = table if table is not None else load()
        imported, defined = _imported_and_defined_names(parsed_obj)
        selector_strings: dict[int, str] = {}
        with contextlib.suppress(Exception):
            from blint.lib.memsafe.objc import selector_tables

            selector_strings = selector_tables(parsed_obj)[1]
        families = platform_families(parsed_obj)
        with contextlib.suppress(Exception):
            import lief

            if isinstance(parsed_obj, lief.PE.Binary):
                # The Windows system DLLs (kernel32, ntdll, ole32, ws2_32)
                # are there for every PE, including one that links its C
                # runtime statically (MSVC /MT) or links none, so their
                # entries apply whatever the C runtime imports say.
                families = (*families, "win32")
        return cls(
            table,
            families,
            MemoryReader(parsed_obj, memory),
            hooked=bool(imported & table.hook_names) or bool(defined & table.heap_names) or "\0unreadable" in defined,
            defined_names=frozenset(defined),
            selector_strings=selector_strings,
        )

    @property
    def families(self) -> tuple[str, ...]:
        return self._families

    @property
    def hooked(self) -> bool:
        return self._hooked

    def selector_entry(self, call: CallSite) -> ApiEntry | None:
        """The table entry of an Objective-C message send, if its selector has one."""
        selector_name = _objc_selector_entry(call, self._selector_strings)
        if selector_name is None:
            return None
        return self._table.lookup(selector_name, self._families, "")

    def summary_for(self, call: CallSite, *, format_proved: bool = False) -> CallSummary | None:
        """The summary for one call, or None for the conservative rule.

        ``format_proved`` skips the constant-format gate for a narrow
        format. A function summary asks for that reading when the format
        it passes on is its own parameter: the gate then runs at each
        caller of the function instead, on the string the caller passes.
        """
        selector_name = _objc_selector_entry(call, self._selector_strings)
        if selector_name is not None:
            # A selector stub or a resolved selector: the entry is the
            # selector's contract, not an import of the same spelling.
            entry = self._table.lookup(selector_name, self._families, "")
            if entry is None:
                return None
            lookup_name = selector_name
        else:
            if not call.import_name:
                return None
            if call.import_name in self._defined_names:
                # The stub names a function the binary defines: the program's
                # own code sits behind the library's name, and no entry's
                # promise holds for it.
                return None
            lookup_name = call.import_name
            entry = self._table.lookup(lookup_name, self._families, call.import_library)
        _ = lookup_name
        if entry is None:
            return None
        if entry.returns_twice:
            # The second return comes from a longjmp made later, with
            # whatever the frame held then.
            return CallSummary(returns_twice=True)
        input_writes = frozenset(entry.input_arguments)
        input_variadic_from = None
        if entry.input_variadic:
            if entry.format is not None and entry.format.variadic_from is not None:
                input_variadic_from = entry.format.variadic_from
            else:
                input_variadic_from = next(
                    (index for index, role in sorted(entry.roles.items()) if role == "variadic"),
                    None,
                )
        if entry.effect == "conservative" or (
            entry.format is not None
            and not (format_proved and not entry.format.wide)
            and not self._format_is_constant(entry, call)
        ):
            if entry.never_returns:
                return CallSummary(never_returns=True)
            if entry.format is not None and not entry.format.wide:
                # The gate kept the memory effect conservative, but the
                # fact that this argument is the format stands, and the
                # detectors read it at the caller.
                return CallSummary(
                    format=_format_pass(entry),
                    writes_anywhere=True,
                    input_writes=input_writes,
                    input_variadic_from=input_variadic_from,
                    input_requires=entry.input_from,
                    input_deref=frozenset(entry.input_deref),
                    terminates=frozenset(entry.terminates),
                )
            if (
                input_writes
                or input_variadic_from is not None
                or entry.input_deref
                or entry.returns.input
                or entry.returns.input_object
            ):
                # The memory effect stays conservative, but the bytes
                # the call fills are still known input bytes.
                return CallSummary(
                    writes_anywhere=True,
                    returns=ReturnSpec(
                        from_input=entry.returns.input,
                        points_to_input=entry.returns.input_object,
                    ),
                    input_writes=input_writes,
                    input_variadic_from=input_variadic_from,
                    input_requires=entry.input_from,
                    input_deref=frozenset(entry.input_deref),
                    terminates=frozenset(entry.terminates),
                )
            return None
        writes: dict[int, WriteLength] = {}
        for spec in entry.writes:
            length = spec.length
            from_input = spec.position in entry.input_arguments
            if length.constant is not None:
                writes[spec.position] = WriteLength.of_constant(
                    length.constant, bound=spec.bound, from_input=from_input
                )
            elif length.argument is not None:
                writes[spec.position] = WriteLength.of_argument(
                    length.argument, plus=length.plus, bound=spec.bound, from_input=from_input
                )
            else:
                writes[spec.position] = WriteLength.unknown(bound=spec.bound, from_input=from_input)
        returns = ReturnSpec()
        if entry.returns.kind == "allocation" and not entry.returns.may_alias:
            returns = ReturnSpec.allocation(family=entry.returns.family, may_null=entry.returns.may_null)
        elif entry.returns.kind == "destination":
            position = next(
                (index for index, role in sorted(entry.roles.items()) if role == "destination"),
                0,
            )
            returns = ReturnSpec.argument(position)
        if entry.returns.input:
            returns = replace(returns, from_input=True)
        if entry.returns.input_object:
            returns = replace(returns, points_to_input=True)
        if entry.returns.object_count:
            returns = replace(returns, object_count=True)
        if entry.returns.at_most is not None:
            returns = replace(
                returns,
                at_most=entry.returns.at_most,
                may_be_negative=entry.returns.failure == "negative",
                int_result=entry.returns.int_result,
            )
        if entry.returns.converts is not None:
            returns = replace(returns, converts=entry.returns.converts)
        return CallSummary(
            writes=writes,
            frees=frozenset(entry.frees),
            returns=returns,
            never_returns=entry.never_returns,
            writes_only_arguments=entry.writes_only_arguments and not self._hooked,
            format=_format_pass(entry) if entry.format is not None and not entry.format.wide else None,
            input_writes=input_writes,
            input_variadic_from=input_variadic_from,
            input_requires=entry.input_from,
            input_deref=frozenset(entry.input_deref),
            terminates=frozenset(entry.terminates),
        )

    def entry_for(self, call: CallSite) -> ApiEntry | None:
        """The table entry one call resolves to, None where no entry's promise holds."""
        if not call.import_name or call.import_name in self._defined_names:
            return None
        return self._table.lookup(call.import_name, self._families, call.import_library)

    def argument_widths(self, import_name: str, library: str = "") -> tuple[int, ...] | None:
        """The argument widths of one import, where the table knows it.

        A name the binary itself defines answers None, the way the
        summaries do: the program's own code sits behind the library's
        name. A name the table describes without declared widths is
        all word, which is what its prototype gives the conventions
        the 32-bit targets run; the tuple holds a width per named
        position, and every position past it is word sized. A name the
        table says nothing about answers None, and the caller's layout
        keeps what it cannot prove conservative.
        """
        if import_name in self._defined_names:
            return None
        entry = self._table.lookup(import_name, self._families, library)
        if entry is None:
            return None
        if entry.argument_widths:
            return entry.argument_widths
        named = entry.parameters
        if named is None or named < 0:
            named = _widest_named_position(entry) + 1
        return tuple(4 for _position in range(named))

    def argument_count(self, import_name: str, library: str = "") -> tuple[int | None, bool]:
        """The parameters of one import's prototype, and whether it is variadic.

        ``(None, True)`` where the count is not known: a name the binary
        itself defines, one the table does not list, or an entry that
        names no position or marks its count as unknown.
        """
        if import_name in self._defined_names:
            return None, True
        entry = self._table.lookup(import_name, self._families, library)
        return prototype_count(entry) if entry is not None else (None, True)

    def _format_is_constant(self, entry: ApiEntry, call: CallSite) -> bool:
        """Whether this call's format argument is a constant string that writes nothing.

        A wide format is never read: its bytes hold NULs a narrow
        reading would stop at.
        """
        spec = entry.format
        if spec is None or spec.wide:
            return False
        return format_argument_is_constant(spec.argument, call, self._reader)


__all__ = [
    "FAMILIES",
    "RETURN_KINDS",
    "ROLES",
    "ZERO_SIZE_FREES",
    "ZERO_SIZE_NEW",
    "ApiEntry",
    "ApiSummaryProvider",
    "ApiTable",
    "ApiTableError",
    "DeallocationSpec",
    "FormatSpec",
    "FortifySpec",
    "LengthSpec",
    "MemoryReader",
    "ReturnFacts",
    "WriteSpec",
    "default_table_path",
    "format_writes_memory",
    "load",
    "platform_families",
    "prototype_count",
    "table",
]
