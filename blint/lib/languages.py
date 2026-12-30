"""Language attribution, cross-language calls and allocator identification.

The memory-safe languages (Rust, Go, Swift) carry their own bounds and
overflow checks, so their machine code must not be read with the same
assumptions as C. Everything here starts from evidence in the binary:
the ``DW_AT_language`` of the compile unit a function was built from,
symbol mangling, Go's ``.gopclntab``, which names every Go function and
its source file even in a stripped binary, and runtime markers such as
Rust's ``__rust_alloc`` or Swift's ``__swift5_*`` sections. A function
with none of that evidence stays ``unknown`` rather than being called C.

Two consumers read this module. ``parse`` records the per-binary
breakdown (``languages``), the calls that cross from the memory-safe
languages into C or C++ (``cross_language_calls``), the Rust checks and
Go sanitizer settings (``language_checks``) and the bundled allocators
(``bundled_allocators``) as metadata fields. The memory-safety runner
reads the per-function attribution to gate its findings, because a
finding inside memory-safe code means something different from one in C.
"""

from __future__ import annotations

import bisect
import contextlib
import re
import struct
from dataclasses import dataclass, field

LOG_NAME = "blint.languages"

C = "C"
CPP = "C++"
RUST = "Rust"
GO = "Go"
SWIFT = "Swift"
ZIG = "Zig"
D = "D"
NIM = "Nim"
DOTNET = ".NET"
OBJECTIVE_C = "Objective-C"
OBJECTIVE_CPP = "Objective-C++"
MOJO = "Mojo"
UNKNOWN = "unknown"

# The languages whose own checks change what a finding means. C, C++ and
# everything else is analysed as C was before this module existed.
SAFE_LANGUAGES = frozenset({RUST, GO, SWIFT})
# The callee languages a call from memory-safe code crosses into: the ones
# without bounds or lifetime checks of their own. Zig is here because the
# libc a zig-linked binary carries (``memcpy``, ``memmove``) is Zig code,
# whose release builds keep no checks.
CROSSING_LANGUAGES = frozenset({C, CPP, OBJECTIVE_C, OBJECTIVE_CPP, ZIG})

# Symbol mangling evidence. Names are read in their source-level spelling:
# Mach-O and 32-bit x86 PE prefix every C-level name with one underscore,
# which is removed first (``__ZN...`` is ``_ZN...``, ``_RAND_bytes`` is
# ``RAND_bytes``). Rust legacy symbols are Itanium nested names whose last
# element is the crate hash (``17h`` and 16 hex digits) with nothing after
# the closing ``E``; a C++ function always carries its parameter types
# there, so the exact parse separates the two. Rust v0 is ``_R`` followed by
# a path the v0 grammar accepts. Swift is ``$s``/``$S``/``$e``, ``_T0`` or
# an Objective-C visible ``_Tt`` class name, D is ``_D`` with a qualified
# name the D grammar accepts, Nim 2 emits ``<name>__<module>_u<n>``
# (compiler/mangleutils.nim, ``mangleProcNameExt``), MSVC C++ starts with
# ``?``, and an Itanium encoding starts with ``_Z`` and a nested, local,
# substitution, special, operator or length-prefixed name.
RUST_V0_RE = re.compile(r"^_R[0-9]*[CMXYNIB]")
RUST_LEGACY_HASH_RE = re.compile(r"h[0-9a-f]{16}")
SWIFT_RE = re.compile(r"^(\$[sSe][0-9A-Za-z_]|_T0|_Tt[A-Z]{0,2}\d)")
D_RE = re.compile(r"^_D\d")
NIM_RE = re.compile(r"^[A-Za-z]\w*?__[A-Za-z0-9]\w*_u\d+$")
MSVC_CPP_RE = re.compile(r"^\?")
# The two-letter operator codes of the Itanium grammar (operator-name),
# plus ``cv`` conversions, ``li`` literal operators and ``v<digit>``
# vendor operators.
_ITANIUM_OPERATORS = frozenset(
    ["nw", "na", "dl", "da", "aw", "ps", "ng", "ad", "de", "co", "pl", "mi", "ml", "dv", "rm", "an", "or", "eo", "aS", "pL", "mI", "mL", "dV", "rM", "aN", "oR", "eO", "ls", "rs", "lS", "rS", "ss", "eq", "ne", "lt", "gt", "le", "ge", "nt", "aa", "oo", "pp", "mm", "cm", "pm", "pt", "cl", "ix", "qu", "cv", "li"]
)
ITANIUM_CPP_RE = re.compile(r"^_Z(?:[NLSTGZ0-9]|v[0-9]|[a-z][a-zA-Z])")
ZIG_NAME_RE = re.compile(r"^std\.")

# Runtime markers: a defined or imported symbol with these names says the
# binary contains that language's runtime, and a function carrying the name
# is a function of that language. Rust's runtime symbols are the
# ``__rust_*`` allocator and panic shims and a handful of lang items; a
# plain ``rust_`` prefix is an ordinary C identifier and is not evidence.
RUST_MARKER_PREFIXES = ("__rust_",)
RUST_MARKER_NAMES = frozenset(
    {"rust_eh_personality", "rust_begin_unwind", "rust_panic", "rust_oom"}
)
SWIFT_MARKER_PREFIXES = ("swift_", "_swift_")

GO_PCLNTAB_SECTIONS = (".gopclntab", "__gopclntab")
# The pcHeader magics (internal/abi/symtab.go) and the layout each names.
# go1.2 to go1.15 (0xfffffffb) and go1.16 to go1.17 (0xfffffffa) store
# pointer-sized entry addresses; go1.18 to go1.19 (0xfffffff0) and go1.20
# and later (0xfffffff1) store 32-bit entry offsets from the text start
# that both headers carry. The table is written in the target's byte
# order, and the magics are chosen so the other order never reads as a
# valid magic, which is how debug/gosym tells the two apart.
GO_PCLNTAB_MAGIC_12 = 0xFFFFFFFB
GO_PCLNTAB_MAGIC_116 = 0xFFFFFFFA
GO_PCLNTAB_MAGIC_OLD = 0xFFFFFFF0
GO_PCLNTAB_MAGIC_TEXT_START = 0xFFFFFFF1
_PCLNTAB_VERSIONS = {
    GO_PCLNTAB_MAGIC_12: "1.2",
    GO_PCLNTAB_MAGIC_116: "1.16",
    GO_PCLNTAB_MAGIC_OLD: "1.18",
    GO_PCLNTAB_MAGIC_TEXT_START: "1.20",
}
# The longest function name read, and the share of the table the name
# scans may read in total, so a crafted table with no terminators cannot
# make the reader scan the section once per entry.
_PCLNTAB_MAX_NAME = 16384
_PCLNTAB_SCAN_FACTOR = 2

# The Rust panic functions arithmetic overflow checks call. Division and
# remainder by zero are checked in every release build, so their panic
# functions are not overflow-check evidence.
RUST_OVERFLOW_PANICS = (
    "panic_const_add_overflow",
    "panic_const_sub_overflow",
    "panic_const_mul_overflow",
    "panic_const_neg_overflow",
    "panic_const_shift_overflow",
)
RUST_BOUNDS_PANICS = (
    "panic_bounds_check",
    "slice_index_len_fail",
    "slice_index_order_fail",
    "slice_start_index_len_fail",
    "slice_end_index_len_fail",
    "str_index_overflow_fail",
)

GO_CGO_NAMES = ("runtime.cgocall", "runtime.asmcgocall", "crosscall2", "crosscall2_trampoline")

# Go's build settings whose effect shows in code, and the runtime functions
# each links when the setting is on.
GO_SANITIZER_SETTINGS = ("race", "msan", "asan")
GO_SANITIZER_FUNCTIONS = {
    "race": "runtime.racefuncenter",
    "msan": "runtime.msanread",
    "asan": "runtime.asanread",
}

# The bundled allocators and the symbols each defines. A symbol counts
# when its name, without the format's underscore, a ``lib::`` prefix or an
# ELF version, is one of these names or starts with one of the prefixes
# (the C++ namespaces of the allocators written in C++, and the ``_rjem_``
# prefix tikv-jemallocator builds jemalloc with). A substring is not
# enough: ``semi_free`` is not mimalloc and ``etc_new_entry`` is not
# tcmalloc. A version or name string alone is weak evidence and is
# reported as such.
BUNDLED_ALLOCATOR_SYMBOLS = {
    "Scudo": ("scudo_malloc", "scudo_free", "scudo_calloc", "scudo_realloc", "scudo_allocate", "scudo_deallocate"),
    "hardened_malloc": ("hardened_malloc", "hardened_free", "hardened_realloc", "h_malloc_usable_size", "h_malloc_object_size"),
    "PartitionAlloc": ("partition_alloc", "partitionroot"),
    "mimalloc": ("mi_malloc", "mi_free", "mi_calloc", "mi_realloc", "mi_zalloc", "mi_heap_new", "mi_heap_malloc", "mi_version"),
    "jemalloc": ("je_malloc", "je_free", "je_calloc", "je_realloc", "je_mallocx", "je_sdallocx", "mallocx", "sdallocx", "rallocx", "xallocx", "nallocx"),
    "tcmalloc": ("tc_malloc", "tc_free", "tc_calloc", "tc_realloc", "tc_new", "tc_delete"),
}
BUNDLED_ALLOCATOR_PREFIXES = {
    "Scudo": ("_zn5scudo", "scudo::"),
    "PartitionAlloc": ("_zn15partition_alloc", "partition_alloc::", "_zn4base15partition_alloc", "base::partition_alloc::"),
    "jemalloc": ("_rjem_", "je_je_"),
    "tcmalloc": ("_zn8tcmalloc", "tcmalloc::"),
}
BUNDLED_ALLOCATOR_STRINGS = {
    "Scudo": ("scudo",),
    "hardened_malloc": ("hardened_malloc",),
    "PartitionAlloc": ("partitionalloc",),
    "mimalloc": ("mimalloc",),
    "jemalloc": ("jemalloc",),
    "tcmalloc": ("tcmalloc",),
}

# DWARF DW_AT_language codes (DWARF 5 section 7.12 and the dwarfstd.org
# language registry, as LLVM's Dwarf.def and pyelftools list them) and the
# language each names. The code decides; the name pyelftools gives is the
# fallback for a unit whose code was not read. C and C++ dialects (the
# OpenCL C++, HIP and SYCL single-source forms included) are C and C++;
# DW_LANG_Rust_old (0x9000) is the vendor code early rustc wrote. Anything
# not listed, assembly included, leaves the function's evidence to the
# next source.
DWARF_LANGUAGE_CODE_MAP = {
    0x0001: C,  # C89
    0x0002: C,
    0x0004: CPP,
    0x000C: C,  # C99
    0x0010: OBJECTIVE_C,
    0x0011: OBJECTIVE_CPP,
    0x0013: D,
    0x0016: GO,
    0x0019: CPP,  # C++03
    0x001A: CPP,  # C++11
    0x001C: RUST,
    0x001D: C,  # C11
    0x001E: SWIFT,
    0x0021: CPP,  # C++14
    0x0027: ZIG,
    0x002A: CPP,  # C++17
    0x002B: CPP,  # C++20
    0x002C: C,  # C17
    0x0030: CPP,  # HIP
    0x0032: DOTNET,  # C#
    0x0033: MOJO,
    0x0037: CPP,  # OpenCL C++
    0x0038: CPP,  # C++ for OpenCL
    0x0039: CPP,  # SYCL
    0x003A: CPP,  # C++23
    0x003E: C,  # C23
    0x0045: NIM,
    0x9000: RUST,  # Rust_old
}

DWARF_LANGUAGE_MAP = {
    "C": C,
    "C89": C,
    "C99": C,
    "C11": C,
    "C17": C,
    "C23": C,
    "C_plus_plus": CPP,
    "C_plus_plus_03": CPP,
    "C_plus_plus_11": CPP,
    "C_plus_plus_14": CPP,
    "C_plus_plus_17": CPP,
    "C_plus_plus_20": CPP,
    "C_plus_plus_23": CPP,
    "HIP": CPP,
    "SYCL": CPP,
    "OpenCL_CPP": CPP,
    "CPP_for_OpenCL": CPP,
    "Rust": RUST,
    "Rust_old": RUST,
    "Go": GO,
    "Swift": SWIFT,
    "Zig": ZIG,
    "D": D,
    "Nim": NIM,
    "Mojo": MOJO,
    "C_sharp": DOTNET,
    "ObjC": OBJECTIVE_C,
    "ObjC_plus_plus": OBJECTIVE_CPP,
}

_EVIDENCE_DWARF = "dwarf"
_EVIDENCE_PCLNTAB = "pclntab"
_EVIDENCE_MANGLING = "mangling"
_EVIDENCE_MARKER = "runtime marker"
_EVIDENCE_PRODUCER = "producer"
_EVIDENCE_NONE = "none"
_EVIDENCE_RANK = {
    _EVIDENCE_DWARF: 0,
    _EVIDENCE_PCLNTAB: 1,
    _EVIDENCE_MANGLING: 2,
    _EVIDENCE_MARKER: 3,
    _EVIDENCE_PRODUCER: 4,
    _EVIDENCE_NONE: 5,
}

_FUNCTION_LISTS = (
    "functions",
    "discovered_functions",
    "ctor_functions",
    "dtor_functions",
    "exception_functions",
    "exports",
)
_SYMBOL_LISTS = ("symtab_symbols", "dynamic_symbols")


@dataclass(frozen=True)
class FunctionLanguage:
    """One function's language, the evidence that named it, and the size
    the metadata gave the function (0 when it does not know)."""

    address: int
    language: str
    evidence: str
    size: int = 0
    detail: str | None = None
    # The function's own name from the evidence that attributed it, when
    # the metadata's function buckets carry no name (Go PE debug info).
    name: str | None = None


@dataclass
class FunctionAttribution:
    """Every function of one binary with its language, and the binary's
    runtime markers.

    ``by_address`` holds one record per function start; where two symbol
    buckets disagree the stronger evidence wins, and a tie keeps the
    first. ``markers`` maps a marker kind to the names that produced it,
    so the breakdown can say what it saw even where it attributed
    nothing.
    """

    by_address: dict[int, FunctionLanguage] = field(default_factory=dict)
    markers: dict[str, list[str]] = field(default_factory=dict)
    # Whether the binary's format prefixes C-level names with an
    # underscore (Mach-O, i386 PE), so a callee name is read the same way
    # the function names were.
    leading_underscore: bool = False
    # Start addresses of the Go functions that use the stack-based ABI0
    # convention, read from the pclntab, which keeps no ``.abi0`` suffix
    # (see ``_go_abi0_entries``). Empty when the pclntab was not read here.
    go_abi0: set[int] = field(default_factory=set)

    def classify(self, name: str) -> tuple[str, str] | None:
        """``classify_symbol_language`` with this binary's name spelling."""
        return classify_symbol_language(name, self.leading_underscore)

    def language_of(self, address: int) -> str:
        """The language at ``address``, or ``unknown`` without a record."""
        record = self.by_address.get(address)
        return record.language if record is not None else UNKNOWN

    def language_record(self, address: int) -> FunctionLanguage | None:
        return self.by_address.get(address)


def _section_bytes(parsed_obj, name: str) -> bytes | None:
    """A section's content bytes, or None when the binary has no such section."""
    if parsed_obj is None:
        return None
    try:
        section = parsed_obj.get_section(name)
    except Exception:
        return None
    if section is None:
        return None
    try:
        content = section.content
        return bytes(content) if content is not None else None
    except Exception:
        return None


def read_go_pclntab(
    parsed_obj,
    anchors: set[int] | None = None,
    abi0: set[int] | None = None,
    target: tuple[str, str, int | None] | None = None,
) -> dict[int, str]:
    """Go function addresses and names from the pclntab.

    Every Go function the linker kept is named here, symbols or debug
    information aside. ELF and Mach-O give the pclntab its own section
    (``.gopclntab``/``__gopclntab``); an externally linked PE build places
    it inside ``.rdata``, so every content section is scanned for the
    header magic. ``anchors`` is the set of function start addresses the
    binary's own tables name, which fixes the entry base when the
    header's text start is missing and the moduledata's pointers were
    rewritten as link-time fixups (Mach-O). Returns an empty map when the
    binary has no pclntab or a layout this reader does not support, so
    callers attribute nothing from it rather than guessing. ``abi0``,
    when given, receives the addresses of the functions that use Go's
    stack-based ABI0 calling convention (see ``_go_abi0_entries``);
    ``target`` is the build's ``(GOOS, GOARCH, Go minor version)`` from
    ``go_build_target``, which selects the rows of ``GO_UNMARKED_ABI0``.
    """
    image_base = 0
    with contextlib.suppress(Exception):
        image_base = int(parsed_obj.optional_header.imagebase)
    for content, base_address, offset, at_section_start in _pclntab_candidates(parsed_obj):
        found_abi0: set[int] = set()
        try:
            functions = _parse_pclntab(
                content[offset:],
                parsed_obj,
                image_base + base_address + offset,
                anchors or set(),
                at_section_start,
                found_abi0,
                target,
            )
        except Exception:
            # A magic inside a section can sit in bytes that are not a
            # pclntab; the next candidate decides, not a parse error.
            functions = {}
        if functions:
            if abi0 is not None:
                abi0.update(found_abi0)
            return functions
    return {}


def _pclntab_header(data: bytes) -> tuple[str, str, int] | None:
    """``(byte order, version, pointer size)`` of a pcHeader, or None.

    The checks are the ones debug/gosym applies: two zero pad bytes, a pc
    quantum of 1, 2 or 4, a pointer size of 4 or 8, and a magic in either
    byte order.
    """
    if len(data) < 16 or data[4] or data[5] or data[6] not in (1, 2, 4) or data[7] not in (4, 8):
        return None
    for order in ("<", ">"):
        version = _PCLNTAB_VERSIONS.get(struct.unpack_from(order + "I", data, 0)[0])
        if version is not None:
            return order, version, data[7]
    return None


def _content_regions(parsed_obj) -> tuple[list[tuple[bytes, int]], bool]:
    """``([(content, virtual address)], from segments)`` of a binary.

    Sections when the binary has any; an ELF whose section headers were
    removed (``llvm-objcopy --strip-sections``, sstrip) keeps only its
    program headers, so its loadable segments stand in.
    """
    regions = []
    with contextlib.suppress(Exception):
        for section in parsed_obj.sections:
            with contextlib.suppress(Exception):
                content = bytes(section.content)
                if content:
                    regions.append((content, int(section.virtual_address)))
    if regions:
        return regions, False
    with contextlib.suppress(Exception):
        import lief

        if isinstance(parsed_obj, lief.ELF.Binary):
            for segment in parsed_obj.segments:
                with contextlib.suppress(Exception):
                    if segment.type != lief.ELF.Segment.TYPE.LOAD:
                        continue
                    content = bytes(segment.content)
                    if content:
                        regions.append((content, int(segment.virtual_address)))
    return regions, True


def _pclntab_candidates(parsed_obj):
    """Every place a pclntab may start, as ``(content, region base
    address, offset, at region start)``.

    A magic that starts a section is taken as found; a magic inside a
    section (the PE layout, little-endian go1.18 and later) or inside a
    loadable segment (an ELF without section headers, any version and
    byte order) has to survive the layout checks in the parser, which
    bound the functab inside the region and require a name for most
    entries, leaving a false hit little room to decode.
    """
    found = []
    if parsed_obj is None:
        return found
    regions, from_segments = _content_regions(parsed_obj)
    if from_segments:
        needles = tuple(
            struct.pack(order + "I", magic) for magic in _PCLNTAB_VERSIONS for order in ("<", ">")
        )
    else:
        needles = (
            struct.pack("<I", GO_PCLNTAB_MAGIC_TEXT_START),
            struct.pack("<I", GO_PCLNTAB_MAGIC_OLD),
        )
    for content, base_address in regions:
        if len(content) <= 72:
            continue
        if not from_segments and _pclntab_header(content) is not None:
            found.append((content, base_address, 0, True))
            continue
        if not base_address:
            continue
        for needle in needles:
            cursor = 0
            hits = 0
            while hits < 8:
                at = content.find(needle, cursor)
                if at < 0 or at + 72 > len(content):
                    break
                cursor = at + 1
                if _pclntab_header(content[at : at + 16]) is None:
                    continue
                hits += 1
                found.append((content, base_address, at, False))
    return found


def _parse_pclntab(
    data: bytes,
    parsed_obj=None,
    section_address: int = 0,
    anchors: set[int] | None = None,
    at_section_start: bool = True,
    abi0: set[int] | None = None,
    target: tuple[str, str, int | None] | None = None,
) -> dict[int, str]:
    """Function entry address to name, for every pclntab version.

    ``flags``, when given, receives each function's ``_func.flag`` byte
    (``abi.FuncFlag``) in the low byte and its ``funcID`` in the next, for
    the go1.18 and go1.20 layouts, the only ones whose positions this
    reader knows: ``funcID`` and ``flag`` are bytes 36 and 37 of the
    go1.18 ``_func`` (after ``cuOffset``) and bytes 40 and 41 of the go1.20
    one, which adds ``startLine`` before them.

    The field positions follow debug/gosym's ``parsePclnTab``. Every offset
    is checked against the table before it is read, the function table
    must fit inside the bytes, and the name scans together read at most
    twice the table, so a damaged or crafted table ends early rather than
    looping or reading past the end.
    """
    header = _pclntab_header(data)
    if header is None:
        return {}
    order, version, ptr_size = header
    word = order + ("Q" if ptr_size == 8 else "I")
    size = len(data)
    header_words = {"1.18": 8, "1.20": 8, "1.16": 7, "1.2": 1}[version]
    if 8 + header_words * ptr_size > size:
        return {}

    def header_word(index: int) -> int:
        return struct.unpack_from(word, data, 8 + index * ptr_size)[0]

    if version in ("1.18", "1.20"):
        nfunc = header_word(0)
        text_start = header_word(2)
        funcname_base = header_word(3)
        functab = header_word(7)
        funcdata = functab
        field_size = 4
        name_field = 4
    elif version == "1.16":
        nfunc = header_word(0)
        text_start = 0
        funcname_base = header_word(2)
        functab = header_word(6)
        funcdata = functab
        field_size = ptr_size
        name_field = ptr_size
    else:
        nfunc = header_word(0)
        text_start = 0
        funcname_base = 0
        functab = 8 + ptr_size
        funcdata = 0
        field_size = ptr_size
        name_field = ptr_size
    # The layout is checked before anything reads through the offsets: a
    # magic inside a section can sit in bytes that are not a pclntab, and
    # the functab must sit inside the section for any of this to mean.
    if (
        not nfunc
        or funcname_base >= size
        or funcdata >= size
        or functab + (2 * nfunc + 1) * field_size > size
    ):
        return {}
    entry_format = order + ("II" if field_size == 4 else "QQ")
    # Offset of the funcID byte in ``_func``; the flag byte follows it,
    # then one pad byte and the nfuncdata byte, then the pcdata and
    # funcdata offset arrays. The go1.18 struct is 40 bytes; go1.20 adds
    # startLine before funcID, making it 44.
    funcid_field = {"1.18": 36, "1.20": 40}.get(version)
    entries: list[tuple[int, str, int, int, bool, bool]] = []
    if version in ("1.18", "1.20") and text_start == 0:
        # The linker did not fill the text start (the go1.27 linker writes
        # 0 on every corpus build, symbols or not), so the base comes from
        # the moduledata, whose pointer fields name the pclntab layout and
        # whose text field holds runtime.text. Where that fails (a Mach-O
        # image stores the pointers as link-time fixups), the function
        # start addresses the binary names fix the base instead. Without
        # a base the entries stay offsets from the text start.
        text_start = _moduledata_text_base(
            parsed_obj, section_address, ptr_size, funcname_base, functab, order
        )
        if text_start == 0:
            text_start = _anchored_pclntab_base(data, functab, nfunc, anchors or set(), order)
    budget = _PCLNTAB_SCAN_FACTOR * size + _PCLNTAB_MAX_NAME
    names_at: dict[int, str | None] = {}
    out: dict[int, str] = {}
    for index in range(nfunc):
        entry, func_offset = struct.unpack_from(
            entry_format, data, functab + 2 * index * field_size
        )
        name_pos = funcdata + func_offset + name_field
        if name_pos + 4 > size:
            continue
        nameoff = struct.unpack_from(order + "i", data, name_pos)[0]
        start = funcname_base + nameoff
        if nameoff < 0 or start >= size:
            continue
        if start not in names_at:
            limit = min(size, start + _PCLNTAB_MAX_NAME)
            end = data.find(b"\x00", start, limit)
            budget -= (end if end >= 0 else limit) - start
            if budget < 0:
                break
            name = None
            if end > start:
                with contextlib.suppress(UnicodeDecodeError):
                    name = data[start:end].decode("utf-8")
            names_at[start] = name
        name = names_at[start]
        if name:
            out[text_start + entry] = name
            if abi0 is not None and funcid_field is not None:
                fields = _func_abi_fields(data, funcdata + func_offset, funcid_field, order)
                if fields is not None:
                    entries.append((text_start + entry, name, *fields))
    if not at_section_start and len(out) < max(1, nfunc // 2):
        # A magic found inside a section has to prove it is a pclntab: a
        # real one decodes a name for nearly every entry, and a stray
        # match in data decodes almost none.
        return {}
    if abi0 is not None:
        if version == "1.2" or _go_before_register_abi(target):
            # The register ABI arrived in go1.17 on amd64 and go1.18 on
            # arm64; every function of an older build, and of any build
            # with a go1.2 table (go1.15 and older), takes stack arguments.
            abi0.update(out)
        else:
            abi0.update(
                _go_abi0_entries(
                    entries,
                    _unmarked_abi0_names(target),
                    _old_assembler_abiinternal(target, version),
                )
            )
    return out


# abi.FuncFlagAsm: the function was written in assembly.
_GO_FUNC_FLAG_ASM = 0x4
# abi.FUNCDATA_ArgInfo, the funcdata slot the assembler fills for ABI0
# assembly functions only; abi.FUNCDATA_ArgLiveInfo, the liveness of
# register arguments, which only a register-convention function has; and
# the offset that marks an empty slot.
_GO_FUNCDATA_ARGINFO = 5
_GO_FUNCDATA_ARGLIVEINFO = 6
_GO_FUNCDATA_NIL = 0xFFFFFFFF


def _func_abi_fields(data: bytes, base: int, funcid_field: int, order: str):
    """``(funcID, flag, has ArgInfo, has ArgLiveInfo)`` of the ``_func`` at
    ``base``, or None when the record runs past the table."""
    header_end = funcid_field + 4
    if base < 0 or base + header_end > len(data):
        return None
    npcdata = struct.unpack_from(order + "I", data, base + 28)[0]
    funcid = data[base + funcid_field]
    flag = data[base + funcid_field + 1]
    nfuncdata = data[base + funcid_field + 3]

    def filled(index: int) -> bool:
        if nfuncdata <= index or npcdata >= len(data):
            return False
        slot = base + header_end + 4 * (npcdata + index)
        if slot + 4 > len(data):
            return False
        return struct.unpack_from(order + "I", data, slot)[0] != _GO_FUNCDATA_NIL

    return funcid, flag, filled(_GO_FUNCDATA_ARGINFO), filled(_GO_FUNCDATA_ARGLIVEINFO)


# Go functions that are ABI0 but carry no mark the pclntab keeps, as rows
# of (GOOS values, GOARCH values or None for all, first and last Go minor
# version, names). Generated from the release-branch.go1.18 to go1.27
# sources of src/runtime: the functions marked ``//go:cgo_unsafe_args``,
# which the compiler pins to ABI0 (sys_darwin.go, sys_darwin_arm64.go,
# sys_openbsd*.go, os_solaris.go, os3_solaris.go, syscall_solaris.go), named
# by their ``//go:linkname`` target where they have one; and
# ``TEXT time·now(SB)`` in time_windows_<arch>.s, assembly defined in
# package runtime for package time, which cmd/internal/obj/plist.go gives
# no ArgInfo because the name is outside the assembling package.
GO_UNMARKED_ABI0 = (
    (("darwin", "ios"), ("arm64",), 18, 27, ("runtime.g0_pthread_key_create", "runtime.g0_pthread_setspecific")),
    (
        ("darwin", "ios"),
        None,
        18,
        27,
        (
            "runtime.closefd", "runtime.exit", "runtime.fcntl", "runtime.kevent", "runtime.kqueue",
            "runtime.madvise", "runtime.mlock", "runtime.munmap", "runtime.nanotime1", "runtime.open",
            "runtime.pthread_attr_getstacksize", "runtime.pthread_attr_init",
            "runtime.pthread_attr_setdetachstate", "runtime.pthread_cond_init",
            "runtime.pthread_cond_signal", "runtime.pthread_cond_timedwait_relative_np",
            "runtime.pthread_cond_wait", "runtime.pthread_create", "runtime.pthread_kill",
            "runtime.pthread_mutex_init", "runtime.pthread_mutex_lock", "runtime.pthread_mutex_unlock",
            "runtime.pthread_self", "runtime.raise", "runtime.raiseproc", "runtime.read",
            "runtime.setitimer", "runtime.sigaction", "runtime.sigaltstack", "runtime.sigprocmask",
            "runtime.sysctl", "runtime.sysctlbyname", "runtime.usleep", "runtime.usleep_no_g",
            "runtime.walltime", "runtime.write1",
        ),
    ),
    (("darwin", "ios"), None, 20, 24, ("syscall.syscall9",)),
    (("darwin", "ios"), None, 24, 27, ("runtime.arc4random_buf",)),
    (("darwin", "ios"), None, 26, 26, ("runtime.libc_error_addr",)),
    (
        ("openbsd",),
        None,
        18,
        27,
        (
            "runtime.closefd", "runtime.exit", "runtime.fcntl", "runtime.getthrid", "runtime.kevent",
            "runtime.kqueue", "runtime.madvise", "runtime.munmap", "runtime.open",
            "runtime.pthread_attr_destroy", "runtime.pthread_attr_getstacksize",
            "runtime.pthread_attr_init", "runtime.pthread_attr_setdetachstate", "runtime.pthread_create",
            "runtime.raiseproc", "runtime.read", "runtime.setitimer", "runtime.sigaction",
            "runtime.sigaltstack", "runtime.sigprocmask", "runtime.sysctl", "runtime.thrkill",
            "runtime.thrsleep", "runtime.thrwakeup", "runtime.usleep", "runtime.usleep_no_g",
            "runtime.write1", "syscall.rawSyscall", "syscall.rawSyscall10X", "syscall.rawSyscall6",
            "syscall.rawSyscall6X", "syscall.syscall", "syscall.syscall10", "syscall.syscall10X",
            "syscall.syscall6", "syscall.syscall6X", "syscall.syscallX",
        ),
    ),
    (("openbsd",), None, 19, 27, ("runtime.issetugid",)),
    (
        ("solaris", "illumos"),
        None,
        18,
        27,
        (
            "runtime.doMmap", "runtime.syscall_execve", "runtime.syscall_fcntl", "runtime.syscall_ioctl",
            "runtime.syscall_rawsysvicall6", "runtime.syscall_setgroups", "runtime.syscall_setpgid",
            "runtime.syscall_syscall", "runtime.syscall_sysvicall6", "runtime.syscall_wait4",
            "runtime.syscall_write", "runtime.sysvicall2Err", "runtime.sysvicall3Err",
            "runtime.sysvicall4", "runtime.sysvicall5", "runtime.sysvicall6",
        ),
    ),
    (("solaris", "illumos"), None, 19, 27, ("runtime.syscall_setrlimit",)),
    (("windows",), ("386", "amd64", "arm64"), 18, 27, ("time.now",)),
    (("windows",), ("arm",), 18, 25, ("time.now",)),
)
# Assembly functions declared ``<ABIInternal>``, as rows of (GOOS values
# or None for all, GOARCH, first and last Go minor version, names), for
# go1.18 to go1.21. Up to go1.21, cmd/internal/obj/plist.go added the
# ArgInfo funcdata only to assembly written with an empty package prefix
# (``TEXT ·IndexByte``), so the runtime's own ``TEXT runtime·gogo``
# functions carry none even though they are ABI0, and an assembly function
# of those versions is ABI0 unless the source declares it ``<ABIInternal>``.
# Generated from the ``.s`` files of release-branch.go1.18 to go1.21 (the
# ``TEXT <pkg>·<name><ABIInternal>(SB)`` lines, with the file name and
# ``//go:build`` constraints deciding GOOS and GOARCH). The rows also carry
# the package-qualified file-static assembly (``TEXT
# runtime·sigprofNonGoWrapper<>(SB)``, a signal handler entered with the C
# convention), which is not ABI0 either.
_GO_ABIINTERNAL_COMMON = (
    "internal/bytealg.Compare", "runtime.cmpstring", "runtime.debugCallV2", "runtime.duffcopy",
    "runtime.duffzero", "runtime.mcall", "runtime.memclrNoHeapPointers", "runtime.memequal",
    "runtime.memequal_varlen", "runtime.memhash", "runtime.memhash32", "runtime.memhash64",
    "runtime.memmove", "runtime.panicIndex", "runtime.panicIndexU", "runtime.panicSlice3Acap",
    "runtime.panicSlice3AcapU", "runtime.panicSlice3Alen", "runtime.panicSlice3AlenU",
    "runtime.panicSlice3B", "runtime.panicSlice3BU", "runtime.panicSlice3C", "runtime.panicSlice3CU",
    "runtime.panicSliceAcap", "runtime.panicSliceAcapU", "runtime.panicSliceAlen",
    "runtime.panicSliceAlenU", "runtime.panicSliceB", "runtime.panicSliceBU",
    "runtime.panicSliceConvert", "runtime.raceread", "runtime.racewrite", "runtime.racewriterange",
    "runtime.strhash",
)
_GO_WRITE_BARRIERS_1_21 = tuple(f"runtime.gcWriteBarrier{n}" for n in range(1, 9)) + (
    "runtime.getfp",
    "runtime.mapinitnoop",
)
GO_ABIINTERNAL_ASSEMBLY = (
    (("android", "linux"), "amd64", 18, 21, ("time.now",)),
    (("android", "linux"), "amd64", 19, 21, ("runtime/internal/syscall.Syscall6",)),
    (None, "amd64", 18, 21, _GO_ABIINTERNAL_COMMON),
    (
        None,
        "amd64",
        18,
        20,
        tuple(f"runtime.gcWriteBarrier{r}" for r in ("", "BP", "BX", "CX", "DX", "R8", "R9", "SI")),
    ),
    (None, "amd64", 19, 21, ("runtime.racereadrange",)),
    (None, "amd64", 21, 21, (*_GO_WRITE_BARRIERS_1_21, "runtime.publicationBarrier")),
    (
        None,
        "arm64",
        18,
        21,
        (*_GO_ABIINTERNAL_COMMON, "runtime.racefuncenter", "runtime.racefuncexit", "runtime.racereadrange"),
    ),
    (None, "arm64", 18, 20, ("runtime.gcWriteBarrier",)),
    (None, "arm64", 21, 21, _GO_WRITE_BARRIERS_1_21),
    (("android", "darwin", "freebsd", "ios", "linux"), "amd64", 18, 21, ("runtime.sigprofNonGoWrapper",)),
    (("android", "linux"), "arm64", 19, 21, ("runtime.sigprofNonGoWrapper",)),
)
_GO_OLD_ASSEMBLER_LAST = 21


def _old_assembler_abiinternal(
    target: tuple[str, str, int | None] | None, layout: str
) -> frozenset[str] | None:
    """The ``<ABIInternal>`` assembly names of a go1.18 to go1.21 build, or
    None when the build is newer, or its version or architecture unknown.

    A go1.18 layout table (go1.18 and go1.19) is old enough by itself; a
    go1.20 layout table needs the build version to tell go1.20 and go1.21
    from later releases.
    """
    goos, goarch, minor = target or ("", "", None)
    if minor is None and layout == "1.18":
        minor = 19
    if minor is None or minor > _GO_OLD_ASSEMBLER_LAST or goarch not in ("amd64", "arm64"):
        return None
    names: set[str] = set()
    for systems, arch, first, last, row in GO_ABIINTERNAL_ASSEMBLY:
        if arch == goarch and first <= minor <= last and (systems is None or goos in systems):
            names.update(row)
    return frozenset(names)


# The newest Go minor version the table was generated from; a newer build
# is read with the rows that reach it.
_GO_UNMARKED_ABI0_LAST = 27
_GO_UNMARKED_ABI0_FIRST = 18


def _unmarked_abi0_names(target: tuple[str, str, int | None] | None) -> frozenset[str]:
    """The ``GO_UNMARKED_ABI0`` names that apply to one build.

    Without a known version only the rows that hold for every generated
    version apply; a version newer than the table is read as the newest.
    """
    if not target:
        return frozenset()
    goos, goarch, minor = target
    names: set[str] = set()
    for systems, arches, first, last, row in GO_UNMARKED_ABI0:
        if goos not in systems or (arches is not None and goarch not in arches):
            continue
        if minor is None:
            if first > _GO_UNMARKED_ABI0_FIRST or last < _GO_UNMARKED_ABI0_LAST:
                continue
        else:
            known = min(minor, _GO_UNMARKED_ABI0_LAST)
            if not first <= known <= last:
                continue
        names.update(row)
    return frozenset(names)


def _go_before_register_abi(target: tuple[str, str, int | None] | None) -> bool:
    """Whether a build predates Go's register ABI on its architecture."""
    if not target or target[2] is None:
        return False
    _goos, goarch, minor = target
    return (goarch == "amd64" and minor < 17) or (goarch == "arm64" and minor < 18)


_GOARCH_OF_MACHINE = {
    "X86_64": "amd64",
    "AMD64": "amd64",
    "AARCH64": "arm64",
    "ARM64": "arm64",
    "I386": "386",
    "ARM": "arm",
}
_GOOS_OF_TRIPLE = frozenset({"linux", "windows", "freebsd", "netbsd", "openbsd", "solaris"})


def go_build_target(metadata: dict) -> tuple[str, str, int | None] | None:
    """``(GOOS, GOARCH, Go minor version)`` from the build information.

    GOOS and GOARCH come from the build settings; a build that records
    none falls back to the format (Mach-O is darwin, PE is windows). The
    version is None when the build information names none.
    """
    formulation = metadata.get("go_formulation") or {}
    build_info = metadata.get("build_info") or {}
    goos = str(formulation.get("GOOS") or "")
    if not goos:
        goos = {"MachO": "darwin", "PE": "windows"}.get(str(metadata.get("binary_type") or ""), "")
    goarch = str(formulation.get("GOARCH") or "")
    if not goarch:
        # A build whose build information cannot be read (an external
        # linker that dropped it) still names its machine.
        machine = str(metadata.get("machine_type") or "").upper()
        goarch = _GOARCH_OF_MACHINE.get(machine.rsplit(".", 1)[-1], "")
    if not goos:
        triple = str(metadata.get("llvm_target_tuple") or "").split("-")
        goos = next((part for part in triple[2:3] if part in _GOOS_OF_TRIPLE), "")
    version = str(formulation.get("go_version") or build_info.get("go_version") or "")
    match = re.match(r"go1\.(\d+)", version)
    minor = int(match.group(1)) if match else None
    if not goos and not goarch and minor is None:
        return None
    return goos, goarch, minor


def _go_abi0_entries(
    entries,
    unmarked: frozenset[str] = frozenset(),
    old_abiinternal: frozenset[str] | None = None,
) -> set[int]:
    """Addresses of the pclntab functions that use the ABI0 convention.

    Go names a function's ABI0 symbol ``<name>.abi0``, but the pclntab
    keeps only ``<name>``, so a stripped or PE build loses the suffix and
    the convention has to come from the ``_func`` record:

    * An assembly function (``FuncFlagAsm``) is ABI0 when its ArgInfo
      funcdata slot is filled. cmd/internal/obj/plist.go adds the
      ``args_stackmap`` and ArgInfo funcdata to assembly functions whose
      ABI is ABI0 and to no other, so an assembly function declared
      ``<ABIInternal>`` (``runtime.memmove``, ``internal/bytealg.Compare``)
      has none and keeps the register convention.
    * When a name appears twice and neither copy is assembly, one copy is
      a Go function and the other the wrapper the compiler made between
      the two conventions, in either direction. A copy with ArgLiveInfo
      funcdata takes register arguments, so it is not the ABI0 one; when
      that leaves one copy, it is taken. When it leaves both (a function
      without arguments), the copy with the wrapper funcID among them is
      the ABI0 wrapper; when both or neither carry one, nothing is
      claimed.

    * cmd/cgo writes every ``_Cfunc_<name>`` call shim and the
      ``_cgo_cmalloc`` helper with ``//go:cgo_unsafe_args``, which pins a
      Go function to ABI0 (cmd/cgo/out.go). The builtins it emits as plain
      Go (``_Cfunc_CString``, ``_Cfunc_CBytes``, ``_Cfunc_GoString``,
      ``_Cfunc_GoStringN``, ``_Cfunc_GoBytes``, ``_Cfunc__CMalloc``) keep
      ABIInternal. A shim called from another package also gets an
      ABIInternal wrapper of the same name with the wrapper funcID, which
      is left out.

    * For a go1.18 to go1.21 build, whose assembler gave ArgInfo only to
      assembly written without a package prefix, ``old_abiinternal`` names
      the assembly declared ``<ABIInternal>`` (``GO_ABIINTERNAL_ASSEMBLY``)
      and every other package-qualified assembly function is ABI0. File
      static assembly (``memeqbody``) keeps its own convention and is not
      claimed.
    * The runtime's other ABI0 functions carry no mark the pclntab keeps;
      ``unmarked`` names them for the build (``GO_UNMARKED_ABI0``), and
      the copy without the wrapper funcID is taken, since the copy that
      carries it is the ABIInternal wrapper of a Go function pinned to
      ABI0.
    """
    by_name: dict[str, list[tuple[int, int, int, bool, bool]]] = {}
    for address, name, funcid, flag, has_arginfo, has_arglive in entries:
        by_name.setdefault(name, []).append((address, funcid, flag, has_arginfo, has_arglive))
    found: set[int] = set()
    for name, members in by_name.items():
        if name in unmarked:
            found.update(m[0] for m in members if not m[1])
            continue
        assembly = [m for m in members if m[2] & _GO_FUNC_FLAG_ASM]
        qualified = "." in name.rsplit("/", 1)[-1]
        for address, _funcid, _flag, has_arginfo, _live in assembly:
            if has_arginfo or (
                old_abiinternal is not None and qualified and name not in old_abiinternal
            ):
                found.add(address)
        if assembly:
            continue
        if _is_cgo_abi0_shim(name):
            found.update(m[0] for m in members if not m[1])
        elif len(members) > 1:
            stack = [m for m in members if not m[4]]
            if len(stack) > 1:
                stack = [m for m in stack if m[1]]
            if len(stack) == 1:
                found.add(stack[0][0])
    return found


_CGO_GO_BUILTINS = frozenset({"CString", "CBytes", "GoString", "GoStringN", "GoBytes", "_CMalloc"})


def _is_cgo_abi0_shim(name: str) -> bool:
    """True for a cmd/cgo call shim that cgo pins to ABI0."""
    short = name.rsplit("/", 1)[-1].partition(".")[2]
    if short == "_cgo_cmalloc":
        return True
    return short.startswith("_Cfunc_") and short[len("_Cfunc_") :] not in _CGO_GO_BUILTINS


# moduledata field offsets from the struct start, per pointer size. The
# struct opens with the pcHeader pointer and the slice headers of the five
# pclntab tables, which is the signature the scan matches.
_MODULEDATA_SLICE_OFFSETS_64 = (8, 32, 56, 80, 128)
_MODULEDATA_TEXT_OFFSET_64 = 176
_MODULEDATA_SLICE_OFFSETS_32 = (4, 16, 28, 40, 64)
_MODULEDATA_TEXT_OFFSET_32 = 88


def _moduledata_text_base(
    parsed_obj,
    pclntab_section_address: int,
    ptr_size: int,
    funcname_offset: int,
    pcln_offset: int,
    order: str = "<",
) -> int:
    """runtime.text from the moduledata, when the pclntab header has none.

    The moduledata opens with a pointer to the pclntab and the slice
    headers of the name, cu, file, pc and functab tables; those pointers
    name exact offsets inside the pclntab, so a data location whose words
    match is the moduledata, and its text field is runtime.text. On a
    relocated image nothing matches, and the scan gives up.
    """
    if parsed_obj is None or not pclntab_section_address:
        return 0
    unpack = order + ("Q" if ptr_size == 8 else "I")
    target = struct.pack(unpack, pclntab_section_address)
    if target == bytes(ptr_size):
        return 0
    slice_offsets = _MODULEDATA_SLICE_OFFSETS_64 if ptr_size == 8 else _MODULEDATA_SLICE_OFFSETS_32
    text_offset = _MODULEDATA_TEXT_OFFSET_64 if ptr_size == 8 else _MODULEDATA_TEXT_OFFSET_32
    for content, _section_address in _writable_section_bytes(parsed_obj):
        cursor = 0
        while True:
            at = content.find(target, cursor)
            if at < 0:
                break
            cursor = at + 1
            if _read_word(content, at + slice_offsets[0], unpack) != pclntab_section_address + funcname_offset:
                continue
            if _read_word(content, at + slice_offsets[4], unpack) != pclntab_section_address + pcln_offset:
                continue
            text = _read_word(content, at + text_offset, unpack)
            if text:
                return text
    return 0


def _read_word(content: bytes, offset: int, unpack: str) -> int:
    size = 8 if unpack.endswith("Q") else 4
    if offset < 0 or offset + size > len(content):
        return 0
    return struct.unpack_from(unpack, content, offset)[0]


def _anchored_pclntab_base(
    data: bytes, pcln_offset: int, nfunc: int, anchors: set[int], order: str = "<"
) -> int:
    """The entry base from the function starts the binary names.

    The pclntab entry offsets are sorted, and the Go functions are a
    subset of the function starts a binary's tables carry (ELF symbols,
    Mach-O's LC_FUNCTION_STARTS, which survives stripping). A candidate
    base anchors an entry offset to a known start; the candidates come
    from the first entry offsets so a pseudo-entry at the text base
    (``go:buildid``) that no table names cannot hide the right one, and
    the base that puts the most sampled entry offsets onto known starts
    wins. A wrong base scores nothing.
    """
    if not anchors or not nfunc:
        return 0
    entryoffs = [
        struct.unpack_from(order + "I", data, pcln_offset + index * 8)[0]
        for index in range(min(nfunc, 4096))
    ]
    stride = max(1, len(entryoffs) // 24)
    sample = entryoffs[::stride][:24]
    starts = set(anchors)
    candidates: set[int] = set()
    for offset in entryoffs[:8]:
        for anchor in anchors:
            if anchor >= offset:
                candidates.add(anchor - offset)
    best, best_hits = 0, 0
    for base in candidates:
        hits = sum(1 for offset in sample if base + offset in starts)
        if hits > best_hits:
            best, best_hits = base, hits
    if best_hits >= max(4, len(sample) // 2):
        return best
    return 0


def anchor_addresses(metadata: dict, parsed_obj=None) -> set[int]:
    """Every function start address the binary's own tables name.

    Function lists and symbol tables first; a Mach-O adds the
    LC_FUNCTION_STARTS entries, which are offsets from the ``__TEXT``
    segment base and survive stripping. Everything lands in the virtual
    address space the rest of the metadata uses.
    """
    anchors = {address for address, *_ in _function_entries(metadata, parsed_obj)}
    if parsed_obj is not None and hasattr(parsed_obj, "function_starts"):
        try:
            text_base = 0
            for segment in parsed_obj.segments:
                if segment.name == "__TEXT":
                    text_base = int(segment.virtual_address)
                    break
            anchors.update(
                _to_virtual_address(metadata, parsed_obj, text_base + int(start))
                for start in parsed_obj.function_starts.functions
            )
        except Exception:
            pass
    return anchors


def _writable_section_bytes(parsed_obj):
    """The data regions a moduledata can live in, with virtual addresses."""
    return _content_regions(parsed_obj)[0]


def _source_name(name: str, leading_underscore: bool = False) -> str:
    """A symbol name without the one underscore Mach-O and i386 PE add."""
    if leading_underscore and name.startswith("_"):
        return name[1:]
    return name


def _is_rust_legacy(name: str) -> bool:
    """Whether ``name`` is an exact Rust legacy symbol.

    The name is parsed as an Itanium nested name of length-prefixed
    elements; the last element must be the ``h<16 hex>`` hash and the
    closing ``E`` must end the name, apart from the ``.llvm.<n>`` and
    similar suffixes LLVM appends to local copies.
    """
    if not name.startswith("_ZN"):
        return False
    pos, end = 3, len(name)
    last = ""
    elements = 0
    while pos < end and name[pos].isdigit():
        digits_end = pos
        while digits_end < end and name[digits_end].isdigit():
            digits_end += 1
        length = int(name[pos:digits_end])
        if length <= 0 or digits_end + length > end:
            return False
        last = name[digits_end : digits_end + length]
        pos = digits_end + length
        elements += 1
    if elements < 2 or pos >= end or name[pos] != "E":
        return False
    tail = name[pos + 1 :]
    if tail and not tail.startswith("."):
        return False
    return RUST_LEGACY_HASH_RE.fullmatch(last) is not None


def _is_rust_v0(name: str) -> bool:
    """Whether ``name`` is a Rust v0 symbol the v0 grammar accepts."""
    if not RUST_V0_RE.match(name):
        return False
    try:
        import multi_demangle

        return multi_demangle.classify_symbol(name).get("language") == "rust"
    except Exception:
        return False


def _is_d_mangled(name: str) -> bool:
    """Whether ``name`` is a D symbol the D grammar accepts.

    ``_D3DCompile`` (an i386 PE spelling of a C name) starts like D but
    does not parse as a qualified D name.
    """
    if not D_RE.match(name):
        return False
    try:
        import multi_demangle

        return multi_demangle.classify_symbol(name).get("language") == "d"
    except Exception:
        return False


def _is_itanium(name: str) -> bool:
    """Whether ``name`` starts an Itanium C++ encoding."""
    match = ITANIUM_CPP_RE.match(name)
    if match is None:
        return False
    head = match.group(0)[2:]
    if head[0].islower():
        return head in _ITANIUM_OPERATORS or (head[0] == "v" and head[1:].isdigit())
    return True


def classify_symbol_language(name: str, leading_underscore: bool = False) -> tuple[str, str] | None:
    """A symbol name's language from its mangling, or None without one.

    Returns ``(language, scheme)``; the scheme names the mangling form the
    decision read, so the breakdown can show its evidence.
    ``leading_underscore`` says the binary format prefixes C-level names
    with an underscore (Mach-O, 32-bit x86 PE), which is removed before
    the name is read.
    """
    if not name:
        return None
    name = _source_name(name, leading_underscore)
    if _is_rust_v0(name):
        return RUST, "Rust v0"
    if _is_rust_legacy(name):
        return RUST, "Rust legacy"
    if SWIFT_RE.match(name):
        return SWIFT, "Swift mangled"
    if MSVC_CPP_RE.match(name):
        return CPP, "MSVC"
    if _is_itanium(name):
        return CPP, "Itanium"
    if _is_d_mangled(name):
        return D, "D mangled"
    if NIM_RE.match(name):
        return NIM, "Nim mangled"
    if ZIG_NAME_RE.match(name):
        return ZIG, "Zig module path"
    return None


def _is_rust_marker(name: str) -> bool:
    return name.startswith(RUST_MARKER_PREFIXES) or name in RUST_MARKER_NAMES


def _marker_language(name: str, leading_underscore: bool = False) -> tuple[str, str] | None:
    """A function named by its language's runtime, such as ``__rust_alloc``."""
    plain = _source_name(name, leading_underscore)
    if _is_rust_marker(plain):
        return RUST, plain
    if plain.startswith(SWIFT_MARKER_PREFIXES):
        return SWIFT, plain
    return None


def uses_leading_underscore(metadata: dict, parsed_obj=None) -> bool:
    """Whether the format prefixes C-level names with one underscore.

    Mach-O always does; a PE or COFF object does on 32-bit x86, where cdecl
    names carry the prefix. ELF and WebAssembly never do.
    """
    binary_type = str(metadata.get("binary_type") or "")
    if binary_type == "MachO":
        return True
    if binary_type in ("PE", "COFF"):
        machine = ""
        with contextlib.suppress(Exception):
            machine = str(parsed_obj.header.machine)
        if not machine:
            machine = str(metadata.get("machine_type") or metadata.get("arch") or "")
        return machine.upper().endswith("I386") or machine.lower() in ("i386", "x86")
    return False


def _to_virtual_address(metadata: dict, parsed_obj, address: int) -> int:
    """One function-list address as a virtual address.

    PE function lists hold relative addresses unless an entry already
    names a virtual one, and a Mach-O can mix file-relative entries with
    virtual ones, which the image's segment ranges tell apart. The ARM32
    Thumb bit is not part of the identity.
    """
    if address <= 0:
        return address
    binary_type = str(metadata.get("binary_type") or "")
    if binary_type == "PE":
        base = int(metadata.get("imagebase") or 0)
        if base and address < base:
            return address + base
        return address
    if binary_type == "MachO" and hasattr(parsed_obj, "segments"):
        # A Mach-O image: an address inside a content segment's file range
        # but outside its virtual range is file-relative and is rebased by
        # the image base; anything else stays as it came. A segment with no
        # virtual size (the DWARF segment of a debug build) maps nothing,
        # so it does not take part in the virtual side.
        file_ranges, virtual_ranges, imagebase = [], [], int(getattr(parsed_obj, "imagebase", 0) or 0)
        try:
            for segment in parsed_obj.segments:
                vsz = int(segment.virtual_size)
                fsz = int(segment.file_size)
                if fsz <= 0:
                    continue
                fo = int(segment.file_offset)
                file_ranges.append((fo, fo + fsz))
                if vsz > 0:
                    virtual_ranges.append((int(segment.virtual_address), int(segment.virtual_address) + vsz))
        except Exception:
            return address & ~1 if _is_arm32(metadata) else address
        in_virtual = any(lo <= address < hi for lo, hi in virtual_ranges)
        in_file = any(lo <= address < hi for lo, hi in file_ranges)
        if in_file and not in_virtual and imagebase:
            address += imagebase
    if _is_arm32(metadata):
        address &= ~1
    return address


def _is_arm32(metadata: dict) -> bool:
    arch = str(metadata.get("arch") or metadata.get("machine_type") or "")
    return arch.lower() in ("arm", "armv7", "arm32", "thumb")


def _function_entries(metadata: dict, parsed_obj=None):
    """Yield ``(address, size, raw_name, display_name)`` for every function
    record the metadata carries, symbol tables and function lists alike."""
    for key in _FUNCTION_LISTS:
        for entry in metadata.get(key) or ():
            if not isinstance(entry, dict):
                continue
            address = _hex_or_int(entry.get("address"))
            if address is None:
                continue
            address = _to_virtual_address(metadata, parsed_obj, address)
            size = entry.get("size")
            raw_name = str(entry.get("raw_name") or "")
            display_name = str(entry.get("name") or "")
            if raw_name.startswith(".L") or display_name.startswith(".L"):
                continue
            yield (
                address,
                size if isinstance(size, int) and size > 0 else 0,
                raw_name,
                display_name,
            )
    for key in _SYMBOL_LISTS:
        for entry in metadata.get(key) or ():
            if not isinstance(entry, dict) or not entry.get("is_function"):
                continue
            address = _hex_or_int(entry.get("value"))
            if address is None:
                continue
            address = _to_virtual_address(metadata, parsed_obj, address)
            size = entry.get("size")
            raw_name = str(entry.get("raw_name") or "")
            display_name = str(entry.get("name") or "")
            if raw_name.startswith(".L") or display_name.startswith(".L"):
                continue
            yield (
                address,
                size if isinstance(size, int) and size > 0 else 0,
                raw_name,
                display_name,
            )


def _linkage_names(metadata: dict, parsed_obj=None) -> dict[int, tuple[str, ...]]:
    """The undemangled symbol names a Mach-O or PE gives each address.

    ELF metadata keeps the linkage name as ``raw_name``; the Mach-O and PE
    readers store only the demangled form, so the parsed object's own
    symbols (Mach-O symbol table, PE COFF symbols and export names) supply
    the mangled spelling the language evidence reads.
    """
    out: dict[int, list[str]] = {}
    if parsed_obj is None:
        return {}
    binary_type = str(metadata.get("binary_type") or "")

    def add(address: int, name) -> None:
        if not isinstance(name, str) or not name or address <= 0:
            return
        bucket = out.setdefault(address, [])
        if name not in bucket and len(bucket) < 8:
            bucket.append(name)

    if binary_type == "MachO":
        with contextlib.suppress(Exception):
            for symbol in parsed_obj.symbols:
                with contextlib.suppress(Exception):
                    value = int(symbol.value)
                    if value > 0:
                        add(_to_virtual_address(metadata, parsed_obj, value), symbol.name)
    elif binary_type == "PE":
        imagebase = 0
        with contextlib.suppress(Exception):
            imagebase = int(parsed_obj.optional_header.imagebase)
        sections = []
        with contextlib.suppress(Exception):
            sections = list(parsed_obj.sections)
        with contextlib.suppress(Exception):
            for symbol in parsed_obj.symbols:
                with contextlib.suppress(Exception):
                    number = int(symbol.section_number)
                    if 0 < number <= len(sections):
                        rva = int(sections[number - 1].virtual_address) + int(symbol.value)
                        add(imagebase + rva, symbol.name)
        with contextlib.suppress(Exception):
            if parsed_obj.has_exports:
                for entry in parsed_obj.get_export().entries:
                    with contextlib.suppress(Exception):
                        add(imagebase + int(entry.address), entry.name)
    return {address: tuple(names) for address, names in out.items()}


def _hex_or_int(value) -> int | None:
    """An address that metadata stores as a hex string or an int."""
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str) and value.startswith("0x"):
        with contextlib.suppress(ValueError):
            return int(value, 16)
    return None


def _collect_symbol_names(metadata: dict) -> list[str]:
    """Every symbol name the metadata buckets carry, for marker evidence."""
    names = []
    for key in ("symtab_symbols", "dynamic_symbols", "functions", "exports"):
        for entry in metadata.get(key) or ():
            if isinstance(entry, dict):
                for field_name in ("raw_name", "name", "short_name"):
                    value = entry.get(field_name)
                    if isinstance(value, str) and value:
                        names.append(value)
    return names


def _collect_swift_markers(parsed_obj) -> list[str]:
    """The Swift reflection sections this binary carries, if any."""
    found = []
    try:
        sections = list(parsed_obj.sections)
    except Exception:
        return found
    for section in sections:
        with contextlib.suppress(Exception):
            name = section.name or ""
            if "swift5" in name:
                found.append(name)
    return found


def attribute_functions(
    metadata: dict,
    parsed_obj=None,
    debug_info=None,
    go_functions: dict[int, str] | None = None,
) -> FunctionAttribution:
    """Attribute every function the metadata knows to a language.

    Evidence in strength order: the ``DW_AT_language`` of the compile unit
    that covers the function (only when ``debug_info`` is the full read),
    Go's pclntab, symbol mangling, runtime markers. A function with no
    evidence is ``unknown``. When ``go_functions`` is not given it is read
    from the binary's own sections, which also fills ``go_abi0``.
    """
    underscore = uses_leading_underscore(metadata, parsed_obj)
    attribution = FunctionAttribution(leading_underscore=underscore)
    if go_functions is None and parsed_obj is not None:
        go_functions = read_go_pclntab(
            parsed_obj,
            anchors=anchor_addresses(metadata, parsed_obj),
            abi0=attribution.go_abi0,
            target=go_build_target(metadata),
        )
    dwarf_of = _dwarf_language_lookup(debug_info)
    linkage = _linkage_names(metadata, parsed_obj)
    for address, size, raw_name, display_name in _function_entries(metadata, parsed_obj):
        _attribute_one(
            attribution,
            address,
            size,
            raw_name,
            display_name,
            go_functions or {},
            dwarf_of,
            linkage.get(address, ()),
            underscore,
        )
    # A stripped binary parsed without disassembly carries no function
    # list at all; the pclntab's own entries are then the only function
    # records there are, and they are evidence in their own right. An
    # entry a function list already covered is left as it stands.
    for address, name in (go_functions or {}).items():
        if address not in attribution.by_address:
            attribution.by_address[address] = FunctionLanguage(address, GO, _EVIDENCE_PCLNTAB, 0, name)
    _attribute_by_producer(attribution, metadata)
    _collect_markers(attribution, metadata, parsed_obj)
    return attribution


def _producer_languages(metadata: dict) -> list[str]:
    """The languages a WASM producers section (or build info) names."""
    raw: list[str] = []
    toolchain = metadata.get("wasm_toolchain") or {}
    if isinstance(toolchain, dict):
        raw.extend(str(item) for item in toolchain.get("languages") or ())
    build_info = metadata.get("build_info") or {}
    if isinstance(build_info, dict):
        raw.extend(str(item) for item in build_info.get("languages") or ())
    known = {RUST.lower(): RUST, GO.lower(): GO, SWIFT.lower(): SWIFT, "c plus plus": CPP, "c++": CPP, "c": C}
    out: list[str] = []
    for item in raw:
        mapped = known.get(item.lower())
        if mapped and mapped not in out:
            out.append(mapped)
    return out


def _attribute_by_producer(attribution: FunctionAttribution, metadata: dict) -> None:
    """Use the WASM producers language for functions no other evidence names.

    The Rust and Go wasm linkers record the producing language in the
    producers custom section, not in symbol names for every function. A
    module with one producer language attributes its still-unknown functions
    to that language; a stripped module that dropped the section names none
    and keeps the functions unknown rather than guessing.
    """
    if str(metadata.get("binary_type") or "").upper() != "WASM":
        return
    languages = _producer_languages(metadata)
    if len(languages) != 1:
        return
    language = languages[0]
    for address, record in list(attribution.by_address.items()):
        if record.language == UNKNOWN:
            attribution.by_address[address] = FunctionLanguage(
                address, language, _EVIDENCE_PRODUCER, record.size, record.detail, record.name
            )


def _attribute_one(
    attribution: FunctionAttribution,
    address: int,
    size: int,
    raw_name: str,
    display_name: str,
    go_functions: dict[int, str],
    dwarf_of,
    linkage_names=(),
    leading_underscore: bool = False,
) -> None:
    """Attribute one function record, strongest evidence first.

    ``linkage_names`` are the undemangled symbol names the parsed object
    gives for this address; Mach-O and PE metadata carry only demangled
    names, which keep no mangling to read.
    """
    existing = attribution.by_address.get(address)
    record = None
    names = [name for name in (raw_name, *linkage_names, display_name) if name]
    dwarf = dwarf_of(address) if dwarf_of is not None else None
    if dwarf is not None:
        language, detail, sub_name = dwarf
        record = FunctionLanguage(address, language, _EVIDENCE_DWARF, size, detail, sub_name)
    if record is None:
        go_name = go_functions.get(address)
        if go_name:
            record = FunctionLanguage(address, GO, _EVIDENCE_PCLNTAB, size, go_name, go_name)
    if record is None:
        for name in names:
            classified = classify_symbol_language(name, leading_underscore)
            if classified is not None:
                record = FunctionLanguage(
                    address, classified[0], _EVIDENCE_MANGLING, size, classified[1], name
                )
                break
    if record is None:
        for name in names:
            marked = _marker_language(name, leading_underscore)
            if marked is not None:
                record = FunctionLanguage(
                    address, marked[0], _EVIDENCE_MARKER, size, marked[1], name
                )
                break
    if record is None:
        if existing is None:
            attribution.by_address[address] = FunctionLanguage(address, UNKNOWN, _EVIDENCE_NONE, size)
        elif existing.size == 0 and size > 0:
            attribution.by_address[address] = FunctionLanguage(
                address, existing.language, existing.evidence, size, existing.detail, existing.name
            )
        return
    if existing is None or _EVIDENCE_RANK.get(record.evidence, 9) < _EVIDENCE_RANK.get(existing.evidence, 9):
        if record.size == 0 and existing is not None and existing.size > 0:
            record = FunctionLanguage(
                record.address, record.language, record.evidence, existing.size, record.detail, record.name
            )
        attribution.by_address[address] = record


def _dwarf_language_lookup(debug_info):
    """An ``address -> (language, detail, name)`` finder over a debug read.

    The compile unit each subprogram was read from names its language;
    functions the debug information does not cover answer None, which
    leaves the decision to the next evidence source. Subprograms are
    sorted by their low address so a lookup does not scan every
    subprogram in the binary.
    """
    if debug_info is None:
        return None
    units = list(getattr(debug_info, "compile_units", None) or ())
    functions = list(getattr(debug_info, "functions", None) or ())
    if not units or not functions:

        def none_of(_address):
            return None

        return none_of
    unit_languages = []
    for unit in units:
        name = getattr(unit, "language", None)
        code = getattr(unit, "language_code", None)
        mapped = None
        if code is not None:
            with contextlib.suppress(TypeError, ValueError):
                mapped = DWARF_LANGUAGE_CODE_MAP.get(int(code))
        if mapped is None:
            mapped = DWARF_LANGUAGE_MAP.get(str(name or "").removeprefix("DW_LANG_"))
        # Zig's LLVM backend (the release modes) writes DW_LANG_C99 for Zig
        # code and only the self-hosted backend writes DW_LANG_Zig; the
        # producer is "zig <version>" in both, while C built by ``zig cc``
        # names clang as its producer.
        producer = str(getattr(unit, "producer", None) or "")
        if producer.startswith("zig "):
            mapped = ZIG
        unit_languages.append(mapped)
    indexed = []
    for sub in functions:
        low = getattr(sub, "low", None)
        high = getattr(sub, "high", None)
        if isinstance(low, int) and isinstance(high, int) and high > low:
            indexed.append((low, high, sub))
    indexed.sort(key=lambda item: item[0])
    lows = [item[0] for item in indexed]
    # The highest end among the subprograms up to each position: the walk
    # back from an address stops once nothing earlier can still cover it,
    # so a lookup reads the covering ranges and not every subprogram.
    reach = []
    highest = 0
    for _low, high, _sub in indexed:
        highest = max(highest, high)
        reach.append(highest)

    def lookup(address: int):
        best = None
        position = bisect.bisect_right(lows, address) - 1
        while position >= 0 and reach[position] > address:
            low, high, sub = indexed[position]
            if low <= address < high:
                span = high - low
                if best is None or span < best[0]:
                    best = (span, sub)
            position -= 1
        if best is None:
            return None
        index = getattr(best[1], "compile_unit_index", None)
        if index is None or index >= len(unit_languages):
            return None
        language = unit_languages[index]
        if language is None:
            return None
        return (
            language,
            f"DW_AT_language {getattr(units[index], 'language', None)}",
            getattr(best[1], "name", None) or None,
        )

    return lookup


def _collect_markers(attribution: FunctionAttribution, metadata: dict, parsed_obj) -> None:
    """Record the runtime markers the binary carries, with their names."""
    markers = attribution.markers
    for raw in _collect_symbol_names(metadata):
        kind = None
        name = _source_name(raw, attribution.leading_underscore)
        if _is_rust_marker(name):
            kind = "rust-runtime"
        elif name.startswith(SWIFT_MARKER_PREFIXES):
            kind = "swift-runtime"
        if kind is not None:
            bucket = markers.setdefault(kind, [])
            if name not in bucket and len(bucket) < 8:
                bucket.append(name)
    if parsed_obj is not None:
        swift_sections = _collect_swift_markers(parsed_obj)
        if swift_sections:
            markers["swift-sections"] = swift_sections[:8]
    producers = _producer_languages(metadata)
    if producers:
        markers["wasm-producers"] = producers
    if metadata.get("is_dotnet"):
        markers["dotnet"] = [".NET assembly"]


def summarise(attribution: FunctionAttribution) -> dict:
    """The per-binary breakdown: function counts, code bytes and the
    evidence each attribution used."""
    functions: dict[str, int] = {}
    code_bytes: dict[str, int] = {}
    evidence_counts: dict[str, int] = {}
    for record in attribution.by_address.values():
        functions[record.language] = functions.get(record.language, 0) + 1
        code_bytes[record.language] = code_bytes.get(record.language, 0) + record.size
        evidence_counts[record.evidence] = evidence_counts.get(record.evidence, 0) + 1
    return {
        "functions": {name: functions[name] for name in sorted(functions)},
        "code_bytes": {name: code_bytes[name] for name in sorted(code_bytes)},
        "evidence_counts": {name: evidence_counts[name] for name in sorted(evidence_counts)},
        "markers": {key: list(value) for key, value in sorted(attribution.markers.items())},
    }


def add_language_facts(metadata: dict, parsed_obj=None, debug_info=None) -> FunctionAttribution:
    """Record the language facts as metadata fields and return the
    per-function attribution.

    Writes ``languages`` (the breakdown), ``language_checks`` (Rust's
    overflow and bounds checks, Go's sanitizer settings, present only
    when the binary carries that language) and ``bundled_allocators``
    (present only when one was identified). The attribution is returned
    for the crossing pass and the memory-safety runner; callers must not
    store it in the metadata.
    """
    attribution = attribute_functions(metadata, parsed_obj=parsed_obj, debug_info=debug_info)
    metadata["languages"] = summarise(attribution)
    refresh_language_checks(metadata, parsed_obj, attribution)
    allocators = bundled_allocator_facts(metadata, parsed_obj)
    if allocators:
        metadata["bundled_allocators"] = allocators
    return attribution


def refresh_language_checks(
    metadata: dict,
    parsed_obj=None,
    attribution: FunctionAttribution | None = None,
) -> None:
    """Recompute the Rust and Go checks after a listing or debug read exists.

    The checks are read from calls where a disassembly listing is present;
    the build settings of Go come from its build information whether or not
    the listing exists. A binary without the matching language carries no
    checks block, and a recomputation that finds none removes an older one
    rather than leaving stale evidence in the metadata.
    """
    if attribution is None:
        attribution = attribute_functions(metadata, parsed_obj=parsed_obj)
    language = _dominant_language(attribution, metadata)
    checks: dict = {}
    if language == RUST or _has_rust_evidence(attribution, metadata):
        rust = rust_check_facts(metadata, parsed_obj)
        if rust is not None:
            checks["rust"] = rust
    if language == GO or metadata.get("go_formulation"):
        go = go_check_facts(metadata, attribution)
        if go is not None:
            checks["go"] = go
    if checks:
        metadata["language_checks"] = checks
    else:
        metadata.pop("language_checks", None)


def _has_rust_evidence(attribution: FunctionAttribution, metadata: dict) -> bool:
    """Rust code the attribution or the build records saw."""
    if metadata.get("rust_dependencies"):
        return True
    return any(
        record.language == RUST for record in attribution.by_address.values()
    )


def _dominant_language(attribution: FunctionAttribution, metadata: dict) -> str:
    """The language most functions were attributed to, or ``unknown``.

    A tie between known languages goes to the one attributed first.
    """
    counts: dict[str, int] = {}
    for record in attribution.by_address.values():
        counts[record.language] = counts.get(record.language, 0) + 1
    if not counts:
        return UNKNOWN
    best = max(counts.values())
    winners = [name for name, count in counts.items() if count == best and name != UNKNOWN]
    return winners[0] if winners else UNKNOWN


def add_cross_language_calls(metadata: dict, attribution: FunctionAttribution) -> None:
    """Record the cross-language calls the disassembled listing shows.

    Without a listing the field stays out: a binary whose calls were not
    resolved names no crossings, and half a list would read as the whole
    truth. A recomputation replaces an earlier list, because the caller
    languages it read may have been upgraded by stronger evidence.
    """
    disassembled = metadata.get("disassembled_functions")
    if not isinstance(disassembled, dict) or not disassembled:
        return
    crossings = find_crossings(metadata, attribution)
    if crossings:
        metadata["cross_language_calls"] = crossings
    else:
        metadata.pop("cross_language_calls", None)


# ---------------------------------------------------------------------------
# Cross-language calls


def _macho_bare(name: str | None) -> str:
    """A Mach-O symbol name without the one leading underscore C gets."""
    if not name:
        return ""
    return name.removeprefix("_")


def _go_cgo_marker(name: str) -> str | None:
    """The cgo plumbing a callee name names, or None."""
    plain = _macho_bare(name)
    if plain in GO_CGO_NAMES or name in GO_CGO_NAMES:
        return "cgo"
    if plain.startswith(("_cgo_", "_Cfunc_", "x_cgo_", "runtime._cgo")) or name.startswith(
        ("_cgo_", "_Cfunc_", "x_cgo_", "runtime._cgo")
    ):
        return "cgo"
    return None


def _import_name_set(metadata: dict) -> set[str]:
    """Every imported symbol name the metadata's own tables carry.

    The spellings are normalised to the bare name (a ``lib::name`` or
    leading Mach-O underscore removed) so a call target's resolved name
    can be checked against them. A symbol the binary only defines locally
    is not here, and never becomes a library crossing by its name alone.
    """
    raw: list[str] = []
    for entry in metadata.get("imports") or ():
        if isinstance(entry, dict):
            raw.extend(str(entry.get(key) or "") for key in ("name", "short_name"))
    for key in ("dynamic_symbols", "symtab_symbols"):
        for entry in metadata.get(key) or ():
            if isinstance(entry, dict) and entry.get("is_imported"):
                raw.extend(str(entry.get(field) or "") for field in ("name", "short_name"))
    libraries = (metadata.get("import_dependencies") or {}).get("libraries") or {}
    for record in libraries.values():
        if isinstance(record, dict):
            raw.extend(str(symbol) for symbol in record.get("imported_symbols") or ())
    names: set[str] = set()
    for name in raw:
        bare = name.rsplit("::", 1)[-1].split("@", 1)[0].removeprefix("__imp_")
        if bare:
            names.add(bare.lstrip("_"))
    return names


def _strip_library(name: str) -> str:
    """A callee name without the ``<library path>::`` an import carries.

    Only a head that looks like a file name (a path separator or a dot) is
    a library; ``std::`` or ``core::`` belong to the symbol.
    """
    head, sep, tail = name.partition("::")
    if sep and tail and ("/" in head or "\\" in head or "." in head):
        return tail
    return name


def _import_linkage_names(metadata: dict) -> dict[str, tuple[str, ...]]:
    """Displayed import name to its linkage names, for the imports whose
    symbol entry keeps a ``raw_name`` (demangling changed the name)."""
    out: dict[str, list[str]] = {}
    for key in ("symtab_symbols", "dynamic_symbols"):
        for entry in metadata.get(key) or ():
            if not isinstance(entry, dict) or not entry.get("is_imported"):
                continue
            raw = entry.get("raw_name")
            if not isinstance(raw, str) or not raw:
                continue
            for field_name in ("name", "short_name"):
                shown = entry.get(field_name)
                if isinstance(shown, str) and shown:
                    bucket = out.setdefault(shown, [])
                    if raw not in bucket:
                        bucket.append(raw)
    return {name: tuple(raws) for name, raws in out.items()}


def _callee_language(
    target: int,
    name: str | None,
    attribution: FunctionAttribution,
    imported_names: set[str] | None = None,
    linkage_names: dict[str, tuple[str, ...]] | None = None,
) -> str | None:
    """The language a call's callee was built from, or None when the callee
    cannot be named.

    ``linkage_names`` maps an import's displayed (demangled) name to its
    linkage names, so a Swift stdlib import such as
    ``$ss5ErrorPsE5_codeSivg`` is read from its mangling rather than from
    the demangled text. A language runtime's own entry points
    (``swift_allocError``, ``__rust_alloc``) belong to that language: the
    compiler emits those calls, and they are not the program reaching
    into C.

    A local function answers from the attribution. A name with no local
    definition is an import only when the binary's own import tables name
    it (or its mangling names C++/Rust, which a C++/Rust library export can
    carry); anything else is an unresolved local or data target and is not
    guessed to be C. An unnamed callee in a stripped binary names nothing,
    and the caller records no crossing rather than a guess.
    """
    record = attribution.language_record(target)
    if record is not None:
        return record.language if record.evidence != _EVIDENCE_NONE else None
    if not name:
        return None
    for candidate in (linkage_names or {}).get(name, ()), (_strip_library(name),):
        for spelling in candidate:
            classified = attribution.classify(spelling) or _marker_language(
                spelling, attribution.leading_underscore
            )
            if classified is not None:
                return classified[0]
    bare = name.rsplit("::", 1)[-1].split("@", 1)[0].removeprefix("__imp_")
    if imported_names is not None and bare.lstrip("_") in imported_names:
        return C
    return None


def find_crossings(
    metadata: dict,
    attribution: FunctionAttribution,
    call_names: dict[int, str] | None = None,
) -> list[dict]:
    """The calls from memory-safe code into C, C++, Objective-C or Zig.

    Every resolved call site of a function attributed Rust, Go or Swift is
    named (the binary's own symbols for local targets, the import table for
    library ones); a callee in ``CROSSING_LANGUAGES`` is a crossing. A branch that
    lands inside the caller itself is not a call, and a register-carried
    target the disassembler only guessed (an ``indirect_hint`` without a
    rip-relative slot) names nothing. cgo's plumbing (``runtime.cgocall``,
    ``crosscall2``, the ``_cgo_``/``_Cfunc_`` wrappers) is recorded with the
    wrapper so the reader sees which C function the call reaches. Stripped
    binaries name less here, and the record carries what survived.
    """
    crossings: list[dict] = []
    seen: set[tuple] = set()
    call_names = call_names or {}
    imported_names = _import_name_set(metadata)
    import_linkage = _import_linkage_names(metadata)
    records = _disassembled_records(metadata)
    function_names = _function_list_names(metadata)
    names = {address: record.name for address, record in attribution.by_address.items() if record.name}
    cgo_wrappers = _cgo_wrapper_names(attribution, names, records, function_names)

    def add(entry: dict) -> None:
        key = tuple(sorted((k, str(v)) for k, v in entry.items()))
        if key not in seen:
            seen.add(key)
            crossings.append(entry)

    for address, record in sorted(attribution.by_address.items()):
        if record.language not in SAFE_LANGUAGES:
            continue
        listing = records.get(address)
        if listing is None:
            continue
        caller_name = record.detail if record.evidence == _EVIDENCE_PCLNTAB else None
        if not caller_name:
            # A mangling record keeps the linkage name, so the listing's
            # demangled name reads better; DWARF and marker records carry
            # the source name, which beats a ``sub_<address>`` placeholder.
            listed = _name_of_function(address, records, function_names, fallback="")
            if listed.startswith("sub_"):
                listed = ""
            if record.evidence == _EVIDENCE_MANGLING:
                caller_name = listed or names.get(address) or f"{address:#x}"
            else:
                caller_name = names.get(address) or listed or f"{address:#x}"
        own_end = address + _listing_size(listing, record.size)
        for site_address, target, target_name, kind, operand in _call_sites_of(listing, address):
            if target and address <= target < own_end:
                continue
            if kind == "indirect_hint" and "rip" not in operand:
                continue
            callee_name = target_name or names.get(target) or call_names.get(target) or ""
            if record.language == GO and (
                callee_name in GO_CGO_NAMES or _macho_bare(callee_name) in GO_CGO_NAMES
            ):
                # cgo's boundary call: the Go function calls the runtime
                # trampoline with the C wrapper's address as an argument,
                # so the crossing is recorded with the C function the
                # wrapper reaches, matched by the two symbols' shared
                # ``_Cfunc_<name>`` suffix.
                reached = _c_function_reached(caller_name, cgo_wrappers)
                if not reached:
                    continue
                add(
                    {
                        "caller": caller_name,
                        "caller_language": GO,
                        "callee": reached,
                        "callee_language": C,
                        "address": f"{site_address:#x}" if site_address else "",
                        "via": f"cgo ({callee_name})",
                    }
                )
                continue
            language = _callee_language(
                target, callee_name, attribution, imported_names, import_linkage
            )
            if language not in CROSSING_LANGUAGES:
                continue
            entry = {
                "caller": caller_name,
                "caller_language": record.language,
                "callee": callee_name or (f"{target:#x}" if target else ""),
                "callee_language": language,
                "address": f"{site_address:#x}" if site_address else "",
            }
            if record.language == GO and _go_cgo_marker(callee_name):
                entry["via"] = "cgo"
                reached = _c_function_reached(caller_name, cgo_wrappers)
                if reached:
                    entry["c_function"] = reached
            add(entry)
    crossings.sort(
        key=lambda entry: (
            int(entry["address"], 16) if entry.get("address") else -1,
            entry.get("caller") or "",
            entry.get("callee") or "",
        )
    )
    return crossings


def _disassembled_records(metadata: dict) -> dict[int, dict]:
    """The disassembled function records by virtual address.

    The metadata keys each record by ``<address>::<name>``; the record's
    own address field is the identity the lookups use.
    """
    out: dict[int, dict] = {}
    for record in (metadata.get("disassembled_functions") or {}).values():
        if isinstance(record, dict):
            address = _hex_or_int(record.get("address"))
            if address is not None:
                out[address] = record
    return out


def _function_list_names(metadata: dict) -> dict[int, str]:
    """The ``functions`` list names by address, first entry wins."""
    out: dict[int, str] = {}
    for entry in metadata.get("functions") or ():
        if isinstance(entry, dict):
            address = _hex_or_int(entry.get("address"))
            name = str(entry.get("name") or "")
            if address is not None and name:
                out.setdefault(address, name)
    return out


def _listing_size(listing: dict, fallback: int) -> int:
    """A disassembled function's byte length, from its instruction lengths."""
    total = 0
    for length in listing.get("instruction_lengths") or ():
        if isinstance(length, int) and length > 0:
            total += length
    return total or fallback or 1


def _call_sites_of(listing: dict, function_address: int):
    """The call sites of one function from its disassembled listing.

    Yields ``(site address, target address, resolved name, kind, raw
    operand)``. The record stores no per-instruction list, so a site's
    address comes from the function start plus the instruction lengths
    before its ``site_index``. A record without call targets contributes
    nothing; unmodelled architectures name no sites and no crossings,
    which is the honest answer.
    """
    start = _hex_or_int(listing.get("address"))
    if start is None:
        start = function_address
    lengths = [
        length
        for length in (listing.get("instruction_lengths") or [])
        if isinstance(length, int) and length > 0
    ]
    site_of = {}
    cursor = start
    for index, length in enumerate(lengths):
        site_of[index] = cursor
        cursor += length
    for target in listing.get("direct_call_targets") or []:
        if not isinstance(target, dict):
            continue
        site_index = target.get("site_index")
        site_address = site_of.get(site_index) if isinstance(site_index, int) else None
        raw = _hex_or_int(target.get("target_address"))
        yield (
            site_address,
            raw or 0,
            str(target.get("target_name") or ""),
            str(target.get("kind") or ""),
            str(target.get("raw_operand") or ""),
        )


def _name_of_function(
    address: int,
    records: dict[int, dict],
    function_names: dict[int, str],
    fallback: str | None = None,
) -> str:
    record = records.get(address)
    if record and record.get("name"):
        return str(record["name"])
    if address in function_names:
        return function_names[address]
    return f"{address:#x}" if fallback is None else fallback


def _cgo_wrapper_names(
    attribution: FunctionAttribution,
    names: dict[int, str],
    records: dict[int, dict],
    function_names: dict[int, str],
) -> list[str]:
    """The ``_cgo_<hash>_Cfunc_<name>`` wrapper names, in address order."""
    out = []
    for address in sorted(attribution.by_address):
        display = names.get(address) or _name_of_function(address, records, function_names)
        if display.startswith("_cgo_") or _macho_bare(display).startswith("_cgo_"):
            out.append(display)
    return out


def _c_function_reached(caller: str, wrappers: list[str]) -> str:
    """The C function a cgo trampoline reaches, matched by its wrapper name.

    cgo names the Go-side trampoline ``<pkg>._Cfunc_<name>[.abi0]`` and the
    C-compiled wrapper ``_cgo_<hash>_Cfunc_<name>``; the shared
    ``_Cfunc_<name>`` suffix links the two. This reads two symbol names,
    never a function's behaviour.
    """
    suffix = None
    if "._Cfunc_" in caller:
        suffix = caller[caller.index("._Cfunc_") + 1 :]
    if suffix and suffix.endswith(".abi0"):
        suffix = suffix[: -len(".abi0")]
    if not suffix:
        return ""
    for display in wrappers:
        if display.endswith(suffix) and display != caller:
            return display
    return ""


# ---------------------------------------------------------------------------
# Rust checks, Go settings and bundled allocators


def _metadata_name_map(metadata: dict, parsed_obj=None) -> dict[int, str]:
    """Function addresses the metadata names, normalised to virtual addresses."""
    named: dict[int, str] = {}
    for key in (*_FUNCTION_LISTS, *_SYMBOL_LISTS):
        for entry in metadata.get(key) or ():
            if not isinstance(entry, dict):
                continue
            address = _hex_or_int(entry.get("address") or entry.get("value"))
            if address is None:
                continue
            address = _to_virtual_address(metadata, parsed_obj, address)
            name = str(entry.get("raw_name") or entry.get("name") or "")
            if name:
                named.setdefault(address, name)
    return named


def _slot_target_names(
    parsed_obj, metadata: dict, addr_names: dict[int, str]
) -> dict[int, str]:
    """Slot addresses a relocation binds to a named function or import."""
    slots: dict[int, str] = {}
    if parsed_obj is None:
        return slots
    import lief

    if isinstance(parsed_obj, lief.ELF.Binary):
        lists = []
        for name in ("pltgot_relocations", "dynamic_relocations", "relocations"):
            value = getattr(parsed_obj, name, None)
            if value:
                lists.append(value)
        for reloc_list in lists:
            for reloc in reloc_list:
                with contextlib.suppress(AttributeError, TypeError, ValueError):
                    slot = int(reloc.address)
                    if reloc.has_symbol:
                        symbol_name = (reloc.symbol.name or "").strip()
                        if symbol_name:
                            slots[slot] = symbol_name
                            continue
                    addend = int(getattr(reloc, "addend", 0) or 0)
                    target_name = addr_names.get(addend)
                    if target_name:
                        slots[slot] = target_name
    elif isinstance(parsed_obj, lief.MachO.Binary):
        with contextlib.suppress(AttributeError, TypeError, ValueError):
            for binding in parsed_obj.bindings:
                symbol = binding.symbol
                if symbol is None:
                    continue
                symbol_name = (symbol.name or "").strip()
                if symbol_name:
                    slots[int(binding.address)] = symbol_name
    return slots


_RIP_OPERAND_RE = re.compile(r"\[rip\s*([+-])\s*(\d+)\]")


def _record_call_site_address(record: dict, site_index, fallback: int | None) -> int | None:
    """The address of one listed instruction, from the entry and lengths."""
    lengths = record.get("instruction_lengths") or []
    if isinstance(site_index, int) and 0 <= site_index < len(lengths):
        total = 0
        for length in lengths[:site_index]:
            if not isinstance(length, int) or length <= 0:
                return None
            total += length
        return (fallback or 0) + total
    return None


def _resolved_call_names(metadata: dict, parsed_obj=None) -> set[str]:
    """Every name the listing resolves a call to, direct targets included.

    A direct target is read from the listing's name; when the listing only
    gives the target address (a PE function addressed by virtual address,
    or an ELF GOT slot the linker filled through a relative relocation), the
    metadata's own function and export names and the parsed object's
    relocations supply the name. An x86-64 indirect call through a rip
    relative slot carries its displacement in the operand text; the slot's
    relocation names the callee the same way.
    """
    names: set[str] = set()
    addr_names = _metadata_name_map(metadata, parsed_obj)
    slots = _slot_target_names(parsed_obj, metadata, addr_names)
    for record in (metadata.get("disassembled_functions") or {}).values():
        if not isinstance(record, dict):
            continue
        record_address = _hex_or_int(record.get("address") or record.get("rvaOrAddress"))
        for target in record.get("direct_call_targets") or []:
            if not isinstance(target, dict):
                continue
            if target.get("target_name"):
                names.add(str(target["target_name"]))
                continue
            address = _hex_or_int(target.get("target_address"))
            if address is None:
                operand = str(target.get("raw_operand") or "")
                match = _RIP_OPERAND_RE.search(operand)
                site = _record_call_site_address(
                    record, target.get("site_index"), record_address
                )
                lengths = record.get("instruction_lengths") or []
                site_index = target.get("site_index")
                if (
                    match
                    and site is not None
                    and isinstance(site_index, int)
                    and 0 <= site_index < len(lengths)
                    and isinstance(lengths[site_index], int)
                ):
                    displacement = int(match.group(2))
                    if match.group(1) == "-":
                        displacement = -displacement
                    address = site + lengths[site_index] + displacement
            if address is None:
                continue
            name = slots.get(address) or addr_names.get(address)
            if name:
                names.add(name)
        for name in record.get("direct_calls") or []:
            if isinstance(name, str):
                names.add(name)
    return names


def _symbol_names_for_checks(metadata: dict) -> set[str]:
    """Defined and imported names, the fallback when no listing exists."""
    names: set[str] = set()
    for key in ("symtab_symbols", "dynamic_symbols", "functions", "imports", "exports"):
        for entry in metadata.get(key) or ():
            if isinstance(entry, dict):
                for field_name in ("raw_name", "name", "short_name"):
                    value = entry.get(field_name)
                    if isinstance(value, str) and value:
                        names.add(value)
    return names


def _names_matching(names, needles) -> list[str]:
    """The names that carry one of the needles as a substring."""
    found = set()
    for name in names:
        lowered = name.lower()
        if any(needle in lowered for needle in needles):
            found.add(name)
    return sorted(found)


def rust_check_facts(metadata: dict, parsed_obj=None) -> dict | None:
    """Rust's overflow and bounds checks, read from what the code calls.

    The panic functions are the evidence: arithmetic overflow checks call
    ``core::panicking::panic_const_*_overflow`` and bounds checks call
    ``panic_bounds_check`` or the ``slice_index_*_fail`` family. Only a
    resolved call counts; a symbol that is merely defined or exported says
    nothing about whether the code under analysis was checked.
    """
    names = _resolved_call_names(metadata, parsed_obj)
    if not names:
        return None
    overflow = _names_matching(names, RUST_OVERFLOW_PANICS)
    bounds = _names_matching(names, RUST_BOUNDS_PANICS)
    if not overflow and not bounds:
        return None
    return {
        "overflow_checks": bool(overflow),
        "bounds_checks": bool(bounds),
        "evidence": "calls",
        "overflow_panic_functions": overflow[:8],
        "bounds_panic_functions": bounds[:8],
    }


def go_check_facts(metadata: dict, attribution: FunctionAttribution | None = None) -> dict | None:
    """Go's race, MSan and ASan settings with the runtime they linked.

    The build info states the settings (``-race``, ``-msan``, ``-asan``
    and ``CGO_ENABLED`` are read by the Go build info reader); the
    runtime functions the binary carries (``runtime.racefuncenter`` and
    friends) say the instrumentation survived linking. The names come from
    the symbol tables and, in a stripped binary, the Go pclntab entries the
    attribution read, so a stripped sanitizer build still reports the
    runtime functions it links. Each side is reported with its own field,
    because a setting can name what the linker dropped.
    """
    formulation = metadata.get("go_formulation")
    if not isinstance(formulation, dict):
        return None
    names = _symbol_names_for_checks(metadata)
    if attribution is not None:
        names.update(
            record.detail
            for record in attribution.by_address.values()
            if record.language == GO and record.detail
        )
    facts: dict = {}
    for setting in GO_SANITIZER_SETTINGS:
        facts[setting] = {
            # cmd/go records the flag as ``-race=true`` (build info
            # ``build`` lines); the reader drops the dash from the key.
            "build_setting": str(formulation.get(setting) or "").lower() in ("true", "1"),
            "runtime_function": GO_SANITIZER_FUNCTIONS[setting] in names,
        }
    cgo = formulation.get("CGOENABLED", formulation.get("CGO_ENABLED"))
    if cgo is not None:
        facts["cgo_enabled"] = cgo
    return facts


def bundled_allocator_facts(metadata: dict, parsed_obj=None) -> list[dict]:
    """The bundled hardening allocators this binary carries, with evidence.

    A defined or imported allocator symbol is solid evidence; a version
    or name string alone is weak and is reported as such, because strings
    survive from comments, build paths and error messages that never run.
    """
    underscore = uses_leading_underscore(metadata, parsed_obj)
    symbol_names = set()
    for name in _symbol_names_for_checks(metadata):
        bare = _source_name(_strip_library(name), underscore)
        bare = bare.split("@", 1)[0].lower()
        if bare:
            symbol_names.add(bare)
    strings = set()
    for value in metadata.get("strings") or ():
        text = value.get("value") if isinstance(value, dict) else value
        if isinstance(text, str) and text:
            strings.add(text.lower())
    facts = []
    for allocator, symbols in BUNDLED_ALLOCATOR_SYMBOLS.items():
        exact = set(symbols)
        prefixes = BUNDLED_ALLOCATOR_PREFIXES.get(allocator, ())
        found_symbols = [
            name
            for name in sorted(symbol_names)
            if name in exact or name.startswith(prefixes)
        ]
        found_strings = [
            value
            for value in sorted(strings)
            if any(needle in value for needle in BUNDLED_ALLOCATOR_STRINGS[allocator])
        ]
        if found_symbols or found_strings:
            facts.append(
                {
                    "name": allocator,
                    "evidence": "symbols" if found_symbols else "strings",
                    "symbols": found_symbols[:8],
                    "strings": found_strings[:4],
                }
            )
    facts.sort(key=lambda fact: fact["name"])
    return facts
