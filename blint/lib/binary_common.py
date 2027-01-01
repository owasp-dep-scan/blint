"""Format-agnostic binary parsing shared by the ELF, PE, Mach-O and WebAssembly
readers.

Split out of ``binary.py`` so the per-format modules can import it without
importing the orchestrator that imports them.
"""

# pylint: disable=too-many-lines,consider-using-f-string
import codecs
import contextlib
import os
import re
import warnings
import zlib
from collections import defaultdict
from typing import Any

import lief
import orjson

from blint.config import (
    get_float_from_env,
    get_int_from_env,
)
from blint.lib.banners import is_probable_banner_string
from blint.lib.rust_crates import (
    CARGO_REGISTRY_RE,
    CrateOrigin,
    CratePath,
    find_crate_paths,
    merge_crate_paths,
)
from blint.lib.utils import (
    calculate_entropy,
    check_secret,
    coerce_to_text,
    decode_base64,
    decode_lief_name,
    demangle_symbolic_name,
    demangle_symbolic_names,
    enum_to_str,
)
from blint.logger import DEBUG, LOG

# Only lief.ELF.Binary exposes a `strings` property; PE and Mach-O do not, so
# those formats are scanned directly. Six characters is long enough to exclude
# instruction-encoding noise while keeping short but meaningful values such as
# device paths and SDDL fragments.
MIN_EXTRACTED_STRING_LEN = 6

MAX_EXTRACTED_STRINGS = 50000
# Sections that hold program string literals, by PE and Mach-O convention.
STRING_BEARING_SECTIONS: set[str] = {
    ".rdata",
    ".data",
    ".rsrc",
    ".idata",
    ".sdata",
    "__cstring",
    "__const",
    "__data",
    "__ustring",
    "__oslogstring",
    "__cfstring",
    "__literal4",
    "__literal8",
    "__literal16",
}
STRING_BEARING_SECTION_PREFIXES: tuple[str, ...] = ("__objc_", ".rodata")
ASCII_STRING_RE = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_EXTRACTED_STRING_LEN)
# Windows binaries hold most user-visible text as UTF-16LE.
UTF16LE_STRING_RE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_EXTRACTED_STRING_LEN)
# Shapes that make a string worth keeping regardless of its entropy score.
#
# The entropy and length gates below were written to surface secrets, and they do
# that well. But the same list is what every string-based review reads, and for
# that purpose the gates reject almost everything of interest: `calculate_entropy`
# returns a coarse bucket, so `dpapisvc.dll` scores 0.2 and
# `EveryoneIncludesAnonymous` scores 0.2 against a 0.39 threshold, while
# `Microsoft Base Cryptographic Provider v1.0` scores 0. A PE whose indicators
# are all short structured strings therefore yielded two strings in total, and
# the SDDL and kernel-object-path reviews that read this list silently found
# nothing.
#
# Rather than lower the threshold - which would admit tens of thousands of
# `.rdata` fragments - a string is also kept when its *shape* says it names a
# resource: a namespaced path, a registry key, a module or device name, a URL, or
# an SDDL descriptor. These are the forms reviews match on, and they are bounded
# because each requires a specific delimiter or suffix.
REVIEW_RELEVANT_STRING_RE = re.compile(
    r"""(
        ^\\\\[.?]\\             # \\.\Device or \\?\Volume client paths
      | ^\\(?:device|dosdevices|\?\?|basenamedobjects|registry|rpc\ control)\\  # object manager
      | ^(?:hkey_|hklm\\|hkcu\\)  # registry roots
      | (?:system|software)\\(?:currentcontrolset|microsoft|policies)\\  # registry paths
      | ^[\w.\-]{1,60}\.(?:dll|exe|sys|cpl|ocx|drv)$  # a module name and nothing else
      | ^(?:https?|ftps?|wss?|ldaps?|smb)://  # a URL
      | ^[dosg]:(?:\(|p\()      # an SDDL security descriptor
      | ^/(?:dev|proc|sys|etc|var/run)/  # unix pseudo-file paths
    )""",
    re.IGNORECASE | re.VERBOSE,
)
MACHO_SYNTHETIC_FUNCTION_NAME_RE = re.compile(r"^sub_[0-9a-f]+$")

MIN_ENTROPY = get_float_from_env("SECRET_MIN_ENTROPY", 0.39)
MIN_LENGTH = get_int_from_env("SECRET_MIN_LENGTH", 80)
# Longest string the secret/banner regex banks are run against (see
# parse_strings). Extracted strings can be section-sized; the regex passes
# are backtracking and several bank patterns are quadratic, so a length
# bound is what keeps a crafted one-string binary from stalling the scan.
MAX_SECRET_SCAN_STRING = 4096

# Resolving the dynamic link closure walks the scanning host's filesystem, so it
# is only correct when that host is the binary's intended runtime. Enable it with
# BLINT_RESOLVE_LINK_CLOSURE=1, optionally against an unpacked image root.
RESOLVE_LINK_CLOSURE = os.getenv("BLINT_RESOLVE_LINK_CLOSURE", "").lower() in (
    "1",
    "true",
    "yes",
)
LINK_CLOSURE_ROOT = os.getenv("BLINT_LINK_ROOT", "/")
LINK_CLOSURE_SEARCH_PATHS = [
    p for p in os.getenv("BLINT_LINK_SEARCH_PATH", "").split(os.pathsep) if p
]


# Enable lief logging in debug mode
if LOG.level != DEBUG:
    lief.logging.disable()

ADDRESS_FMT = "0x{:<10x}"

# The former names of the pattern for crates in Cargo's registry, which reads
# both kinds of path separator.
RUST_PANIC_REGEX_UNIX = CARGO_REGISTRY_RE
RUST_PANIC_REGEX_WIN = CARGO_REGISTRY_RE

# ELF dlopen specification - https://github.com/uapi-group/specifications/blob/main/specs/elf_dlopen_metadata.md
DLOPEN_NOTE_TYPE = 0x407C0C0A


# Resolving the dynamic link closure walks the scanning host's filesystem, so it
# is only correct when that host is the binary's intended runtime. Enable it with
# BLINT_RESOLVE_LINK_CLOSURE=1, optionally against an unpacked image root.
RESOLVE_LINK_CLOSURE = os.getenv("BLINT_RESOLVE_LINK_CLOSURE", "").lower() in (
    "1",
    "true",
    "yes",
)
LINK_CLOSURE_ROOT = os.getenv("BLINT_LINK_ROOT", "/")
LINK_CLOSURE_SEARCH_PATHS = [
    p for p in os.getenv("BLINT_LINK_SEARCH_PATH", "").split(os.pathsep) if p
]
ADDRESS_FMT = "0x{:<10x}"


def parse_notes(parsed_obj: lief.Binary) -> list[dict]:
    """
    Parses the notes from the given parsed binary object.

    Args:
        parsed_obj: The parsed binary object containing the notes.

    Returns:
        list[dict]: A list of metadata dictionaries, each representing a note.

    Note:
        - The description is truncated to 16 words and appended with "..." if
            it exceeds 16 words.
    """
    data: list[dict] = []
    notes = parsed_obj.notes
    if isinstance(notes, lief.lief_errors):
        return data
    data += [extract_note_data(idx, note) for idx, note in enumerate(notes)]
    return data


def extract_note_data(idx: int, note) -> dict:
    """
    Extracts metadata from a note object and returns a dictionary.

    Args:
        idx (int): The index of the note.
        note: The note object to extract data from.
    Returns:
        dict: A dictionary containing the extracted metadata
    """
    note_str = ""
    build_id = ""
    dlopen_info = None

    # Check for GNU Build ID
    if note.type == lief.ELF.Note.TYPE.GNU_BUILD_ID:
        note_str = str(note)
    if "ID Hash" in note_str:
        build_id = note_str.rsplit("ID Hash:", maxsplit=1)[-1].strip()

    description = note.description
    description_str = " ".join(map(integer_to_hex_str, description[:64]))
    if len(description) > 64:
        description_str += " ..."

    if note.type == lief.ELF.Note.TYPE.GNU_BUILD_ID:
        build_id = description_str.replace(" ", "")

    type_str = enum_to_str(note.type)
    raw_type = getattr(note, "original_type", -1)
    if raw_type <= 0:
        with contextlib.suppress(ValueError, TypeError):
            raw_type = int(note.type)
    # Check for FDO dlopen metadata (0x407c0c0a)
    # Logic adapted from: https://github.com/systemd/package-notes/blob/main/dlopen-notes.py
    if raw_type == DLOPEN_NOTE_TYPE:
        type_str = "DLOPEN_METADATA"
        note_name = note.name.strip("\x00") if note.name else ""
        if note_name == "FDO":
            try:
                raw_data = bytes(note.description)
                json_str = raw_data.decode("utf-8", errors="ignore").strip("\x00 \n\t")
                parsed_json = orjson.loads(json_str)
                if isinstance(parsed_json, list):
                    dlopen_info = parsed_json
                else:
                    LOG.debug(f"DLOPEN_METADATA payload is not a list: {type(parsed_json)}")
            except (orjson.JSONDecodeError, ValueError, TypeError) as e:
                LOG.debug(f"Failed to parse DLOPEN_METADATA JSON payload: {e}")

    note_details = ""
    sdk_version = ""
    ndk_version = ""
    ndk_build_number = ""
    abi = ""
    version_str = ""

    if type_str == "ANDROID_IDENT":
        sdk_version = note.sdk_version
        ndk_version = note.ndk_version
        ndk_build_number = note.ndk_build_number
    elif type_str.startswith("GNU_ABI_TAG"):
        version = [str(i) for i in note.version]
        version_str = ".".join(version)
    else:
        # LIEF 1.0 dropped Note.details and instead returns concrete subclasses,
        # so ABI notes expose `abi` and `version` directly. Reading `details`
        # raised AttributeError for every note, making this branch dead code.
        with contextlib.suppress(AttributeError, IndexError, TypeError):
            note_version = getattr(note, "version", None)
            note_abi = getattr(note, "abi", None)
            if note_abi is not None:
                abi = str(note_abi)
            if note_version is not None:
                version = [str(i) for i in note_version]
                version_str = ".".join(version[:3])

    if not version_str and build_id:
        version_str = build_id

    result = {
        "index": idx,
        "description": description_str,
        "type": type_str,
        "details": note_details,
        "sdk_version": sdk_version,
        "ndk_version": ndk_version,
        "ndk_build_number": ndk_build_number,
        "abi": abi,
        "version": version_str,
        "build_id": build_id,
    }

    if dlopen_info:
        result["dlopen_info"] = dlopen_info

    return result


def consolidate_dlopen_dependencies(notes_data: list[dict]) -> list[dict]:
    """
    Aggregates DLOPEN_METADATA notes into a flat list of dependencies.
    Resolves priorities if the same library is mentioned multiple times.
    """
    prio_map = {"suggested": 1, "recommended": 2, "required": 3}

    deps_map: dict[str, dict] = {}

    for note in notes_data:
        if note.get("type") != "DLOPEN_METADATA" or not note.get("dlopen_info"):
            continue

        for entry in note["dlopen_info"]:
            feature = entry.get("feature", "unknown")
            desc = entry.get("description", "")
            priority_str = entry.get("priority", "recommended")
            priority_val = prio_map.get(priority_str, 2)

            sonames = entry.get("soname", [])
            if isinstance(sonames, str):
                sonames = [sonames]

            for soname in sonames:
                if soname not in deps_map:
                    deps_map[soname] = {
                        "priority_val": 0,
                        "priority": "suggested",
                        "features": set(),
                        "descriptions": set(),
                    }

                if priority_val > deps_map[soname]["priority_val"]:
                    deps_map[soname]["priority_val"] = priority_val
                    deps_map[soname]["priority"] = priority_str

                if feature:
                    deps_map[soname]["features"].add(feature)
                if desc:
                    deps_map[soname]["descriptions"].add(desc)

    results: list[dict] = []
    for soname, data in deps_map.items():
        results.append(
            {
                "name": soname,
                "priority": data["priority"],
                "features": sorted(data["features"]),
                "description": " | ".join(sorted(data["descriptions"])),
            }
        )

    return sorted(results, key=lambda x: x["name"])


def integer_to_hex_str(e: int) -> str:
    """
    Converts an integer to a hexadecimal string representation.

    Args:
        e: The integer to be converted.

    Returns:
        The hexadecimal string representation of the integer.
    """
    return f"{e:02x}"


def parse_relro(parsed_obj: lief.ELF.Binary) -> str:
    """
    Determines the Relocation Read-Only (RELRO) protection level.

    Args:
        parsed_obj: The parsed binary object to analyze.

    Returns:
        str: The RELRO protection level of the binary object.
    """
    test_stmt = parsed_obj.get(lief.ELF.Segment.TYPE.GNU_RELRO)
    # A binary linked with -z norelro carries no GNU_RELRO segment. LIEF 1.0
    # (the nanobind bindings) returns None for a missing segment; the 0.x
    # pybind11 bindings returned a lief_errors member instead, and pinned
    # environments can still hold either shape.
    if test_stmt is None or isinstance(test_stmt, lief.lief_errors):
        return "no"
    dynamic_tags = parsed_obj.get(lief.ELF.DynamicEntry.TAG.FLAGS)
    bind_now, now = False, False
    if dynamic_tags and isinstance(dynamic_tags, lief.ELF.DynamicEntryFlags):
        bind_now = lief.ELF.DynamicEntryFlags.FLAG.BIND_NOW in dynamic_tags
    dynamic_tags = parsed_obj.get(lief.ELF.DynamicEntry.TAG.FLAGS_1)
    if dynamic_tags and isinstance(dynamic_tags, lief.ELF.DynamicEntryFlags):
        now = lief.ELF.DynamicEntryFlags.FLAG.NOW in dynamic_tags
    return "full" if bind_now or now else "partial"


def _rwx_permissions_str(readable: bool, writable: bool, executable: bool) -> str:
    """Renders segment permissions in the customary ``rwx`` notation."""
    return f"{'r' if readable else ''}{'w' if writable else ''}{'x' if executable else ''}"


# SHF_EXECINSTR: the section holds machine instructions.
SHF_EXECINSTR = 0x4
# Sections a toolchain legitimately places an entry point in. Entry stubs live
# in .text on every mainstream target; .init and the small startup-specific
# text sections cover linker scripts, -ffunction-sections builds and the
# hand-written entry stubs in libc and in freestanding images.
ENTRY_POINT_SECTIONS: frozenset[str] = frozenset(
    {
        ".text",
        ".text.startup",
        ".text.unlikely",
        ".text._start",
        ".init",
        ".init.text",
        ".start",
        ".startup",
        ".head.text",
        ".text.boot",
        ".plt",
        ".iplt",
    }
)
# Segment protections carried by mach-o load commands (mach/vm_protect.h).
VM_PROT_READ = 0x1
VM_PROT_WRITE = 0x2
VM_PROT_EXECUTE = 0x4


def parse_functions(functions) -> list[dict]:
    """
    Parses a list of functions and returns a list of dictionaries.

    Args:
        functions (list): A list of function objects to parse.

    Returns:
        list[dict]: A list of function dictionaries
    """
    func_list = []
    with contextlib.suppress(AttributeError, TypeError):
        for idx, f in enumerate(functions):
            if f.name or f.address:
                cleaned_name = demangle_symbolic_name(f.name)
                func_list.append(
                    {
                        "index": idx,
                        "name": cleaned_name,
                        "address": ADDRESS_FMT.format(f.address).strip(),
                        "size": f.size,
                        "flags": str(f.flags_list) if f.flags_list else None,
                    }
                )
    return func_list


def is_string_bearing_section(section) -> bool:
    """Return True for sections that carry program strings.

    An allow list is used rather than a deny list because scanning everything is
    actively harmful: executable sections yield printable fragments of
    instruction encodings, and DWARF debug sections are enormous. On ripgrep's
    Windows build those two sources produced 17k junk values, including
    ``33333333`` reported as an IP address, while the real strings live in
    ``.rdata``.
    """
    name = (decode_lief_name(getattr(section, "name", "")) or "").lower()
    if not name:
        return False
    if name in STRING_BEARING_SECTIONS:
        return True
    return any(name.startswith(prefix) for prefix in STRING_BEARING_SECTION_PREFIXES)


def extract_section_strings(parsed_obj) -> list[str]:
    """Extract printable strings from section content.

    Used for formats LIEF has no ``strings`` property for. Without this, every
    string-based review silently finds nothing on PE and Mach-O binaries.
    """
    results: list[str] = []
    seen: set[str] = set()
    sections = getattr(parsed_obj, "sections", None)
    if not sections or isinstance(sections, lief.lief_errors):
        return results
    for section in sections:
        if len(results) >= MAX_EXTRACTED_STRINGS:
            break
        if not is_string_bearing_section(section):
            continue
        try:
            content = bytes(section.content)
        except (AttributeError, TypeError, ValueError):
            continue
        if not content:
            continue
        for pattern, is_wide in ((ASCII_STRING_RE, False), (UTF16LE_STRING_RE, True)):
            for match in pattern.finditer(content):
                if len(results) >= MAX_EXTRACTED_STRINGS:
                    break
                raw = match.group()
                value = raw.decode("utf-16-le", "ignore") if is_wide else raw.decode("latin-1")
                if value and value not in seen:
                    seen.add(value)
                    results.append(value)
    return results


def binary_strings(parsed_obj) -> list[str]:
    """Return the raw strings of a binary regardless of its format."""
    strings = getattr(parsed_obj, "strings", None)
    if strings and not isinstance(strings, lief.lief_errors):
        return list(strings)
    return extract_section_strings(parsed_obj)


def is_review_relevant_string(value: str) -> bool:
    """Return True when a string names a resource a review would match on."""
    return bool(REVIEW_RELEVANT_STRING_RE.search(value.strip()))


def parse_strings(parsed_obj: lief.Binary) -> list[dict]:
    """
    Parse strings from a parsed object.

    Args:
        parsed_obj: The parsed object from which to extract strings.

    Returns:
        list: A list of dictionaries with keys: value, entropy, secret type
    """
    strings_list: list[dict] = []
    with contextlib.suppress(AttributeError):
        strings = binary_strings(parsed_obj)
        if isinstance(strings, lief.lief_errors):
            return strings_list
        for raw_string in strings:
            try:
                # LIEF yields bytes for entries that are not valid UTF-8; the
                # majority of extracted strings are bytes in practice.
                s = coerce_to_text(raw_string)
                if s and "[]" not in s and "{}" not in s:
                    entropy = calculate_entropy(s)
                    # The secret/banner regex banks are backtracking patterns
                    # applied to attacker-controlled text; several shapes are
                    # quadratic, so a section-sized "string" could burn minutes
                    # of CPU per match attempt (measured: 274s at 160 KB).
                    # No real secret, token, or vendored banner is anywhere
                    # near this long — gate the regex passes on length and
                    # keep the entropy signal (linear) for long strings.
                    regex_bounded = len(s) <= MAX_SECRET_SCAN_STRING
                    secret_type = check_secret(s) if regex_bounded else ""
                    if (
                        (entropy and (entropy > MIN_ENTROPY or len(s) > MIN_LENGTH))
                        or secret_type
                        or (regex_bounded and is_probable_banner_string(s))
                        or is_review_relevant_string(s)
                    ):
                        strings_list.append(
                            {
                                "value": decode_base64(s) if s.endswith("==") else s,
                                "entropy": entropy,
                                "secret_type": secret_type,
                            }
                        )
            except (AttributeError, TypeError):
                continue
    return strings_list


def _batch_demangle_symbol_names(symbols) -> dict[str, str]:
    """Pre-demangle every distinct name in a symbol table in one batch.

    Symbol tables repeat the same name across dynsym, symtab, version tables,
    and GOT/PLT maps, so resolving each distinct name once and looking it up
    per entry is markedly cheaper than demangling per entry. This pass is
    best-effort: a name it cannot read is simply absent from the map, and the
    parse loop falls back to demangling that symbol on its own.
    """
    names: list[str] = []
    for symbol in symbols:
        try:
            name = symbol.demangled_name
            if not name or isinstance(name, lief.lief_errors):
                name = symbol.name
        except (AttributeError, IndexError, TypeError):
            continue
        if isinstance(name, str) and name:
            names.append(name)
    return demangle_symbolic_names(names)


def _lookup_demangled(demangled: dict[str, str], name) -> str:
    """Resolve ``name`` from the batch map, demangling it directly on a miss."""
    if isinstance(name, str):
        cached = demangled.get(name)
        if cached is not None:
            return cached
    return demangle_symbolic_name(name)


def parse_symbols(symbols) -> tuple[list[dict], str]:
    """
    Parse symbols from a list of symbols.

    Args:
        symbols (it_symbols): A list of symbols to parse.

    Returns:
        tuple[list[dict], str]: A tuple containing the symbols_list and exe_type
    """
    symbols_list: list[dict] = []
    exe_type = ""
    skipped: defaultdict[str, int] = defaultdict(int)
    symbols = list(symbols or [])
    demangled = _batch_demangle_symbol_names(symbols)
    for symbol in symbols:
        try:
            symbol_version = symbol.symbol_version if symbol.has_version else ""
            is_imported = False
            is_exported = False
            if symbol.imported and not isinstance(symbol.imported, lief.lief_errors):
                is_imported = True
            if symbol.exported and not isinstance(symbol.exported, lief.lief_errors):
                is_exported = True
            # A symbol with no mangling has no demangled form, and the parser
            # returns an empty string rather than an error for that case. Only
            # the error branch was handled, so every plain C symbol came through
            # nameless -- taking the raw name whenever the demangled one is
            # falsy covers both.
            symbol_name = symbol.demangled_name
            if isinstance(symbol_name, lief.lief_errors) or not symbol_name:
                symbol_name = symbol.name
            symbol_name = _lookup_demangled(demangled, symbol_name)
            # The linkage name is what appears in another object's export table,
            # so it is the only key that matches a C++ symbol across binaries.
            # It is recorded only when demangling actually changed the name.
            raw_name = symbol.name if isinstance(symbol.name, str) else ""
            exe_type = guess_exe_type(symbol_name)
            visibility = ""
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", category=RuntimeWarning)
                visibility = enum_to_str(symbol.visibility)
            symbol_entry = {
                "name": symbol_name,
                "type": enum_to_str(symbol.type),
                "value": ADDRESS_FMT.format(symbol.value).strip()
                if symbol.value > 0
                else symbol.value,
                "visibility": visibility,
                "binding": enum_to_str(symbol.binding),
                "is_imported": is_imported,
                "is_exported": is_exported,
                "information": symbol.information,
                "is_function": symbol.is_function,
                "is_static": symbol.is_static,
                "is_variable": symbol.is_variable,
                "version": str(symbol_version),
                "shndx": symbol.shndx,
                "size": symbol.size if symbol.size > 0 else None,
            }
            if raw_name and raw_name != symbol_name:
                symbol_entry["raw_name"] = raw_name
            symbols_list.append(symbol_entry)
        except (AttributeError, IndexError, TypeError) as e:
            skipped[type(e).__name__] += 1
            continue
    if skipped:
        # Dropping symbols quietly understates every symbol-derived result, from
        # the SBOM component list to the ABI floor, so report the loss once with
        # the failure kinds that caused it rather than per symbol.
        detail = ", ".join(f"{count} {kind}" for kind, count in sorted(skipped.items()))
        LOG.warning("Skipped %d unreadable symbols (%s).", sum(skipped.values()), detail)
    return symbols_list, exe_type


def detect_exe_type(parsed_obj: lief.Binary, metadata: dict) -> str:
    """
    Detects the type of the parsed binary object based on its characteristics
    and metadata.

    Args:
        parsed_obj: The parsed binary object to analyze.
        metadata (dict): The metadata dictionary containing binary information.

    Returns:
        str: The detected type of the binary.
    """
    with contextlib.suppress(AttributeError, TypeError):
        if parsed_obj.has_section(".note.go.buildid"):
            return "gobinary"
        # A statically linked ELF has no interpreter, and `"musl" in None`
        # raises TypeError — which the suppress() above swallowed, abandoning
        # the whole function and returning "" before the machine-type fallback
        # below could run. Every static ELF therefore had no exe_type at all,
        # and since review rules are selected by exact exe_type match, no
        # review rule of any group could ever fire on one. Coercing to "" here
        # is the whole fix.
        interpreter = metadata.get("interpreter") or ""
        if (
            parsed_obj.has_section(".note.gnu.build-id")
            or "musl" in interpreter
            or "ld-linux" in interpreter
        ):
            return "genericbinary"
        if metadata.get("machine_type") and metadata.get("file_type"):
            return f"{metadata.get('machine_type')}-{metadata.get('file_type')}".lower()
        if metadata["relro"] in ("partial", "full"):
            return "genericbinary"
    return ""


def guess_exe_type(symbol_name: str) -> str:
    """
    Guess the executable type based on the symbol name.

    Args:
        symbol_name (str): The name of the symbol.

    Returns:
        str: The guessed executable type based on the symbol name.
    """
    exe_type = ""
    if "golang" in symbol_name or "_cgo_" in symbol_name:
        exe_type = "gobinary"
    if "_rust_" in symbol_name:
        exe_type = "genericbinary"
    if "DotNetRuntimeInfo" in symbol_name:
        exe_type = "dotnetbinary"
    return exe_type


def format_symbol_section_index(symbol) -> str:
    """Render a COFF/PE symbol's section index for symbols with no named section.

    LIEF 1.0 moved PE symbols to the COFF module and renamed this field from
    ``section_number`` to ``section_idx``; ``lief.PE.Symbol`` no longer exists.
    Both names are read so the output is stable across LIEF versions. File
    records and absolute symbols legitimately have no section, which is why this
    returns an empty string rather than raising.
    """
    for attribute in ("section_idx", "section_number"):
        index = getattr(symbol, attribute, None)
        if isinstance(index, bool) or not isinstance(index, int):
            continue
        return f"section<{index:d}>"
    return ""


# C symbols whose import (or, for statically linked images, definition) proves
# the stack-protector was in play. Both the ELF (two leading underscores) and
# Mach-O (three) spellings are covered so one set serves both formats.
STACK_CHK_SYMBOLS = {
    "__stack_chk_fail",
    "__stack_chk_guard",
    "___stack_chk_fail",
    "___stack_chk_guard",
}
# ELF spellings of the stack-protector runtime: the glibc/musl entry points
# plus ICC's cookie object.
ELF_STACK_CHK_SYMBOLS = STACK_CHK_SYMBOLS | {"__intel_security_cookie"}
# PE spellings of the stack-protector runtime, matched as lowercase substrings
# so x86 decoration (`@__security_check_cookie@8`) still matches.
PE_STACK_CHK_MARKERS = (
    "security_check_cookie",
    "stack_chk_fail",
    "stack_chk_guard",
    "rtc_checkstackvars",
)


def _primary_code_directory(code_signature: dict | None) -> dict | None:
    """The primary (slot-0) CodeDirectory of a parsed code_signature block."""
    if not isinstance(code_signature, dict) or code_signature.get("parse_status") != "parsed":
        return None
    directories = (code_signature.get("superblob") or {}).get("code_directories") or []
    for directory in directories:
        if directory.get("slot_type") == "code_directory":
            return directory
    return directories[0] if directories else None


def _codesign_security_flags(flags: dict | None) -> dict:
    """The hardening-relevant CodeDirectory flags as security_properties keys.

    Computed only from a parsed CodeDirectory; an absent or unparseable
    signature yields {} so the keys stay out of security_properties instead
    of reporting confident negatives for an unknown.
    """
    if not isinstance(flags, dict):
        return {}
    return {
        "hardened_runtime": bool(flags.get("runtime")),
        "library_validation": bool(flags.get("library_validation")),
        "get_task_allow": bool(flags.get("get_task_allow")),
    }


#: The entitlement that turns on Apple's Memory Integrity Enforcement
#: (hardware memory tagging of allocations), and its report-only variant.
#: Apple's "Enabling enhanced security for your app" names
#: checked-allocations as the memory tagging entitlement; the other
#: com.apple.security.hardened-process keys (the bare key, hardened-heap,
#: dyld-ro, platform-restrictions) are Enhanced Security, not MIE. With
#: soft-mode a tag mismatch produces a simulated crash report instead of
#: terminating the process, so mismatches are not enforced.
MIE_CHECKED_ALLOCATIONS = "com.apple.security.hardened-process.checked-allocations"
MIE_SOFT_MODE = MIE_CHECKED_ALLOCATIONS + ".soft-mode"


def _codesign_mie_properties(entitlements: dict | None) -> dict:
    """The Memory Integrity Enforcement opt-in as security_properties keys.

    Presence-only, like the PE ``enclave`` property: absence is the
    platform norm rather than a computed negative, so nothing is reported
    without the entitlement, and nothing either when no entitlement slot
    decoded. ``memory_integrity_enforcement`` is true only when
    checked-allocations is true and soft mode is not;
    ``memory_integrity_soft_mode`` is true when checked-allocations is on
    in soft mode, where tag mismatches are reported but not enforced.
    """
    if not isinstance(entitlements, dict) or entitlements.get(MIE_CHECKED_ALLOCATIONS) is not True:
        return {}
    if entitlements.get(MIE_SOFT_MODE) is True:
        return {"memory_integrity_soft_mode": True}
    return {"memory_integrity_enforcement": True}


def _default_confidence_for_kind(kind: str) -> str:
    return "high" if kind == "direct" else "medium" if kind == "tailcall" else "low"


# The ``dotnet_dependencies_source`` of a deps.json read out of a single-file
# bundle.
DEPS_SOURCE_BUNDLE = "single_file_bundle"


def parse_overlay(parsed_obj: lief.Binary) -> dict[str, dict]:
    """
    Parse the overlay section to extract dotnet dependencies
    Args:
        parsed_obj (lief.Binary): The parsed object representing the PE binary.

    Returns:
        dict: Dict representing the deps.json if available.
    """
    deps = {}
    if hasattr(parsed_obj, "overlay"):
        overlay = parsed_obj.overlay
        overlay_str = (
            codecs.decode(overlay.tobytes(), encoding="utf-8", errors="backslashreplace")
            .replace("\0", "")
            .replace("\r\n", "")
            .replace("\n", "")
            .replace("  ", "")
        )
        if overlay_str.find('{"runtimeTarget') > -1:
            start_index = overlay_str.find('{"runtimeTarget')
            end_index = overlay_str.rfind("}}}")
            if end_index > -1:
                overlay_str = overlay_str[start_index : end_index + 3]
                try:
                    # deps should have runtimeTarget, compilationOptions, targets, and libraries
                    # Use libraries to construct BOM components and targets for the dependency tree
                    deps = orjson.loads(overlay_str)
                except orjson.JSONDecodeError:
                    pass
    return deps


def sibling_deps_json_path(exe_file: str) -> str | None:
    """The ``<stem>.deps.json`` candidate path for a binary, or None.

    The build writes the manifest under the binary's own stem in the same
    directory (``app.dll`` → ``app.deps.json``, extensionless apphost
    ``app`` → ``app.deps.json``), so this derivation is the whole lookup.
    Existence is deliberately not checked here: the parse cache keys on the
    candidate's bytes when present, and must not read the filesystem twice
    with two different answers.
    """
    base = os.path.basename(exe_file or "")
    if not base:
        return None
    parent = os.path.dirname(os.path.abspath(exe_file))
    return os.path.join(parent, f"{os.path.splitext(base)[0]}.deps.json")


def read_sibling_deps_json(exe_file: str) -> dict:
    """The ``<stem>.deps.json`` a framework-dependent build keeps beside the
    binary.

    A single-file publish embeds the manifest in the binary and the bundler's
    copy rides the overlay, but a framework-dependent build (the default
    ``dotnet build``/``dotnet publish`` shape) writes ``app.dll``,
    ``app.exe``/``app`` and ``app.deps.json`` as sibling files: the manifest
    never touches the binary, so both overlay readers above come back empty
    and only the AssemblyRef table remains, assembly versions where the
    NuGet package versions belong.

    Acceptance mirrors the bundle reader: a JSON object with a ``libraries``
    map is a dependency manifest, anything else is not. Returns {} when no
    sibling exists, it is unreadable, oversized (MAX_DEPS_JSON_BYTES) or not
    a manifest.
    """
    from blint.lib.pe_dotnet_shape import MAX_DEPS_JSON_BYTES

    candidate = sibling_deps_json_path(exe_file)
    if not candidate:
        return {}
    try:
        if os.path.getsize(candidate) > MAX_DEPS_JSON_BYTES:
            LOG.debug(f"Sibling deps.json {candidate} is over the size cap; not read")
            return {}
        with open(candidate, "rb") as handle:
            decoded = orjson.loads(handle.read())
    except (OSError, orjson.JSONDecodeError):
        return {}
    if isinstance(decoded, dict) and isinstance(decoded.get("libraries"), dict) and decoded.get("libraries"):
        return decoded
    return {}


def attach_bundle_deps_json(metadata: dict, deps: dict) -> None:
    """Store the deps.json a single-file bundle embeds, naming its source."""
    if deps:
        metadata["dotnet_dependencies"] = deps
        metadata["dotnet_dependencies_source"] = DEPS_SOURCE_BUNDLE


def attach_sibling_deps_json(metadata: dict, exe_file: str) -> None:
    """Fold a binary's ``<stem>.deps.json`` into ``metadata`` in place.

    Only for binaries that carry dotnet evidence: a CLI metadata block (the
    managed dll), a dotnet shape block (the PE apphost and the bundle
    shapes), or an embedded ``dotnet-runtime`` host record (the ELF and
    Mach-O apphosts). A manifest next to a non-dotnet file of the same stem
    is a coincidence, not a dependency declaration. Nothing happens when
    ``dotnet_dependencies`` is already set by an embedded source.

    The parse cache's miss path parses a spooled copy of the binary in a
    temp directory (runners.py), where no sibling exists; it re-attaches
    through this same function after rewriting the spool path back to the
    real one, so a cold parse, a warm replay and an uncached parse all
    return the same metadata.
    """
    if metadata.get("dotnet_dependencies"):
        return
    if not (
        metadata.get("dotnet")
        or any(
            isinstance(lib, dict) and lib.get("library") == "dotnet-runtime"
            for lib in metadata.get("embedded_libraries") or []
        )
    ):
        return
    if sibling_deps := read_sibling_deps_json(exe_file):
        # Insert directly after ``strings``, the last key parse() sets
        # unconditionally before its own attach site, so a spool-path
        # attach and an in-parse attach produce the same insertion order
        # and the cache's byte-identity contract holds.
        anchor = "strings"
        reordered: dict = {}
        inserted = False
        for key, value in metadata.items():
            reordered[key] = value
            if key == anchor:
                reordered["dotnet_dependencies"] = sibling_deps
                reordered["dotnet_dependencies_source"] = "sibling_file"
                inserted = True
        if not inserted:
            reordered["dotnet_dependencies"] = sibling_deps
            reordered["dotnet_dependencies_source"] = "sibling_file"
        metadata.clear()
        metadata.update(reordered)


GO_BUILDINFO_MAGIC = b"\xff Go buildinf:"
# go/src/debug/buildinfo: the blob opens with a 32-byte header — the magic, a
# pointer size and a flags byte. Flags bit 0x2 marks the inline layout
# (Go >= 1.18) where the toolchain version and the modinfo string follow the
# header as uvarint-length-prefixed contents. In the pre-1.18 layout the
# header instead holds pointers to strings that live outside the blob.
GO_BUILDINFO_FLAGS_INLINE = 0x2
GO_BUILDINFO_HEADER_LEN = 32
# Release strings ("go1.27.1") are ~10 bytes; devel strings carry a hash and
# a date. A longer length prefix means the header was misread, not that the
# version is big.
GO_BUILDINFO_MAX_VERSION_LEN = 128
# The modinfo string carries one line per dependency; release binaries hold
# 250-400 lines (~40 KB), so 1 MiB is a sanity bound against a misread length
# prefix, not a tight budget.
GO_BUILDINFO_MAX_MODINFO_LEN = 1 << 20
# go/src/debug/buildinfo: the inline modinfo string is framed by 16-byte
# sentinels (cmd/go/internal/modload infoStart/infoEnd) and is only usable
# when at least 33 bytes long with a newline immediately before the end
# sentinel — go's own framing check, which a random slice of the section
# does not pass.
GO_MODINFO_SENTINEL_LEN = 16
GO_MODINFO_MIN_FRAMED_LEN = 33
GO_VERSION_TEXT_RE = re.compile(r"^(?:go\d|devel)[\x20-\x7e]*$")


def _read_uvarint(data: bytes) -> tuple[int, int]:
    """Decode an unsigned LEB128 varint, returning (value, bytes_consumed).

    Returns (0, 0) when the buffer ends mid-value or the value exceeds 64
    bits, mirroring Go's binary.Uvarint n <= 0 error convention.
    """
    result = 0
    shift = 0
    for index, byte in enumerate(data):
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, index + 1
        shift += 7
        if shift >= 64:
            break
    return 0, 0


def _read_go_inline_blob(build_info_bytes: bytes) -> tuple[str | None, str | None]:
    """Read the (toolchain version, modinfo text) pair from raw buildinfo bytes.

    Mirrors go/src/debug/buildinfo's readRawBuildInfo for the >= 1.18 inline
    layout: a 32-byte header, then a uvarint-length-prefixed version string,
    then a uvarint-length-prefixed modinfo string. The modinfo string is
    framed by 16-byte sentinels on both ends; the framing is stripped only
    when go's own check passes (newline immediately before the end
    sentinel), so a misread length cannot smuggle in section noise. Each
    field fails independently and closed: a bad version returns
    ``(None, None)``, while an unusable modinfo still returns the version.
    The pre-1.18 pointer layout is not implemented — its strings live
    outside the blob, so it also yields ``(None, None)`` and callers leave
    the fields absent rather than guess.
    """
    offset = build_info_bytes.find(GO_BUILDINFO_MAGIC)
    if offset < 0:
        return None, None
    header_end = offset + GO_BUILDINFO_HEADER_LEN
    if header_end > len(build_info_bytes):
        return None, None
    if not build_info_bytes[offset + 15] & GO_BUILDINFO_FLAGS_INLINE:
        return None, None
    length, consumed = _read_uvarint(build_info_bytes[header_end : header_end + 10])
    if not 0 < length <= GO_BUILDINFO_MAX_VERSION_LEN:
        return None, None
    version_start = header_end + consumed
    version_end = version_start + length
    if version_end > len(build_info_bytes):
        return None, None
    try:
        version = build_info_bytes[version_start:version_end].decode("ascii")
    except UnicodeDecodeError:
        return None, None
    if not GO_VERSION_TEXT_RE.match(version):
        return None, None
    modinfo: str | None = None
    mod_length, mod_consumed = _read_uvarint(build_info_bytes[version_end : version_end + 10])
    if 0 < mod_length <= GO_BUILDINFO_MAX_MODINFO_LEN:
        mod_start = version_end + mod_consumed
        mod_end = mod_start + mod_length
        if mod_end <= len(build_info_bytes):
            framed = build_info_bytes[mod_start:mod_end]
            if (
                len(framed) >= GO_MODINFO_MIN_FRAMED_LEN
                and framed[len(framed) - GO_MODINFO_SENTINEL_LEN - 1] == 0x0A
            ):
                modinfo = (
                    framed[GO_MODINFO_SENTINEL_LEN:-GO_MODINFO_SENTINEL_LEN].decode(
                        "utf-8", errors="replace"
                    )
                    or None
                )
    return version, modinfo


def parse_go_toolchain_version(build_info_bytes: bytes) -> str | None:
    """Recover the Go toolchain version from the raw buildinfo bytes.

    The version string is uvarint-length-prefixed inside the blob (Go's own
    layout, go/src/debug/buildinfo), so it is read at the byte level rather
    than from the NUL-stripped text, where it glues onto the ``path`` entry
    and used to be read back as the module path. Every failure returns None
    so callers leave ``go_version`` absent instead of inventing a
    plausible-looking value: no buildinfo magic in the bytes, pre-1.18
    pointer layout, truncated or over-long length prefix, or content that is
    not a Go version shape.
    """
    version, _ = _read_go_inline_blob(build_info_bytes)
    return version


# cmd/go/internal/modload writes ``(devel)`` where a module has no version: the
# main module, a workspace module and a replacement by a local directory.
GO_DEVEL_VERSION = "(devel)"
# The path of a replacement that is a directory (modfile.IsDirectoryPath):
# ``./x``, ``../x``, ``/x`` and their Windows spellings, drive letters included.
GO_DIRECTORY_PATH_RE = re.compile(r"(?:\.{1,2}(?:[/\\]|$)|[/\\]|[A-Za-z]:)")


def _go_module_entry(fields: list[str]) -> dict[str, Any]:
    """The version and hash columns of a ``dep`` line."""
    return {
        "version": fields[1] if len(fields) > 1 else None,
        "hash": fields[2] if len(fields) == 3 and fields[2].startswith("h1:") else None,
    }


def _go_replacement(fields: list[str]) -> dict[str, Any] | None:
    """The module a ``=>`` line names, or None when the line names nothing.

    A directory is not a published module, so it gets ``local`` set and
    neither a version nor a hash. Its path is kept only when it is relative
    to the main module: an absolute path names a directory of the build
    machine and says nothing about the program.
    """
    path = fields[0]
    if not path:
        return None
    module = _go_module_entry(fields)
    if GO_DIRECTORY_PATH_RE.match(path) or module["version"] in (None, "", GO_DEVEL_VERSION):
        return {
            "path": path if path.startswith(".") else None,
            "version": None,
            "hash": None,
            "local": True,
        }
    return {"path": path, **module, "local": False}


def _apply_go_replacement(
    replaced: str | None, fields: list[str], deps: dict, formulation: dict
) -> None:
    """Record a ``=>`` line for the module on the line before it.

    ``replaced`` is the dependency's key in ``deps``, or None for the main
    module. A dependency whose replacement cannot be read is dropped: the
    line proves that the module it names was not compiled in.
    """
    replacement = _go_replacement(fields)
    if replaced is None:
        if replacement:
            formulation["module_replacement"] = (
                "local"
                if replacement["local"]
                else f"{replacement['path']}@{replacement['version']}"
            )
    elif replacement:
        deps[replaced]["replace"] = replacement
    else:
        LOG.debug(f"Go module {replaced} has an unreadable replacement and is left out")
        deps.pop(replaced, None)


def _parse_go_modinfo(modinfo_text: str, deps: dict, formulation: dict) -> None:
    """Parse the framing-stripped modinfo text into deps and formulation.

    Follows go/src/runtime/debug ParseBuildInfo: lines are separated by
    ``\\n`` and fields by ``\\t``, and every line type is anchored on its
    ``keyword\\t`` prefix. ``path`` is the single field after the prefix;
    ``mod``/``dep`` carry up to three tab-separated columns (name, version,
    hash) and only the *name* becomes ``module``/a deps key — the version
    and hash are real data, not part of the identity. ``build`` settings are
    cut at the first ``=`` so values like ``a=b,c=d`` survive whole. A ``=>``
    line names what was compiled in instead of the ``mod`` or ``dep`` module
    on the line before it; it is kept beside that module as ``replace``, and
    as ``module_replacement`` for the main module. Unrecognised or empty lines
    are ignored, as go's own printer-strictness is not blint's concern.
    """
    # The module a ``=>`` line on the next line would replace: (key in deps,
    # or None for the main module), or nothing at all.
    replaceable: tuple[str | None] | None = None
    for line in modinfo_text.split("\n"):
        last, replaceable = replaceable, None
        if line.startswith("path\t"):
            value = line[len("path\t") :]
            if value:
                formulation["path"] = value
        elif line.startswith("mod\t"):
            fields = line[len("mod\t") :].split("\t")
            if fields[0]:
                formulation["module"] = fields[0]
                replaceable = (None,)
        elif line.startswith("dep\t"):
            fields = line[len("dep\t") :].split("\t")
            if fields[0]:
                deps[fields[0]] = _go_module_entry(fields)
                replaceable = (fields[0],)
        elif line.startswith("=>\t"):
            if last:
                _apply_go_replacement(
                    last[0], line[len("=>\t") :].split("\t"), deps, formulation
                )
        elif line.startswith("build\t"):
            key, sep, value = line[len("build\t") :].partition("=")
            if sep and key:
                formulation[key.replace("-", "")] = value


def _parse_go_buildinfo_text(build_info_str: str, deps: dict, formulation: dict) -> None:
    """Flattened-text fallback for deps and build settings only.

    Used only when the buildinfo blob cannot be read at the byte level (for
    example a pre-1.18 pointer layout): the NUL-stripped, tab-flattened
    section text still carries the ``dep`` and ``build`` lines, which are
    anchored on their keyword so a dependency named ``…/jsonpath`` cannot
    match. ``path`` and ``module`` are deliberately not recovered here — in
    flattened text their field boundaries are destroyed (the version glues
    onto the path, the version and hash glue onto the module name), so they
    stay absent rather than arrive wrong. A ``=>`` line is read as in
    ``_parse_go_modinfo``, but only after a ``dep`` line, since the main
    module it could also follow is not recovered.

    The text can end anywhere, so its last line may be cut. A dependency on
    that line is left out, and so is one whose ``=>`` line may be cut.
    """
    replaceable: str | None = None
    lines = build_info_str.split("\n")
    for index, line in enumerate(lines):
        last, replaceable = replaceable, None
        if index == len(lines) - 1:
            if last and (line.startswith("=>") or line in ("", "=")):
                deps.pop(last, None)
            if line.startswith(("dep ", "=>")):
                break
        if line.startswith("dep "):
            fields = line.removeprefix("dep ").split(" ")
            if fields[0]:
                deps[fields[0]] = _go_module_entry(fields)
                replaceable = fields[0]
        elif line.startswith("=> "):
            if last:
                target = line.removeprefix("=> ").rstrip()
                if GO_DIRECTORY_PATH_RE.match(target):
                    # A directory can have spaces in its name.
                    fields = [target.removesuffix(GO_DEVEL_VERSION).rstrip()]
                else:
                    fields = target.split(" ")
                _apply_go_replacement(last, fields, deps, formulation)
        elif line.startswith("build "):
            key, sep, value = line.removeprefix("build ").partition("=")
            if sep and key:
                formulation[key.replace("-", "")] = value


def parse_go_buildinfo(
    parsed_obj: lief.Binary,
) -> tuple[dict[str, dict[str, str | None]], dict[str, str]]:
    """Parse the go build info blob to extract go dependencies and identity fields.

    The primary read is at the byte level, exactly as go/src/debug/buildinfo
    lays the blob out: the uvarint-length-prefixed toolchain version, then
    the framed modinfo string whose tab-separated ``path``/``mod``/``dep``/
    ``build`` lines are parsed with their field boundaries intact. On ELF
    and Mach-O the dedicated buildinfo section is read whole; on PE the
    magic is searched in the whole ``.data`` section because the modinfo
    string can be far larger than the text window the fallback uses. When
    the blob is unreadable (not a Go binary, truncated, or the pre-1.18
    pointer layout) the NUL-stripped flattened text is scanned for ``dep``
    and ``build`` lines only — ``path`` and ``module`` cannot be recovered
    from flattened text and stay absent rather than arrive concatenated.

    Args:
        parsed_obj (lief.Binary): The parsed object representing the binary.

    Returns:
        tuple(dict[str, str], dict[str, str]): Tuple representing the dependencies and formulation.
    """
    formulation = {}
    deps = {}
    build_info_str: str = ""
    build_info_bytes: bytes = b""
    # Look for specific buildinfo sections for ELF and MachO binaries
    build_info: lief.Section | None = None
    if isinstance(parsed_obj, lief.ELF.Binary):
        build_info = parsed_obj.get_section(".go.buildinfo")
    elif isinstance(parsed_obj, lief.MachO.Binary):
        build_info = parsed_obj.get_section("__go_buildinfo")
    if build_info and build_info.size:
        build_info_bytes = build_info.content.tobytes()
        build_info_str = (
            codecs.decode(build_info.content.tobytes(), encoding="utf-8", errors="replace")
            .replace("\0", "")
            .replace("\ufffd", "")
            .replace("\t", " ")
        ).strip()
        build_info_str = build_info_str.encode("ascii", "ignore").decode("ascii")
    elif isinstance(parsed_obj, lief.PE.Binary):
        # For PE binaries look for .data section
        s: lief.PE.Section = parsed_obj.get_section(".data")
        if s and not isinstance(s, lief.lief_errors):
            section_bytes = s.content.tobytes()
            # The blob is located in the full section: its uvarint length
            # prefixes describe a modinfo string that routinely exceeds the
            # text window, which is kept only for the flattened-text
            # fallback below.
            build_info_bytes = section_bytes
            build_info_str = (
                codecs.decode(
                    section_bytes[: int(s.size / 32)],
                    encoding="ascii",
                    errors="replace",
                )
                .replace("\0", "")
                .replace("\ufffd", "")
                .replace("\t", " ")
            )
    go_version, modinfo_text = _read_go_inline_blob(build_info_bytes)
    if go_version:
        formulation["go_version"] = go_version
    if modinfo_text is not None:
        _parse_go_modinfo(modinfo_text, deps, formulation)
    else:
        _parse_go_buildinfo_text(build_info_str, deps, formulation)

    return deps, formulation


# The two ways a crate of a Rust program is known: the list cargo auditable
# embeds, and the source paths rustc leaves behind.
RUST_EVIDENCE_AUDITABLE = "cargo-auditable"
RUST_EVIDENCE_SOURCE_PATH = "source-path"


def recover_rust_deps_from_panic(parsed_obj: lief.Binary) -> list[dict]:
    """
    Recover Rust dependencies from the source paths in the sections of the binary.

    The list is never complete: a crate leaves a path only when code of it that
    can panic is part of the program.

    Args:
        parsed_obj (lief.Binary): The parsed binary object.

    Returns:
        list: A dictionary for each crate and version with ``name``, ``version``,
            ``purl``, ``evidence`` and the ``source_path`` of the crate's
            directory. ``standard_library`` is set when only the standard
            library uses the crate.
    """
    found: dict[CratePath, None] = {}
    for section in parsed_obj.sections:
        try:
            if section.size == 0:
                continue
            content = section.content.tobytes()
        except Exception:
            continue
        found.update(dict.fromkeys(find_crate_paths(content)))
    detected_deps = []
    for crate in merge_crate_paths(found):
        dep = {
            "name": crate.name,
            "version": crate.version,
            "purl": f"pkg:cargo/{crate.name}@{crate.version}",
            "evidence": [RUST_EVIDENCE_SOURCE_PATH],
            "source_path": crate.path,
        }
        if crate.origin == CrateOrigin.STANDARD_LIBRARY:
            dep["standard_library"] = True
        detected_deps.append(dep)
    return detected_deps


# Upper bound on the decompressed cargo-auditable dependency manifest (ground
# rule 30). The ``.dep-v0`` section is attacker-controlled binary content; a
# real manifest is a few hundred KB at most, so 32 MiB is generous while a
# crafted zlib bomb in that section is refused instead of expanding without
# limit on every ELF/PE/Mach-O parse (CWE-409).
MAX_AUDIT_DECOMPRESSED = 32 * 1024 * 1024


def _decompress_capped(data: bytes, cap: int) -> bytes:
    """zlib-inflate ``data`` but never produce more than ``cap`` bytes.

    Raises ``zlib.error`` when the stream would exceed the cap, so the caller's
    existing ``zlib.error`` handling turns a bomb into the panic-message
    fallback rather than an out-of-memory kill.
    """
    decompressor = zlib.decompressobj()
    out = decompressor.decompress(data, cap)
    if decompressor.unconsumed_tail:
        raise zlib.error("decompressed size exceeds cap")
    return out


def _drop_root_package(packages: list[dict]) -> list[dict]:
    """
    Remove the root crate from cargo-auditable packages.

    Each package's ``dependencies`` are positions in the full list, so they are
    remapped to positions in the returned list. References to the root crate
    are dropped.
    """
    kept = [
        idx
        for idx, pkg in enumerate(packages)
        if isinstance(pkg, dict)
        and "root" not in pkg
        and all(isinstance(pkg.get(key), str) and pkg[key] for key in ("name", "version"))
    ]
    new_index = {old: new for new, old in enumerate(kept)}
    deps = []
    for idx in kept:
        pkg = dict(packages[idx])
        if isinstance(pkg.get("dependencies"), list):
            pkg["dependencies"] = [
                new_index[d] for d in pkg["dependencies"] if isinstance(d, int) and d in new_index
            ]
        deps.append(pkg)
    return deps


def _read_audit_list(parsed_obj: lief.Binary) -> list[dict]:
    """The crates of the list cargo auditable embeds, without the root crate."""
    try:
        audit_data_section = next(
            filter(lambda section: section.name == ".dep-v0", parsed_obj.sections), None
        )
        if audit_data_section is not None and audit_data_section.content:
            json_string = _decompress_capped(
                bytes(audit_data_section.content), MAX_AUDIT_DECOMPRESSED
            )
            audit_data = orjson.loads(json_string)

            if audit_data and audit_data["packages"]:
                return _drop_root_package(audit_data["packages"])
    except (orjson.JSONDecodeError, zlib.error, Exception) as e:
        LOG.debug(f"Failed to parse .dep-v0 section: {e}")
    return []


def parse_rust_buildinfo(parsed_obj: lief.Binary) -> list[dict]:
    """
    Collect the crates of a Rust program.

    The list cargo auditable embeds comes first, so that the positions in its
    ``dependencies`` stay valid. The crates that only the source paths name
    follow: that list leaves out the crates of the standard library, and most
    programs have no list at all. ``evidence`` says for each crate how it is
    known.

    Args:
        parsed_obj (lief.Binary): The parsed object representing the binary.

    Returns:
        list: List representing the dependencies.
    """
    deps = _read_audit_list(parsed_obj)
    for dep in deps:
        dep["evidence"] = [RUST_EVIDENCE_AUDITABLE]
    listed: dict[tuple[str, str], list[dict]] = {}
    for dep in deps:
        listed.setdefault((dep["name"], dep["version"]), []).append(dep)
    for found in recover_rust_deps_from_panic(parsed_obj):
        known = listed.get((found["name"], found["version"]))
        if not known:
            deps.append(found)
            continue
        for dep in known:
            dep["evidence"].append(RUST_EVIDENCE_SOURCE_PATH)
            dep["source_path"] = found["source_path"]
    return deps


# Upper bound on the stored SBOM a GraalVM native image embeds behind the
# global ``sbom`` symbol. The payload is attacker-controlled binary content like
# ``.dep-v0``, so a declared ``sbom_length`` past this cap is refused before any
# read, and inflation is capped at ``MAX_AUDIT_DECOMPRESSED`` (CWE-409). The
# compressed SBOM of a Quarkus application is well under 1 MiB.
MAX_GRAALVM_SBOM_BYTES = MAX_AUDIT_DECOMPRESSED

GRAALVM_SBOM_SYMBOL_NAMES = ("sbom", "_sbom")
GRAALVM_SBOM_LENGTH_SYMBOL_NAMES = ("sbom_length", "_sbom_length")


def _symbol_address(parsed_obj: lief.Binary, names: tuple[str, ...]) -> int | None:
    """The virtual address of the first of ``names`` the binary exports.

    Mach-O spellings carry a leading underscore in the symbol table, so both
    forms are accepted everywhere. A symbol without a usable address is
    treated as absent.
    """
    for name in names:
        try:
            symbol = parsed_obj.get_symbol(name)
        except (AttributeError, TypeError, ValueError) as e:
            LOG.debug(f"Symbol lookup for {name} failed: {e}")
            continue
        address = _parse_address(getattr(symbol, "value", None))
        if address is not None and address > 0:
            return address
    return None


def _content_at(parsed_obj: lief.Binary, address: int, size: int) -> bytes | None:
    """``size`` bytes at the virtual ``address``, or None when unreadable.

    The read must lie inside one mapped region: LIEF serves file bytes for a
    virtual range no segment covers, so a declared length that runs past the
    region holding the symbol would otherwise be answered with whatever follows
    in the file instead of being refused.
    """
    end = _region_end(parsed_obj, address)
    if end is None or address + size > end:
        LOG.debug(f"Read at {address:#x} for {size} bytes is outside a mapped region")
        return None
    try:
        data = bytes(parsed_obj.get_content_from_virtual_address(address, size))
    except (AttributeError, TypeError, ValueError, RuntimeError) as e:
        LOG.debug(f"Read at {address:#x} for {size} bytes failed: {e}")
        return None
    return data if len(data) == size else None


def _region_end(parsed_obj: lief.Binary, address: int) -> int | None:
    """The end of the mapped region that contains ``address``.

    ELF and Mach-O expose loadable segments. A PE has no segments, so its
    sections are used; their virtual addresses are RVAs, on the same scale as
    the export addresses LIEF reports.
    """
    for regions in ("segments", "sections"):
        found = False
        with contextlib.suppress(AttributeError, TypeError):
            for region in getattr(parsed_obj, regions):
                base = _parse_address(getattr(region, "virtual_address", None))
                size = _parse_address(getattr(region, "virtual_size", None))
                if base is None or not size:
                    continue
                found = True
                if base <= address < base + size:
                    return base + size
        if found:
            return None
    return None


def _gunzip_capped(data: bytes, cap: int) -> bytes:
    """gzip-inflate ``data`` but never produce more than ``cap`` bytes.

    Raises ``zlib.error`` when the stream would exceed the cap, the same
    contract ``_decompress_capped`` gives the cargo manifest. The window bits
    name the gzip wrapper (31), not the raw deflate stream the cargo section
    carries.
    """
    decompressor = zlib.decompressobj(wbits=31)
    out = decompressor.decompress(data, cap)
    if decompressor.unconsumed_tail or not decompressor.eof:
        raise zlib.error("decompressed size exceeds cap")
    return out


def parse_graalvm_sbom(parsed_obj: lief.Binary) -> dict | None:
    """
    Read the CycloneDX SBOM a GraalVM native image embeds behind its global
    ``sbom`` and ``sbom_length`` symbols (Quarkus builds with
    ``quarkus.cyclonedx.embedded.enabled`` and Oracle GraalVM's ``--enable-sbom``
    both produce them).

    ``sbom_length`` is an 8-byte little-endian unsigned integer read from its
    own address; the SBOM is the gzip-compressed CycloneDX JSON it counts at the
    ``sbom`` address. Only a JSON object whose ``bomFormat`` is ``CycloneDX`` is
    accepted. Every failure (a missing symbol, a length over the cap or past
    the mapped region, invalid gzip, a bomb over the decompressed cap,
    non-CycloneDX JSON) is logged at debug level and yields None, so a
    malformed binary never stops the parse.

    Args:
        parsed_obj (lief.Binary): The parsed object representing the binary.

    Returns:
        dict | None: The parsed CycloneDX document, None when absent or unreadable.
    """
    try:
        sbom_address = _symbol_address(parsed_obj, GRAALVM_SBOM_SYMBOL_NAMES)
        if sbom_address is None:
            return None
        length_address = _symbol_address(parsed_obj, GRAALVM_SBOM_LENGTH_SYMBOL_NAMES)
        if length_address is None:
            return None
        length_raw = _content_at(parsed_obj, length_address, 8)
        if length_raw is None:
            return None
        sbom_length = int.from_bytes(length_raw, "little", signed=False)
        if not 0 < sbom_length <= MAX_GRAALVM_SBOM_BYTES:
            LOG.debug(f"Embedded SBOM length {sbom_length} is outside the accepted range")
            return None
        payload = _content_at(parsed_obj, sbom_address, sbom_length)
        if payload is None:
            return None
        document = orjson.loads(_gunzip_capped(payload, MAX_AUDIT_DECOMPRESSED))
        if isinstance(document, dict) and document.get("bomFormat") == "CycloneDX":
            return document
        LOG.debug("Embedded SBOM is not a CycloneDX document")
    except Exception as e:
        LOG.debug(f"Failed to parse the embedded GraalVM SBOM: {e}")
    return None


# Mach-O CPU subtype of arm64e (the low 24 bits; the high bits carry the
# ABI64 flag). The distinction matters because only arm64e slices get
# pointer authentication, so an aggregate "PAC: no" over a fat binary that
# contains an arm64e slice would be a confident wrong answer.
CPU_SUBTYPE_ARM64E = 0x2
CPU_SUBTYPE_FLAG_MASK = 0x00FFFFFF


def _parse_address(value) -> int | None:
    """Parse an address that may be an int or a hex/decimal string."""
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip():
        with contextlib.suppress(ValueError):
            return int(value.strip(), 0)
    return None


def _is_synthetic_function_name(name) -> bool:
    """True for the ``sub_<hex>`` names blint synthesises for unnamed code."""
    return bool(name) and bool(MACHO_SYNTHETIC_FUNCTION_NAME_RE.match(str(name)))


def _is_weak_function_name(name) -> bool:
    """True when a name identifies nothing: absent, empty, or ``sub_<hex>``.

    A weak name loses to a real symbol at the same address. lief leaves some
    aggregate entries nameless, so absence has to rank with ``sub_<hex>``
    rather than count as an identity of its own.
    """
    return not name or _is_synthetic_function_name(name)


def _entry_size(entry: dict) -> int:
    """A function entry's size as a non-negative int, 0 when absent."""
    size = entry.get("size")
    return size if isinstance(size, int) and size > 0 else 0


LC_CODE_SIGNATURE_CMD = 0x1D
