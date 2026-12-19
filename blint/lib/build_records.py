"""Build records: what the toolchain wrote about its own build.

Compilers and linkers leave records beside the code: annobin notes
(``.gnu.build.attributes`` notes and, in newer annobin, the strings of
``.annobin.notes``), the ``.GCC.command.line`` section that
``-frecord-gcc-switches`` and ``-frecord-command-line`` fill, the
``DW_AT_producer`` switches and ``DW_AT_language`` of every compile unit
(read through the debug-information reader), the ``.comment`` section,
and the Go build settings blint already parses. This module reads them
and attaches ``metadata["build_records"]`` on ELF binaries.

Every mitigation fact in the summary names where its answer came from:
``record`` (a build record says so), ``code`` (the instructions or
symbols show it), or ``not determined`` (nothing said either way). A
binary with no records reports ``not determined``, never ``off``: only a
record may say a mitigation was absent.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

# The annobin note types of .gnu.build.attributes (annobin-global.h).
_NT_OPEN = 0x100
_NT_FUNC = 0x101
_TYPE_NUMERIC = "*"
_TYPE_STRING = "$"
_TYPE_BOOL_TRUE = "+"
_TYPE_BOOL_FALSE = "!"

# The predefined attribute ids of the GNU build attribute notes (the
# watermark specification): a single byte in the note name, 1 to 8. An
# attribute with a printable name (``FORTIFY``, ``stack_clash``) is named
# by that string instead.
_NUMERIC_NAMES = {
    1: "version",
    2: "stack_prot",
    3: "relro",
    4: "stack_size",
    5: "tool",
    6: "abi",
    7: "pic",
    8: "short_enum",
}

# The annobin string-note codes of .annobin.notes and the fact each maps
# to. GCC writes "CODE:value[ filename]" strings, the value cut at the
# first space. ``CF`` (cf-protection) and ``GW`` (a packed option word, not
# an optimisation level) are deliberately absent: their value encodings
# were not verified against annobin, so no fact is stated from them.
_STRING_NOTE_FACTS = {
    "FL": "fortify",
    "GA": "glibcxx_assertions",
    "PI": "pic",
    "SP": "stack_protector",
    "SC": "stack_clash",
    "SE": "short_enums",
    "FP": "frame_pointer",
    "iS": "i686_stack_realign",
    "aB": "aarch64_bti",
    "aA": "aarch64_abi",
    "pA": "ppc64_abi",
    "xA": "x86_64_abi",
    "PF": "profiling",
}

# GCC's own stack-protector mode numbers (annobin records them raw).
_STACK_PROTECTOR_MODES = {
    0: "none",
    1: "basic",
    2: "all",
    3: "strong",
    4: "explicit",
}

# GCC pic values: 0 static, 1 -fpic, 2 -fPIC, 3 -fpie, 4 -fPIE.
_PIC_VALUES = {
    0: "none",
    1: "independent",
    2: "independent",
    3: "independent",
    4: "independent",
}

# The numeric cf-protection value is not mapped: GCC's own enum
# (CF_NONE 0, CF_BRANCH 1, CF_RETURN 2, CF_FULL 3, plus the CF_SET 4 and
# CF_CHECK 8 flag bits) is known, but how annobin encodes it into its
# notes was not verified, so a note's raw cf-protection value is kept in
# the entry and states no fact. The -fcf-protection switch spelling and
# the GNU property note do state it.

_FORTIFY_RE = re.compile(r"-D_FORTIFY_SOURCE=(\d+)")
_OPT_RE = re.compile(r"^-O(fast|g|s|z|[0-9])?$")
_STACK_PROTECTOR_RES = (
    ("-fstack-protector-strong", "strong"),
    ("-fstack-protector-all", "all"),
    ("-fstack-protector-explicit", "explicit"),
    ("-fstack-protector", "basic"),
    ("-fno-stack-protector", "none"),
)
_CF_PROTECTION_RE = re.compile(r"-fcf-protection(?:=(full|branch|return|none))?$")
_AUTO_VAR_INIT_RE = re.compile(r"-ftrivial-auto-var-init=(zero|pattern|uninitialized)$")
_FLEX_ARRAYS_RE = re.compile(r"-fstrict-flex-arrays=(\d+)$")
_PIC_RES = (
    ("-fPIE", "PIE"),
    ("-fpie", "pie"),
    ("-fPIC", "PIC"),
    ("-fpic", "pic"),
    ("-fno-pie", "none"),
    ("-fno-pic", "none"),
)

# The switches GCC expands -fhardened into (GCC manual, -fhardened). A
# producer or command line that names -fhardened itself is a record; the
# constituent set alone is not reported, because distributions add and
# drop pieces of the set.
_HARDENED_CONSTITUENTS = (
    "-D_FORTIFY_SOURCE=3",
    "-D_GLIBCXX_ASSERTIONS",
    "-ftrivial-auto-var-init=zero",
    "-fstack-protector-strong",
    "-fstack-clash-protection",
    "-fcf-protection=full",
)


def _fact(value: Any, source: str, origin: str | None = None, detail: Any | None = None) -> dict:
    """One summary fact: the value and where the answer came from."""
    entry: dict[str, Any] = {"value": value, "source": source}
    if origin:
        entry["origin"] = origin
    if detail is not None:
        entry["detail"] = detail
    return entry


def _not_determined() -> dict:
    return _fact(None, "not determined")


def _section_name(section: Any) -> str:
    """A section's name as text; LIEF hands back bytes for names that are not UTF-8."""
    name = getattr(section, "name", "")
    if isinstance(name, (bytes, bytearray)):
        return bytes(name).decode("utf-8", "replace")
    return name if isinstance(name, str) else str(name or "")


def _section_bytes(section: Any) -> bytes:
    """A section's content, empty when LIEF cannot read it."""
    try:
        return section.content.tobytes()
    except Exception:
        return b""


def _elf_layout(parsed_obj: Any) -> tuple[int, str]:
    """The ELF class's address size in bytes and the file's byte order."""
    import lief

    addr_size, order = 8, "little"
    try:
        header = parsed_obj.header
        if header.identity_class == lief.ELF.Header.CLASS.ELF32:
            addr_size = 4
        if header.identity_data == lief.ELF.Header.ELF_DATA.MSB:
            order = "big"
    except Exception:
        pass
    return addr_size, order


def read_annobin_notes(parsed_obj: Any) -> dict | None:
    """The annobin notes of an ELF, from both note sections.

    ``.gnu.build.attributes`` (and its suffixed variants) holds the
    classic notes: one per range, its name ``GA`` followed by the type
    character and the attribute, its description empty or the start and
    end addresses the note covers. ``.annobin.notes`` holds the newer
    strings, ``CODE:value`` with an optional file name, deduplicated by
    the linker. LIEF's note parser cannot read the build-attribute
    layout, so the section bytes are parsed here directly, in the file's
    byte order and with its class's address size.
    """
    import lief

    if not isinstance(parsed_obj, lief.ELF.Binary):
        return None
    addr_size, order = _elf_layout(parsed_obj)
    classic: list[dict] = []
    for section in parsed_obj.sections:
        if not _section_name(section).startswith(".gnu.build.attributes"):
            continue
        align = 8 if getattr(section, "alignment", 4) == 8 else 4
        classic.extend(
            _parse_classic_notes(
                _section_bytes(section), addr_size=addr_size, byteorder=order, align=align
            )
        )
    strings: list[dict] = []
    for section in parsed_obj.sections:
        if _section_name(section) != ".annobin.notes":
            continue
        for raw in _section_bytes(section).split(b"\0"):
            if raw:
                strings.append(_parse_string_note(raw.decode("ascii", "replace")))
    if not classic and not strings:
        return None
    notes: dict[str, Any] = {}
    if classic:
        notes["notes"] = classic
        notes["note_count"] = len(classic)
    if strings:
        notes["string_notes"] = strings
    return notes


def _parse_classic_notes(
    data: bytes, *, addr_size: int = 8, byteorder: str = "little", align: int = 4
) -> list[dict]:
    """The classic ``GA<type><attribute>`` notes, one entry per note.

    The note header words (name size, description size, type) are in the
    file's byte order, and the name and description are padded to the
    section's note alignment. A note that does not fit in the section
    ends the walk.
    """
    parsed: list[dict] = []
    offset = 0
    mask = align - 1
    while offset + 12 <= len(data):
        namesz = int.from_bytes(data[offset : offset + 4], byteorder)
        descsz = int.from_bytes(data[offset + 4 : offset + 8], byteorder)
        note_type = int.from_bytes(data[offset + 8 : offset + 12], byteorder)
        offset += 12
        if namesz > len(data) - offset:
            break
        name = data[offset : offset + namesz]
        offset += (namesz + mask) & ~mask
        if descsz > len(data) - offset:
            break
        desc = data[offset : offset + descsz]
        offset += (descsz + mask) & ~mask
        entry = _decode_classic_note(name, note_type, desc, addr_size, byteorder)
        if entry is not None:
            parsed.append(entry)
    return parsed


def _decode_classic_note(
    name: bytes,
    note_type: int,
    desc: bytes,
    addr_size: int = 8,
    byteorder: str = "little",
) -> dict | None:
    """One build-attribute note as a record entry, None when unrecognised.

    The name is ``GA``, a type character (``*`` numeric, ``$`` string,
    ``+`` boolean true, ``!`` boolean false), then the attribute: one of
    the predefined ids as a single byte 1 to 8, or a name that ends at a
    NUL. A numeric note carries its value as little-endian bytes after
    the attribute, a string note its text; the name field ends with one
    NUL. The description is empty or the start and end addresses of the
    range the note covers, each of the ELF class's address size.
    """
    if len(name) < 3 or not name.startswith(b"GA"):
        return None
    try:
        type_char = chr(name[2])
    except ValueError:
        return None
    if type_char not in (_TYPE_NUMERIC, _TYPE_STRING, _TYPE_BOOL_TRUE, _TYPE_BOOL_FALSE):
        return None
    body = name[3:]
    if body.endswith(b"\0"):
        body = body[:-1]
    if not body:
        return None
    attribute: str
    rest: bytes
    if 1 <= body[0] <= max(_NUMERIC_NAMES):
        attribute = _NUMERIC_NAMES[body[0]]
        rest = body[1:]
    elif type_char in (_TYPE_BOOL_TRUE, _TYPE_BOOL_FALSE):
        attribute, rest = body.decode("utf-8", "replace"), b""
    else:
        raw_name, _, rest = body.partition(b"\0")
        attribute = raw_name.decode("utf-8", "replace")
    if not attribute or not attribute.isprintable():
        return None
    entry: dict[str, Any] = {
        "type": {_NT_OPEN: "open", _NT_FUNC: "func"}.get(note_type, hex(note_type)),
        "name": attribute,
    }
    if len(desc) == 2 * addr_size:
        low = int.from_bytes(desc[:addr_size], byteorder)
        high = int.from_bytes(desc[addr_size:], byteorder)
        entry["ranges"] = [f"{low:#x}-{high:#x}"]
    if type_char == _TYPE_NUMERIC:
        entry["kind"] = "numeric"
        entry["setting"] = attribute
        entry["value"] = int.from_bytes(rest, "little")
    elif type_char == _TYPE_BOOL_TRUE:
        entry["kind"] = "bool"
        entry["value"] = True
    elif type_char == _TYPE_BOOL_FALSE:
        entry["kind"] = "bool"
        entry["value"] = False
    else:
        entry["kind"] = "string"
        entry["value"] = rest.split(b"\0")[0].decode("utf-8", "replace")
    return entry


def _parse_string_note(text: str) -> dict:
    """One ``CODE:value[ filename]`` string note as a record entry.

    The version notes (``AV``, ``RV``, ``BV``, ``PN``) carry free text
    with spaces in it, so the file-name split applies only to the
    settings codes, whose values are single tokens.
    """
    code, _, rest = text.partition(":")
    if code in ("AV", "RV", "BV", "PN"):
        value, location = rest, ""
    else:
        value = rest.split(" ", 1)[0] if rest else ""
        location = rest[len(value) :].strip() if rest and " " in rest else ""
    entry: dict[str, Any] = {
        "code": code,
        "value": value,
        "fact": _STRING_NOTE_FACTS.get(code),
    }
    if location:
        entry["file"] = location
    return entry


def read_gcc_command_lines(parsed_obj: Any) -> list[str]:
    """The recorded command lines of ``-frecord-gcc-switches``.

    GCC writes one NUL-terminated string per compilation, holding that
    compilation's switches separated by spaces, and the linker merges
    identical strings. Each string is one record: the lines are kept
    apart so that the switches of different compilations never cancel
    each other.
    """
    import lief

    if not isinstance(parsed_obj, lief.ELF.Binary):
        return []
    lines: list[str] = []
    for candidate in parsed_obj.sections:
        if _section_name(candidate) != ".GCC.command.line":
            continue
        for part in _section_bytes(candidate).split(b"\0"):
            text = part.decode("utf-8", "replace").strip()
            if text and text not in lines:
                lines.append(text)
    return lines


def read_gcc_command_line(parsed_obj: Any) -> str | None:
    """The switches of ``-frecord-gcc-switches`` / ``-frecord-command-line``.

    The recorded command lines joined with spaces, for display; the
    summary reads them one by one (see ``read_gcc_command_lines``).
    """
    lines = read_gcc_command_lines(parsed_obj)
    return " ".join(lines) if lines else None


def read_comment(parsed_obj: Any) -> str | None:
    """The compiler and linker identity strings of ``.comment``."""
    import lief

    if not isinstance(parsed_obj, lief.ELF.Binary):
        return None
    section = None
    for candidate in parsed_obj.sections:
        if _section_name(candidate) == ".comment":
            section = candidate
            break
    if section is None:
        return None
    text = _section_bytes(section).decode("utf-8", "replace")
    parts = [part.strip() for part in text.split("\0") if part.strip()]
    return " | ".join(parts) or None


def producer_switches(producer: str | None) -> dict[str, str]:
    """The hardening switches one ``DW_AT_producer`` or command line records.

    GCC appends its important switches to the producer string, clang
    with ``-grecord-command-line``; both print them space-separated
    after the compiler identity, so a token scan is enough. The tokens
    are read in order, the way the compiler reads its command line: the
    last switch of a kind wins, ``-U`` cancels an earlier ``-D`` of the
    same macro, and a ``-fno-`` form cancels its positive form. A bare
    ``-O`` is ``-O1``.
    """
    found: dict[str, str] = {}
    if not producer:
        return found
    for token in producer.split():
        if not token.startswith("-"):
            continue
        if match := _FORTIFY_RE.match(token):
            found["fortify"] = match.group(1)
        elif token == "-D_FORTIFY_SOURCE":
            found["fortify"] = "1"
        elif token == "-U_FORTIFY_SOURCE":
            found["fortify"] = "0"
        elif token == "-D_GLIBCXX_ASSERTIONS" or token.startswith("-D_GLIBCXX_ASSERTIONS="):
            found["glibcxx_assertions"] = "true"
        elif token == "-U_GLIBCXX_ASSERTIONS":
            found["glibcxx_assertions"] = "false"
        elif token == "-fhardened":
            found["hardened"] = "true"
        elif token == "-fno-hardened":
            found["hardened"] = "false"
        elif token == "-fstack-clash-protection":
            found["stack_clash"] = "true"
        elif token == "-fno-stack-clash-protection":
            found["stack_clash"] = "false"
        elif match := _CF_PROTECTION_RE.match(token):
            found["cf_protection"] = match.group(1) or "full"
        elif match := _AUTO_VAR_INIT_RE.match(token):
            found["auto_var_init"] = match.group(1)
        elif match := _FLEX_ARRAYS_RE.match(token):
            found["flex_arrays"] = match.group(1)
        elif match := _OPT_RE.match(token):
            found["optimization"] = match.group(1) or "1"
        else:
            for pattern, mode in _STACK_PROTECTOR_RES:
                if token == pattern:
                    found["stack_protector"] = mode
                    break
            else:
                for pattern, pic in _PIC_RES:
                    if token == pattern:
                        # The flag spelling stays in the record; the fact
                        # is whether the code is position-independent,
                        # which every positive spelling of the flag means.
                        found["pic"] = "none" if pic == "none" else "independent"
                        break
    return found


def _records_from_compile_units(units: list[dict]) -> list[dict]:
    """Per-compile-unit records: language, producer and its switches."""
    from blint.lib.languages import DWARF_LANGUAGE_CODE_MAP

    records: list[dict] = []
    for unit in units:
        producer = str(unit.get("producer") or "") or None
        code = unit.get("language_code")
        language = unit.get("language")
        if isinstance(code, int):
            language = DWARF_LANGUAGE_CODE_MAP.get(code, language)
        record: dict[str, Any] = {
            "name": unit.get("name"),
            "language": language,
        }
        if unit.get("language_code") is not None:
            record["language_code"] = unit.get("language_code")
        if producer:
            record["producer"] = producer
            record["switches"] = producer_switches(producer)
        records.append(record)
    return records


def _string_note_facts(notes: dict | None) -> dict[str, dict[str, int]]:
    """The settings the string notes state, keyed by fact then value.

    The raw note values are mapped to their settings the way the notes
    spell them: GCC's stack-protector mode number to its name and the
    pic type to its flag spelling.
    """
    counts: dict[str, dict[str, int]] = {}
    if not notes:
        return {}
    for note in notes.get("string_notes", []):
        fact = note.get("fact")
        value = str(note.get("value") or "")
        if not fact or value == "":
            continue
        if fact == "stack_protector" and value.isdigit():
            value = _STACK_PROTECTOR_MODES.get(int(value), value)
        elif fact == "pic" and value.isdigit():
            value = _PIC_VALUES.get(int(value), value)
        elif fact == "stack_clash" and value.isdigit():
            value = "true" if value == "1" else "false"
        elif fact == "glibcxx_assertions":
            # "-1" is "not seen", which is no record either way.
            if value == "-1":
                continue
            value = {"1": "true", "0": "false"}.get(value, value)
        counts.setdefault(fact, {})
        counts[fact][value] = counts[fact].get(value, 0) + 1
    return counts


_CLASSIC_FACTS = {
    "stack_prot": "stack_protector",
    "FORTIFY": "fortify",
    "pic": "pic",
    "stack_clash": "stack_clash",
    "GLIBCXX_ASSERTIONS": "glibcxx_assertions",
}


def _classic_note_facts(notes: dict | None) -> dict[str, dict[str, int]]:
    """The settings the classic numeric and bool notes state.

    A value that does not map to a known setting states nothing.
    """
    counts: dict[str, dict[str, int]] = {}
    if not notes:
        return {}
    for note in notes.get("notes", []):
        fact = _CLASSIC_FACTS.get(note.get("setting") or note.get("name") or "")
        kind = note.get("kind")
        value = note.get("value")
        if not fact or value is None:
            continue
        text: str | None = None
        if kind == "bool" and fact in ("stack_clash", "glibcxx_assertions"):
            text = "true" if value else "false"
        elif kind == "numeric":
            if fact == "stack_protector":
                text = _STACK_PROTECTOR_MODES.get(value)
            elif fact == "fortify":
                text = str(value) if 0 <= value <= 3 else None
            elif fact == "pic":
                text = _PIC_VALUES.get(value)
            elif value in (0, 1):
                text = "true" if value else "false"
        if text is None:
            continue
        counts.setdefault(fact, {})
        counts[fact][text] = counts[fact].get(text, 0) + 1
    return counts


def _x86_property_note(parsed_obj: Any) -> dict[str, bool] | None:
    """The CET bits of the x86 GNU property note, None when it is absent.

    A note that exists and carries neither bit (many carry only the ISA
    level) is a record: the linker ANDs the feature bits of every input
    and writes the result, so the linked output enables nothing. No note
    at all is no record, and nor is a property note on another
    architecture.
    """
    import lief

    if not isinstance(parsed_obj, lief.ELF.Binary):
        return None
    machine = str(parsed_obj.header.machine_type).upper()
    if "X86_64" not in machine and "I386" not in machine:
        return None
    found = False
    ibt = shstk = False
    try:
        for note in parsed_obj.notes:
            if "GNU_PROPERTY" not in str(getattr(note, "type", "")):
                continue
            found = True
            for prop in note.properties:
                if "X86_FEATURE" not in str(getattr(prop, "type", "")):
                    continue
                for _flag, feature in prop.features:
                    token = str(feature).rsplit(".", 1)[-1].strip().upper()
                    if token == "IBT":
                        ibt = True
                    elif token == "SHSTK":
                        shstk = True
    except Exception:
        return None
    return {"ibt": ibt, "shstk": shstk} if found else None


def _stated_value(
    answers: dict[str, dict[str, int]],
) -> tuple[str | None, list[str], dict[str, list[str]] | None]:
    """The one value every record states, the origins stating it, and any conflict.

    ``(value, origins, None)`` when every record agrees, ``(None, [],
    {value: origins})`` when two records state different values, and
    ``(None, [], None)`` when no record speaks.
    """
    values: dict[str, list[str]] = {}
    for origin, counts in answers.items():
        for value in counts:
            values.setdefault(value, []).append(origin)
    if not values:
        return None, [], None
    if len(values) == 1:
        value, origins = next(iter(values.items()))
        return value, origins, None
    return None, [], values


def summarize_facts(
    metadata: dict,
    *,
    annobin: dict | None,
    command_line: str | None,
    unit_records: list[dict],
    disassembly_facts: dict | None,
    command_lines: list[str] | None = None,
    property_note: dict[str, bool] | None = None,
) -> dict:
    """The per-binary summary: one entry per mitigation, with its source.

    A fact carries a value only when every record that speaks to it
    agrees. Records that state different values leave the fact ``not
    determined`` with the values and the records that stated them under
    ``detail.conflicting_values``; no record at all also leaves it ``not
    determined``, never ``off``. ``disassembly_facts`` carries the
    code-derived answers the disassembly pass computed
    (``stack_clash_status``, ``pattern_init``); None when the run
    disassembled nothing. ``command_lines`` holds each recorded
    ``.GCC.command.line`` string (``command_line`` is their joined
    display form); ``property_note`` the x86 GNU property note's CET
    bits, None when the note is absent.
    """
    if command_lines is None:
        command_lines = [command_line] if command_line else []
    string_counts = _string_note_facts(annobin)
    classic_counts = _classic_note_facts(annobin)

    def count_switches(records: list[dict[str, str]]) -> dict[str, dict[str, int]]:
        counted: dict[str, dict[str, int]] = {}
        for switches in records:
            for key, value in switches.items():
                counted.setdefault(key, {})
                counted[key][value] = counted[key].get(value, 0) + 1
        return counted

    switch_counts = count_switches([record.get("switches") or {} for record in unit_records])
    line_counts = count_switches([producer_switches(line) for line in command_lines])
    note_counts: dict[str, dict[str, int]] = {}
    if property_note is not None:
        ibt, shstk = property_note.get("ibt"), property_note.get("shstk")
        level = (
            "full" if ibt and shstk else "branch" if ibt else "return" if shstk else "none"
        )
        note_counts["cf_protection"] = {level: 1}
    sources: dict[str, dict[str, dict[str, int]]] = {
        "annobin_strings": string_counts,
        "annobin_notes": classic_counts,
        "gcc_command_line": line_counts,
        "producer_switches": switch_counts,
        "gnu_property_note": note_counts,
    }

    def merged(fact: str) -> dict[str, dict[str, int]]:
        counts: dict[str, dict[str, int]] = {}
        for name, source in sources.items():
            if source.get(fact):
                counts[name] = source[fact]
        return counts

    def stated(fact: str) -> tuple[str | None, list[str], dict | None]:
        return _stated_value(merged(fact))

    def conflicted(conflict: dict) -> dict:
        return _fact(None, "not determined", detail={"conflicting_values": conflict})

    def record_fact(
        fact: str, convert: Any = None, fallback: Any = None
    ) -> dict:
        """The fact from the records, else the code's fallback, else not determined."""
        value, origins, conflict = stated(fact)
        if conflict:
            return conflicted(conflict)
        if value is None:
            return fallback() if fallback else _not_determined()
        result = convert(value) if convert else value
        detail = {"origins": origins} if len(origins) > 1 else None
        return _fact(result, "record", origins[0], detail)

    def as_bool(value: str) -> bool | str:
        return {"true": True, "false": False}.get(value, value)

    facts: dict[str, dict] = {}
    facts["fortify"] = record_fact("fortify", lambda v: int(v) if v.isdigit() else v)

    def canary_code() -> dict:
        if metadata.get("has_canary"):
            return _fact("present", "code", "canary_symbols")
        return _not_determined()

    facts["stack_protector"] = record_fact("stack_protector", fallback=canary_code)

    code_clash = (disassembly_facts or {}).get("stack_clash_status")

    def clash_code() -> dict:
        if code_clash in ("protected", "partial"):
            return _fact(True, "code", f"probe_{code_clash}")
        return _not_determined()

    facts["stack_clash"] = record_fact("stack_clash", as_bool, clash_code)
    facts["cf_protection"] = record_fact("cf_protection")
    facts["pic"] = record_fact("pic")
    facts["pie"] = _pie_fact(metadata)
    facts["glibcxx_assertions"] = record_fact("glibcxx_assertions", as_bool)

    pattern_init = (disassembly_facts or {}).get("pattern_init")

    def pattern_code() -> dict:
        if pattern_init:
            return _fact("pattern", "code", "pattern_stores")
        return _not_determined()

    facts["auto_var_init"] = record_fact("auto_var_init", fallback=pattern_code)
    facts["flex_arrays"] = record_fact("flex_arrays")
    facts["hardened"] = record_fact("hardened", as_bool)
    facts["optimization"] = record_fact("optimization")

    compilers = []
    for record in unit_records:
        producer = record.get("producer")
        if producer:
            compilers.append(producer)
    summary: dict[str, Any] = {"facts": facts}
    if command_line:
        summary["gcc_command_line"] = command_line
    if compilers:
        summary["producer_compilers"] = sorted(set(compilers))
    # Records that disagree with each other are listed, never silently
    # resolved: a summary value is stated only when every record that
    # names the fact carries the same value.
    conflicts: dict[str, dict[str, dict[str, int]]] = {}
    for fact in (
        "fortify",
        "stack_protector",
        "stack_clash",
        "cf_protection",
        "pic",
        "glibcxx_assertions",
        "auto_var_init",
        "flex_arrays",
        "hardened",
        "optimization",
    ):
        if stated(fact)[2]:
            conflicts[fact] = merged(fact)
    if conflicts:
        summary["conflicts"] = conflicts
    return summary


def _pie_fact(metadata: dict) -> dict:
    """Whether the image is a position-independent executable.

    Stated only from the linker's own answer (``is_pie``). A shared
    object is not an executable, so it is neither PIE nor non-PIE.
    """
    is_pie = metadata.get("is_pie")
    if not isinstance(is_pie, bool):
        return _not_determined()
    if is_pie:
        return _fact(True, "record", "elf_type")
    elf_type = str(metadata.get("elf_type") or "").upper()
    if elf_type.endswith("EXEC"):
        return _fact(False, "record", "elf_type")
    return _not_determined()


def attach_build_records(
    metadata: dict, parsed_obj: Any, exe_file: str, disassembly_facts: dict | None = None
) -> None:
    """Attach ``metadata["build_records"]`` on an ELF binary.

    Reads the annobin sections, ``.GCC.command.line``, ``.comment`` and
    the compile units' producer strings and languages. The compile units
    come from ``metadata["compile_units"]`` when the run holds debug
    information, and otherwise from a units-only read of the debug
    information itself, which touches only the unit headers.
    ``disassembly_facts`` carries the code-derived answers the
    disassembly pass computed; it is absent when nothing was
    disassembled.
    """
    import lief

    if not isinstance(parsed_obj, lief.ELF.Binary):
        return
    annobin = read_annobin_notes(parsed_obj)
    command_lines = read_gcc_command_lines(parsed_obj)
    command_line = " ".join(command_lines) if command_lines else None
    comment = read_comment(parsed_obj)
    property_note = _x86_property_note(parsed_obj)
    units = metadata.get("compile_units") or []
    if not units:
        units = _read_units_only(exe_file)
    unit_records = _records_from_compile_units(units)
    if not annobin and not command_line and not unit_records and property_note is None:
        # Nothing records anything: say so rather than reporting facts
        # from nothing. The summary keeps only the header facts, whose
        # values are "not determined".
        summary = summarize_facts(
            metadata, annobin=None, command_line=None, unit_records=[], disassembly_facts=None
        )
        metadata["build_records"] = {
            "sources": [],
            "summary": summary,
        }
        return
    sources = []
    if annobin:
        sources.append("annobin_notes")
    if command_line:
        sources.append("gcc_command_line")
    if comment:
        sources.append("comment")
    if unit_records:
        sources.append("dwarf_producers")
    if property_note is not None:
        sources.append("gnu_property_note")
    go = metadata.get("go_formulation") or {}
    go_settings = {
        key: go[key]
        for key in ("race", "msan", "asan", "buildmode", "CGO_ENABLED", "compiler")
        if key in go
    }
    if go_settings:
        sources.append("go_build_settings")
    metadata["build_records"] = {
        "sources": sources,
        "annobin": annobin,
        "compile_units": unit_records,
        "go_build_settings": go_settings or None,
        "summary": summarize_facts(
            metadata,
            annobin=annobin,
            command_line=command_line,
            unit_records=unit_records,
            disassembly_facts=disassembly_facts,
            command_lines=command_lines,
            property_note=property_note,
        ),
    }


def _read_units_only(exe_file: str) -> list[dict]:
    """The compile units' language and producer, from the debug info only.

    A producer that comes back as an integer is a reference into the
    string pool of a dwz alternate file (``DW_FORM_GNU_strp_alt``), the
    form Fedora's dwz-compressed debuginfo uses. The alternate file is
    named by ``.gnu_debugaltlink`` beside the debug file; when it is
    present the producer is read from its ``.debug_str`` at that
    offset, and when it is not the producer is left unset.
    """
    try:
        from blint.lib.debuginfo.reader import read_debug_info

        info = read_debug_info(exe_file, units_only=True)
    except Exception:
        return []
    if info is None or getattr(info, "status", "") not in ("ok", "partial"):
        return []
    try:
        units = list(info.compile_units_as_dicts())
    except Exception:
        return []
    alt_strings = None
    for unit in units:
        producer = unit.get("producer")
        if isinstance(producer, int):
            offset, as_int = producer, True
        elif isinstance(producer, str) and producer.isdigit():
            # The reader stringifies unresolvable attribute values, so an
            # all-digits producer is the same reference as an int one.
            offset, as_int = int(producer), True
        else:
            continue
        if alt_strings is None:
            alt_strings = _alt_debug_strings(exe_file) or b""
        if alt_strings and 0 <= offset < len(alt_strings):
            end = alt_strings.find(b"\0", offset)
            if end < 0:
                end = len(alt_strings)
            unit["producer"] = alt_strings[offset:end].decode("utf-8", "replace")
        elif as_int:
            unit["producer"] = None
    return units


def _alt_debug_roots(exe_file: str) -> list[Path]:
    """The directories a ``.gnu_debugaltlink`` target may live under.

    The directory of the file itself, and the ``.dwz`` directory of the
    debug tree the file sits in (``/usr/lib/debug/.dwz``, reached from
    ``/usr/lib/debug/.build-id/ab/cdef.debug`` as ``../../.dwz/name``).
    """
    exe_dir = Path(exe_file).resolve().parent
    roots = [exe_dir]
    for ancestor in (exe_dir, *exe_dir.parents):
        if ancestor.name == "debug":
            roots.append(ancestor / ".dwz")
            break
    return roots


def _alt_debug_path(exe_file: str, alt_name: str) -> Path | None:
    """The alternate file a link names, None when the link leaves its tree.

    The link is data from the binary: an absolute path, a drive path or a
    relative path that climbs out of the allowed directories is refused,
    both as written and after symlinks are resolved.
    """
    import ntpath
    import os

    if not alt_name or "\0" in alt_name:
        return None
    if os.path.isabs(alt_name) or ntpath.isabs(alt_name) or "\\" in alt_name:
        return None
    roots = _alt_debug_roots(exe_file)
    candidate = Path(os.path.normpath(Path(exe_file).resolve().parent / alt_name))

    def inside(path: Path) -> bool:
        return any(path == root or root in path.parents for root in roots)

    if not inside(candidate):
        return None
    try:
        real = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    resolved_roots = []
    for root in roots:
        try:
            resolved_roots.append(root.resolve())
        except (OSError, RuntimeError):
            resolved_roots.append(root)
    if not any(real == root or root in real.parents for root in resolved_roots):
        return None
    return real if real.is_file() else None


def _alt_debug_strings(exe_file: str) -> bytes | None:
    """The ``.debug_str`` contents of the dwz alternate file, when linked.

    ``.gnu_debugaltlink`` holds the alternate file's path, a NUL and the
    alternate file's build-id. The file is used only when the path stays
    inside the allowed directories (see ``_alt_debug_path``) and the
    build-id of the file found is the one the link names, so a stale or
    planted file is never read as the string pool.
    """
    import lief

    try:
        parsed = lief.parse(exe_file)
        if parsed is None:
            return None
        section = None
        for candidate in parsed.sections:
            if _section_name(candidate) == ".gnu_debugaltlink":
                section = candidate
                break
        if section is None:
            return None
        data = _section_bytes(section)
        name_end = data.find(b"\0")
        if name_end <= 0:
            return None
        alt_name = data[:name_end].decode("utf-8", "replace")
        wanted_id = bytes(data[name_end + 1 :])
    except Exception:
        return None
    if not wanted_id:
        return None
    alt_path = _alt_debug_path(exe_file, alt_name)
    if alt_path is None:
        return None
    try:
        from elftools.elf.elffile import ELFFile

        with open(alt_path, "rb") as handle:
            elf = ELFFile(handle)
            note_section = elf.get_section_by_name(".note.gnu.build-id")
            found_id = None
            if note_section is not None:
                for note in note_section.iter_notes():
                    if note["n_type"] == "NT_GNU_BUILD_ID":
                        found_id = bytes.fromhex(note["n_desc"])
                        break
            if found_id != wanted_id:
                return None
            pool = elf.get_section_by_name(".debug_str")
            if pool is None:
                return None
            return pool.data()
    except Exception:
        return None
