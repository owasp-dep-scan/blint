"""Tests for the call-site constant-argument metadata block.

Three layers:

- Unit tests over synthetic function metadata pin the block builder's
  aggregation contract: one entry per distinct (callee, argument, value)
  triple, unresolved callees counted but never exported, every cap named in
  the coverage counters when it trips, and a resolver seam for pointing a
  constant at the string it names.
- The driver_ioctl block path: codes read from the block match the codes the
  per-function recovery produces for the same sites, so the two sources
  cannot drift.
- The capability rule reads the block and names *what* reaches a resolved
  call: which path, which algorithm, which port.
"""

import pytest

from blint.lib.absint import (
    MAX_CALLSITE_ARGUMENT_ENTRIES,
    analyze_call_site_arguments,
    decode_pointer_string,
)
from blint.lib.driver_ioctl import collect_client_ioctls


def _deviceioctl_func(assembly: str, name: str = "sub_1400") -> dict:
    lines = assembly.split("\n")
    return {
        "name": name,
        "address": "0x1400",
        "assembly": assembly,
        "instruction_count": len(lines),
        "cfg": {"blocks": [{"instructions": len(lines)}], "edges": []},
        "direct_call_targets": [
            {
                "target_name": "KERNEL32.dll::DeviceIoControl",
                "raw_operand": "qword ptr [rip + 4096]",
                "kind": "indirect_hint",
            }
        ],
    }


# ---------------------------------------------------------------------------
# The block builder.
# ---------------------------------------------------------------------------


def test_block_aggregates_distinct_triples_with_citations():
    functions = {
        "0x1400::a": _deviceioctl_func(
            "mov edx, 2201297921\ncall qword ptr [rip + 4096]",
            name="a",  # 0x83352401
        ),
        "0x1500::b": _deviceioctl_func(
            "mov edx, 2201297921\ncall qword ptr [rip + 4096]",
            name="b",  # same code
        ),
        "0x1600::c": _deviceioctl_func(
            "mov edx, 2201297937\ncall qword ptr [rip + 4096]",
            name="c",  # 0x83352411
        ),
    }
    entries, coverage = analyze_call_site_arguments(functions, "x86_64-pc-windows-msvc", "PE")
    assert coverage["functions_dataflow"] == 3
    assert coverage["entries"] == len(entries) == 2
    by_value = {entry["value"]: entry for entry in entries}
    assert set(by_value) == {0x83352401, 0x83352411}
    # The repeated code cites both functions and counts both sites.
    assert by_value[0x83352401]["functions"] == ["a", "b"]
    assert by_value[0x83352401]["site_count"] == 2
    # Every entry can be checked against the disassembly it came from.
    assert by_value[0x83352401]["example"]["function"] == "a"
    assert by_value[0x83352401]["example"]["instruction"].startswith("call")
    # Win64 argument position 1 is edx.
    assert by_value[0x83352401]["argument"] == 1
    assert by_value[0x83352401]["callee"] == "KERNEL32.dll::DeviceIoControl"


def test_unresolved_callees_are_counted_never_exported():
    functions = {
        "0x1400::a": _deviceioctl_func("mov edx, 2201297921\ncall qword ptr [rip + 4096]"),
    }
    functions["0x1400::a"]["direct_call_targets"] = []
    entries, coverage = analyze_call_site_arguments(functions, "x86_64-pc-windows-msvc", "PE")
    assert entries == []
    # The constants existed and the recovery saw them: named, not hidden.
    assert coverage["records_unresolved_callee"] == 1


def test_degradation_methods_are_named_in_coverage():
    functions = {
        "0x1400::no_cfg": {"name": "no_cfg", "assembly": "nop"},
        "0x1500::skipped": {"name": "skipped"},
    }
    _, coverage = analyze_call_site_arguments(functions, "x86_64-pc-windows-msvc", "PE")
    assert coverage["functions_no_cfg"] == 1
    assert coverage["functions_skipped"] == 1
    assert coverage["functions_dataflow"] == 0


def test_per_function_cap_is_named(monkeypatch):
    monkeypatch.setattr("blint.lib.absint.MAX_CALLSITE_ENTRIES_PER_FUNCTION", 2)
    # One function carrying five distinct constants at five call sites
    # contributes only the first two, and the cap is named with it in it.
    assembly = "\n".join(
        f"mov edx, {2201297921 + index}\ncall qword ptr [rip + 4096]" for index in range(5)
    )
    one_function = {"0x1400::bloated": _deviceioctl_func(assembly, name="bloated")}
    entries, coverage = analyze_call_site_arguments(one_function, "x86_64-pc-windows-msvc", "PE")
    assert len(entries) == 2
    assert coverage["functions_entries_capped"] == 1
    assert coverage["functions_entries_capped_names"] == ["bloated"]

    # The same constants spread across five functions never hit the cap.
    spread = {
        f"0x{1400 + index:x}::f{index}": _deviceioctl_func(
            f"mov edx, {2201297921 + index}\ncall qword ptr [rip + 4096]",
            name=f"f{index}",
        )
        for index in range(5)
    }
    entries, coverage = analyze_call_site_arguments(spread, "x86_64-pc-windows-msvc", "PE")
    assert len(entries) == 5
    assert coverage["functions_entries_capped"] == 0


def test_binary_cap_trips_and_is_named(monkeypatch):
    functions = {
        f"0x{1400 + index:x}::f{index}": _deviceioctl_func(
            f"mov edx, {2201297921 + index}\ncall qword ptr [rip + 4096]",
            name=f"f{index}",
        )
        for index in range(5)
    }
    entries, coverage = analyze_call_site_arguments(functions, "x86_64-pc-windows-msvc", "PE", max_entries=3)
    assert len(entries) == 3
    assert coverage["entries_truncated"] is True
    assert coverage["max_entries"] == 3


def test_zero_max_entries_disables_the_block():
    functions = {
        "0x1400::a": _deviceioctl_func("mov edx, 2201297921\ncall qword ptr [rip + 4096]")
    }
    entries, coverage = analyze_call_site_arguments(functions, "x86_64-pc-windows-msvc", "PE", max_entries=0)
    assert entries == []
    assert coverage["max_entries"] == 0


def test_resolver_seams_strings_into_entries():
    functions = {
        "0x1400::a": _deviceioctl_func("mov edx, 2201297921\ncall qword ptr [rip + 4096]")
    }
    entries, _ = analyze_call_site_arguments(
        functions,
        "x86_64-pc-windows-msvc",
        "PE",
        resolve_string=lambda value: "0x83352401" if value == 0x83352401 else None,
    )
    assert entries[0]["string"] == "0x83352401"


def test_default_entry_bound_is_exported_and_overridable(monkeypatch):
    monkeypatch.setenv("BLINT_MAX_CALLSITE_ARGUMENTS", "7")
    functions = {
        "0x1400::a": _deviceioctl_func("mov edx, 2201297921\ncall qword ptr [rip + 4096]")
    }
    _, coverage = analyze_call_site_arguments(functions, "x86_64-pc-windows-msvc", "PE")
    assert coverage["max_entries"] == 7
    monkeypatch.delenv("BLINT_MAX_CALLSITE_ARGUMENTS")
    _, coverage = analyze_call_site_arguments(functions, "x86_64-pc-windows-msvc", "PE")
    assert coverage["max_entries"] == MAX_CALLSITE_ARGUMENT_ENTRIES


# ---------------------------------------------------------------------------
# The driver_ioctl block path: one source of truth, no drift.
# ---------------------------------------------------------------------------


def test_collect_client_ioctls_reads_the_block():
    block = [
        {
            "callee": "KERNEL32.dll::DeviceIoControl",
            "argument": 1,
            "value": 0x83352401,
            "site_count": 2,
            "functions": ["IoDispatch", "second_site"],
        },
        # An entry at the wrong argument position, and one with a
        # non-ioctl-looking constant, contribute nothing.
        {
            "callee": "KERNEL32.dll::DeviceIoControl",
            "argument": 0,
            "value": 0x83352405,
            "site_count": 1,
            "functions": ["IoDispatch"],
        },
        {
            "callee": "KERNEL32.dll::DeviceIoControl",
            "argument": 1,
            "value": 4096,
            "site_count": 1,
            "functions": ["IoDispatch"],
        },
    ]
    functions = {
        "0x1400::IoDispatch": {"name": "IoDispatch", "address": "0x1400"},
        "0x1500::second_site": {"name": "second_site", "address": "0x1500"},
    }
    entries = collect_client_ioctls(functions, arch_target="x86_64-pc-windows-msvc", binary_format="PE", call_site_entries=block)
    codes = {entry["code"]: entry for entry in entries}
    assert set(codes) == {"0x83352401"}
    # Each citing function names a real site; the sorted result keeps the first.
    assert codes["0x83352401"]["function"] in {"IoDispatch", "second_site"}


def test_collect_client_ioctls_block_matches_per_function_recovery():
    """Block-driven and recovery-driven results agree for the same sites."""
    assembly = (
        "mov ecx, 409\n"
        "mov edx, 2201297921\n"  # 0x83352401
        "xor r8d, r8d\n"
        "xor r9d, r9d\n"
        "call qword ptr [rip + 4096]"
    )
    functions = {"0x1400::sub_1400": _deviceioctl_func(assembly)}
    from_block = collect_client_ioctls(
        functions,
        binary_format="PE",
        call_site_entries=analyze_call_site_arguments(functions, "x86_64-pc-windows-msvc", "PE")[0],
    )
    from_recovery = collect_client_ioctls(functions, arch_target="x86_64-pc-windows-msvc", binary_format="PE")
    assert [entry["code"] for entry in from_block] == [entry["code"] for entry in from_recovery]


# ---------------------------------------------------------------------------
# The capability rule.
# ---------------------------------------------------------------------------


def _rule_metadata(entries: list[dict]) -> dict:
    return {"call_site_arguments": entries}


def test_capability_rule_names_path_algorithm_and_port():
    from blint.lib.binary_reviews import _evaluate_callsite_constant_arguments

    metadata = _rule_metadata(
        [
            {
                "callee": "KERNEL32.dll::CreateFileW",
                "argument": 0,
                "value": 4198412,
                "string": "\\\\.\\PhysicalDrive0",
                "functions": ["open_device"],
            },
            {
                "callee": "CCCrypt",
                "argument": 1,
                "value": 4,
                "functions": ["crypt"],
                "string": None,
            },
            {
                "callee": "bcrypt.dll::BCryptOpenAlgorithmProvider",
                "argument": 1,
                "value": 4200,
                "string": "SHA1",
                "functions": ["digest"],
            },
            {"callee": "htons", "argument": 0, "value": 8080, "functions": ["bind_port"]},
        ]
    )
    evidence = _evaluate_callsite_constant_arguments(metadata)
    kinds = {item["kind"] for item in evidence}
    assert kinds == {"path", "crypto_algorithm", "port"}
    by_kind = {item["kind"]: item for item in evidence}
    assert by_kind["path"]["path"] == "\\\\.\\PhysicalDrive0"
    assert by_kind["crypto_algorithm"]["algorithm"] in {"RC4", "SHA1"}
    assert by_kind["port"]["port"] == 8080
    # Every item cites where the constant was recovered.
    assert all(item["function"] for item in evidence)


def test_capability_rule_stays_quiet_on_uninterpretable_positions():
    from blint.lib.binary_reviews import _evaluate_callsite_constant_arguments

    metadata = _rule_metadata(
        [
            # Right callee, wrong position: lpFileName is argument 0, so a
            # string sitting in dwShareMode's position is not a path.
            {
                "callee": "CreateFileW",
                "argument": 2,
                "value": 1,
                "string": "x",
                "functions": ["f"],
            },
            # Path callee whose constant resolved to no string.
            {"callee": "CreateFileW", "argument": 0, "value": 42, "functions": ["f"]},
            # Crypto callee whose constant is no documented algorithm.
            {"callee": "CCCrypt", "argument": 1, "value": 12345, "functions": ["f"]},
            # No block at all.
        ][:3]
    )
    assert _evaluate_callsite_constant_arguments(metadata) == []
    assert _evaluate_callsite_constant_arguments({}) == []


def test_capability_rule_is_registered_and_loads():
    """The YAML rule loads with the built-in annotations and dispatches."""
    from blint.config import BlintOptions
    from blint.lib.analysis import initialize_rules, review_rule_sources

    initialize_rules(BlintOptions())
    sources = review_rule_sources.get("CALL_SITE_CONSTANT_ARGUMENTS")
    assert sources and any("review_callsites_generic" in str(source) for source in sources), (
        "the rule's annotation file was not loaded"
    )


def test_pointer_string_resolver_reads_a_real_image():
    """The resolver's plumbing, proved against a real binary's own sections.

    The dataflow rarely hands it a pointer — position-independent code
    materialises string addresses with ``adrp``/``add`` and rip-relative
    ``lea``, which the model keeps symbolic — so the resolver is exercised
    here with an address taken from the image itself rather than from a
    recovered constant. Without this the whole seam ships untested on any
    real input.
    """
    import lief

    from blint.lib.binary import _pointer_string_resolver

    parsed = lief.parse("/bin/ls")
    if parsed is None:  # pragma: no cover - platform without the fixture
        pytest.skip("/bin/ls is not parseable here")
    resolve = _pointer_string_resolver(parsed)
    section = next((s for s in parsed.sections if s.name == "__cstring" and s.size), None)
    if section is None:  # pragma: no cover - no C string section
        pytest.skip("no __cstring section")
    blob = bytes(parsed.get_content_from_virtual_address(section.virtual_address, 4096))
    offset = 0
    expected = None
    while offset < len(blob) and expected is None:
        end = blob.find(b"\x00", offset)
        if end == -1:
            break
        candidate = blob[offset:end].decode("ascii", "replace")
        if decode_pointer_string(blob[offset:]) == candidate:
            expected = candidate
            break
        offset = end + 1
    assert expected, "no decodable C string found to resolve against"
    assert resolve(section.virtual_address + offset) == expected
    # An address in no mapped section, and a small integer, stay unresolved.
    assert resolve(1) is None
    assert resolve(0xDEAD_BEEF_0000) is None


def test_elf_resolver_reads_only_data_sections():
    # The dynamic string table and notes are never a call argument's target;
    # decoding them would turn integers into symbol-name fragments.
    from pathlib import Path

    import lief

    from blint.lib.binary import _pointer_string_resolver

    parsed = lief.ELF.parse(
        str(Path(__file__).parent / "data" / "android" / "liba7_fire_arm64-v8a.so")
    )
    resolve = _pointer_string_resolver(parsed)
    dynstr = parsed.get_section(".dynstr")
    assert resolve(dynstr.virtual_address + 1) is None
    rodata = parsed.get_section(".rodata")
    blob = bytes(rodata.content)
    offset = blob.find(b"/system/xbin/su\x00")
    assert offset >= 0
    assert resolve(rodata.virtual_address + offset) == "/system/xbin/su"


def test_decode_pointer_string_rejects_residue():
    assert decode_pointer_string(b"/etc/passwd\x00rest") == "/etc/passwd"
    # Below the longer minimum this decoder uses: three printable bytes are
    # too easy to land on by chance.
    assert decode_pointer_string(b"abc\x00") is None
    assert decode_pointer_string(b"\x80\x81\x82\x83") is None
    assert decode_pointer_string(b"") is None


def test_decode_pointer_string_reads_wide_strings():
    """A pointed-at literal may be UTF-16LE (every CreateFileW-style API).

    The wide reading uses the stack-string decoder's policy: attempted once
    ``min_length * 2`` bytes exist, judged by the same character filter, and
    kept only when it spells more than chance residue.
    """
    assert decode_pointer_string("CONOUT$".encode("utf-16-le") + b"\x00\x00") == "CONOUT$"
    assert decode_pointer_string("/etc/passwd".encode("utf-16-le") + b"\x00\x00") == "/etc/passwd"
    # The terminator is located before decoding: the pointer read is a fixed
    # window that continues past the string, and what follows it in the
    # section — wide text, non-ASCII bytes — must not veto the reading.
    trailing = "next literal \xff\xfe".encode("utf-16-le") + b"\x00\xd8garbage"
    assert (
        decode_pointer_string("/etc/passwd".encode("utf-16-le") + b"\x00\x00" + trailing)
        == "/etc/passwd"
    )
    # No terminator in the window: nothing is read, in either encoding. The
    # pointer read is a fixed-size window, and bytes that never show a
    # terminator do not say where the literal ends; a trailing odd byte
    # cannot change that.
    assert decode_pointer_string(b"a\x00b\x00c\x00d\x00") is None
    assert decode_pointer_string(b"a\x00b\x00c\x00d\x00e") is None
    # A \x00\x00 straddling odd offsets is data, not a terminator: the pairs
    # around it decode to non-text and the whole run is rejected.
    assert decode_pointer_string(b"a\x00b\x00c\x00\x00d\x00e\x00f\x00") is None


def test_decode_pointer_string_rejects_a_window_without_any_nul():
    """The ubuntu-latest failure of issue 276, pinned as bytes.

    The runner's /bin/ls became the Rust (uutils) coreutils build, whose
    rodata packs literals back to back with no NUL terminators, so a pointer
    into that run reads a window of printable bytes with no NUL anywhere.
    Reading the whole window spliced every literal it crossed into one
    value, which the real-image test in test_pointer_materialisation.py
    exposed as a byte that was not the NUL the string ended on.
    """
    window = (
        b"No such file or directory"
        b"cp-error-cannot-statcp-error-cannot-create-special-file"
        b"LiteralMaybeOpenDoubleCloseKeyAlignWidthFirstStyle"
        b"cp-debug-enum-yescp-debug-enum-avoidedTemplateErrorstate"
        b"Too many levels of symbolic linkssystem.posix_acl_access"
        b"system.posix_a"
    )
    assert b"\x00" not in window
    assert decode_pointer_string(window + b"c" * 64) is None
    # The same bytes with a terminator present resolve to exactly what the
    # image holds, however much unrelated text follows.
    terminated = window + b"\x00next literal"
    assert decode_pointer_string(terminated) == window.decode("ascii")


def test_decode_pointer_string_minimum_stays_a_character_count():
    """The minimum counts decoded characters for both encodings.

    A 3-character algorithm name (L"AES" reaching BCryptOpenAlgorithmProvider)
    stays below the 4-character bar even though its wide encoding is 8 bytes:
    the guard is on text, not on the bytes it cost.
    """
    assert decode_pointer_string("AES".encode("utf-16-le") + b"\x00\x00") is None
    assert decode_pointer_string("SHA256".encode("utf-16-le") + b"\x00\x00") == "SHA256"
    # ASCII-with-zero-padding residue must still spell four allowed
    # characters, one of them a letter, to pass.
    assert decode_pointer_string(b"1\x002\x003\x004\x00") is None
    assert decode_pointer_string(b"a\x00b\x00c\x00") is None


def test_decode_pointer_string_wide_residue_stays_out():
    """The character filter is what keeps wide decoding honest.

    Non-text bytes pair into well-formed CJK code points, and a wide run read
    one byte out of phase does the same, so decoding success is not evidence
    of a string — only the ASCII-only text filter separates them.
    """
    assert decode_pointer_string(b"\x80\x81\x82\x83\x84\x85\x86\x87") is None
    assert decode_pointer_string(b"\xe4\xbd\xe0\xa0\xe4\xb8\x96\xe7\x95\x8c") is None
    # A high byte set on any pair makes that character non-ASCII.
    assert decode_pointer_string(b"a\x01b\x01c\x01d\x01") is None


def test_decode_pointer_string_encodings_are_mutually_exclusive():
    """One run never decodes validly as both encodings.

    A valid wide reading spells ASCII-only characters (the filter admits
    nothing else), so every high byte is zero and the ASCII reading truncates
    at byte one; a valid ASCII reading of min_length characters puts a
    non-zero byte inside the first wide pair, making it non-ASCII. The
    longer-valid-wins rule is therefore inherited policy, not a live
    tie-break.
    """
    # Pure ASCII: the wide reading of the same bytes is CJK and loses.
    assert decode_pointer_string(b"abcdefgh\x00") == "abcdefgh"
    # Zero-padded: the ASCII reading truncates to one character, wide wins.
    assert decode_pointer_string(b"a\x00b\x00c\x00d\x00\x00\x00") == "abcd"


def test_driver_codes_fall_back_when_the_block_is_absent_or_truncated():
    """A block that cannot stand in for the recovery must not be believed.

    An empty block is an answer (the recovery ran and found nothing); a
    missing or truncated one is not, and a control code dropped by the
    entry bound must not read as a code the image does not issue.
    """
    from blint.lib.binary_reviews import _reusable_call_site_block

    assert _reusable_call_site_block({}) is None
    assert _reusable_call_site_block({"call_site_arguments_coverage": {"entries": 0}}) == []
    entries = [{"callee": "DeviceIoControl", "argument": 1, "value": 0x222000}]
    assert (
        _reusable_call_site_block(
            {"call_site_arguments": entries, "call_site_arguments_coverage": {"entries": 1}}
        )
        == entries
    )
    assert (
        _reusable_call_site_block(
            {
                "call_site_arguments": entries,
                "call_site_arguments_coverage": {"entries": 1, "entries_truncated": True},
            }
        )
        is None
    )
