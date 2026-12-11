"""Table test over the mingw PE fact fixtures.

mingw-w64 links the stack-protector and fortify runtimes into every image
statically, so the image itself names none of them: the canary and FORTIFY
facts read from calls whose targets the PDB beside the image names (see the
README beside the binaries). Every verdict here exists only under
--disassemble; without it the honest answer is no verdict at all.
"""

from __future__ import annotations

import os
import struct
from pathlib import Path

import pytest

from blint.lib.binary import parse

DATA = Path(__file__).parent / "data" / "pe" / "mingw"


def fixture_path(name: str) -> str:
    return os.path.join(str(Path(__file__).parent), "data", "pe", "mingw", name)


@pytest.mark.needs_disassembler
def test_canary_strong_reports_a_canary_from_calls() -> None:
    metadata = parse(fixture_path("canary-strong.exe"), disassemble=True)
    if not metadata.get("disassembled_functions"):
        pytest.skip("disassembly unavailable (no nyxstone)")
    assert metadata["has_canary"] is True
    fortify = metadata["memory_safety"]["fortify"]
    # The stack-protector call is the canary's evidence and never the
    # fortify wrapper's: __stack_chk_fail is deliberately out of the
    # fortify name set.
    assert fortify["status"] == "not fortified"
    assert fortify["reason"] == "no_chk_call_named"
    assert fortify["symbols"] == []
    assert metadata["security_properties"]["fortified"] is False


@pytest.mark.needs_disassembler
def test_fortify_reports_the_called_wrappers() -> None:
    metadata = parse(fixture_path("fortify-2.exe"), disassemble=True)
    if not metadata.get("disassembled_functions"):
        pytest.skip("disassembly unavailable (no nyxstone)")
    fortify = metadata["memory_safety"]["fortify"]
    assert fortify["status"] == "fortified"
    assert fortify["symbols"] == ["__strcpy_chk"]
    assert metadata["security_properties"]["fortified"] is True
    # The fortified build keeps no canary call: the fact is False, not
    # absent, because the PDB names the image's internals completely.
    assert metadata["has_canary"] is False


@pytest.mark.needs_disassembler
def test_baseline_without_names_stays_silent() -> None:
    """No PDB beside the image means no verdict, never a negative one."""
    metadata = parse(fixture_path("baseline.exe"), disassemble=True)
    if not metadata.get("disassembled_functions"):
        pytest.skip("disassembly unavailable (no nyxstone)")
    assert "has_canary" not in metadata
    fortify = metadata["memory_safety"]["fortify"]
    assert fortify["status"] == "not determined"
    assert fortify["reason"] == "no_chk_call_names"
    assert "fortified" not in metadata["security_properties"]


def test_no_verdict_without_disassembly() -> None:
    for name in ("baseline.exe", "canary-strong.exe", "fortify-2.exe"):
        metadata = parse(fixture_path(name))
        assert "has_canary" not in metadata, name
        assert "memory_safety" not in metadata, name


def test_msvc_image_keeps_its_load_config_canary() -> None:
    """A /GS image answers from its load configuration, not from calls."""
    data = Path(__file__).parent / "data" / "pe"
    msvc = data / "msvc-hello-x64.exe"
    if not msvc.exists():
        pytest.skip("msvc fixture missing")
    metadata = parse(str(msvc))
    assert metadata["has_canary"] is True


def test_pdb_public_symbols_reader() -> None:
    """The reader names the image's own wrappers, and refuses a wrong PDB."""
    import lief

    from blint.lib.pdb_publics import pdb_public_symbols

    exe = fixture_path("canary-strong.exe")
    parsed = lief.PE.parse(exe)
    section_rvas = {
        index: int(section.virtual_address)
        for index, section in enumerate(parsed.sections, start=1)
    }
    imagebase = int(parsed.optional_header.imagebase)
    codeview = {}
    for entry in parsed.debug:
        from blint.lib.pe_debug import parse_codeview_payload

        if "CODEVIEW" in str(entry.type):
            codeview = parse_codeview_payload(bytes(entry.payload))
    publics = pdb_public_symbols(
        exe,
        codeview.get("pdb_path"),
        codeview.get("guid"),
        codeview.get("age"),
        imagebase,
        section_rvas,
    )
    assert publics, "the PDB beside the fixture must name its publics"
    assert imagebase < publics["__stack_chk_fail"] < imagebase + 0x100000
    # A GUID from another build names nothing: the join must fail closed.
    wrong = pdb_public_symbols(
        exe,
        codeview.get("pdb_path"),
        "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
        codeview.get("age"),
        imagebase,
        section_rvas,
    )
    assert wrong == {}


def _synthetic_disassembly(*target_addresses: str) -> dict:
    """Metadata shaped like one disassembled function's call evidence."""
    return {
        "fn": {
            "direct_call_targets": [
                {"target_address": address, "target_name": ""} for address in target_addresses
            ],
        }
    }


class _CoffSymbol:
    """A COFF symbol as LIEF reports it: the value is section-relative."""

    def __init__(self, name: str, value: int, section_idx: int = 1, is_function: bool = True):
        self.name = name
        self.value = value
        self.section_idx = section_idx
        self.is_function = is_function


class _FakePE:
    """The parts of a parsed PE the call facts read: no PDB is involved."""

    def __init__(self, symbols: list | None = None):
        self.optional_header = type("_H", (), {"imagebase": 0x140000000})()
        self.sections = [type("_S", (), {"virtual_address": 0x1000})()]
        self.symbols = symbols or []


def test_coff_symbol_values_are_section_relative() -> None:
    """``__stack_chk_fail`` at offset 0x570 of .text sits at 0x140001570.

    The value alone (0x570) is never a call target; the twin whose symbol
    table carries no check function at all proves the negative.
    """
    from blint.lib.binary_pe import apply_pe_chk_call_facts

    symbols = [_CoffSymbol("__stack_chk_fail", 0x570), _CoffSymbol("main", 0x1890)]
    metadata = {"disassembled_functions": _synthetic_disassembly(hex(0x140001570))}
    apply_pe_chk_call_facts(metadata, _FakePE(symbols), "unused.exe")
    assert metadata["has_canary"] is True
    assert metadata["memory_safety"]["fortify"]["status"] == "not fortified"

    raw = {"disassembled_functions": _synthetic_disassembly(hex(0x570))}
    apply_pe_chk_call_facts(raw, _FakePE(symbols), "unused.exe")
    assert raw["has_canary"] is False

    wrapper = [_CoffSymbol("__memcpy_chk", 0x1860), _CoffSymbol("main", 0x1890)]
    fortified = {"disassembled_functions": _synthetic_disassembly(hex(0x140002860))}
    apply_pe_chk_call_facts(fortified, _FakePE(wrapper), "unused.exe")
    assert fortified["memory_safety"]["fortify"]["symbols"] == ["__memcpy_chk"]
    assert fortified["security_properties"]["fortified"] is True


def test_no_name_source_stays_silent() -> None:
    """No PDB and no COFF function symbols: the absence of a named call
    proves nothing. Strings in .rdata that look like file names
    (``helper.dll``) land in ``symtab_symbols`` but name no function."""
    from blint.lib.binary_pe import apply_pe_chk_call_facts

    metadata = {
        "disassembled_functions": _synthetic_disassembly(hex(0x140001000)),
        "symtab_symbols": [
            {"name": "helper.dll", "type": "FILE", "is_function": False, "is_imported": True}
        ],
    }
    section_only = [_CoffSymbol(".text", 0, is_function=False)]
    apply_pe_chk_call_facts(metadata, _FakePE(section_only), "unused.exe")
    assert "has_canary" not in metadata
    assert metadata["memory_safety"]["fortify"]["status"] == "not determined"
    assert metadata["memory_safety"]["fortify"]["reason"] == "no_chk_call_names"
    assert not (metadata.get("security_properties") or {}).get("fortified")


def test_call_evidence_never_overturns_a_proven_verdict() -> None:
    """An import or load-config canary stays true when no call is named."""
    from blint.lib.binary_pe import apply_pe_chk_call_facts

    metadata = {
        "disassembled_functions": _synthetic_disassembly(hex(0x140001000)),
        "has_canary": True,
        "memory_safety": {
            "fortify": {"status": "fortified", "reason": None, "symbols": ["__memcpy_chk"]}
        },
    }
    apply_pe_chk_call_facts(metadata, _FakePE([_CoffSymbol("main", 0)]), "unused.exe")
    assert metadata["has_canary"] is True
    assert metadata["memory_safety"]["fortify"]["status"] == "fortified"


GCC = Path(__file__).parent / "data" / "pe" / "mingw-gcc"


@pytest.mark.needs_disassembler
def test_gcc_coff_symbol_table_names_the_static_runtime() -> None:
    canary = parse(str(GCC / "gcc-canary-static.exe"), disassemble=True)
    if not canary.get("disassembled_functions"):
        pytest.skip("disassembly unavailable (no nyxstone)")
    assert canary["has_canary"] is True
    assert canary["memory_safety"]["fortify"]["status"] == "not fortified"
    fortify = parse(str(GCC / "gcc-fortify.exe"), disassemble=True)
    assert fortify["memory_safety"]["fortify"]["status"] == "fortified"
    assert fortify["memory_safety"]["fortify"]["symbols"] == ["__strcpy_chk"]
    assert fortify["has_canary"] is False


def _codeview_of(exe: str) -> tuple:
    import lief

    from blint.lib.pe_debug import parse_codeview_payload

    parsed = lief.PE.parse(exe)
    section_rvas = {
        index: int(section.virtual_address)
        for index, section in enumerate(parsed.sections, start=1)
    }
    codeview = {}
    for entry in parsed.debug:
        if "CODEVIEW" in str(entry.type):
            codeview = parse_codeview_payload(bytes(entry.payload))
    return codeview, int(parsed.optional_header.imagebase), section_rvas


def _pub32(name: bytes, offset: int, section: int = 1) -> bytes:
    body = struct.pack("<HIIH", 0x110E, 0, offset, section) + name + b"\x00"
    record = struct.pack("<H", len(body)) + body
    return record + b"\x00" * (-len(record) % 4)


def test_pub32_walk_steps_over_other_records() -> None:
    """A linker may interleave other symbol records with the publics; the
    walk steps over them instead of stopping at the first one."""
    from blint.lib.pdb_publics import _parse_pub32_records

    other = struct.pack("<HH", 6, 0x110D) + b"\x00" * 4  # an S_GDATA32-shaped stub
    stream = _pub32(b"main", 0x10) + other + _pub32(b"__stack_chk_fail", 0x570)
    assert _parse_pub32_records(stream) == [("main", 1, 0x10), ("__stack_chk_fail", 1, 0x570)]


def test_pub32_walk_refuses_a_truncated_stream() -> None:
    """A record running past the stream makes the map unusable, never partial."""
    from blint.lib.pdb_publics import _parse_pub32_records

    stream = _pub32(b"main", 0x10) + struct.pack("<HH", 0x200, 0x110E)
    assert _parse_pub32_records(stream) is None


def test_pdb_with_a_short_info_stream_names_nothing(monkeypatch) -> None:
    """The info stream must hold the GUID and age, or the join fails closed."""
    from blint.lib import pdb_publics

    class _Short:
        def __len__(self):
            return 8

        def stream(self, index):
            return b"\x00" * 20 if index == 1 else b""

    monkeypatch.setattr(pdb_publics, "_msf_directory", lambda data: _Short())
    assert (
        pdb_publics._public_symbols_from(b"", "x.pdb", "A" * 36, 1, 0x140000000, {1: 0x1000}) == {}
    )


def test_pdb_wrong_age_names_nothing() -> None:
    from blint.lib.pdb_publics import pdb_public_symbols

    exe = fixture_path("canary-strong.exe")
    codeview, imagebase, section_rvas = _codeview_of(exe)
    args = (exe, codeview.get("pdb_path"), codeview.get("guid"))
    assert pdb_public_symbols(*args, codeview.get("age"), imagebase, section_rvas)
    assert pdb_public_symbols(*args, (codeview.get("age") or 0) + 1, imagebase, section_rvas) == {}


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes on this platform")
def test_pdb_that_is_not_a_regular_file_is_never_read(tmp_path) -> None:
    """A FIFO named like the PDB would block a read; it is skipped instead."""
    import shutil

    from blint.lib.pdb_publics import pdb_public_symbols

    exe = tmp_path / "canary-strong.exe"
    shutil.copy(fixture_path("canary-strong.exe"), exe)
    os.mkfifo(tmp_path / "canary-strong.pdb")
    codeview, imagebase, section_rvas = _codeview_of(str(exe))
    publics = pdb_public_symbols(
        str(exe),
        codeview.get("pdb_path"),
        codeview.get("guid"),
        codeview.get("age"),
        imagebase,
        section_rvas,
    )
    assert publics == {}
