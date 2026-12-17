"""Call-frame facts for Go code in a cgo binary.

``bin/go/linux-amd64/default/gofixtures`` is the cgo build of
``src/lang/go/main.go``. Its ``.eh_frame`` (0x5f4 bytes) describes only
the C objects the external linker added; the Go functions are described
in ``.debug_frame`` alone. ``llvm-dwarfdump --debug-frame`` shows the FDE
for ``main.main`` covering 0x116c6a0..0x116c852 with
``DW_CFA_def_cfa_offset_sf: 8`` at entry, so the CFA is the stack pointer
plus 8 there, and ``llvm-readelf -S`` shows no ``.eh_frame`` FDE in that
range.
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytestmark = pytest.mark.needs_disassembler

GO = Path(__file__).resolve().parent / "data" / "memory-safety" / "bin" / "go" / "linux-amd64" / "default" / "gofixtures"
MAIN_MAIN = 0x116C6A0
MAIN_MAIN_END = 0x116C852


def test_debug_frame_fdes_cover_go_functions_beside_eh_frame():
    import lief

    from blint.lib.memsafe.cfa import read_call_frame_info

    cfi = read_call_frame_info(lief.parse(str(GO)))
    fde = cfi.fde_covering(MAIN_MAIN)
    assert fde is not None
    assert fde.source == "debug_frame"
    assert (fde.start, fde.end) == (MAIN_MAIN, MAIN_MAIN_END)
    assert {f.source for f in cfi.fdes} == {"eh_frame", "debug_frame"}


def test_go_main_gets_its_cfa_and_dwarf_locals_from_debug_frame():
    """With the CFA known, the DWARF frame-base offsets of ``cs`` and
    ``name`` (declared in main.go's ``main``) place them in the frame."""
    import lief

    from blint.lib.binary import parse
    from blint.lib.debuginfo.reader import read_debug_info
    from blint.lib.memsafe.cfa import read_call_frame_info
    from blint.lib.memsafe.engine import analyze_function, call_names_for_binary

    parsed = lief.parse(str(GO))
    metadata = parse(str(GO), True)
    analysis = analyze_function(
        parsed,
        address=MAIN_MAIN,
        size=MAIN_MAIN_END - MAIN_MAIN,
        arch_target="x86_64-linux-gnu",
        call_names=call_names_for_binary(metadata, parsed),
        name="main.main",
        debug_info=read_debug_info(str(GO), lief_obj=parsed),
        cfi=read_call_frame_info(parsed),
        convention_override="go-abiinternal-amd64",
    )
    frame = analysis.fixed_point.ctx.frame
    assert frame.cfa_source == "debug_frame"
    assert frame.cfa_delta == 8
    assert frame.cfa_agrees is True
    named = {obj.name: (obj.start, obj.extent) for obj in frame.objects if obj.name}
    assert named.get("cs") == (-56, 8)
    assert named.get("name.ptr") == (-64, 8)
