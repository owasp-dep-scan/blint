"""The engine reads Go ABI0 functions of a stripped build on the stack.

``stripped/go/linux-amd64/default/gofixtures`` has no symbol table, so no
name carries the ``.abi0`` suffix; the pclntab's ``_func`` records mark
the ABI0 copies (``tests/test_languages_go_abi.py`` checks the set
against ``go tool nm`` on the unstripped twin). ``main._Cfunc_bad_cgo_copy``
at 0x116c460 is a cmd/cgo call shim, which ``//go:cgo_unsafe_args`` pins
to ABI0; ``main._Cfunc_CString`` at 0x116c360 is a cgo builtin written as
plain Go and runs under ABIInternal.
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytestmark = pytest.mark.needs_disassembler

STRIPPED = (
    Path(__file__).resolve().parent / "data" / "memory-safety" / "stripped" / "go" / "linux-amd64" / "default" / "gofixtures"
)
ABI0_SHIM = 0x116C460
ABIINTERNAL = 0x116C360


def test_stripped_go_abi0_function_gets_the_stack_convention():
    import lief

    from blint.lib import languages
    from blint.lib.binary import parse
    from blint.lib.memsafe.summaries import LocalFunction
    from blint.lib.memsafe.summaries import analyze_binary as pass_binary

    parsed = lief.parse(str(STRIPPED))
    metadata = parse(str(STRIPPED), True)
    attribution = languages.attribute_functions(metadata, parsed_obj=parsed)
    assert ABI0_SHIM in attribution.go_abi0
    assert ABIINTERNAL not in attribution.go_abi0
    functions = []
    for address in (ABIINTERNAL, ABI0_SHIM):
        record = attribution.by_address[address]
        assert not str(record.name).endswith(".abi0")
        functions.append(LocalFunction(address, record.size, record.name))
    language_map = {address: record.language for address, record in attribution.by_address.items()}
    out = pass_binary(
        parsed,
        arch_target="x86_64-linux-gnu",
        functions=functions,
        find_program_entry=False,
        language_map=language_map,
        go_abi0=attribution.go_abi0,
    )
    assert out.analyses[ABI0_SHIM].convention == "go-abi0-amd64"
    assert out.analyses[ABIINTERNAL].convention == "go-abiinternal-amd64"
