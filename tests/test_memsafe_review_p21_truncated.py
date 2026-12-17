"""A function whose decode window ends before the function does.

``large-function/wide_branch.so`` (``wide_branch.c``) has a 7703-byte
``wide_branch`` whose ``jne`` at 0x135d targets the ``tail`` label at
0x3162, past the first 4096 bytes (``llvm-objdump -d``). Decoding only
that window leaves the code at the target out of the CFG; the analysis
says so instead of reporting the prefix as the whole function.
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytestmark = pytest.mark.needs_disassembler

WIDE_BRANCH = Path(__file__).resolve().parent / "data" / "memory-safety" / "large-function" / "wide_branch.so"


def _analyse(size: int):
    import lief

    from blint.lib.memsafe.engine import analyze_function

    parsed = lief.parse(str(WIDE_BRANCH))
    symbol = next(s for s in parsed.symbols if s.name == "wide_branch")
    return analyze_function(
        parsed,
        address=symbol.value,
        size=size,
        arch_target="x86_64-linux-gnu",
        name="wide_branch",
        function_end=symbol.value + symbol.size,
    )


def test_truncated_window_is_not_assessed_with_the_branch_named():
    from blint.lib.memsafe.engine import TRUNCATED_DECODE
    from blint.lib.memsafe.model import NotAssessedReason
    from blint.lib.memsafe.runner import _reason_for_engine

    analysis = _analyse(4096)
    assert analysis.converged is False
    assert analysis.reason.startswith(TRUNCATED_DECODE)
    assert "0x135d" in analysis.reason and "0x3162" in analysis.reason
    assert analysis.observations == []
    assert _reason_for_engine(analysis) is NotAssessedReason.NO_CFG


def test_whole_function_decode_is_assessed():
    analysis = _analyse(7703)
    assert analysis.converged is True
    assert analysis.reason is None
