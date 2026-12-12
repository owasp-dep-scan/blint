"""Analyses of the committed fixture builds, shared by the engine tests.

The engine tests that check a claim over every function of the four
committed x86-64 and AArch64 builds all read one analysis per function.
This module decodes and analyses each function, with the debug
information and the call-frame information a binary-level caller
passes, and hands back the analysis with its fixed point and the call
names the driver resolved.
"""

from __future__ import annotations

import glob
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import lief

from blint.lib.binary import parse
from blint.lib.debuginfo.reader import read_debug_info
from blint.lib.memsafe.cfa import read_call_frame_info
from blint.lib.memsafe.driver import FunctionAnalysis
from blint.lib.memsafe.engine import (
    analyze_function,
    call_names_for_binary,
    call_names_from_record,
)

FIXTURE_ROOT = Path(__file__).resolve().parent / "data" / "memory-safety" / "bin" / "zig"

# The four committed builds the engine models, x86-64 and AArch64 at
# -O0 and -O2, with the target triple each one passes the engine.
BUILDS: dict[str, str] = {
    "linux-x86_64-gnu/plain-O0": "x86_64-linux-gnu",
    "linux-x86_64-gnu/plain-O2": "x86_64-linux-gnu",
    "linux-aarch64-gnu/plain-O0": "aarch64-linux-gnu",
    "linux-aarch64-gnu/plain-O2": "aarch64-linux-gnu",
}


@dataclass
class FixtureFunction:
    """One function of one fixture build, analysed."""

    build: str
    fixture: str
    name: str
    analysis: FunctionAnalysis
    call_names: dict[int, str]


def fixture_binaries(build: str) -> Iterator[tuple[str, str]]:
    """The fixture name and path of every committed binary of one build."""
    for so in sorted(glob.glob(str(FIXTURE_ROOT / build / "binary__*.so"))):
        yield Path(so).stem.removeprefix("binary__"), so


def fixture_functions(build: str) -> Iterator[FixtureFunction]:
    """Every function symbol of every fixture of one build, analysed."""
    for fixture, so in fixture_binaries(build):
        parsed = lief.parse(so)
        meta = parse(so, True)
        records = {r.get("name"): r for r in meta.get("disassembled_functions", {}).values()}
        symbols = {
            s.name: s
            for s in parsed.symbols
            if s.size > 0 and s.name and not s.name.startswith("$")
        }
        call_names = call_names_for_binary(meta, parsed)
        debug_info = read_debug_info(so, lief_obj=parsed)
        cfi = read_call_frame_info(parsed)
        for name, sym in symbols.items():
            names = {**call_names, **call_names_from_record(records.get(name, {}))}
            analysis = analyze_function(
                parsed,
                address=sym.value,
                size=sym.size,
                arch_target=BUILDS[build],
                call_names=names,
                name=name,
                debug_info=debug_info,
                cfi=cfi,
            )
            yield FixtureFunction(
                build=build, fixture=fixture, name=name, analysis=analysis, call_names=names
            )


def all_fixture_functions() -> Iterator[FixtureFunction]:
    """Every function of every committed build."""
    for build in BUILDS:
        yield from fixture_functions(build)
