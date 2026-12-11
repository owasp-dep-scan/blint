#!/usr/bin/env python3
"""Print the abstract state the memory-safety engine records at each call.

This is the debug entry point for one function of one binary: the
engine's only non-test caller, and it writes to stdout. For every
call the fixed point settles on, the script prints the resolved
call name, how each integer argument register reads (a pointer into
a named region or a value), and the frame slots the state still
holds.

Example:

    python tests/scripts/memsafe_debug_state.py \\
        --binary tests/data/memory-safety/bin/zig/linux-x86_64-gnu/plain-O0/binary__bin01_libc_call_sizes.so \\
        --function bad_memcpy_large_const
"""

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

import lief

from blint.lib.binary import parse
from blint.lib.memsafe.engine import (
    analyze_function,
    call_names_for_binary,
    call_names_from_record,
)
from blint.lib.memsafe.state import Pointer

ARCH_TARGETS = {
    "x86_64": "x86_64-linux-gnu",
    "aarch64": "aarch64-linux-gnu",
}

ARGUMENT_REGISTERS = {
    "x86_64": ("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
    "aarch64": ("x0", "x1", "x2", "x3", "x4", "x5"),
}


def describe(value):
    """One cell as text: pointers name their region, values their set.

    A value taken from a parameter says which one, since an unknown
    parameter value prints the same as any other unknown.
    """
    if value is None:
        return "unset"
    if isinstance(value, Pointer) or value.param_source is None:
        return value.desc()
    return f"{value.desc()} (from parameter {value.param_source})"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, help="path to the ELF to analyse")
    parser.add_argument("--function", required=True, help="symbol name of the function")
    parser.add_argument(
        "--arch",
        required=True,
        choices=sorted(ARCH_TARGETS),
        help="architecture the binary was built for",
    )
    args = parser.parse_args()

    parsed = lief.parse(args.binary)
    if parsed is None:
        print(f"{args.binary} did not parse", file=sys.stderr)
        return 2
    symbols = {s.name: s for s in parsed.symbols if s.size > 0}
    symbol = symbols.get(args.function)
    if symbol is None:
        print(f"no symbol {args.function}", file=sys.stderr)
        return 2
    meta = parse(args.binary, True)
    records = {}
    for record in meta.get("disassembled_functions", {}).values():
        records[record.get("name")] = record

    result = analyze_function(
        parsed,
        address=symbol.value,
        size=symbol.size,
        arch_target=ARCH_TARGETS[args.arch],
        name=args.function,
        call_names={
            **call_names_for_binary(meta, parsed),
            **call_names_from_record(records.get(args.function, {})),
        },
    )
    print(
        f"{args.function} at {symbol.value:#x} ({args.arch}): "
        f"converged={result.converged} reason={result.reason!r} "
        f"visits={result.visits} steps={result.steps}"
    )
    if result.unmodelled:
        counts = ", ".join(f"{name} x{count}" for name, count in sorted(result.unmodelled.items()))
        print(f"unmodelled instructions (writes unknown, stores through): {counts}")
    registers = ARGUMENT_REGISTERS[args.arch]
    for observation in result.observations:
        name = observation.call_name or "indirect call"
        print(f"\ncall at {observation.address:#x} -> {name}")
        for position, family in enumerate(registers):
            cell = observation.state.registers.get(family)
            if isinstance(cell, Pointer):
                # A pointer cell is the argument reading; a value cell
                # reads as itself, since the argument readings promote
                # address-like values to regions that an integer
                # argument does not name.
                reading = observation.arguments.get(position) or cell
            else:
                reading = cell
            if reading is None:
                continue
            print(f"  {family} (arg {position}): {describe(reading)}")
        slots = sorted(observation.state.frame_slots.items())
        if slots:
            rendered = ", ".join(
                f"[frame {offset:#x} x{width}]={describe(content)}"
                for (offset, width), content in slots
            )
            print(f"  frame slots: {rendered}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
