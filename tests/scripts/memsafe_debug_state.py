#!/usr/bin/env python3
"""Print the frame layout and the abstract state the engine records at each call.

This is the debug entry point for one function of one binary: the
engine's only non-test caller, and it writes to stdout. The script
prints the recovered frame layout first: the frame size, the
saved-register area, the return address slot, the frame pointer, the
canonical frame address and whether the two frame sources agree on
it, and one line per frame object with the source of its extent. For
every call the fixed point settles on, it prints the resolved call
name, how each integer argument register reads (a pointer into a
named region or a value), and the frame slots the state still holds.

On an architecture whose transfer functions the engine does not model
(arm32 and i386 today) the fixed point cannot run, so the script
recovers and prints the layout alone.

Example:

    python tests/scripts/memsafe_debug_state.py \\
        --binary tests/data/memory-safety/bin/zig/linux-x86_64-gnu/plain-O0/binary__bin01_libc_call_sizes.so \\
        --function bad_memcpy_large_const \\
        --arch x86_64
"""

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

import lief

from blint.lib.abi import extract_evidence, resolve_convention
from blint.lib.binary import parse
from blint.lib.debuginfo.reader import read_debug_info
from blint.lib.memsafe.cfa import read_call_frame_info
from blint.lib.memsafe.engine import (
    analyze_function,
    call_names_for_binary,
    call_names_from_record,
    format_of,
)
from blint.lib.memsafe.frames import recover_frame_layout
from blint.lib.memsafe.isa.structured import decode_binary_function
from blint.lib.memsafe.replay import replay_path, state_after, state_before
from blint.lib.memsafe.state import Pointer

ARCH_TARGETS = {
    "x86_64": "x86_64-linux-gnu",
    "aarch64": "aarch64-linux-gnu",
    "arm32": "arm-linux-gnueabihf",
    "i386": "i386-linux-gnu",
}

ARGUMENT_REGISTERS = {
    "x86_64": ("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
    "aarch64": ("x0", "x1", "x2", "x3", "x4", "x5"),
    "arm32": ("r0", "r1", "r2", "r3"),
    "i386": (),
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


def print_state(state, prefix=""):
    """One abstract state as lines of cells."""
    sp = describe(state.sp_frame_offset)
    print(f"{prefix}sp={sp}")
    for family, content in sorted(state.registers.items()):
        print(f"{prefix}  {family}={describe(content)}")
    slots = sorted(state.frame_slots.items())
    if slots:
        rendered = ", ".join(
            f"[frame {offset:#x} x{width}]={describe(content)}" for (offset, width), content in slots
        )
        print(f"{prefix}  frame slots: {rendered}")


def print_replay(result, args, call_names):
    """The replayed states of one function, per instruction or per path."""
    if result.fixed_point is None:
        print(f"replay: none (the function was not assessed: {result.reason!r})")
        return
    fx = result.fixed_point
    if args.states:
        for ins in fx.instructions:
            before = state_before(fx, ins.address, call_names)
            after = state_after(fx, ins.address, call_names)
            print(f"\n{ins.address:#x} {ins.mnemonic} {ins.operand_text}")
            if before is not None:
                print_state(before, "  before: ")
            else:
                print("  before: unreachable")
            if after is not None:
                print_state(after, "  after:  ")
            else:
                print("  after:  none (the path ends here)")
    if args.path:
        path = replay_path(fx, call_names=call_names)
        print("\npath replay:")
        for address, state in path.steps:
            ins = fx.instructions[fx.index_of[address]]
            print(f"\n{ins.address:#x} {ins.mnemonic} {ins.operand_text}")
            print_state(state, "  ")
        directions = ", ".join(
            f"{d.address:#x}={'taken' if d.taken else 'fallthrough'}"
            if d.target is None
            else f"{d.address:#x}->{d.target:#x}"
            for d in path.decisions
        )
        print(f"\n  decisions: {directions or 'none'}")
        print(f"  complete: {path.complete} end: {path.end_reason!r}")
        for dropped in path.dropped:
            print(f"  dropped: {dropped}")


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
    parser.add_argument(
        "--states",
        action="store_true",
        help="print the replayed state before and after every instruction",
    )
    parser.add_argument(
        "--path",
        action="store_true",
        help="print one path replay from the function's entry, with the "
        "branch decisions the values decide, and what it dropped",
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
    call_names = {
        **call_names_for_binary(meta, parsed),
        **call_names_from_record(records.get(args.function, {})),
    }
    debug_info = read_debug_info(args.binary, lief_obj=parsed)
    cfi = read_call_frame_info(parsed)

    result = analyze_function(
        parsed,
        address=symbol.value,
        size=symbol.size,
        arch_target=ARCH_TARGETS[args.arch],
        name=args.function,
        call_names=call_names,
        debug_info=debug_info,
        cfi=cfi,
    )
    print(f"{args.function} at {symbol.value:#x} ({args.arch})")
    if result.frame is None:
        # The transfer engine does not model this architecture, so the
        # analysis stopped at its reason. The layout does not need it.
        convention, _ = resolve_convention(
            format_of(parsed), ARCH_TARGETS[args.arch], extract_evidence(parsed)
        )
        layout = recover_frame_layout(
            parsed,
            decode_binary_function(
                parsed, address=symbol.value, size=symbol.size, arch_target=ARCH_TARGETS[args.arch]
            ),
            arch=args.arch,
            convention=convention,
            ranges=[(symbol.value, symbol.value + symbol.size)],
            debug_info=debug_info,
            cfi=cfi,
        )
        print(f"frame layout: {layout.desc()}")
        print(f"fixed point: not run ({result.reason!r}; the engine models x86_64 and aarch64)")
        return 0
    print(f"frame layout: {result.frame.desc()}")
    print(
        f"fixed point: converged={result.converged} reason={result.reason!r} "
        f"visits={result.visits} steps={result.steps}"
    )
    if result.unmodelled:
        counts = ", ".join(f"{name} x{count}" for name, count in sorted(result.unmodelled.items()))
        print(f"unmodelled instructions (writes unknown, stores through): {counts}")
    if args.states or args.path:
        print_replay(result, args, call_names)
    if args.states or args.path:
        return 0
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
