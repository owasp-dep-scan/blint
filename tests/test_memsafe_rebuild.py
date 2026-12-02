"""The fingerprint of one defect survives a rebuild that moves its function.

The pair is the committed x86-64 build of ``bin01_libc_call_sizes.c`` and the
same source built again with a padding file linked in front of it (see
``tests/data/memsafe-rebuild/README.md``). Every function of the second build
has another address and the same code.
"""

from itertools import accumulate
from pathlib import Path

import pytest

from blint.lib.binary import parse
from blint.lib.memsafe.model import BinaryRef, Finding, FunctionRef, TraceStep

DATA = Path(__file__).resolve().parent / "data"
ORIGINAL = (
    DATA / "memory-safety/bin/zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so"
)
PADDED = DATA / "memsafe-rebuild/padded/binary__bin01_libc_call_sizes.so"



def function_record(metadata, name):
    return next(r for r in metadata["disassembled_functions"].values() if r["name"] == name)


def hand_made_finding(path, name="bad_memcpy_large_const", named=True):
    """The overflow in ``bad_memcpy_large_const``, written from its disassembly.

    ``memcpy(buf, in, 256)`` into the 16-byte ``buf``: the buffer's address is
    taken by the ``lea`` at offset 12, the length is the constant moved at
    offset 16 and the copy is the call at offset 24.
    """
    metadata = parse(str(path), True)
    record = function_record(metadata, name)
    start = int(record["address"], 16)
    offsets = [0, *accumulate(record["instruction_lengths"])]
    lines = record["assembly"].split("\n")
    at = {offset: line for offset, line in zip(offsets, lines, strict=False)}
    assert (at[12], at[16]) == ("lea rbx, [rbp - 32]", "mov edx, 256")
    assert at[24].startswith("call ")
    function = FunctionRef(start, name if named else None, record["fuzzy_hash"])
    steps = [
        TraceStep(start + 12, start, "buffer-origin", at[12]),
        TraceStep(start + 16, start, "length", at[16]),
        TraceStep(start + 24, start, "sink", at[24]),
    ]
    binary = BinaryRef(str(path), metadata["hashes"]["sha256"], "elf", "x86_64", None)
    finding = Finding(
        "BLINT-MS-COPY-001",
        121,
        "Copy larger than its destination",
        "high",
        "high",
        binary,
        function,
        start + 24,
        steps,
    )
    return finding, record


@pytest.mark.needs_disassembler
def test_the_rebuild_moves_the_function_and_keeps_its_code():
    first, first_record = hand_made_finding(ORIGINAL)
    second, second_record = hand_made_finding(PADDED)
    assert first.function.start != second.function.start
    assert first.address != second.address
    assert first_record["instruction_hash"] == second_record["instruction_hash"]
    assert first.binary.sha256 != second.binary.sha256
    assert [s.instruction for s in first.trace] == [s.instruction for s in second.trace]


@pytest.mark.needs_disassembler
def test_same_defect_in_the_rebuild_has_the_same_fingerprint_and_a_different_id():
    first, _ = hand_made_finding(ORIGINAL)
    second, _ = hand_made_finding(PADDED)
    assert first.fingerprint == second.fingerprint
    assert first.finding_id != second.finding_id
    assert first.function.identity == second.function.identity == "sym:bad_memcpy_large_const"


@pytest.mark.needs_disassembler
def test_a_stripped_function_is_identified_by_its_shape_across_the_rebuild():
    first, _ = hand_made_finding(ORIGINAL, named=False)
    second, _ = hand_made_finding(PADDED, named=False)
    assert first.function.identity.startswith("shape:")
    assert first.fingerprint == second.fingerprint
    named, _ = hand_made_finding(ORIGINAL)
    assert named.fingerprint != first.fingerprint


@pytest.mark.needs_disassembler
def test_another_function_gets_another_fingerprint_even_at_the_same_offsets():
    # good_memcpy_exact has the same shape of code at other offsets; the
    # fingerprint follows the function's identity and the offsets.
    bad, _ = hand_made_finding(ORIGINAL)
    metadata = parse(str(ORIGINAL), True)
    other = function_record(metadata, "good_memcpy_exact")
    start = int(other["address"], 16)
    twin = Finding(
        "BLINT-MS-COPY-001",
        121,
        "t",
        "high",
        "high",
        bad.binary,
        FunctionRef(start, "good_memcpy_exact", other["fuzzy_hash"]),
        start + 24,
        [
            TraceStep(start + o, start, r, "x")
            for o, r in ((12, "buffer-origin"), (16, "length"), (24, "sink"))
        ],
    )
    assert twin.fingerprint != bad.fingerprint
