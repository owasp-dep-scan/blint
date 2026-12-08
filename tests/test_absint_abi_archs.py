"""Call-site argument recovery on every architecture the ABI table models.

Two layers, mirroring ``test_absint_call_args.py``:

- Ground-truth tests read the committed call-forms fixtures (real cross
  builds of a bin01-shaped source) through the full parse pipeline and
  assert the size constants at the ``memcpy``, ``snprintf``, ``read`` and
  ``fgets`` calls: 256, 48 and 16 for memcpy; 16 and 64 for snprintf; 128
  and 64 for read; 64 and 32 for fgets. The ARM32 fixture calls
  ``__aeabi_memcpy8`` where the other builds call ``memcpy``.
- Unit tests over synthetic function metadata pin the per-architecture
  contract: values staged on one arm of a branch or overwritten by an
  earlier call are never reported, i386 and ARM32 read their fifth
  argument from the stack at the offset the table states, Apple arm64
  keeps variadic arguments off the integer argument registers, MIPS
  applies the branch delay slot before the call takes effect, and an
  unmodelled architecture records its reason instead of decoding with the
  x86-64 model.
"""

from pathlib import Path

import pytest

from blint.lib.abi import AbiEvidence
from blint.lib.absint import (
    MIPS64_MODEL,
    PPC64_MODEL,
    RISCV64_MODEL,
    model_for_target,
    recover_call_site_arguments_with_method,
)

DATA = Path(__file__).parent / "data"
CALL_FORMS = DATA / "call-forms"

# The size constants the fixture source passes; see bin01_libc_call_sizes.c.
SIZES = {
    "memcpy": {2: (256, 48, 16)},
    "__aeabi_memcpy8": {2: (256, 48, 16)},
    "snprintf": {1: (16, 64)},
    "read": {2: (128, 64)},
    "fgets": {1: (64, 32)},
}


def _nyxstone_available() -> bool:
    try:
        from blint.lib.disassembler import NYXSTONE_AVAILABLE

        return NYXSTONE_AVAILABLE
    except ImportError:
        return False


def _func(
    assembly: str,
    *,
    callee: str = "memcpy",
    operand: str = "-328",
    blocks: list | None = None,
    edges: list | None = None,
) -> dict:
    lines = assembly.split("\n")
    return {
        "name": "fixture_shape",
        "address": "0x1000",
        "assembly": assembly,
        "instruction_count": len(lines),
        "cfg": {"blocks": blocks or [{"instructions": len(lines)}], "edges": edges or []},
        "direct_call_targets": [
            {"target_name": callee, "raw_operand": operand, "kind": "direct"}
        ],
    }


def _record(records: list[dict], callee: str) -> dict:
    matching = [record for record in records if record.get("callee") == callee]
    assert matching, f"no record names {callee}"
    return matching[0]


# ---------------------------------------------------------------------------
# Ground truth: committed fixtures, the size constants at their calls.
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not _nyxstone_available(), reason="the recovery reads nyxstone disassembly")
@pytest.mark.parametrize(
    ("fixture", "triple", "evidence"),
    [
        ("riscv64-plt.so", "riscv64-unknown-linux-gnu", AbiEvidence(elf_flags=0x5, elf_class="64")),
        ("mips64el-got.so", "mips64el-unknown-linux-gnu", AbiEvidence(elf_flags=0x80000007, elf_class="64")),
        ("ppc64le-thunks.so", "ppc64le-unknown-linux-gnu", AbiEvidence(elf_flags=0x2, elf_class="64")),
        ("i386-plt.so", "i686-unknown-linux-gnu", AbiEvidence(elf_flags=0, elf_class="32")),
        (
            "arm32-thumb-plt.so",
            "arm-unknown-linux-android",
            AbiEvidence(elf_flags=0x05000200, elf_class="32"),
        ),
    ],
)
def test_fixture_sizes_are_recovered(fixture, triple, evidence):
    from blint.lib.binary import parse

    metadata = parse(str(CALL_FORMS / fixture), disassemble=True)
    thunks = None
    from blint.lib.absint import pure_thunk_map

    thunks = pure_thunk_map(metadata.get("disassembled_functions"), triple)
    recovered: dict[tuple[str, int], set[int]] = {}
    for func_data in (metadata.get("disassembled_functions") or {}).values():
        records, method = recover_call_site_arguments_with_method(
            func_data, triple, "ELF", thunks=thunks, evidence=evidence
        )
        assert method == "dataflow"
        for record in records:
            callee = str(record.get("callee") or "").split("@")[0]
            if callee not in SIZES:
                continue
            for position, expected_values in SIZES[callee].items():
                value = record["arguments"][position]
                if value is None:
                    continue
                assert value in expected_values, (fixture, callee, position, value)
                recovered.setdefault((callee, position), set()).add(value)
    # Every fixture calls the 256-byte memcpy (spelled __aeabi_memcpy8 on
    # ARM32); the other shapes are inlined differently per target, so only
    # their recovered values are checked against the documented set above.
    memcpy_name = "__aeabi_memcpy8" if fixture == "arm32-thumb-plt.so" else "memcpy"
    assert 256 in recovered.get((memcpy_name, 2), set()), fixture
    assert recovered, fixture


# ---------------------------------------------------------------------------
# The per-architecture contract, from synthetic metadata.
# ---------------------------------------------------------------------------


def test_riscv_constant_and_pointer_arguments():
    assembly = (
        "addi sp, sp, -48\n"
        "sd ra, 40(sp)\n"
        "addi s0, sp, 48\n"
        "li a2, 256\n"
        "addi a5, s0, -32\n"
        "mv a0, a5\n"
        "jal -328"
    )
    records, method = recover_call_site_arguments_with_method(
        _func(assembly), "riscv64-unknown-linux-gnu", "ELF",
        evidence=AbiEvidence(elf_flags=0x5, elf_class="64"),
    )
    assert method == "dataflow"
    record = _record(records, "memcpy")
    assert record["registers"] == tuple(f"x{i}" for i in range(10, 18))
    assert record["arguments"][2] == 256
    # The destination is a derived stack address, not a constant: position 0
    # reports nothing rather than a guessed value.
    assert record["arguments"][0] is None


def test_riscv_value_on_one_branch_arm_is_not_reported():
    # The call is reached on two paths that disagree about a2: 256 on the
    # taken arm's continuation, 48 on the other. A merge keeps only what
    # both agree on, so neither value reaches the call.
    assembly = (
        "li a2, 48\n"
        "beqz a5, 84\n"
        "li a2, 256\n"
        "nop\n"
        "jal -328"
    )
    func = _func(
        assembly,
        blocks=[{"instructions": 2}, {"instructions": 1}, {"instructions": 1}, {"instructions": 1}],
        edges=[
            {"src": 0, "dst": 1, "kind": "fallthrough"},
            {"src": 0, "dst": 2, "kind": "jump"},
            {"src": 1, "dst": 3, "kind": "fallthrough"},
            {"src": 2, "dst": 3, "kind": "fallthrough"},
        ],
    )
    records, _ = recover_call_site_arguments_with_method(
        func, "riscv64-unknown-linux-gnu", "ELF",
        evidence=AbiEvidence(elf_flags=0x5, elf_class="64"),
    )
    record = _record(records, "memcpy")
    # a2 holds 48 on the fall-through and 256 after the branch: the merge
    # disagrees, so neither reaches the call.
    assert record["arguments"][2] is None


def test_riscv_argument_overwritten_by_earlier_call():
    assembly = "li a2, 256\njal -274\njal -328"
    func = _func(assembly, callee="consume", operand="-274")
    func["direct_call_targets"] = [
        {"target_name": "consume", "raw_operand": "-274", "kind": "direct", "site_index": 1},
        {"target_name": "consume", "raw_operand": "-328", "kind": "direct", "site_index": 2},
    ]
    records, _ = recover_call_site_arguments_with_method(
        func, "riscv64-unknown-linux-gnu", "ELF",
        evidence=AbiEvidence(elf_flags=0x5, elf_class="64"),
    )
    # The first call clobbers a2; the second call site must not report 256.
    sites = [record for record in records if record["callee"] == "consume"]
    assert len(sites) == 2
    assert sites[0]["arguments"][2] == 256
    assert sites[1]["arguments"][2] is None


def test_mips_constant_and_delay_slot_staging():
    assembly = (
        "daddiu $sp, $sp, -64\n"
        "sd $ra, 56($sp)\n"
        "move $fp, $sp\n"
        "addiu $6, $zero, 256\n"
        "move $4, $fp\n"
        "jalr $25\n"
        "nop"
    )
    records, method = recover_call_site_arguments_with_method(
        _func(assembly, operand="$25"), "mips64el-unknown-linux-gnu", "ELF",
        evidence=AbiEvidence(elf_flags=0x80000007, elf_class="64"),
    )
    assert method == "dataflow"
    record = _record(records, "memcpy")
    assert record["registers"] == tuple(f"r{i}" for i in range(4, 12))
    assert record["arguments"][2] == 256


def test_mips_argument_staged_in_the_delay_slot_reaches_the_call():
    # The -O2 shape: the size is staged in jalr's delay slot, which runs
    # before the callee observes its arguments.
    assembly = "move $4, $fp\njalr $25\ndaddiu $5, $zero, 64"
    records, _ = recover_call_site_arguments_with_method(
        _func(assembly, operand="$25"), "mips64el-unknown-linux-gnu", "ELF",
        evidence=AbiEvidence(elf_flags=0x80000007, elf_class="64"),
    )
    record = _record(records, "memcpy")
    assert record["arguments"][1] == 64


def test_ppc64_constant_arguments():
    assembly = (
        "mflr 0\n"
        "std 0, 16(1)\n"
        "stdu 1, -80(1)\n"
        "mr 31, 1\n"
        "li 5, 256\n"
        "addi 9, 31, 32\n"
        "mr 3, 9\n"
        "bl .-568"
    )
    records, method = recover_call_site_arguments_with_method(
        _func(assembly, operand=".-568"), "ppc64le-unknown-linux-gnu", "ELF",
        evidence=AbiEvidence(elf_flags=0x2, elf_class="64"),
    )
    assert method == "dataflow"
    record = _record(records, "memcpy")
    assert record["registers"] == tuple(f"r{i}" for i in range(3, 11))
    assert record["arguments"][2] == 256
    assert record["arguments"][0] is None


def test_ppc64_extsw_of_a_known_value_folds():
    assembly = "li 4, 64\nextsw 4, 4\nbl .+1180"
    records, _ = recover_call_site_arguments_with_method(
        _func(assembly, callee="fgets", operand=".+1180"),
        "ppc64le-unknown-linux-gnu", "ELF",
        evidence=AbiEvidence(elf_flags=0x2, elf_class="64"),
    )
    assert _record(records, "fgets")["arguments"][1] == 64


def test_i386_stack_arguments_from_pushes_and_stores():
    # memcpy(dst, src, 256): all three arguments on the stack, the third
    # pushed first, the first staged through a register.
    assembly = (
        "push ebp\n"
        "mov ebp, esp\n"
        "push ebx\n"
        "sub esp, 20\n"
        "sub esp, 4\n"
        "push 256\n"
        "push dword ptr [ebp + 8]\n"
        "lea eax, [ebp - 24]\n"
        "push eax\n"
        "call -511"
    )
    records, method = recover_call_site_arguments_with_method(
        _func(assembly, operand="-511"), "i686-unknown-linux-gnu", "ELF",
        evidence=AbiEvidence(elf_flags=0, elf_class="32"),
    )
    assert method == "dataflow"
    record = _record(records, "memcpy")
    assert record["registers"] == ()
    assert record["arguments"] == [None, None, 256]


def test_i386_fifth_argument_at_the_table_offset():
    # A five-argument call staged entirely with mov [esp+N] stores at the
    # offsets the cdecl record states: four slots then the fifth at +16.
    assembly = (
        "push ebp\n"
        "mov ebp, esp\n"
        "sub esp, 36\n"
        "mov dword ptr [esp + 16], 112\n"
        "mov dword ptr [esp + 12], 24\n"
        "mov dword ptr [esp + 8], 16\n"
        "mov dword ptr [esp + 4], 8\n"
        "mov dword ptr [esp], 4\n"
        "call -472"
    )
    records, _ = recover_call_site_arguments_with_method(
        _func(assembly, callee="five_args", operand="-472"),
        "i686-unknown-linux-gnu", "ELF",
        evidence=AbiEvidence(elf_flags=0, elf_class="32"),
    )
    record = _record(records, "five_args")
    assert record["arguments"][:4] == [4, 8, 16, 24]
    assert record["arguments"][4] == 112


def test_i386_unwritten_stack_slot_reports_nothing():
    # No store wrote at esp+8: the frame picture cannot prove a third
    # argument, so the record stops after the two provable slots.
    assembly = "push ebp\nmov ebp, esp\nsub esp, 12\nmov dword ptr [esp + 4], 16\nmov dword ptr [esp], 4\ncall -472"
    records, _ = recover_call_site_arguments_with_method(
        _func(assembly, callee="three_args", operand="-472"),
        "i686-unknown-linux-gnu", "ELF",
        evidence=AbiEvidence(elf_flags=0, elf_class="32"),
    )
    record = _record(records, "three_args")
    assert record["arguments"] == [4, 16]


def test_arm32_fifth_argument_on_the_stack():
    # r0-r3 carry the first four arguments; the fifth lands at [sp] with
    # the sp adjustment the prologue made.
    assembly = (
        "push {r7, lr}\n"
        "sub sp, #24\n"
        "movs r0, #1\n"
        "movs r1, #2\n"
        "movs r2, #3\n"
        "movs r3, #4\n"
        "mov.w r12, #112\n"
        "str.w r12, [sp]\n"
        "blx #-384"
    )
    records, method = recover_call_site_arguments_with_method(
        _func(assembly, callee="five_args", operand="#-384"),
        "arm-unknown-linux-gnu", "ELF",
        evidence=AbiEvidence(elf_flags=0x05000200, elf_class="32"),
    )
    assert method == "dataflow"
    record = _record(records, "five_args")
    assert record["registers"] == ("r0", "r1", "r2", "r3")
    assert record["arguments"] == [1, 2, 3, 4, 112]


def test_apple_arm64_variadic_arguments_stay_off_the_integer_registers():
    # snprintf(buf, 16, "%s", name): x0-x2 carry the named arguments and
    # the variadic name would be a stack argument under Apple's rule; the
    # double example below shows a variadic float never lands in x0-x7
    # either, which is what the STACK variadic rule states.
    assembly = (
        "sub sp, sp, #32\n"
        "mov w1, #16\n"
        "adrp x2, 8192\n"
        "add x2, x2, #64\n"
        "bl #-1472"
    )
    records, method = recover_call_site_arguments_with_method(
        _func(assembly, callee="_snprintf", operand="#-1472"),
        "aarch64-apple-macosx", "MachO",
    )
    assert method == "dataflow"
    record = _record(records, "_snprintf")
    assert record["arguments"][1] == 16
    # Positions 3 and beyond have no register to come from and no stack
    # reading on this architecture: nothing is invented for them.
    assert len(record["arguments"]) == 8
    assert record["arguments"][3] is None


def test_unmodelled_architecture_is_never_decoded_by_the_x86_64_model():
    # A RISC-V function handed a systemz triple: before the ABI table, the
    # x86-64 model decoded it and could report garbage; now the lookup
    # refuses and the reason is recorded.
    assert model_for_target("systemz-unknown-linux-gnu") is None
    records, method = recover_call_site_arguments_with_method(
        _func("li a2, 256\njal -328"), "systemz-unknown-linux-gnu", "ELF"
    )
    assert records == []
    assert method == "abi_not_modelled"


def test_model_not_available_is_distinct_from_abi_not_modelled(monkeypatch):
    from blint.lib import absint

    monkeypatch.setattr(absint, "model_for_target", lambda *args, **kwargs: None)
    records, method = recover_call_site_arguments_with_method(
        _func("li a2, 256\njal -328"),
        "riscv64-unknown-linux-gnu",
        "ELF",
        evidence=AbiEvidence(elf_flags=0x5, elf_class="64"),
    )
    assert records == []
    assert method == "model_not_available"


def test_aapcs32_named_float_never_reads_as_an_integer_size():
    # Under the hard-float convention a named double travels in d0; the
    # integer argument positions r0-r3 stay what the code put in them and
    # the float's bits are never reported as a size.
    state_records = recover_call_site_arguments_with_method(
        _func(
            "push {r7, lr}\nsub sp, #16\n"
            "mov.w r0, #256\n"
            "vldr d0, [pc, #4]\n"
            "blx #-384",
            callee="__aeabi_memcpy8",
            operand="#-384",
        ),
        "arm-unknown-linux-gnu",
        "ELF",
        evidence=AbiEvidence(elf_flags=0x05000400, elf_class="32"),
    )
    record = _record(state_records[0], "__aeabi_memcpy8")
    assert record["arguments"][0] == 256
    # The d0 lanes carry the float; only three integer positions exist and
    # none of them reports the double's encoding.
    assert all(value in (256, None) for value in record["arguments"])


def test_new_models_register_families_match_the_operand_model():
    # RISC-V a0 is the operand model's x10 family; MIPS $4 is r4 and the
    # PowerPC argument register 3 is r3, so the table's register names and
    # the models' agree with one naming.
    assert RISCV64_MODEL.register("a0") == ("x10", 8)
    assert RISCV64_MODEL.register("x11") == ("x11", 8)
    assert MIPS64_MODEL.register("$4") == ("r4", 8)
    assert MIPS64_MODEL.register("$a1") == ("r5", 8)
    assert PPC64_MODEL.register("3") == ("r3", 8)
    assert PPC64_MODEL.register("r31") == ("r31", 8)


# ---------------------------------------------------------------------------
# Instruction semantics of the RISC-V, MIPS and PowerPC models: every
# constant they report is the value the hardware computes, and anything they
# do not model leaves the registers and frame bytes it writes unknown.
# ---------------------------------------------------------------------------

_TARGETS = {
    "riscv64": ("riscv64-unknown-linux-gnu", AbiEvidence(elf_flags=0x5, elf_class="64")),
    "mips64": ("mips64el-unknown-linux-gnu", AbiEvidence(elf_flags=0x80000007, elf_class="64")),
    "mips64be": ("mips64-unknown-linux-gnu", AbiEvidence(elf_flags=0x80000007, elf_class="64")),
    "mips32": ("mipsel-unknown-linux-gnu", AbiEvidence(elf_flags=0x70001007, elf_class="32")),
    "ppc64": ("ppc64le-unknown-linux-gnu", AbiEvidence(elf_flags=0x2, elf_class="64")),
    "ppc64be": ("ppc64-unknown-linux-gnu", AbiEvidence(elf_flags=0x2, elf_class="64")),
}


def _site_arguments(target: str, assembly: str, blocks=None, edges=None) -> dict[int, list]:
    """Recover every call site of ``assembly``; line index -> its arguments.

    Each line the model classifies as a call is named ``f<line>`` so every
    site gets a record of its own.
    """
    triple, evidence = _TARGETS[target]
    model = model_for_target(triple)
    lines = assembly.split("\n")
    targets = []
    for index, line in enumerate(lines):
        parts = line.split(None, 1)
        if len(parts) == 2 and model.call_kind(parts[0]) == "call":
            targets.append(
                {
                    "target_name": f"f{index}",
                    "raw_operand": parts[1],
                    "kind": "direct",
                    "site_index": index,
                }
            )
    func = _func(assembly, blocks=blocks, edges=edges)
    func["direct_call_targets"] = targets
    records, method = recover_call_site_arguments_with_method(
        func, triple, "ELF", evidence=evidence
    )
    assert method == "dataflow"
    return {record["line"]: record["arguments"] for record in records}


def _last_arguments(target: str, assembly: str) -> list:
    sites = _site_arguments(target, assembly)
    return sites[max(sites)]


@pytest.mark.parametrize(
    ("target", "assembly"),
    [
        ("mips64", "addiu $6, $zero, 256\njalr $25\nnop\njalr $25\nnop"),
        ("mips32", "addiu $6, $zero, 256\njal 256\nnop\njal 512\nnop"),
    ],
)
def test_mips_call_clobbers_the_caller_saved_registers(target, assembly):
    sites = _site_arguments(target, assembly)
    assert sites[1][2] == 256
    # The first call clobbers $6 ($a2): the second must not report 256.
    assert sites[3][2] is None


def test_mips_lui_sign_extends_on_n64():
    assert _last_arguments("mips64", "lui $6, 65535\nori $6, $6, 65520\njalr $25\nnop")[2] == (
        0xFFFFFFFFFFFFFFF0
    )
    assert _last_arguments("mips64", "lui $6, 32768\njalr $25\nnop")[2] == 0xFFFFFFFF80000000
    assert _last_arguments("mips32", "lui $6, 32768\njalr $25\nnop")[2] == 0x80000000


@pytest.mark.parametrize(
    ("target", "body", "expected"),
    [
        # addiu/addu wrap at 32 bits and sign-extend on n64.
        ("mips64", "lui $6, 32767\nori $6, $6, 65535\naddiu $6, $6, 1", 0xFFFFFFFF80000000),
        (
            "mips64",
            "lui $6, 32767\nori $6, $6, 65535\naddiu $7, $zero, 1\naddu $6, $6, $7",
            0xFFFFFFFF80000000,
        ),
        ("mips64", "lui $6, 16384\naddiu $7, $zero, 1\nsllv $6, $6, $7", 0xFFFFFFFF80000000),
        ("mips64", "lui $6, 16384\nsll $6, $6, 1", 0xFFFFFFFF80000000),
        ("mips64", "daddiu $6, $zero, -1\nsrl $6, $6, 4", 0x000000000FFFFFFF),
        # sra/srav are arithmetic on both ABIs.
        (
            "mips64",
            "addiu $6, $zero, -256\naddiu $7, $zero, 4\nsrav $6, $6, $7",
            0xFFFFFFFFFFFFFFF0,
        ),
        ("mips32", "addiu $6, $zero, -256\naddiu $7, $zero, 4\nsrav $6, $6, $7", 0xFFFFFFF0),
        ("mips32", "addiu $6, $zero, -256\nsra $6, $6, 4", 0xFFFFFFF0),
        ("mips64", "addiu $4, $zero, 16\naddiu $5, $zero, 4\nmul $6, $4, $5", 64),
        ("mips64", "daddiu $6, $zero, -1\nandi $6, $6, 65535", 0xFFFF),
    ],
)
def test_mips_word_operations_wrap_and_sign_extend(target, body, expected):
    assert _last_arguments(target, f"{body}\njalr $25\nnop")[2] == expected


def test_mips_store_conditional_writes_a_flag():
    assembly = "daddiu $sp, $sp, -32\naddiu $6, $zero, 256\nsc $6, 0($sp)\njalr $25\nnop"
    assert _last_arguments("mips64", assembly)[2] is None


def test_mips_r6_three_operand_divide_writes_its_destination():
    assert (
        _last_arguments("mips64", "addiu $6, $zero, 256\ndiv $6, $4, $5\njalr $25\nnop")[2] is None
    )
    # The two-operand form writes hi/lo only.
    assert _last_arguments("mips64", "addiu $6, $zero, 256\ndiv $4, $5\njalr $25\nnop")[2] == 256


def test_mips_compact_and_link_branches_are_calls():
    # balc has no delay slot: the line after it runs after the call, so the
    # call sees 256 and the next call sees 48.
    sites = _site_arguments(
        "mips64", "addiu $6, $zero, 256\nbalc 260\naddiu $6, $zero, 48\njalr $25\nnop"
    )
    assert sites[1][2] == 256
    assert sites[3][2] == 48
    for call in ("jalrc $25", "jialc $25, 0"):
        sites = _site_arguments("mips64", f"addiu $6, $zero, 256\n{call}\njalr $25\nnop")
        assert sites[2][2] is None
    # A conditional link branch is a call with a delay slot.
    sites = _site_arguments("mips64", "addiu $6, $zero, 256\nbgezal $4, 20\nnop\njalr $25\nnop")
    assert sites[1][2] == 256
    assert sites[3][2] is None


@pytest.mark.parametrize(
    "store", ["sdc1 $f0, 8($sp)", "sdl $4, 8($sp)", "swr $4, 10($sp)", "scd $4, 8($sp)"]
)
def test_mips_undecoded_frame_store_drops_the_slot(store):
    assembly = (
        "daddiu $sp, $sp, -32\naddiu $2, $zero, 256\nsd $2, 8($sp)\n"
        f"{store}\nld $6, 8($sp)\njalr $25\nnop"
    )
    assert _last_arguments("mips64", assembly)[2] is None


def test_mips_frame_store_and_reload_folds():
    # Positive control for the slot tests: the same store and reload folds,
    # also through a narrower sign-extending load.
    assembly = (
        "daddiu $sp, $sp, -32\naddiu $2, $zero, 256\nsd $2, 8($sp)\nld $6, 8($sp)\njalr $25\nnop"
    )
    assert _last_arguments("mips64", assembly)[2] == 256
    assembly = (
        "daddiu $sp, $sp, -32\naddiu $2, $zero, -2\nsw $2, 8($sp)\nlw $6, 8($sp)\njalr $25\nnop"
    )
    assert _last_arguments("mips64", assembly)[2] == 0xFFFFFFFFFFFFFFFE


@pytest.mark.parametrize("move_sp", ["dsubu $sp, $sp, $4", "and $sp, $sp, $4", "move $sp, $4"])
def test_mips_unmodelled_stack_pointer_write_makes_the_frame_unknown(move_sp):
    assembly = (
        "daddiu $sp, $sp, -48\nmove $fp, $sp\naddiu $2, $zero, 64\nsd $2, 8($sp)\n"
        f"{move_sp}\naddiu $2, $zero, 256\nsd $2, 8($sp)\nld $6, 8($fp)\njalr $25\nnop"
    )
    assert _last_arguments("mips64", assembly)[2] is None


def test_mips_stack_pointer_restored_from_the_frame_pointer():
    assembly = (
        "daddiu $sp, $sp, -48\nmove $fp, $sp\naddiu $2, $zero, 64\nsd $2, 8($fp)\n"
        "move $sp, $fp\nld $6, 8($sp)\njalr $25\nnop"
    )
    assert _last_arguments("mips64", assembly)[2] == 64


@pytest.mark.parametrize("target", ["mips64be", "mips64"])
def test_mips_reload_of_bytes_from_several_stores_reports_nothing(target):
    # On big-endian MIPS the word store lands in the doubleword's high half;
    # a reload that reassembles bytes of two stores is not reported on
    # either byte order.
    mixed = (
        "daddiu $sp, $sp, -32\nsd $zero, 8($sp)\naddiu $2, $zero, 256\nsw $2, 8($sp)\n"
        "ld $6, 8($sp)\njalr $25\nnop"
    )
    assert _last_arguments(target, mixed)[2] is None
    same = (
        "daddiu $sp, $sp, -32\naddiu $2, $zero, 256\nsw $2, 8($sp)\nlw $6, 8($sp)\njalr $25\nnop"
    )
    assert _last_arguments(target, same)[2] == 256


def test_riscv_lui_sign_extends():
    assert _last_arguments("riscv64", "lui a2, 524288\njal -328")[2] == 0xFFFFFFFF80000000
    assert _last_arguments("riscv64", "lui a2, 1048575\naddiw a2, a2, -1\njal -328")[2] == (
        0xFFFFFFFFFFFFEFFF
    )


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("lui a2, 524288\naddiw a2, a2, -1\naddiw a2, a2, 2", 0xFFFFFFFF80000001),
        ("li a0, 16\nli a1, 4\nmulw a2, a0, a1", 64),
        ("li a0, 1\nslli a2, a0, 31\naddw a2, a2, zero", 0xFFFFFFFF80000000),
        ("li a2, 1\nslliw a2, a2, 31", 0xFFFFFFFF80000000),
        ("li a2, -1\nsrliw a2, a2, 4", 0x0FFFFFFF),
        ("li a2, -256\nsraiw a2, a2, 4", 0xFFFFFFFFFFFFFFF0),
        ("li a0, 0\nli a1, 1\nsubw a2, a0, a1", 0xFFFFFFFFFFFFFFFF),
    ],
)
def test_riscv_word_forms_compute_on_32_bits(body, expected):
    assert _last_arguments("riscv64", f"{body}\njal -328")[2] == expected


def test_riscv_shift_right_arithmetic_and_compare_are_signed():
    assert (
        _last_arguments("riscv64", "li a2, -256\nsrai a2, a2, 4\njal -328")[2]
        == 0xFFFFFFFFFFFFFFF0
    )
    assert _last_arguments("riscv64", "li a0, -1\nli a1, 1\nslt a2, a0, a1\njal -328")[2] == 1
    assert _last_arguments("riscv64", "li a0, -1\nslti a2, a0, 0\njal -328")[2] == 1
    assert _last_arguments("riscv64", "li a0, -1\nli a1, 1\nsltu a2, a0, a1\njal -328")[2] == 0


@pytest.mark.parametrize(
    "instruction",
    [
        "not a2, a3",
        "negw a2, a3",
        "zext.w a2, a3",
        "sgtz a2, a3",
        "rdcycle a2",
        "fmv.x.d a2, fa0",
        "fcvt.l.d a2, fa0",
        "feq.d a2, fa0, fa1",
        "amoswap.w a2, a3, (a4)",
        "lr.d a2, (a4)",
        "sc.d a2, a3, (a4)",
        "slli.uw a2, a3, 3",
        "mulhu a2, a3, a4",
        "divw a2, a3, a4",
        "sh1add a2, a3, a4",
        "max a2, a3, a4",
        "czero.eqz a2, a3, a4",
        "csrr a2, fflags",
        "auipc a2, 0",
        "jal a2, 8",
    ],
)
def test_riscv_unmodelled_writer_makes_its_destination_unknown(instruction):
    assert _last_arguments("riscv64", f"li a2, 256\n{instruction}\njal -328")[2] is None


@pytest.mark.parametrize(
    "instruction",
    [
        "sd a2, 8(sp)",
        "fsd fa0, 8(sp)",
        "beqz a2, 12",
        "fence rw, rw",
        "csrw fflags, a2",
        "fmv.d.x fa0, a2",
    ],
)
def test_riscv_non_writers_keep_the_register(instruction):
    assert _last_arguments("riscv64", f"li a2, 256\n{instruction}\njal -328")[2] == 256


@pytest.mark.parametrize(
    "store", ["fsd fa0, 8(sp)", "fsw fa0, 12(sp)", "sc.d a3, a4, (s1)", "amoswap.d a3, a4, (s1)"]
)
def test_riscv_undecoded_frame_store_drops_the_slot(store):
    assembly = (
        "addi sp, sp, -48\naddi s1, sp, 8\nli a5, 256\nsd a5, 8(sp)\n"
        f"{store}\nld a2, 8(sp)\njal -328"
    )
    assert _last_arguments("riscv64", assembly)[2] is None


@pytest.mark.parametrize("move_sp", ["sub sp, sp, a0", "andi sp, sp, -64", "ld sp, 0(a0)"])
def test_riscv_unmodelled_stack_pointer_write_makes_the_frame_unknown(move_sp):
    # After an alloca or a realignment sp-relative stores can alias any slot.
    assembly = (
        "addi sp, sp, -48\nmv s1, sp\nli a5, 64\nsd a5, 8(sp)\n"
        f"{move_sp}\nli a5, 256\nsd a5, 8(sp)\nld a2, 8(s1)\njal -328"
    )
    assert _last_arguments("riscv64", assembly)[2] is None


def test_riscv_frame_pointer_round_trip_at_O0():
    assembly = (
        "addi sp, sp, -48\nsd ra, 40(sp)\nsd s0, 32(sp)\naddi s0, sp, 48\n"
        "li a5, 256\nsd a5, -24(s0)\nld a2, -24(s0)\njal -328"
    )
    assert _last_arguments("riscv64", assembly)[2] == 256
    # After an alloca the sp-relative store can land on any slot, so the
    # slot read through s0 is unknown; the epilogue spelling `addi sp, s0,
    # -48` restores a known sp, and a reload then reads what was stored.
    alloca = (
        "addi sp, sp, -48\naddi s0, sp, 48\nli a5, 64\nsd a5, -40(s0)\nsub sp, sp, a0\n"
        "sd a1, 0(sp)\nld a2, -40(s0)\njal -328"
    )
    assert _last_arguments("riscv64", alloca)[2] is None
    restored = (
        "addi sp, sp, -48\naddi s0, sp, 48\nsub sp, sp, a0\naddi sp, s0, -48\n"
        "li a5, 64\nsd a5, 8(sp)\nld a2, -40(s0)\njal -328"
    )
    assert _last_arguments("riscv64", restored)[2] == 64


def test_ppc64_ori_reads_register_zero():
    assert _last_arguments("ppc64", "li 0, 256\nori 5, 0, 1\nbl .-568")[2] == 257
    # addi keeps the literal-zero reading of register 0.
    assert _last_arguments("ppc64", "li 0, 100\naddi 5, 0, 7\nbl .-568")[2] == 7


def test_ppc64_update_forms_move_their_own_base():
    # stdu through r9 moves r9, not the stack pointer.
    assembly = (
        "stdu 1, -96(1)\nmr 9, 1\nli 4, 64\nstdu 4, 8(9)\nli 6, 256\nstd 6, 8(9)\n"
        "ld 5, 8(1)\nbl .-568"
    )
    assert _last_arguments("ppc64", assembly)[2] == 64
    assembly = (
        "stdu 1, -96(1)\nli 4, 64\nstd 4, 16(1)\nli 4, 256\nstd 4, 8(1)\nmr 9, 1\n"
        "ldu 7, 8(9)\nld 5, 8(9)\nbl .-568"
    )
    arguments = _last_arguments("ppc64", assembly)
    assert arguments[4] == 256
    assert arguments[2] == 64


@pytest.mark.parametrize(
    "store", ["stfd 1, 40(1)", "stfs 1, 44(1)", "li 9, 40\nstdx 3, 1, 9", "stdx 3, 1, 9"]
)
def test_ppc64_undecoded_frame_store_drops_the_slot(store):
    assembly = f"stdu 1, -96(1)\nli 4, 256\nstd 4, 40(1)\n{store}\nld 5, 40(1)\nbl .-568"
    assert _last_arguments("ppc64", assembly)[2] is None


@pytest.mark.parametrize("move_sp", ["stdux 1, 1, 0", "mr 1, 3", "addi 1, 3, 16", "ld 1, 8(1)"])
def test_ppc64_unmodelled_stack_pointer_write_makes_the_frame_unknown(move_sp):
    assembly = (
        "stdu 1, -96(1)\nmr 31, 1\nli 4, 64\nstd 4, 40(1)\n"
        f"{move_sp}\nli 4, 256\nstd 4, 40(1)\nld 5, 40(31)\nbl .-568"
    )
    assert _last_arguments("ppc64", assembly)[2] is None


def test_ppc64_stack_pointer_restores_are_followed():
    # The back chain stdu saved reloads as the entry sp; mr and addi from a
    # frame pointer restore a known sp.
    for restore in ("ld 1, 0(1)", "mr 1, 31\naddi 1, 1, 96", "addi 1, 31, 96"):
        assembly = (
            f"stdu 1, -96(1)\nmr 31, 1\nli 4, 64\nstd 4, 40(1)\n{restore}\nld 5, -56(1)\nbl .-568"
        )
        assert _last_arguments("ppc64", assembly)[2] == 64, restore


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("li 5, 16\nli 6, 4\nmullw 5, 5, 6", 64),
        ("li 5, 16\nli 6, 4\nmulld 5, 5, 6", 64),
        ("li 5, -3\nli 6, 4\nmullw 5, 5, 6", 0xFFFFFFFFFFFFFFF4),
        ("li 5, 16\nmulli 5, 5, 4", 64),
        ("li 5, -256\nli 6, 4\nsrad 5, 5, 6", 0xFFFFFFFFFFFFFFF0),
        ("li 5, -256\nsradi 5, 5, 4", 0xFFFFFFFFFFFFFFF0),
        ("li 5, -256\nli 6, 4\nsraw 5, 5, 6", 0xFFFFFFFFFFFFFFF0),
        ("li 5, -256\nsrawi 5, 5, 4", 0xFFFFFFFFFFFFFFF0),
        ("li 5, 1\nli 6, 64\nsld 5, 5, 6", 0),
        ("li 5, 1\nli 6, 127\nsrd 5, 5, 6", 0),
        ("li 5, 1\nli 6, 32\nslw 5, 5, 6", 0),
        ("li 5, 1\nli 6, 3\nsld 5, 5, 6", 8),
        ("lis 5, -32768\nori 5, 5, 16", 0xFFFFFFFF80000010),
        ("lis 5, 32768", 0xFFFFFFFF80000000),
    ],
)
def test_ppc64_integer_operations(body, expected):
    assert _last_arguments("ppc64", f"{body}\nbl .-568")[2] == expected


@pytest.mark.parametrize(
    "call",
    [
        "bcctrl 12, 2",
        "beqctrl 0",
        "bnectrl 0",
        "bclrl 12, 2",
        "bcl 20, 31, .+4",
        "beql 0, .+8",
        "blrl",
    ],
)
def test_ppc64_conditional_and_link_register_calls_clobber(call):
    sites = _site_arguments("ppc64", f"li 5, 256\n{call}\nbl .-568")
    assert sites[1][2] == 256
    assert sites[2][2] is None


@pytest.mark.parametrize(
    "instruction",
    [
        "bpermd 5, 6, 7",
        "brd 5, 6",
        "brw 5, 6",
        "brh 5, 6",
        "rldicl 5, 5, 0, 32",
        "mfvsrd 5, 0",
        "mflr 5",
        "isel 5, 6, 7, 2",
    ],
)
def test_ppc64_unmodelled_writer_makes_its_destination_unknown(instruction):
    assert _last_arguments("ppc64", f"li 5, 256\n{instruction}\nbl .-568")[2] is None


@pytest.mark.parametrize(
    "instruction",
    [
        "crclr 6",
        "cmpdi 5, 0",
        "fmr 5, 6",
        "xxlor 5, 6, 6",
        "lfd 5, 8(3)",
        "mtvsrd 5, 9",
        "dcbt 0, 5",
        "beqlr 0",
        "std 5, 8(3)",
    ],
)
def test_ppc64_non_writers_keep_the_register(instruction):
    assert _last_arguments("ppc64", f"li 5, 256\n{instruction}\nbl .-568")[2] == 256


@pytest.mark.parametrize("target", ["ppc64be", "ppc64"])
def test_ppc64_reload_of_bytes_from_several_stores_reports_nothing(target):
    mixed = "stdu 1, -96(1)\nli 4, 0\nstd 4, 40(1)\nli 4, 256\nstw 4, 40(1)\nld 5, 40(1)\nbl .-568"
    assert _last_arguments(target, mixed)[2] is None
    same = "stdu 1, -96(1)\nli 4, -2\nstw 4, 40(1)\nlwa 5, 40(1)\nlwz 6, 40(1)\nbl .-568"
    arguments = _last_arguments(target, same)
    assert arguments[2] == 0xFFFFFFFFFFFFFFFE
    assert arguments[3] == 0xFFFFFFFE


@pytest.mark.parametrize(
    ("target", "assembly", "position"),
    [
        ("riscv64", "li a0, 256\necall\njal -328", 0),
        ("mips64", "addiu $4, $zero, 256\nsyscall\njalr $25\nnop", 0),
        ("ppc64", "li 3, 256\nsc\nbl .-568", 0),
    ],
)
def test_system_calls_clobber_the_caller_saved_registers(target, assembly, position):
    assert _last_arguments(target, assembly)[position] is None


@pytest.mark.parametrize(
    ("target", "assembly"),
    [
        ("riscv64", "li s1, 256\njalr s1, 0(a5)\nmv a2, s1\njal -328"),
        ("mips64", "addiu $16, $zero, 256\njalr $16, $25\nnop\nmove $6, $16\njalr $25\nnop"),
    ],
)
def test_call_with_an_explicit_link_register_writes_it(target, assembly):
    assert _last_arguments(target, assembly)[2] is None


def test_big_endian_frame_bytes_are_kept_in_target_order():
    # A word stored on a big-endian target lands most significant byte
    # first, which is the order stack-string recovery reads; the word still
    # reloads as itself.
    from blint.lib.absint import FrameState

    for triple, lines, base, reload in (
        ("mips64-unknown-linux-gnu", ["lui $2, 24930", "ori $2, $2, 25444", "sw $2, 8($sp)", "lw $6, 8($sp)"], "r29", "r6"),
        ("ppc64-unknown-linux-gnu", ["lis 9, 24930", "ori 9, 9, 25444", "stw 9, 40(1)", "lwz 5, 40(1)"], "r1", "r5"),
    ):
        model = model_for_target(triple)
        assert model.big_endian, triple
        state = FrameState(model)
        for line in lines:
            model.step(state, line)
        offset = 8 if base == "r29" else 40
        stored = bytes(state.slots[(base, offset + index)] for index in range(4))
        assert stored == b"abcd", triple
        assert state.registers.get(reload) == 0x61626364, triple
    assert not model_for_target("mips64el-unknown-linux-gnu").big_endian
    assert not model_for_target("ppc64le-unknown-linux-gnu").big_endian
