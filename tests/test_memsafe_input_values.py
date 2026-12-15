"""Values from input: the engine flag the input rules read.

The bytes a call the API table marks as reading from outside the
process fills carry ``from_input`` through loads, shifts and
arithmetic; a load from a constant table does not. The parameters
of an exported function, and the contents of the objects they point
to, are from input; the same function analysed as a local one is
not. Expectations come from the fixture sources named below.
"""

from functools import cache
from pathlib import Path

import lief
import pytest

from blint.lib.binary import parse
from blint.lib.debuginfo.reader import read_debug_info
from blint.lib.memsafe.apis import table
from blint.lib.memsafe.cfa import read_call_frame_info
from blint.lib.memsafe.domain import Value, constant
from blint.lib.memsafe.effects import terminated_positions
from blint.lib.memsafe.engine import analyze_function, call_names_for_binary
from blint.lib.memsafe.state import Pointer
from blint.lib.memsafe.summaries import analyze_binary

pytestmark = pytest.mark.needs_disassembler

SUBSET = "tests/data/memory-safety"
BUILDS = {
    "x86_64-O0": ("zig/linux-x86_64-gnu", "plain-O0", "x86_64-linux-gnu"),
    "x86_64-O2": ("zig/linux-x86_64-gnu", "plain-O2", "x86_64-linux-gnu"),
    "aarch64-O0": ("zig/linux-aarch64-gnu", "plain-O0", "aarch64-linux-gnu"),
    "aarch64-O2": ("zig/linux-aarch64-gnu", "plain-O2", "aarch64-linux-gnu"),
}


@cache
def _pass(build: str, fixture: str):
    target, opt, arch_target = BUILDS[build]
    path = f"{SUBSET}/bin/{target}/{opt}/{fixture}.so"
    parsed = lief.parse(path)
    meta = parse(path, True)
    out = analyze_binary(
        parsed,
        arch_target=arch_target,
        call_names=call_names_for_binary(meta, parsed),
        debug_info=read_debug_info(path, lief_obj=parsed),
        cfi=read_call_frame_info(parsed),
    )
    return out, parsed, path


def _symbol(parsed, name: str):
    found = [s for s in parsed.symbols if s.name == name and s.value]
    assert found, name
    return found[0]


def _analysis(build: str, fixture: str, function: str):
    out, parsed, _path = _pass(build, fixture)
    address = _symbol(parsed, function).value
    return out, parsed, out.analyses[address]


def _return_values(analysis):
    fx = analysis.fixed_point
    family = fx.ctx.convention.integer_return_registers[0]
    return [
        state.registers.get(family)
        for state in analysis.return_states.values()
        if isinstance(state.registers.get(family), Value)
    ]


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_read_filled_bytes_stay_input_through_the_shift(build):
    # bin19 input_shift_from_read: read(fd, buf, n), then
    # buf[0] << 8 | buf[1] is the return value.
    _out, _parsed, analysis = _analysis(build, "binary__bin19_detector_traps2", "input_shift_from_read")
    values = _return_values(analysis)
    assert values
    assert any(v.from_input for v in values), [v.desc() for v in values]


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_constant_table_load_is_not_input(build):
    _out, _parsed, analysis = _analysis(build, "binary__bin19_detector_traps2", "const_table_shift")
    values = _return_values(analysis)
    assert values
    assert not any(v.from_input for v in values), [v.desc() for v in values]


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_exported_parameter_contents_are_input(build):
    # bin12 bad_size_from_input builds its malloc size from the
    # exported header parameter's bytes.
    _out, _parsed, analysis = _analysis(
        build, "binary__bin12_contracts_and_input", "bad_size_from_input"
    )
    family = analysis.fixed_point.ctx.convention.integer_argument_registers[0]
    mallocs = [obs for obs in analysis.observations if obs.call_name == "malloc"]
    assert mallocs
    value = mallocs[0].state.registers.get(family)
    assert isinstance(value, Value)
    assert value.from_input, value.desc()


def test_local_parameter_contents_are_not_input():
    # The same function analysed as a local one: its parameter's
    # bytes are the caller's business, not known input.
    target, opt, arch_target = BUILDS["x86_64-O0"]
    path = f"{SUBSET}/bin/{target}/{opt}/binary__bin12_contracts_and_input.so"
    parsed = lief.parse(path)
    symbol = _symbol(parsed, "bad_size_from_input")
    analysis = analyze_function(
        parsed,
        address=symbol.value,
        size=symbol.size,
        arch_target=arch_target,
        call_names=call_names_for_binary(parse(path, True), parsed),
        name=symbol.name,
        params_from_input=False,
    )
    assert analysis.converged
    family = analysis.fixed_point.ctx.convention.integer_argument_registers[0]
    mallocs = [obs for obs in analysis.observations if obs.call_name == "malloc"]
    assert mallocs
    value = mallocs[0].state.registers.get(family)
    assert isinstance(value, Value)
    assert not value.from_input, value.desc()


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_summary_carries_input_return_and_termination(build):
    out, parsed, _path = _pass(build, "binary__bin19_detector_traps2")
    shift = _symbol(parsed, "input_shift_from_read").value
    assert out.summaries[shift].returns.from_input
    # terminate_it19 stores the terminator only when n > 63: the fact is
    # conditional on its second argument, and a call passing 64 meets it.
    terminate = out.summaries[_symbol(parsed, "terminate_it19").value]
    assert not terminate.terminates
    width = 32 if build.startswith("i386") else 64
    assert terminated_positions(terminate, lambda at: constant(64, width) if at == 1 else None) == {0}
    assert terminated_positions(terminate, lambda at: constant(10, width) if at == 1 else None) == set()
    assert terminated_positions(terminate, lambda at: None) == set()


def test_input_positions_come_from_the_table():
    entries = table()
    for name, positions in (
        ("read", (1,)),
        ("pread", (1,)),
        ("recv", (1,)),
        ("recvfrom", (1,)),
        ("fread", (0,)),
        ("fgets", (0,)),
        ("readlink", (1,)),
    ):
        entry = entries.lookup(name, ("glibc",), "")
        assert entry is not None and entry.input_arguments == positions, name
        assert entry.citation
    for name in ("scanf", "sscanf", "fscanf"):
        entry = entries.lookup(name, ("glibc",), "")
        assert entry is not None and entry.input_variadic, name
        assert entry.citation


def test_input_entries_cover_fortified_and_c23_names():
    entries = table()
    for name, positions in (
        ("__read_chk", (1,)),
        ("__pread_chk", (1,)),
        ("__pread64_chk", (1,)),
        ("pread64", (1,)),
        ("__recv_chk", (1,)),
        ("__recvfrom_chk", (1,)),
        ("__fgets_chk", (0,)),
        ("__fread_chk", (0,)),
        ("__readlink_chk", (1,)),
        ("gets", (0,)),
    ):
        entry = entries.lookup(name, ("glibc",), "")
        assert entry is not None and entry.input_arguments == positions, name
    for name in ("__isoc99_fscanf", "__isoc23_fscanf"):
        entry = entries.lookup(name, ("glibc",), "")
        assert entry is not None and entry.input_variadic, name
    for name in ("getline", "getdelim"):
        entry = entries.lookup(name, ("glibc",), "")
        assert entry is not None and entry.input_deref == (0,), name
    for name in ("fgetc", "getc", "getchar"):
        entry = entries.lookup(name, ("glibc",), "")
        assert entry is not None and entry.returns.input, name
    entry = entries.lookup("_read", ("ucrt",), "")
    assert entry is not None and entry.input_arguments == (1,)
    for name in ("__p___argc", "__p___argv"):
        entry = entries.lookup(name, ("ucrt",), "")
        assert entry is not None and entry.returns.input_object, name


def test_sscanf_outputs_follow_its_source_string():
    # sscanf converts memory: its outputs are input only when the
    # string it parses (argument 0) holds input.
    entry = table().lookup("sscanf", ("glibc",), "")
    assert entry is not None and entry.input_variadic and entry.input_from == 0


# -- the program entry --------------------------------------------------------

DEMO = "tests/data/plain-libc-demo.elf"


@cache
def _demo_pass():
    parsed = lief.parse(DEMO)
    meta = parse(DEMO, True)
    out = analyze_binary(
        parsed,
        arch_target="aarch64-linux-gnu",
        call_names=call_names_for_binary(meta, parsed),
        debug_info=read_debug_info(DEMO, lief_obj=parsed),
        cfi=read_call_frame_info(parsed),
    )
    return out, parsed


def test_program_entry_found_from_the_start_routine():
    # The PIE start routine loads main out of a GOT slot and hands it to
    # __libc_start_main; the slot's relocation names main.
    out, parsed = _demo_pass()
    main = _symbol(parsed, "main").value
    analysis = out.analyses[main]
    assert analysis.fixed_point.ctx.program_entry
    others = [a for address, a in out.analyses.items() if address != main and a.fixed_point is not None]
    assert others and not any(a.fixed_point.ctx.program_entry for a in others)


def test_program_entry_argument_count_is_call_input():
    out, parsed = _demo_pass()
    analysis = out.analyses[_symbol(parsed, "main").value]
    fx = analysis.fixed_point
    entry = fx.entry_states[min(fx.entry_states)]
    family = fx.ctx.convention.integer_argument_registers[0]
    count = entry.read_register(family)
    assert count.from_input_call, count.desc()
    # The argument vector's cells hold the addresses of input strings.
    vector = fx.ctx.convention.integer_argument_registers[1]
    assert not entry.read_register(vector).from_input_call


def test_shared_objects_have_no_program_entry():
    from blint.lib.memsafe.summaries import program_entry_function

    for path in (
        f"{SUBSET}/bin/zig/linux-x86_64-gnu/plain-O0/binary__bin19_detector_traps2.so",
        "tests/data/universal/bin05-thin-arm64-O0.dylib",
    ):
        parsed = lief.parse(path)
        assert (
            program_entry_function(
                parsed,
                arch_target="aarch64-apple-darwin" if path.endswith(".dylib") else "x86_64-linux-gnu",
                function_list=[],
                graph={},
                call_names=None,
                debug_info=None,
                cfi=None,
                import_lookup=None,
                memory=None,
            )
            is None
        ), path


# -- engine traps -------------------------------------------------------------
#
# The functions below live in the engine-traps fixture source. Each
# test skips, naming the missing function, until the fixture binaries
# are rebuilt with it.

ENGINE_TRAPS = "binary__bin20_engine_traps"


def _trap(build: str, function: str):
    target, opt, _arch_target = BUILDS[build]
    path = f"{SUBSET}/bin/{target}/{opt}/{ENGINE_TRAPS}.so"
    if not Path(path).is_file():
        pytest.skip(f"{path} is not built yet")
    out, parsed, _path = _pass(build, ENGINE_TRAPS)
    found = [s for s in parsed.symbols if s.name == function and s.value]
    if not found:
        pytest.skip(f"{function} is not in {path} yet")
    return out, out.analyses[found[0].value]


def _returns(analysis):
    """Every return-register reading, the flags of an emptied register included."""
    fx = analysis.fixed_point
    family = fx.ctx.convention.integer_return_registers[0]
    return [
        state.read_register(family)
        for state in analysis.return_states.values()
        if not isinstance(state.registers.get(family), Pointer)
    ]


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize(
    "function",
    [
        "input_after_partial_overwrite_e20",
        "input_after_unknown_index_store_e20",
        "input_heap_after_call_e20",
        "input_xor_e20",
        "input_decrement_e20",
        "input_memcpy_e20",
        "input_byte_swap_e20",
        "input_through_loop_e20",
        "input_sscanf_from_read_e20",
        "input_getline_e20",
    ],
)
def test_input_survives(build, function):
    _out, analysis = _trap(build, function)
    values = _returns(analysis)
    assert values and any(v.from_input_call for v in values), [v.desc() for v in values]


@pytest.mark.parametrize("build", ["x86_64-O0", "x86_64-O2", "aarch64-O2"])
def test_input_load_at_unknown_index(build):
    _out, analysis = _trap(build, "input_unknown_index_load_e20")
    values = _returns(analysis)
    assert values and any(v.from_input_call for v in values), [v.desc() for v in values]


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize(
    "function",
    [
        "noinput_counter_after_indexed_store_e20",
        "noinput_local_after_fread_e20",
        "noinput_local_after_scanf_e20",
    ],
)
def test_frame_beside_input_is_not_input(build, function):
    _out, analysis = _trap(build, function)
    values = _returns(analysis)
    assert values and not any(v.from_input for v in values), [v.desc() for v in values]


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("function", ["noinput_internal_caller_e20", "noinput_sscanf_constant_e20"])
def test_no_call_input(build, function):
    _out, analysis = _trap(build, function)
    values = _returns(analysis)
    assert values and not any(v.from_input_call for v in values), [v.desc() for v in values]


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("function", ["input_param_plus_one_e20", "input_param_times_three_e20"])
def test_exported_parameter_arithmetic_stays_input(build, function):
    _out, analysis = _trap(build, function)
    values = _returns(analysis)
    assert values and all(v.from_input and not v.from_input_call for v in values), [
        v.desc() for v in values
    ]


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_exported_summaries_pass_no_input_inward(build):
    # A summary carries only input from real input calls: the exported
    # parameters are input to outside callers, not to this binary's.
    out, _analysis = _trap(build, "scale_e20")
    assert not out.summaries[_trap_address(build, "scale_e20")].returns.from_input
    assert not out.summaries[_trap_address(build, "copy_byte_e20")].input_writes


def _trap_address(build: str, function: str) -> int:
    _out, parsed, _path = _pass(build, ENGINE_TRAPS)
    return _symbol(parsed, function).value


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_terminates_needs_a_byte_zero_on_every_path(build):
    out, _analysis = _trap(build, "terminate_first_e20")
    assert out.summaries[_trap_address(build, "terminate_first_e20")].terminates == frozenset({0})
    for function in ("reset_count_e20", "maybe_terminate_e20"):
        summary = out.summaries.get(_trap_address(build, function))
        assert summary is None or not summary.terminates, function


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_read_extent_includes_callee_reads(build):
    out, _analysis = _trap(build, "read_through_callee_e20")
    summary = out.summaries[_trap_address(build, "read_through_callee_e20")]
    assert 0 in summary.reads_params
    assert summary.reads_extent.get(0) in (None, 8), summary.reads_extent
    summary = out.summaries[_trap_address(build, "read_through_memcmp_e20")]
    assert summary.reads_params >= {0, 1}
    assert summary.reads_extent.get(0) == 16 and summary.reads_extent.get(1) == 16, summary.reads_extent
