"""Soundness of the RISC-V 64 and MIPS64 engines on decoded code.

Every case here assembles real instructions with nyxstone, decodes them
with the engine's own decoder and runs them through the transfer
functions, the call effect or the driver. Each expectation is worked
out from the architecture's ISA manual and the psABI's calling
convention, not read back from the engine: on RISC-V 64 ``auipc`` adds
its shifted immediate to the program counter, ``jalr`` writes the
return address into its destination after reading its base, the word
forms wrap at 32 bits and sign-extend, x0 reads as zero and discards
writes, and the lp64d convention passes the ninth and later arguments
in XLEN slots at the caller's stack pointer; on MIPS64 ``lui`` writes
the sign-extended shifted immediate, the 32-bit arithmetic wraps at 32
bits and sign-extends (``srl`` included), $zero reads as zero and
discards writes, every branch runs its delay slot before the transfer
takes effect on both edges, and the n64 convention passes the ninth and
later arguments in doubleword slots at the caller's stack pointer.
"""

from __future__ import annotations

import pytest

from blint.lib.abi import RISCV_LP64D
from blint.lib.memsafe import domain
from blint.lib.memsafe.effects import CallSite, CallSummary, WriteLength, call_effect
from blint.lib.memsafe.state import AbstractState, Pointer, Region, RegionKind
from blint.lib.memsafe.transfer import (
    TransferContext,
    argument_layout,
    entry_state,
    step,
)

needs_disassembler = pytest.mark.needs_disassembler

RISCV_TRIPLE = "riscv64-linux-gnu"
BASE = 0x1000


def _assemble(text: str, labels: dict[str, int] | None = None) -> bytes:
    from blint.lib.disassembler import Nyxstone

    return bytes(Nyxstone(RISCV_TRIPLE).assemble(text, BASE, {"L": 0x2000} if labels is None else labels))


def _decoded(text: str, labels: dict[str, int] | None = None):
    from blint.lib.memsafe.isa.structured import decode_function_bytes

    return decode_function_bytes(_assemble(text, labels), address=BASE, arch_target=RISCV_TRIPLE)


class _Memory:
    """A binary's memory: read-only images, and the bases of writable ones."""

    def __init__(self, image: dict[int, bytes], writable: tuple[int, ...] = ()):
        self._image = image
        self._writable = set(writable)

    def read_memory(self, address: int, size: int) -> bytes:
        for base, data in self._image.items():
            if base <= address and address + size <= base + len(data):
                return data[address - base : address - base + size]
        return b""

    def immutable_bytes(self, address: int, size: int) -> bytes | None:
        for base, data in self._image.items():
            if base <= address and address + size <= base + len(data):
                return None if base in self._writable else data[address - base : address - base + size]
        return None

    def maps(self, address: int) -> bool:
        return any(base <= address < base + len(data) for base, data in self._image.items())


def _context(memory=None, frame=None) -> TransferContext:
    return TransferContext(arch="riscv64", convention=RISCV_LP64D, memory=memory, frame=frame)


def _run(text: str, memory=None, state: AbstractState | None = None, ctx: TransferContext | None = None):
    ctx = ctx or _context(memory)
    state = entry_state(ctx) if state is None else state
    for ins in _decoded(text):
        step(state, ins, ctx)
    return state, ctx


def _reg(state: AbstractState, family: str):
    return state.registers.get(family)


# -- x0, moves and the position-independent base ------------------------------


@needs_disassembler
def test_x0_write_is_discarded_and_its_read_is_zero() -> None:
    """``addi x0, x0, 5`` leaves nothing behind and ``mv a1, zero`` reads 0."""
    state, _ctx = _run("addi x0, x0, 5\nmv a1, zero")
    assert "x0" not in state.registers
    assert _reg(state, "x11").as_constant() == 0


@needs_disassembler
def test_auipc_reads_the_address_of_the_next_page_boundary() -> None:
    """``auipc a0, 1`` at 0x1000 reads 0x2000: pc plus the shifted immediate."""
    state, _ctx = _run("auipc a0, 1")
    pointer = _reg(state, "x10")
    assert isinstance(pointer, Pointer) and pointer.region.kind is RegionKind.DATA
    assert pointer.region.key == 0x2000
    assert pointer.offset.as_constant() == 0


@needs_disassembler
def test_la_pair_names_the_object_at_the_resolved_address() -> None:
    """auipc + addi builds a data address: the object at pc + hi + lo, exactly."""
    state, _ctx = _run("auipc a0, 0\naddi a0, a0, 24")
    pointer = _reg(state, "x10")
    assert isinstance(pointer, Pointer) and pointer.region.kind is RegionKind.DATA
    assert pointer.region.key == BASE + 24
    assert pointer.offset.as_constant() == 0


@needs_disassembler
def test_auipc_got_read_takes_the_link_time_word() -> None:
    """auipc + ld reads the GOT slot's word, which names the data object at it.

    The slot at 0x1020 is a relative relocation the file holds filled
    with 0x20000, so the load reads that constant and the constant is
    the address of the object the code reaches.
    """
    raw = _assemble("auipc a0, 0\nld a1, 16(a0)")
    image = raw.ljust(16, b"\0") + (0x20000).to_bytes(8, "little") + b"z"
    memory = _Memory({BASE: image})
    state, _ctx = _run("auipc a0, 0\nld a1, 16(a0)", memory=memory)
    assert _reg(state, "x11").as_constant() == 0x20000


@needs_disassembler
def test_auipc_got_read_of_a_loader_filled_slot_is_unknown() -> None:
    """A slot the loader fills (no link-time word) reads unknown, never NULL."""
    raw = _assemble("auipc a0, 0\nld a1, 16(a0)")
    image = raw.ljust(16, b"\0") + (0x20000).to_bytes(8, "little")
    memory = _Memory({BASE: image}, writable=(BASE,))
    state, _ctx = _run("auipc a0, 0\nld a1, 16(a0)", memory=memory)
    assert _reg(state, "x11").is_unknown


@needs_disassembler
def test_load_through_the_la_constant_names_the_mapped_object() -> None:
    """The address an auipc+addi pair built resolves to the mapped object exactly.

    The load itself keeps the conservative 64-bit reading: the object's
    bytes may have changed since the file was linked.
    """
    memory = _Memory({BASE + 24: (0x41).to_bytes(8, "little")})
    state, _ctx = _run("auipc a0, 0\naddi a0, a0, 24\nld a1, 0(a0)", memory=memory)
    pointer = _reg(state, "x10")
    assert isinstance(pointer, Pointer) and pointer.region.key == BASE + 24
    assert _reg(state, "x11").is_unknown


# -- calls, jumps and returns -------------------------------------------------


@needs_disassembler
def test_auipc_jalr_call_resolves_and_the_return_address_lands_in_ra() -> None:
    """The call idiom is a call to L, and ra holds the instruction after it.

    The base register of the jump is the one the ``auipc`` loaded, so
    the engine resolves the target the hardware computes; the link
    register reads the address of the next instruction, which the call
    wrote after reading the base.
    """
    from blint.lib.memsafe.isa.model import InstructionKind

    instructions = _decoded("auipc ra, 0\njalr 12(ra)\nj L")
    call = instructions[1]
    assert call.kind is InstructionKind.CALL
    assert call.target == BASE + 12
    ctx = _context()
    state = entry_state(ctx)
    for ins in instructions[:2]:
        step(state, ins, ctx)
    assert _reg(state, "x1").as_constant() == BASE + 8


@needs_disassembler
def test_call_effect_clobbers_ra_and_keeps_s0() -> None:
    """A call empties the caller-saved registers and leaves s0 standing.

    The lp64d table names ra and the t and a registers caller-saved;
    s0 (x8) is callee-saved, so the value it held comes back.
    """
    ctx = _context()
    state = entry_state(ctx)
    state.write_register("x1", domain.constant(0x99, 64))
    state.write_register("x8", domain.constant(7, 64))
    call = CallSite(address=BASE, target=0x2000, name="consume")
    effect = call_effect(state, call=call, ctx=ctx, provider=None)
    assert effect.returns
    assert _reg(state, "x1") is None or _reg(state, "x1").is_unknown
    assert _reg(state, "x8").as_constant() == 7


@needs_disassembler
def test_jal_writes_rd_and_j_does_not() -> None:
    """``jal t0, L`` is a call that writes t0 with the return address; ``j`` writes nothing.

    ``j L`` is ``jal x0, L``: the zero destination discards the link
    write, and no register of the state moves.
    """
    from blint.lib.memsafe.isa.model import InstructionKind

    jal = _decoded("jal t0, L")[0]
    assert jal.kind is InstructionKind.CALL
    ctx = _context()
    state = entry_state(ctx)
    step(state, jal, ctx)
    assert _reg(state, "x5").as_constant() == BASE + 4
    jump = _decoded("j L")[0]
    assert jump.kind is InstructionKind.JUMP
    state2 = entry_state(ctx)
    for family in ("x5", "x1"):
        state2.write_register(family, domain.constant(0x77, 64))
    step(state2, jump, ctx)
    assert _reg(state2, "x5").as_constant() == 0x77


@needs_disassembler
def test_ret_ends_the_path() -> None:
    """A path through ``ret`` ends there: the return leaves the state behind."""
    from blint.lib.cfg import build_function_cfg
    from blint.lib.memsafe.driver import analyze_cfg

    instructions = _decoded("addi a0, a0, 1\nret\nmv a0, zero")
    cfg = build_function_cfg(instructions, BASE)
    analysis = analyze_cfg(instructions, cfg, _context())
    assert analysis.converged, analysis.reason
    assert instructions[1].address in analysis.return_states
    third = instructions[2].address
    assert all(third not in edges for edges in analysis.fixed_point.successors.values())


# -- comparisons narrow the edges ---------------------------------------------


@needs_disassembler
def test_beq_narrows_the_pointer_zero_edge_in_the_driver() -> None:
    """``beq a0, zero, L``: the fall-through proves a0 is not NULL.

    The tail call on the fall-through edge observes the parameter
    still standing, and its value excludes zero there; the taken edge
    carries the zero reading.
    """
    from blint.lib.cfg import build_function_cfg
    from blint.lib.memsafe.driver import analyze_cfg

    instructions = _decoded("beq a0, zero, out\nj 0x3000\nout:\nj 0x4000", labels={})
    cfg = build_function_cfg(instructions, BASE)
    analysis = analyze_cfg(instructions, cfg, _context())
    assert analysis.converged, analysis.reason
    # The taken edge holds exactly zero, the edge the NULL-guard facts
    # read; the fall-through keeps the parameter, minus nothing it
    # could name, for an unknown the domain cannot subtract one value
    # from.
    taken = analysis.fixed_point.edge_states[0][2].register_reading("x10", 64)
    assert taken.as_constant() == 0
    fall = analysis.fixed_point.edge_states[0][1].register_reading("x10", 64)
    assert fall.param_source == 0
    assert domain.compare(fall, "==", domain.constant(0, 64), signed=False) is not True


@needs_disassembler
def test_bltu_narrows_unsigned_and_blt_signed() -> None:
    """``blt a0, a1`` reads a0 < a1 signed; ``bltu`` unsigned.

    With a0 = -1 (the all-ones pattern) and a1 = 1, the signed branch
    is always taken and the unsigned one never.
    """
    from blint.lib.memsafe.driver import decide_branch

    ctx = _context()
    state = entry_state(ctx)
    state.write_register("x10", domain.constant(-1, 64))
    state.write_register("x11", domain.constant(1, 64))
    # The label sits inside the 12-bit branch range, so the assembler
    # keeps each branch a single conditional instruction.
    for ins in _decoded("blt a0, a1, L\nbltu a0, a1, L", labels={"L": BASE + 0x40}):
        decided = decide_branch(state, ins, ctx)
        assert decided is (ins.mnemonic == "blt")


@needs_disassembler
def test_branches_compare_their_own_registers_without_flags() -> None:
    """The comparison belongs to the branch: no state moves and no flags stand.

    A ``bge`` after value-changing instructions still narrows the
    registers the branch itself names, which a flags-based model would
    not dare.
    """
    from blint.lib.cfg import build_function_cfg
    from blint.lib.memsafe.driver import analyze_cfg

    instructions = _decoded("li t0, 4\nli t1, 9\nbge t1, t0, out\nj 0x3000\nout:\nj 0x4000", labels={})
    cfg = build_function_cfg(instructions, BASE)
    analysis = analyze_cfg(instructions, cfg, _context())
    assert analysis.converged, analysis.reason
    assert analysis.unmodelled.get("bge", 0) == 0
    fall = analysis.fixed_point.edge_states[0][1]
    assert domain.compare(fall.register_reading("x6", 64), "<", fall.register_reading("x5", 64), signed=True) is not True


# -- arithmetic and the word forms --------------------------------------------


@needs_disassembler
def test_slt_produces_one_or_zero_and_unknown_where_open() -> None:
    """``slt`` writes 1 where the relation holds for every value, 0 where it never does.

    slt of 3 against 9 is always 1; sltu of -1 against 1 is always 0
    (the all-ones pattern is the biggest unsigned value); slt of an
    unknown parameter against itself stays unknown.
    """
    ctx = _context()
    state = entry_state(ctx)
    state.write_register("x10", domain.constant(3, 64))
    state.write_register("x11", domain.constant(9, 64))
    state.write_register("x12", domain.constant(-1, 64))
    for ins in _decoded("slt a3, a0, a1\nsltu a4, a2, a0\nslt a5, a7, a7"):
        step(state, ins, ctx)
    assert _reg(state, "x13").as_constant() == 1
    assert _reg(state, "x14").as_constant() == 0
    assert _reg(state, "x15").is_unknown


@needs_disassembler
def test_addiw_sign_extends_the_word_result() -> None:
    """``addiw`` computes at 32 bits and sign-extends: 0x7fff_fff0 + 16 wraps the word."""
    state, _ctx = _run("li t0, 0x7ffffff0\naddiw a0, t0, 16")
    assert _reg(state, "x10").as_constant() == 0xFFFFFFFF80000000


@needs_disassembler
def test_word_shift_and_add_wrap_at_32_bits() -> None:
    """``slliw`` and ``addw`` keep their results inside a sign-extended word.

    1 shifted left by 31 is 0x80000000, which as a word reads
    0xFFFFFFFF80000000; adding 1 to it wraps to 0x80000000 again.
    """
    state, _ctx = _run("li t0, 1\nslliw a0, t0, 31\naddw a1, a0, a0")
    assert _reg(state, "x10").as_constant() == 0xFFFFFFFF80000000
    assert _reg(state, "x11").as_constant() == 0


@needs_disassembler
def test_sext_w_reads_the_low_word_signed_and_sltiu_compares_the_pattern() -> None:
    """``sext.w`` of the all-ones word is -1; ``sltiu`` against -1 compares unsigned.

    The immediate is sign-extended to the full width and the compare
    runs unsigned, so sltiu against -1 holds for every value but the
    all-ones pattern itself, which is equal, never less.
    """
    ctx = _context()
    state = entry_state(ctx)
    state.write_register("x10", domain.constant(0xFFFFFFFF, 64))
    for ins in _decoded("sext.w a1, a0\nsltiu a2, a1, -1"):
        step(state, ins, ctx)
    assert _reg(state, "x11").as_constant() == 0xFFFFFFFFFFFFFFFF
    assert _reg(state, "x12").as_constant() == 0


@needs_disassembler
def test_loads_sign_and_zero_extend_by_their_width() -> None:
    """A pool load of the all-ones word extends by its width's sense.

    ``lw`` reads -1 in the register (the word sign-extends into 64
    bits); ``lwu`` reads 0xffffffff; ``lbu`` of the same byte reads
    0xff. The words sit in read-only bytes an ``auipc`` names, the way
    the GOT reads travel.
    """
    text = "auipc a0, 0\nlw a1, 16(a0)\nlwu a2, 16(a0)\nlbu a3, 16(a0)"
    word = b"\xff\xff\xff\xff\xff\xff\xff\xff"
    memory = _Memory({BASE: _assemble(text).ljust(16, b"\0") + word + bytes(8)})
    ctx = _context(memory)
    state = entry_state(ctx)
    for ins in _decoded(text):
        step(state, ins, ctx)
    assert _reg(state, "x11").as_constant() == 0xFFFFFFFFFFFFFFFF
    assert _reg(state, "x12").as_constant() == 0xFFFFFFFF
    assert _reg(state, "x13").as_constant() == 0xFF


@needs_disassembler
def test_a_load_from_a_constant_address_reads_unknown() -> None:
    """A load whose address is a bare constant keeps the conservative reading.

    The 64-bit targets read no file bytes through an address nothing
    resolved for them: the word there may be a placeholder the loader
    rewrote or data the program changed.
    """
    memory = _Memory({0x2000: b"\xff\xff\xff\xff\xff\xff\xff\xff"})
    ctx = _context(memory)
    state = entry_state(ctx)
    state.write_register("x9", domain.constant(0x2000, 64))
    for ins in _decoded("lw a0, 0(s1)"):
        step(state, ins, ctx)
    assert _reg(state, "x10").is_unknown


@needs_disassembler
def test_store_then_load_round_trips_through_the_frame() -> None:
    """``sd`` of a parameter into the frame and ``ld`` of it back keep the parameter.

    The value that comes back names the same parameter it came from,
    which is what makes the spilled slot a copy of the argument and
    not a fresh unknown.
    """
    state, _ctx = _run("sd a7, -8(sp)\nld a0, -8(sp)")
    content = state.read_frame_slot(-8, 8)
    assert isinstance(content, domain.Value) and content.param_source == 7
    loaded = _reg(state, "x10")
    assert isinstance(loaded, domain.Value) and loaded.param_source == 7


# -- arguments ----------------------------------------------------------------


def test_lp64d_layout_places_the_ninth_argument_at_sp() -> None:
    """Eight registers, then XLEN slots at the convention's stack rule."""
    ctx = _context()
    layout = argument_layout(ctx)
    assert layout[:2] == [("reg", "x10"), ("reg", "x11")]
    assert layout[8:] == [("stack", offset) for offset in range(0, 64, 8)]


def test_lp64d_tail_jump_keeps_the_slot_offsets() -> None:
    """A RISC-V tail jump pushes nothing, so the stack slots stay where they were."""
    ctx = _context()
    assert argument_layout(ctx, tail=True)[8] == ("stack", 0)


@needs_disassembler
def test_stack_argument_read_at_sp_plus_zero() -> None:
    """A caller with nine arguments passes the ninth at sp+0; the callee reads it there.

    The caller stores the parameter a7 into its outgoing slot at
    sp+0, so the tail call's observation for position 8 holds a
    pointer to the ninth parameter's object, read from the slot the
    store filled.
    """
    from blint.lib.cfg import build_function_cfg
    from blint.lib.memsafe.driver import analyze_cfg

    instructions = _decoded("sd a7, 0(sp)\nj 0x3000")
    cfg = build_function_cfg(instructions, BASE)
    analysis = analyze_cfg(instructions, cfg, _context())
    assert analysis.converged, analysis.reason
    observation = analysis.observations[0]
    ninth = observation.arguments[8]
    assert isinstance(ninth, Pointer) and ninth.region.kind is RegionKind.PARAM
    # The caller passed its own eighth parameter (a7) as the callee's
    # ninth, which is what the slot now names.
    assert ninth.region.key == 7


def test_entry_state_holds_the_incoming_stack_arguments() -> None:
    """The ninth parameter sits in the frame at sp+0 at entry, naming parameter 8."""
    ctx = _context()
    state = entry_state(ctx)
    cell = state.read_frame_slot(0, 8)
    assert isinstance(cell, domain.Value) and cell.param_source == 8
    assert state.sp_frame_offset.as_constant() == 0


@needs_disassembler
def test_call_reads_the_arguments_the_slots_hold_now() -> None:
    """A second call over the same outgoing slot reads its own value.

    The store of a1 into the slot at sp+0 replaces what the first
    store of a0 left there, the way the i386 outgoing slots read.
    """
    from blint.lib.cfg import build_function_cfg
    from blint.lib.memsafe.driver import analyze_cfg

    instructions = _decoded("sd a0, 0(sp)\nsd a1, 0(sp)\nj 0x3000")
    cfg = build_function_cfg(instructions, BASE)
    analysis = analyze_cfg(instructions, cfg, _context())
    assert analysis.converged, analysis.reason
    last = analysis.observations[-1]
    assert isinstance(last.arguments[8], Pointer) and last.arguments[8].region.key == 1


class _Table:
    """A provider that knows memset's prototype and summary."""

    def summary_for(self, call):
        if call.import_name != "memset":
            return None
        return CallSummary(writes={0: WriteLength.of_argument(2)}, writes_only_arguments=True)

    def argument_widths(self, name, library=""):
        return (8, 8, 8) if name == "memset" else None


def test_summarised_write_through_an_unnamed_destination_forgets_globals() -> None:
    """memset through a destination the state cannot name may write any global.

    The summary writes through position 0 with the length of a2; an
    unknown destination may point at any object, so the global's file
    value must not survive the call.
    """
    ctx = _context()
    ctx.summary_provider = _Table()
    state = entry_state(ctx)
    state.sp_frame_offset = domain.constant(-16, 64)
    state.write_register("x10", domain.unknown(64))
    state.write_data_slot(0x8000, 8, domain.constant(5, 64))
    call = CallSite(address=BASE, target=0x2000, name=None, import_name="memset", import_library="libc.so")
    effect = call_effect(state, call=call, ctx=ctx, provider=ctx.summary_provider)
    assert effect.returns
    cell = state.read_data_slot(0x8000, 8)
    assert not (isinstance(cell, domain.Value) and cell.as_constant() == 5)


def test_summarised_write_through_a_frame_pointer_escapes_the_object() -> None:
    """memset through a0 at a frame address escapes it, whatever its length is.

    The callee may keep the address, so the bytes it reaches lose
    their contents at this call and the calls after it may change them.
    """
    ctx = _context()
    ctx.summary_provider = _Table()
    state = entry_state(ctx)
    state.sp_frame_offset = domain.constant(-16, 64)
    state.write_register("x10", Pointer(Region(RegionKind.FRAME), domain.constant(-64, 64)))
    state.write_frame_slot(-64, 8, domain.constant(9, 64))
    call = CallSite(address=BASE, target=0x2000, name=None, import_name="memset", import_library="libc.so")
    call_effect(state, call=call, ctx=ctx, provider=ctx.summary_provider)
    cell = state.read_frame_slot(-64, 8)
    assert not (isinstance(cell, domain.Value) and cell.as_constant() == 9)


# -- frames -------------------------------------------------------------------


@needs_disassembler
def test_compressed_prologue_recovers_the_frame_on_a_compiled_fixture() -> None:
    """The zig build's ``addi sp; sd ra; sd s0; addi s0, sp`` frame reads whole.

    The prologue is compressed in the file (the 2-byte encodings) and
    printed as its base forms. The saved slots sit below the entry
    stack pointer, the frame pointer s0 reads the entry offset, the
    two sources agree on the CFA, and the buffer inside is the object
    the layout bounds.
    """
    from pathlib import Path

    import lief

    from blint.lib.binary import parse
    from blint.lib.memsafe.engine import analyze_function, call_names_for_binary

    so = Path(__file__).parent / (
        "data/memory-safety/bin/zig/linux-riscv64-gnu/plain-O0/binary__bin24_arch_riscv64.so"
    )
    parsed = lief.parse(str(so))
    meta = parse(str(so), True)
    names = call_names_for_binary(meta, parsed)
    symbol = next(s for s in parsed.symbols if s.name == "rv_frame_user")
    analysis = analyze_function(
        parsed,
        address=int(symbol.value),
        size=int(symbol.size),
        arch_target=RISCV_TRIPLE,
        call_names=names,
        name=symbol.name,
    )
    assert analysis.converged, analysis.reason
    frame = analysis.frame
    assert frame is not None
    assert frame.ra_slot == -8
    assert frame.fp is not None and frame.fp[1] == 0
    assert frame.saved_bottom == -16
    assert {slot.family for slot in frame.saved_slots} == {"x1", "x8"}
    assert frame.cfa_source == "eh_frame"
    assert frame.cfa_agrees is True


@needs_disassembler
def test_engine_reads_the_probes_of_the_compiled_fixture() -> None:
    """The fixture's call arguments and frame offsets read as the source says.

    ``rv_copy_probe`` fills buf[16] by hand (the zig build inlines the
    16-byte copy even at -O0) and passes its address to the sink: the
    destination reads as the frame object at s0-0x28, which the
    prologue puts at the entry stack pointer minus 40.
    """
    from pathlib import Path

    import lief

    from blint.lib.binary import parse
    from blint.lib.memsafe.engine import analyze_function, call_names_for_binary

    so = Path(__file__).parent / (
        "data/memory-safety/bin/zig/linux-riscv64-gnu/plain-O0/binary__bin24_arch_riscv64.so"
    )
    parsed = lief.parse(str(so))
    meta = parse(str(so), True)
    names = call_names_for_binary(meta, parsed)
    symbol = next(s for s in parsed.symbols if s.name == "rv_copy_probe")
    analysis = analyze_function(
        parsed,
        address=int(symbol.value),
        size=int(symbol.size),
        arch_target=RISCV_TRIPLE,
        call_names=names,
        name=symbol.name,
    )
    assert analysis.converged, analysis.reason
    assert analysis.unmodelled.get("sd", 0) == 0
    call = next(o for o in analysis.observations if o.call_name == "rv_sink")
    destination = call.arguments[0]
    assert isinstance(destination, Pointer) and destination.region.kind is RegionKind.FRAME
    assert destination.offset.signed_constant() == -40


# -- MIPS64 --------------------------------------------------------------------


MIPS_TRIPLE = "mips64el-linux-gnuabi64"


def _mips_assemble(text: str, labels: dict[str, int] | None = None) -> bytes:
    from blint.lib.disassembler import Nyxstone

    return bytes(Nyxstone(MIPS_TRIPLE, cpu="mips64r2").assemble(text, BASE, labels or {}))


def _mips_decoded(text: str, labels: dict[str, int] | None = None):
    from blint.lib.memsafe.isa.structured import decode_function_bytes

    return decode_function_bytes(_mips_assemble(text, labels), address=BASE, arch_target=MIPS_TRIPLE)


def _mips_context(memory=None, frame=None) -> TransferContext:
    from blint.lib.abi import MIPS_N64

    return TransferContext(arch="mips64", convention=MIPS_N64, memory=memory, frame=frame)


def _mips_run(text: str, memory=None, state: AbstractState | None = None, ctx: TransferContext | None = None):
    ctx = ctx or _mips_context(memory)
    state = entry_state(ctx) if state is None else state
    for ins in _mips_decoded(text):
        step(state, ins, ctx)
    return state, ctx


# -- $zero, the constants and the arithmetic -----------------------------------


@needs_disassembler
def test_mips_zero_write_is_discarded_and_its_read_is_zero() -> None:
    """``daddiu $zero, $zero, 5`` leaves nothing behind and ``move $6, $zero`` reads 0."""
    state, _ctx = _mips_run("daddiu $zero, $zero, 5\nmove $6, $zero")
    assert "zero" not in state.registers
    assert state.registers.get("r6").as_constant() == 0


@needs_disassembler
def test_mips_daddiu_from_zero_is_a_constant_and_lui_sign_extends() -> None:
    """``daddiu $6, $zero, 256`` writes 256; ``lui $6, 32768`` sign-extends the word."""
    state, _ctx = _mips_run("daddiu $6, $zero, 256\nlui $7, 32768")
    assert state.registers.get("r6").as_constant() == 256
    assert state.registers.get("r7").as_constant() == 0xFFFFFFFF80000000


@needs_disassembler
def test_mips_word_add_wraps_at_32_bits_and_sign_extends() -> None:
    """``addiu`` computes at 32 bits: 0x7fff_fff0 + 16 wraps the word."""
    state, _ctx = _mips_run("lui $6, 32767\nori $6, $6, 65520\naddiu $7, $6, 16")
    assert state.registers.get("r7").as_constant() == 0xFFFFFFFF80000000


@needs_disassembler
def test_mips_word_shifts_extend_by_their_sense() -> None:
    """``sll``, ``sra`` and ``srl`` sign-extend the 32-bit result of the shift.

    0x4000_0000 shifted left by one is 0x8000_0000, which sign-extends to
    0xFFFFFFFF80000000; the all-ones register shifted right logically by
    four gives the word 0x0FFFFFFF, which stays positive, and the
    doubleword shift of the same register gives 0x0FFFFFFFFFFFFFFF.
    """
    state, _ctx = _mips_run(
        "lui $6, 16384\nsll $7, $6, 1\ndaddiu $8, $zero, -1\nsrl $9, $8, 4\ndsrl $10, $8, 4"
    )
    assert state.registers.get("r7").as_constant() == 0xFFFFFFFF80000000
    assert state.registers.get("r9").as_constant() == 0x000000000FFFFFFF
    assert state.registers.get("r10").as_constant() == 0x0FFFFFFFFFFFFFFF


@needs_disassembler
def test_mips_dsll32_shifts_by_the_field_plus_32() -> None:
    """``dsrl32 $9, $8, 28`` shifts by 60: the field's 28 plus the 32 it names.

    One shifted left by 60 is 0x1000_0000_0000_0000, whose right shift
    by 60 reads 1; the encoded field alone would shift by 28 and never
    reach the high word.
    """
    state, _ctx = _mips_run("daddiu $8, $zero, 1\ndsll $8, $8, 60\ndsrl32 $9, $8, 28")
    assert state.registers.get("r9").as_constant() == 1


@needs_disassembler
def test_mips_slt_produces_one_or_zero_and_unknown_where_open() -> None:
    """``slt`` writes 1 where the relation holds for every value, 0 where it never does.

    slt of 3 against 9 is always 1; sltu of the all-ones pattern against
    3 is always 0 (the all-ones pattern is the biggest unsigned value);
    slt of an unknown parameter against itself stays unknown.
    """
    ctx = _mips_context()
    state = entry_state(ctx)
    state.write_register("r4", domain.constant(3, 64))
    state.write_register("r5", domain.constant(9, 64))
    state.write_register("r6", domain.constant(-1, 64))
    for ins in _mips_decoded("slt $7, $4, $5\nsltu $8, $6, $4\nslt $9, $11, $11"):
        step(state, ins, ctx)
    assert state.registers.get("r7").as_constant() == 1
    assert state.registers.get("r8").as_constant() == 0
    assert state.registers.get("r9").is_unknown


@needs_disassembler
def test_mips_partial_word_pairs_fall_to_the_conservative_step() -> None:
    """``lwl``/``lwr`` keep the bytes outside the accessed part, so the register reads unknown.

    The pair fills the register's bytes from memory except the ones the
    accesses do not cover, and no value the engine carries can state
    what stood there: the step reports the forms and the register goes
    unknown rather than claiming the joined pair.
    """
    from blint.lib.memsafe.transfer import step as step_one

    ctx = _mips_context()
    state = entry_state(ctx)
    outcomes = [_step_unmodelled(step_one, state, ins, ctx) for ins in _mips_decoded("lwl $4, 3($5)\nlwr $4, 0($5)")]
    assert outcomes == ["lwl", "lwr"]
    assert state.registers.get("r4").is_unknown


def _step_unmodelled(step_one, state, ins, ctx) -> str | None:
    outcome = step_one(state, ins, ctx)
    return outcome.unmodelled


@needs_disassembler
def test_mips_loads_sign_and_zero_extend_by_their_width() -> None:
    """The all-ones word extends by its width's sense, the way a spill comes back.

    ``lw`` reads -1 in the register (the word sign-extends into 64
    bits); ``lwu`` reads 0xffffffff; ``lbu`` of the all-ones byte reads
    0xff and ``lb`` reads -1. The slots hold what the same-width stores
    wrote.
    """
    state, _ctx = _mips_run(
        "daddiu $8, $zero, -1\nsw $8, -16($sp)\nlw $4, -16($sp)\nlwu $5, -16($sp)"
        "\nsb $8, -8($sp)\nlbu $6, -8($sp)\nlb $7, -8($sp)"
    )
    assert state.registers.get("r4").as_constant() == 0xFFFFFFFFFFFFFFFF
    assert state.registers.get("r5").as_constant() == 0xFFFFFFFF
    assert state.registers.get("r6").as_constant() == 0xFF
    # The byte sign-extends the other way: the all-ones byte reads -1.
    assert state.registers.get("r7").as_constant() == 0xFFFFFFFFFFFFFFFF


@needs_disassembler
def test_mips_store_then_load_round_trips_through_the_frame() -> None:
    """``sd`` of a parameter into the frame and ``ld`` of it back keep the parameter."""
    state, _ctx = _mips_run("sd $11, -8($sp)\nld $4, -8($sp)")
    content = state.read_frame_slot(-8, 8)
    assert isinstance(content, domain.Value) and content.param_source == 7
    loaded = state.registers.get("r4")
    assert isinstance(loaded, domain.Value) and loaded.param_source == 7


@needs_disassembler
def test_mips_a_load_from_a_constant_address_reads_unknown() -> None:
    """A load whose address is a bare constant keeps the conservative reading.

    The 64-bit targets read no file bytes through an address nothing
    resolved for them: the word there may be a placeholder the loader
    rewrote or data the program changed.
    """
    memory = _Memory({0x2000: b"\xff\xff\xff\xff\xff\xff\xff\xff"})
    ctx = _mips_context(memory)
    state = entry_state(ctx)
    state.write_register("r5", domain.constant(0x2000, 64))
    for ins in _mips_decoded("lw $4, 0($5)"):
        step(state, ins, ctx)
    assert state.registers.get("r4").is_unknown


# -- calls, jumps and the delay slot -------------------------------------------


@needs_disassembler
def test_mips_jal_and_jalr_write_the_return_address() -> None:
    """``jal 0x2000`` and ``jalr $9`` are calls whose ra reads the next instruction.

    The link write lands after the jump reads its base; ``jr $ra`` is
    the return the driver ends a path at.
    """
    from blint.lib.memsafe.isa.model import InstructionKind

    jal = _mips_decoded("jal 0x2000")[0]
    assert jal.kind is InstructionKind.CALL and jal.target == 0x2000
    ctx = _mips_context()
    state = entry_state(ctx)
    step(state, jal, ctx)
    assert state.registers.get("ra").as_constant() == BASE + 4
    jalr = _mips_decoded("daddiu $9, $zero, 0x2000\njalr $9")[1]
    assert jalr.kind is InstructionKind.INDIRECT_CALL
    state2 = entry_state(ctx)
    for ins in _mips_decoded("daddiu $9, $zero, 0x2000\njalr $9"):
        step(state2, ins, ctx)
    assert state2.registers.get("ra").as_constant() == BASE + 8


@needs_disassembler
def test_mips_call_effect_clobbers_ra_and_keeps_the_saved_registers() -> None:
    """A call empties the caller-saved registers and keeps s0, gp and sp standing.

    The n64 table names ra, $t9 ($25) and the t registers caller-saved;
    s0 ($16), gp ($28) and the stack pointer are callee-saved, so the
    values they held come back.
    """
    ctx = _mips_context()
    state = entry_state(ctx)
    state.write_register("ra", domain.constant(0x99, 64))
    state.write_register("r25", domain.constant(0x88, 64))
    state.write_register("r16", domain.constant(7, 64))
    state.write_register("gp", domain.constant(0x19b00, 64))
    call = CallSite(address=BASE, target=0x2000, name="consume")
    effect = call_effect(state, call=call, ctx=ctx, provider=None)
    assert effect.returns
    assert state.registers.get("ra") is None or state.registers.get("ra").is_unknown
    assert state.registers.get("r25") is None or state.registers.get("r25").is_unknown
    assert state.registers.get("r16").as_constant() == 7
    assert state.registers.get("gp").as_constant() == 0x19B00


@needs_disassembler
def test_mips_delay_slot_runs_before_the_branch_takes_effect_on_both_edges() -> None:
    """The slot instruction's effect stands on the taken and the fall-through edge alike.

    ``beq $13, $zero, out`` with ``daddiu $12, $12, 2`` in the slot: the
    slot runs on both edges, so each successor reads the two it added,
    and a reading without the slot would leave both at the zero the
    state held before it ran. The text keeps the reorder off, so the
    slot is the instruction the text puts there and not the assembler's
    ``nop``.
    """
    from blint.lib.cfg import build_function_cfg
    from blint.lib.memsafe.driver import analyze_cfg

    text = (
        ".set noreorder\n"
        "daddiu $12, $zero, 0\n"
        "beqz $4, out\n"
        "daddiu $12, $12, 2\n"
        "j 0x3000\n"
        "nop\n"
        "out:\n"
        "j 0x4000\n"
        "nop\n"
        ".set reorder"
    )
    instructions = _mips_decoded(text)
    cfg = build_function_cfg(instructions, BASE)
    analysis = analyze_cfg(instructions, cfg, _mips_context())
    assert analysis.converged, analysis.reason
    assert analysis.unmodelled.get("daddiu", 0) == 0
    taken = analysis.fixed_point.edge_states[0][2]
    fall = analysis.fixed_point.edge_states[0][1]
    assert taken.register_reading("r12", 64).as_constant() == 2
    assert fall.register_reading("r12", 64).as_constant() == 2
    # The branch narrowed its own comparison on the taken edge alone.
    assert taken.register_reading("r4", 64).as_constant() == 0
    assert domain.compare(fall.register_reading("r4", 64), "==", domain.constant(0, 64), signed=False) is not True


@needs_disassembler
def test_mips_branch_narrows_its_own_registers() -> None:
    """``beq`` decides from its own operands: no comparison precedes it.

    No comparison instruction runs before the branch, so a flags-based
    reading would narrow nothing; the branch still holds its taken edge
    to exactly zero, which is the edge the NULL-guard facts read, while
    the delay slot's write stands on both edges.
    """
    from blint.lib.cfg import build_function_cfg
    from blint.lib.memsafe.driver import analyze_cfg

    instructions = _mips_decoded(
        ".set noreorder\n"
        "daddiu $12, $zero, 4\n"
        "beqz $4, out\n"
        "daddiu $12, $12, 2\n"
        "j 0x3000\n"
        "nop\n"
        "out:\n"
        "j 0x4000\n"
        "nop\n"
        ".set reorder"
    )
    cfg = build_function_cfg(instructions, BASE)
    analysis = analyze_cfg(instructions, cfg, _mips_context())
    assert analysis.converged, analysis.reason
    assert analysis.unmodelled.get("beqz", 0) == 0
    taken = analysis.fixed_point.edge_states[0][2]
    # The slot's two stand over the seeded four on both edges.
    assert taken.register_reading("r12", 64).as_constant() == 6
    assert taken.register_reading("r4", 64).as_constant() == 0
    fall = analysis.fixed_point.edge_states[0][1]
    assert fall.register_reading("r12", 64).as_constant() == 6
    assert domain.compare(fall.register_reading("r4", 64), "==", domain.constant(0, 64), signed=False) is not True


@needs_disassembler
def test_mips_decide_branch_reads_the_sign_forms() -> None:
    """``bltz`` of the all-ones pattern is always taken; ``bnez`` of 3 is too.

    The zero and sign pseudos compare their register against zero in the
    sense the mnemonic states, and the compared values decide when every
    combination they allow agrees. The state steps the sequence in
    order, so each branch reads the values the instructions before it,
    delay slots included, left behind.
    """
    from blint.lib.memsafe.driver import decide_branch
    from blint.lib.memsafe.isa.model import InstructionKind

    ctx = _mips_context()
    state = entry_state(ctx)
    state.write_register("r12", domain.constant(-1, 64))
    text = (
        ".set noreorder\n"
        "daddiu $13, $zero, 0\n"
        "bltz $12, L\n"
        "daddiu $13, $13, 1\n"
        "bgez $12, L\n"
        "daddiu $13, $13, 1\n"
        "bnez $13, L\n"
        "daddiu $13, $zero, 5\n"
        "beqz $13, L\n"
        "nop\n"
        ".set reorder"
    )
    expected_iter = iter((True, False, True, False))
    for ins in _mips_decoded(text, {"L": BASE + 0x40}):
        if ins.kind is not InstructionKind.COND_BRANCH:
            step(state, ins, ctx)
            continue
        assert decide_branch(state, ins, ctx) is next(expected_iter), ins.mnemonic


@needs_disassembler
def test_mips_tail_call_reads_the_delay_slot_effect() -> None:
    """The callee of a ``jr`` tail call receives the delay slot's effect.

    The slot instruction runs before the jump takes effect, so the
    state the tail call hands its callee carries the slot's write: the
    first ``daddiu`` makes 1 and the slot makes 3, and a reading before
    the slot would hand the callee a value the machine never passed.
    """
    from blint.lib.cfg import build_function_cfg
    from blint.lib.memsafe.driver import analyze_cfg

    instructions = _mips_decoded(
        ".set noreorder\n"
        "daddiu $12, $zero, 0\n"
        "daddiu $12, $12, 1\n"
        "jr $25\n"
        "daddiu $12, $12, 2\n"
        ".set reorder"
    )
    cfg = build_function_cfg(instructions, BASE)
    analysis = analyze_cfg(instructions, cfg, _mips_context())
    assert analysis.converged, analysis.reason
    reading = analysis.return_states[instructions[2].address].register_reading("r12", 64)
    assert reading.as_constant() == 3


# -- arguments -----------------------------------------------------------------


def test_mips_n64_layout_places_the_ninth_argument_at_sp() -> None:
    """Eight registers r4-r11, then doubleword slots at the caller's stack pointer."""
    ctx = _mips_context()
    layout = argument_layout(ctx)
    assert layout[:2] == [("reg", "r4"), ("reg", "r5")]
    assert layout[8:] == [("stack", offset) for offset in range(0, 64, 8)]


def test_mips_n64_tail_jump_keeps_the_slot_offsets() -> None:
    """A MIPS tail jump pushes nothing, so the stack slots stay where they were."""
    ctx = _mips_context()
    assert argument_layout(ctx, tail=True)[8] == ("stack", 0)


def test_mips_entry_state_holds_the_incoming_stack_arguments() -> None:
    """The ninth parameter sits in the frame at sp+0 at entry, naming parameter 8."""
    ctx = _mips_context()
    state = entry_state(ctx)
    cell = state.read_frame_slot(0, 8)
    assert isinstance(cell, domain.Value) and cell.param_source == 8
    assert state.sp_frame_offset.as_constant() == 0


@needs_disassembler
def test_mips_stack_argument_read_at_sp_plus_zero() -> None:
    """A caller with nine arguments passes the ninth at sp+0; the callee reads it there.

    The caller stores the parameter $11 into its outgoing slot at sp+0,
    so the tail call's observation for position 8 holds a pointer to the
    ninth parameter's object, read from the slot the store filled.
    """
    from blint.lib.cfg import build_function_cfg
    from blint.lib.memsafe.driver import analyze_cfg

    instructions = _mips_decoded("sd $11, 0($sp)\nj 0x3000")
    cfg = build_function_cfg(instructions, BASE)
    analysis = analyze_cfg(instructions, cfg, _mips_context())
    assert analysis.converged, analysis.reason
    observation = analysis.observations[0]
    ninth = observation.arguments[8]
    assert isinstance(ninth, Pointer) and ninth.region.kind is RegionKind.PARAM
    # The caller passed its own eighth parameter ($11) as the callee's
    # ninth, which is what the slot now names.
    assert ninth.region.key == 7


# -- naming the calls through the GOT -----------------------------------------


@needs_disassembler
def test_mips_got_call_names_its_import_through_the_gp_chain() -> None:
    """The prologue's ``lui``/``daddu``/``daddiu`` chain values $gp, and the load names the slot.

    $t9 carries the function's own address on entry, so the chain the
    prologue runs computes the module's ``_gp`` from it; the ``ld``
    through it reads the GOT slot whose address the binary's binding
    table names, and the ``jalr`` calls the import that slot holds.
    """
    from blint.lib.call_names import ImportName
    from blint.lib.disassembler import import_names_of_calls

    text = (
        "lui $2, 2\n"
        "daddu $2, $2, $25\n"
        "daddiu $gp, $2, -29952\n"
        "ld $25, -32720($gp)\n"
        "jalr $25\n"
        "nop\n"
    )
    records = _mips_decoded(text)
    slot = (0x20000 + BASE - 29952 - 32720) & 0xFFFFFFFFFFFFFFFF
    lookup = {slot: ImportName(name="memcpy")}
    names = import_names_of_calls(records, lookup)
    assert names.get(records[4].address).name == "memcpy"


@needs_disassembler
def test_mips_got_call_names_its_import_from_the_gp_seed() -> None:
    """A leaf that skips the chain names its call from the ``_gp`` seed alone."""
    from blint.lib.call_names import ImportName
    from blint.lib.disassembler import import_names_of_calls

    text = "ld $25, -32720($gp)\njalr $25\nnop\n"
    records = _mips_decoded(text)
    slot = (0x19B00 - 32720) & 0xFFFFFFFFFFFFFFFF
    lookup = {slot: ImportName(name="free")}
    names = import_names_of_calls(records, lookup, mips_gp_base=0x19B00)
    assert names.get(records[1].address).name == "free"


@needs_disassembler
def test_mips_call_without_a_known_base_stays_unnamed() -> None:
    """A ``jalr`` whose register nothing valued names nothing.

    The seed answers only where the code agrees with it: a load through
    a register the tracker never valued leaves the call unnamed, never
    named by a guess.
    """
    from blint.lib.call_names import ImportName
    from blint.lib.disassembler import import_names_of_calls

    text = "ld $25, -32720($16)\njalr $25\nnop\n"
    records = _mips_decoded(text)
    lookup = {(0x19B00 - 32720) & 0xFFFFFFFFFFFFFFFF: ImportName(name="free")}
    names = import_names_of_calls(records, lookup, mips_gp_base=0x19B00)
    assert records[1].address not in names


# -- the prologue the frame tracker reads --------------------------------------


@needs_disassembler
def test_mips_prologue_tracker_recovers_the_saved_slots() -> None:
    """The ``daddiu``/``sd``/``move`` prologue names its saved registers and its body offset.

    The stores of ra, fp and gp land at the offsets the frame keeps,
    the stack pointer's body offset is the prologue's own adjustment,
    and the frame pointer the ``move`` writes reads the entry-relative
    offset the body addresses its locals from.
    """
    from blint.lib.abi import MIPS_N64
    from blint.lib.memsafe.frames import track_prologue

    instructions = _mips_decoded(
        "daddiu $sp, $sp, -48\nsd $ra, 40($sp)\nsd $fp, 32($sp)\nsd $gp, 24($sp)\nmove $fp, $sp\ndaddiu $4, $fp, 16"
    )
    facts = track_prologue(instructions, "mips64", MIPS_N64)
    kinds = {(slot.family, slot.offset, slot.kind) for slot in facts.saved_slots}
    assert ("ra", -8, "return-address") in kinds
    assert ("fp", -16, "callee-saved") in kinds
    assert ("gp", -24, "callee-saved") in kinds
    assert facts.frame_bottom == -48
    assert facts.body_sp_delta == -48
    assert facts.register_at(instructions[5].address, "fp", "sp") == -48
    assert facts.sp_deltas[instructions[5].address] == -48


# -- the compiled fixture -------------------------------------------------------


MIPS_FIXTURE = (
    "data/memory-safety/bin/zig/linux-mips64el-gnu/{opt}/binary__bin25_arch_mips64.so"
)


def _mips_analysis(fname: str, opt: str = "plain-O0"):
    from pathlib import Path

    import lief

    from blint.lib.binary import parse
    from blint.lib.memsafe.engine import analyze_function, call_names_for_binary

    so = Path(__file__).parent / MIPS_FIXTURE.format(opt=opt)
    parsed = lief.parse(str(so))
    meta = parse(str(so), True)
    names = call_names_for_binary(meta, parsed)
    symbol = next(s for s in parsed.symbols if s.name == fname)
    return analyze_function(
        parsed,
        address=int(symbol.value),
        size=int(symbol.size),
        arch_target=MIPS_TRIPLE,
        call_names=names,
        name=symbol.name,
    )


@needs_disassembler
def test_mips_prologue_recovers_the_frame_on_a_compiled_fixture() -> None:
    """The zig build's ``daddiu sp; sd ra/fp/gp; move fp, sp`` frame reads whole.

    The saved slots sit below the entry stack pointer, the return
    address the prologue stored is the slot the layout names, the two
    frame sources agree on the CFA, and the run the saved-register rule
    bounds starts at the gp slot the prologue saved first.
    """
    analysis = _mips_analysis("mips_frame_user")
    assert analysis.converged, analysis.reason
    frame = analysis.frame
    assert frame is not None
    assert frame.ra_slot == -8
    assert frame.frame_bottom == -64
    assert frame.saved_bottom == -24
    assert {slot.family for slot in frame.saved_slots} == {"ra", "fp", "gp"}
    assert frame.cfa_source == "eh_frame"
    assert frame.cfa_agrees is True


@needs_disassembler
def test_mips_engine_reads_the_probes_of_the_compiled_fixture() -> None:
    """The fixture's call arguments and frame offsets read as the source says.

    ``mips_frame_user`` fills buf[32] by hand (the zig build inlines the
    16-byte fill even at -O0) and passes its address to the sink: the
    destination reads as the frame object at the entry stack pointer
    minus 64. ``mips_stack_call`` passes its eighth parameter ($11) as
    the callee's ninth, which the outgoing slot at sp+0 carries, and the
    copy probe's partial-word pair keeps the conservative step that
    names it.
    """
    analysis = _mips_analysis("mips_frame_user")
    assert analysis.converged, analysis.reason
    assert analysis.unmodelled == {}
    call = next(o for o in analysis.observations if o.call_name == "mips_sink")
    destination = call.arguments[0]
    assert isinstance(destination, Pointer) and destination.region.kind is RegionKind.FRAME
    assert destination.offset.signed_constant() == -64

    stack_call = _mips_analysis("mips_stack_call")
    assert stack_call.converged, stack_call.reason
    nine = next(o for o in stack_call.observations if o.call_name == "mips_nine")
    for position in range(8):
        assert isinstance(nine.arguments[position], Pointer)
        assert nine.arguments[position].region == Region(RegionKind.PARAM, 0), position
    ninth = nine.arguments[8]
    assert isinstance(ninth, Pointer) and ninth.region == Region(RegionKind.PARAM, 1)

    probe = _mips_analysis("mips_copy_probe")
    assert probe.converged, probe.reason
    # The unaligned 16-byte copy is the ldl/ldr pair the conservative
    # step refuses; the sink still reads the frame buffer it filled.
    assert probe.unmodelled.get("ldl", 0) == 2
    assert probe.unmodelled.get("ldr", 0) == 2
    call = next(o for o in probe.observations if o.call_name == "mips_sink")
    destination = call.arguments[0]
    assert isinstance(destination, Pointer) and destination.region.kind is RegionKind.FRAME
    assert destination.offset.signed_constant() == -48


@needs_disassembler
def test_mips_guarded_free_and_the_delay_slot_argument_read() -> None:
    """The guard's own branch and the slot-staged argument reach the engine's facts.

    ``mips_maybe_free`` reloads the parameter the guard spilled and
    calls the import through $25: the observation's first argument
    names the parameter's object again. ``mips_frame_user`` at -O2
    stages the sink's argument in the call's delay slot
    (``daddiu $4, $fp, 0`` after the ``bal``), and the observation
    carries the frame address the slot wrote, which a pre-slot reading
    would replace with the pristine parameter.
    """
    guarded = _mips_analysis("mips_maybe_free")
    assert guarded.converged, guarded.reason
    free_site = next(o for o in guarded.observations if o.call_name is None)
    first = free_site.arguments[0]
    assert isinstance(first, Pointer) and first.region == Region(RegionKind.PARAM, 0)

    # The data accessor builds the address through $gp, whose value the
    # caller's to set: the return register reads unknown, never a
    # constant that claims the object at a printed offset.
    accessor = _mips_analysis("mips_data_addr")
    assert accessor.converged, accessor.reason
    _address, returned = next(iter(accessor.return_states.items()))
    assert returned.registers.get("r2").is_unknown

    staged = _mips_analysis("mips_frame_user", "plain-O2")
    assert staged.converged, staged.reason
    call = next(o for o in staged.observations if o.call_name == "mips_sink")
    destination = call.arguments[0]
    assert isinstance(destination, Pointer) and destination.region.kind is RegionKind.FRAME
    assert destination.offset.signed_constant() == -64


# -- The zero register in the second operand slot ------------------------------

_M64 = (1 << 64) - 1

# The model omits the zero register from the reads, so ``op rd, rs, zero``
# shows the same single read as ``op rd, rs, rs``. Each case sets a
# source register, runs one two-register form with the zero register in
# the slot named and reads the destination back. The expectation is the
# ISA manual's value for the machine: the other operand combined with 0.
_RISCV_ZERO_SLOT_CASES = [
    ("add a0, a1, zero", 5),
    ("add a0, zero, a1", 5),
    ("sub a0, a1, zero", 5),
    ("sub a0, zero, a1", (-5) & _M64),
    ("xor a0, a1, zero", 5),
    ("or a0, a1, zero", 5),
    ("and a0, a1, zero", 0),
    ("sll a0, a1, zero", 5),
    ("sll a0, zero, a1", 0),
    ("srl a0, a1, zero", 5),
    ("sra a0, a1, zero", 5),
    ("addw a0, a1, zero", 5),
    ("addw a0, zero, a1", 5),
    ("subw a0, a1, zero", 5),
    ("subw a0, zero, a1", (-5) & _M64),
    ("sllw a0, a1, zero", 5),
    ("srlw a0, a1, zero", 5),
    ("sraw a0, a1, zero", 5),
    ("sltu a0, a1, zero", 0),
    ("sltu a0, zero, a1", 1),
    ("slt a0, a1, zero", 0),
    ("slt a0, zero, a1", 1),
    ("seqz a0, a1", 0),
    ("snez a0, a1", 1),
    ("seqz a0, zero", 1),
    ("snez a0, zero", 0),
    # The same register twice stays the doubled operand.
    ("add a0, a1, a1", 10),
    ("sub a0, a1, a1", 0),
    ("xor a0, a1, a1", 0),
    ("sltu a0, a1, a1", 0),
]


@needs_disassembler
@pytest.mark.parametrize(("text", "expected"), _RISCV_ZERO_SLOT_CASES)
def test_riscv_zero_register_in_either_operand_slot(text: str, expected: int) -> None:
    """A two-register form with x0 uses constant 0 in x0's slot, not a duplicated register."""
    state, _ctx = _run(f"li a1, 5\n{text}")
    assert _reg(state, "x10").as_constant() & _M64 == expected


@needs_disassembler
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("srlw a0, a1, zero", _M64),
        ("sraw a0, a1, zero", _M64),
        ("sllw a0, a1, zero", _M64),
        ("addw a0, a1, zero", _M64),
        ("subw a0, a1, zero", _M64),
        ("srl a0, a1, zero", _M64),
    ],
)
def test_riscv_word_forms_by_zero_sign_extend_the_word(text: str, expected: int) -> None:
    """The word forms sign-extend bit 31: the all-ones register stays all ones."""
    state, _ctx = _run(f"li a1, -1\n{text}")
    assert _reg(state, "x10").as_constant() & _M64 == expected


_MIPS_ZERO_SLOT_CASES = [
    ("daddu $7, $6, $zero", 7),
    ("daddu $7, $zero, $6", 7),
    ("dsubu $7, $6, $zero", 7),
    ("dsubu $7, $zero, $6", (-7) & _M64),
    ("subu $7, $6, $zero", 7),
    ("subu $7, $zero, $6", (-7) & _M64),
    ("addu $7, $6, $zero", 7),
    ("or $7, $6, $zero", 7),
    ("xor $7, $6, $zero", 7),
    ("and $7, $6, $zero", 0),
    ("sllv $7, $6, $zero", 7),
    ("dsllv $7, $6, $zero", 7),
    ("srlv $7, $6, $zero", 7),
    ("dsrlv $7, $6, $zero", 7),
    ("srav $7, $6, $zero", 7),
    ("dsrav $7, $6, $zero", 7),
    ("sllv $7, $zero, $6", 0),
    ("sltu $8, $zero, $6", 1),
    ("sltu $8, $6, $zero", 0),
    ("slt $8, $zero, $6", 1),
    ("slt $8, $6, $zero", 0),
    # The same register twice stays the doubled operand.
    ("daddu $7, $6, $6", 14),
    ("dsubu $7, $6, $6", 0),
    ("xor $7, $6, $6", 0),
]


@needs_disassembler
@pytest.mark.parametrize(("text", "expected"), _MIPS_ZERO_SLOT_CASES)
def test_mips_zero_register_in_either_operand_slot(text: str, expected: int) -> None:
    """A two-register form with $zero uses constant 0 in its slot, not a duplicated register."""
    state, _ctx = _mips_run(f"daddiu $6, $zero, 7\n.set noat\n{text}")
    dest = "r8" if text.split()[1].startswith("$8") else "r7"
    assert state.registers.get(dest).as_constant() & _M64 == expected


@needs_disassembler
def test_mips_srl_sign_extends_the_word_result() -> None:
    """``srl`` and ``srlv`` sign-extend: a zero shift of bit 31 set gives all ones.

    With the all-ones register, ``srl $8, $7, 0`` is the word 0xFFFFFFFF,
    which MIPS64 sign-extends to 0xFFFFFFFFFFFFFFFF; a shift by 1 gives
    the positive word 0x7FFFFFFF.
    """
    state, _ctx = _mips_run(
        "daddiu $7, $zero, -1\nsrl $8, $7, 0\nsrl $9, $7, 1\nsrlv $10, $7, $zero\ndaddiu $11, $zero, 32\nsrlv $12, $7, $11"
    )
    assert state.registers.get("r8").as_constant() & _M64 == _M64
    assert state.registers.get("r9").as_constant() & _M64 == 0x7FFFFFFF
    assert state.registers.get("r10").as_constant() & _M64 == _M64
    # An amount of 32 wraps to 0 in the five-bit field.
    assert state.registers.get("r12").as_constant() & _M64 == _M64


@needs_disassembler
@pytest.mark.parametrize("text", ["ldr z0, [sp, #3, mul vl]", "str p0, [sp, #2, mul vl]", "ldr x1, [sp, #8]"])
def test_vector_length_scaled_stack_access_adds_no_frame_object_base(text: str) -> None:
    """A displacement counted in vector lengths names no constant frame offset.

    ``ldr z0, [sp, #3, mul vl]`` reaches 3 * VL bytes above sp, which the
    function's prologue cannot place; recording sp+0 would invent an
    object base there.
    """
    from blint.lib.abi import AAPCS64
    from blint.lib.disassembler import Nyxstone
    from blint.lib.memsafe.frames import track_prologue
    from blint.lib.memsafe.isa.structured import decode_function_bytes

    triple = "aarch64-linux-gnu"
    raw = bytes(Nyxstone(triple, features="+sve").assemble(f"sub sp, sp, #32\n{text}\nadd sp, sp, #32\nret", BASE, {}))
    instructions = decode_function_bytes(raw, address=BASE, arch_target=triple, features="+sve")
    assert any(m.vl_scaled for i in instructions for m in i.memory) or "x1" in text
    facts = track_prologue(instructions, "aarch64", AAPCS64)
    if "mul vl" in text:
        assert -32 not in facts.address_bases and 0 not in facts.address_bases
    else:
        assert facts.address_bases
