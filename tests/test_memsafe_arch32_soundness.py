"""Soundness of the i386 and ARM32 engine on decoded code.

Every case here assembles real instructions with nyxstone, decodes them
with the engine's own decoder and runs them through the transfer
functions, the call effect or the driver. Each expectation is worked
out from the architecture manuals and the ABI documents, not read back
from the engine: the instruction semantics come from the ARM
Architecture Reference Manual (ARMv7-A/R) and the Intel SDM, the call
rules from AAPCS32, the ARM RTABI and the i386 System V ABI.
"""

from __future__ import annotations

import pytest

from blint.lib.abi import AAPCS32_HARD, I386_CDECL
from blint.lib.memsafe import domain
from blint.lib.memsafe.effects import CallSite, CallSummary, WriteLength, call_effect
from blint.lib.memsafe.frames import CallEffect, FrameLayout, SavedSlot
from blint.lib.memsafe.state import AbstractState, Pointer, Region, RegionKind, join_values
from blint.lib.memsafe.transfer import (
    TransferContext,
    argument_layout,
    entry_state,
    step,
)

needs_disassembler = pytest.mark.needs_disassembler

ARM32_TRIPLE = "armv7-linux-gnueabihf"
THUMB_TRIPLE = "thumbv7-linux-gnueabihf"
I386_TRIPLE = "i386-linux-gnu"
BASE = 0x1000


def _assemble(arch: str, text: str) -> bytes:
    from blint.lib.disassembler import Nyxstone

    triple = {"arm32": ARM32_TRIPLE, "thumb": THUMB_TRIPLE, "i386": I386_TRIPLE}[arch]
    return bytes(Nyxstone(triple).assemble(text, BASE, {"L": 0x2000}))


def _decoded(arch: str, text: str):
    from blint.lib.memsafe.isa.structured import decode_function_bytes

    raw = _assemble(arch, text)
    if arch == "i386":
        return decode_function_bytes(raw, address=BASE, arch_target=I386_TRIPLE)
    mode = "thumb" if arch == "thumb" else "arm"
    return decode_function_bytes(raw, address=BASE, arch_target="arm-linux-gnueabihf", mode=mode)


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


def _context(arch: str, memory=None, frame=None) -> TransferContext:
    if arch == "i386":
        return TransferContext(arch="i386", convention=I386_CDECL, memory=memory, frame=frame)
    return TransferContext(arch="arm32", convention=AAPCS32_HARD, memory=memory, frame=frame)


def _run(arch: str, text: str, memory=None, state=None, ctx=None):
    ctx = ctx or _context("i386" if arch == "i386" else "arm32", memory)
    state = entry_state(ctx) if state is None else state
    for ins in _decoded(arch, text):
        step(state, ins, ctx)
    return state, ctx


def _frame_constant(state: AbstractState, offset: int, width: int = 4) -> int | None:
    cell = state.read_frame_slot(offset, width)
    return cell.as_constant() if isinstance(cell, domain.Value) else None


# -- reads of the binary's own memory ------------------------------------------


@needs_disassembler
def test_arm32_load_from_writable_data_is_unknown() -> None:
    """A global the program may have changed never reads as its file bytes.

    0x20000 is a writable data word holding 0x41 in the file. The store
    of an unknown r1 and any code before this function may have changed
    it, so the reload names nothing.
    """
    memory = _Memory({0x20000: (0x41).to_bytes(4, "little")}, writable=(0x20000,))
    state, _ctx = _run("arm32", "movw r2, #0\nmovt r2, #2\nldr r0, [r2]", memory=memory)
    assert state.registers["r0"].is_unknown


@needs_disassembler
def test_arm32_load_from_read_only_data_is_the_word() -> None:
    """The same load from read-only data reads the constant the file holds."""
    memory = _Memory({0x20000: (0x41).to_bytes(4, "little")})
    state, _ctx = _run("arm32", "movw r2, #0\nmovt r2, #2\nldr r0, [r2]", memory=memory)
    assert state.registers["r0"].as_constant() == 0x41


@needs_disassembler
def test_i386_absolute_load_from_writable_data_is_unknown() -> None:
    """``mov eax, [0x5000]`` over writable data holding zero names nothing."""
    memory = _Memory({0x5000: bytes(4)}, writable=(0x5000,))
    state, _ctx = _run("i386", "mov eax, dword ptr [0x5000]", memory=memory)
    assert state.registers["eax"].is_unknown


@needs_disassembler
def test_arm32_ldrd_from_the_pool_reads_both_words() -> None:
    """ldrd r0, r1, [pc, #0] at 0x1000 reads 0x1008 into r0 and 0x100C into r1."""
    raw = _assemble("arm32", "ldrd r0, r1, [pc, #0]\nbx lr\n.word 0x11111111\n.word 0x22222222")
    state, _ctx = _run("arm32", "ldrd r0, r1, [pc, #0]", memory=_Memory({BASE: raw}))
    assert state.registers["r0"].as_constant() == 0x11111111
    assert state.registers["r1"].as_constant() == 0x22222222


@needs_disassembler
@pytest.mark.parametrize(("mnemonic", "word"), (("ldrsh", "0x0000ffff"), ("ldrsb", "0x000000ff")))
def test_arm32_signed_pool_load_sign_extends(mnemonic, word) -> None:
    """A signed pool load of an all-ones halfword or byte reads -1."""
    raw = _assemble("arm32", f"{mnemonic} r0, [pc, #0]\nbx lr\n.word {word}")
    state, _ctx = _run("arm32", f"{mnemonic} r0, [pc, #0]", memory=_Memory({BASE: raw}))
    assert state.registers["r0"].as_constant() == 0xFFFFFFFF


@needs_disassembler
def test_arm32_got_relative_load_with_a_subtracted_index_is_unknown() -> None:
    """``ldr r4, [pc, -r0]`` reads below the program counter, not above it.

    The GOT reader only models the added, unshifted index; the
    subtracted form keeps the conservative reading rather than the word
    at pc + r0.
    """
    raw = _assemble("arm32", "ldr r4, [pc, -r0]\nbx lr\nb .\n.word 0xaaaa")
    ctx = _context("arm32", _Memory({BASE: raw}))
    state = entry_state(ctx)
    state.write_register("r0", domain.constant(4, 32))
    state, _ctx = _run("arm32", "ldr r4, [pc, -r0]", state=state, ctx=ctx)
    assert state.registers["r4"].is_unknown


def test_memory_view_reads_only_what_the_program_cannot_change() -> None:
    """The view refuses writable data and loader-filled slots, and reads the rest.

    In the gcc armhf bin17 build, 0x2002c is a .got slot with an
    R_ARM_RELATIVE relocation, which holds its link-time address in the
    file, and 0x20024 a slot with R_ARM_GLOB_DAT, which the loader fills
    with another module's address. The .data section is writable.
    """
    import lief

    from blint.lib.disassembler import cfg_memory_view

    parsed = lief.parse("tests/data/memory-safety/bin/gcc/linux-armhf-gnu/plain-O2/binary__bin17_arch_i386_arm32.so")
    view = cfg_memory_view(parsed)
    assert view.immutable_bytes(0x2002C, 4) is not None
    assert view.immutable_bytes(0x20024, 4) is None
    data = parsed.get_section(".data")
    assert view.immutable_bytes(int(data.virtual_address), 4) is None
    text = parsed.get_section(".text")
    assert view.immutable_bytes(int(text.virtual_address), 4) is not None


# -- flags and comparisons ---------------------------------------------------


@needs_disassembler
def test_arm32_rsbs_compares_the_immediate_against_the_register() -> None:
    """rsbs r0, r1, #5 sets the flags of 5 - r1: with r1 = 3, bgt is taken.

    The facts compare 5 with r1, so the branch decision reads 5 > 3.
    """
    from blint.lib.memsafe.driver import decide_branch

    ctx = _context("arm32")
    state = entry_state(ctx)
    state.write_register("r1", domain.constant(3, 32))
    state, _ctx = _run("arm32", "rsbs r0, r1, #5", state=state, ctx=ctx)
    bgt = _decoded("arm32", "bgt #0x40")[0]
    assert decide_branch(state, bgt, ctx) is True


@needs_disassembler
def test_arm32_teq_of_a_register_with_itself_states_nothing() -> None:
    """teq r0, r0 always sets Z (an exclusive or): no zero test of r0 follows."""
    from blint.lib.memsafe.driver import decide_branch

    ctx = _context("arm32")
    state = entry_state(ctx)
    state.write_register("r0", domain.constant(7, 32))
    state, _ctx = _run("arm32", "teq r0, r0", state=state, ctx=ctx)
    assert state.flags is None
    bne = _decoded("arm32", "bne #0x40")[0]
    assert decide_branch(state, bne, ctx) is None


@needs_disassembler
@pytest.mark.parametrize("branch", ("bhi", "bls", "blt", "bge"))
def test_arm32_tst_decides_only_the_zero_conditions(branch) -> None:
    """ARM32 tst leaves V and sets C from the shifter: hi, ls, lt and ge stay open."""
    from blint.lib.memsafe.driver import decide_branch

    ctx = _context("arm32")
    state = entry_state(ctx)
    state.write_register("r0", domain.constant(7, 32))
    state, _ctx = _run("arm32", "tst r0, r0", state=state, ctx=ctx)
    assert decide_branch(state, _decoded("arm32", f"{branch} #0x40")[0], ctx) is None
    assert decide_branch(state, _decoded("arm32", "bne #0x40")[0], ctx) is True


@needs_disassembler
def test_arm32_conditional_compare_of_a_register_with_itself_is_no_zero_test() -> None:
    """``cmpne r1, r1`` subtracts: equal always, never a test of r1 against zero."""
    ctx = _context("arm32")
    state = entry_state(ctx)
    state, _ctx = _run("arm32", "cmp r0, #4\ncmpne r1, r1", state=state, ctx=ctx)
    assert state.flags is None or state.flags.kind != "test"


@needs_disassembler
def test_thumb_it_block_compare_subtracts() -> None:
    """Inside an IT block ``cmpeq r1, #5`` is still a subtracting compare."""
    ctx = _context("arm32")
    state = entry_state(ctx)
    for ins in _decoded("thumb", "cmp r0, #0\nit eq\ncmpeq r1, #5"):
        ran = state.copy()
        step(state, ins, ctx)
    # The ran half of the guarded compare carries subtract facts.
    ran_ins = _decoded("thumb", "cmp r0, #0\nit eq\ncmpeq r1, #5")[-1]
    step(ran, ran_ins, ctx)
    assert ran.flags is None or ran.flags.operation == "sub"


# -- addressing --------------------------------------------------------------


@needs_disassembler
def test_arm32_lsr_shifted_index_does_not_store_at_the_unshifted_offset() -> None:
    """str r0, [sp, r2, lsr #2] with r2 = 16 stores at sp + 4, not sp + 16."""
    state, _ctx = _run("arm32", "sub sp, sp, #32\nmov r2, #16\nmov r0, #77\nstr r0, [sp, r2, lsr #2]")
    assert _frame_constant(state, -16) is None


@needs_disassembler
def test_arm32_post_index_register_writeback_scales() -> None:
    """ldr r0, [r1], r2, lsl #2 with r2 = 4 moves r1 by 16 bytes."""
    state, _ctx = _run("arm32", "sub sp, sp, #64\nmov r1, sp\nmov r2, #4\nldr r0, [r1], r2, lsl #2")
    r1 = state.registers["r1"]
    assert isinstance(r1, Pointer) and r1.region.kind is RegionKind.FRAME
    assert r1.offset.signed_constant() == -48


@needs_disassembler
def test_arm32_post_index_with_an_unscaled_shift_is_unknown() -> None:
    """str r0, [r1], -r2, asr #1 moves r1 by an amount the scale cannot hold."""
    state, _ctx = _run("arm32", "sub sp, sp, #64\nmov r1, sp\nmov r2, #4\nstr r0, [r1], -r2, asr #1")
    r1 = state.registers["r1"]
    assert isinstance(r1, Pointer) and r1.offset.as_constant() is None


@needs_disassembler
def test_arm32_extend_reads_its_rotated_source() -> None:
    """uxtb r0, r1, ror #8 with r1 = 0x3412 takes 0x34; the engine may not say 0x12."""
    state, _ctx = _run("arm32", "movw r1, #0x3412\nuxtb r0, r1, ror #8")
    assert state.registers["r0"].as_constant() in (None, 0x34)


@needs_disassembler
def test_arm32_mov_from_pc_reads_the_resolved_address() -> None:
    """mov r0, pc at 0x1000 in ARM state reads 0x1008."""
    state, _ctx = _run("arm32", "mov r0, pc")
    assert state.registers["r0"].as_constant() == 0x1008


@needs_disassembler
def test_arm32_conditional_strd_stores_a_pair() -> None:
    """strdeq r0, r1, [r2] puts r0 at [r2] and r1 at [r2 + 4] when it runs."""
    ctx = _context("arm32")
    state = entry_state(ctx)
    state, _ctx = _run("arm32", "sub sp, sp, #16\nmov r2, sp\nmov r0, #1\nmov r1, #2\nmovs r3, #0\nstrdeq r0, r1, [r2]", state=state, ctx=ctx)
    low = state.read_frame_slot(-16, 4)
    high = state.read_frame_slot(-12, 4)
    for cell, value in ((low, 1), (high, 2)):
        assert isinstance(cell, domain.Value)
        assert cell.as_constant() in (None, value)
        assert domain.compare(cell, "==", domain.constant(value, 32), signed=False) is not False


@needs_disassembler
def test_arm32_conditional_entry_store_is_no_spill() -> None:
    """strne r0, [sp, #4] in the entry block may not run: the join keeps no spill slot."""
    ctx = _context("arm32")
    ctx.in_entry_block = True
    state, _ctx = _run("arm32", "sub sp, sp, #8\ncmp r1, #0\nstrne r0, [sp, #4]", ctx=ctx)
    assert (-4, 4) not in state.spill_slots
    state, _ctx = _run("arm32", "sub sp, sp, #8\nstr r0, [sp, #4]", ctx=ctx)
    assert (-4, 4) in state.spill_slots


# -- the callee-pop count on i386 --------------------------------------------


def _i386_call(state: AbstractState, ctx: TransferContext, *, name=None, import_name=None, library=""):
    call = CallSite(address=0x1010, target=0x2000, name=name, import_name=import_name, import_library=library)
    return call_effect(state, call=call, ctx=ctx, provider=ctx.summary_provider)


def _i386_state(ctx: TransferContext) -> AbstractState:
    state = entry_state(ctx)
    state.sp_frame_offset = domain.constant((-16) & 0xFFFFFFFF, 32)
    return state


def test_i386_undecorated_callee_leaves_the_stack_pointer_unknown() -> None:
    """A callee nothing describes may pop any count: Sleep pops 4 under stdcall."""
    ctx = _context("i386")
    state = _i386_state(ctx)
    _i386_call(state, ctx, import_name="Sleep", library="KERNEL32.dll")
    assert state.sp_frame_offset.as_constant() is None


def test_i386_callee_pop_from_its_own_returns() -> None:
    """A local callee whose every return is ``ret 4`` (a structure return) pops 4."""
    frame = FrameLayout(arch="i386", pointer_bytes=4, frame_bottom=None, body_sp_delta=None)
    frame.call_effects[0x1010] = CallEffect(callee_pop=4)
    ctx = _context("i386", frame=frame)
    state = _i386_state(ctx)
    _i386_call(state, ctx)
    assert state.sp_frame_offset.signed_constant() == -12


def test_i386_unwind_row_confirms_the_stack_pointer() -> None:
    """An unwind row that puts the pointer back where the call found it keeps it."""
    frame = FrameLayout(arch="i386", pointer_bytes=4, frame_bottom=None, body_sp_delta=None)
    frame.call_effects[0x1010] = CallEffect(unwind_delta=-16)
    ctx = _context("i386", frame=frame)
    state = _i386_state(ctx)
    _i386_call(state, ctx)
    assert state.sp_frame_offset.signed_constant() == -16
    frame.call_effects[0x1010] = CallEffect(unwind_delta=-12)
    state = _i386_state(ctx)
    _i386_call(state, ctx)
    assert state.sp_frame_offset.as_constant() is None


def test_i386_decorated_stdcall_pops_its_count() -> None:
    """``_ReadFile@20`` pops 20 bytes on return."""
    ctx = _context("i386")
    state = _i386_state(ctx)
    _i386_call(state, ctx, name="_ReadFile@20")
    assert state.sp_frame_offset.signed_constant() == 4


class _Table:
    """A provider that knows memcpy's prototype and summary."""

    def summary_for(self, call):
        if call.import_name != "memcpy":
            return None
        return CallSummary(writes={0: WriteLength.of_argument(2)}, writes_only_arguments=True)

    def argument_widths(self, name, library=""):
        return (4, 4, 4) if name == "memcpy" else None


def test_i386_c_library_import_pops_nothing() -> None:
    """A C library function the table describes is cdecl: the pointer stays."""
    ctx = _context("i386")
    ctx.summary_provider = _Table()
    state = _i386_state(ctx)
    _i386_call(state, ctx, import_name="memcpy", library="libc.so.6")
    assert state.sp_frame_offset.signed_constant() == -16


def test_i386_summarised_write_through_an_unnamed_stack_pointer_forgets_globals() -> None:
    """memcpy through a destination the state cannot name may write any global."""
    ctx = _context("i386")
    ctx.summary_provider = _Table()
    state = _i386_state(ctx)
    state.write_data_slot(0x8000, 4, domain.constant(5, 32))
    # The outgoing slots: an unknown destination, a frame source, 16.
    state.write_frame_slot(-16, 4, domain.unknown(32))
    state.write_frame_slot(-12, 4, Pointer(Region(RegionKind.FRAME), domain.constant((-64) & 0xFFFFFFFF, 32)))
    state.write_frame_slot(-8, 4, domain.constant(16, 32))
    _i386_call(state, ctx, import_name="memcpy", library="libc.so.6")
    cell = state.read_data_slot(0x8000, 4)
    assert not (isinstance(cell, domain.Value) and cell.as_constant() == 5)


@needs_disassembler
def test_i386_single_stosd_escapes_the_frame_pointer() -> None:
    """stosd advances edi past what the state follows: the frame object goes.

    After ``lea edi, [esp-16]`` three stosd store eax at -16, -12 and -8.
    The slot at -8 must not keep its old 5.
    """
    state, _ctx = _run(
        "i386",
        "mov dword ptr [esp - 8], 5\nlea edi, [esp - 16]\nmov eax, 3\nstosd\nstosd\nstosd",
    )
    assert _frame_constant(state, -8) != 5


# -- argument layouts --------------------------------------------------------


def test_aapcs32_places_narrow_arguments_in_registers() -> None:
    """A char or short argument is widened into the next core register."""
    ctx = _context("arm32")
    assert argument_layout(ctx, (4, 2, 1, 4)) == [("reg", "r0"), ("reg", "r1"), ("reg", "r2"), ("reg", "r3")]


def test_aapcs32_aligns_doublewords() -> None:
    """(int, int, int, long long, int): the pair misses r3, then 8-aligned stack.

    The long long cannot take r3 alone and would need r4, so it goes to
    the stack at offset 0 and every later argument follows it there.
    """
    ctx = _context("arm32")
    assert argument_layout(ctx, (4, 4, 4, 8, 4)) == [
        ("reg", "r0"),
        ("reg", "r1"),
        ("reg", "r2"),
        None,
        ("stack", 8),
    ]
    assert argument_layout(ctx, (4, 4, 4, 4, 4, 8, 4)) == [
        ("reg", "r0"),
        ("reg", "r1"),
        ("reg", "r2"),
        ("reg", "r3"),
        ("stack", 0),
        None,
        ("stack", 16),
    ]
    assert argument_layout(ctx, (4, 8)) == [("reg", "r0"), ("pair", "r2", "r3")]


def test_i386_wide_arguments_take_two_slots() -> None:
    """lseek64(fd, off64_t, whence): whence sits at [esp + 12]."""
    ctx = _context("i386")
    assert argument_layout(ctx, (4, 8, 4)) == [("stack", 0), None, ("stack", 12)]


def test_unknown_prototypes_read_the_entry_positions() -> None:
    """A callee summarised from its own code names registers, then stack words."""
    assert argument_layout(_context("arm32"))[:6] == [
        ("reg", "r0"),
        ("reg", "r1"),
        ("reg", "r2"),
        ("reg", "r3"),
        ("stack", 0),
        ("stack", 4),
    ]
    assert argument_layout(_context("i386"))[:3] == [("stack", 0), ("stack", 4), ("stack", 8)]


def test_i386_tail_jump_arguments_sit_above_the_return_address() -> None:
    """At a tail jump the return address is at [esp]: the first argument is [esp + 4]."""
    assert argument_layout(_context("i386"), tail=True)[:2] == [("stack", 4), ("stack", 8)]
    assert argument_layout(_context("arm32"), tail=True)[0] == ("reg", "r0")


def test_api_table_declares_wide_arguments() -> None:
    """lseek64 and mmap64 carry their off64_t widths."""
    from blint.lib.memsafe.apis import load

    table = load()
    assert table.lookup("lseek64", ("glibc",), "").argument_widths == (4, 8, 4)
    assert table.lookup("mmap64", ("glibc",), "").argument_widths == (4, 4, 4, 4, 4, 8)


# -- names, joins and the driver ----------------------------------------------


@needs_disassembler
def test_call_name_tries_the_thumb_bit_only_on_arm32() -> None:
    """On x86 a symbol one byte off is another function, never the callee."""
    from blint.lib.memsafe.driver import _resolve_call_name

    call = _decoded("i386", "call L")[0]
    assert call.target == 0x2000
    names = {0x2001: "memcpy"}
    assert _resolve_call_name(call, names, "i386") is None
    thumb_call = _decoded("arm32", "bl L")[0]
    assert thumb_call.target == 0x2000
    assert _resolve_call_name(thumb_call, names, "arm32") == "memcpy"


def test_a_cell_joined_with_itself_keeps_its_identity() -> None:
    """join(a, a) is a itself; two equal unknowns join to a fresh cell."""
    cell = domain.unknown(32)
    assert join_values(cell, cell, 32) is cell
    assert join_values(cell, domain.unknown(32), 32) is not cell


def _analysed(text: str, arch: str = "arm32"):
    from blint.lib.cfg import build_function_cfg
    from blint.lib.memsafe.driver import analyze_cfg

    instructions = _decoded(arch, text)
    cfg = build_function_cfg(instructions, BASE)
    ctx = _context("i386" if arch == "i386" else "arm32")
    return instructions, analyze_cfg(instructions, cfg, ctx)


@needs_disassembler
def test_guarded_indirect_jump_is_a_conditional_tail_call() -> None:
    """``bxne r3`` calls out on one edge and falls through on the other.

    The driver observes the call and the fall-through still reaches
    the return; the summary takes the callee's unknown effect.
    """
    from blint.lib.memsafe.summaries import CallTargets, _summary_of_analysis

    instructions, analysis = _analysed("cmp r0, #0\nbxne r3\nmov r0, #0\nbx lr")
    assert analysis.converged, analysis.reason
    jump = instructions[1]
    assert any(obs.address == jump.address for obs in analysis.observations)
    assert instructions[-1].address in analysis.return_states
    summary, _reason = _summary_of_analysis(analysis, CallTargets({BASE: 16}), None)
    assert summary is None or summary.writes_anywhere


@needs_disassembler
@pytest.mark.parametrize(
    ("text", "clobbered"),
    (
        ("ldr r4, [r0]\nbx lr", {"r4"}),
        ("mvn r5, r5\nbx lr", {"r5"}),
        ("push {r4, lr}\nldr r4, [r0]\nstr r4, [r1]\npop {r4, pc}", set()),
        ("bx lr", set()),
    ),
)
def test_callee_saved_registers_compare_by_identity(text, clobbered) -> None:
    """An unknown left in r4 or r5 is not the value that came in."""
    _instructions, analysis = _analysed(text)
    assert analysis.converged, analysis.reason
    assert set(analysis.clobbered_callee_saved) == clobbered


@needs_disassembler
def test_callee_saved_registers_count_tail_exits() -> None:
    """``mov r4, #0; b elsewhere`` hands the tail callee a changed r4."""
    _instructions, analysis = _analysed("mov r4, #0\nb #0x3000")
    assert analysis.converged, analysis.reason
    assert "r4" in analysis.clobbered_callee_saved


@needs_disassembler
@pytest.mark.parametrize(
    ("arch", "text"),
    (
        (
            "arm32",
            (
                "sub sp, sp, #8\ncmp r2, #0\nbeq one\nstr r0, [sp]\nb two\n"
                "one:\nstr sp, [sp]\ntwo:\nldr r0, [sp]\nadd sp, sp, #8\nbx lr"
            ),
        ),
        (
            "i386",
            (
                "sub esp, 8\nmov eax, [esp+20]\ntest eax, eax\nje one\n"
                "mov eax, [esp+12]\nmov [esp], eax\njmp two\n"
                "one:\nmov [esp], esp\ntwo:\nmov eax, [esp]\nadd esp, 8\nret"
            ),
        ),
    ),
)
def test_a_slot_joining_two_regions_keeps_the_pointer_width(arch, text) -> None:
    """A frame slot that holds a parameter on one path and a frame
    pointer on the other joins to an unknown of the target's width."""
    instructions, analysis = _analysed(text, arch)
    assert analysis.converged, analysis.reason
    state = analysis.return_states[instructions[-1].address]
    content = state.read_frame_slot(-12 if arch == "i386" else -8, 4)
    assert content is not None
    width = content.offset.width if isinstance(content, Pointer) else content.width
    assert width == 32


@needs_disassembler
@pytest.mark.parametrize(
    ("text", "with_frame", "clobbered"),
    (
        ("push {r4, lr}\nsub sp, sp, #16\nmov r0, sp\nbl L\nadd sp, sp, #16\npop {r4, pc}", False, {"r4"}),
        ("push {r4, lr}\nsub sp, sp, #16\nmov r0, sp\nbl L\nadd sp, sp, #16\npop {r4, pc}", True, set()),
        ("push {r4, lr}\nmvn r5, r5\npop {r4, pc}", True, {"r5"}),
    ),
)
def test_a_register_the_prologue_saves_counts_as_preserved(text, with_frame, clobbered) -> None:
    """The epilogue reloads what the prologue saved.

    A buffer passed to a callee escapes the frame and the engine forgets
    every slot it may reach, the saved r4 included, so r4 comes back as
    a fresh unknown. With the frame layout naming r4's save slot the
    register still counts as preserved; r5, which the prologue does not
    save, is checked by identity as before.
    """
    from blint.lib.cfg import build_function_cfg
    from blint.lib.memsafe.driver import analyze_cfg

    frame = None
    if with_frame:
        frame = FrameLayout(
            arch="arm32",
            pointer_bytes=4,
            frame_bottom=None,
            body_sp_delta=None,
            saved_slots=[
                SavedSlot(offset=-8, width=4, family="r4", kind="callee-saved"),
                SavedSlot(offset=-4, width=4, family="lr", kind="return-address"),
            ],
        )
    instructions = _decoded("arm32", text)
    cfg = build_function_cfg(instructions, BASE)
    analysis = analyze_cfg(instructions, cfg, _context("arm32", frame=frame), {0x2000: "consume"})
    assert analysis.converged, analysis.reason
    assert set(analysis.clobbered_callee_saved) == clobbered


@needs_disassembler
def test_a_plt_call_to_a_local_definition_reads_its_returns() -> None:
    """``call use_buf@plt`` lands on a stub; the binary defines use_buf.

    The pop comes from the definition's own ``ret``, so the stack
    pointer stays known after the call. The C library imports keep no
    pop of their own here: the API table speaks for them.
    """
    from pathlib import Path

    import lief

    from blint.lib.call_names import elf_stub_names
    from blint.lib.memsafe.frames import _call_effects, read_call_frame_info
    from blint.lib.memsafe.isa.structured import decode_binary_function

    so = Path(__file__).parent / "data/memory-safety/bin/zig/linux-i386-gnu/plain-O0/binary__bin10_returns_and_lifetimes.so"
    parsed = lief.parse(str(so))
    symbol = next(s for s in parsed.symbols if s.name == "good_buffer_outside_loop")
    instructions = decode_binary_function(
        parsed, address=int(symbol.value), size=int(symbol.size), arch_target="i386-linux-gnu"
    )
    stubs = {address: name.name for address, name in elf_stub_names(parsed).items()}
    effects = _call_effects(parsed, instructions, "i386", read_call_frame_info(parsed))
    by_name = {stubs.get(ins.target): effects[ins.address] for ins in instructions if ins.address in effects}
    assert by_name["use_buf"].callee_pop == 0
    assert by_name["strlen"].callee_pop is None
