"""Call-site and prologue completion for function discovery.

Unwind tables (see ``funcdisc.unwind``) miss two classes of functions:

- Formats without unwind tables at all. Stripped Go ELF binaries carry no
  ``.eh_frame``, and 32-bit PEs have no ``.pdata``, so symbol-free inputs
  still start from zero.
- Functions the tables legitimately omit: PLT-excluded cold code, hand-written
  assembly, and entries stripped alongside the binary.

Two completion passes close the gap:

- **Call-site promotion.** A resolved direct-call target inside an executable
  range but inside no known function span is a function start; the called
  code has to exist somewhere. The disassembler feeds these back into its
  worklist until a fixpoint (bounded), which is recursive-descent discovery
  built on machinery that already resolves the targets.
- **Prologue scan.** When a binary yields fewer functions than a prologue,
  scan executable bytes for compiler-generated frame setups (``push rbp;
  mov rbp, rsp`` / ``endbr64`` on x86-64, ``paciasp`` and the ``stp x29, x30,
  [sp, #-N]!`` frame on ARM64) aligned the way the ABI aligns functions. This
  is the lowest-confidence source, so it is tagged ``prologue`` and gated to
  sparse binaries only.

Both passes emit the same ``{address, size, source}`` shape as unwind
discovery so the merge contract is shared.
"""

import bisect
import struct

import lief

from blint.lib.memsafe.isa.model import InstructionKind

# Discovery must never dominate runtime, so both passes are bounded.
MAX_PROMOTED_FUNCTIONS = 1024
MAX_PROLOGUE_CANDIDATES = 8192
# The disassembler bounds a function with no known successor by this many
# bytes; the span check reuses it so both passes agree on function extent.
DEFAULT_FUNCTION_SPAN = 4096
# Prologue scanning runs only when symbol + unwind discovery produced fewer
# than this many functions; on denser binaries its precision is unneeded and
# its residue would only add noise.
PROLOGUE_SCAN_MIN_FUNCTIONS = 32

# x86-64: `push rbp; mov rbp, rsp` is the classic frame setup and endbr64
# starts every CET-protected function.
X86_PROLOGUE = b"\x55\x48\x89\xe5"
X86_ENDBR64 = b"\xf3\x0f\x1e\xfa"
# A function aligned to 16 bytes that starts with endbr64 and sets up a frame
# within the next two instructions is a compiler-emitted function start.
X86_ENDBR_WINDOW = 12
# Go's stack-split prologue: `cmp rsp, [r14+0x10]` (the g stack-guard) must
# be followed by a `jbe` to morestack, and large frames start by allocating
# `lea r12, [rsp-x]` before the same comparison. The r14-based guard exists
# only in Go code, which keeps both patterns high-precision.
X86_GO_STACK_CHECK = b"\x49\x3b\x66\x10"
X86_GO_LARGE_FRAME = b"\x4c\x8d\x64\x24"

# ARM64: paciasp (pointer-authenticated functions) and the frame-pointer push.
# `stp x29, x30, [sp, #<-N]>!` fixes bits 31-22 (store pair, pre-index,
# 64-bit), Rt2=x30, Rn=sp, Rt=x29; only the 7-bit immediate varies.
ARM64_PACIASP = 0xD503233F
ARM64_STP_FP_MASK = 0xFFC07FFF
ARM64_STP_FP_VALUE = 0xA9807BFD
# `mov x29, sp` is the canonical alias `add x29, sp, #0`.
ARM64_MOV_FP_SP = 0x910003FD
# Go's arm64 stack guard: `ldr x16, [x28+16]` loads g.stackguard0; x28 holds
# the g pointer only in Go code, so this single fixed word is high-precision.
ARM64_GO_STACK_CHECK = 0xF9400B90


# Mach-O sections of linker-made import trampolines: ``__stubs`` and its
# lazy-binding ``__stub_helper``, and the arm64e ``__auth_stubs`` whose
# entries authenticate the slot with ``braa x16, x17``. None of them is a
# function the program defines.
MACHO_STUB_SECTIONS = frozenset({"__stubs", "__stub_helper", "__auth_stubs"})


def executable_ranges(parsed_obj) -> list[tuple[int, int]]:
    """Executable virtual-address ranges as ``[(start, end_exclusive), ...]``.

    Ranges are absolute virtual addresses, matching the call targets the
    disassembler resolves from instruction operands. Non-function executable
    areas (PLT thunks, Mach-O stubs) are subtracted so their trampolines are
    never promoted into fake ``sub_`` functions.
    """
    ranges: list[tuple[int, int]] = []
    excluded: list[tuple[int, int]] = []
    try:
        if isinstance(parsed_obj, lief.ELF.Binary):
            for section in parsed_obj.sections:
                if not section.size or section.size > (1 << 32):
                    continue
                if section.flags & 0x4:  # SHF_EXECINSTR
                    start = int(section.virtual_address)
                    ranges.append((start, start + int(section.size)))
                    if section.name.startswith(".plt"):
                        excluded.append((start, start + int(section.size)))
        elif isinstance(parsed_obj, lief.MachO.Binary):
            for section in parsed_obj.sections:
                if getattr(section.segment, "name", "") != "__TEXT":
                    continue
                size = int(section.size)
                if not size:
                    continue
                start = int(section.virtual_address)
                ranges.append((start, start + size))
                if section.name in MACHO_STUB_SECTIONS:
                    excluded.append((start, start + size))
        elif isinstance(parsed_obj, lief.PE.Binary):
            for section in parsed_obj.sections:
                virtual_size = int(getattr(section, "virtual_size", 0) or 0)
                raw_size = int(getattr(section, "size", 0) or 0)
                if max(virtual_size, raw_size) <= 0:
                    continue
                if section.has_characteristic(lief.PE.Section.CHARACTERISTICS.MEM_EXECUTE):
                    start = int(section.virtual_address) + int(
                        parsed_obj.optional_header.imagebase
                    )
                    ranges.append((start, start + max(virtual_size, raw_size)))
    except (AttributeError, TypeError, ValueError):
        return ranges
    merged: list[tuple[int, int]] = []
    for start, end in sorted(set(ranges) - set(excluded)):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _in_ranges(address: int, ranges: list[tuple[int, int]]) -> bool:
    for start, end in ranges:
        if start <= address < end:
            return True
        if address < start:
            break
    return False


def promotable_call_target(
    target_addr: int,
    known_starts: list[int],
    disassembled_spans: list[tuple[int, int]],
    exec_ranges: list[tuple[int, int]],
) -> int | None:
    """Return the address to promote, or None.

    The disassembly itself is the ground truth for what is a function body:
    a call target inside an already-disassembled extent is an intra-function
    or mid-code label and is declined, while a target in executable memory
    outside every disassembled extent (and not already a known start) proves
    called code the discovery tables missed. Extent intervals are sorted and
    non-overlapping, so a bisect lookup decides containment.
    """
    if not _in_ranges(target_addr, exec_ranges):
        return None
    idx = bisect.bisect_right(known_starts, target_addr) - 1
    if idx >= 0 and known_starts[idx] == target_addr:
        return None
    if disassembled_spans:
        # bisect over the span starts alone: tuple comparison with a 1-tuple
        # would land before a span whose start equals the target and miss it.
        span_starts = [span[0] for span in disassembled_spans]
        idx = bisect.bisect_right(span_starts, target_addr) - 1
        if idx >= 0:
            start, end = disassembled_spans[idx]
            if start <= target_addr < end:
                return None
    return target_addr


def find_prologue_candidates(
    parsed_obj, arch_target: str, exec_ranges: list[tuple[int, int]]
) -> list[int]:
    """Scan executable bytes for frame-setup prologues.

    Returns absolute virtual addresses, sorted and deduplicated. Only patterns
    that compilers emit at function boundaries are recognized; anything weaker
    (bare ``sub rsp``, arbitrary ``stp``) has too many false positives to be
    worth its noise.
    """
    lower_arch = (arch_target or "").lower()
    is_arm64 = "aarch64" in lower_arch or "arm64" in lower_arch
    candidates: set[int] = set()
    try:
        if isinstance(parsed_obj, lief.ELF.Binary):
            sections = [
                (int(s.virtual_address), bytes(s.content))
                for s in parsed_obj.sections
                if s.size and (s.flags & 0x4) and not s.name.startswith(".plt")
            ]
        elif isinstance(parsed_obj, lief.MachO.Binary):
            sections = [
                (int(s.virtual_address), bytes(s.content))
                for s in parsed_obj.sections
                if getattr(s.segment, "name", "") == "__TEXT"
                and int(s.size)
                and s.name not in MACHO_STUB_SECTIONS
            ]
        elif isinstance(parsed_obj, lief.PE.Binary):
            imagebase = int(parsed_obj.optional_header.imagebase)
            sections = [
                (imagebase + int(s.virtual_address), bytes(s.content))
                for s in parsed_obj.sections
                if s.size and s.has_characteristic(lief.PE.Section.CHARACTERISTICS.MEM_EXECUTE)
            ]
        else:
            return []
    except (AttributeError, TypeError, ValueError):
        return []
    for start, content in sections:
        if len(candidates) >= MAX_PROLOGUE_CANDIDATES:
            break
        if is_arm64:
            candidates.update(_scan_arm64_prologues(start, content))
        else:
            candidates.update(_scan_x86_prologues(start, content))
    return sorted(addr for addr in candidates if _in_ranges(addr, exec_ranges))[
        :MAX_PROLOGUE_CANDIDATES
    ]


def _scan_x86_prologues(start: int, content: bytes) -> set[int]:
    """Find x86-64 prologues at 16-byte-aligned addresses."""
    found: set[int] = set()
    # `push rbp; mov rbp, rsp` is 4 bytes; anything it mid-decodes into is
    # vanishingly rare at 16-byte alignment.
    cursor = content.find(X86_PROLOGUE)
    while cursor >= 0 and len(found) < MAX_PROLOGUE_CANDIDATES:
        if (start + cursor) % 16 == 0:
            found.add(start + cursor)
        cursor = content.find(X86_PROLOGUE, cursor + 1)
    # endbr64-protected functions: the branch target label sits before the
    # frame setup, so the function start is the endbr64 itself.
    cursor = content.find(X86_ENDBR64)
    while cursor >= 0 and len(found) < MAX_PROLOGUE_CANDIDATES:
        if (start + cursor) % 16 == 0:
            window = content[cursor + 4 : cursor + 4 + X86_ENDBR_WINDOW]
            if X86_PROLOGUE in window or b"\x48\x8b\xe4" in window or b"\x48\x83\xec" in window:
                found.add(start + cursor)
        cursor = content.find(X86_ENDBR64, cursor + 1)
    # Go stack-split prologues: guard comparison at the function start with
    # the conditional morestack branch right behind it, and the large-frame
    # allocation that precedes the same comparison. The branch check accepts
    # the long form (0f 8x, jcc rel32) and the short jbe rel8 (76); both are
    # required so an arbitrary aligned `lea r12, [rsp-x]` elsewhere never
    # becomes a false function start.
    for pattern in (X86_GO_STACK_CHECK, X86_GO_LARGE_FRAME):
        cursor = content.find(pattern)
        while cursor >= 0 and len(found) < MAX_PROLOGUE_CANDIDATES:
            if (start + cursor) % 16 == 0 and _has_morestack_branch(content, cursor, len(pattern)):
                found.add(start + cursor)
            cursor = content.find(pattern, cursor + 1)
    return found


def _has_morestack_branch(content: bytes, cursor: int, pattern_len: int) -> bool:
    """True when a Go morestack conditional branch follows within a few bytes.

    Go emits `jbe` to the morestack path either as the 2-byte rel8 form
    (0x76) or the 6-byte rel32 form (0f 8x). The branch sits directly behind
    the guard comparison for the small-frame form and behind the guard that
    follows the large-frame `lea r12`, so a short window scan covers both.
    """
    window = content[cursor + pattern_len : cursor + pattern_len + 12]
    for index in range(len(window)):
        byte = window[index]
        if byte == 0x76:
            return True
        if (
            byte == 0x0F
            and index + 1 < len(window)
            and window[index + 1]
            in (
                0x82,
                0x83,
                0x86,
                0x87,
            )
        ):
            # jb/jae/jbe/ja rel32 — the unsigned comparisons Go uses.
            return True
    return False


def _scan_arm64_prologues(start: int, content: bytes) -> set[int]:
    """Find ARM64 prologues at 4-byte-aligned word boundaries."""
    found: set[int] = set()
    usable = len(content) - (len(content) % 4)
    for offset in range(0, usable, 4):
        if len(found) >= MAX_PROLOGUE_CANDIDATES:
            break
        word = struct.unpack_from("<I", content, offset)[0]
        if word == ARM64_PACIASP or word == ARM64_GO_STACK_CHECK:
            found.add(start + offset)
        elif word & ARM64_STP_FP_MASK == ARM64_STP_FP_VALUE:
            # The frame-pointer push alone is common inside functions; paired
            # with the `mov x29, sp` that always follows it in a prologue, it
            # is a reliable start marker.
            if (
                offset + 8 <= usable
                and struct.unpack_from("<I", content, offset + 4)[0] == ARM64_MOV_FP_SP
            ):
                found.add(start + offset)
    return found


# MSVC fills the space between functions with ``int3`` on x64 and with
# ``udf #0`` words on ARM64. A leaf function needs no unwind data, so MSVC
# gives it no .pdata entry, and a DLL without exports or symbols then names
# no start for it at all.
PE_X86_PADDING = 0xCC
PE_ARM64_PADDING = 0


def _x86_ends_in_transfer(content: bytes, end: int, start: int) -> bool:
    """True when the bytes before ``end`` close with a return or jump."""

    def byte_at(offset: int) -> int | None:
        return content[offset] if start <= offset < end else None

    if byte_at(end - 1) == 0xC3:
        return True
    if byte_at(end - 3) == 0xC2:  # ret imm16
        return True
    if byte_at(end - 5) == 0xE9:  # jmp rel32
        return True
    if byte_at(end - 2) == 0xEB:  # jmp rel8
        return True
    if byte_at(end - 6) == 0xFF and byte_at(end - 5) == 0x25:  # jmp [rip+disp32]
        return True
    last = byte_at(end - 1)
    # jmp reg: ff /4 with a register operand.
    return byte_at(end - 2) == 0xFF and last is not None and 0xE0 <= last <= 0xE7


def _arm64_is_transfer(word: int) -> bool:
    return (
        word & 0xFFFFFC1F == 0xD65F0000  # ret
        or word in (0xD65F0BFF, 0xD65F0FFF)  # retaa, retab
        or word & 0xFC000000 == 0x14000000  # b
        or word & 0xFFFFFC1F == 0xD61F0000  # br
    )


def _x86_gap_starts(content: bytes, lo: int, hi: int) -> list[tuple[int, int]]:
    """Code runs in ``content[lo:hi]`` that are whole functions.

    A run starts after ``int3`` padding and ends at the first padding byte
    that follows a return or jump, so an ``int3`` inside a function (after a
    call that does not return) does not split it. A run that does not close
    with a transfer is not a function and is dropped.
    """
    runs = []
    cursor = lo
    while cursor < hi:
        while cursor < hi and content[cursor] == PE_X86_PADDING:
            cursor += 1
        if cursor >= hi:
            break
        run_start = cursor
        end = None
        probe = run_start + 1
        while probe < hi:
            if content[probe] == PE_X86_PADDING and _x86_ends_in_transfer(
                content, probe, run_start
            ):
                end = probe
                break
            probe += 1
        if end is None:
            if _x86_ends_in_transfer(content, hi, run_start):
                runs.append((run_start, hi))
            break
        runs.append((run_start, end))
        cursor = end
    return runs


def _arm64_branch_target(word: int, address: int) -> int | None:
    """The PC-relative target of an ARM64 branch word, or None."""

    def signed(value: int, bits: int) -> int:
        return value - (1 << bits) if value & (1 << (bits - 1)) else value

    if word & 0x7C000000 == 0x14000000:  # b, bl
        return address + signed(word & 0x3FFFFFF, 26) * 4
    if word & 0xFF000010 == 0x54000000:  # b.cond
        return address + signed((word >> 5) & 0x7FFFF, 19) * 4
    if word & 0x7E000000 == 0x34000000:  # cbz, cbnz
        return address + signed((word >> 5) & 0x7FFFF, 19) * 4
    if word & 0x7E000000 == 0x36000000:  # tbz, tbnz
        return address + signed((word >> 5) & 0x3FFF, 14) * 4
    return None


def _arm64_gap_starts(content: bytes, lo: int, hi: int) -> list[tuple[int, int]]:
    """Code runs between ``udf #0`` words that end in a return or branch.

    MSVC places small leaf functions back to back with no padding, so a run
    is also split after a return or branch when no branch inside the run
    lands on the next word.
    """
    runs = []
    lo += (-lo) % 4
    cursor = lo
    while cursor + 4 <= hi:
        while cursor + 4 <= hi and struct.unpack_from("<I", content, cursor)[0] == PE_ARM64_PADDING:
            cursor += 4
        if cursor + 4 > hi:
            break
        run_start = cursor
        while cursor + 4 <= hi and struct.unpack_from("<I", content, cursor)[0] != PE_ARM64_PADDING:
            cursor += 4
        words = [
            struct.unpack_from("<I", content, offset)[0] for offset in range(run_start, cursor, 4)
        ]
        if not words or not _arm64_is_transfer(words[-1]):
            continue
        targets = {
            _arm64_branch_target(word, run_start + index * 4) for index, word in enumerate(words)
        }
        piece_start = run_start
        for index, word in enumerate(words):
            after = run_start + (index + 1) * 4
            if _arm64_is_transfer(word) and (after == cursor or after not in targets):
                runs.append((piece_start, after))
                piece_start = after
    return runs


# 32-bit x86 PE has no .pdata, so a function that nothing calls by name (a
# table entry, a callback) names no start at all. The scan decodes each code
# section. A start is a frame setup (`push ebp; mov ebp, esp`, with or without
# the hot-patch `mov edi, edi` ahead of it) that follows a return, a jump or
# padding, or, for a function that keeps no frame pointer, the first
# instruction after padding (or at a 16-byte boundary) that follows a return or
# jump and that no branch inside the preceding function targets.
PE_I386_MAX_SECTION_BYTES = 16 * 1024 * 1024
# x86 instructions are at most 15 bytes long.
I386_MAX_INSTRUCTION_BYTES = 15
# Window sizes for decoding a section: small where data interrupts the code,
# large where it does not. The minimum must exceed the instruction limit.
I386_MIN_WINDOW = 64
I386_MAX_WINDOW = 4096
_I386_NAMES = ("i386", "i486", "i586", "i686", "x86", "x86_32")
_I386_BYTE_FRAMES = tuple(
    prefix + b"\x55" + move
    for prefix in (b"", b"\x8b\xff", b"\x89\xff")
    for move in (b"\x8b\xec", b"\x89\xe5")
)


def _is_i386_target(arch_target: str) -> bool:
    return (arch_target or "").lower().split("-", 1)[0] in _I386_NAMES


def _i386_is_padding(ins) -> bool:
    mnemonic = ins.mnemonic.lower()
    if mnemonic == "int3" or mnemonic.startswith("nop"):
        return True
    operands = ins.operand_text.replace(" ", "")
    return mnemonic == "lea" and operands in ("esi,[esi]", "edi,[edi]", "esi,[esi+0]", "edi,[edi+0]")


def _i386_decode(content: bytes, base: int, arch_target: str) -> list:
    """Decode a code section, resuming one byte past anything undecodable.

    The section is decoded in windows, so the cost of an undecodable byte does
    not depend on how much of the section follows it. A window that decodes
    cleanly doubles the next one, and an undecodable byte resets the size.
    """
    from blint.lib.memsafe.isa.decode import decode_function_bytes

    out: list = []
    offset = 0
    window = I386_MIN_WINDOW
    while offset < len(content):
        end = min(offset + window, len(content))
        # An instruction that starts past `settled` may be cut by the end of
        # the window, so it is left for the next window to decode.
        settled = end if end == len(content) else end - I386_MAX_INSTRUCTION_BYTES
        chunk = decode_function_bytes(
            content[offset:end], address=base + offset, arch_target=arch_target, stop_at_undecodable=True
        )
        for ins in chunk:
            if ins.address - base > settled:
                break
            out.append(ins)
            offset = ins.address - base + ins.size
        if offset > settled:
            window = min(window * 2, I386_MAX_WINDOW)
        else:
            # The byte the decoder stopped at is data in code.
            offset += 1
            window = I386_MIN_WINDOW
    return out


def _i386_frame_length(instructions: list, index: int) -> int:
    """Instructions in the frame setup that starts at ``index``, or 0."""

    def is_pair(i: int, mnemonic: str, operands: str) -> bool:
        if i >= len(instructions):
            return False
        ins = instructions[i]
        return ins.mnemonic.lower() == mnemonic and ins.operand_text.replace(" ", "") == operands

    skip = 1 if is_pair(index, "mov", "edi,edi") else 0
    if is_pair(index + skip, "push", "ebp") and is_pair(index + skip + 1, "mov", "ebp,esp"):
        return skip + 2
    return 0


def _i386_decoded_starts(content: bytes, section_start: int, arch_target: str) -> list[int]:
    instructions = _i386_decode(content, section_start, arch_target)
    transfers = (InstructionKind.RETURN, InstructionKind.JUMP, InstructionKind.INDIRECT_JUMP)
    strong: list[int] = []
    weak: list[int] = []
    after_transfer = True
    after_padding = False
    after_call = False
    index = 0
    while index < len(instructions):
        ins = instructions[index]
        if _i386_is_padding(ins):
            # A 2-byte nop on a 16-byte boundary right before a frame setup
            # is that function's hot-patch slot, not padding.
            frame = _i386_frame_length(instructions, index + 1)
            if (
                frame
                and ins.size == 2
                and ins.address % 16 == 0
                and ins.mnemonic.lower().startswith("nop")
                and (after_transfer or after_padding)
            ):
                strong.append(ins.address)
                index += 1 + frame
                after_transfer = after_padding = after_call = False
                continue
            after_padding = True
            index += 1
            continue
        # A call that never returns (exit, abort) leaves the next function
        # right behind it with no padding between.
        if _i386_frame_length(instructions, index) and (after_transfer or after_padding or after_call):
            strong.append(ins.address)
        elif after_transfer and (after_padding or ins.address % 16 == 0):
            weak.append(ins.address)
        after_transfer = ins.kind in transfers
        after_call = ins.kind is InstructionKind.CALL
        after_padding = False
        index += 1
    if not weak:
        return sorted(strong)
    # A frameless candidate that the code before it branches to is a label
    # inside that function: any conditional branch to it, or a jump from
    # between the previous function start and the candidate itself.
    by_target: dict[int, list[tuple[int, bool]]] = {}
    for ins in instructions:
        if ins.target is not None and ins.kind in (InstructionKind.JUMP, InstructionKind.COND_BRANCH):
            by_target.setdefault(ins.target, []).append((ins.address, ins.kind is InstructionKind.COND_BRANCH))
    anchors = sorted(strong)
    for address in weak:
        position = bisect.bisect_right(anchors, address)
        floor = anchors[position - 1] if position else section_start
        if not any(conditional or floor <= source < address for source, conditional in by_target.get(address, ())):
            anchors.insert(position, address)
    return anchors


def _i386_byte_starts(content: bytes, section_start: int) -> list[int]:
    """Frame setups at a 16-byte boundary or right after ``int3``/``ret``.

    The fallback for when no decoder is installed. A two-byte ``nop`` slot on
    the boundary ahead of the frame setup is part of the function.
    """
    found = set()
    for pattern in _I386_BYTE_FRAMES:
        cursor = content.find(pattern, 1)
        while cursor > 0:
            start = cursor - 2 if content[cursor - 2 : cursor] == b"\x66\x90" and (section_start + cursor - 2) % 16 == 0 else cursor
            if (section_start + start) % 16 == 0 or content[start - 1] in (0xCC, 0xC3):
                found.add(section_start + start)
            cursor = content.find(pattern, cursor + 1)
    return sorted(found)


def _is_il_only(parsed_obj: lief.PE.Binary) -> bool:
    """True for a managed assembly that declares it holds no native code.

    Mixed-mode (C++/CLI) and ReadyToRun images leave the IL-only flag clear.
    A native entry point or a managed native header contradicts the flag, so
    an image with either one is still scanned.
    """
    from blint.lib.pe_dotnet import find_cli_directory, read_cli_header
    from blint.lib.pe_dotnet_shape import COMIMAGE_FLAGS_ILONLY, COMIMAGE_FLAGS_NATIVE_ENTRYPOINT

    directory = find_cli_directory(parsed_obj)
    if directory is None:
        return False
    try:
        window = bytes(parsed_obj.get_content_from_virtual_address(directory[0], 72))
    except (AttributeError, TypeError, ValueError):
        return False
    header = read_cli_header(window)
    if header is None or header["managed_native_header_rva"]:
        return False
    flags = header["flags"]
    return bool(flags & COMIMAGE_FLAGS_ILONLY) and not flags & COMIMAGE_FLAGS_NATIVE_ENTRYPOINT


def _i386_gap_starts(content: bytes, section_start: int, arch_target: str) -> list[int]:
    """Function starts (image-relative) in one 32-bit x86 code section."""
    from blint.lib.disassembler import NYXSTONE_AVAILABLE

    if len(content) > PE_I386_MAX_SECTION_BYTES:
        return []
    if NYXSTONE_AVAILABLE:
        return _i386_decoded_starts(content, section_start, arch_target)
    return _i386_byte_starts(content, section_start)


def find_pe_gap_candidates(
    parsed_obj, arch_target: str, extents: list[tuple[int, int]], known_starts: set[int]
) -> list[int]:
    """Function starts in the gaps .pdata leaves in a PE's code sections.

    ``extents`` are the image-relative ``[start, end)`` ranges of the .pdata
    functions and the result is image-relative too. A candidate is the first
    byte after padding in a gap, and only a run that closes with a return or
    jump before the next padding counts, so a jump table or other data in a
    gap is not taken for code. Only MSVC padding (``int3`` on x64, ``udf #0``
    on ARM64) separates runs.

    A 32-bit x86 PE has no .pdata and ``extents`` is empty: whole code sections
    are scanned for frame setups and padded function boundaries instead (see
    ``_i386_decoded_starts``). An IL-only .NET assembly is not scanned: its
    code sections hold IL and metadata, not x86 code.
    """
    if not isinstance(parsed_obj, lief.PE.Binary):
        return []
    lower_arch = (arch_target or "").lower()
    is_i386 = _is_i386_target(lower_arch)
    is_arm64 = "aarch64" in lower_arch or "arm64" in lower_arch
    if is_i386 and _is_il_only(parsed_obj):
        return []
    if not is_i386 and not extents:
        return []
    if not is_i386 and not is_arm64 and "x86_64" not in lower_arch and "x86-64" not in lower_arch:
        return []
    try:
        sections = [
            (int(s.virtual_address), bytes(s.content))
            for s in parsed_obj.sections
            if s.size and s.has_characteristic(lief.PE.Section.CHARACTERISTICS.MEM_EXECUTE)
        ]
    except (AttributeError, TypeError, ValueError):
        return []
    ordered = sorted(extents)
    found: list[int] = []
    if is_i386:
        for section_start, content in sections:
            for address in _i386_gap_starts(content, section_start, arch_target):
                if address not in known_starts:
                    found.append(address)
            if len(found) >= MAX_PROLOGUE_CANDIDATES:
                break
        return sorted(found)[:MAX_PROLOGUE_CANDIDATES]
    for section_start, content in sections:
        section_end = section_start + len(content)
        cursor = section_start
        bounds = [(s, e) for s, e in ordered if e > section_start and s < section_end]
        gaps = []
        for start, end in bounds:
            if start > cursor:
                gaps.append((cursor, start))
            cursor = max(cursor, end)
        if bounds and cursor < section_end:
            gaps.append((cursor, section_end))
        for gap_start, gap_end in gaps:
            lo, hi = gap_start - section_start, gap_end - section_start
            runs = _arm64_gap_starts(content, lo, hi) if is_arm64 else _x86_gap_starts(content, lo, hi)
            for run_start, run_end in runs:
                if run_end - run_start > DEFAULT_FUNCTION_SPAN:
                    continue
                address = section_start + run_start
                if address not in known_starts:
                    found.append(address)
                if len(found) >= MAX_PROLOGUE_CANDIDATES:
                    return sorted(found)
    return sorted(found)
