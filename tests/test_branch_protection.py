"""Branch-protection and CFI facts for every ELF (issue 307).

The binaries under ``tests/data/branch-protection`` are twins built from the
same sources (see the README beside them), so each expected value below is a
statement about the build, not a recording of blint's output: a note fact is
read from the property note the linker wrote, and an instruction count from
instructions the compiler is known to place for the flag in question. The
AArch64 note cases carry one function per guard shape (bti c landing pad,
paciasp/autiasp pair) so the counts name the shapes.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from blint.lib.binary import parse

DATA = Path(__file__).parent / "data" / "branch-protection"


def fixture(name: str) -> str:
    return os.path.join(str(DATA), name)


# --- note facts, no disassembly -------------------------------------------


def test_aarch64_feature_note_for_every_elf_not_only_android() -> None:
    metadata = parse(fixture("aarch64-bti-pac-standard"))
    facts = metadata["memory_safety"]
    assert facts["branch_protection"]["note"] == {"bti": True, "pac": True, "gcs": True}
    # The Android-only path keeps its own key; these fixtures target Linux,
    # so there is no android block to answer from.
    assert "android" not in metadata


def test_noteless_twin_reports_no_note_and_keeps_the_verdict_shape() -> None:
    """One ANDed-away property must not read as a missing answer."""
    metadata = parse(fixture("aarch64-bti-noteless"))
    note = metadata["memory_safety"]["branch_protection"]["note"]
    assert note == {"bti": False, "pac": False, "gcs": False}


def test_plain_twin_reports_no_branch_protection_anywhere() -> None:
    metadata = parse(fixture("aarch64-plain"))
    note = metadata["memory_safety"]["branch_protection"]["note"]
    assert note == {"bti": False, "pac": False, "gcs": False}


def test_pauth_abi_property_carries_platform_and_version() -> None:
    metadata = parse(fixture("aarch64-pauth-abiaa"))
    facts = metadata["memory_safety"]
    # The values llvm-readelf prints for the same binary: platform
    # 0x10000002 (llvm_linux), version 0x7ff (the -fptrauth-* set).
    assert facts["pauth_abi"] == {"platform": 268435458, "version": 2047}


def test_pauth_property_absent_without_the_note() -> None:
    for name in ("aarch64-bti-pac-standard", "aarch64-plain"):
        metadata = parse(fixture(name))
        assert "pauth_abi" not in metadata["memory_safety"], name


def test_generic_memtag_tags_beside_the_android_note() -> None:
    metadata = parse(fixture("aarch64-memtag-sync"))
    facts = metadata["memory_safety"]
    assert facts["memtag"] == {"mode": "sync", "heap": True, "stack": True, "globals": False}
    # The Android note stays where it was and reports the same mode.
    assert metadata["android"]["memtag"] == {"level": "sync", "heap": True, "stack": True}


def test_memtag_tags_absent_without_the_dynamic_entries() -> None:
    for name in ("aarch64-bti-pac-standard", "aarch64-plain"):
        metadata = parse(fixture(name))
        assert metadata["memory_safety"]["memtag"] == {
            "mode": None,
            "heap": False,
            "stack": False,
            "globals": False,
        }


def test_riscv_cfi_note_bits() -> None:
    marked = parse(fixture("riscv-cfi"))
    assert marked["memory_safety"]["riscv_cfi"]["note"] == {
        "landing_pad_unlabeled": True,
        "shadow_stack": True,
        "landing_pad_func_sig": False,
    }
    plain = parse(fixture("riscv-plain"))
    assert plain["memory_safety"]["riscv_cfi"]["note"] == {
        "landing_pad_unlabeled": False,
        "shadow_stack": False,
        "landing_pad_func_sig": False,
    }


def test_cet_fact_unchanged_for_x86() -> None:
    """The x86 reading is untouched by the new decoders."""
    metadata = parse(fixture("x86_64-kcfi"))
    cet = metadata["memory_safety"]["cet"]
    assert (cet["ibt"], cet["shstk"]) == (False, False)


# --- instruction evidence is not determined without --disassemble ---------


@pytest.mark.parametrize(
    "name,key",
    [
        ("aarch64-bti-pac-standard", "branch_protection"),
        ("aarch64-pauth-abiaa", "branch_protection"),
        ("aarch64-memtag-sync", "branch_protection"),
        ("riscv-cfi", "riscv_cfi"),
        ("x86_64-kcfi", "kcfi"),
        ("aarch64-kcfi", "kcfi"),
    ],
)
def test_instruction_evidence_is_not_determined_without_disassembly(name: str, key: str) -> None:
    metadata = parse(fixture(name))
    evidence = metadata["memory_safety"][key]["instructions" if key != "kcfi" else "status"]
    if key == "kcfi":
        assert evidence == "not determined"
    else:
        assert evidence["status"] == "not determined"
        assert evidence["landing_pad_function_count"] is None


# --- instruction evidence under --disassemble -----------------------------


@pytest.mark.needs_disassembler
def test_branch_protection_instructions_match_the_note_and_stand_alone() -> None:
    marked = parse(fixture("aarch64-bti-pac-standard"), disassemble=True)
    instructions = marked["memory_safety"]["branch_protection"]["instructions"]
    # square and compute start with bti c, _start with paciasp (an implicit
    # bti c); _start holds the one paciasp/autiasp pair.
    assert instructions == {
        "status": "measured",
        "landing_pad_function_count": 3,
        "pac_signed_nonleaf_function_count": 1,
        "gcs_instruction_count": 0,
    }


@pytest.mark.needs_disassembler
def test_noteless_twin_reports_the_same_instructions() -> None:
    """The corpus case in miniature: instructions without the note."""
    metadata = parse(fixture("aarch64-bti-noteless"), disassemble=True)
    facts = metadata["memory_safety"]["branch_protection"]
    assert facts["note"] == {"bti": False, "pac": False, "gcs": False}
    assert facts["instructions"]["status"] == "measured"
    assert facts["instructions"]["landing_pad_function_count"] == 3
    assert facts["instructions"]["pac_signed_nonleaf_function_count"] == 1


@pytest.mark.needs_disassembler
def test_plain_twin_reports_no_instruction_evidence() -> None:
    metadata = parse(fixture("aarch64-plain"), disassemble=True)
    instructions = metadata["memory_safety"]["branch_protection"]["instructions"]
    assert instructions["status"] == "measured"
    assert instructions["landing_pad_function_count"] == 0
    assert instructions["pac_signed_nonleaf_function_count"] == 0


@pytest.mark.needs_disassembler
def test_pauth_fixture_pairs_its_marking_with_a_pac_pair() -> None:
    metadata = parse(fixture("aarch64-pauth-abiaa"), disassemble=True)
    instructions = metadata["memory_safety"]["branch_protection"]["instructions"]
    # The pauthtest triple signs the frame of the non-leaf _start.
    assert instructions["pac_signed_nonleaf_function_count"] == 1


@pytest.mark.parametrize("name", ["x86_64-kcfi", "aarch64-kcfi"])
@pytest.mark.needs_disassembler
def test_kcfi_check_counted_before_the_indirect_call(name: str) -> None:
    marked = parse(fixture(name), disassemble=True)
    assert marked["memory_safety"]["kcfi"] == {"status": "measured", "check_count": 1}
    baseline_name = name.replace("kcfi", "kcfi-baseline")
    baseline = parse(fixture(baseline_name), disassemble=True)
    assert baseline["memory_safety"]["kcfi"] == {"status": "measured", "check_count": 0}


@pytest.mark.parametrize("name", ["x86_64-kcfi-baseline", "aarch64-kcfi-baseline"])
@pytest.mark.needs_disassembler
def test_kcfi_baseline_has_no_check(name: str) -> None:
    metadata = parse(fixture(name), disassemble=True)
    assert metadata["memory_safety"]["kcfi"]["check_count"] == 0


@pytest.mark.needs_disassembler
def test_riscv_lpad_landing_pad_counted() -> None:
    marked = parse(fixture("riscv-cfi"), disassemble=True)
    instructions = marked["memory_safety"]["riscv_cfi"]["instructions"]
    # _start starts with lpad 0. The sspush/sspopchk pair is not counted:
    # nyxstone's RISC-V feature set stops decoding at the sspush encoding,
    # so the shadow-stack count stays at what was actually decoded.
    assert instructions == {
        "status": "measured",
        "landing_pad_function_count": 1,
        "shadow_stack_instruction_count": 0,
    }
    plain = parse(fixture("riscv-plain"), disassemble=True)
    assert plain["memory_safety"]["riscv_cfi"]["instructions"]["landing_pad_function_count"] == 0


# --- the decoders behind the facts ----------------------------------------


def test_big_endian_aarch64_note_is_read_once() -> None:
    """lief hands the note description back as little-endian words for a
    big-endian file too; reading it as big-endian would swap it twice and
    lose every bit (llvm-readelf: BTI, PAC, GCS)."""
    metadata = parse(fixture("aarch64-be-bti-pac"))
    assert metadata["endianness"] == "MSB"
    assert metadata["memory_safety"]["branch_protection"]["note"] == {
        "bti": True,
        "pac": True,
        "gcs": True,
    }


def test_memtag_heap_and_stack_read_by_value() -> None:
    """lld writes DT_AARCH64_MEMTAG_HEAP and _STACK whenever a mode is set;
    the stack-only build carries HEAP with value 0 (llvm-readelf: Disabled)."""
    metadata = parse(fixture("aarch64-memtag-stack-async"))
    assert metadata["memory_safety"]["memtag"] == {
        "mode": "async",
        "heap": False,
        "stack": True,
        "globals": False,
    }


def test_property_padding_follows_the_elf_class() -> None:
    """ELFCLASS32 pads each property to 4 bytes, ELFCLASS64 to 8: a 4-byte
    property ahead of the one read must be skipped by the right amount."""
    import struct

    from blint.lib.binary_elf import GNU_PROPERTY_RISCV_FEATURE_1_AND, _decode_riscv_cfi_note

    elf32 = struct.pack("<III", 0xB0008000, 4, 1) + struct.pack(
        "<III", GNU_PROPERTY_RISCV_FEATURE_1_AND, 4, 3
    )
    note = type("N", (), {"description": elf32})()
    assert _decode_riscv_cfi_note(note, align=4)["shadow_stack"] is True
    elf64 = struct.pack("<IIII", 0xB0008000, 4, 1, 0) + struct.pack(
        "<IIII", GNU_PROPERTY_RISCV_FEATURE_1_AND, 4, 3, 0
    )
    note = type("N", (), {"description": elf64})()
    assert _decode_riscv_cfi_note(note, align=8)["shadow_stack"] is True
    # A property whose data is cut off reads as absent, not as zero bits.
    from blint.lib.binary_elf import _gnu_property_feature_bits

    truncated = type("N", (), {"description": struct.pack("<II", GNU_PROPERTY_RISCV_FEATURE_1_AND, 4)})()
    assert _gnu_property_feature_bits(truncated, GNU_PROPERTY_RISCV_FEATURE_1_AND) is None


def test_riscv_note_decode_reads_the_raw_description() -> None:
    import struct

    from blint.lib.binary_elf import GNU_PROPERTY_RISCV_FEATURE_1_AND, _decode_riscv_cfi_note

    description = struct.pack("<IIII", GNU_PROPERTY_RISCV_FEATURE_1_AND, 4, 3, 0)
    note = type("N", (), {"description": description})()
    assert _decode_riscv_cfi_note(note) == {
        "landing_pad_unlabeled": True,
        "shadow_stack": True,
        "landing_pad_func_sig": False,
    }
    note_empty = type("N", (), {"description": struct.pack("<IIII", GNU_PROPERTY_RISCV_FEATURE_1_AND, 4, 0, 0)})()
    assert _decode_riscv_cfi_note(note_empty) == {
        "landing_pad_unlabeled": False,
        "shadow_stack": False,
        "landing_pad_func_sig": False,
    }
    # Bit 2 (CFI_LP_FUNC_SIG) alone is a marking of its own.
    func_sig = type("N", (), {"description": struct.pack("<IIII", GNU_PROPERTY_RISCV_FEATURE_1_AND, 4, 4, 0)})()
    assert _decode_riscv_cfi_note(func_sig)["landing_pad_func_sig"] is True


def test_kcfi_patterns_reject_other_traps() -> None:
    """UBSan traps (0x55xx) and plain ud2 are not kCFI checks."""
    from blint.lib.binary_elf import parse_kcfi_checks

    aarch64_metadata = {
        "machine_type": "AARCH64",
        "disassembled_functions": {
            "0x0": {
                "name": "ubsan_bounds",
                "assembly": "ldur w16, [x8, #-4]\ncmp w16, w17\nb.eq #8\nbrk #0x5512",
            },
            "0x10": {
                "name": "kcfi_like",
                "assembly": "ldur w16, [x8, #-4]\ncmp w16, w17\nb.eq #8\nbrk #0x8222",
            },
            "0x20": {
                "name": "trap_without_load",
                "assembly": "mov w0, #1\ncmp w0, w1\nb.eq #8\nbrk #0x8222",
            },
            "0x30": {
                "name": "positive_offset_load",
                "assembly": "ldur w16, [x8, #4]\ncmp w16, w17\nb.eq #8\nbrk #0x8222",
            },
        },
    }
    result = parse_kcfi_checks(aarch64_metadata)
    assert result == {"status": "measured", "check_count": 1}

    x86_metadata = {
        "machine_type": "X86_64",
        "disassembled_functions": {
            "0x0": {
                "name": "kcfi",
                "assembly": "mov r10d, 2675606063\nadd r10d, dword ptr [r11 - 4]\nje 2\nud2\ncall r11",
            },
            "0x10": {
                "name": "plain_trap",
                "assembly": "mov r10d, 2675606063\nje 2\nud2",
            },
            "0x20": {
                "name": "add_without_trap",
                "assembly": "add r10d, dword ptr [r11 - 4]\nje 2\ncall r11",
            },
        },
    }
    assert parse_kcfi_checks(x86_metadata) == {"status": "measured", "check_count": 1}


@pytest.mark.parametrize("name", ["x86_64-kcfi-prefix", "aarch64-kcfi-prefix"])
@pytest.mark.needs_disassembler
def test_kcfi_check_found_behind_patchable_prefix(name: str) -> None:
    """With -fpatchable-function-entry the hash sits at -(prefix + 4):
    `add r10d, [rcx - 0x14]` on x86-64, `ldur w16, [x2, #-0xc]` on AArch64."""
    metadata = parse(fixture(name), disassemble=True)
    assert metadata["memory_safety"]["kcfi"] == {"status": "measured", "check_count": 1}


@pytest.mark.needs_disassembler
def test_riscv_kcfi_checks_and_baseline() -> None:
    """RISC-V lowers the check to `lw t3, -0x4(t1)`, a compare branch and
    `ebreak` before each of the two indirect calls (llvm-objdump)."""
    marked = parse(fixture("riscv64-kcfi"), disassemble=True)
    assert marked["memory_safety"]["kcfi"] == {"status": "measured", "check_count": 2}
    baseline = parse(fixture("riscv64-kcfi-baseline"), disassemble=True)
    assert baseline["memory_safety"]["kcfi"] == {"status": "measured", "check_count": 0}


def test_riscv_kcfi_pattern_rejects_a_bare_ebreak() -> None:
    from blint.lib.binary_elf import parse_kcfi_checks

    metadata = {
        "machine_type": "RISCV",
        "disassembled_functions": {
            "0x0": {"name": "trap", "assembly": "beq a0, a1, 8\nebreak"},
            "0x10": {"name": "kcfi", "assembly": "lw t3, -0x4(t1)\nlui t2, 0x50\nbeq t3, t2, 6\nebreak\njr t1"},
        },
    }
    assert parse_kcfi_checks(metadata) == {"status": "measured", "check_count": 1}


def test_pac_pairs_need_a_call_and_read_hint_forms() -> None:
    """A sign/authenticate pair counts only in a function that calls, the
    hint-space spellings count like their aliases, and a landing pad counts
    only as a function's first instruction."""
    from blint.lib.binary_elf import parse_branch_protection_instructions

    metadata = {
        "disassembled_functions": {
            "0x0": {"assembly": "hint #34\nhint #25\nbl #0x40\nhint #29\nret"},
            "0x10": {"assembly": "paciasp\nadd x0, x0, #1\nautiasp\nret"},
            "0x20": {"assembly": "mov x0, #1\nbti c\nret"},
            "0x30": {"assembly": "paciasppc\nbl #0x40\nretaasppc x16"},
        }
    }
    result = parse_branch_protection_instructions(metadata)
    assert result["landing_pad_function_count"] == 2
    assert result["pac_signed_nonleaf_function_count"] == 2


def test_riscv_lpad_counts_only_at_function_start() -> None:
    from blint.lib.binary_elf import parse_riscv_cfi_instructions

    metadata = {
        "disassembled_functions": {
            "0x0": {"assembly": "lpad 0\nret"},
            "0x10": {"assembly": "addi a0, a0, 1\nlpad 0\nret"},
        }
    }
    assert parse_riscv_cfi_instructions(metadata)["landing_pad_function_count"] == 1


def test_riscv32_note_is_read_with_four_byte_padding() -> None:
    """parse_memory_safety takes the padding from the ELF class: a riscv32
    note whose first property is 4 bytes long reads correctly only with the
    ELFCLASS32 padding."""
    import struct

    from blint.lib.binary_elf import GNU_PROPERTY_RISCV_FEATURE_1_AND, parse_memory_safety

    description = struct.pack("<III", 0xB0008000, 4, 1) + struct.pack(
        "<III", GNU_PROPERTY_RISCV_FEATURE_1_AND, 4, 2
    )
    note = type("Note", (), {"type": "GNU_PROPERTY_TYPE_0", "description": description})()
    parsed = type("Parsed", (), {"notes": [note], "libraries": []})()
    facts = parse_memory_safety(parsed, {"machine_type": "RISCV", "class": "ELF32"})
    assert facts["riscv_cfi"]["note"]["shadow_stack"] is True
