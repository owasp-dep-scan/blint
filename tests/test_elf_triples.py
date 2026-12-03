"""MIPS64 and PowerPC 64 ELF files decode as their own architecture.

The fixtures in ``tests/data/elf-triples`` are small GCC builds; their README
says how they were made and where the expected values come from.
"""

from pathlib import Path
from types import SimpleNamespace

import lief
import pytest

from blint.lib.binary import construct_llvm_target_tuple, parse
from blint.lib.binary_elf import determine_elf_flags
from blint.lib.elf_linkmap import elf_dynamic_symbols

DATA = Path(__file__).parent / "data" / "elf-triples"
MIPS64 = DATA / "mips64el-xhash.so"
PPC64 = DATA / "ppc64le-traceback.so"


@pytest.mark.parametrize(
    ("machine", "elf_class", "endianness", "expected"),
    [
        ("MIPS", "ELF64", "LSB", "mips64el"),
        ("MIPS", "ELF64", "MSB", "mips64"),
        ("MIPS", "ELF32", "LSB", "mipsel"),
        ("MIPS", "ELF32", "MSB", "mips"),
        ("MIPS_RS3_LE", "ELF32", "LSB", "mipsel"),
        ("MIPS_RS3_LE", "ELF64", "LSB", "mips64el"),
        ("RISCV", "ELF64", "LSB", "riscv64"),
        ("RISCV", "ELF32", "LSB", "riscv32"),
        ("PPC64", "ELF64", "LSB", "ppc64le"),
        ("X86_64", "ELF64", "LSB", "x86_64"),
    ],
)
def test_elf_class_picks_the_triple_width(machine, elf_class, endianness, expected):
    metadata = {
        "binary_type": "ELF",
        "machine_type": machine,
        "class": elf_class,
        "endianness": endianness,
    }
    assert construct_llvm_target_tuple(metadata).split("-", 1)[0] == expected


def test_missing_arch_flag_list_does_not_raise():
    # LIEF 1.0 has no ppc64_flags_list; the header must still be read.
    header = SimpleNamespace(machine_type=lief.ELF.ARCH.PPC64, flags_list=[])
    assert determine_elf_flags(header) == ""


def test_ppc64_header_is_read():
    metadata = parse(str(PPC64))
    assert metadata["machine_type"] == "PPC64"
    assert metadata["class"] == "ELF64"
    assert construct_llvm_target_tuple(metadata).startswith("ppc64le-")


def test_mips64_dynamic_symbols_stop_at_the_section():
    parsed = lief.parse(str(MIPS64))
    # 0x108 bytes of 24-byte entries; LIEF alone reads far past them.
    assert len(list(parsed.dynamic_symbols)) > 11
    symbols = elf_dynamic_symbols(parsed)
    assert len(symbols) == 11
    metadata = parse(str(MIPS64))
    assert len(metadata["dynamic_symbols"]) == 11
    assert {"copy_name", "dup_name"} <= {s["name"] for s in metadata["dynamic_symbols"]}
    # The nameless starts LIEF derives from the bytes past .dynsym are gone.
    assert all(f["name"] for f in metadata["functions"])


@pytest.mark.needs_disassembler
def test_mips64_functions_decode_as_mips64():
    metadata = parse(str(MIPS64), disassemble=True)
    assert metadata["llvm_target_tuple"].startswith("mips64el-")
    functions = {f["name"]: f for f in metadata["disassembled_functions"].values()}
    copy_name = functions["copy_name"]["assembly"].split("\n")
    # llvm-objdump: 0x8b0 daddiu $sp, $sp, -0x20 ... 0x8fc nop (20 words).
    assert copy_name[0] == "daddiu $sp, $sp, -32"
    assert len(copy_name) >= 19


@pytest.mark.needs_disassembler
def test_ppc64_functions_decode_to_their_return():
    metadata = parse(str(PPC64), disassemble=True)
    functions = {f["name"]: f for f in metadata["disassembled_functions"].values()}
    for name, count in (("copy_name", 18), ("dup_name", 29)):
        assembly = functions[name]["assembly"].split("\n")
        # The traceback table after blr is not decoded and does not cut the
        # function short.
        assert assembly[-1] == "blr", name
        assert int(functions[name]["instruction_count"]) == count, name
