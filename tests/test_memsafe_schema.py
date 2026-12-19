"""The memory-safety output and the hardening metadata facts against their schema.

``blint/data/schema/memory-safety.schema.json`` documents the contract of the
``<name>-memory-safety.json`` document (blint/lib/memsafe/output.py) and the
metadata facts blocks the dep-scan hardening posture reads. Every committed
memory-safety fixture of tests/test_memsafe_outputs.py is analysed, its
document and its metadata facts are validated, and the same check runs over
whole corpus arms under ``BLINT_MEMSAFE_CORPUS`` (marked memsafe_corpus, so it
runs locally only).
"""

import json
import os
from pathlib import Path

import pytest

from blint.config import BlintOptions
from blint.lib.runners import run_default_mode

REPO = Path(__file__).resolve().parent.parent
DATA = REPO / "tests" / "data"
SUBSET = DATA / "memory-safety"
SCHEMA_PATH = REPO / "blint" / "data" / "schema" / "memory-safety.schema.json"

X86_ELF = SUBSET / "bin/zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so"
AARCH64_ELF = SUBSET / "bin/zig/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so"
PE_DLL = SUBSET / "bin/zig/windows-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.dll"
MACHO = SUBSET / "bin/apple/macos-arm64/plain-O2/binary__bin01_libc_call_sizes.dylib"
WASM = SUBSET / "bin/zig/wasm32-wasi/plain-O2/binary__bin01_libc_call_sizes.wasm"

# Whole corpus arms: a Debian ELF library and an Alpine AArch64 one, so the
# document and the ELF metadata facts blocks are checked against real
# release binaries and not only against the committed fixtures.
CORPUS_ARMS = [
    "arms/debian-amd64-zlib1g/pkg/usr/lib/x86_64-linux-gnu/libz.so.1.3.1",
    "arms/alpine-aarch64-libcurl/pkg/usr/lib/libcurl.so.4.8.0",
]


@pytest.fixture(scope="module")
def validator():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def block_validator(validator, name):
    """A validator for one named definition of the schema document."""
    return validator.evolve(
        schema={"$ref": f"#/$defs/{name}", "$defs": validator.schema["$defs"]}
    )


def assert_valid(validator, document):
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.path))
    assert not errors, "\n".join(f"{list(e.path)}: {e.message[:200]}" for e in errors[:5])


def assert_block_valid(validator, name, block):
    assert block is not None, f"the metadata carries no {name} block"
    assert_valid(block_validator(validator, name), block)


def scan(reports: Path, *files: Path, **options) -> None:
    run_default_mode(
        BlintOptions(
            src_dir_image=[str(f) for f in files],
            reports_dir=str(reports),
            no_reviews=True,
            quiet_mode=True,
            **options,
        )
    )


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def memory_safety_file(reports: Path, binary: Path) -> Path:
    return reports / f"{binary.name.lower()}-memory-safety.json"


def metadata_file(reports: Path, binary: Path) -> Path:
    return reports / f"{binary.name.lower()}-metadata.json"


METADATA_BLOCKS = {
    # ELF carries the whole block: symbol facts, and under --memory-safety
    # the measured instruction counts and the sanitizer checks.
    "elf": [
        ("securityProperties", "security_properties"),
        ("securityPropertiesGaps", "security_properties_gaps"),
        ("memorySafety", "memory_safety"),
        ("sanitizerChecks", "memory_safety.sanitizer_checks"),
        ("buildRecords", "build_records"),
    ],
    # A PE carries the summary, its gaps, and the fortify and sanitizer
    # facts once disassembly named its check calls.
    "pe": [
        ("securityProperties", "security_properties"),
        ("securityPropertiesGaps", "security_properties_gaps"),
        ("memorySafety", "memory_safety"),
        ("sanitizerChecks", "memory_safety.sanitizer_checks"),
    ],
    # Mach-O records its blind spots and has no memory_safety block.
    "macho": [
        ("securityProperties", "security_properties"),
        ("securityPropertiesGaps", "security_properties_gaps"),
    ],
    # A wasm module carries the posture block and the common summary.
    "wasm": [
        ("securityProperties", "security_properties"),
        ("wasmPosture", "wasm_posture"),
    ],
}


def assert_metadata_blocks_valid(validator, metadata, fmt):
    for definition, path in METADATA_BLOCKS[fmt]:
        block = metadata
        for key in path.split("."):
            block = (block or {}).get(key) if isinstance(block, dict) else None
        if block is None:
            # A block the format or this run does not carry: the memory
            # facts of a PE are the only optional one of the list, and the
            # gaps list is absent when every source was readable.
            assert definition in ("memorySafety", "securityPropertiesGaps"), (
                f"{fmt} metadata carries no {path}"
            )
            continue
        assert_block_valid(validator, definition, block)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("binary", "fmt", "arch"),
    [
        (X86_ELF, "elf", "x86_64"),
        (AARCH64_ELF, "elf", "aarch64"),
        (PE_DLL, "pe", "x86_64"),
        (MACHO, "macho", "aarch64"),
        (WASM, "wasm", "wasm32"),
    ],
)
def test_the_document_and_the_metadata_facts_match_the_schema(
    tmp_path, validator, binary, fmt, arch
):
    scan(tmp_path, binary, memory_safety=True)

    document = load(memory_safety_file(tmp_path, binary))
    assert document["format_version"] == "1"
    assert document["binary"]["format"] == fmt
    assert document["binary"]["architecture"] == arch
    assert document["coverage"]
    assert_valid(validator, document)

    assert_metadata_blocks_valid(validator, load(metadata_file(tmp_path, binary)), fmt)


@pytest.mark.memsafe_corpus
@pytest.mark.needs_disassembler
@pytest.mark.skipif(
    os.environ.get("BLINT_MEMSAFE_CORPUS_TESTS") != "1",
    reason="memory-safety corpus tests run only with BLINT_MEMSAFE_CORPUS_TESTS=1",
)
@pytest.mark.parametrize("rel", CORPUS_ARMS)
def test_corpus_arm_documents_match_the_schema(tmp_path, validator, rel):
    binary = Path(
        os.environ.get(
            "BLINT_MEMSAFE_CORPUS", str(Path.home() / "sandbox" / "blint-memsafe-corpus")
        )
    ) / rel
    if not binary.is_file():
        pytest.skip(f"corpus arm not present: {binary}")

    scan(tmp_path, binary, memory_safety=True)

    document = load(memory_safety_file(tmp_path, binary))
    assert document["binary"]["path"] == str(binary)
    assert document["coverage"]
    assert_valid(validator, document)
    assert_metadata_blocks_valid(validator, load(metadata_file(tmp_path, binary)), "elf")
