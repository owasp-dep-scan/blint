"""The nested GPU code objects (#360).

The committed fixtures under ``tests/data/gpu`` are the four carriers
LLVM builds without a vendor SDK, plus the plain host object that must
stay silent: an ``amdgcn-amd-amdhsa`` object (``EM_AMDGPU``, built with
``clang --target=amdgcn-amd-amdhsa -mcpu=gfx900 -c``), a clang offload
bundle (``clang-offload-bundler`` over the host object and the amdgcn
one), the modern offload image (``llvm-offload-binary`` embedded into
the host object as ``.llvm_offloading``), a SPIR-V module
(``clang --target=spirv64-unknown-unknown``, embedded as a section),
and a hand-assembled CUDA fatbin container around a PTX payload,
built from the documented fatbin header and embedded as ``.nv_fatbin``.
The regeneration script that built them lives with the corpus tools
(``p22_gpu_fixtures.py``).

The device code is identified, never analysed: the memory-safety
coverage record carries the ``device-code`` reason for it. A plain
x86-64 library reports none of this.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS.parent))

from blint.lib.binary import parse
from blint.lib.gpu_objects import (
    fatbin_entries,
    gpu_objects_of,
    offload_bundle_entries,
)

GPU = TESTS / "data" / "gpu"

FIXTURE_X86_64 = (
    TESTS / "data" / "memory-safety" / "bin" / "zig" / "linux-x86_64-gnu" / "plain-O2"
    / "binary__bin01_libc_call_sizes.so"
)


def _objects(name: str) -> list[dict]:
    path = GPU / name
    if not path.exists():
        pytest.skip(f"fixture {name} is missing")
    parsed = parse(str(path), False)
    return (parsed.get("gpu_code_objects") or {}).get("objects", [])


def test_a_plain_host_object_reports_no_gpu_code() -> None:
    parsed = parse(str(GPU / "host.o"), False)
    assert "gpu_code_objects" not in parsed


def test_the_amdgcn_object_names_its_machine() -> None:
    objects = _objects("amdgcn-gfx900.o")
    assert objects == [{"kind": "amdgpu-elf", "model": "gfx900", "size": None}]


def test_the_offload_bundle_names_both_targets() -> None:
    objects = _objects("bundle-gfx900.o")
    triples = sorted(o.get("triple", "") for o in objects)
    assert triples == [
        "hipv4-amdgcn-amd-amdhsa--gfx900",
        "host-x86_64-unknown-linux-gnu-",
    ]
    assert all(o["kind"] == "offload-bundle" for o in objects)


def test_the_modern_offload_image_is_found() -> None:
    objects = _objects("host-gpu.o")
    assert [o["kind"] for o in objects] == ["offload-image"]
    assert objects[0]["section"] == ".llvm_offloading"


def test_the_spirv_module_is_found_by_its_magic() -> None:
    objects = _objects("host-spirv.o")
    assert [o["kind"] for o in objects] == ["spirv"]


def test_the_hand_assembled_fatbin_names_its_ptx_entry() -> None:
    objects = _objects("host-fatbin.o")
    assert [o["kind"] for o in objects] == ["fatbin"]
    entries = objects[0]["entries"]
    assert len(entries) == 1
    assert entries[0]["kind"] == "ptx"
    assert entries[0]["arch"] == "sm_80"
    assert entries[0]["compressed"] is False
    assert entries[0]["decompressed_size"] is None
    assert entries[0]["size"] > 0


def test_fatbin_entries_read_the_compressed_container_headers() -> None:
    """The entry headers answer without touching the payloads.

    The real container shape (chained compressed containers, the
    documented header layout) is exercised on the precision arm; this
    test keeps the parser honest on the byte level with a minimal
    compressed-header form.
    """
    import struct

    entry = struct.pack(
        "<HHIQIIHHIIIQQQ",
        2, 0x0101, 0x40,
        0x100,          # padded payload size
        0xF0,           # compressed payload size
        0x01000700,
        0x20, 0x00, 90,  # sm_90
        0, 0,
        0x2011,          # flags: 64-bit, linux, compressed
        0, 0x8000,
    ) + b"\x00" * (0x40 - struct.calcsize("<HHIQIIHHIIIQQQ")) + b"\x00" * 0x100
    container = struct.pack("<IHHQ", 0xBA55ED50, 1, 16, len(entry)) + entry
    entries = fatbin_entries(container)
    assert len(entries) == 1
    assert entries[0]["kind"] == "cubin"
    assert entries[0]["arch"] == "sm_90"
    assert entries[0]["compressed"] is True
    assert entries[0]["decompressed_size"] == 0x8000


def test_fatbin_entries_stop_on_unknown_bytes() -> None:
    """A wrong magic or an unknown entry kind ends the walk, never a guess."""
    assert fatbin_entries(b"\x00\x00\x00\x00") == []
    assert fatbin_entries(b"") == []
    # A container header alone, with a payload size that is all padding.
    import struct

    container = struct.pack("<IHHQ", 0xBA55ED50, 1, 16, 0)
    assert fatbin_entries(container) == []
    # 0x55BA045F is not a fatbin header magic and is never read.
    assert fatbin_entries(struct.pack("<IHHQ", 0x55BA045F, 1, 16, 0) + b"\0" * 128) == []


def _bundle(entries: list[tuple[int, int, str]]) -> bytes:
    import struct

    data = b"__CLANG_OFFLOAD_BUNDLE__" + struct.pack("<Q", len(entries))
    for offset, size, ident in entries:
        data += struct.pack("<QQQ", offset, size, len(ident)) + ident.encode()
    return data


def test_offload_bundle_entries_parse_the_binary_layout() -> None:
    """Magic, u64 count, then offset, size, id length and id per entry."""
    ids = ["host-x86_64-unknown-linux-gnu", "hipv4-amdgcn-amd-amdhsa--gfx900"]
    base = len(_bundle([(0, 0, ids[0]), (0, 0, ids[1])]))
    data = _bundle([(base, 0x10, ids[0]), (base + 0x10, 0x40, ids[1])]) + b"\0" * 0x80
    entries = offload_bundle_entries(data)
    assert entries is not None
    assert [e["triple"] for e in entries] == ids
    assert entries[1]["size"] == 0x40
    assert entries[1]["offset"] == base + 0x10
    assert offload_bundle_entries(b"not a bundle") is None


def test_offload_bundle_entries_stop_on_hostile_bytes() -> None:
    import struct

    magic = b"__CLANG_OFFLOAD_BUNDLE__"
    # A range outside the data ends the walk.
    assert offload_bundle_entries(_bundle([(1000, 10, "a")])) == []
    # A huge identifier length and a huge count are bounded by the data.
    assert offload_bundle_entries(magic + struct.pack("<QQQQ", 1, 0, 0, 1 << 40)) == []
    assert offload_bundle_entries(magic + struct.pack("<Q", 1 << 60)) == []
    assert offload_bundle_entries(magic) is None


class _Section:
    def __init__(self, name: str, content: bytes) -> None:
        self.name = name
        self.content = content


class _Parsed:
    def __init__(self, sections: list) -> None:
        self.sections = sections
        self.libraries: list = []
        self.exported_symbols: list = []
        self.header = None


def test_a_hip_fatbin_section_is_read_as_a_binary_bundle() -> None:
    ids = ["host-x86_64-unknown-linux-gnu", "hipv4-amdgcn-amd-amdhsa--gfx900"]
    data = _bundle([(0, 0, ids[0]), (0, 0, ids[1])])
    result = gpu_objects_of(_Parsed([_Section(".hip_fatbin", data)]))
    assert result["objects"][0]["kind"] == "offload-bundle"
    assert [e["triple"] for e in result["objects"][0]["entries"]] == ids


def test_spirv_is_found_in_both_byte_orders() -> None:
    import struct

    for fmt in ("<I", ">I"):
        data = struct.pack(fmt, 0x07230203) + b"\0" * 16
        result = gpu_objects_of(_Parsed([_Section(".spv", data)]))
        assert [o["kind"] for o in result["objects"]] == ["spirv"]
    assert gpu_objects_of(_Parsed([_Section(".spv", b"\x01\x02\x03\x04")]))["objects"] == []


def test_a_zero_sized_fatbin_entry_does_not_loop() -> None:
    """An entry header of size 0 with padded size 0 never advanced the walk."""
    import struct

    data = (
        struct.pack("<IHHQ", 0xBA55ED50, 1, 16, 0)
        + struct.pack("<HHIQ", 1, 0, 0, 0)
        + b"\0" * 112
    )
    assert fatbin_entries(data) == []


def test_fatbin_entries_are_bounded_by_the_container() -> None:
    import struct

    def entry(padded: int, header: int = 64) -> bytes:
        head = struct.pack("<HHIQIIHHIIIQQQ", 1, 0x101, header, padded, 0, 0, 0, 0, 80, 0, 0, 0, 0, 0)
        return head + b"\0" * (header - len(head))

    # A padded size that runs past the section is not read.
    body = entry(1 << 40)
    data = struct.pack("<IHHQ", 0xBA55ED50, 1, 16, len(body)) + body
    assert fatbin_entries(data) == []
    # Many small entries stop at the cap.
    body = entry(0) * 5000
    data = struct.pack("<IHHQ", 0xBA55ED50, 1, 16, len(body)) + body
    assert len(fatbin_entries(data)) == 4096
    # A good entry reads normally.
    body = entry(8) + b"\0" * 8
    data = struct.pack("<IHHQ", 0xBA55ED50, 1, 16, len(body)) + body
    assert [e["arch"] for e in fatbin_entries(data)] == ["sm_80"]


def test_hostile_sections_never_raise() -> None:
    import struct

    from blint.lib.gpu_objects import attach_gpu_objects

    class Broken:
        name = ".nv_fatbin"

        @property
        def content(self):
            raise RuntimeError("bad section")

    bad = struct.pack("<IHHQ", 0xBA55ED50, 1, 16, 0) + struct.pack("<HHIQ", 1, 0, 0, 0) + b"\0" * 112
    parsed = _Parsed([Broken(), _Section(".nv_fatbin", bad), _Section(".spv", struct.pack("<I", 0x07230203))])
    result = gpu_objects_of(parsed)
    assert [o["kind"] for o in result["objects"]] == ["fatbin", "spirv"]
    metadata: dict = {}
    attach_gpu_objects(metadata, object())
    assert "gpu_code_objects" not in metadata

    class Exploding:
        @property
        def sections(self):
            raise RuntimeError("boom")

    attach_gpu_objects(metadata, Exploding())
    assert "gpu_code_objects" not in metadata


def test_the_rocm_banner_is_read_from_data_sections_only() -> None:
    from blint.lib.gpu_objects import _rocm_version_of

    parsed = _Parsed([_Section(".text", b"roc-1.2.3"), _Section(".rodata", b"xx roc-6.4.4 yy")])
    assert _rocm_version_of(parsed) == "6.4.4"
    # ROCm 6.4 states it only inside the device code embedded in .data.
    embedded = _Parsed([_Section(".rodata", b"xx"), _Section(".data", b"llvm-project roc-6.4.4 25224")])
    assert _rocm_version_of(embedded) == "6.4.4"
    assert _rocm_version_of(_Parsed([_Section(".text", b"roc-1.2.3")])) is None


def test_the_gpu_call_names_are_launch_apis_only() -> None:
    from blint.lib.indicators import GPU_RUNTIME_API_PREFIXES

    names = ["cudaLaunchKernel", "cuLaunchKernel", "hipLaunchKernel", "hipModuleLaunchKernel"]
    for name in names:
        assert name.startswith(GPU_RUNTIME_API_PREFIXES)
    for name in ("cudaMemcpyAsync", "cuMemcpyHtoD", "hipMemcpyAsync", "hsa_kernel_dispatch"):
        assert not name.startswith(GPU_RUNTIME_API_PREFIXES)


@pytest.mark.needs_disassembler
def test_the_coverage_record_names_the_device_code() -> None:
    """The binary-level ``device-code`` reason sits beside the host analysis."""
    from blint.lib.memsafe.runner import analyze_binary

    path = GPU / "host-fatbin-linked"
    metadata = parse(str(path), True)
    report = analyze_binary(str(path), metadata, rules="all", min_confidence="low")
    record = report.coverage[0].to_dict()
    reasons = [e["reason"] for e in record["not_assessed"] if e.get("scope") == "binary"]
    assert "device-code" in reasons


@pytest.mark.needs_disassembler
def test_a_plain_x86_64_library_reports_no_gpu_call_and_no_device_code() -> None:
    """The narrow ``has_gpu_call`` names launch APIs only, so host stays silent."""
    path = FIXTURE_X86_64
    if not path.exists():
        pytest.skip("the x86-64 tier-1 fixture is missing")
    metadata = parse(str(path), True)
    assert "gpu_code_objects" not in metadata
    from blint.lib.memsafe.runner import analyze_binary

    report = analyze_binary(str(path), metadata, rules="all", min_confidence="low")
    record = report.coverage[0].to_dict()
    reasons = [e["reason"] for e in record["not_assessed"] if e.get("scope") == "binary"]
    assert "device-code" not in reasons
    functions = metadata.get("functions") or []
    assert not any(fn.get("has_gpu_call") for fn in functions), [
        fn.get("name") for fn in functions if fn.get("has_gpu_call")
    ]


def test_torch_cuda_library_fatbin_entries_carry_the_architectures() -> None:
    """The precision arm: the real PyTorch CUDA wheel's fatbin decodes.

    Skipped where the arm is not downloaded (it is large and stays
    local); the wheel's ``.nv_fatbin`` holds compressed containers
    whose entry headers name sm_50 through sm_90.
    """
    arm = Path.home() / "sandbox" / "gpu-arms" / "torch" / "lib" / "libtorch_cuda.so"
    if not arm.exists():
        pytest.skip("the PyTorch CUDA arm is not downloaded")
    import lief

    parsed = lief.parse(str(arm))
    result = gpu_objects_of(parsed)
    fatbin = next(o for o in result["objects"] if o["kind"] == "fatbin")
    archs = sorted({e["arch"] for e in fatbin["entries"] if e["kind"] == "cubin"})
    assert archs == ["sm_50", "sm_60", "sm_70", "sm_75", "sm_80", "sm_86", "sm_90"]
    assert all(e["compressed"] for e in fatbin["entries"])
    cuda = result["runtime"].get("cuda") or {}
    assert cuda.get("library") == "libcudart.so.12"
    # The shared libcudart reads its number from the driver, so the
    # dotted version is not invented here.
    assert cuda.get("version") is None


def test_the_rocm_arm_names_the_hip_runtime_and_its_version() -> None:
    """The ROCm arm: libamdhip64 states its dotted version in its data.

    Skipped where the arm is not downloaded (it is large and stays
    local, from the official PyTorch ROCm index).
    """
    arm = Path.home() / "sandbox" / "gpu-arms" / "torch" / "lib" / "libamdhip64.so"
    if not arm.exists():
        pytest.skip("the ROCm arm is not downloaded")
    import lief

    parsed = lief.parse(str(arm))
    result = gpu_objects_of(parsed)
    rocm = result["runtime"].get("rocm") or {}
    assert rocm.get("library") == "libamdhip64.so"
    assert rocm.get("version") == "6.4.4"
