"""GPU code objects nested in ordinary binaries.

CUDA and HIP host libraries carry their device programs as nested
components: CUDA fatbin containers in the ``.nv_fatbin`` and
``__nv_relfatbin`` sections (one cubin or PTX text per entry, the
architecture read from the entry header), ``EM_CUDA`` and ``EM_AMDGPU``
ELF objects, the clang offload bundles (one section per target named
``__CLANG_OFFLOAD_BUNDLE__<triple>``, or the binary bundle in
``.hip_fatbin`` and any section that starts with the bundle magic), their
modern ``.llvm_offloading`` image, and SPIR-V modules.

The device programs are identified, never analysed: defect analysis of
device code is out of scope, and the memory-safety record says so with
the ``device-code`` reason. The container and entry layouts follow the
documented CUDA fatbin header (see
``github.com/n-eiling/cuda-fatbin-decompression``, whose reader states
the same field order cuobjdump walks); entry payloads stay untouched,
compressed or not, because the header alone answers what the
component is.

A binary that carries none of these reports no GPU code: an ordinary
x86-64 library must stay silent, which is why ``has_gpu_call`` on
host functions names only the GPU runtime launch APIs a function
actually calls, not the device instruction mnemonics that ordinary
host code can spell by accident.
"""

from __future__ import annotations

import re
import struct
from typing import Any

# The CUDA fatbin container header magic. Compression is a per-entry
# flag in the entry header, not a second container magic. The
# 0x466243B1 magic belongs to the ``__fatBinC_Wrapper_t`` struct that
# ``.nvFatBinSegment`` holds (it points at a fatbin), not to bytes of
# the fatbin itself, so it is not read here.
FATBIN_MAGIC = 0xBA55ED50
FATBIN_FLAG_COMPRESSED = 0x2000
# The documented entry header is 64 bytes; a smaller declared size
# cannot hold the fields read below. Entry and container counts are
# bounded so hostile input cannot grow the result without limit.
FATBIN_ENTRY_HEADER_MIN = 64
MAX_FATBIN_ENTRIES = 4096
MAX_FATBIN_CONTAINERS = 1024
MAX_BUNDLE_ENTRIES = 4096
MAX_BUNDLE_ID_LENGTH = 4096
# Sections searched for the ROCm banner, and the most bytes searched.
_ROCM_SECTION_PREFIXES = (".rodata", ".data")
_ROCM_SEARCH_LIMIT = 64 * 1024 * 1024
FATBIN_ENTRY_PTX = 1
FATBIN_ENTRY_ELF = 2

# The SPIR-V module magic and the LLVM offload image magic.
SPIRV_MAGIC_BYTES = (
    struct.pack("<I", 0x07230203),
    struct.pack(">I", 0x07230203),
)
OFFLOAD_IMAGE_MAGIC = 0xAD10FF10

# ELF machine types that name GPU objects, and the AMDGPU e_flags bits
# 7:0 that carry the processor model (LLVM's EF_AMDGPU_MACH table, the
# code-object-v4 numbering).
EM_CUDA = 190
EM_AMDGPU = 224
AMDGPU_MACHS = {
    0x20: "gfx600",
    0x21: "gfx601",
    0x22: "gfx700",
    0x23: "gfx701",
    0x24: "gfx702",
    0x25: "gfx703",
    0x26: "gfx704",
    0x28: "gfx801",
    0x29: "gfx802",
    0x2A: "gfx803",
    0x2B: "gfx810",
    0x2C: "gfx900",
    0x2D: "gfx902",
    0x2E: "gfx904",
    0x2F: "gfx906",
    0x30: "gfx908",
    0x31: "gfx909",
    0x32: "gfx90c",
    0x33: "gfx1010",
    0x34: "gfx1011",
    0x35: "gfx1012",
    0x36: "gfx1030",
    0x37: "gfx1031",
    0x38: "gfx1032",
    0x39: "gfx1033",
    0x3A: "gfx602",
    0x3B: "gfx705",
    0x3C: "gfx805",
    0x3D: "gfx1035",
    0x3E: "gfx1034",
    0x3F: "gfx90a",
    0x41: "gfx1100",
    0x42: "gfx1013",
    0x43: "gfx1150",
    0x44: "gfx1103",
    0x45: "gfx1036",
    0x46: "gfx1101",
    0x47: "gfx1102",
    0x48: "gfx1200",
    0x4A: "gfx1151",
    0x4C: "gfx942",
    0x4E: "gfx1201",
    0x4F: "gfx950",
}

# The AMD compressed code-object container (Tensile's .co files):
# a file format of its own, not a nested carrier, so it is not read
# here.

# The ROCm build banner libamdhip64 carries in its data sections (in
# .data, inside the device code it embeds, in ROCm 6.4); the dotted
# version of the HIP runtime the binary was built against.
_ROCM_VERSION_STRING = re.compile(rb"roc-(\d+\.\d+\.\d+)")

FATBIN_SECTIONS = (".nv_fatbin", "__nv_relfatbin")
OFFLOAD_BUNDLE_PREFIX = "__CLANG_OFFLOAD_BUNDLE__"
OFFLOAD_BUNDLE_MAGIC = OFFLOAD_BUNDLE_PREFIX.encode()


def fatbin_entries(data: bytes) -> list[dict[str, Any]]:
    """The entries of one or more chained CUDA fatbin containers.

    The section may hold several containers back to back. Each entry
    reports its kind (``cubin`` or ``ptx``), the ``sm_XX`` architecture
    from the header, its payload size and whether the entry header
    flags the payload as compressed. Bytes the header does not explain
    (a wrong magic, a kind outside the two documented ones, an entry
    header smaller than the documented 64 bytes, a size that runs past
    the container) end the walk: a wrong guess would read device code
    into host data. Every step moves forward and the entry count is
    capped, so hostile input ends the walk quickly.
    """
    entries: list[dict[str, Any]] = []
    offset = 0
    containers = 0
    while offset + 16 <= len(data) and containers < MAX_FATBIN_CONTAINERS:
        magic, _version, header_size = struct.unpack_from("<IHH", data, offset)
        if magic != FATBIN_MAGIC:
            break
        containers += 1
        (payload_size,) = struct.unpack_from("<Q", data, offset + 8)
        entry_offset = offset + max(header_size, 16)
        end = offset + 16 + payload_size if payload_size else len(data)
        limit = min(end, len(data))
        while entry_offset + FATBIN_ENTRY_HEADER_MIN <= limit:
            if len(entries) >= MAX_FATBIN_ENTRIES:
                return entries
            (
                kind,
                _unknown1,
                entry_header_size,
            ) = struct.unpack_from("<HHI", data, entry_offset)
            if kind not in (FATBIN_ENTRY_PTX, FATBIN_ENTRY_ELF):
                break
            if entry_header_size < FATBIN_ENTRY_HEADER_MIN:
                break
            (padded_size,) = struct.unpack_from("<Q", data, entry_offset + 8)
            if entry_offset + entry_header_size + padded_size > limit:
                break
            compressed_size = struct.unpack_from("<I", data, entry_offset + 16)[0]
            _minor, _major, arch = struct.unpack_from("<HHI", data, entry_offset + 24)
            (flags,) = struct.unpack_from("<Q", data, entry_offset + 40)
            (decompressed_size,) = struct.unpack_from("<Q", data, entry_offset + 56)
            entries.append(
                {
                    "kind": "ptx" if kind == FATBIN_ENTRY_PTX else "cubin",
                    "arch": f"sm_{arch}" if arch else None,
                    "size": padded_size,
                    "compressed": bool(flags & FATBIN_FLAG_COMPRESSED) or compressed_size > 0,
                    "decompressed_size": decompressed_size or None,
                }
            )
            entry_offset += entry_header_size + padded_size
        if end <= offset + 16:
            break
        offset = end
    return entries


def offload_bundle_entries(data: bytes) -> list[dict[str, Any]] | None:
    """The targets of a binary clang offload bundle.

    The layout is the 24-byte ``__CLANG_OFFLOAD_BUNDLE__`` magic, a
    little-endian u64 entry count, then per entry a u64 offset, a u64
    size, a u64 identifier length and the identifier bytes (for example
    ``hipv4-amdgcn-amd-amdhsa--gfx900``). HIP host libraries carry this
    bundle in ``.hip_fatbin``. Returns ``None`` when the bytes are not a
    bundle. An entry that is cut short or whose range leaves the data
    ends the walk, and the entries read so far are returned.
    """
    marker = OFFLOAD_BUNDLE_MAGIC
    if bytes(data[: len(marker)]) != marker:
        return None
    offset = len(marker)
    if offset + 8 > len(data):
        return None
    (count,) = struct.unpack_from("<Q", data, offset)
    offset += 8
    entries: list[dict[str, Any]] = []
    for _ in range(min(count, MAX_BUNDLE_ENTRIES)):
        if offset + 24 > len(data):
            break
        entry_offset, entry_size, id_len = struct.unpack_from("<QQQ", data, offset)
        offset += 24
        if id_len > MAX_BUNDLE_ID_LENGTH or offset + id_len > len(data):
            break
        if entry_offset > len(data) or entry_size > len(data) - entry_offset:
            break
        triple = bytes(data[offset : offset + id_len]).decode("utf-8", "replace")
        offset += id_len
        entries.append({"triple": triple, "offset": entry_offset, "size": entry_size})
    return entries


def _amdgpu_model(flags: int) -> str | None:
    return AMDGPU_MACHS.get(flags & 0xFF)


def _needed_gpu_runtime(parsed_obj: Any) -> dict[str, Any]:
    """The GPU runtime libraries the binary itself needs, and their versions.

    The soname answers which family the binary needs. The dotted
    version is read only where the binary itself states it: libamdhip64
    carries the ROCm build banner (``roc-6.4.4``) in its data, while
    the shared libcudart reads its number from the driver at run time
    and has no dotted version to find, so its version stays unset
    rather than invented from the soname.
    """
    runtime: dict[str, Any] = {}
    needed = [str(lib) for lib in getattr(parsed_obj, "libraries", []) or []]
    exported = {symbol.name for symbol in getattr(parsed_obj, "exported_symbols", []) or []}
    if "hipLaunchKernel" in exported or any(
        name.lower().startswith("libamdhip64.so") for name in needed
    ):
        runtime["rocm"] = {
            "library": next(
                (name for name in needed if name.lower().startswith("libamdhip64.so")),
                "libamdhip64.so",
            ),
            "version": _rocm_version_of(parsed_obj),
        }
    if "cudaLaunchKernel" in exported or any(
        name.lower().startswith("libcudart.so") for name in needed
    ):
        runtime["cuda"] = {
            "library": next(
                (name for name in needed if name.lower().startswith("libcudart.so")),
                "libcudart.so",
            ),
            "version": None,
        }
    return runtime


def _rocm_version_of(parsed_obj: Any) -> str | None:
    """The dotted ROCm version of the build banner, when the image carries one.

    Only data sections are searched, each up to a size bound.
    """
    try:
        for section in getattr(parsed_obj, "sections", []) or []:
            if not str(section.name).startswith(_ROCM_SECTION_PREFIXES):
                continue
            content = section.content
            if not len(content):
                continue
            if len(content) > _ROCM_SEARCH_LIMIT:
                continue
            if not isinstance(content, (bytes, bytearray, memoryview)):
                content = bytes(content)
            match = _ROCM_VERSION_STRING.search(content)
            if match:
                return match.group(1).decode()
    except Exception:
        return None
    return None


def _head(content: Any, count: int) -> bytes:
    """The first ``count`` bytes of a section, without copying the rest."""
    return bytes(content[:count])


def _section_object(section: Any) -> dict[str, Any] | None:
    """The GPU object one section carries, or ``None``."""
    name = str(section.name)
    content = section.content
    size = len(content)
    if name in FATBIN_SECTIONS:
        return {
            "kind": "fatbin",
            "section": name,
            "size": size,
            "entries": fatbin_entries(bytes(content)),
        }
    if name.startswith(OFFLOAD_BUNDLE_PREFIX):
        return {
            "kind": "offload-bundle",
            "section": name,
            "size": size,
            "triple": name[len(OFFLOAD_BUNDLE_PREFIX) :],
        }
    if _head(content, len(OFFLOAD_BUNDLE_MAGIC)) == OFFLOAD_BUNDLE_MAGIC:
        entries = offload_bundle_entries(bytes(content))
        if entries is not None:
            return {
                "kind": "offload-bundle",
                "section": name,
                "size": size,
                "entries": entries,
            }
    if name == ".llvm_offloading" and size >= 4:
        (magic,) = struct.unpack("<I", _head(content, 4))
        if magic == OFFLOAD_IMAGE_MAGIC:
            return {"kind": "offload-image", "section": name, "size": size}
        return None
    if size >= 4 and _head(content, 4) in SPIRV_MAGIC_BYTES:
        return {"kind": "spirv", "section": name, "size": size}
    return None


def gpu_objects_of(parsed_obj: Any) -> dict[str, Any]:
    """The GPU code components nested in one binary, by carrier.

    Returns ``{"objects": [...], "runtime": {...}}``. An ordinary host
    binary returns ``{"objects": [], "runtime": {}}``. Object names,
    triples and architectures come from the carriers themselves; a
    carrier whose bytes do not parse as its format names the format
    and stops, instead of guessing at device code inside it.
    """
    objects: list[dict[str, Any]] = []
    if parsed_obj is None:
        return {"objects": objects, "runtime": {}}

    # A section that does not parse yields no entry, never an exception.
    for section in getattr(parsed_obj, "sections", []) or []:
        try:
            found = _section_object(section)
        except Exception:
            continue
        if found is not None:
            objects.append(found)

    # An ELF object that is itself GPU code.
    header = getattr(parsed_obj, "header", None)
    machine = getattr(header, "machine_type", None) if header is not None else None
    if machine is not None:
        value = int(getattr(machine, "value", machine))
        if value == EM_CUDA:
            objects.append({"kind": "cuda-elf", "size": None})
        elif value == EM_AMDGPU:
            flags = int(getattr(header, "processor_flag", 0) or 0)
            objects.append(
                {
                    "kind": "amdgpu-elf",
                    "model": _amdgpu_model(flags),
                    "size": None,
                }
            )

    return {"objects": objects, "runtime": _needed_gpu_runtime(parsed_obj)}


def has_device_code(objects: list[dict[str, Any]]) -> bool:
    """Whether any carrier actually holds device code components."""
    return bool(objects)


def attach_gpu_objects(metadata: dict, parsed_obj: Any) -> None:
    """Attach the GPU code object facts to the metadata."""
    try:
        result = gpu_objects_of(parsed_obj)
    except Exception:
        return
    if result["objects"] or result["runtime"]:
        metadata["gpu_code_objects"] = result
