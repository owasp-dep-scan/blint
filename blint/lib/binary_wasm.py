"""WebAssembly module parsing and callgraph construction.

Split out of ``binary.py``; imports only ``binary_common``, never the
orchestrator that imports it.
"""

# pylint: disable=too-many-lines,consider-using-f-string
import contextlib
import importlib.metadata
import os
from collections import Counter
from typing import Any

from wasm_tools.api import parse_wasm_file

from blint.config import (
    BLINT_MAX_WASM_INSTRUCTIONS,
)
from blint.lib.binary_common import (
    ADDRESS_FMT,
    _default_confidence_for_kind,
)
from blint.lib.rust_audit import AUDIT_SECTION, RustParts, read_rust_metadata
from blint.lib.utils import (
    demangle_symbolic_name,
)
from blint.logger import LOG


def is_wasm_file(exe_file: str) -> bool:
    """Detects wasm files using extension or magic bytes."""
    if str(exe_file).lower().endswith(".wasm"):
        return True
    try:
        with open(exe_file, "rb") as file_handle:
            return file_handle.read(4) == b"\x00asm"
    except OSError:
        return False


def trim_wasm_instruction_streams(report: dict) -> int:
    """
    Bounds the raw instruction streams in a wasm report to a total budget.

    wasm-tools caps strings (1000 entries) and call-graph edges (5000), but
    per-function instruction streams are unbounded and dominate report size
    for large modules (a 1 MB module produced a 33 MB report, 98% of it
    instruction streams). A single budget is shared across the whole report
    and divided max-min fair: every function is offered an equal share, and
    whatever the short ones do not need is redistributed to the long ones. A
    greedy first-come split would instead spend the whole budget on the first
    functions in section order and empty the rest, making what survives an
    artifact of layout rather than a sample of the module.

    Counts stay truthful: ``instruction_count`` keeps the original length and
    ``instructions_truncated`` records how many instructions were dropped. A
    ``blint_truncation`` block is added to the report when anything was
    dropped, so a reader of the artifact alone can tell a small module from a
    trimmed large one without the log line that reported it.

    Args:
        report (dict): The wasm_tools parser report, modified in place.

    Returns:
        int: The number of instructions dropped from the report.
    """
    budget = BLINT_MAX_WASM_INSTRUCTIONS
    if budget <= 0:
        return 0
    # Component reports alias the same function dicts from several places
    # (the aggregated top-level list and the per-core-module lists). Visiting
    # one twice would charge the budget twice and overwrite its truthful
    # instructions_truncated count, so each dict is collected exactly once.
    seen: set[int] = set()
    streams: list[dict] = []

    def collect(fn: Any) -> None:
        if not isinstance(fn, dict) or id(fn) in seen:
            return
        seen.add(id(fn))
        instructions = fn.get("instructions")
        if isinstance(instructions, list) and instructions:
            streams.append(fn)

    def walk(node: Any) -> None:
        if not isinstance(node, dict) or id(node) in seen:
            return
        seen.add(id(node))
        for fn in node.get("functions") or []:
            collect(fn)
        # A top-level report keeps its component tree under "component"; a
        # nested component entry (section id 4) is itself that shape, holding
        # core_modules and any further nesting at its own top level. Reading
        # both levels covers either without a special case per depth.
        for level in (node, node.get("component")):
            if not isinstance(level, dict):
                continue
            for child in (level.get("core_modules") or []) + (
                level.get("nested_components") or []
            ):
                walk(child)

    walk(report)
    if not streams:
        return 0
    # Max-min fair share: hand out the budget shortest stream first, so a
    # function needing less than an equal share releases the remainder to the
    # ones that need more. Allotments are decided here, then applied in walk
    # order below to keep the result deterministic.
    remaining = budget
    allotments: dict[int, int] = {}
    for position, fn in enumerate(sorted(streams, key=lambda fn: len(fn["instructions"]))):
        share = remaining // (len(streams) - position)
        allot = min(len(fn["instructions"]), share)
        allotments[id(fn)] = allot
        remaining -= allot
    dropped_total = 0
    functions_truncated = 0
    for fn in streams:
        instructions = fn["instructions"]
        allot = allotments[id(fn)]
        if allot >= len(instructions):
            continue
        dropped = len(instructions) - allot
        dropped_total += dropped
        functions_truncated += 1
        fn["instructions_truncated"] = dropped
        fn["instructions"] = instructions[:allot]
    if dropped_total and isinstance(report, dict):
        report["blint_truncation"] = {
            "instruction_budget": budget,
            "instructions_dropped": dropped_total,
            "functions_truncated": functions_truncated,
        }
    return dropped_total


def _wasm_function_offset(fn: dict) -> int | None:
    """Returns the file offset to report as a function's address.

    wasm-tools 2.2 adds ``body_offset``, the offset of the body itself. The
    older ``offset`` is the parser position before the body size and the local
    declarations, so it is only used when a 2.1 report has no ``body_offset``.
    """
    for key in ("body_offset", "offset"):
        value = fn.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return value
    return None


def _wasm_tools_version() -> str:
    """Returns the installed wasm-tools version, or "unknown"."""
    try:
        return importlib.metadata.version("wasm-tools")
    except Exception:  # pylint: disable=broad-exception-caught
        return "unknown"


def _wasm_module_id(value: Any) -> int | None:
    """Returns a core module id from a 2.2 report, or None when it has none."""
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def _read_leb(data: bytes, pos: int) -> tuple[int, int]:
    """An unsigned LEB128 and the position after it; ValueError when cut short."""
    result = shift = 0
    while pos < len(data):
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            break
    raise ValueError("bad LEB128")


# Bounds of the reader for custom sections. A component holds its core modules
# as sections, and can hold further components.
MAX_WASM_CUSTOM_BYTES = 512 * 1024 * 1024
MAX_WASM_SECTIONS = 100_000
MAX_WASM_NESTING = 8


def _wasm_custom_sections(data: bytes, wanted: bytes) -> list[bytes]:
    """The custom sections named ``wanted`` of a module, and of the modules in a component.

    Only the section headers are read, and a malformed section ends the
    module it is in.
    """
    found: list[bytes] = []
    pending = [(0, len(data), 0)]
    sections = 0
    while pending:
        start, stop, depth = pending.pop()
        if data[start : start + 4] != b"\x00asm":
            continue
        # The second half of the version field is the layer: 1 is a component.
        is_component = data[start + 6 : start + 8] == b"\x01\x00"
        pos = start + 8
        with contextlib.suppress(ValueError):
            while pos < stop and sections < MAX_WASM_SECTIONS:
                sections += 1
                section_id = data[pos]
                size, pos = _read_leb(data, pos + 1)
                end = pos + size
                if end > stop:
                    break
                if section_id == 0:
                    length, body = _read_leb(data, pos)
                    if length == len(wanted) and data[body : body + length] == wanted:
                        found.append(data[body + length : end])
                elif is_component and section_id in (1, 4) and depth < MAX_WASM_NESTING:
                    pending.append((pos, end, depth + 1))
                pos = end
    return found


def _read_wasm(exe_file: str) -> bytes:
    try:
        if os.path.getsize(exe_file) > MAX_WASM_CUSTOM_BYTES:
            LOG.debug(f"{exe_file} is too large to look for Rust crates.")
            return b""
        with open(exe_file, "rb") as handle:
            return handle.read()
    except OSError:
        return b""


def has_rust_crate_list(exe_file: str) -> bool:
    """Whether a WebAssembly file holds the package list of cargo auditable."""
    return bool(_wasm_custom_sections(_read_wasm(exe_file), AUDIT_SECTION.encode()))


def wasm_rust_metadata(exe_file: str) -> dict:
    """The crates of a WebAssembly file, as for the other formats."""
    data = _read_wasm(exe_file)
    audit_sections = _wasm_custom_sections(data, AUDIT_SECTION.encode())
    return read_rust_metadata([RustParts(audit_sections, [data])], exe_file)


def wasm_global_names(exe_file: str) -> dict[int, str]:
    """The global names of the module's name section, by global index.

    The report wasm-tools gives carries no global names, so the name
    section (custom section ``name``, subsection 7) is read here. Any
    malformation yields what was read before it, never an exception.
    """
    names: dict[int, str] = {}
    try:
        with open(exe_file, "rb") as handle:
            data = handle.read()
    except OSError:
        return names
    if data[:4] != b"\x00asm":
        return names
    pos = 8
    try:
        while pos < len(data):
            section_id = data[pos]
            size, pos = _read_leb(data, pos + 1)
            end = pos + size
            if section_id == 0:
                length, body = _read_leb(data, pos)
                if data[body : body + length] == b"name":
                    sub = body + length
                    while sub < end:
                        sub_id = data[sub]
                        sub_size, sub = _read_leb(data, sub + 1)
                        if sub_id == 7:
                            count, cursor = _read_leb(data, sub)
                            for _ in range(count):
                                index, cursor = _read_leb(data, cursor)
                                length, cursor = _read_leb(data, cursor)
                                names[index] = data[cursor : cursor + length].decode(
                                    "utf-8", "replace"
                                )
                                cursor += length
                        sub += sub_size
            pos = end
    except (ValueError, IndexError):
        pass
    return names


def _stack_pointer_initial(
    globals_: list[dict],
    imports: list[dict],
    global_names: dict[int, str] | None,
) -> tuple[int | None, str | None]:
    """The initial value of ``__stack_pointer`` and where it was read from.

    Returns (None, None) unless the evidence is strong: the name section
    names the global and it is a defined mutable i32 or i64 global, or
    the module has exactly one mutable global, defined here, and imports
    no global at all.
    """

    def initial(glob: dict) -> int | None:
        init = str(glob.get("init") or "")
        head, _, tail = init.partition("=")
        if head not in ("i32", "i64") or not glob.get("mutable"):
            return None
        try:
            return int(tail)
        except ValueError:
            return None

    named = [index for index, name in (global_names or {}).items() if name == "__stack_pointer"]
    if len(named) == 1:
        for glob in globals_:
            if glob.get("index") == named[0]:
                value = initial(glob)
                return (value, "name_section") if value is not None else (None, None)
        return None, None
    if named:
        return None, None
    imported_global = any(str(imp.get("kind", "")) == "global" for imp in imports)
    mutable = [glob for glob in globals_ if glob.get("mutable")]
    if imported_global or len(mutable) != 1:
        return None, None
    value = initial(mutable[0])
    return (value, "sole_mutable_global") if value is not None else (None, None)


def wasm_posture_facts(report: dict, global_names: dict[int, str] | None = None) -> dict:
    """What a WebAssembly module's build shows about memory safety.

    The shadow stack's placement decides what a stack overflow does:
    wasm-ld's ``--stack-first`` puts the stack below every data segment,
    so an overflow runs off the low addresses and traps instead of
    corrupting data. The placement is read from the ``__stack_pointer``
    global's initial value against the active data segments' offsets.
    The other facts are the module's own instrumentation (stack
    protector, UBSan handlers, Emscripten's ``SAFE_HEAP`` and stack
    overflow checks), its memory shape (multiple memories, memory64,
    bulk-memory use) and the producers section's languages and tools.

    WebAssembly has no NX and no ASLR inside linear memory: any address
    a defect reaches is reachable, and writable data stays writable.
    """
    memories = [mem for mem in (report.get("memories") or []) if isinstance(mem, dict)]
    imports = [imp for imp in (report.get("imports") or []) if isinstance(imp, dict)]
    data_segments = [
        seg for seg in (report.get("data_segments") or []) if isinstance(seg, dict)
    ]
    globals_ = [glob for glob in (report.get("globals") or []) if isinstance(glob, dict)]
    functions = report.get("functions") or []
    exports = report.get("exports") or []
    all_names = {str(fn.get("name", "")) for fn in functions} | {
        f"{imp.get('module', '')}.{imp.get('name', '')}" for imp in imports
    } | {str(exp.get("name", "")) for exp in exports}
    plain_names = {str(fn.get("name", "")) for fn in functions} | {
        str(imp.get("name", "")) for imp in imports
    } | {str(exp.get("name", "")) for exp in exports}

    # The shadow stack placement: the initial __stack_pointer against the
    # lowest data segment. The stack grows down, so the module is
    # stack-first when the pointer starts at or below every data offset.
    # The pointer is only taken when the evidence is strong: the global
    # the name section calls ``__stack_pointer`` when that global is
    # defined here, or else the only mutable global of the module when no
    # global is imported (an imported global has no initial value in this
    # module, and could be the pointer). Reordered globals or an imported
    # pointer leave the placement not determined.
    stack_pointer_value, stack_pointer_source = _stack_pointer_initial(
        globals_, imports, global_names
    )

    def segment_offset(seg: dict) -> int | None:
        """The constant offset of a data segment, when one is stated.

        The offset is an init expression; the plain constant prints as a
        number and the typed form as ``i32=0``. An expression the model
        cannot read as a constant (``get_global`` and friends) keeps the
        segment out of the placement answer instead of pretending.
        """
        raw = seg.get("offset_value") or seg.get("offset")
        if isinstance(raw, bool) or raw is None:
            return None
        if isinstance(raw, int):
            return raw
        text = str(raw).strip()
        if "=" in text:
            head, _, tail = text.partition("=")
            if head.strip() not in ("i32", "i64"):
                return None
            text = tail.strip()
        try:
            return int(text, 10)
        except ValueError:
            return None

    data_offsets = [
        offset
        for offset in (segment_offset(seg) for seg in data_segments if seg.get("memory_index", 0) == 0)
        if offset is not None
    ]
    if data_offsets and stack_pointer_value is not None:
        stack_first: bool | None = stack_pointer_value <= min(data_offsets)
    else:
        # Without the pointer's initial value, or without any constant
        # data offset, the placement is not determined rather than
        # "not stack-first": nothing was measured.
        stack_first = None

    bulk_memory_ops = 0
    trap_count = 0
    for fn in functions:
        for ins in fn.get("instructions") or []:
            opcode = str(ins.get("opcode") or "")
            if opcode in ("memory.copy", "memory.fill", "memory.init"):
                bulk_memory_ops += 1
            elif opcode == "unreachable":
                trap_count += 1

    def any_name(prefixes: tuple[str, ...]) -> list[str]:
        return sorted(
            name
            for name in (all_names | plain_names)
            if any(prefix in name.lower() for prefix in prefixes)
        )[:6]

    posture: dict = {
        "stack_placement": {
            "stack_pointer_initial": stack_pointer_value,
            "stack_pointer_source": stack_pointer_source,
            "lowest_data_offset": min(data_offsets) if data_offsets else None,
            "stack_first": stack_first,
            "data_segment_count": sum(
                1 for seg in data_segments if seg.get("memory_index", 0) == 0
            ),
        },
        "stack_protector": bool(
            "__stack_chk_guard" in plain_names
            or "__stack_chk_fail" in plain_names
            or "___stack_chk_guard" in plain_names
            or "___stack_chk_fail" in plain_names
        ),
        "ubsan_handlers": any_name(("__ubsan_handle", "ubsan")),
        "trap_instruction_count": trap_count,
        "safe_heap": any_name(("safe_heap", "safeheap", "__report_legal")),
        "stack_overflow_check": any_name(
            ("emscripten_stack", "__set_stack_limits", "stack_overflow")
        ),
        "memory_count": len(memories)
        + sum(1 for imp in imports if str(imp.get("kind", "")) == "memory"),
        "memory64": any(
            bool((mem.get("limits") or {}).get("is_64")) for mem in memories
        ),
        "shared_memory": any(
            bool((mem.get("limits") or {}).get("shared")) for mem in memories
        ),
        "bulk_memory_ops": bulk_memory_ops,
        "producers": {
            "languages": list((report.get("toolchain") or {}).get("languages") or []),
            "processed_by": list((report.get("toolchain") or {}).get("processed_by") or []),
        },
    }
    return posture


def parse_wasm_metadata(
    exe_file: str,
    metadata: dict,
    include_strings: bool = True,
    include_call_graph: bool = True,
) -> dict:
    """Parses WebAssembly metadata via wasm_tools and maps it to blint schema."""
    metadata.update(
        {
            "binary_type": "WASM",
            "name": exe_file,
            "exe_type": "wasmbinary",
        }
    )
    try:
        report = (
            parse_wasm_file(
                exe_file,
                include_strings=include_strings,
                include_call_graph=include_call_graph,
            )
            or {}
        )
    except OSError as exc:
        metadata["errors"] = [f"Failed to parse wasm file {exe_file}: {exc}"]
        return metadata
    except (AttributeError, TypeError, ValueError) as exc:
        # wasm-tools reports malformed modules in report["errors"] instead of
        # raising, so these exceptions point at a bug in the parser itself.
        version = _wasm_tools_version()
        LOG.warning(
            f"The wasm-tools parser (version {version}) failed on {exe_file} with "
            f"{type(exc).__name__}: {exc}. Imports, exports and the call graph are "
            "missing from the results. Please report this to the wasm-tools project."
        )
        LOG.debug(f"wasm-tools parser traceback for {exe_file}", exc_info=True)
        message = (
            f"The wasm-tools parser (version {version}) failed on {exe_file} with "
            f"{type(exc).__name__}: {exc}"
        )
        metadata["errors"] = [message]
        return metadata

    dropped = trim_wasm_instruction_streams(report)
    if dropped:
        LOG.info(
            f"Trimmed {dropped} instruction(s) from the wasm report of {exe_file} "
            f"to bound its size. Tune BLINT_MAX_WASM_INSTRUCTIONS (or set to 0 "
            "to disable truncation)."
        )

    metadata.update(wasm_rust_metadata(exe_file))
    imports = report.get("imports") or []
    exports = report.get("exports") or []
    functions = report.get("functions") or []
    imported_modules = sorted(
        {
            str(imp.get("module", "")).strip()
            for imp in imports
            if str(imp.get("module", "")).strip()
        }
    )
    wasm_analysis = report.get("analysis") or {}
    # wasm-tools 2.1 detects 64-bit memories in the import section too
    # (Emscripten-style modules), surfaced as the isa.memory64 capability.
    has_wasm64_memory = any(
        bool((mem.get("limits") or {}).get("is_64"))
        for mem in (report.get("memories") or [])
        if isinstance(mem, dict)
    ) or "isa.memory64" in set(wasm_analysis.get("capabilities") or [])
    metadata["machine_type"] = "WASM64" if has_wasm64_memory else "WASM32"
    metadata["module_version"] = report.get("module_version")
    metadata["section_count"] = report.get("section_count", 0)
    metadata["sections"] = report.get("sections", [])
    metadata["wasm_errors"] = report.get("errors", [])
    metadata["wasm_analysis"] = wasm_analysis
    metadata["wasm_report"] = report

    # wasm-tools 2.x surfaces; summaries only, the full payload stays in the
    # companion *-wasm-report.json export.
    metadata["is_component"] = bool(report.get("is_component"))
    toolchain = report.get("toolchain") or {}
    metadata["wasm_toolchain"] = toolchain
    try:
        metadata["wasm_posture"] = wasm_posture_facts(report, wasm_global_names(exe_file))
    except (KeyError, TypeError, ValueError, IndexError, OSError) as exc:
        # A posture the report cannot support stays out; the rest of the
        # module metadata must not be lost with it.
        LOG.debug(f"wasm posture not read for {exe_file}: {exc}")
        metadata["wasm_posture"] = None
    metadata["wasm_unknown_opcodes"] = list(
        (wasm_analysis.get("summary") or {}).get("unknown_opcodes") or []
    )
    metadata["wasm_isa_capabilities"] = sorted(
        str(cap)
        for cap in (wasm_analysis.get("capabilities") or [])
        if str(cap).startswith("isa.")
    )
    type_kinds = Counter(
        str(t.get("kind", "func")) for t in (report.get("types") or []) if isinstance(t, dict)
    )
    metadata["wasm_types_summary"] = {
        "total": type_kinds.total(),
        "func": type_kinds.get("func", 0),
        "struct": type_kinds.get("struct", 0),
        "array": type_kinds.get("array", 0),
        # Any composite kind a newer wasm-tools starts decoding lands here, so
        # the per-kind counts always add up to total.
        **{
            kind: count
            for kind, count in sorted(type_kinds.items())
            if kind not in ("func", "struct", "array")
        },
    }
    format_detection = (wasm_analysis.get("detections") or {}).get("format") or {}
    metadata["wasm_debug_info_present"] = "debug_info_present" in (
        format_detection.get("signals") or []
    )
    bytecode_vm = (wasm_analysis.get("detections") or {}).get("bytecode_vm") or {}
    metadata["wasm_bytecode_vm"] = {
        "detected": bool(bytecode_vm),
        "encoded_fetch": bool(bytecode_vm.get("encoded_fetch")),
        "interpreter_count": bytecode_vm.get("interpreter_count", 0),
    }
    call_graph = report.get("call_graph") or {}
    edge_kind_counts = Counter(
        str(edge.get("kind", "unknown"))
        for edge in (call_graph.get("edges") or [])
        if isinstance(edge, dict)
    )
    metadata["wasm_call_graph_summary"] = {
        "node_count": call_graph.get("node_count", 0),
        "edge_count": call_graph.get("edge_count", edge_kind_counts.total()),
        "truncated": bool(call_graph.get("truncated", False)),
        "edge_kinds": dict(sorted(edge_kind_counts.items())),
    }
    strings_detection = (wasm_analysis.get("detections") or {}).get("strings") or {}
    metadata["wasm_strings_summary"] = {
        "detected": bool(strings_detection.get("detected")),
        "string_count": strings_detection.get("string_count", 0),
        "signals": list(strings_detection.get("signals") or []),
        "counts": dict(strings_detection.get("counts") or {}),
        "samples": dict(strings_detection.get("samples") or {}),
    }

    metadata["dynamic_entries"] = [
        {
            "name": mod,
            "tag": "NEEDED",
        }
        for mod in imported_modules
    ]
    metadata["imports"] = metadata["dynamic_entries"]
    metadata["wasm_imports"] = [
        {
            "module": str(imp.get("module", "")),
            "name": demangle_symbolic_name(str(imp.get("name", ""))),
            "kind": str(imp.get("kind", "")),
            "type_index": imp.get("type_index"),
        }
        for imp in imports
    ]
    metadata["exports"] = [
        {
            "name": demangle_symbolic_name(str(exp.get("name", ""))),
            "kind": str(exp.get("kind", "")),
            "ref_index": exp.get("ref_index"),
        }
        for exp in exports
    ]
    metadata["functions"] = [
        {
            "index": fn.get("index"),
            "name": demangle_symbolic_name(str(fn.get("name", ""))),
            "address": ADDRESS_FMT.format(_wasm_function_offset(fn) or 0).strip(),
            "size": fn.get("body_size", 0),
            "instruction_count": fn.get("instruction_count", 0),
        }
        for fn in functions
    ]
    metadata["dynamic_symbols"] = [
        {
            "name": f"{imp.get('module', '')}::{demangle_symbolic_name(str(imp.get('name', '')))}",
            "is_imported": True,
            "is_exported": False,
            "is_function": imp.get("kind") == "func",
            "is_static": False,
            "is_variable": imp.get("kind") == "global",
        }
        for imp in imports
    ]
    metadata["symtab_symbols"] = [
        {
            "name": demangle_symbolic_name(str(exp.get("name", ""))),
            "is_imported": False,
            "is_exported": True,
            "is_function": exp.get("kind") == "func",
            "is_static": False,
            "is_variable": exp.get("kind") == "global",
        }
        for exp in exports
    ]

    build_info = {}
    detections = wasm_analysis.get("detections") or {}
    if (wasi := detections.get("wasi")) and wasi.get("detected"):
        build_info["runtime"] = "WASI"
        build_info["wasi_variants"] = wasi.get("variants", [])
    if (js_interface := detections.get("js_interface")) and js_interface.get("detected"):
        build_info["host_interface"] = "JavaScript"
    if languages := toolchain.get("languages"):
        build_info["languages"] = languages
    if processed_by := toolchain.get("processed_by"):
        build_info["processed_by"] = processed_by
    if metadata["is_component"]:
        component_info = report.get("component") or {}
        for key in ("component_version", "layer_version"):
            if (value := component_info.get(key)) is not None:
                build_info[key] = value
    if build_info:
        metadata["build_info"] = build_info
    if metadata["wasm_errors"]:
        metadata["errors"] = metadata["wasm_errors"]
    return metadata


def build_wasm_callgraph(wasm_report: dict) -> dict:
    """Converts a wasm_tools report call graph into blint's callgraph payload.

    Imported functions become ``external`` targets rather than nodes because
    they are host functions, not module code; the remaining nodes are the
    locally defined functions. The wasm-tools edge kinds are preserved so the
    approximated candidates stay distinguishable from exact evidence, and they
    drive confidence for the ``--callgraph-min-confidence`` filter through the
    same :func:`_default_confidence_for_kind` mapping the native builder uses:
    ``direct`` edges are exact (high) while ``indirect-approx`` /
    ``typed-approx`` are candidates (low). Imports are the one place wasm
    outranks natives: the target of an import edge is named exactly by the
    module, not attributed from evidence, so it stays high.

    wasm-tools 2.2 reports a component's core modules as separate graphs whose
    nodes carry ``module_id`` and whose edges carry ``from_module`` and
    ``to_module``. When module ids are present, nodes, import names, addresses
    and edges are keyed by (module id, index), and node names read
    ``module[<id>]::<name>`` so same-named functions of different core modules
    stay apart. Synthetic ``component:type<N>`` nodes and their ``canon`` edges
    are not host imports: the node is never an ``external`` target, and the
    core function a canon edge lifts is marked ``exported``. Core modules and
    wasm-tools 2.1 reports have one index space and are converted exactly as
    before.

    Args:
        wasm_report: The full wasm_tools parser report.

    Returns:
        A blint callgraph payload (version 2 schema), or {} when the report
        carries no usable call graph.

    """
    wasm_graph = (wasm_report or {}).get("call_graph") or {}
    wasm_nodes = [
        node
        for node in (wasm_graph.get("nodes") or [])
        if isinstance(node, dict) and isinstance(node.get("index"), int) and node["index"] >= 0
    ]
    if not wasm_nodes:
        return {}

    # wasm-tools 2.2 keeps each core module of a component as its own graph and
    # tags nodes with ``module_id``. An index is only meaningful together with
    # that id, so every lookup below is keyed by (module id, index). Core
    # modules and 2.1 reports carry no module ids and keep a single index
    # space, which the None module id stands for.
    scoped = any(_wasm_module_id(node.get("module_id")) is not None for node in wasm_nodes)

    def scope(module_id: Any, index: Any) -> tuple[int | None, Any]:
        return (_wasm_module_id(module_id) if scoped else None, index)

    # ADDRESS_FMT keeps these node addresses identical to the ones in
    # metadata["functions"], so a node can be cross-referenced by string match.
    addresses = {}
    for fn in (wasm_report or {}).get("functions") or []:
        if isinstance(fn, dict) and isinstance(fn.get("index"), int):
            offset = _wasm_function_offset(fn)
            if offset is not None:
                addresses[scope(fn.get("core_module"), fn["index"])] = ADDRESS_FMT.format(
                    offset
                ).strip()

    # wasm-tools 2.2 adds synthetic ``component:type<N>`` nodes that stand for
    # a canon lift and point at the core function it exports. They are not
    # host functions, so they never become external targets. The fact the
    # edge carries is kept by marking the lifted core function as exported.
    synthetic_keys = {
        scope(node.get("module_id"), node["index"]) for node in wasm_nodes if node.get("synthetic")
    }
    lifted_keys = {
        scope(edge.get("to_module"), edge.get("to"))
        for edge in wasm_graph.get("edges") or []
        if isinstance(edge, dict)
        and edge.get("kind") == "canon"
        and scope(edge.get("from_module"), edge.get("from")) in synthetic_keys
    }

    imported_names: dict[tuple[int | None, Any], str] = {}
    nodes: list[dict[str, Any]] = []
    index_to_id: dict[tuple[int | None, Any], int] = {}
    for wasm_node in sorted(
        wasm_nodes,
        key=lambda node: (
            -1 if (mid := scope(node.get("module_id"), 0)[0]) is None else mid,
            node["index"],
        ),
    ):
        index = wasm_node["index"]
        key = scope(wasm_node.get("module_id"), index)
        name = demangle_symbolic_name(str(wasm_node.get("name") or "")).strip() or f"func[{index}]"
        if wasm_node.get("synthetic"):
            continue
        if wasm_node.get("imported"):
            # Match the "module::name" form used for wasm imports in
            # metadata["dynamic_symbols"] so external targets line up with the
            # import table.
            module = str(wasm_node.get("module") or "")
            import_name = demangle_symbolic_name(str(wasm_node.get("import_name") or ""))
            imported_names[key] = f"{module}::{import_name}" if module or import_name else name
            continue
        if key[0] is not None:
            # Same-named functions of different core modules stay apart.
            name = f"module[{key[0]}]::{name}"
        address = addresses.get(key, "")
        index_to_id[key] = len(nodes)
        nodes.append(
            {
                "id": len(nodes),
                "key": f"{address}::{name}" if address else name,
                "name": name,
                "address": address,
                "exported": bool(wasm_node.get("exported")) or key in lifted_keys,
            }
        )

    if not nodes:
        return {}

    edge_counts: Counter = Counter()
    external_counts: Counter = Counter()
    for edge in wasm_graph.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        src = index_to_id.get(scope(edge.get("from_module"), edge.get("from")))
        if src is None:
            continue
        kind = str(edge.get("kind") or "direct")
        dst_key = scope(edge.get("to_module"), edge.get("to"))
        dst = index_to_id.get(dst_key)
        if dst is not None:
            edge_counts[(src, dst, kind)] += 1
        elif target := imported_names.get(dst_key):
            reason = "import" if kind == "direct" else f"import:{kind}"
            external_counts[(src, target, reason)] += 1

    edges = [
        {
            "src": src,
            "dst": dst,
            "count": count,
            "kind": kind,
            "confidence": _default_confidence_for_kind(kind),
        }
        for (src, dst, kind), count in sorted(edge_counts.items(), key=lambda item: item[0])
    ]
    external = [
        {
            "src": src,
            "target": target,
            "count": count,
            "reason": reason,
            "confidence": "high" if reason == "import" else "low",
        }
        for (src, target, reason), count in sorted(
            external_counts.items(), key=lambda item: item[0]
        )
    ]
    return {
        "version": 2,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes": nodes,
        "edges": edges,
        "external": external,
    }
