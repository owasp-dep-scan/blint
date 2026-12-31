"""Per-function mitigation coverage.

The facts a binary's build records give say that a mitigation was on
somewhere; the ratios here say how much of the risky code it covers.
Six ratios, per binary, each with its protected count, its "out of"
count and the unprotected risky functions by name:

- ``canary``: functions that call the stack-check failure routine
  (``__stack_chk_fail``, ``__security_check_cookie`` and their
  spellings; a guard load alone, recognised by segment slot, GOT or
  TLS slot, or cookie name, does not count) or that verify a known
  guard and reach an unnamed routine which never returns, out of the functions whose
  frame holds an array or whose frame address escapes, which is the
  compiler's own ``-fstack-protector-strong`` rule read from the
  recovered frame objects, never from names. Arrays come from the debug
  information, so a binary without it reports the ratio with
  ``lower_bound: true``: only escaped frames are in the denominator.
- ``fortify``: per function, not per call. The denominator is the
  functions that directly call at least one fortifiable libc function
  or its ``__*_chk`` form; a function is protected when at least one of
  those callees is a ``__*_chk`` form. Each distinct callee counts once
  per function, and indirect-call hints never count.
- ``landing_pads``: functions that start with ``endbr64``, ``endbr32``,
  ``bti`` or RISC-V ``lpad``, out of the exported and address-taken
  functions (see ``address_taken.py``).
- ``return_protection``: non-leaf functions with a PAC sign and
  authenticate pair, an ``x18`` shadow-call-stack slot, or PowerPC
  ``hashst``/``hashchk``, out of the non-leaf functions.
- ``cfg``: indirect calls through the guard dispatch pointer, out of
  all indirect calls in PE images.
- ``stack_clash``: large-frame functions with probes, out of the
  functions whose frame exceeds the probe interval. A call to a stack
  probe helper (``__chkstk`` and its relatives) is a probe. In Windows
  code a function that allocates a run-time amount counts as well,
  because its compilers probe such an allocation through the same call.

Every ratio needs disassembly. Without it the ratio reports ``not
determined`` and no function is counted either way.

Each ratio carries a ``state``: ``measured`` (counts are real, possibly
zero), ``no_candidates`` (the denominator is empty), or
``not_applicable`` (the architecture or format has no such mitigation,
so ``protected`` and ``out_of`` are ``None`` with a ``not_determined``
reason). C runtime and compiler glue (``_start``, ``_init``,
``__libc_csu_init``, ``frame_dummy`` and the like) is left out of every
denominator.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Mapping
from contextlib import suppress
from typing import Any

STACK_PROBE_PAGE = 4096

# The landing-pair and branch-protection patterns of binary_elf are
# imported so both readers count the same shapes.
from blint.lib.binary_elf import (
    _AARCH64_CALL_RE,
    _AARCH64_LANDING_PAD_HINTS,
    _AARCH64_LANDING_PAD_MNEMONICS,
    _AARCH64_PAC_AUTH_RE,
    _AARCH64_PAC_SIGN_RE,
    _AARCH64_PROBE_RE,
    _AARCH64_SUB_SP_RE,
    _instruction_lines,
)

_LANDING_PAD_MNEMONICS = frozenset({"endbr64", "endbr32", "bti", "lpad"})

# The guard loads the stack protector's per-function prologue makes, in
# every spelling the disassembly prints: the AT&T segment forms
# (`fs:0x28`) and the Intel segment-override forms blint's decoder
# prints, in hex and in decimal.
_CANARY_GUARD_RES = (
    re.compile(r"\bfs:(?:\[?)?(?:0x28|40)\b"),
    re.compile(r"\bgs:(?:\[?)?(?:0x14|20)\b"),
    re.compile(r"__stack_chk_guard"),
    re.compile(r"__security_cookie"),
)
_CANARY_FAIL_RE = re.compile(r"__stack_chk_fail|security_check_cookie|__GSHandlerCheck")
# The names a guard slot (GOT, binding or TLS-free data slot) resolves to.
_GUARD_SLOT_RE = re.compile(r"^_{0,3}(?:stack_chk_guard|security_cookie)$")


def names_stack_guard(name: str) -> bool:
    """Whether a symbol is the stack guard."""
    return _GUARD_SLOT_RE.match(name) is not None


_AARCH64_ADRP_RE = re.compile(r"^(x\d+), #?(-?(?:0x[0-9a-f]+|\d+))$")
_AARCH64_LDR_RE = re.compile(
    r"^(x\d+), \[(x\d+)(?:, #?(-?(?:0x[0-9a-f]+|\d+)))?\]$"
)
_AARCH64_TLS_RE = re.compile(r"^(x\d+), tpidr_el0$")
# musl and Bionic keep the AArch64 canary at a fixed offset of the thread
# pointer.
_AARCH64_TLS_CANARY_OFFSET = 40

# C runtime and compiler glue: functions the toolchain adds, never the
# program's own code, so they stay out of every denominator.
_CRT_GLUE_NAMES = frozenset(
    {
        "_start", "_init", "_fini", "__libc_csu_init", "__libc_csu_fini",
        "__do_global_dtors_aux", "__do_global_ctors_aux", "register_tm_clones",
        "deregister_tm_clones", "frame_dummy", "_dl_relocate_static_pie",
        "__libc_start_main", "__restore_rt", "_start_c", "__init_array_start",
        "mainCRTStartup", "WinMainCRTStartup", "wmainCRTStartup",
        "wWinMainCRTStartup", "__tmainCRTStartup", "_DllMainCRTStartup",
        "__DllMainCRTStartup", "_pei386_runtime_relocator", "__security_init_cookie",
        "__security_check_cookie", "__chkstk", "___chkstk_ms", "__alloca",
    }
)
_CRT_GLUE_PREFIXES = ("__x86.get_pc_thunk.", "__scrt_", "_GLOBAL__sub_I_", "__cxx_global_var_init")

# The glibc fortifiable functions: the wrappers glibc's headers route
# through __*_chk when _FORTIFY_SOURCE asks for it and the object size
# is known. The wrapper of NAME is __<NAME>_chk.
_FORTIFIABLE_FUNCTIONS = frozenset(
    {
        "memcpy",
        "memmove",
        "mempcpy",
        "memset",
        "strcpy",
        "strncpy",
        "stpcpy",
        "strcat",
        "strncat",
        "sprintf",
        "vsprintf",
        "snprintf",
        "vsnprintf",
        "printf",
        "fprintf",
        "dprintf",
        "vprintf",
        "vfprintf",
        "vdprintf",
        "gets",
        "fgets",
        "read",
        "readlink",
        "getcwd",
        "getgroups",
        "gethostname",
        "realpath",
        "ttyname_r",
    }
)
_FORTIFIED_SUFFIX = "_chk"
# Sanitizer interception bodies never count: their names carry wrappers
# the sanitizer's own build linked in.
_SANITIZER_INTERCEPTOR_PREFIXES = ("__interceptor_", "___interceptor", "__interception::")

# PowerPC ROP protection and the AArch64 shadow call stack.
_HASHST_RE = re.compile(r"\bhashst\b|\bhashchk\b")
_X18_SCS_RE = re.compile(r"\[(?:x18|r18)\]")

# PE Control Flow Guard: the indirect call goes through the guard
# dispatch pointer the image imports.
_GUARD_DISPATCH_RE = re.compile(r"guard_dispatch_icall|guard_check_icall")
_PE_INDIRECT_CALL_RE = re.compile(r"\bcall\s+(?:qword ptr )?\[[a-z0-9]{2,3}\]")

_X86_SUB_SP_RE = re.compile(r"^(?:rsp|esp), (0x[0-9a-f]+|[0-9]+)$")
_X86_PROBE_RE = re.compile(
    r"^(?:[a-z0-9]+ ptr )?\[(?:rsp|esp)(?: ?[+-] ?(?:0x[0-9a-f]+|[0-9]+))?\], (?:0x0|0)$"
)

_UNPROTECTED_LIMIT = 64


def _int_of(text: str) -> int:
    """An immediate as an int, with the `#` the AArch64 spelling adds."""
    return int(text.lstrip("#"), 0)


def _demangled_base(name: str) -> str:
    """The plain C spelling of a call name, for the fortifiable match."""
    return name.rsplit("::", 1)[-1].split("(")[0]


def _is_interceptor(name: str) -> bool:
    return name.startswith(_SANITIZER_INTERCEPTOR_PREFIXES)


def _named_callees(
    record: Mapping[str, Any],
    call_names: Mapping[int, str],
) -> set[str]:
    """The named callees of one function.

    The record's ``direct_call_targets`` carry resolved names; a call
    the engine resolved by address only looks its name up in
    ``call_names``, the binary's own address map.
    """
    names: set[str] = set()
    for entry in record.get("direct_call_targets") or []:
        # An indirect-call hint is a guess from a register's value, not a
        # call the function makes.
        if entry.get("kind", "direct") not in ("direct", "tailcall"):
            continue
        name = entry.get("target_name")
        if not name:
            address = entry.get("target_address")
            if address:
                with suppress(ValueError):
                    name = call_names.get(int(str(address), 16))
        if name:
            names.add(_demangled_base(str(name)))
    return names


def _frame_arrays(frame: Any, debug_variables: list[Any]) -> list[str]:
    """The names of the frame's arrays, from the debug information.

    A variable whose type has an array count and whose frame offset
    falls inside one of the frame's objects is an array the compiler's
    own strong rule would protect. Unsized arrays (flexible members)
    count too: their extent is unknown but the array is real.
    """
    if frame is None:
        return []
    objects = frame.objects or []
    if not objects:
        return []
    bottom = min(obj.start for obj in objects)
    top = max(obj.start + (obj.bound or obj.extent or 0) for obj in objects)
    names: list[str] = []
    for variable in debug_variables:
        type_info = getattr(variable, "type", None)
        if type_info is None or getattr(type_info, "array_count", None) is None:
            continue
        location = getattr(variable, "frame", None)
        offset = getattr(location, "offset", None) if location is not None else None
        if offset is None:
            continue
        if bottom <= offset < top:
            names.append(str(getattr(variable, "name", None) or f"frame:{offset:#x}"))
    return names


def _escaped_offsets(analysis: Any) -> set[int | None]:
    """The frame offsets that escaped, from the settled walk's states."""
    escaped: set[int | None] = set()
    fixed_point = getattr(analysis, "fixed_point", None)
    if fixed_point is None:
        return escaped
    for state_map in (
        getattr(fixed_point, "entry_states", None) or {},
        getattr(fixed_point, "edge_states", None) or {},
    ):
        for state in state_map.values():
            escaped |= set(getattr(state, "escaped_frame", None) or frozenset())
    return escaped


def _may_exceed_page(site: Any) -> bool:
    """Whether one run-time stack allocation may be a page or larger."""
    if site.size_register is None:
        return False
    reading = site.extent.signed_reading() if site.extent is not None else None
    return reading is None or reading[0] < 0 or reading[1] >= STACK_PROBE_PAGE


def _stack_probe_facts(assembly: str, arch: str) -> tuple[bool, bool]:
    """(has page-sized adjustment, has probe) for one function.

    The probe is the zero store that follows the adjustment, within the
    same straight-line window, before any branch. On AArch64 a frame
    inside GCC's 64 KiB guard whose only store after the adjustment is
    a register save proves nothing: an unprotected build emits the same
    store, so the store is never counted as a probe.
    """
    lines = _instruction_lines(assembly)
    for index, (mnemonic, operands) in enumerate(lines):
        size = 0
        if mnemonic == "sub" and arch in ("x86_64", "i386"):
            match = _X86_SUB_SP_RE.match(operands)
            if match:
                size = int(match.group(1), 0)
        elif mnemonic == "sub" and arch == "aarch64":
            match = _AARCH64_SUB_SP_RE.match(operands)
            if match:
                if match.group(1):
                    size = _int_of(match.group(1)) << (
                        _int_of(match.group(2)) if match.group(2) else 0
                    )
                else:
                    size = STACK_PROBE_PAGE
        if size < STACK_PROBE_PAGE:
            continue
        for mnemonic_2, operands_2 in lines[index + 1 : index + 17]:
            if mnemonic_2.startswith("b.") or mnemonic_2 in ("b", "bl", "ret"):
                break
            if mnemonic_2 in ("str", "or", "mov"):
                if arch in ("x86_64", "i386") and _X86_PROBE_RE.match(operands_2):
                    return True, True
                if arch == "aarch64" and _AARCH64_PROBE_RE.match(operands_2):
                    return True, True
    return False, False


def is_crt_glue(name: str, format: str = "") -> bool:
    """True for the C runtime and compiler glue functions.

    The match is on the exact name (Mach-O adds one leading underscore
    to every C symbol, which is removed first), so a program function
    called ``init`` or ``start`` is never taken for glue.
    """
    base = name.lstrip(".")
    if format == "macho" and base.startswith("_"):
        base = base[1:]
    return base in _CRT_GLUE_NAMES or base.startswith(_CRT_GLUE_PREFIXES)


def _aarch64_loads_guard(
    lines: list[tuple[str, str]], start: int | None, call_names: Mapping[int, str]
) -> bool:
    """True when the function loads the stack guard on AArch64.

    The guard is reached through ``adrp`` plus ``ldr`` of a GOT or
    binding slot that the binary's own tables name ``__stack_chk_guard``
    (``___stack_chk_guard`` on Mach-O), or through the thread pointer's
    fixed slot on musl and Bionic. The slot address is the page of the
    ``adrp`` plus the ``ldr`` offset; no instruction text is matched.
    """
    pages: dict[str, int] = {}
    tls: set[str] = set()
    for index, (mnemonic, operands) in enumerate(lines):
        if mnemonic == "adrp" and start is not None:
            match = _AARCH64_ADRP_RE.match(operands)
            if match:
                pc = start + 4 * index
                pages[match.group(1)] = (pc & ~0xFFF) + int(match.group(2), 0)
        elif mnemonic == "mrs":
            match = _AARCH64_TLS_RE.match(operands)
            if match:
                tls.add(match.group(1))
        elif mnemonic in ("ldr", "ldur"):
            match = _AARCH64_LDR_RE.match(operands)
            if not match:
                continue
            base = match.group(2)
            offset = int(match.group(3), 0) if match.group(3) else 0
            if base in tls and offset == _AARCH64_TLS_CANARY_OFFSET:
                return True
            if base in pages:
                slot = pages[base] + offset
                if _GUARD_SLOT_RE.match(call_names.get(slot, "")):
                    return True
    return False


def coverage_for_function(
    *,
    name: str,
    record: Mapping[str, Any],
    analysis: Any,
    arch: str,
    format: str,
    debug_variables: list[Any],
    call_names: Mapping[int, str],
    start: int | None = None,
    guard_checked: Callable[[], bool] | None = None,
) -> dict[str, Any] | None:
    """One function's contributions to the six ratios.

    Returns None when the function has no disassembly to read. Every
    field a ratio needs but this function's evidence cannot give stays
    None, and the binary-level sum reports those as not recovered
    rather than as clean. ``guard_checked`` answers from the function's
    instructions whether it verifies the stack guard; it is asked only
    when no name shows it.
    """
    assembly = str(record.get("assembly") or "")
    if not assembly:
        return None
    lines = _instruction_lines(assembly)
    texts = [f"{m} {o}".strip() for m, o in lines]
    frame = getattr(analysis, "frame", None) if analysis is not None else None
    escaped = _escaped_offsets(analysis) if analysis is not None else set()

    texts_joined = "\n".join(texts)
    all_callees = _named_callees(record, call_names)
    has_guard = any(pattern.search(texts_joined) for pattern in _CANARY_GUARD_RES) or (
        arch == "aarch64" and _aarch64_loads_guard(lines, start, call_names)
    )
    has_fail = bool(_CANARY_FAIL_RE.search(texts_joined)) or any(
        _CANARY_FAIL_RE.search(callee) for callee in all_callees
    )
    # The failure call is the protection's own evidence: a function that
    # makes it is protected even where the guard load is in a spelling
    # nothing recognised. A guard load with no failure call is not.
    canary_protected: bool | None = None
    if not has_fail and guard_checked is not None:
        has_fail = guard_checked()
    if has_guard or has_fail:
        canary_protected = has_fail
    if frame is None:
        canary_risky: bool | None = None
    else:
        arrays = _frame_arrays(frame, debug_variables)
        frame_escapes = any(offset is not None for offset in escaped)
        canary_risky = bool(arrays) or frame_escapes

    callees = {n for n in all_callees if not _is_interceptor(n)}
    fortified_calls = sum(1 for n in callees if n.endswith(_FORTIFIED_SUFFIX))
    fortifiable_calls = sum(
        1 for n in callees if n in _FORTIFIABLE_FUNCTIONS or n.endswith(_FORTIFIED_SUFFIX)
    )

    first = lines[0][0] if lines else ""
    hint_pads = first == "hint" and lines[0][1].lstrip("#") in _AARCH64_LANDING_PAD_HINTS
    has_landing_pad = first in _LANDING_PAD_MNEMONICS or (
        arch == "aarch64" and (first in _AARCH64_LANDING_PAD_MNEMONICS or hint_pads)
    )

    has_call = bool(record.get("direct_calls")) or bool(
        record.get("has_indirect_call")
    ) or any(
        _AARCH64_CALL_RE.match(m) or m in ("call", "calll", "callq", "jal", "bl", "bal")
        for m, _o in lines
    )
    has_pac_pair = arch == "aarch64" and any(
        _AARCH64_PAC_SIGN_RE.match(t) for t in texts
    ) and any(_AARCH64_PAC_AUTH_RE.match(t) for t in texts)
    has_scs = arch == "aarch64" and bool(_X18_SCS_RE.search(assembly))
    has_rop_protect = arch == "ppc64le" and bool(_HASHST_RE.search(assembly))

    indirect_calls = len(_PE_INDIRECT_CALL_RE.findall(assembly)) if format == "pe" else 0
    guarded_calls = (
        sum(1 for t in texts if _GUARD_DISPATCH_RE.search(t)) if format == "pe" else 0
    )

    large_adjust, probe = _stack_probe_facts(assembly, arch)
    frame_bottom = getattr(frame, "frame_bottom", None) if frame is not None else None
    large_frame = frame_bottom is not None and frame_bottom <= -STACK_PROBE_PAGE
    if not large_frame and large_adjust:
        # The disassembly saw a page-sized adjustment; without the
        # recovered frame the probe-interval test falls back to the
        # adjustment itself.
        large_frame = True
    probes = getattr(frame, "probes", None) or {}
    if format in ("pe", "coff") and frame is not None and not large_frame:
        large_frame = any(_may_exceed_page(site) for site in frame.alloca_sites)

    return {
        "name": name,
        "address": start,
        "crt_glue": is_crt_glue(name, format),
        "canary_protected": canary_protected,
        "canary_risky": canary_risky,
        "fortified_calls": fortified_calls,
        "fortifiable_calls": fortifiable_calls,
        "landing_pad": has_landing_pad,
        "non_leaf": bool(has_call),
        "return_protected": bool(has_pac_pair or has_scs or has_rop_protect),
        "guarded_indirect_calls": guarded_calls,
        "indirect_calls": indirect_calls,
        "stack_clash_risky": bool(large_frame),
        "stack_clash_probed": bool(large_frame and (probe or probes)),
    }


LANDING_PAD_ARCHS = frozenset({"x86_64", "i386", "aarch64", "riscv64", "riscv32"})
_RETURN_PROTECTION_ARCHS = frozenset({"aarch64", "ppc64le", "ppc64", "ppc"})


def _not_applicable(reason: str) -> dict[str, Any]:
    """A ratio the binary's architecture or format cannot have."""
    return {
        "state": "not_applicable",
        "protected": None,
        "out_of": None,
        "unprotected": [],
        "unprotected_count": None,
        "not_recovered": None,
        "not_determined": reason,
    }


def summarize_coverage(
    functions: list[dict[str, Any]],
    *,
    indirect_targets: Collection[int],
    address_taken: Mapping[str, int] | None = None,
    arch: str = "",
    format: str = "",
    array_facts_recovered: bool = True,
) -> dict[str, Any]:
    """The six per-binary ratios from the per-function facts.

    ``indirect_targets`` are the starts of the exported and the
    address-taken functions. A function that is neither is outside the
    landing-pad denominator, because compilers leave the landing pad out
    of a function that is only called directly. ``address_taken`` holds
    the number of address-taken functions and where their addresses were
    found (``AddressTaken.counts``).
    C runtime glue functions are left out of every count. A ratio the
    architecture or format cannot have is ``not_applicable`` with
    ``None`` counts, and one with nothing to count is ``no_candidates``.
    ``array_facts_recovered`` is False when no debug information named
    the frame arrays: the canary ratio is then a lower bound on its
    denominator, since only escaped frames could be counted.
    """
    ratios: dict[str, Any] = {}
    glue = [f for f in functions if f.get("crt_glue")]
    functions = [f for f in functions if not f.get("crt_glue")]

    canary_risky = [f for f in functions if f["canary_risky"]]
    canary_protected = [f for f in canary_risky if f["canary_protected"]]
    ratios["canary"] = _ratio(canary_protected, canary_risky)
    if not array_facts_recovered:
        ratios["canary"]["lower_bound"] = True
        ratios["canary"]["lower_bound_reason"] = (
            "no debug information named the frame arrays, so the denominator "
            "holds only the functions whose frame address escapes"
        )

    fortifiable = [f for f in functions if f["fortifiable_calls"]]
    fortified = [f for f in fortifiable if f["fortified_calls"]]
    ratios["fortify"] = _ratio(fortified, fortifiable)

    if format == "coff":
        # Which functions other code can reach indirectly is decided by the
        # export table and the relocations of the image the object ends up in.
        ratios["landing_pads"] = _not_applicable(
            "an unlinked object exports no functions; the linked image does"
        )
    elif arch in LANDING_PAD_ARCHS:
        pad_denominator = [f for f in functions if f["address"] in indirect_targets]
        pad_protected = [f for f in pad_denominator if f["landing_pad"]]
        ratios["landing_pads"] = _ratio(pad_protected, pad_denominator)
        ratios["landing_pads"]["denominator_note"] = (
            "exported and address-taken functions"
            if address_taken and address_taken["functions"]
            else "exported functions"
        )
        if address_taken is not None:
            ratios["landing_pads"]["address_taken"] = dict(address_taken)
    else:
        ratios["landing_pads"] = _not_applicable(
            f"{arch or 'this architecture'} has no landing-pad instruction"
        )

    if arch in _RETURN_PROTECTION_ARCHS:
        non_leaf = [f for f in functions if f["non_leaf"]]
        ret_protected = [f for f in non_leaf if f["return_protected"]]
        ratios["return_protection"] = _ratio(ret_protected, non_leaf)
    else:
        ratios["return_protection"] = _not_applicable(
            f"no per-function return protection (PAC, shadow call stack, hashst) "
            f"exists for {arch or 'this architecture'}"
        )

    if format == "pe":
        indirect_total = sum(f["indirect_calls"] for f in functions)
        guarded_total = sum(f["guarded_indirect_calls"] for f in functions)
        ratios["cfg"] = {
            "state": "measured" if indirect_total else "no_candidates",
            "protected": guarded_total,
            "out_of": indirect_total,
            "unprotected": [],
            "unprotected_count": max(indirect_total - guarded_total, 0),
            "not_recovered": 0,
        }
    else:
        ratios["cfg"] = _not_applicable("Control Flow Guard exists only in PE images")

    clash_risky = [f for f in functions if f["stack_clash_risky"]]
    clash_protected = [f for f in clash_risky if f["stack_clash_probed"]]
    ratios["stack_clash"] = _ratio(clash_protected, clash_risky)
    return {"ratios": ratios, "crt_glue_excluded": len(glue)}


def _ratio(protected: list[dict[str, Any]], denominator: list[dict[str, Any]]) -> dict[str, Any]:
    """One ratio: the counts and the unprotected risky functions."""
    # Two static functions of different source files can share a name, so the
    # facts are told apart by identity.
    covered = {id(f) for f in protected}
    unprotected = [str(f["name"]) for f in denominator if f["name"] and id(f) not in covered]
    return {
        "state": "measured" if denominator else "no_candidates",
        "protected": len(protected),
        "out_of": len(denominator),
        "unprotected": sorted(unprotected)[:_UNPROTECTED_LIMIT],
        "unprotected_count": len(unprotected),
        "not_recovered": sum(1 for f in denominator if not f["name"]),
    }
