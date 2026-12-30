"""Node addon facts and the device-inspection surface of a binary.

Two questions a symbol listing alone does not answer:

- What can the JavaScript side of an application ask a native addon to do?
  An addon exports one registration entry point, so its export table names
  none of the functions it offers. napi-rs keeps each name in a registration
  error message, which :func:`node_addon_facts` reads back.
- Does a binary look at the machine it runs on from many sides? Listing
  processes, reading display identifiers and counting input events are each
  routine. :func:`evaluate_device_inspection_rule` groups the imports by what
  they observe and reports a binary only when the groups add up.
"""

# SPDX-FileCopyrightText: AppThreat <cloud@appthreat.com>
# SPDX-License-Identifier: Apache-2.0

import mmap
import re
from typing import Any

# The entry points Node.js looks up in an addon (node_api.h, node.h).
NODE_API_ENTRY_PREFIXES: tuple[str, ...] = (
    "napi_register_module_v",
    "node_api_module_get_api_version_v",
)
NODE_LEGACY_ENTRY_PREFIX = "node_register_module_v"

# napi-rs formats this message for every #[napi] function it registers.
_NAPI_RS_FUNCTION_RE = re.compile(rb"Failed to register function `([A-Za-z_][A-Za-z0-9_]{0,127})`")
MAX_ADDON_FUNCTIONS = 2000

# What an API observes, keyed by its normalized import name (no library, no
# leading underscore, lower case, no A/W suffix on Windows names). APIs a
# language runtime imports on its own are left out: Rust's standard library
# pulls in sysctl, sysctlbyname and the _dyld_* image walk for its thread
# count and backtraces, and the MSVC startup code IsDebuggerPresent.
_OBSERVATIONS: dict[str, frozenset[str]] = {
    "running_processes": frozenset(
        {
            "proc_listallpids",
            "proc_listpids",
            "createtoolhelp32snapshot",
            "enumprocesses",
            "k32enumprocesses",
            "wtsenumerateprocesses",
            "wtsenumerateprocessesex",
        }
    ),
    "process_modules": frozenset(
        {
            "enumprocessmodules",
            "enumprocessmodulesex",
            "k32enumprocessmodules",
            "k32enumprocessmodulesex",
            "module32first",
        }
    ),
    "open_descriptors": frozenset({"proc_pidfdinfo"}),
    "open_windows": frozenset({"cgwindowlistcopywindowinfo", "enumwindows"}),
    "input_activity": frozenset(
        {
            "cgeventsourcecounterforeventtype",
            "cgeventsourcesecondssincelasteventtype",
            "getlastinputinfo",
            "xscreensaverqueryinfo",
        }
    ),
    "display_identity": frozenset(
        {
            "cgdisplayvendornumber",
            "cgdisplaymodelnumber",
            "cgdisplayserialnumber",
            "displayconfiggetdeviceinfo",
            "enumdisplaydevices",
        }
    ),
    "hardware_registry": frozenset(
        {
            "ioregistryentrycreatecfproperty",
            "ioregistryentrycreatecfproperties",
            "ioregistryentrysearchcfproperty",
            "getsystemfirmwaretable",
            "enumsystemfirmwaretables",
        }
    ),
    "network_interfaces": frozenset(
        {
            "getifaddrs",
            "getadaptersaddresses",
            "getadaptersinfo",
            "getiftable2",
            "getiftable2ex",
        }
    ),
    "connection_table": frozenset(
        {"getextendedtcptable", "getextendedudptable", "gettcptable", "gettcptable2"}
    ),
    "login_session": frozenset(
        {"cgsessioncopycurrentdictionary", "wtsquerysessioninformation", "wtsenumeratesessions"}
    ),
    "system_information": frozenset({"ntquerysysteminformation", "zwquerysysteminformation"}),
    "power_state": frozenset({"getpwrcapabilities", "iopscopypowersourcesinfo"}),
    "security_products": frozenset({"wscgetsecurityproviderhealth"}),
    "trusted_platform_module": frozenset({"tbsi_getdeviceinfo", "tbsi_context_create"}),
    "device_attestation": frozenset({"objc_class_$_dcappattestservice", "objc_class_$_dcdevice"}),
}
_OBSERVATION_BY_API = {api: kind for kind, apis in _OBSERVATIONS.items() for api in apis}

# Distinct observations a binary needs before it is reported.
MIN_OBSERVATIONS = 6

_RUNTIME_LOOKUP_APIS = frozenset({"dlsym", "getprocaddress"})


def _import_names(metadata: dict) -> dict[str, str]:
    """Normalized import name to the bare name the binary carries."""
    names: dict[str, str] = {}
    rows = [*(metadata.get("imports") or [])]
    for key in ("dynamic_symbols", "symtab_symbols"):
        rows += [row for row in metadata.get(key) or [] if row.get("is_imported")]
    for row in rows:
        bare = str(row.get("name") or "").rsplit("::", 1)[-1].split("@", 1)[0]
        lowered = bare.lstrip("_").lower()
        if not lowered:
            continue
        names.setdefault(lowered, bare)
        # The ANSI and wide forms observe the same thing.
        if bare[-1] in "AW" and len(bare) > 1 and bare[-2].islower():
            names.setdefault(lowered[:-1], bare)
    return names


def _is_node_addon(metadata: dict) -> str | None:
    """The addon ABI a binary registers through, or None when it is no addon."""
    exported = [str(row.get("name") or "") for row in metadata.get("exports") or []]
    for key in ("dynamic_symbols", "symtab_symbols"):
        exported += [
            str(row.get("name") or "") for row in metadata.get(key) or [] if row.get("is_exported")
        ]
    bare = [name.rsplit("::", 1)[-1].lstrip("_") for name in exported]
    if any(name.startswith(NODE_API_ENTRY_PREFIXES) for name in bare):
        return "node-api"
    if any(name.startswith(NODE_LEGACY_ENTRY_PREFIX) for name in bare):
        return "v8"
    return None


def node_addon_facts(metadata: dict, exe_file: str) -> dict[str, Any] | None:
    """Build the ``node_addon`` block, or None when the file is no Node addon.

    ``functions`` lists the native functions a napi-rs addon registers, by
    their Rust names. Other binding layers leave no registration text; the
    block then has no ``functions`` key, which says the names are unknown,
    not that there are none.
    """
    abi = _is_node_addon(metadata)
    if not abi:
        return None
    block: dict[str, Any] = {"abi": abi}
    names: set[str] = set()
    try:
        with (
            open(exe_file, "rb") as handle,
            mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data,
        ):
            for match in _NAPI_RS_FUNCTION_RE.finditer(data):
                names.add(match.group(1).decode("ascii"))
    except (OSError, ValueError):
        # Unreadable or empty since it was parsed: the ABI still stands.
        return block
    if names:
        block["binding"] = "napi-rs"
        block["function_count"] = len(names)
        block["functions"] = sorted(names)[:MAX_ADDON_FUNCTIONS]
        if len(names) > MAX_ADDON_FUNCTIONS:
            block["functions_truncated"] = True
    return block


def _evaluate_device_inspection_surface(metadata: dict) -> list[dict]:
    """A binary whose imports observe the machine in many unrelated ways."""
    imports = _import_names(metadata)
    observations: dict[str, list[str]] = {}
    for name, bare in imports.items():
        if kind := _OBSERVATION_BY_API.get(name):
            observations.setdefault(kind, []).append(bare)
    if len(observations) < MIN_OBSERVATIONS:
        return []
    evidence: dict[str, Any] = {
        "observations": {kind: sorted(apis) for kind, apis in sorted(observations.items())},
        "observation_count": len(observations),
        "basis": "imports",
        # APIs looked up by name at run time are in no import table, so the
        # listing above is a lower bound for a binary that does this.
        "resolves_apis_at_runtime": bool(_RUNTIME_LOOKUP_APIS & set(imports)),
    }
    if addon := metadata.get("node_addon"):
        evidence["callable_from"] = "javascript"
        evidence["node_addon_abi"] = addon.get("abi")
    return [evidence]


DEVICE_INSPECTION_RULE_EVALUATORS: dict[str, Any] = {
    "DEVICE_INSPECTION_SURFACE": _evaluate_device_inspection_surface,
}


def evaluate_device_inspection_rule(rule_id: str, metadata: dict) -> list[dict]:
    """Evaluate one rule from this module, returning its evidence list."""
    evaluator = DEVICE_INSPECTION_RULE_EVALUATORS.get(rule_id)
    return evaluator(metadata) if evaluator else []
