"""How many bytes a 32-bit Windows import pops when it returns.

A ``__stdcall`` callee removes its own arguments from the stack, and an
undecorated import name does not say how many bytes that is.
``blint/data/win_api_stack.json`` records it per module and entry point,
derived from Microsoft's SDK and WDK metadata by
``tests/scripts/generate_win_api_stack.py``. It states x86 facts only, so
callers consult it for 32-bit PE images and nothing else, and only for calls
the binary's import tables resolve to an import.

The table is read on first use.
"""

from __future__ import annotations

import importlib.resources
import json
from dataclasses import dataclass
from functools import lru_cache

from blint.lib.pe_imports import apiset_host, apiset_hosts, is_apiset, ordinal_name
from blint.logger import LOG

DATA_FILE = "win_api_stack.json"

# C runtime modules export cdecl functions whose names other modules also
# use with other conventions, so a name is never borrowed for them.
_C_RUNTIME_PREFIXES = ("msvcr", "msvcp", "ucrtbase", "api-ms-win-crt-", "vcruntime")
_MODULE_SUFFIXES = (".dll", ".drv", ".sys", ".exe", ".ocx", ".cpl", ".ax")


@dataclass(frozen=True)
class ApiStack:
    """One import's x86 stack facts.

    ``pop_bytes`` is what the callee removes at return: zero for ``cdecl``.
    ``argument_bytes`` and ``argument_count`` describe the declared
    parameters and are None for a variadic function. For a function that
    returns a structure through a hidden pointer, ``pop_bytes`` and
    ``argument_bytes`` include that pointer's four bytes and
    ``argument_count`` does not count it.
    """

    pop_bytes: int
    argument_bytes: int | None
    argument_count: int | None
    convention: str = "stdcall"


@lru_cache(maxsize=1)
def _modules() -> dict[str, dict[str, list]]:
    try:
        source = importlib.resources.files("blint.data").joinpath(DATA_FILE)
        document = json.loads(source.read_text(encoding="utf-8"))
        return document["modules"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        LOG.debug(f"Unable to load {DATA_FILE}: {exc}")
        return {}


@lru_cache(maxsize=1)
def _by_name() -> dict[str, list | None]:
    """Name to entry where every module listing it agrees on what is popped."""
    agreed: dict[str, list | None] = {}
    for entries in _modules().values():
        for name, entry in entries.items():
            if name not in agreed:
                agreed[name] = entry
            elif (held := agreed[name]) is not None and _record(held) != _record(entry):
                agreed[name] = None
    return agreed


def _record(entry: list) -> ApiStack:
    if len(entry) == 3:
        return ApiStack(0, entry[0], entry[1], "cdecl")
    return ApiStack(entry[0], entry[0], entry[1])


def _module_key(library: str) -> str:
    return library.strip().lower().removesuffix(".dll")


def lookup(name: str | None, library: str | None = "") -> ApiStack | None:
    """The stack facts of import ``name`` from ``library``, or None.

    A module the table lists answers only for the names it lists. An API set
    contract also answers through its host module. When no module is stated,
    or it is an API set or a host of one that the table does not list, the
    name alone answers if every module listing it pops the same bytes. Any
    other module is not guessed about. An ``#N`` ordinal takes the name the
    ordinal table gives it.
    """
    if not name:
        return None
    library = (library or "").strip()
    if name.startswith("#") and name[1:].isdigit():
        name = ordinal_name(library, int(name[1:])) or name
    modules = _modules()
    key = _module_key(library)
    if key in modules:
        entry = modules[key].get(name)
        return _record(entry) if entry is not None else None
    lowered = library.lower()
    host = apiset_host(lowered) if library else None
    if host and (entry := modules.get(_module_key(host), {}).get(name)) is not None:
        return _record(entry)
    if library:
        if lowered.startswith(_C_RUNTIME_PREFIXES):
            return None
        if not (is_apiset(lowered) or f"{key}.dll" in apiset_hosts()):
            return None
    entry = _by_name().get(name)
    return _record(entry) if entry is not None else None


def lookup_qualified(callee: str | None) -> ApiStack | None:
    """:func:`lookup` for the ``module.dll::name`` spelling of a call target.

    Only that spelling names an import: a local function, a C++ scoped name
    included, is never looked up.
    """
    if not callee or "::" not in callee:
        return None
    library, name = callee.split("::", 1)
    if not library.lower().endswith(_MODULE_SUFFIXES):
        return None
    return lookup(name, library)
