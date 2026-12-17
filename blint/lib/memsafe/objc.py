"""Objective-C selector facts the engine reads at objc_msgSend calls.

The selector of a message send comes from the binary's own
``__objc_selrefs`` section: each slot holds the address of the selector's
C string in ``__objc_methname``. The engine maps a load of a selector-ref
slot to a pointer at that string and the summary provider maps the
string's address back to its selector name, so a send through
``objc_msgSend`` with the selector loaded from the table resolves to the
same name a selector stub carries. A selector the table does not hold
names nothing, and the call keeps the conservative effect.
"""

from __future__ import annotations

import contextlib

from blint.lib.macho_objc import (
    _MachoReader,
    _parse_pointer_array_section,
    _section_map,
)

_REFS_CACHE: dict[int, tuple[object, dict[int, int], dict[int, str]]] = {}
_CACHE_LIMIT = 16


def selector_tables(parsed_obj) -> tuple[dict[int, int], dict[int, str]]:
    """Return ``(slot_to_string_va, string_va_to_selector)`` for one Mach-O.

    Both maps are empty for a binary that is not a 64-bit Mach-O with an
    ``__objc_selrefs`` section. Values are read through the chained-fixup
    and rebase reader the Objective-C metadata parser uses, so a pointer
    the linker stored in a fixup form resolves the same way.
    """
    key = id(parsed_obj)
    cached = _REFS_CACHE.get(key)
    if cached is not None and cached[0] is parsed_obj:
        return cached[1], cached[2]
    slot_to_string: dict[int, int] = {}
    string_to_selector: dict[int, str] = {}
    with contextlib.suppress(Exception):
        import lief

        if isinstance(parsed_obj, lief.MachO.Binary):
            sections = _section_map(parsed_obj)
            reader = _MachoReader(parsed_obj)
            if getattr(reader, "is_64", False):
                for slot in _parse_pointer_array_section(sections, "__objc_selrefs", 8):
                    string_va = reader.ptr(slot)
                    if not string_va:
                        continue
                    selector = reader.cstring(string_va)
                    if not selector:
                        continue
                    slot_to_string.setdefault(int(slot), int(string_va))
                    string_to_selector.setdefault(int(string_va), selector)
    if len(_REFS_CACHE) >= _CACHE_LIMIT:
        _REFS_CACHE.clear()
    _REFS_CACHE[key] = (parsed_obj, slot_to_string, string_to_selector)
    return slot_to_string, string_to_selector
