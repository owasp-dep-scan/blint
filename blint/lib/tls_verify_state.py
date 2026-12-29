"""The state of BoringSSL's certificate check inside a statically linked library.

BoringSSL reaches its X.509 code through a method table, an array of function
pointers in relocated read-only data. One member verifies the peer's chain for
a session. It asks for the verification parameters named "ssl_client" or
"ssl_server", depending on the side it plays, so it is the member whose body
takes the address of both strings. That holds with every symbol removed, and
it still holds when only the entry of the function was edited, because the
rest of the body stays in the file.

The function is never identified by its position in the table. When no member
refers to both strings (the body was overwritten, the library keeps the code
behind another structure, or it is another TLS library) the answer is
``not_found``, which says nothing about whether certificates are checked.
"""

from __future__ import annotations

import bisect
import re
import struct

from blint.lib.stubbed_functions import ARM32, ARM64, X86_64, CodeView

PURPOSE_STRINGS = (b"ssl_client\x00", b"ssl_server\x00")
# Consecutive function pointers that make a table. A callback or a C++ vtable
# of one or two members is not one.
MIN_TABLE_MEMBERS = 4
# How far back, in instructions, the first half of an address is looked for.
ADDRESS_PAIR_WINDOW = 32
MAX_LISTED = 8


def _string_addresses(view: CodeView, text: bytes) -> set[int]:
    """Every loaded address at which the NUL-terminated ``text`` starts.

    A longer string that ends the same way counts too: linkers merge tails.
    """
    found = set()
    for base, data, _ in view.segments:
        position = data.find(text)
        while position >= 0:
            found.add(base + position)
            position = data.find(text, position + 1)
    return found


def _arm64_references(base: int, data: bytes, wanted: set[int]) -> list[tuple[int, int]]:
    """``(site, address)`` for ADRP + ADD pairs and ADR (Arm ARM C6.2)."""
    found = []
    for address in wanted:
        # add xD, xN, #lo12: bits 10 to 31 are fixed, so the upper two bytes
        # are known and the search can run over the raw bytes.
        opcode = 0x91000000 | (address & 0xFFF) << 10
        for match in re.finditer(re.escape(struct.pack("<I", opcode)[2:]), data):
            offset = match.start() - 2
            if offset < 0 or offset & 3:
                continue
            if struct.unpack_from("<I", data, offset)[0] & 0xFFFFFC00 != opcode:
                continue
            source = (struct.unpack_from("<I", data, offset)[0] >> 5) & 31
            for back in range(offset - 4, max(-1, offset - 4 * ADDRESS_PAIR_WINDOW), -4):
                word = struct.unpack_from("<I", data, back)[0]
                if word & 0x9F00001F == 0x90000000 | source:
                    pages = (word >> 5 & 0x7FFFF) << 2 | word >> 29 & 3
                    pages -= (pages & 0x100000) << 1
                    if ((base + back) & ~0xFFF) + (pages << 12) == address & ~0xFFF:
                        found.append((base + offset, address))
                    break
    # adr xD, label: what a linker leaves of a pair whose target is near. It
    # reaches 1 MiB, so only that much code around the strings is searched.
    first = max(0, min(wanted) - base - 0x100000)
    last = max(0, max(wanted) - base + 0x100000)
    for match in re.compile(rb"[\x10\x30\x50\x70]").finditer(data, first, last):
        offset = match.start() - 3
        if offset < 0 or offset & 3:
            continue
        word = struct.unpack_from("<I", data, offset)[0]
        delta = (word >> 5 & 0x7FFFF) << 2 | word >> 29 & 3
        target = base + offset + delta - ((delta & 0x100000) << 1)
        if target in wanted:
            found.append((base + offset, target))
    return found


def _x86_64_references(base: int, data: bytes, wanted: set[int]) -> list[tuple[int, int]]:
    """``(site, address)`` for ``lea reg, [rip + disp32]``."""
    found = []
    for match in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", data):
        end = match.end() + 4
        if end <= len(data):
            target = base + end + struct.unpack_from("<i", data, match.end())[0]
            if target in wanted:
                found.append((base + match.start(), target))
    return found


def _thumb_loaded_value(data: bytes, offset: int, register: int) -> int | None:
    """The constant the nearest instruction before ``offset`` puts in ``register``.

    Reads the literal-pool loads (LDR T1 and T2) and the MOVW + MOVT pair (Arm
    ARM DDI 0406, A8.8). The walk goes back in halfwords, so an encoding split
    across two of them is matched as a pair.
    """
    top = None
    for back in range(offset - 2, max(-1, offset - 2 * ADDRESS_PAIR_WINDOW), -2):
        first, second = struct.unpack_from("<2H", data, back)
        if register < 8 and first == 0x4800 | register << 8 | first & 0xFF:
            literal = ((back + 4) & ~3) + 4 * (first & 0xFF)
        elif first in (0xF8DF, 0xF85F) and second >> 12 == register:
            distance = second & 0xFFF
            literal = ((back + 4) & ~3) + (distance if first == 0xF8DF else -distance)
        elif first & 0xFB70 == 0xF240 and second & 0x8F00 == register << 8:
            value = (
                (first & 0xF) << 12 | (first >> 10 & 1) << 11 | (second >> 12) << 8 | second & 0xFF
            )
            if first & 0x80:
                top = value
                continue
            return None if top is None else top << 16 | value
        else:
            continue
        if top is None and 0 <= literal <= len(data) - 4:
            return struct.unpack_from("<I", data, literal)[0]
        return None
    return None


def _arm32_references(base: int, data: bytes, wanted: set[int]) -> list[tuple[int, int]]:
    """``(site, address)`` for a loaded offset followed by an add of the pc.

    Both segment bases are word-aligned, which the literal arithmetic uses.
    """
    found = []
    for match in re.finditer(rb"[\x78-\x7f\xf8-\xff]\x44", data):  # Thumb: add rD, pc
        offset = match.start()
        if offset & 1:
            continue
        register = data[offset] & 7 | (data[offset] & 0x80) >> 4
        value = _thumb_loaded_value(data, offset, register)
        if value is not None and (target := (base + offset + 4 + value) & 0xFFFFFFFF) in wanted:
            found.append((base + offset, target))
    for match in re.finditer(rb"(?=[\x00-\x0f].\x8f\xe0)", data, re.DOTALL):  # ARM: add rD, pc, rM
        offset = match.start()
        if offset & 3:
            continue
        register = data[offset]
        for back in range(offset - 4, max(-1, offset - 4 * ADDRESS_PAIR_WINDOW), -4):
            word = struct.unpack_from("<I", data, back)[0]
            if word & 0xFF7FF000 == 0xE51F0000 | register << 12:  # ldr rM, [pc, #imm]
                distance = word & 0xFFF
                literal = back + 8 + (distance if word & 0x00800000 else -distance)
                if 0 <= literal <= len(data) - 4:
                    value = struct.unpack_from("<I", data, literal)[0]
                    target = (base + offset + 8 + value) & 0xFFFFFFFF
                    if target in wanted:
                        found.append((base + offset, target))
                break
    return found


_REFERENCE_SCANS = {
    ARM64: _arm64_references,
    X86_64: _x86_64_references,
    ARM32: _arm32_references,
}


def _referencing_functions(view: CodeView, wanted: list[set[int]]) -> list[int]:
    """Starts of the functions that take an address from every set of ``wanted``."""
    everything = set().union(*wanted)
    seen: dict[int, set[int]] = {}
    for base, data in view.code:
        for site, address in _REFERENCE_SCANS[view.arch](base, data, everything):
            index = bisect.bisect_right(view.starts, site) - 1
            if index < 0:
                continue
            start = view.starts[index]
            extent = view.extent(start)
            if extent is None or site >= start + extent[0]:
                continue
            seen.setdefault(start, set()).update(
                which for which, addresses in enumerate(wanted) if address in addresses
            )
    return sorted(start for start, which in seen.items() if len(which) == len(wanted))


def _table_members(view: CodeView) -> dict[int, tuple[int, int]]:
    """``{function: (slot, run length)}`` for every run of function pointers."""
    word = view.word_size
    mask = ~1 if view.arch == ARM32 else -1
    known = set(view.starts)
    slots = {
        slot: target & mask for slot, target in view.pointers.items() if target & mask in known
    }
    members: dict[int, tuple[int, int]] = {}
    for first in sorted(slots):
        if first - word in slots:
            continue
        run = [first]
        while run[-1] + word in slots:
            run.append(run[-1] + word)
        if len(run) >= MIN_TABLE_MEMBERS:
            for slot in run:
                members.setdefault(slots[slot], (slot, len(run)))
    return members


def tls_certificate_check(view: CodeView, stubs: list[dict], stub_block: dict) -> dict | None:
    """The ``tls_certificate_check`` block, or None when the strings are absent."""
    strings = [_string_addresses(view, text) for text in PURPOSE_STRINGS]
    if not all(strings):
        return None
    if not stub_block.get("assessed"):
        return {"state": "not_assessed", "reason": stub_block.get("reason")}
    members = _table_members(view)
    if not members and view.pointer_notes:
        return {"state": "not_assessed", "reason": view.pointer_notes[0]}
    referencing = _referencing_functions(view, strings)
    found = [start for start in referencing if start in members]
    stubbed = {item["start"]: item for item in stubs}
    if not found:
        block: dict = {
            "state": "not_found",
            "reason": "referencing_function_not_in_a_method_table"
            if referencing
            else "no_function_references_both_strings",
        }
        # A patch that overwrote the whole body also removed the evidence that
        # names the function. The stubbed members are listed as they are.
        if suspects := sorted(start for start in stubbed if start in members):
            block["stubbed_method_table_members"] = [hex(item) for item in suspects[:MAX_LISTED]]
            block["stubbed_method_table_member_count"] = len(suspects)
        return block
    functions = []
    for start in found:
        slot, run = members[start]
        entry: dict = {
            "address": hex(start),
            "state": "present",
            "table_slot": hex(slot),
            "table_run_length": run,
        }
        if start in stubbed:
            entry["state"] = "stubbed"
            entry["returned_constant"] = stubbed[start]["value"]
        elif view.entry_returns(start):
            # The entry returns at once but the detector did not accept it.
            entry["state"] = "not_assessed"
        functions.append(entry)
    states = {entry["state"] for entry in functions}
    state = next(item for item in ("stubbed", "not_assessed", "present") if item in states)
    block = {
        "state": state,
        "evidence": 'method table member that references "ssl_client" and "ssl_server"',
        "functions": functions[:MAX_LISTED],
        "function_count": len(functions),
    }
    if state == "not_assessed":
        block["reason"] = "entry_returns_but_stub_not_confirmed"
    return block
