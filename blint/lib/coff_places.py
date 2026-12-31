# SPDX-License-Identifier: Apache-2.0
"""Says where things are in a COFF object, in place of the layout's addresses.

Nothing in an object has an address. The disassembler reads the layout that
``coff_image`` makes up, so what it finds is at an address of that layout. This
module turns those addresses into the section and offset they stand for:

- In evidence, the address field is None beside a ``section_location``, which
  has the section, its number, the offset and the ``synthetic_address``. The
  memory-safety output uses the same shape.
- In a function record, a graph or a call target, the address stays, because
  the records refer to each other by it. ``synthetic_addresses`` marks the
  record, and a ``section_location`` stands beside the address.

Only fields that blint filled with an address are rewritten. A number of the
program that has the value of a layout address stays as it is.
"""

from typing import Any

from blint.lib.absint import PointerSources
from blint.lib.coff_image import CoffImage
from blint.lib.memsafe.model import SectionPlace

# The address fields of an evidence record and the names of their places.
_EVIDENCE_ADDRESSES = {
    "address": "section_location",
    "at": "at_section_location",
    "source": "source_section_location",
    "header": "header_section_location",
    "table_address": "table_section_location",
    "dispatch_addresses": "dispatch_section_locations",
}

# How ``describe_address`` names an address between the parts of the layout.
_NOWHERE = "outside every section"


def _location(image: CoffImage, address: int) -> tuple[str, dict[str, Any]]:
    """The name and the value of the field that says where an address is.

    Nothing states which section or symbol the address was made from, so this
    is what the layout has there.
    """
    if place := image.section_place(address):
        return "section_location", place.to_dict(address)
    symbol = image.describe_address(address) if image.in_layout(address) else None
    if symbol == _NOWHERE:
        symbol = None
    location: dict[str, Any] = {"symbol": symbol, "synthetic_address": hex(address)}
    if symbol is None:
        location["note"] = "no section or symbol of the object is at this place of the layout"
    return "symbol_location", location


class LayoutPointers:
    """What the call-site argument recovery asks about the numbers of an object."""

    def __init__(self, image: CoffImage):
        self._image = image

    def sources(self, record: dict) -> PointerSources:
        """What the numbers in a listing are, as the relocations say it.

        An instruction that computes an address without a relocation refers
        to its own section, where a linker does not change the distance.
        """
        index = record.get("section_index")
        computed = "" if index is None else f"ptr:[{index}]"
        return PointerSources(self._image.pointer_sources(record), computed)

    def locate(self, kind: str, address: int) -> tuple[dict[str, Any], bool]:
        """The fields of a call-site argument that points into the object.

        The place counts from the section or symbol of the relocation. The
        end of one section can have the address at which the next one starts,
        so the address alone does not say which is meant.
        """
        place, readable = self._image.locate_pointer(kind, address)
        if isinstance(place, str):
            location = {"symbol": place, "synthetic_address": hex(address)}
            return {"value": None, "symbol_location": location}, False
        return {"value": None, "section_location": place.to_dict(address)}, readable


def _place_fields(image: CoffImage, value: Any) -> Any:
    """Evidence with a place for every address field, however deep."""
    if isinstance(value, list):
        return [_place_fields(image, item) for item in value]
    if not isinstance(value, dict):
        return value
    placed: dict[str, Any] = {}
    for key, item in value.items():
        name = _EVIDENCE_ADDRESSES.get(key)
        addresses = item if isinstance(item, list) else [item]
        if name is None or not all(
            isinstance(entry, str) and entry.startswith("0x") for entry in addresses
        ):
            placed[key] = _place_fields(image, item)
            continue
        places = [_location(image, int(entry, 16))[1] for entry in addresses]
        placed[key] = None
        placed[name] = places if isinstance(item, list) else places[0]
    return placed


def _add_place(image: CoffImage, entry: dict, address: str | None) -> None:
    """Put the place of an address beside it, when it is in a section."""
    if address and (place := image.section_place(int(address, 16))):
        entry["section_location"] = place.to_dict(int(address, 16))


def label_layout_addresses(image: CoffImage, metadata: dict) -> None:
    """Mark or replace every address of the layout in an object's metadata.

    This runs behind every analysis of the listing, because these read the
    addresses as the disassembler wrote them.
    """
    for record in (metadata.get("disassembled_functions") or {}).values():
        record["synthetic_addresses"] = True
        for name in ("control_flow_evidence", "decoded_strings"):
            if record.get(name):
                record[name] = _place_fields(image, record[name])
        for target in record.get("direct_call_targets") or []:
            _add_place(image, target, target.get("target_address"))
        graph = record.get("cfg") or {}
        for table in graph.get("jump_tables") or []:
            _add_place(image, table, table["address"])
        for jump in graph.get("unresolved_indirect_jumps") or []:
            address = jump.get("table") or jump.get("slot")
            if address and not image.is_stray(record, int(address, 16)):
                _add_place(image, jump, address)
    for name in ("control_flow_evidence", "decoded_strings", "stack_strings"):
        if metadata.get(name):
            metadata[name] = _place_fields(image, metadata[name])
    if callgraph := metadata.get("callgraph"):
        callgraph["synthetic_addresses"] = True
        for node in callgraph["nodes"]:
            _add_place(image, node, node.get("address"))
    if slots := metadata.pop("import_call_addresses", None):
        metadata["coff_layout"]["import_slots"] = slots


def _made_up_names(metadata: dict) -> dict[str, str]:
    """The names blint gave to functions without a symbol, with their places.

    Such a name is made from an address of the layout.
    """
    return {
        entry["name"]: str(
            SectionPlace(entry["section"] or "", entry["section_index"], entry["section_offset"])
        )
        for entry in metadata.get("discovered_functions") or []
        if "section_index" in entry
    }


def place_evidence(evidence: Any, metadata: dict) -> Any:
    """Review evidence with places for the addresses of a COFF object.

    The evidence of a review is built from function records, so an address in it
    is the address of a record, which states the section and offset.
    """
    records = {
        record["address"]: record
        for record in (metadata.get("disassembled_functions") or {}).values()
    }
    names = _made_up_names(metadata)

    def rewrite(value: Any) -> Any:
        if isinstance(value, list):
            return [rewrite(item) for item in value]
        if isinstance(value, str):
            return names.get(value, value)
        if not isinstance(value, dict):
            return value
        address = value.get("address")
        record = records.get(address) if isinstance(address, str) else None
        placed = {}
        for key, item in value.items():
            if record is None or key not in ("address", "snippet"):
                placed[key] = rewrite(item)
            elif key == "snippet":
                placed[key] = _first_instruction(item, record)
            else:
                placed[key] = None
                if "section_index" in record:
                    place = SectionPlace(
                        record["section"], record["section_index"], record["section_offset"]
                    )
                    placed["section_location"] = place.to_dict(int(item, 16))
        return placed

    return rewrite(evidence)


def _first_instruction(snippet: str, record: dict) -> str:
    """The first line of a listing, which evidence quotes, with its operand named."""
    named = {
        entry["line"]: entry["instruction"] for entry in record.get("relocated_operands") or []
    }
    return named.get(0, snippet)


def node_place(node: dict) -> str:
    """Where a callgraph node is, as text: its address, or its place in an object."""
    if location := node.get("section_location"):
        return str(SectionPlace.from_dict(location))
    return node.get("address") or ""
