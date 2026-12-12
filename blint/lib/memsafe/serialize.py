"""The canonical serialised form of a memory-safety analysis.

Two runs of the engine over the same input must give byte-identical
output, and so must two processes with different hash seeds, so every
mapping in the analysis renders with its keys sorted and every set as
a sorted list. The form is JSON, compact, with object keys sorted by
:func:`json.dumps` and the members of each abstract state ordered by
name. It carries the recovered frame, the block graph and the settled
states as well as the observations, so a difference anywhere in the
analysis shows in the bytes.
"""

from __future__ import annotations

import json
from dataclasses import asdict, fields, is_dataclass
from enum import Enum
from typing import Any

from blint.lib.memsafe.driver import FunctionAnalysis
from blint.lib.memsafe.state import AbstractState, Pointer, Region


def value_to_dict(value: Any) -> Any:
    """One abstract value or pointer, as JSON-ready data."""
    if isinstance(value, Pointer):
        return {
            "pointer": {
                "region": {"kind": value.region.kind.value, "key": value.region.key},
                "offset": asdict(value.offset),
            }
        }
    if isinstance(value, Region):
        return {"region": {"kind": value.kind.value, "key": value.key}}
    if hasattr(value, "kind") and hasattr(value, "width"):
        return asdict(value)
    return value


def _canonical(item: Any) -> Any:
    """Any part of a frame layout as JSON-ready data in a fixed order."""
    if isinstance(item, (Pointer, Region)):
        return value_to_dict(item)
    if isinstance(item, Enum):
        return item.value
    if is_dataclass(item) and not isinstance(item, type):
        return {f.name: _canonical(getattr(item, f.name)) for f in fields(item)}
    if isinstance(item, dict):
        return [[_canonical(key), _canonical(value)] for key, value in sorted(item.items(), key=_order)]
    if isinstance(item, (set, frozenset)):
        return sorted((_canonical(member) for member in item), key=_order)
    if isinstance(item, (list, tuple)):
        return [_canonical(member) for member in item]
    return item


def _order(item: Any) -> str:
    """A total order over mixed keys: their canonical JSON text."""
    return json.dumps(_canonical(item), sort_keys=True, separators=(",", ":"))


def _slots(slots: dict) -> dict[str, Any]:
    """A slot map keyed ``(offset, width)`` or ``(site, offset, width)``."""
    return {
        "x".join(str(part) for part in key): value_to_dict(content)
        for key, content in sorted(slots.items())
    }


def state_to_dict(state: AbstractState) -> dict[str, Any]:
    """One abstract state, every mapping and set in a canonical order."""
    return {
        "registers": {family: value_to_dict(content) for family, content in sorted(state.registers.items())},
        "low_views": {family: asdict(view) for family, view in sorted(state.low_views.items())},
        "frame_slots": _slots(state.frame_slots),
        "data_slots": _slots(state.data_slots),
        "heap_slots": _slots(state.heap_slots),
        "sp_frame_offset": asdict(state.sp_frame_offset),
        "flags": asdict(state.flags) if state.flags is not None else None,
        "escaped_frame": sorted(state.escaped_frame, key=lambda offset: (offset is None, offset if offset is not None else 0)),
        "summary_sites": sorted(state.summary_sites),
        "spill_slots": sorted(state.spill_slots),
    }


def observation_to_dict(observation) -> dict[str, Any]:
    """One call observation, with its state and argument readings."""
    return {
        "address": observation.address,
        "call_name": observation.call_name,
        "call_target": observation.call_target,
        "arguments": {
            str(position): value_to_dict(reading)
            for position, reading in sorted(observation.arguments.items())
        },
        "state": state_to_dict(observation.state),
    }


def analysis_to_dict(analysis: FunctionAnalysis) -> dict[str, Any]:
    """One function's analysis, the settled states included."""
    fixed_point = None
    if analysis.fixed_point is not None:
        fx = analysis.fixed_point
        address_of = [ins.address for ins in fx.instructions]
        fixed_point = {
            "blocks": [[address_of[first], address_of[last]] for first, last in fx.blocks],
            "successors": {
                block: sorted([target, kind] for target, kind in edges)
                for block, edges in sorted(fx.successors.items())
            },
            "loop_heads": sorted(fx.loop_heads),
            "entry_states": {
                block: state_to_dict(state) for block, state in sorted(fx.entry_states.items())
            },
            "edge_states": {
                src: {dst: state_to_dict(state) for dst, state in sorted(edges.items())}
                for src, edges in sorted(fx.edge_states.items())
            },
        }
    return {
        "arch": analysis.arch,
        "convention": analysis.convention,
        "converged": analysis.converged,
        "visits": analysis.visits,
        "steps": analysis.steps,
        "blocks": analysis.blocks,
        "reason": analysis.reason,
        "budget_hit": analysis.budget_hit,
        "unmodelled": {name: count for name, count in sorted(analysis.unmodelled.items())},
        "observations": [
            observation_to_dict(observation) for observation in sorted(analysis.observations, key=lambda o: o.address)
        ],
        "frame": _canonical(analysis.frame) if analysis.frame is not None else None,
        "fixed_point": fixed_point,
    }


def analysis_to_json(analysis: FunctionAnalysis) -> str:
    """The analysis as one canonical line of JSON."""
    return json.dumps(analysis_to_dict(analysis), sort_keys=True, separators=(",", ":"))
