"""Debug information reading for blint: DWARF 2 to 5, every format.

The public entry point is read_debug_info(path): it returns a
blint.lib.debuginfo.model.DebugInfo whose lookups (address_to_line,
function_at) answer the questions later stages ask, and whose lists
carry the compile units, subprogram ranges, inlined calls and local
variables the raw reader walked. The section bytes come from the same
lief objects the metadata pass already parsed, so one binary is parsed
once; a binary with no debug information yields an empty result instead
of an error.
"""

from __future__ import annotations

from blint.lib.debuginfo.model import (
    CompileUnit,
    DebugInfo,
    FrameLocation,
    InlinedCall,
    LineRow,
    LocalVariable,
    SourcePosition,
    Subprogram,
    TypeInfo,
)
from blint.lib.debuginfo.reader import Budgets, read_debug_info

__all__ = [
    "Budgets",
    "CompileUnit",
    "DebugInfo",
    "FrameLocation",
    "InlinedCall",
    "LineRow",
    "LocalVariable",
    "SourcePosition",
    "Subprogram",
    "TypeInfo",
    "read_debug_info",
]
