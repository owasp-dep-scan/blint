"""The memory-safety detectors: one registration per rule family.

Importing this package registers every rule in the registry. The
runner imports it so a selected rule always resolves. A rule claims
only the architectures its corpus gate has passed on; an unclaimed
architecture is recorded as not assessed for that rule, never clean.
"""

from __future__ import annotations

from blint.lib.memsafe.detectors import (
    api_rules,
    copy_rules,
    families,
    heap_rules,
    intidx_rules,
    nullfmt_rules,
)
from blint.lib.memsafe.model import RuleMetadata
from blint.lib.memsafe.registry import _RULES, register_rule

_X86_64_AARCH64 = ("x86_64", "aarch64")


def _register(metadata: RuleMetadata, detector, architectures=_X86_64_AARCH64) -> None:
    if metadata.rule_id in _RULES:
        return
    register_rule(metadata, detector, needs_engine=True, architectures=architectures)


def _copy_rules() -> None:
    _register(
        RuleMetadata(
            "BLINT-MS-COPY-001",
            (121, 122, 787),
            "COPY",
            "A copy whose length exceeds the destination's proven extent",
            True,
        ),
        copy_rules.detect_copy_001,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-COPY-002",
            (121, 787),
            "COPY",
            "A size argument larger than the destination's proven extent",
            True,
        ),
        copy_rules.detect_copy_002,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-COPY-003",
            (120,),
            "COPY",
            "An unbounded copy into a fixed-size buffer",
            False,
            "Ships disabled until its precision on the corpus tiers and the "
            "hand-read precision-arm sample clears the 90% bar of decision 0006.",
        ),
        copy_rules.detect_copy_003,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-COPY-004",
            (805,),
            "COPY",
            "A copy length taken from the source string's own length",
            False,
            "Ships disabled until its precision on the corpus tiers and the "
            "hand-read precision-arm sample clears the 90% bar of decision 0006.",
        ),
        copy_rules.detect_copy_004,
    )


def _heap_rules() -> None:
    _register(
        RuleMetadata(
            "BLINT-MS-HEAP-001",
            (416,),
            "HEAP",
            "A use of a pointer after it was freed on every path to the use",
            False,
            "Ships disabled: 71% precision on the subset gate (62 findings), "
            "below the 90% bar of decision 0006. The unmatched findings are "
            "scope-cleanup returns on lines the optimiser marked absent and "
            "duplicate inlined copies the scorer counts once per label.",
        ),
        heap_rules.detect_heap_001,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-HEAP-002",
            (415,),
            "HEAP",
            "A second free of a pointer freed on every path to it",
            True,
        ),
        heap_rules.detect_heap_002,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-HEAP-003",
            (590,),
            "HEAP",
            "A free of a frame or data address",
            False,
            "Ships disabled: 74% precision on the subset gate (84 findings), "
            "below the 90% bar of decision 0006. The unmatched findings are "
            "duplicate inlined copies of one labelled free and frees on "
            "lines the optimiser marked absent; the scorer consumes one "
            "finding per label.",
        ),
        heap_rules.detect_heap_003,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-HEAP-004",
            (761,),
            "HEAP",
            "A free of an allocation's address plus a non-zero offset",
            True,
        ),
        heap_rules.detect_heap_004,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-HEAP-005",
            (762,),
            "HEAP",
            "A deallocation from a different family than the allocation",
            True,
        ),
        families.detect_heap_005,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-HEAP-006",
            (401,),
            "HEAP",
            "A realloc result overwrites the only reference to the old block",
            False,
            "Ships disabled until its precision on the corpus tiers and the "
            "hand-read precision-arm sample clears the 90% bar of decision 0006.",
        ),
        heap_rules.detect_heap_006,
    )


def _api_rules() -> None:
    _register(
        RuleMetadata(
            "BLINT-MS-API-001",
            (242,),
            "API",
            "A call to gets, which has no safe form (review)",
            True,
        ),
        api_rules.detect_api_001,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-API-002",
            (676,),
            "API",
            "A call to a Microsoft SDL banned function (review)",
            True,
        ),
        api_rules.detect_api_002,
    )


def _nullfmt_rules() -> None:
    _register(
        RuleMetadata(
            "BLINT-MS-NULL-001",
            (690,),
            "NULL",
            "An allocation result dereferenced before any comparison with zero",
            False,
            "Ships disabled until its precision on the corpus tiers and the "
            "hand-read precision-arm sample clears the 90% bar of decision 0006.",
        ),
        nullfmt_rules.detect_null_001,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-FMT-001",
            (134,),
            "FMT",
            "A format argument from a parameter, input or writable memory",
            False,
            "Ships disabled: published format-string detectors measured "
            "single-digit precision on real binaries, so the hand-read "
            "precision-arm sample decides enablement (decision 0006).",
        ),
        nullfmt_rules.detect_fmt_001,
    )


def _intidx_rules() -> None:
    note = (
        "Ships disabled: precision and recall are recorded per "
        "optimisation level by the corpus gate and must clear the "
        "90% bar of decision 0006 before enablement."
    )
    _register(
        RuleMetadata(
            "BLINT-MS-INT-001",
            (190, 680),
            "INT",
            "An allocation size computed from a parameter with no overflow check",
            False,
            note
            + " Claims x86_64 only: on AArch64 -O0 the checked-builtin twin does not separate.",
        ),
        intidx_rules.detect_int_001,
        architectures=("x86_64",),
    )
    _register(
        RuleMetadata(
            "BLINT-MS-INT-002",
            (195,),
            "INT",
            "A signed length that passes a one-sided check to a size argument",
            False,
            note,
        ),
        intidx_rules.detect_int_002,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-INT-003",
            (197,),
            "INT",
            "A length truncated for an allocation and used whole for the copy",
            False,
            note,
        ),
        intidx_rules.detect_int_003,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-IDX-001",
            (129, 787, 125),
            "IDX",
            "An access whose proven index range leaves its object",
            False,
            note
            + " Claims x86_64 only: on AArch64 -O0 branch narrowing does not reach the reload, so checked twins read as unchecked.",
        ),
        intidx_rules.detect_idx_001,
        architectures=("x86_64",),
    )
    _register(
        RuleMetadata(
            "BLINT-MS-IDX-002",
            (193,),
            "IDX",
            "A loop index that can reach one past its object",
            False,
            note,
        ),
        intidx_rules.detect_idx_002,
        architectures=("x86_64",),
    )
    _register(
        RuleMetadata(
            "BLINT-MS-STACK-001",
            (789, 770),
            "STACK",
            "A stack allocation sized by a parameter with no upper bound",
            False,
            note,
        ),
        intidx_rules.detect_stack_001,
    )


_copy_rules()
_heap_rules()
_api_rules()
_nullfmt_rules()
_intidx_rules()

__all__ = [
    "api_rules",
    "copy_rules",
    "families",
    "heap_rules",
    "intidx_rules",
    "nullfmt_rules",
]
