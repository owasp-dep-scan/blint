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
    fd_rules,
    heap_rules,
    intidx_rules,
    nullfmt_rules,
    return_rules,
    stack_rules,
    string_rules,
)
from blint.lib.memsafe.model import RuleMetadata
from blint.lib.memsafe.registry import _RULES, MEASURED_PLATFORMS, register_rule

# Architectures a production rule claims when the corpus gate has passed on
# them. A rule that ships disabled keeps the pair its gate measured first;
# extending it is measured the same way as enablement.
_DEFAULT_ON_ARCHITECTURES = ("x86_64", "aarch64", "arm32")
_DISABLED_ARCHITECTURES = ("x86_64", "aarch64")
# The formats every production rule was measured on by the tier-1 corpus
# and the platform tables. WebAssembly and Dalvik have no native
# instruction model and are recorded as not assessed before a rule runs.
_MEASURED_FORMATS = ("elf", "pe", "macho")


def _register(metadata: RuleMetadata, detector, architectures=None) -> None:
    if metadata.rule_id in _RULES:
        return
    if architectures is None:
        architectures = _DEFAULT_ON_ARCHITECTURES if metadata.default_enabled else _DISABLED_ARCHITECTURES
    register_rule(
        metadata,
        detector,
        needs_engine=True,
        architectures=architectures,
        formats=_MEASURED_FORMATS,
        # A default-on rule claims only the platforms its precision was
        # measured on; a rule that ships disabled has no measured precision
        # anywhere and runs wherever a user selects it.
        platforms=MEASURED_PLATFORMS if metadata.default_enabled else None,
    )


def _copy_rules() -> None:
    _register(
        RuleMetadata(
            "BLINT-MS-COPY-001",
            (121, 122, 787),
            "COPY",
            "A copy whose length exceeds the destination's proven extent",
            False,
            "Ships disabled: none of its 8 findings on the precision arms was "
            "right. It missed the length guard in front of an inlined memcpy "
            "size ladder (sqlite3) and the frame padding below a Windows "
            "arm64 stack cookie (msalruntime, HarfBuzzSharp).",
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
            False,
            "Ships disabled: both findings on the precision arms were wrong. "
            "A call returning two pointers in a register pair read as one "
            "pointer freed twice.",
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
            "Ships disabled: 72% precision on the subset gate (86 findings), "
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
    _register(
        RuleMetadata(
            "BLINT-MS-IDX-003",
            (122, 787, 125),
            "IDX",
            "An access at or past the constant size of its heap allocation",
            True,
            "Enabled on measurement: 100% precision on the subset gate "
            "(10 findings, no negative-control hits), 100% on the "
            "tier-1 corpus spot run, and no finding in the hand-read "
            "precision-arm sample.",
        ),
        intidx_rules.detect_idx_003,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-IDX-004",
            (129, 839),
            "IDX",
            "A signed index from input checked only from above",
            False,
            "Ships disabled until its precision clears the 90% bar of "
            "decision 0006: 3% on the subset gate (36 negative-control "
            "hits) and 3% on the tier-1 corpus; sampled arm findings "
            "are length-bounded loop counters and constant offsets.",
        ),
        intidx_rules.detect_idx_004,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-INT-004",
            (789,),
            "INT",
            "A heap allocation size from input with no upper bound",
            False,
            "Ships disabled until its precision clears the 90% bar of "
            "decision 0006: 29% on the subset gate (8 negative-control "
            "hits) and 7% on the tier-1 corpus; arm findings are "
            "string-length-derived sizes.",
        ),
        intidx_rules.detect_int_004,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-PTR-001",
            (822,),
            "PTR",
            "An address read from input used without a check against a known object",
            False,
            "Ships disabled until measured: an address taken from "
            "input bytes is not proven an object by any check the "
            "binary can show, so the hand-read sample decides. "
            "Measured: 38% on the subset gate (26 findings, none "
            "on a negative control), 2% on the tier-1 corpus, and thousands of "
            "ordinary field and function-pointer accesses in the "
            "arm sample.",
        ),
        intidx_rules.detect_ptr_001,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-PTR-002",
            (469,),
            "PTR",
            "A subtraction of pointers into different objects used as a length or index",
            False,
            "Ships disabled until its precision clears the 90% bar of "
            "decision 0006: 60% on the subset gate (6 negative-control "
            "hits) and no matched label on the tier-1 corpus; arm "
            "findings are integer subtractions and pointer "
            "differences recombined with an operand.",
        ),
        intidx_rules.detect_ptr_002,
    )


def _string_rules() -> None:
    _register(
        RuleMetadata(
            "BLINT-MS-STR-001",
            (131,),
            "STR",
            "An allocation sized by a string length receives a copy of that string",
            True,
        ),
        string_rules.detect_str_001,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-STR-002",
            (170,),
            "STR",
            "A buffer filled without a terminator is used as a string",
            False,
            "Ships disabled: 83% precision on the subset gate (24 "
            "findings), 100% on the tier-1 corpus builds measured, and "
            "no findings on the precision arms to hand-read, so the "
            "real-binary sample decision 0006 asks for is empty.",
        ),
        string_rules.detect_str_002,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-SIZE-001",
            (467,),
            "SIZE",
            "A size equal to the pointer width reaches a larger destination",
            False,
            "Ships disabled: one finding on the subset gate, and the "
            "labelled bin09 shapes are inlined by the compiler into "
            "pointer-width copies that read like correct field copies.",
        ),
        string_rules.detect_size_001,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-COPY-005",
            (475,),
            "COPY",
            "A copy overlaps its source in the same object",
            False,
            "Ships disabled: on the precision arms its one finding was wrong "
            "(libpng16 on arm64, a struct copy into a fresh heap block read "
            "as the frame local it was copied from).",
        ),
        string_rules.detect_copy_005,
    )


def _return_rules() -> None:
    _register(
        RuleMetadata(
            "BLINT-MS-RET-001",
            (787,),
            "RET",
            "A snprintf result is used as an offset without a buffer-size check",
            False,
            "Ships disabled: none of its 10 findings on the precision arms was "
            "right. It does not see a buffer sized from a measuring snprintf "
            "call (the mingw printf wrapper in curl) or from the lengths of "
            "every field (libxml2's nanohttp).",
        ),
        return_rules.detect_ret_001,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-RET-002",
            (252,),
            "RET",
            "A read result is used as a length or index without a failure check",
            True,
        ),
        return_rules.detect_ret_002,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-UNINIT-002",
            (457,),
            "UNINIT",
            "A scanf output is read without testing the call result",
            True,
        ),
        return_rules.detect_uninit_002,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-NULL-002",
            (690,),
            "NULL",
            "A result that may be NULL is used before a NULL check",
            False,
            "Ships disabled: every finding read on the precision arms was "
            "wrong (coreutils shred, busybox, libcurl): the callers rule "
            "the NULL result out through the data they pass, which the "
            "rule does not see.",
        ),
        return_rules.detect_null_002,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-NULL-003",
            (253,),
            "NULL",
            "An mmap result is compared with NULL instead of MAP_FAILED",
            True,
        ),
        return_rules.detect_null_003,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-FMT-002",
            (685,),
            "FMT",
            "A format needs more arguments than the call sets up",
            False,
            "Ships disabled: 62% precision on the subset gate builds "
            "(16 findings). The unmatched findings are a printf whose "
            "argument the compiler folded away with the undefined "
            "behaviour of its source; the one precision-arm finding "
            "reads as a real missing argument setup in libfmt.",
        ),
        return_rules.detect_fmt_002,
    )


def _stack_rules() -> None:
    _register(
        RuleMetadata(
            "BLINT-MS-STACK-002",
            (562, 825),
            "STACK",
            "A frame address is returned, stored outside the frame, or passed to putenv",
            False,
            "Ships disabled: 62% precision on the subset gate builds "
            "(96 findings). The unmatched findings are returns of "
            "struct values and leftover return registers in void "
            "functions, beside true escapes the corpus labels under "
            "other CWEs.",
        ),
        stack_rules.detect_stack_002,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-STACK-003",
            (770,),
            "STACK",
            "A dynamic stack allocation in a loop whose stack pointer is not restored",
            False,
            "Ships disabled: 6 of 10 findings correct on the precision arms. "
            "The x86-64 findings were right; the four AArch64 findings were "
            "VLAs or strdupa calls whose loop restores sp each iteration.",
        ),
        stack_rules.detect_stack_003,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-UNINIT-001",
            (457, 908),
            "UNINIT",
            "A frame slot is read before any store to it on every path",
            False,
            "Ships disabled: 7% precision on the subset gate builds "
            "(148 findings). The unmatched findings are mostly "
            "compiler-generated outlined functions and incoming "
            "argument slots the frame layout does not separate.",
        ),
        stack_rules.detect_uninit_001,
    )


def _fd_rules() -> None:
    _register(
        RuleMetadata(
            "BLINT-MS-FD-001",
            (416, 415),
            "FD",
            "A FILE is used or closed again after fclose on this path",
            False,
            "Ships disabled: 56% precision on the subset gate builds "
            "(36 findings). The unmatched findings are true double "
            "closes the corpus labels under other CWEs.",
        ),
        fd_rules.detect_fd_001,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-FD-002",
            (672, 1341),
            "FD",
            "A descriptor is used or closed again after close on this path",
            False,
            "Ships disabled: 91% precision on the subset gate builds "
            "(22 findings), but no tier-1 corpus run or hand-read "
            "precision-arm sample has measured it yet, which "
            "decision 0006 asks for before a rule is enabled.",
        ),
        fd_rules.detect_fd_002,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-HEAP-007",
            (416, 415),
            "HEAP",
            "A realloc whose size can be zero leaves the old block used or freed",
            False,
            "Ships disabled: 33% precision on the subset gate builds "
            "(30 findings). The unmatched findings are checked "
            "realloc wrappers whose result is tested before any use "
            "of the old block.",
        ),
        fd_rules.detect_heap_007,
    )
    _register(
        RuleMetadata(
            "BLINT-MS-HEAP-008",
            (401,),
            "HEAP",
            "An allocation result is discarded, or leaks on a path to a return",
            False,
            "Ships disabled: 11% precision on the subset gate builds "
            "(38 findings). The discarded-result half is precise on "
            "the labelled cases; the leak half fires on allocations "
            "handed off through stores the path walk cannot see.",
        ),
        fd_rules.detect_heap_008,
    )


_copy_rules()
_heap_rules()
_api_rules()
_nullfmt_rules()
_intidx_rules()
_string_rules()
_return_rules()
_stack_rules()
_fd_rules()

__all__ = [
    "api_rules",
    "copy_rules",
    "families",
    "fd_rules",
    "heap_rules",
    "intidx_rules",
    "nullfmt_rules",
    "return_rules",
    "stack_rules",
    "string_rules",
]
