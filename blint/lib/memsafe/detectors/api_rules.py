"""D2 reviews: dangerous calls counted apart from detector precision.

These rules report that a binary calls a function, not that the
call overflows: the trace proves a call, and nothing more. They
are excluded from detector precision everywhere (the gate filters
them before scoring, and the scorer output counts them apart).
"""

from __future__ import annotations

from blint.lib.memsafe.detectors import common
from blint.lib.memsafe.model import Confidence, Severity
from blint.lib.memsafe.registry import FunctionContext

# The Microsoft SDL banned list, SDL 6.0 requirements and
# recommendations (banned.h, header history through 18-May-2018).
# The two tiers are kept apart in the finding title.
BANNED_REQUIRED = frozenset(
    ["strcpy", "strcpyA", "strcpyW", "wcscpy", "_tcscpy", "_mbscpy", "StrCpy", "StrCpyA", "StrCpyW", "lstrcpy", "lstrcpyA", "lstrcpyW", "_tccpy", "_mbccpy", "_ftcscpy", "strcat", "strcatA", "strcatW", "wcscat", "_tcscat", "_mbscat", "StrCat", "StrCatA", "StrCatW", "lstrcat", "lstrcatA", "lstrcatW", "StrCatBuff", "StrCatBuffA", "StrCatBuffW", "StrCatChainW", "_tccat", "_mbccat", "_ftcscat", "sprintfW", "sprintfA", "wsprintf", "wsprintfW", "wsprintfA", "sprintf", "swprintf", "_stprintf", "wvsprintf", "wvsprintfA", "wvsprintfW", "vsprintf", "_vstprintf", "vswprintf", "strncpy", "wcsncpy", "_tcsncpy", "_mbsncpy", "_mbsnbcpy", "StrCpyN", "StrCpyNA", "StrCpyNW", "StrNCpy", "strcpynA", "StrNCpyA", "StrNCpyW", "lstrcpyn", "lstrcpynA", "lstrcpynW", "strncat", "wcsncat", "_tcsncat", "_mbsncat", "_mbsnbcat", "StrCatN", "StrCatNA", "StrCatNW", "StrNCat", "StrNCatA", "StrNCatW", "lstrncat", "lstrcatnA", "lstrcatnW", "lstrcatn", "gets", "_getts", "_gettws", "IsBadWritePtr", "IsBadHugeWritePtr", "IsBadReadPtr", "IsBadHugeReadPtr", "IsBadCodePtr", "IsBadStringPtr", "memcpy", "RtlCopyMemory", "CopyMemory", "wmemcpy", "lstrlen"]
)

BANNED_RECOMMENDED = frozenset(
    ["wnsprintf", "wnsprintfA", "wnsprintfW", "_snwprintf", "_snprintf", "_sntprintf", "_vsnprintf", "vsnprintf", "_vsnwprintf", "_vsntprintf", "wvnsprintf", "wvnsprintfA", "wvnsprintfW", "strtok", "_tcstok", "wcstok", "_mbstok", "makepath", "_tmakepath", "_makepath", "_wmakepath", "_splitpath", "_tsplitpath", "_wsplitpath", "scanf", "wscanf", "_tscanf", "sscanf", "swscanf", "_stscanf", "snscanf", "snwscanf", "_sntscanf", "_itoa", "_itow", "_i64toa", "_i64tow", "_ui64toa", "_ui64tot", "_ui64tow", "_ultoa", "_ultot", "_ultow", "CharToOem", "CharToOemA", "CharToOemW", "OemToChar", "OemToCharA", "OemToCharW", "CharToOemBuffA", "CharToOemBuffW", "alloca", "_alloca", "ChangeWindowMessageFilter"]
)

BANNED_VERSION = "Microsoft SDL banned.h, SDL 6.0"


def _called_name(ctx, observation):
    """The plain spelling a call was resolved by, for list matching."""
    entry = common.api_entry(ctx, observation.address)
    if entry is not None:
        return entry.name
    import_name, _library = common.import_of(ctx, observation.address)
    return common.bare(import_name or observation.call_name)


def detect_api_001(ctx: FunctionContext):
    """API-001: a call to gets, which cannot be used safely."""
    findings = []
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        if _called_name(ctx, observation) != "gets":
            continue
        trace = common.make_trace(ctx, observation.address)
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-API-001",
                242,
                "A call to gets, which has no safe form",
                Severity.INFO,
                Confidence.LOW,
                observation.address,
                trace,
            )
        )
    return findings


def detect_api_002(ctx: FunctionContext):
    """API-002: a call on the Microsoft SDL banned list, tier named."""
    findings = []
    for observation in ctx.analysis.observations:  # type: ignore[union-attr]
        name = _called_name(ctx, observation)
        if name in BANNED_REQUIRED:
            tier = "required"
        elif name in BANNED_RECOMMENDED:
            tier = "recommended"
        else:
            continue
        trace = common.make_trace(ctx, observation.address)
        findings.append(
            common.make_finding(
                ctx,
                "BLINT-MS-API-002",
                676,
                f"A call to {name}, on the {BANNED_VERSION} {tier} banned list",
                Severity.INFO,
                Confidence.LOW,
                observation.address,
                trace,
            )
        )
    return findings
