"""The registry of memory-safety rules and the architectures they run on.

Every rule is one entry here: its metadata and, once the rule exists, the
detector that finds its defects. Nothing else in blint lists rules, so adding
a rule means adding one ``register_rule`` call. The registry is empty until a
rule is registered, and an analysis over an empty registry yields no findings
and a coverage record that says so.

A detector is a function from a ``FunctionContext`` to the findings in that
function. It reads what the context holds and raises ``FunctionNotAssessed``
when it cannot judge the function; it never decides from the function's name.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from blint.lib.memsafe.driver import FunctionAnalysis
    from blint.lib.memsafe.effects import CallSummary
    from blint.lib.memsafe.frames import FrameLayout

from blint.lib.memsafe.model import (
    BinaryRef,
    Finding,
    FunctionRef,
    NotAssessedReason,
    RuleMetadata,
    validate_rule_id,
)

# Architectures whose instructions the analysis models. A detector runs only
# on these; any other architecture is recorded as not assessed with the reason
# ``unknown-architecture`` and never borrows another architecture's model.
# Extend this set only when the analysis has passed its tests for the
# architecture on the memory-safety fixtures.
MODELLED_ARCHITECTURES = frozenset({"x86_64", "aarch64", "i386", "arm32", "riscv64", "mips64"})

# The platforms a rule can claim: a binary format together with the system
# it targets. ELF splits in two because Android's bionic, linker and
# FORTIFY layout differ from glibc and musl while the format is the same;
# an ELF without Android evidence is ``elf-linux`` (the BSDs share its
# System V ABI and get no libc family from the platform tables).
# An unlinked COFF object is a platform of its own, because what was measured
# on linked PE images says nothing about code without a linker's work.
COFF_PLATFORM = "coff-windows"
PLATFORMS = frozenset({"elf-linux", "elf-android", "pe-windows", "macho-apple", COFF_PLATFORM})
# The platforms with a measured precision: the subset gate and the corpus
# tiers build for Linux, Windows and macOS. Android has no precision arm,
# so a default-on rule does not claim it; the runner records each such
# rule as not assessed there instead of applying the Linux measurement.
# COFF objects have no precision arm either.
MEASURED_PLATFORMS = frozenset({"elf-linux", "pe-windows", "macho-apple"})


def platform_of(format: str | None, metadata: Mapping[str, Any]) -> str | None:
    """The platform a binary targets, from its format and parsed metadata.

    An ELF is ``elf-android`` when it carries ``.note.android.ident``
    (``is_targeting_android``) or names the Android linker as its
    interpreter, the evidence the API tables read for bionic; any other
    ELF is ``elf-linux``. PE is ``pe-windows``, Mach-O ``macho-apple`` and
    an unlinked COFF object ``coff-windows``.
    Other formats have no platform.
    """
    if format == "elf":
        interpreter = str(metadata.get("interpreter") or "")
        if metadata.get("is_targeting_android") or "/system/bin/linker" in interpreter:
            return "elf-android"
        return "elf-linux"
    return {"pe": "pe-windows", "macho": "macho-apple", "coff": COFF_PLATFORM}.get(format or "")


class UnknownRuleError(ValueError):
    """A rule selection named rules that are not registered."""

    def __init__(self, names: Iterable[str]):
        self.names = tuple(names)
        super().__init__("unknown memory-safety rule id(s): " + ", ".join(self.names))


class FunctionNotAssessed(Exception):
    """Raised by a detector, or by the budget, when a function cannot be judged.

    The analysis records the function as not assessed with ``reason`` and goes
    on with the next one.
    """

    def __init__(self, reason: NotAssessedReason, detail: str | None = None):
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason.value}: {detail}" if detail else reason.value)


def validate_limit(value: Any, what: str) -> int:
    """A work limit as an int: a whole number of 0 or more, 0 meaning no limit.

    Raises ``ValueError`` for anything else, so a negative or non-numeric
    limit is refused where it is given instead of quietly switching the
    limit off.
    """
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{what} must be a whole number of 0 or more, got {value!r}")
    return value


class Budget:
    """Counts work against a per-function and a per-binary limit.

    The unit is one instruction, so the same input always spends the same
    amount and the same function is assessed or not on every run. A limit of 0
    switches that limit off. ``charge`` raises ``FunctionNotAssessed`` with the
    reason ``budget-exhausted`` when either limit is passed. Once a function
    has gone past the binary limit, every later function of the binary is
    refused too, so the functions not assessed for that reason are exactly
    the ones from the first refusal on, in address order.
    """

    def __init__(self, max_function: int, max_binary: int):
        self.max_function = validate_limit(max_function, "the per-function instruction limit")
        self.max_binary = validate_limit(max_binary, "the per-binary instruction limit")
        self.binary_used = 0
        self.function_used = 0
        self.binary_exhausted = False

    def start_function(self) -> None:
        self.function_used = 0

    def charge(self, instructions: int = 1) -> None:
        if instructions <= 0:
            return
        if self.binary_exhausted:
            raise FunctionNotAssessed(
                NotAssessedReason.BUDGET_EXHAUSTED,
                f"the per-binary limit of {self.max_binary} instructions was reached",
            )
        if self.max_function and self.function_used + instructions > self.max_function:
            raise FunctionNotAssessed(
                NotAssessedReason.BUDGET_EXHAUSTED,
                f"function work {self.function_used + instructions} exceeds the "
                f"per-function limit of {self.max_function} instructions",
            )
        if self.max_binary and self.binary_used + instructions > self.max_binary:
            self.binary_exhausted = True
            raise FunctionNotAssessed(
                NotAssessedReason.BUDGET_EXHAUSTED,
                f"binary work {self.binary_used + instructions} exceeds the "
                f"per-binary limit of {self.max_binary} instructions",
            )
        self.function_used += instructions
        self.binary_used += instructions


@dataclass(frozen=True)
class FunctionContext:
    """What a detector is given for one function.

    ``record`` is the function's entry in the metadata's
    ``disassembled_functions``; ``metadata`` is the whole parsed metadata. Both
    are read-only by contract: the analysis never changes the metadata.

    The engine fields are filled only when a selected rule needs the
    engine pass: ``analysis`` is the function's settled
    :class:`~blint.lib.memsafe.driver.FunctionAnalysis` from the
    whole-binary pass (observations, return states and the fixed point
    the replay entry points read), ``frame`` its recovered layout, and
    ``summaries`` the pass's function summaries by definition address.
    ``summary_provider`` answers a call's summary (function summaries
    over the API table), ``import_names`` names the import each call
    address reaches as ``(name, library)``, ``bound_calls`` maps a call
    address to the local definition it is bound to, ``call_names`` maps
    target addresses to the names the binary resolves them by, and
    ``parsed_obj`` and ``memory`` are the binary's parsed object and
    its memory view (``immutable_bytes`` and friends). A detector that
    needs the engine is never called on a function the pass did not
    converge on; the runner records that function as not assessed.
    """

    binary: BinaryRef
    function: FunctionRef
    record: Mapping[str, Any]
    metadata: Mapping[str, Any]
    budget: Budget
    analysis: FunctionAnalysis | None = None
    analyses: Mapping[int, FunctionAnalysis] = field(default_factory=dict)
    frame: FrameLayout | None = None
    summaries: Mapping[int, CallSummary] = field(default_factory=dict)
    summary_provider: Any = None
    import_names: Mapping[int, tuple[str, str]] = field(default_factory=dict)
    bound_calls: Mapping[int, int] = field(default_factory=dict)
    call_names: Mapping[int, str] = field(default_factory=dict)
    parsed_obj: Any = None
    memory: Any = None
    # The function's language and the cross-language call sites the pass
    # saw, which the trace and the safe-language gate read. Empty when the
    # engine pass failed: no language was decided, no gate applies.
    language: str = ""
    crossings: Mapping[int, Any] = field(default_factory=dict)


Detector = Callable[[FunctionContext], Iterable[Finding]]


@dataclass(frozen=True)
class RegisteredRule:
    """A rule's metadata and its detector, which is ``None`` for a rule that only
    has metadata so far.

    ``needs_engine`` says the detector reads the whole-binary engine
    pass, so the runner runs that pass (once per binary or slice)
    before calling it and never calls it on a function the pass did
    not converge on. ``architectures`` is the set of architecture
    names (the runner's spelling) the rule claims; ``None`` claims
    every modelled architecture. ``formats`` is the set of binary
    formats (``elf``, ``pe``, ``macho``, ``coff``, ``wasm``, ``dex``) the rule
    claims; ``None`` claims every format. ``platforms`` is the set of
    platforms (see ``PLATFORMS``) the rule claims; ``None`` claims every
    platform. A rule whose gate has not passed on an architecture or
    platform does not claim it, and the runner records the function (or,
    for a platform, the rule) as not assessed rather than clean.
    """

    metadata: RuleMetadata
    detector: Detector | None = None
    needs_engine: bool = False
    architectures: frozenset[str] | None = None
    formats: frozenset[str] | None = None
    platforms: frozenset[str] | None = None

    def claims(
        self, architecture: str, format: str | None = None, platform: str | None = None
    ) -> bool:
        """Whether this rule is assessed on ``architecture``, ``format`` and ``platform``."""
        if self.architectures is not None and architecture not in self.architectures:
            return False
        if self.formats is not None and format is not None and format not in self.formats:
            return False
        return not (
            self.platforms is not None and platform is not None and platform not in self.platforms
        )


_RULES: dict[str, RegisteredRule] = {}


def register_rule(
    metadata: RuleMetadata,
    detector: Detector | None = None,
    *,
    needs_engine: bool = False,
    architectures: Iterable[str] | None = None,
    formats: Iterable[str] | None = None,
    platforms: Iterable[str] | None = None,
) -> None:
    """Add a rule to the registry. A rule id can be registered once."""
    if metadata.rule_id in _RULES:
        raise ValueError(f"rule {metadata.rule_id} is already registered")
    claimed = frozenset(architectures) if architectures is not None else None
    claimed_formats = frozenset(formats) if formats is not None else None
    claimed_platforms = frozenset(platforms) if platforms is not None else None
    if claimed_platforms is not None and not claimed_platforms <= PLATFORMS:
        unknown = ", ".join(sorted(claimed_platforms - PLATFORMS))
        raise ValueError(f"rule {metadata.rule_id} claims unknown platform(s): {unknown}")
    _RULES[metadata.rule_id] = RegisteredRule(
        metadata, detector, needs_engine, claimed, claimed_formats, claimed_platforms
    )


def platform_not_claimed(
    selected: Iterable[RegisteredRule], architecture: str, format: str | None, platform: str | None
) -> list[str]:
    """The selected rules that claim the architecture and format but not the platform."""
    return sorted(
        rule.metadata.rule_id
        for rule in selected
        if rule.detector is not None
        and rule.claims(architecture, format)
        and not rule.claims(architecture, format, platform)
    )


def registered_rules() -> dict[str, RegisteredRule]:
    """A copy of the registry, keyed by rule id and sorted by id."""
    return dict(sorted(_RULES.items()))


def _spec_tokens(spec: str | Iterable[str] | None) -> list[str]:
    """The names listed in a rule selection."""
    if spec is None:
        return ["default"]
    parts = spec.split(",") if isinstance(spec, str) else spec
    return [token for part in parts if (token := str(part).strip())]


def rules_for_objects(spec: str | Iterable[str] | None) -> list[RegisteredRule]:
    """The selected rules, with the claims they have on an unlinked COFF object.

    No rule has a measured precision on objects, so none claims them by
    itself. A rule that the selection names, by its id or through ``all``,
    runs on them, as a rule that ships disabled runs wherever a user selects
    it. A rule that is selected only through ``default`` claims the format but
    not the platform, which records it as not assessed.

    The list is empty when the selection names no rule beyond ``default``.
    """
    named = {token.upper() for token in _spec_tokens(spec)} - {"DEFAULT"}
    if not named:
        return []
    chosen = []
    for rule in select_rules(spec):
        explicit = "ALL" in named or rule.metadata.rule_id in named
        platforms = rule.platforms if rule.platforms is not None else PLATFORMS
        platforms = platforms | {COFF_PLATFORM} if explicit else platforms - {COFF_PLATFORM}
        formats = rule.formats | {"coff"} if rule.formats is not None else None
        chosen.append(replace(rule, formats=formats, platforms=platforms))
    return chosen


def select_rules(spec: str | Iterable[str] | None) -> list[RegisteredRule]:
    """Resolve a ``--memory-safety-rules`` value to registered rules.

    The value is ``default`` (the rules that are on by default), ``all``, or a
    comma-separated list of rule ids. ``default`` and ``all`` can be listed
    with ids to add them. Ids are matched case-insensitively. An id that is
    not registered raises ``UnknownRuleError`` naming every such id.
    """
    tokens = _spec_tokens(spec)
    if not tokens:
        raise ValueError("no memory-safety rules were selected; use default, all or rule ids")
    chosen: dict[str, RegisteredRule] = {}
    unknown: list[str] = []
    for token in tokens:
        lowered = token.lower()
        if lowered == "default":
            chosen.update({k: v for k, v in _RULES.items() if v.metadata.default_enabled})
        elif lowered == "all":
            chosen.update(_RULES)
        else:
            rule_id = token.upper()
            try:
                validate_rule_id(rule_id)
            except ValueError:
                unknown.append(token)
                continue
            if rule_id in _RULES:
                chosen[rule_id] = _RULES[rule_id]
            else:
                unknown.append(token)
    if unknown:
        raise UnknownRuleError(unknown)
    return [chosen[key] for key in sorted(chosen)]
