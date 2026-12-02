"""Memory-safety findings, coverage records, the rule registry and the runner.

The records and their identities are in ``model``, the rule registry and the
architectures with a model in ``registry``, the per-binary driver in
``runner`` and the ``<name>-memory-safety.json`` writer in ``output``.
"""

from blint.lib.memsafe.model import (
    BinaryRef,
    BudgetUse,
    Confidence,
    CoverageRecord,
    Finding,
    FunctionRef,
    InvalidRecordError,
    MemorySafetyReport,
    NotAssessed,
    NotAssessedReason,
    RuleMetadata,
    Severity,
    SliceRef,
    SourcePosition,
    TraceRole,
    TraceStep,
)

__all__ = [
    "BinaryRef",
    "BudgetUse",
    "Confidence",
    "CoverageRecord",
    "Finding",
    "FunctionRef",
    "InvalidRecordError",
    "MemorySafetyReport",
    "NotAssessed",
    "NotAssessedReason",
    "RuleMetadata",
    "Severity",
    "SliceRef",
    "SourcePosition",
    "TraceRole",
    "TraceStep",
]
