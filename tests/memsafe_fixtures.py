"""Hand-made memory-safety records shared by the memory-safety tests."""

from blint.lib.memsafe.model import BinaryRef, Finding, FunctionRef, TraceStep

SHA = "ab" * 32
OTHER_SHA = "cd" * 32


def make_binary(sha=SHA, path="/work/lib.so", slice_ref=None, architecture="x86_64", fmt="elf"):
    return BinaryRef(path=path, sha256=sha, format=fmt, architecture=architecture, slice=slice_ref)


def make_finding(base=0x1000, name="copy_name", shape="f" * 16, sha=SHA, **overrides):
    """A finding with a three-step trace; ``base`` moves the whole function."""
    fields = {
        "rule_id": "BLINT-MS-COPY-001",
        "cwe": 121,
        "title": "Copy larger than its destination",
        "severity": "high",
        "confidence": "high",
        "binary": make_binary(sha),
        "function": FunctionRef(start=base, name=name, shape=shape),
        "address": base + 0x24,
        "trace": [
            TraceStep(base + 0x04, base, "buffer-origin", "lea rdi, [rsp + 0x10]"),
            TraceStep(base + 0x0F, base, "length", "mov edx, 0x40"),
            TraceStep(base + 0x24, base, "sink", "call memcpy"),
        ],
    }
    fields.update(overrides)
    return Finding(**fields)
