"""Independent decoders used as oracles for ``blint.lib.memsafe.isa``.

This module is for corpus measurement only and is never imported by blint.
It needs capstone 5 and pypcode, which are not blint dependencies.

Install them into a throwaway environment that also sees blint's own
packages (nyxstone, lief), never into blint's environment::

    uv venv --python .venv/bin/python /tmp/isa-oracle
    uv pip install --python /tmp/isa-oracle/bin/python capstone==5.0.6 pypcode
    echo "$PWD/.venv/lib/python3.12/site-packages" \\
        > /tmp/isa-oracle/lib/python3.12/site-packages/blint.pth
    PYTHONPATH=. /tmp/isa-oracle/bin/python tests/scripts/measure_isa_forms.py \\
        --root <corpus>/out/bin --parse --oracle

capstone gives operand decomposition, instruction groups and branch targets
for every architecture, and the registers read and written for x86, AArch64
and ARM32 (``regs_access`` is not implemented for RISC-V, MIPS and PowerPC in
capstone 5). pypcode lifts each instruction to Ghidra p-code, which gives the
registers read and written and the size and direction of each LOAD and STORE
for RISC-V, MIPS and PowerPC.

Neither oracle shares code with the parsers under test. Register names from
both sides go through the same canonical mapping below, so a disagreement is
about semantics and not about spelling.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import capstone
import pypcode

# ---------------------------------------------------------------------------
# Canonical register keys. Both oracle names and blint family names pass
# through these, so equal registers compare equal whatever they are called.
# A ``None`` key means the register is ignored (program counter, hard-wired
# zero, decoder-internal state).
# ---------------------------------------------------------------------------

_X86_GPR = {
    "a": "ax",
    "b": "bx",
    "c": "cx",
    "d": "dx",
}


def _canon_x86(name: str) -> str | None:
    n = name.lower()
    if n in ("rip", "eip", "ip"):
        return None
    if n in ("rflags", "eflags", "flags"):
        return "flags"
    for i in range(8, 16):
        if n in (f"r{i}", f"r{i}d", f"r{i}w", f"r{i}b"):
            return f"r{i}"
    for k, v in _X86_GPR.items():
        if n in (f"r{k}x", f"e{k}x", f"{k}x", f"{k}l", f"{k}h"):
            return v
    for v in ("si", "di", "bp", "sp"):
        if n in (f"r{v}", f"e{v}", v, f"{v}l"):
            return v
    for p in ("xmm", "ymm", "zmm"):
        if n.startswith(p):
            return f"xmm{n[3:]}"
    # The x87 register stack is positional and capstone and blint name it
    # differently, so x87 registers and status words are not compared.
    if re.fullmatch(r"st\(?\d?\)?|fpsw|fpcw|fpu.*|fp[0-7]", n):
        return None
    return n


def _canon_aarch64(name: str) -> str | None:
    n = name.lower()
    if n in ("xzr", "wzr", "pc"):
        return None
    if n in ("sp", "wsp"):
        return "sp"
    if n in ("fp", "x29", "w29"):
        return "x29"
    if n in ("lr", "x30", "w30"):
        return "x30"
    if n == "nzcv":
        return "flags"
    m = re.fullmatch(r"[xw](\d+)", n)
    if m:
        return f"x{m.group(1)}"
    m = re.fullmatch(r"[vqdshb](\d+)", n)
    if m:
        return f"v{m.group(1)}"
    return n


_ARM32_ALIASES = {
    "sb": "r9",
    "sl": "r10",
    "fp": "r11",
    "ip": "r12",
    "r13": "sp",
    "r14": "lr",
    "cpsr": "flags",
    "apsr": "flags",
    "apsr_nzcv": "flags",
}


def _canon_arm32(name: str) -> str | None:
    n = name.lower()
    if n in ("pc", "r15", "itstate"):
        return None
    n = _ARM32_ALIASES.get(n, n)
    m = re.fullmatch(r"s(\d+)", n)
    if m:
        return f"q{int(m.group(1)) // 4}"
    m = re.fullmatch(r"d(\d+)", n)
    if m:
        return f"q{int(m.group(1)) // 2}"
    return n


_RISCV_ABI = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1",
    "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7",
    "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
    "t3", "t4", "t5", "t6",
]  # fmt: skip
_RISCV_FP_ABI = [
    "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1",
    "fa0", "fa1", "fa2", "fa3", "fa4", "fa5", "fa6", "fa7",
    "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9", "fs10", "fs11",
    "ft8", "ft9", "ft10", "ft11",
]  # fmt: skip
_RISCV_KEYS = {n: f"x{i}" for i, n in enumerate(_RISCV_ABI)}
_RISCV_KEYS.update({n: f"f{i}" for i, n in enumerate(_RISCV_FP_ABI)})
_RISCV_KEYS["fp"] = "x8"


def _canon_riscv(name: str) -> str | None:
    n = name.lower()
    if n in ("pc", "zero", "x0"):
        return None
    if n in _RISCV_KEYS:
        return _RISCV_KEYS[n]
    if n in ("fflags", "frm", "fcsr"):
        return "fcsr"
    return n


# MIPS o32 register names, which capstone and Ghidra both use for every ABI.
_MIPS_O32 = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3",
    "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7",
    "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
    "t8", "t9", "k0", "k1", "gp", "sp", "fp", "ra",
]  # fmt: skip
_MIPS_NAMED = {28: "gp", 29: "sp", 30: "fp", 31: "ra"}


def _canon_mips(name: str) -> str | None:
    n = name.lower().lstrip("$")
    n = re.sub(r"_(lo|hi)$", "", n)
    if re.fullmatch(r"fcc\d|fcsr|fccr|fexr|fenr", n):
        return "fcsr"
    if n in ("pc", "zero", "0", "isamodeswitch"):
        return None
    if n == "s8":
        n = "fp"
    if n in _MIPS_O32:
        idx = _MIPS_O32.index(n)
        return _MIPS_NAMED.get(idx, f"r{idx}")
    if n.isdigit():
        idx = int(n)
        return None if idx == 0 else _MIPS_NAMED.get(idx, f"r{idx}")
    if n in ("ac0", "hi0", "lo0"):
        return "hilo"
    if n in ("hi", "lo"):
        return "hilo"
    m = re.fullmatch(r"f(\d+)", n)
    if m:
        return f"f{m.group(1)}"
    return n


def _canon_ppc(name: str) -> str | None:
    n = name.lower()
    # Ghidra names slices of a register "<reg>_<hi>_<lo>"; compare the register.
    n = re.sub(r"(_\d+)+$", "", n)
    # Ghidra models the ELFv2 TOC save around calls as a write to r2save.
    # "reserve" is Ghidra's load-reservation flag for larx/stcx., which is not
    # a register blint models.
    if n in ("pc", "rm", "msr", "r2save", "reserve"):
        return None
    if n.startswith("fp_") or n == "fpscr":
        return "fpscr"
    if re.fullmatch(r"cr\d(_\d)?|cr", n):
        return "cr"
    if n.startswith("xer"):
        return "xer"
    m = re.fullmatch(r"f(?:pr)?(\d+)", n)
    if m:
        return f"vs{m.group(1)}"
    m = re.fullmatch(r"vr?(\d+)", n)
    if m:
        return f"vs{32 + int(m.group(1))}"
    m = re.fullmatch(r"vs(?:r)?(\d+)", n)
    if m:
        return f"vs{m.group(1)}"
    return n


# ---------------------------------------------------------------------------
# Architecture setup
# ---------------------------------------------------------------------------


@dataclass
class _ArchSpec:
    family: str
    cs_arch: int
    cs_mode: int
    canon: Any
    pcode_lang: str | None = None
    pcode_fallback: str | None = None
    delay_slot: bool = False
    cs_mem_op: int = 3
    cs_imm_op: int = 2


def arch_spec(triple: str, mode: str | None = None) -> _ArchSpec | None:
    """Return the oracle configuration for an LLVM triple, or None if unsupported."""
    t = triple.lower()
    cs = capstone
    if t.startswith(("x86_64", "amd64")):
        return _ArchSpec("x86", cs.CS_ARCH_X86, cs.CS_MODE_64, _canon_x86)
    if t.startswith(("i386", "i486", "i586", "i686", "x86")):
        return _ArchSpec("x86", cs.CS_ARCH_X86, cs.CS_MODE_32, _canon_x86)
    if t.startswith(("aarch64", "arm64")):
        return _ArchSpec("aarch64", cs.CS_ARCH_ARM64, cs.CS_MODE_ARM, _canon_aarch64)
    if t.startswith(("arm", "thumb")):
        cs_mode = cs.CS_MODE_THUMB if (mode or "").lower() == "thumb" else cs.CS_MODE_ARM
        return _ArchSpec("arm32", cs.CS_ARCH_ARM, cs_mode, _canon_arm32)
    if t.startswith("riscv"):
        bits = 32 if t.startswith("riscv32") else 64
        cs_mode = (cs.CS_MODE_RISCV32 if bits == 32 else cs.CS_MODE_RISCV64) | cs.CS_MODE_RISCVC
        return _ArchSpec(
            "riscv", cs.CS_ARCH_RISCV, cs_mode, _canon_riscv, f"RISCV:LE:{bits}:default"
        )
    if t.startswith("mips"):
        is64 = t.startswith("mips64")
        little = t.split("-")[0].endswith("el")
        cs_mode = (cs.CS_MODE_MIPS64 if is64 else cs.CS_MODE_MIPS32) | (
            cs.CS_MODE_LITTLE_ENDIAN if little else cs.CS_MODE_BIG_ENDIAN
        )
        lang = f"MIPS:{'LE' if little else 'BE'}:{64 if is64 else 32}:default"
        return _ArchSpec("mips", cs.CS_ARCH_MIPS, cs_mode, _canon_mips, lang, delay_slot=True)
    if t.startswith(("powerpc64", "ppc64")):
        little = "le" in t.split("-")[0]
        cs_mode = cs.CS_MODE_64 | (cs.CS_MODE_LITTLE_ENDIAN if little else cs.CS_MODE_BIG_ENDIAN)
        lang = f"PowerPC:{'LE' if little else 'BE'}:64:default"
        # The default PowerPC language has no VSX; A2ALT decodes it.
        alt = f"PowerPC:{'LE' if little else 'BE'}:64:A2ALT"
        return _ArchSpec("ppc64", cs.CS_ARCH_PPC, cs_mode, _canon_ppc, lang, alt)
    return None


# ---------------------------------------------------------------------------
# Oracle
# ---------------------------------------------------------------------------

_DIRECTION_BY_ACCESS = {1: "read", 2: "write", 3: "read-write"}


@dataclass
class Disagreement:
    category: str
    detail: str


@dataclass
class Oracle:
    """Compare parsed instructions with capstone, and with p-code where capstone is blind."""

    spec: _ArchSpec
    _cs: Any = field(default=None, repr=False)
    _pcode: Any = field(default=None, repr=False)
    _pcode_alt: Any = field(default=None, repr=False)

    def __post_init__(self) -> None:
        self._cs = capstone.Cs(self.spec.cs_arch, self.spec.cs_mode)
        self._cs.detail = True
        if self.spec.pcode_lang:
            self._pcode = pypcode.Context(self.spec.pcode_lang)
        if self.spec.pcode_fallback:
            self._pcode_alt = pypcode.Context(self.spec.pcode_fallback)

    def _keys(self, names: Any) -> set[str]:
        out = set()
        for n in names:
            k = self.spec.canon(n)
            if k is not None:
                out.add(k)
        return out

    def check(self, parsed: Any, raw: bytes, address: int) -> list[Disagreement]:
        """Return every way ``parsed`` disagrees with the oracles for these bytes."""
        found: list[Disagreement] = []
        if parsed.mnemonic in _PREFIX_RECORDS and self.spec.family == "x86":
            return found
        insns = list(self._cs.disasm(raw, address, 1))
        if not insns:
            found.append(Disagreement("cs-decode-failed", raw.hex()))
            return found
        ci = insns[0]
        if ci.size != len(raw):
            found.append(Disagreement("size", f"cs={ci.size} raw={len(raw)}"))
            return found
        if parsed.mnemonic in _SKIP_MNEMONICS:
            return found
        pcode_kind = None
        if self.spec.pcode_lang:
            groups = set(ci.groups)
            jumps = bool(
                groups & {capstone.CS_GRP_JUMP, capstone.CS_GRP_BRANCH_RELATIVE}
            )
            pcode_kind = self._check_pcode(parsed, raw, address, found, jumps)
        self._check_kind_and_target(parsed, ci, found, pcode_kind)
        if not self.spec.pcode_lang:
            self._check_cs_registers(parsed, ci, found)
        self._check_cs_memory(parsed, ci, found)
        return found

    # -- registers --------------------------------------------------------

    def _parsed_regs(self, parsed: Any) -> tuple[set[str], set[str]]:
        rd = self._keys(r.family for r in parsed.regs_read)
        wr = self._keys(r.family for r in parsed.regs_written)
        return rd, wr

    def _compare_regs(
        self, parsed: Any, o_rd: set[str], o_wr: set[str], found: list[Disagreement]
    ) -> None:
        p_rd, p_wr = self._parsed_regs(parsed)
        for label, extra in (
            ("extra-read", p_rd - o_rd),
            ("missing-read", o_rd - p_rd),
            ("extra-write", p_wr - o_wr),
            ("missing-write", o_wr - p_wr),
        ):
            for reg in sorted(extra):
                found.append(Disagreement(f"{label}:{_reg_class(reg)}", reg))

    def _check_cs_registers(self, parsed: Any, ci: Any, found: list[Disagreement]) -> None:
        try:
            rd, wr = ci.regs_access()
        except capstone.CsError:
            return
        o_rd = self._keys(ci.reg_name(r) for r in rd)
        o_wr = self._keys(ci.reg_name(r) for r in wr)
        self._compare_regs(parsed, o_rd, o_wr, found)

    def _check_pcode(
        self, parsed: Any, raw: bytes, address: int, found: list[Disagreement], jumps: bool
    ) -> str | None:
        """Compare registers and memory with p-code and return the p-code control kind."""
        data = raw
        count = 1
        if self.spec.delay_slot and parsed.extras.has_delay_slot:
            # Lift the branch with a nop in its delay slot so only the branch's own
            # registers are seen.
            data = raw + b"\x00\x00\x00\x00"
            count = 2
        tx = None
        error = ""
        used_alt = False
        for ctx in (self._pcode, self._pcode_alt):
            if ctx is None:
                continue
            try:
                tx = ctx.translate(data, address, max_instructions=count)
                used_alt = ctx is self._pcode_alt
                break
            except Exception as exc:
                error = type(exc).__name__
        if tx is None:
            found.append(Disagreement("pcode-failed", error))
            return None
        rd: set[str] = set()
        wr: set[str] = set()
        written_bytes: set[int] = set()
        loads: list[int] = []
        stores: list[int] = []
        kind = "other"
        ops = list(tx.ops)
        if count == 2:
            marks = [i for i, op in enumerate(ops) if op.opcode.name == "IMARK"]
            # Drop the nop's own ops; the branch's ops follow the second IMARK.
            if len(marks) == 2:
                ops = ops[: marks[0]] + ops[marks[1] + 1 :]
        for op in ops:
            name = op.opcode.name
            if name == "IMARK":
                continue
            if name in ("CALL", "CALLIND"):
                kind = "call"
            elif name == "RETURN":
                kind = "return"
            elif name in ("BRANCH", "CBRANCH", "BRANCHIND") and kind in ("other", "next"):
                kind = _pcode_branch_kind(op, address + len(raw))
            for vn in op.inputs:
                # A register the lifted ops wrote earlier is an intermediate,
                # not an input of the instruction.
                span = range(vn.offset, vn.offset + vn.size)
                if vn.space.name == "register" and not written_bytes.issuperset(span):
                    rd.add(vn.getRegisterName() or f"reg@{vn.offset:#x}")
            out = op.output
            if out is not None and out.space.name == "register":
                wr.add(out.getRegisterName() or f"reg@{out.offset:#x}")
                written_bytes.update(range(out.offset, out.offset + out.size))
            # Only LOAD and STORE in the ram space are memory accesses; Sleigh
            # also loads masks and tables from its own constant spaces.
            if name in ("LOAD", "STORE"):
                space = op.inputs[0].getSpaceFromConst()
                if space is None or space.name != "ram":
                    continue
            if name == "LOAD" and out is not None:
                loads.append(out.size)
            elif name == "STORE":
                stores.append(op.inputs[2].size)
        o_rd = self._keys(rd)
        o_wr = self._keys(wr)
        if self.spec.family == "ppc64" and kind == "call":
            # Ghidra reads r2 at a call to model the ELFv2 TOC save.
            o_rd.discard("r2")
        if kind == "next":
            # A branch to the next instruction is a real jump only when the
            # instruction is one (j .+4, bf .+4); isel and division-by-zero
            # checks branch there inside their own semantics.
            kind = "jump" if jumps else "other"
        if not used_alt:
            # The A2ALT language that decodes VSX drops the destination of
            # several VSX operations, so only its memory accesses are compared.
            self._compare_regs(parsed, o_rd, o_wr, found)
        explicit = [m for m in parsed.memory if not getattr(m, "address_unknown", False)]
        p_loads = sorted(
            m.width or 0 for m in explicit if m.direction in ("read", "read-write")
        )
        p_stores = sorted(
            m.width or 0 for m in explicit if m.direction in ("write", "read-write")
        )
        if sorted(loads) != p_loads or sorted(stores) != p_stores:
            split = sum(loads) == sum(p_loads) and sum(stores) == sum(p_stores)
            found.append(
                Disagreement(
                    "pcode-memory-split" if split else "pcode-memory",
                    f"pcode loads={sorted(loads)} stores={sorted(stores)} "
                    f"parsed loads={p_loads} stores={p_stores}",
                )
            )
        return kind

    # -- memory -----------------------------------------------------------

    def _check_cs_memory(self, parsed: Any, ci: Any, found: list[Disagreement]) -> None:
        cs_mem = [op for op in ci.operands if op.type == self.spec.cs_mem_op]
        if self.spec.family == "x86" and ci.mnemonic in ("lea", "nop"):
            return
        p_mem = [
            m
            for m in parsed.memory
            if not (m.base is not None and m.base.implicit)
            and not getattr(m, "tag_only", False)
        ]
        if self.spec.family == "arm32" and not cs_mem:
            return
        if self.spec.pcode_lang and not cs_mem:
            # capstone 5 gives no memory operand for several RISC-V and PowerPC
            # forms; the p-code LOAD/STORE comparison covers their count.
            return
        if len(cs_mem) != len(p_mem):
            if self.spec.family in ("x86", "aarch64", "riscv", "mips", "ppc64"):
                found.append(
                    Disagreement("mem-count", f"cs={len(cs_mem)} parsed={len(p_mem)}")
                )
            return
        for op, mem in zip(cs_mem, p_mem):
            base = self.spec.canon(ci.reg_name(op.mem.base)) if op.mem.base else None
            p_base = self.spec.canon(mem.base.family) if mem.base else None
            idx = None
            if self.spec.family in ("x86", "aarch64", "arm32") and op.mem.index:
                idx = self.spec.canon(ci.reg_name(op.mem.index))
            p_idx = self.spec.canon(mem.index.family) if mem.index else None
            if self.spec.family == "x86" and ci.reg_name(op.mem.base or 0) in ("rip", "eip"):
                want = (ci.address + ci.size + op.mem.disp) & ((1 << 64) - 1)
                got = mem.pc_relative_address
                if got != want:
                    found.append(Disagreement("pc-relative", f"cs={want:#x} parsed={got}"))
                continue
            if base != p_base or idx != p_idx:
                found.append(
                    Disagreement("base-index", f"cs=({base},{idx}) parsed=({p_base},{p_idx})")
                )
            disp = op.mem.disp
            if self.spec.family == "arm32" and getattr(op, "subtracted", False):
                disp = -disp
            post = getattr(mem, "writeback", "none") == "post"
            if not post and disp != mem.displacement:
                if (disp - mem.displacement) % (1 << 32) == 0:
                    found.append(Disagreement("disp-modulo", f"cs={disp} parsed={mem.displacement}"))
                else:
                    found.append(Disagreement("disp", f"cs={disp} parsed={mem.displacement}"))
            if self.spec.family == "x86":
                if idx is not None and op.mem.scale != mem.scale:
                    found.append(Disagreement("scale", f"cs={op.mem.scale} parsed={mem.scale}"))
                if op.size != (mem.width or 0):
                    found.append(Disagreement("width", f"cs={op.size} parsed={mem.width}"))
                direction = _DIRECTION_BY_ACCESS.get(op.access)
                if direction and direction != mem.direction:
                    got = getattr(mem.direction, "value", mem.direction)
                    found.append(Disagreement("direction", f"cs={direction} parsed={got}"))

    # -- kind and target ----------------------------------------------------

    def _check_kind_and_target(
        self, parsed: Any, ci: Any, found: list[Disagreement], pcode_kind: str | None
    ) -> None:
        groups = set(ci.groups)
        if pcode_kind is not None:
            cs_kind = pcode_kind
        elif capstone.CS_GRP_CALL in groups:
            cs_kind = "call"
        elif capstone.CS_GRP_RET in groups:
            cs_kind = "return"
        elif capstone.CS_GRP_JUMP in groups or capstone.CS_GRP_BRANCH_RELATIVE in groups:
            cs_kind = "jump"
        elif capstone.CS_GRP_INT in groups:
            cs_kind = "interrupt"
        else:
            cs_kind = "other"
        p_kind_map = {
            "indirect-call": "call",
            "indirect-jump": "jump",
            "cond-branch": "jump",
            "trap": "interrupt",
        }
        kind_value = str(getattr(parsed.kind, "value", parsed.kind))
        p_kind = p_kind_map.get(kind_value, kind_value)
        if cs_kind != p_kind:
            found.append(Disagreement(f"kind:{cs_kind}->{kind_value}", ""))
        paired = self.spec.family == "riscv" and parsed.mnemonic in ("jalr", "jr")
        # A RISC-V jalr/jr target comes from the auipc pairing pass, which a
        # single-instruction decode cannot see.
        if parsed.target is not None and cs_kind in ("call", "jump") and not paired:
            imms = {
                op.imm & ((1 << 64) - 1)
                for op in ci.operands
                if op.type == self.spec.cs_imm_op
            }
            # capstone gives RISC-V branch targets relative to the instruction.
            relative = (parsed.target - ci.address) & ((1 << 64) - 1)
            if imms and parsed.target not in imms and relative not in imms:
                found.append(
                    Disagreement(
                        "target", f"cs={sorted(hex(i) for i in imms)} parsed={parsed.target:#x}"
                    )
                )


# x86 prefix bytes that nyxstone prints as their own record.
_PREFIX_RECORDS = frozenset(
    {"lock", "rep", "repe", "repne", "data16", "cs", "ds", "es", "ss", "fs", "gs", "notrack"}
)
# Instructions whose operands are encoding padding and not accesses.
_SKIP_MNEMONICS = frozenset({"nop"})


def _pcode_branch_kind(op: Any, next_address: int) -> str:
    """Classify a p-code branch; a skip inside or just past the instruction is not one."""
    if op.opcode.name == "BRANCHIND":
        return "jump"
    target = op.inputs[0]
    # A relative p-code branch stays inside the instruction's own ops. A
    # branch to the next instruction is decided by the caller.
    if target.space.name == "const":
        return "other"
    if target.offset == next_address:
        return "next"
    return "jump"


def _reg_class(key: str) -> str:
    """Group a canonical register key into a coarse class for reporting."""
    for prefix, cls in (
        ("flags", "flags"),
        ("xmm", "vector"),
        ("v", "vector"),
        ("q", "vector"),
        ("z", "vector"),
        ("vs", "vector"),
        ("st", "x87"),
        ("cr", "cr"),
        ("xer", "xer"),
        ("hilo", "hilo"),
        ("fcsr", "fcsr"),
        ("fpscr", "fcsr"),
        ("mxcsr", "fcsr"),
        ("fp", "fp"),
        ("f", "fpr"),
    ):
        if key.startswith(prefix):
            return cls
    return "gpr"


def make_oracle(triple: str, mode: str | None = None) -> Oracle | None:
    """Build an oracle for ``triple`` (and ARM32 ``mode``), or None if unsupported."""
    spec = arch_spec(triple, mode)
    return Oracle(spec) if spec else None
