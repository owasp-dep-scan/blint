"""Evidence of deliberately obscured control flow in one function.

Three facts are read from the operand model and the block graph, each from
structure alone and never from a score.

``flattening``
    A dispatcher that dominates most of the function compares one state
    value (a register or a stack slot) with many constants, does nothing
    else on the way, and the blocks it dispatches to assign a new constant
    to that value on every path back.

``interpreter_dispatch``
    An indirect jump through a table indexed by a value read through a
    pointer that the code advances. Real interpreters, format printers and
    decoders have this shape, so it is a neutral fact about the function.

``opaque_predicates``
    A conditional branch that reads an unknown value and still has one
    outcome. The proof enumerates every assignment of the low bits of at
    most two unknowns. That is valid for every operand width because the
    operations admitted (add, subtract, multiply, the bitwise operations,
    left shift and the extensions) never carry information from a high bit
    to a lower one. A branch that cannot be proven is not reported.

The value domain of the memory-safety engine does not relate two uses of
one unknown (``x * (x + 1)`` is unknown there), so the predicate proof
keeps a small expression per register instead.

Only x86-64, i386 and AArch64 records are read. Every other architecture
gets no evidence, which says nothing about its control flow.
"""

from __future__ import annotations

import itertools

from blint.lib.flow_graph import FlowGraph
from blint.lib.memsafe.isa.model import (
    Instruction,
    InstructionKind,
    MemoryDirection,
    WritebackMode,
)

_X86 = frozenset({"x86_64", "i386"})
_ARCHES = _X86 | {"aarch64"}

# Bounds. A function past a bound is not analysed for that fact.
_MAX_BLOCKS = 20000
_MAX_LOOP_HEADERS = 8
_MAX_JUMP_SITES = 256
_MAX_PREDICATE_INSTRUCTIONS = 48
_MAX_PREDICATE_OPS = 24
_MAX_PROOF_BITS = 12
_MAX_PROOFS_PER_FUNCTION = 128
_INDEPENDENCE_SAMPLES = 8192
_MAX_REPORTED_PREDICATES = 64
_MAX_REPORTED_SITES = 16
MAX_SUMMARY_ENTRIES = 256

# Flattening thresholds.
_MIN_STATES = 4
_MIN_HANDLERS = 3
_MIN_DOMINATED_SHARE = 0.7
_MIN_ASSIGNING_SHARE = 2 / 3
# A resolved jump table smaller than this is a switch, not an opcode table.
_MIN_OPCODE_TABLE = 12

_INTERPRETER_NOTE = (
    "Table dispatch on a value read through an advancing pointer. "
    "Interpreters, format printers and decoders are written this way."
)

_FRAME_BASES = frozenset({"rsp", "rbp", "esp", "ebp", "sp", "x29", "fp"})
_CALL_KINDS = frozenset({InstructionKind.CALL, InstructionKind.INDIRECT_CALL})


# --------------------------------------------------------------------------
# Expressions
# --------------------------------------------------------------------------


_LEAF_OPERATIONS = frozenset({"c", "in", "load", "zext"})


_SERIALS = itertools.count()


class _Unnamed(int):
    """An identity for a value with no structural name.

    Its text is the same width for every value, so ordering locations by
    their text gives the same result on every run.
    """

    def __new__(cls):
        return super().__new__(cls, next(_SERIALS))

    def __repr__(self) -> str:
        return f"#{int(self):020d}"


class _Node:
    """One value: a constant, an unknown, a memory read or an operation.

    ``tainted`` says an unknown value went into it, which stays true when
    the operation cancels it (``x ^ x`` is the constant zero of an
    unknown).
    """

    __slots__ = ("args", "key", "name", "op", "size", "tainted", "value")

    def __init__(self, op, args=(), value=None, tainted=False, key=None):
        self.op = op
        self.args = args
        self.value = value
        size = 0 if op in _LEAF_OPERATIONS else 1
        renamed = False
        for arg in args:
            size += arg.size
            tainted = tainted or arg.tainted
            renamed = renamed or arg.name is not arg.key
        self.tainted = tainted
        self.size = size
        # A structural name, so two reads of one value compare equal. It is
        # bounded in depth: a deeper expression is named by identity.
        if key is None:
            if size <= _MAX_PREDICATE_OPS:
                key = (op, value, *[arg.key for arg in args])
            else:
                key = ("deep", _Unnamed())
        self.key = key
        # The name of the place a value came from: a read is named by its
        # address, so a field read twice is one location although its two
        # values may differ.
        if op == "load":
            self.name = ("load", args[0].name)
        elif renamed and size <= _MAX_PREDICATE_OPS:
            self.name = (op, value, *[arg.name for arg in args])
        else:
            self.name = key


_MASK64 = (1 << 64) - 1


def _const(value: int, tainted: bool = False) -> _Node:
    return _Node("c", value=value & _MASK64, tainted=tainted)


def _apply(op: str, a: int, b: int) -> int:
    if op == "add":
        return (a + b) & _MASK64
    if op == "sub":
        return (a - b) & _MASK64
    if op == "mul":
        return (a * b) & _MASK64
    if op == "and":
        return a & b
    if op == "or":
        return a | b
    if op == "xor":
        return a ^ b
    if op == "shl":
        return (a << b) & _MASK64 if b < 64 else 0
    if op == "shr":
        return a >> b if b < 64 else 0
    if op == "zext":
        return a & ((1 << b) - 1)
    if op == "sext":
        a &= (1 << b) - 1
        return (a - (1 << b)) & _MASK64 if a >> (b - 1) else a
    raise ValueError(op)


def _op(op: str, a: _Node, b: _Node) -> _Node:
    """A simplified binary operation."""
    if a.op == "c" and b.op == "c":
        return _const(_apply(op, a.value, b.value), a.tainted or b.tainted)
    if op in ("add", "mul", "and", "or", "xor") and a.op == "c":
        a, b = b, a
    if a.key == b.key:
        if op in ("sub", "xor"):
            return _const(0, a.tainted)
        if op in ("and", "or"):
            return a
    if b.op == "c":
        constant = b.value
        if constant == 0:
            if op in ("add", "sub", "or", "xor", "shl", "shr"):
                return a
            if op in ("and", "mul"):
                return b
        if op == "add" and a.op == "add" and a.args[1].op == "c":
            return _op("add", a.args[0], _const(a.args[1].value + constant))
        if op == "sub":
            return _op("add", a, _const(-constant, b.tainted))
    return _Node(op, (a, b))


def _extend(op: str, node: _Node, width: int) -> _Node:
    """``node`` cut to its low ``width`` bits, zero or sign extended."""
    if width >= 64:
        return node
    if node.op == "c":
        return _const(_apply(op, node.value, width), node.tainted)
    if op == "zext":
        if node.op == "zext" and node.args[1].value <= width:
            return node
        if node.op == "load" and node.value * 8 <= width:
            return node
    return _Node(op, (node, _const(width)))


def _constants(node: _Node, depth: int = 0) -> frozenset[int] | None:
    """The up to four constants ``node`` may be, or None."""
    if node.op == "c":
        return frozenset((node.value,))
    if depth > 6 or node.op in ("in", "load"):
        return None
    if node.op == "sel":
        parts = [_constants(arg, depth + 1) for arg in node.args]
        if None in parts:
            return None
        union = frozenset().union(*parts)
        return union if len(union) <= 4 else None
    left = _constants(node.args[0], depth + 1)
    right = _constants(node.args[1], depth + 1)
    if left is None or right is None:
        return None
    result = frozenset(_apply(node.op, a, b) for a in left for b in right)
    return result if len(result) <= 4 else None


def _select(a: _Node, b: _Node) -> _Node:
    """One of two values, chosen by a condition that is not tracked."""
    if a.key == b.key:
        return a
    # Two selects of the same two values may choose differently.
    return _Node("sel", (a, b), key=("sel", _Unnamed()))


# --------------------------------------------------------------------------
# Instruction transfer
# --------------------------------------------------------------------------


class _Machine:
    """Register and stack values over a run of records.

    A location is a register family, or the key of a memory address. A
    location nothing has written reads as an unknown named after it.
    """

    def __init__(
        self,
        arch: str,
        constants: dict | None = None,
        values: dict | None = None,
        forward: bool = True,
    ):
        self.arch = arch
        # A predicate proof reads nothing back from the stack that was not
        # computed: a slot holding a plain register or constant may be
        # volatile.
        self.forward = forward
        self.bits = 32 if arch == "i386" else 64
        self.constants = constants or {}
        self.values: dict = dict(values) if values else {}
        self.written: dict = {}  # location -> node, for the writes of this run
        self.flags: tuple | None = None
        self.epoch = 0  # memory and registers are renamed after a call

    def register(self, family: str) -> _Node:
        if family in ("xzr", "wzr"):
            return _const(0)
        node = self.values.get(family)
        if node is None:
            constant = self.constants.get(family)
            if constant is not None:
                return _const(constant)
            key = ("in", family, 0 if family in _FRAME_BASES else self.epoch)
            node = _Node("in", value=family, tainted=True, key=key)
            self.values[family] = node
        return node

    def read(self, use) -> _Node:
        node = self.register(use.family)
        if use.high_byte:
            return _Node("in", value=None, tainted=True, key=("in", _Unnamed()))
        if use.width and use.width < self.bits:
            return _extend("zext", node, use.width)
        return node

    def write(self, use, node: _Node) -> None:
        if not use.width or use.family in ("xzr", "wzr"):
            return
        if use.family in _FRAME_BASES:
            # A frame register keeps its name, so one slot has one key in
            # every block. Slots named after its old value are dropped.
            self._drop_slots(use.family)
            if not self.forward:
                self.values[use.family] = self.unknown()
            return
        if use.high_byte:
            node = _Node("in", value=None, tainted=True, key=("in", _Unnamed()))
        elif use.width < self.bits:
            if use.zero_extends or use.width >= 32:
                node = _extend("zext", node, use.width)
            else:
                old = self.register(use.family)
                mask = (1 << use.width) - 1
                node = _op(
                    "or",
                    _op("and", old, _const(~mask)),
                    _extend("zext", node, use.width),
                )
        self.values[use.family] = node
        self.written[use.family] = node

    def _drop_slots(self, base: str) -> None:
        for location in list(self.values):
            if isinstance(location, tuple):
                slot = _slot_offset(location[1])
                if slot and slot[0] == base:
                    del self.values[location]

    def unknown(self) -> _Node:
        return _Node("in", value=None, tainted=True, key=("in", _Unnamed()))

    def address(self, access) -> _Node | None:
        if access.segment or access.address_unknown or access.offset_subtract:
            return None
        if access.pc_relative_address is not None and access.index is None:
            return _const(access.pc_relative_address)
        node = _const(access.displacement)
        if access.base is not None:
            if access.base.family in ("rip", "pc"):
                return None
            node = _op("add", self.register(access.base.family), node)
        if access.index is not None:
            index = self.register(access.index.family)
            if access.shift_op in ("sxtw", "uxtw"):
                index = _extend("sext" if access.shift_op[0] == "s" else "zext", index, 32)
            if access.scale != 1:
                index = _op("mul", index, _const(access.scale))
            node = _op("add", node, index)
        return node

    def load(self, access) -> _Node:
        address = self.address(access)
        width = access.width
        if address is None or not width or width > 8:
            return self.unknown()
        location = ("mem", address.name)
        stored = self.values.get(location)
        if stored is None and location in self.constants:
            stored = _const(self.constants[location])
        if stored is None:
            # Each read is its own unknown. A stack slot keeps it until a
            # store or a call, so two reads with nothing in between are
            # one value; any other memory may change between reads.
            stored = _Node("load", (address,), value=width, tainted=True, key=("load", _Unnamed()))
            if _frame_slot(access):
                self.values[location] = stored
        if width < 8:
            stored = _extend("zext", stored, width * 8)
        if access.signed:
            stored = _extend("sext", stored, width * 8)
        return stored

    def store(self, access, node: _Node) -> None:
        address = self.address(access)
        frame = _frame_slot(access)
        if address is None or not frame:
            # A store through an unknown pointer may hit any slot.
            for location in [k for k in self.values if isinstance(k, tuple)]:
                del self.values[location]
            if address is None:
                return
        else:
            base, low = access.base.family, access.displacement
            high = low + (access.width or 16)
            for location in list(self.values):
                if isinstance(location, tuple):
                    key = location[1]
                    other = _slot_offset(key)
                    if other and other[0] == base and low - 8 < other[1] < high:
                        del self.values[location]
        location = ("mem", address.name)
        if access.width and access.width < 8:
            node = _extend("zext", node, access.width * 8)
        self.values.pop(location, None)
        if access.width and access.width <= 8 and (self.forward or node.size):
            self.values[location] = node
        self.written[location] = node

    def forget(self) -> None:
        """Drop what a call may change. The frame registers keep their values."""
        self.values = {k: v for k, v in self.values.items() if k in _FRAME_BASES}
        self.flags = None
        self.epoch += 1

    # ------------------------------------------------------------------

    def step(self, record: Instruction) -> None:
        """Apply one record. Anything not modelled writes unknowns."""
        if not record.parsed or record.kind in _CALL_KINDS:
            self.forget()
            return
        if record.kind != InstructionKind.OTHER:
            return
        mnemonic = record.mnemonic.lower()
        if mnemonic.startswith(("syscall", "svc", "int ")):
            self.forget()
            return
        handler = self._x86 if self.arch in _X86 else self._a64
        previous = self.flags
        if any(not use.width for use in record.regs_written):
            self.flags = None
        if not handler(record, mnemonic, previous):
            for use in record.regs_written:
                self.write(use, self.unknown())
            for access in record.memory:
                if access.direction in (MemoryDirection.WRITE, MemoryDirection.READ_WRITE):
                    self.store(access, self.unknown())
        for access in record.memory:
            self._writeback(access)

    def _writeback(self, access) -> None:
        if access.writeback == WritebackMode.NONE or access.base is None:
            return
        family = access.base.family
        if family in _FRAME_BASES:
            self._drop_slots(family)
            return
        if access.writeback_offset is None:
            self.values[family] = self.written[family] = self.unknown()
            return
        node = _op("add", self.register(family), _const(access.writeback_offset))
        self.values[family] = self.written[family] = node

    def _operands(self, record: Instruction) -> list:
        """The registers read as data, in operand order."""
        address = {
            use.family
            for access in record.memory
            for use in (access.base, access.index)
            if use is not None
        }
        return [use for use in record.regs_read if use.width and use.family not in address]

    def _x86(self, record: Instruction, mnemonic: str, previous) -> bool:
        writes = [use for use in record.regs_written if use.width]
        reads = [use for use in record.regs_read if use.width and not use.implicit]
        memory = record.memory[0] if len(record.memory) == 1 else None
        if record.memory and memory is None:
            return False
        immediate = record.immediates[-1].value if record.immediates else None
        data = self._operands(record)

        if mnemonic == "lea":
            address = record.address_operand
            if address is None or len(writes) != 1:
                return False
            node = self.address(address)
            if node is None:
                return False
            self.write(writes[0], node)
            return True
        if mnemonic in ("mov", "movabs", "movzx", "movsx", "movsxd"):
            if memory is not None and memory.direction == MemoryDirection.READ:
                if len(writes) != 1:
                    return False
                node = self.load(memory)
                if mnemonic in ("movsx", "movsxd"):
                    node = _extend("sext", node, (memory.width or 8) * 8)
                self.write(writes[0], node)
                return True
            if memory is not None:
                if immediate is not None:
                    self.store(memory, _const(immediate))
                    return True
                source = [
                    u for u in reads if memory.base is None or u.family != memory.base.family
                ]
                if not source:
                    source = reads[-1:]
                if not source:
                    return False
                self.store(memory, self.read(source[-1]))
                return True
            if len(writes) != 1:
                return False
            if immediate is not None and not data:
                self.write(writes[0], _const(immediate))
                return True
            node = self.read(data[0]) if data else self.read(writes[0])
            if mnemonic in ("movsx", "movsxd"):
                node = _extend("sext", node, (data[0] if data else writes[0]).width)
            self.write(writes[0], node)
            return True
        if mnemonic == "cdqe":
            self.write(writes[0], _extend("sext", self.register("rax"), 32))
            return True
        if mnemonic.startswith("set"):
            node = _select(_const(1), _const(0))
            if memory is not None:
                self.store(memory, node)
            elif len(writes) == 1:
                self.write(writes[0], node)
            else:
                return False
            return True
        if mnemonic.startswith("cmov"):
            if len(writes) != 1:
                return False
            if memory is not None:
                other = self.load(memory)
            else:
                others = [u for u in data if u.family != writes[0].family]
                if not others:
                    return True
                other = self.read(others[0])
            self.flags = previous
            self.write(writes[0], _select(self.read(writes[0]), other))
            return True

        operation = {
            "add": "add",
            "sub": "sub",
            "and": "and",
            "or": "or",
            "xor": "xor",
            "imul": "mul",
            "shl": "shl",
            "sal": "shl",
            "shr": "shr",
            "cmp": "sub",
            "test": "and",
            "inc": "add",
            "dec": "sub",
            "neg": "sub",
            "not": "xor",
        }.get(mnemonic)
        if operation is None or len(writes) > 1:
            return False
        compare = mnemonic in ("cmp", "test")
        width = None
        if memory is not None:
            width = (memory.width or 0) * 8
            memory_value = self.load(memory)
        if compare:
            if memory is not None:
                if immediate is not None:
                    a, b = memory_value, _const(immediate)
                elif data:
                    b_first = bool(reads) and reads[0].family == data[-1].family
                    value = self.read(data[-1])
                    a, b = (value, memory_value) if b_first else (memory_value, value)
                else:
                    return False
            elif not data:
                return False
            else:
                width = data[0].width
                a = self.read(data[0])
                if immediate is not None:
                    b = _const(immediate)
                else:
                    b = self.read(data[-1])
        elif mnemonic in ("inc", "dec", "neg", "not"):
            if memory is not None:
                a = memory_value
            else:
                width = writes[0].width
                a = self.read(writes[0])
            b = _const(-1 if mnemonic == "not" else 1)
            if mnemonic == "neg":
                a, b = _const(0), a
        elif mnemonic == "imul" and immediate is not None:
            if len(writes) != 1:
                return False
            width = writes[0].width
            a = memory_value if memory is not None else self.read(data[0] if data else writes[0])
            b = _const(immediate)
        elif mnemonic == "imul" and not writes:
            return False
        elif memory is not None and memory.direction != MemoryDirection.READ:
            a = memory_value
            if immediate is not None:
                b = _const(immediate)
            elif data:
                b = self.read(data[-1])
            else:
                b = _const(1)
        else:
            if len(writes) != 1:
                return False
            destination = writes[0]
            width = destination.width
            if memory is not None:
                a, b = self.read(destination), memory_value
            elif immediate is not None:
                a, b = self.read(destination), _const(immediate)
            elif operation in ("shl", "shr"):
                if data and len(data) > 1:
                    return False
                a, b = self.read(destination), _const(1)
                if len(record.regs_read) > 1 and any(u.family == "rcx" for u in record.regs_read):
                    return False
            else:
                others = [u for u in data if u.family != destination.family]
                if not others and operation in ("xor", "sub"):
                    # The zeroing idiom reads nothing.
                    self.write(destination, _const(0))
                    self.flags = ("result", _const(0), None, width)
                    return True
                a = self.read(destination)
                b = self.read(others[0]) if others else a
        if b.op == "c" and (
            (
                operation == "or"
                and b.value & ((1 << (width or 64)) - 1) == (1 << (width or 64)) - 1
            )
            or (operation in ("and", "mul") and b.value == 0)
        ):
            a = _const(0)  # sets a constant whatever the register held
        result = _op(operation, a, b)
        if operation == "sub" and mnemonic in ("cmp", "sub"):
            self.flags = ("cmp", a, b, width)
        elif mnemonic != "imul":
            self.flags = ("result", result, None, width)
        if mnemonic == "not":
            self.flags = previous
        if not compare:
            if memory is not None and memory.direction != MemoryDirection.READ:
                self.store(memory, result)
            elif len(writes) == 1:
                self.write(writes[0], result)
        return True

    def _a64_source(self, record: Instruction, node: _Node) -> _Node:
        """``node`` after the shift or extend on the last register operand."""
        shift = record.extras.operand_shift
        if not shift:
            return node
        operation, amount = shift
        if operation in ("uxtb", "uxth", "uxtw", "sxtb", "sxth", "sxtw"):
            width = {"b": 8, "h": 16, "w": 32}[operation[-1]]
            node = _extend("sext" if operation[0] == "s" else "zext", node, width)
            operation = "lsl"
        if operation == "lsl":
            return _op("shl", node, _const(amount))
        return self.unknown()

    def _a64_number(self, number: int, width: int) -> _Node:
        node = self.register(f"x{number}")
        return _extend("zext", node, width)

    def _a64(self, record: Instruction, mnemonic: str, previous) -> bool:
        writes = [use for use in record.regs_written if use.width]
        memory = record.memory[0] if len(record.memory) == 1 else None
        immediate = record.immediates[-1].value if record.immediates else None
        if record.memory:
            if memory is None or mnemonic.startswith(("ldp", "stp", "ldx", "stx", "lda", "stl")):
                return False
            if mnemonic.startswith("ld"):
                updated = memory.base.family if memory.writeback != WritebackMode.NONE else None
                data = [u for u in writes if u.family != updated]
                if len(data) != 1:
                    return False
                self.write(data[0], self.load(memory))
                return True
            if mnemonic.startswith("st"):
                data = [u for u in record.regs_read if u.width]
                if not data:
                    return False
                self.store(memory, self.read(data[0]))
                return True
            return False
        reads = [use for use in record.regs_read if use.width and use.family != "pc"]
        width = writes[0].width if writes else (reads[0].width if reads else 64)

        if mnemonic in ("adr", "adrp"):
            target = record.pc_relative_target
            if record.immediates and record.immediates[-1].resolved_address is not None:
                target = record.immediates[-1].resolved_address
            if target is None or len(writes) != 1:
                return False
            self.write(writes[0], _const(target))
            return True
        if mnemonic in ("cset", "csetm"):
            self.flags = previous
            self.write(writes[0], _select(_const(1 if mnemonic == "cset" else -1), _const(0)))
            return True
        if mnemonic == "movk":
            shift = record.extras.operand_shift
            amount = shift[1] if shift else 0
            old = self.register(writes[0].family)
            cleared = _op("and", old, _const(~(0xFFFF << amount)))
            self.write(writes[0], _op("or", cleared, _const((immediate & 0xFFFF) << amount)))
            return True
        if mnemonic in ("mov", "movz", "movn"):
            if len(writes) != 1:
                return False
            if immediate is not None:
                shift = record.extras.operand_shift
                value = immediate << (shift[1] if shift else 0)
                self.write(writes[0], _const(~value if mnemonic == "movn" else value))
            else:
                self.write(writes[0], self.read(reads[0]) if reads else _const(0))
            return True
        if not reads and mnemonic not in ("cmp", "cmn", "tst"):
            return False
        a = self.read(reads[0]) if reads else _const(0)
        if mnemonic in ("mvn", "neg", "negs"):
            a = self._a64_source(record, a)
            if mnemonic == "mvn":
                result = _op("xor", a, _const(-1))
            else:
                result = _op("sub", _const(0), a)
                if mnemonic == "negs":
                    self.flags = ("cmp", _const(0), a, width)
            self.write(writes[0], result)
            return True
        if mnemonic in ("sxtw", "sxtb", "sxth", "uxtb", "uxth", "uxtw"):
            source_width = {"b": 8, "h": 16, "w": 32}[mnemonic[-1]]
            self.write(
                writes[0], _extend("sext" if mnemonic[0] == "s" else "zext", a, source_width)
            )
            return True
        if mnemonic in ("csel", "csinc", "csinv", "csneg", "cinc", "cinv", "cneg"):
            b = self.read(reads[-1])
            if mnemonic in ("csinc", "cinc"):
                b = _op("add", b, _const(1))
            elif mnemonic in ("csinv", "cinv"):
                b = _op("xor", b, _const(-1))
            elif mnemonic in ("csneg", "cneg"):
                b = _op("sub", _const(0), b)
            self.flags = previous
            self.write(writes[0], _select(a, b))
            return True

        if immediate is not None:
            shift = record.extras.operand_shift
            if shift and shift[0] != "lsl":
                return False
            b = _const(immediate << (shift[1] if shift else 0))
        else:
            b = self._a64_source(
                record, self.read(reads[-1]) if len(reads) < 3 else self.read(reads[1])
            )
        if mnemonic in ("madd", "msub", "mneg", "mul"):
            if mnemonic == "mul":
                result = _op("mul", a, b)
            elif mnemonic == "mneg":
                result = _op("sub", _const(0), _op("mul", a, b))
            else:
                # A register read twice is listed once, so the three
                # sources are taken from the encoding.
                if len(record.bytes) != 4:
                    return False
                word = int.from_bytes(record.bytes, "little")
                first, second, addend = (
                    _const(0) if number == 31 else self._a64_number(number, width)
                    for number in ((word >> 5) & 31, (word >> 16) & 31, (word >> 10) & 31)
                )
                product = _op("mul", first, second)
                result = _op("add" if mnemonic == "madd" else "sub", addend, product)
            self.write(writes[0], result)
            return True
        base = {
            "add": "add",
            "adds": "add",
            "cmn": "add",
            "sub": "sub",
            "subs": "sub",
            "cmp": "sub",
            "and": "and",
            "ands": "and",
            "tst": "and",
            "orr": "or",
            "eor": "xor",
            "orn": "or",
            "bic": "and",
            "bics": "and",
            "eon": "xor",
            "lsl": "shl",
            "lsr": "shr",
        }.get(mnemonic)
        if base is None:
            return False
        if mnemonic in ("cmp", "cmn", "tst"):
            width = reads[0].width if reads else 64
        if mnemonic in ("orn", "bic", "bics", "eon"):
            b = _op("xor", b, _const(-1))
        if base in ("shl", "shr") and b.op != "c":
            return False
        result = _op(base, a, b)
        if mnemonic in ("cmp", "subs"):
            self.flags = ("cmp", a, b, width)
        elif mnemonic in ("tst", "ands", "bics", "adds", "cmn"):
            self.flags = ("result", result, None, width)
        if mnemonic not in ("cmp", "cmn", "tst") and writes:
            self.write(writes[0], result)
        return True


def _frame_slot(access) -> bool:
    return (
        access.base is not None
        and access.index is None
        and not access.segment
        and access.base.family in _FRAME_BASES
    )


def _slot_offset(key: tuple) -> tuple[str, int] | None:
    """``(base register, offset)`` of an address key built from a register."""
    if key[0] == "in":
        return key[1], 0
    if key[0] == "add" and key[2][0] == "in" and key[3][0] == "c":
        offset = key[3][1]
        return key[2][1], offset - (1 << 64) if offset >> 63 else offset
    return None


def _condition_of(record: Instruction) -> str | None:
    """The condition a conditional branch tests, in one spelling per meaning."""
    mnemonic = record.mnemonic.lower()
    if record.arch in _X86:
        return {
            "je": "eq",
            "jz": "eq",
            "jne": "ne",
            "jnz": "ne",
            "jb": "lo",
            "jc": "lo",
            "jae": "hs",
            "jnc": "hs",
            "jbe": "ls",
            "ja": "hi",
            "jl": "lt",
            "jge": "ge",
            "jle": "le",
            "jg": "gt",
            "js": "mi",
            "jns": "pl",
        }.get(mnemonic)
    if mnemonic in ("cbz", "cbnz", "tbz", "tbnz"):
        return mnemonic
    condition = record.extras.condition or (mnemonic[2:] if mnemonic.startswith("b.") else None)
    return {"cc": "lo", "cs": "hs"}.get(condition, condition)


def _tested(machine: _Machine, record: Instruction) -> tuple | None:
    """``(condition, kind, a, b, width)`` of the branch ending a run."""
    condition = _condition_of(record)
    if condition is None:
        return None
    if condition in ("cbz", "cbnz", "tbz", "tbnz"):
        reads = [use for use in record.regs_read if use.width and use.family != "pc"]
        if len(reads) != 1:
            return None
        node = machine.read(reads[0])
        width = reads[0].width
        if condition[0] == "t":
            if len(record.immediates) < 2:
                return None
            node = _op("and", node, _const(1 << record.immediates[0].value))
            width = 64
        return ("ne" if condition.endswith("nz") else "eq"), "result", node, None, width
    if machine.flags is None:
        return None
    kind, a, b, width = machine.flags
    if not width:
        return None
    return condition, kind, a, b, width


# --------------------------------------------------------------------------
# Graph
# --------------------------------------------------------------------------


class _Graph(FlowGraph):
    """The block graph with the records of each block."""

    def __init__(self, records: list[Instruction], cfg: dict):
        super().__init__(records, cfg)
        self.blocks = [records[begin:end] for begin, end in self.bounds]

    def loop_headers(self) -> dict[int, list[int]]:
        headers: dict[int, list[int]] = {}
        for node in self.order:
            for child in self.successors[node]:
                if self.dominates(child, node):
                    headers.setdefault(child, []).append(node)
        return headers

    def natural_loop(self, header: int, latches: list[int]) -> set[int]:
        body = {header}
        stack = [latch for latch in latches if latch != header]
        while stack:
            node = stack.pop()
            if node in body or not self.dominates(header, node):
                continue
            body.add(node)
            stack.extend(self.predecessors[node])
        return body

    def evaluate(
        self, nodes: list[int], arch: str, constants: dict, fresh: int | None = None
    ) -> dict[int, _Machine]:
        """One machine per block, in ``nodes`` order.

        A block starts from what its predecessors agree on when all of
        them were evaluated first, and from nothing otherwise.
        """
        machines: dict[int, _Machine] = {}
        for node in nodes:
            preds = self.predecessors[node]
            values: dict = {}
            flags = None
            if node not in (fresh, 0) and preds and all(p in machines for p in preds):
                values = machines[preds[0]].values
                if len(preds) == 1:
                    flags = machines[preds[0]].flags
                elif len(preds) <= 16:
                    values = _join([machines[p].values for p in preds])
                else:
                    values = {}
            machine = _Machine(arch, constants, values)
            machine.flags = flags
            for record in self.blocks[node]:
                machine.step(record)
            machines[node] = machine
        return machines


def _join(states: list[dict]) -> dict:
    first = states[0]
    joined = {}
    for location, node in first.items():
        others = [state.get(location) for state in states[1:]]
        if any(other is None for other in others):
            continue
        if all(other.key == node.key for other in others):
            joined[location] = node
            continue
        sets = [_constants(value) for value in (node, *others)]
        if None in sets:
            continue
        union = sorted(frozenset().union(*sets))
        if len(union) <= 4:
            merged = _const(union[0])
            for value in union[1:]:
                merged = _select(merged, _const(value))
            joined[location] = merged
    return joined


def _constant_locations(graph: _Graph, local: dict[int, _Machine]) -> dict:
    """Registers and stack slots every writing block leaves holding one same constant.

    Compilers build a constant once, ahead of the loop that compares or
    stores it, and unoptimised code keeps it on the stack.
    """
    seen: dict = {}
    # A constant built ahead of its uses is written in a block that
    # dominates most of the function. One written on a single path says
    # nothing about the other paths.
    leading: set = set()
    for node in graph.order:
        # An epilogue restores the registers it saved.
        if not graph.successors[node]:
            continue
        for location, value in local[node].written.items():
            if isinstance(location, tuple):
                slot = _slot_offset(location[1])
                if slot is None or slot[0] not in _FRAME_BASES:
                    continue
            constant = value.value if value.op == "c" else None
            if seen.setdefault(location, constant) != constant:
                seen[location] = None
            if 2 * graph.dominated_count(node) >= len(graph.order):
                leading.add(location)
    return {
        location: value
        for location, value in seen.items()
        if value is not None and location in leading and location not in _FRAME_BASES
    }


# --------------------------------------------------------------------------
# Flattening
# --------------------------------------------------------------------------


def _location_of(node: _Node) -> tuple | str | None:
    """The register or memory location an unknown value was read from."""
    while node.op in ("zext", "sext"):
        node = node.args[0]
    if node.op == "in":
        return node.value
    if node.op == "load":
        return "mem", node.args[0].name
    return None


def _offset_location(node: _Node) -> tuple[tuple | str | None, int]:
    """``(location, offset)`` for a value that is a location plus a constant."""
    offset = 0
    for _ in range(4):
        if node.op in ("zext", "sext"):
            node = node.args[0]
        elif node.op == "add" and node.args[1].op == "c":
            offset += node.args[1].value
            node = node.args[0]
        else:
            break
    return _location_of(node), offset


def _state_compare(graph: _Graph, machine: _Machine, node: int, tables: dict) -> tuple | None:
    """``(location, constants)`` when the block dispatches on a location."""
    last = graph.blocks[node][-1]
    if last.kind == InstructionKind.COND_BRANCH:
        tested = _tested(machine, last)
        if tested is None:
            return None
        condition, kind, a, b, width = tested
        if kind == "cmp":
            if b.op != "c":
                return None
            constant = b.value
        elif condition in ("eq", "ne"):
            constant = 0
        else:
            return None
        location, offset = _offset_location(a)
        if location is None:
            return None
        value = (constant - offset) & ((1 << width) - 1)
        equality = condition in ("eq", "ne")
        return location, frozenset((value,)) if equality else frozenset()
    if last.kind == InstructionKind.INDIRECT_JUMP and last.address in tables:
        # The bound check just above names the selector.
        preds = graph.predecessors[node]
        if len(preds) == 1:
            guard = graph.blocks[preds[0]][-1]
            if guard.kind == InstructionKind.COND_BRANCH:
                return "table", tables[last.address]
    return None


def _describe_location(location, arch: str) -> dict:
    if isinstance(location, str):
        return {"kind": "register", "register": location}
    slot = _slot_offset(location[1])
    if slot and slot[0] in _FRAME_BASES:
        return {"kind": "stack", "base": slot[0], "offset": slot[1]}
    return {"kind": "memory"}


def _state_locations(start, loop: set[int], machines: dict) -> set:
    """``start`` and every location copied into it inside the loop."""
    locations = {start}
    for _ in range(4):
        added = False
        for node in loop:
            for location, value in machines[node].written.items():
                if location in locations:
                    source = _location_of(value)
                    if source is not None and source not in locations and len(locations) < 8:
                        locations.add(source)
                        added = True
        if not added:
            break
    return locations


def _flattening_at(
    graph: _Graph, header: int, latches: list[int], arch: str, constants: dict, tables: dict
) -> dict | None:
    dominated = graph.dominated_count(header)
    if dominated < _MIN_HANDLERS * 2 or dominated < _MIN_DOMINATED_SHARE * len(graph.order):
        return None
    loop = graph.natural_loop(header, latches)
    ordered = sorted(loop, key=graph.number.__getitem__)
    machines = graph.evaluate(ordered, arch, constants, fresh=header)
    compares = {}
    table_blocks = set()
    for node in ordered:
        found = _state_compare(graph, machines[node], node, tables)
        if found is None:
            continue
        if found[0] == "table":
            table_blocks.add(node)
        else:
            compares[node] = found
    # A table jump dispatches on whatever its bound check compared.
    case_values: dict = {}
    for node in table_blocks:
        guard = graph.predecessors[node][0]
        if guard in compares:
            location = compares[guard][0]
            case_values.setdefault(location, set()).update(
                range(tables[graph.blocks[node][-1].address])
            )
    by_location: dict = {}
    for location, values in compares.values():
        by_location.setdefault(location, set()).update(values)
    for location, values in case_values.items():
        by_location[location].update(values)
    if not by_location:
        return None
    best = max(by_location, key=lambda key: (len(by_location[key]), repr(key)))
    locations = _state_locations(best, loop, machines)
    # Only compares on the state count: a register that holds the next
    # state on one path may hold a byte of input on another.
    states = by_location[best]
    if len(states) < _MIN_STATES:
        return None

    def has_call(node: int) -> bool:
        return any(record.kind in _CALL_KINDS for record in graph.blocks[node])

    assigned: dict[int, set[int]] = {}
    for node in loop:
        for location, value in machines[node].written.items():
            if location in locations:
                found = _constants(value)
                if found is not None:
                    assigned.setdefault(node, set()).update(v & 0xFFFFFFFF for v in found)
    dispatch = {
        node for node, (location, _) in compares.items() if location == best and not has_call(node)
    }
    dispatch |= {
        node
        for node in table_blocks
        if graph.predecessors[node][0] in dispatch and not has_call(node)
    }
    # Blocks that only move the state on the way to the next compare.
    for node in reversed(ordered):
        if node in dispatch or node in assigned or len(graph.successors[node]) != 1:
            continue
        if graph.successors[node][0] not in dispatch or len(graph.blocks[node]) > 8:
            continue
        preds = graph.predecessors[node]
        if node != header and not (len(preds) == 1 and preds[0] in dispatch):
            continue
        if not has_call(node):
            dispatch.add(node)
    if header not in dispatch:
        return None
    # A compiler may thread one case into its own copy of the compare
    # tree, so compares the header does not lead to count as well.
    region = dispatch
    entries = sorted({c for node in region for c in graph.successors[node]} - region)
    handlers = [
        entry
        for entry in entries
        if entry in loop
        and all(p in region or graph.dominates(entry, p) for p in graph.predecessors[entry])
    ]
    if len(handlers) < _MIN_HANDLERS:
        return None
    # The blocks on the way back that no single handler owns only join:
    # an input loop tests its condition or reads its next item there.
    owned: set[int] = set()
    for entry in handlers:
        stack = [entry]
        while stack:
            node = stack.pop()
            if node not in owned and node in loop and graph.dominates(entry, node):
                owned.add(node)
                stack.extend(graph.successors[node])
    for node in loop - region - owned:
        # A compiler may thread one case straight into the next; such a
        # block assigns the state itself.
        if node not in assigned and (
            has_call(node) or graph.blocks[node][-1].kind == InstructionKind.COND_BRANCH
        ):
            return None

    # Blocks that reach the dispatcher again without assigning the state.
    silent: set[int] = set()
    stack = list(region)
    while stack:
        for pred in graph.predecessors[stack.pop()]:
            if pred not in region and pred not in silent and pred not in assigned and pred in loop:
                silent.add(pred)
                stack.append(pred)
    assigning = [entry for entry in handlers if entry not in silent]
    if len(assigning) < _MIN_HANDLERS or len(assigning) < _MIN_ASSIGNING_SHARE * len(handlers):
        return None
    written = set()
    for node, found in assigned.items():
        if node not in region:
            written |= found
    if len(written & {value & 0xFFFFFFFF for value in states}) < _MIN_HANDLERS:
        return None

    stack_slots = sorted(
        (loc for loc in locations if _describe_location(loc, arch)["kind"] == "stack"), key=repr
    )
    reported = stack_slots[0] if stack_slots else best
    return {
        "header": hex(graph.blocks[header][0].address),
        "state": _describe_location(reported, arch),
        "state_count": len(states),
        "handler_count": len(handlers),
        "block_share": round(dominated / len(graph.order), 2),
    }


def _find_flattening(graph: _Graph, arch: str, constants: dict, tables: dict) -> dict | None:
    decisions = sum(
        1 for block in graph.blocks if block[-1].kind == InstructionKind.COND_BRANCH
    ) + sum(tables.values())
    if len(graph.blocks) < 6 or decisions < _MIN_HANDLERS:
        return None
    headers = graph.loop_headers()
    ranked = sorted(headers, key=lambda h: (-graph.dominated_count(h), h))[:_MAX_LOOP_HEADERS]
    for header in ranked:
        found = _flattening_at(graph, header, headers[header], arch, constants, tables)
        if found:
            return found
    return None


# --------------------------------------------------------------------------
# Interpreter dispatch
# --------------------------------------------------------------------------


def _walk(node: _Node, limit: int = 64):
    stack = [node]
    while stack and limit:
        limit -= 1
        current = stack.pop()
        yield current
        stack.extend(current.args)


def _terms(node: _Node, out: list, depth: int = 0) -> list:
    if node.op == "add" and depth < 4:
        for arg in node.args:
            _terms(arg, out, depth + 1)
    else:
        out.append(node)
    return out


def _opcode_index(load: _Node) -> tuple[int | None, _Node] | None:
    """``(table address, index)`` when ``load`` reads a scaled table entry."""
    terms = _terms(load.args[0], [])
    width = load.value
    constant = 0
    known = False
    rest = []
    for term in terms:
        if term.op == "c":
            constant += term.value
            known = True
        else:
            rest.append(term)
    for position, term in enumerate(rest):
        scaled = (term.op == "mul" and term.args[1].op == "c" and term.args[1].value == width) or (
            term.op == "shl" and term.args[1].op == "c" and 1 << term.args[1].value == width
        )
        if scaled and len(rest) <= 2:
            table = constant & _MASK64 if known and len(rest) == 1 else None
            return table, term.args[0]
        if width == 1 and len(rest) == 1 and known and position == 0:
            return constant & _MASK64, term
    return None


def _fetch_locations(index: _Node) -> set:
    """The locations that address the loads the table index was read through."""
    found: set = set()
    for node in _walk(index):
        if node.op != "load" or node.value > 4:
            continue
        for term in _terms(node.args[0], []):
            location = _location_of(term)
            if location is not None:
                found.add(location)
    return found


def _advanced_locations(machines: dict) -> set:
    """Locations moved forward by a small constant step somewhere."""
    advanced: set = set()
    for machine in machines.values():
        for location, value in machine.written.items():
            source, step = _offset_location(value)
            if source is not None and 0 < step <= 16:
                advanced.add(location)
                advanced.add(source)
    return advanced


def _jump_target(graph: _Graph, node: int, arch: str, constants: dict):
    """The target expressions of an indirect jump, over a few paths into it."""
    paths = [[node]]
    for _ in range(3):
        longer = []
        for path in paths:
            preds = graph.all_predecessors[path[0]][:4]
            extended = [[p, *path] for p in preds if p not in path]
            longer.extend(extended or [path])
        paths = longer[:6]
    for path in paths:
        # Longer paths first name more of the computation, shorter ones
        # survive a call further back.
        machine = _Machine(arch, constants)
        for block in path:
            for record in graph.blocks[block]:
                machine.step(record)
        jump = graph.blocks[node][-1]
        if jump.memory:
            yield machine.load(jump.memory[0])
        else:
            reads = [use for use in jump.regs_read if use.width]
            if len(reads) == 1:
                yield machine.read(reads[0])


def _in_cycle(graph: _Graph, node: int) -> bool:
    start = graph.blocks[node][0].address
    if any(graph.blocks[p][0].address > start for p in graph.all_predecessors[node]):
        return True
    seen: set[int] = set()
    stack = list(graph.successors[node])
    while stack:
        current = stack.pop()
        if current == node:
            return True
        if current not in seen:
            seen.add(current)
            stack.extend(graph.successors[current])
    return False


def _reentered(graph: _Graph, node: int) -> bool:
    """Whether the jump's block, or the run that falls into it, is re-entered."""
    for _ in range(4):
        if _in_cycle(graph, node):
            return True
        preds = graph.all_predecessors[node]
        if len(preds) != 1:
            break
        node = preds[0]
    return False


def _find_dispatch(
    graph: _Graph, arch: str, constants: dict, tables: dict, local: dict, addresses: dict
) -> dict | None:
    jumps = [
        node
        for node, block in enumerate(graph.blocks)
        if block[-1].kind == InstructionKind.INDIRECT_JUMP and block[-1].parsed
    ]
    if not jumps or len(jumps) > _MAX_JUMP_SITES:
        return None
    advanced: set | None = None
    sites = []
    for node in jumps:
        jump = graph.blocks[node][-1]
        if jump.address in tables and tables[jump.address] < _MIN_OPCODE_TABLE:
            continue
        for target in _jump_target(graph, node, arch, constants):
            match = None
            for load in _walk(target):
                if load.op != "load":
                    continue
                found = _opcode_index(load)
                if found is None:
                    continue
                locations = _fetch_locations(found[1])
                if not locations:
                    continue
                if advanced is None:
                    for other, block in enumerate(graph.blocks):
                        if other not in local:
                            local[other] = _Machine(arch)
                            for record in block:
                                local[other].step(record)
                    advanced = _advanced_locations(local)
                pointers = sorted(locations & advanced, key=repr)
                if pointers:
                    match = found[0], pointers[0]
                    break
            if match:
                table = addresses.get(jump.address, match[0])
                sites.append((node, jump.address, table, match[1]))
                break
    if not sites:
        return None
    if len(sites) == 1 and not _reentered(graph, sites[0][0]):
        return None
    sites.sort(key=lambda site: site[1])
    table = next((site[2] for site in sites if site[2] is not None), None)
    registers = sorted(site[3] for site in sites if isinstance(site[3], str))
    location = registers[0] if registers else sites[0][3]
    result = {
        "dispatch_count": len(sites),
        "dispatch_addresses": [hex(site[1]) for site in sites[:_MAX_REPORTED_SITES]],
        "virtual_pc": _describe_location(location, arch),
        "severity": "info",
        "note": _INTERPRETER_NOTE,
    }
    if table is not None:
        result["table_address"] = hex(table)
    return result


# --------------------------------------------------------------------------
# Opaque predicates
# --------------------------------------------------------------------------


def _bound_bits(node: _Node) -> int:
    """The number of low bits outside of which ``node`` is zero."""
    if node.op == "c":
        return node.value.bit_length()
    if node.op == "zext":
        return min(node.args[1].value, _bound_bits(node.args[0]))
    if node.op == "load":
        return node.value * 8
    if node.op == "and":
        return min(_bound_bits(node.args[0]), _bound_bits(node.args[1]))
    if node.op in ("or", "xor"):
        return max(_bound_bits(node.args[0]), _bound_bits(node.args[1]))
    return 64


def _compile(roots: tuple) -> tuple[list, int] | None:
    """``roots`` as a straight-line program over the unknowns.

    None when an operation can move information from a high bit down, when
    there are too many operations, or more than two unknowns.
    """
    program: list = []
    slots: dict = {}
    unknowns: list = []
    operations = 0

    def visit(node: _Node, depth: int) -> int | None:
        nonlocal operations
        slot = slots.get(node.key)
        if slot is not None:
            return slot
        if depth > 40:
            return None
        if node.op == "c":
            entry = ("c", node.value, 0)
        elif node.op in ("in", "load"):
            entry = ("in", len(unknowns), 0)
            unknowns.append(node.key)
            if len(unknowns) > 2:
                return None
        else:
            if node.op in ("sel", "shr"):
                return None
            if node.op == "shl" and node.args[1].op != "c":
                return None
            if node.op not in ("zext", "sext"):
                operations += 1
                if operations > _MAX_PREDICATE_OPS:
                    return None
            left = visit(node.args[0], depth + 1)
            right = visit(node.args[1], depth + 1)
            if left is None or right is None:
                return None
            entry = (node.op, left, right)
        program.append(entry)
        slots[node.key] = len(program) - 1
        return slots[node.key]

    outputs = []
    for root in roots:
        output = visit(root, 0)
        if output is None:
            return None
        outputs.append(output)
    program.append(("out", tuple(outputs), 0))
    return program, len(unknowns)


def _run(program: list, inputs: tuple) -> tuple:
    values = [0] * len(program)
    for index, (op, left, right) in enumerate(program):
        if op == "c":
            values[index] = left
        elif op == "in":
            values[index] = inputs[left]
        elif op == "out":
            return tuple(values[slot] for slot in left)
        else:
            values[index] = _apply(op, values[left], values[right])
    return ()


def _assignments(count: int, bits: int):
    """A few telling assignments first, then every one."""
    mask = (1 << bits) - 1
    probes = (0, 1, 2, 3, mask, 0x555 & mask)
    if count == 1:
        yield from ((p,) for p in probes)
        yield from ((a,) for a in range(1 << bits))
        return
    yield from ((a, b) for a in probes for b in probes)
    yield from ((a, b) for a in range(1 << bits) for b in range(1 << bits))


def _holds(condition: str, a: int, b: int, width: int) -> bool:
    mask = (1 << width) - 1
    a &= mask
    b &= mask
    sign = 1 << (width - 1)
    signed_a, signed_b = (a ^ sign) - sign, (b ^ sign) - sign
    if condition == "eq":
        return a == b
    if condition == "ne":
        return a != b
    if condition in ("lo", "hs"):
        return (a < b) == (condition == "lo")
    if condition in ("ls", "hi"):
        return (a <= b) == (condition == "ls")
    if condition in ("lt", "ge"):
        return (signed_a < signed_b) == (condition == "lt")
    if condition in ("le", "gt"):
        return (signed_a <= signed_b) == (condition == "le")
    if condition in ("mi", "pl"):
        return bool((a - b) & sign) == (condition == "mi")
    raise ValueError(condition)


def _sample(node: _Node, draw) -> int:
    """``node`` with a fresh value for every read of every unknown."""
    if node.op == "c":
        return node.value
    if node.op in ("in", "load"):
        return draw()
    return _apply(node.op, _sample(node.args[0], draw), _sample(node.args[1], draw))


def _needs_shared_unknown(condition: str, roots: tuple, width: int, bits: int) -> bool:
    """Whether the one outcome comes from two reads being the same value.

    A branch whose outcome stays put when every read of an unknown is
    given its own value is decided by the shape of one operand alone: a
    bit a shift or mask cleared, a range a narrow load cannot leave, a flag
    set just before it is tested. Compilers leave those behind.
    """
    state = 0x2545F4914F6CDD1D

    def draw() -> int:
        nonlocal state
        state = (state * 6364136223846793005 + 1442695040888963407) & _MASK64
        return state >> 17

    mask = (1 << bits) - 1
    seen = None
    for _ in range(_INDEPENDENCE_SAMPLES):
        values = [_sample(root, draw) for root in roots]
        if len(values) == 1:
            holds = not values[0] & mask
        else:
            holds = _holds(condition, values[0] & mask, values[1] & mask, width)
        if seen is None:
            seen = holds
        elif seen != holds:
            return True
    return False


def _sets_a_bit(node: _Node, bits: int) -> bool:
    """Whether ``node`` is an unknown with a constant bit set in it, ``x | 1``.

    The low ``bits`` of the unknown must reach the result. A constant
    written over the whole tested part of a register, as a byte move into
    ``al`` does, leaves no unknown to speak of.
    """
    while node.op == "zext":
        node = node.args[0]
    if node.op != "or" or not any(a.op == "c" and a.value for a in node.args):
        return False
    mask = (1 << bits) - 1
    return len({_sample(node, itertools.count(draw).__next__) & mask for draw in (0, 2)}) > 1


def prove_predicate(condition: str, kind: str, a: _Node, b: _Node | None, width: int):
    """``(taken, how)`` when every input gives one outcome, else None.

    ``kind`` is ``cmp`` for a comparison of ``a`` with ``b`` and ``result``
    for a test of ``a`` against zero (``b`` is None). Values that read no
    unknown are not predicates and give None.
    """
    if kind != "cmp":
        if condition not in ("eq", "ne"):
            return None
        b = _const(0)
    if not (a.tainted or b.tainted):
        return None
    # A register compared with itself is how a compiler spells a jump.
    if a.key == b.key and a.op in ("in", "load"):
        return None
    equality = condition in ("eq", "ne")
    if equality:
        tested = _op("sub", _extend("zext", a, width), _extend("zext", b, width))
        if tested.op == "c":
            zero = not tested.value & ((1 << width) - 1)
            return zero == (condition == "eq"), "identical operands cancel"
        # Sums and differences of unknowns reach every value.
        if not any(n.op in ("and", "or", "mul", "shl") for n in _walk(tested)):
            return None
        roots = (tested,)
    else:
        roots = (_extend("zext", a, width), _extend("zext", b, width))
    compiled = _compile(roots)
    if compiled is None:
        return None
    program, count = compiled
    if not count:
        return None
    bits = min(_MAX_PROOF_BITS // count, width)
    mask = (1 << bits) - 1
    if equality:
        # A value that fits the enumerated bits is known whole. A wider one
        # is only shown never to be zero, from its low bits.
        whole = bits >= width or _bound_bits(roots[0]) <= bits
        outcome = None
        for inputs in _assignments(count, bits):
            zero = not _run(program, inputs)[0] & mask
            if zero and not whole:
                return None
            if outcome is None:
                outcome = zero
            elif outcome != zero:
                return None
        taken = outcome == (condition == "eq")
        fact = "always zero" if outcome else "never zero"
        how = f"tested value is {fact}"
    else:
        if any(bits < width and _bound_bits(root) > bits for root in roots):
            return None
        outcome = None
        for inputs in _assignments(count, bits):
            left, right = _run(program, inputs)
            holds = _holds(condition, left & mask, right & mask, width)
            if outcome is None:
                outcome = holds
            elif outcome != holds:
                return None
        taken = outcome
        how = "comparison has one result"
    if not (equality and _sets_a_bit(roots[0], bits)):
        if sum(root.size for root in roots) > 4 * _MAX_PREDICATE_OPS:
            return None
        if not _needs_shared_unknown(condition, roots, width, bits):
            return None
    plural = "s" if count > 1 else ""
    return taken, f"{how} for every value of the low {bits} bits of {count} unknown{plural}"


# The instructions an identity needs: a product, a bitwise operation or a
# difference of two registers.
_IDENTITY_MNEMONICS = frozenset(
    {
        "imul",
        "mul",
        "madd",
        "msub",
        "mneg",
        "and",
        "ands",
        "or",
        "orr",
        "orn",
        "bic",
        "bics",
        "eon",
        "xor",
        "eor",
        "sub",
        "subs",
    }
)


def _may_hold_identity(records: list[Instruction]) -> bool:
    """A cheap test that the run can state an identity at all."""
    for record in records:
        mnemonic = record.mnemonic.lower()
        if mnemonic not in _IDENTITY_MNEMONICS:
            continue
        if mnemonic in ("sub", "subs") and (record.immediates or record.memory):
            continue
        # ``xor eax, eax`` zeroes and states nothing about an unknown.
        if mnemonic == "xor" and not record.immediates and not record.memory:
            if len(record.regs_written) and len({r.family for r in record.regs_read}) == 1:
                continue
        return True
    return False


def _may_enter_anywhere(cfg: dict) -> bool:
    """Whether an indirect jump has targets the graph cannot name.

    A jump through one constant slot leaves the function. Any other jump
    with no edges may enter a block that shows a single predecessor.
    """
    if cfg.get("unresolved_indirect_jumps_truncated"):
        return True
    return any(
        not isinstance(jump, dict) or jump.get("kind") != "tail_call_slot"
        for jump in cfg.get("unresolved_indirect_jumps") or ()
    )


def _find_predicates(graph: _Graph, arch: str, cfg: dict) -> list[dict]:
    # A case block of an unresolved table may be entered from a jump the
    # graph has no edge for.
    if cfg.get("jump_table_unresolved_count"):
        return []
    # With such a jump, only the branch's own block is known to run first.
    one_block = _may_enter_anywhere(cfg)
    found = []
    proofs = 0
    for node in graph.order:
        branch = graph.blocks[node][-1]
        if branch.kind != InstructionKind.COND_BRANCH:
            continue
        chain = [node]
        length = len(graph.blocks[node])
        while not one_block and length < _MAX_PREDICATE_INSTRUCTIONS:
            head = chain[-1]
            preds = graph.predecessors[head]
            if head == 0 or len(preds) != 1 or preds[0] in chain:
                break
            chain.append(preds[0])
            length += len(graph.blocks[preds[0]])
        records = [record for block in reversed(chain) for record in graph.blocks[block]]
        records = records[-_MAX_PREDICATE_INSTRUCTIONS:-1]
        if not _may_hold_identity(records):
            continue
        machine = _Machine(arch, forward=False)
        for record in records:
            machine.step(record)
        tested = _tested(machine, branch)
        if tested is None:
            continue
        condition, kind, a, b, width = tested
        proof = prove_predicate(condition, kind, a, b, width)
        if proof is None:
            continue
        proofs += 1
        found.append(
            {
                "address": hex(branch.address),
                "outcome": "always_taken" if proof[0] else "never_taken",
                "proof": proof[1],
            }
        )
        if proofs >= _MAX_PROOFS_PER_FUNCTION:
            break
    found.sort(key=lambda entry: int(entry["address"], 16))
    return found


# --------------------------------------------------------------------------
# Entry points
# --------------------------------------------------------------------------


def analyze_control_flow(records: list[Instruction], cfg: dict, memory=None) -> dict:
    """Return the control-flow evidence of one function, or ``{}`` when there is none."""
    if not records or records[0].arch not in _ARCHES:
        return {}
    blocks = cfg.get("blocks") or []
    if not 1 <= len(blocks) <= _MAX_BLOCKS:
        return {}
    arch = records[0].arch
    edges = cfg.get("edges") or []
    # A branch whose taken side lies outside the listing has no
    # conditional edge, so the records are asked.
    has_branch = any(record.kind == InstructionKind.COND_BRANCH for record in records)
    has_jump = bool(cfg.get("indirect_branch_count"))
    if not has_branch and not has_jump:
        return {}
    try:
        graph = _Graph(records, cfg)
    except (KeyError, TypeError, ValueError):
        return {}
    result: dict = {}
    predicates = _find_predicates(graph, arch, cfg) if has_branch else []

    looping = any(
        graph.blocks[edge["dst"]][0].address <= graph.blocks[edge["src"]][0].address
        for edge in edges
    )
    if looping or has_jump:
        tables = {}
        addresses = {}
        for table in cfg.get("jump_tables") or []:
            tables[int(table["at"], 16)] = table["entries"]
            addresses[int(table["at"], 16)] = int(table["address"], 16)
        # Evaluating every block is the costly step, so it waits for a
        # function that has a shape one of the two facts needs.
        decisions = sum(
            1 for block in graph.blocks if block[-1].kind == InstructionKind.COND_BRANCH
        )
        may_flatten = looping and len(blocks) >= 6 and decisions + sum(tables.values()) >= 3
        if may_flatten or has_jump:
            local = {}
            for node in graph.order:
                machine = _Machine(arch)
                for record in graph.blocks[node]:
                    machine.step(record)
                local[node] = machine
            constants = _constant_locations(graph, local)
            if may_flatten:
                flattening = _find_flattening(graph, arch, constants, tables)
                if flattening:
                    result["flattening"] = flattening
            if has_jump and not result:
                dispatch = _find_dispatch(graph, arch, constants, tables, local, addresses)
                if dispatch:
                    result["interpreter_dispatch"] = dispatch
    if predicates:
        result["opaque_predicates"] = predicates[:_MAX_REPORTED_PREDICATES]
        result["opaque_predicate_count"] = len(predicates)
    return result


def summarize_control_flow(disassembled_functions: dict) -> list[dict]:
    """Return one entry per function that carries control-flow evidence, by address.

    At most ``MAX_SUMMARY_ENTRIES`` entries are kept. Functions with a
    flattened dispatcher or an opaque predicate are kept ahead of functions
    that only dispatch like an interpreter, then lower addresses first.
    """
    entries = []
    for key, data in (disassembled_functions or {}).items():
        evidence = data.get("control_flow_evidence") if isinstance(data, dict) else None
        if not evidence:
            continue
        address_text, _, name = str(key).partition("::")
        try:
            address = int(data.get("address") or address_text, 16)
        except (TypeError, ValueError):
            continue
        entry = {"function": data.get("name") or name, "address": hex(address), "reasons": []}
        flattening = evidence.get("flattening")
        if flattening:
            entry["reasons"].append("control_flow_flattening")
            entry["state_count"] = flattening["state_count"]
            entry["handler_count"] = flattening["handler_count"]
        if evidence.get("opaque_predicate_count"):
            entry["reasons"].append("opaque_predicates")
            entry["opaque_predicate_count"] = evidence["opaque_predicate_count"]
        weak = not entry["reasons"]
        dispatch = evidence.get("interpreter_dispatch")
        if dispatch:
            entry["reasons"].append("interpreter_dispatch")
            entry["dispatch_count"] = dispatch["dispatch_count"]
        if entry["reasons"]:
            entries.append((weak, address, entry["function"], entry))
    entries.sort(key=lambda item: item[:3])
    kept = sorted(entries[:MAX_SUMMARY_ENTRIES], key=lambda item: (item[1], item[2]))
    return [item[3] for item in kept]
