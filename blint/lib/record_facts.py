# SPDX-FileCopyrightText: AppThreat <cloud@appthreat.com>
#
# SPDX-License-Identifier: MIT
"""Facts about one function read from its operand records and block graph.

The function reviews need more than counts of mnemonics to tell a decoding loop
or an overlapping branch from ordinary code. :func:`record_facts` finds that
evidence and returns a field only when it is there, so an absent field does not
prove that the behaviour is absent.
"""

from __future__ import annotations

import bisect
from itertools import pairwise

from blint.lib.memsafe.isa.model import InstructionKind

_OPPOSITE_CONDITIONS = frozenset(
    frozenset(pair)
    for pair in (
        ("je", "jne"),
        ("jo", "jno"),
        ("js", "jns"),
        ("jp", "jnp"),
        ("jl", "jge"),
        ("jle", "jg"),
        ("jb", "jae"),
        ("jbe", "ja"),
        ("b.eq", "b.ne"),
        ("b.hs", "b.lo"),
        ("b.mi", "b.pl"),
        ("b.vs", "b.vc"),
        ("b.hi", "b.ls"),
        ("b.ge", "b.lt"),
        ("b.gt", "b.le"),
        ("cbz", "cbnz"),
        ("tbz", "tbnz"),
    )
)
_DIRECT_BRANCH_KINDS = frozenset(
    {InstructionKind.JUMP, InstructionKind.COND_BRANCH, InstructionKind.CALL}
)
_TRANSFORM_MNEMONICS = frozenset(
    {"xor", "eor", "eors", "add", "adds", "sub", "subs", "rol", "ror", "rors"}
)
_ADD_SUB_MNEMONICS = frozenset({"add", "adds", "sub", "subs"})
_SELF_CANCELLING_MNEMONICS = frozenset({"xor", "eor", "eors", "sub", "subs"})
_HASH_MIX_MNEMONICS = frozenset(
    {"rol", "ror", "rors", "shl", "shr", "sal", "sar", "lsl", "lsls", "lsr", "lsrs"}
    | {"mul", "muls", "imul", "madd"}
)
_HASH_FOLD_MNEMONICS = frozenset({"xor", "eor", "eors", "add", "adds", "madd"})
# Decoding and hashing loops are short, so longer loop bodies are not read. This
# keeps unrelated instructions of a large loop from combining into one, and
# bounds the work per back edge.
_MAX_LOOP_BODY_RECORDS = 96
# Registers a call may change, and the registers that address the frame. Both are
# per architecture, because r11 is the ARM32 frame pointer and an ordinary
# register on x86-64.
_CALL_CLOBBERED = {
    "x86_64": frozenset({"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}),
    "i386": frozenset({"eax", "ecx", "edx"}),
    "aarch64": frozenset({f"x{index}" for index in range(18)} | {"x30"}),
    "arm32": frozenset({"r0", "r1", "r2", "r3", "r12", "lr", "r14"}),
}
_FRAME_BASES = {
    "x86_64": frozenset({"rsp", "rbp"}),
    "i386": frozenset({"esp", "ebp"}),
    "aarch64": frozenset({"sp", "x29"}),
    "arm32": frozenset({"sp", "r13", "r11"}),
}


def _on_frame(record, access) -> bool:
    """True when an access is addressed from the stack or frame pointer."""
    bases = _FRAME_BASES.get(record.arch, frozenset({"sp"}))
    return access.base is not None and access.base.family in bases


def _branch_anomalies(records: list) -> dict[str, int]:
    """Count the branch shapes that defeat a linear disassembly.

    An overlapping branch lands inside another instruction of this listing;
    jumping past an x86 ``lock`` prefix is excluded because C libraries do it.
    An opposing pair is two adjacent conditional branches with opposite
    conditions and one target, where nothing enters at the second. Branches
    after the last return, jump or trap are not counted: a listing that does
    not end in one has run past its code into data or padding.
    """
    last_end = max(
        (
            index
            for index, record in enumerate(records)
            if record.kind
            in (InstructionKind.RETURN, InstructionKind.JUMP, InstructionKind.INDIRECT_JUMP)
            or record.kind == InstructionKind.TRAP
        ),
        default=-1,
    )
    records = records[: last_end + 1]
    addresses = [record.address for record in records]
    targets = set()
    overlapping = 0
    for record in records:
        if record.kind not in _DIRECT_BRANCH_KINDS or record.target is None:
            continue
        targets.add(record.target)
        index = bisect.bisect_right(addresses, record.target) - 1
        if index < 0 or addresses[index] == record.target:
            continue
        inside = records[index]
        offset = record.target - inside.address
        if offset < inside.size and not (inside.extras.locked and offset == 1):
            overlapping += 1
    opposing = 0
    for first, second in pairwise(records):
        if (
            first.kind == InstructionKind.COND_BRANCH
            and second.kind == InstructionKind.COND_BRANCH
            and first.target is not None
            and first.target == second.target
            and second.address not in targets
            and frozenset((first.mnemonic, second.mnemonic)) in _OPPOSITE_CONDITIONS
            # cbz/cbnz and tbz/tbnz must test the same register and bit.
            and first.operand_text.rsplit(",", 1)[:-1] == second.operand_text.rsplit(",", 1)[:-1]
        ):
            opposing += 1
    facts = {}
    if overlapping:
        facts["overlapping_branch_count"] = overlapping
    if opposing:
        facts["opposing_branch_pair_count"] = opposing
    return facts


def _loop_bodies(records: list, cfg: dict) -> list[list]:
    """The records of each small natural loop, ordered by header address.

    From a backward edge's source the predecessors are walked until its target.
    Reaching the entry block first means the target does not dominate the
    source, so the edge closes no loop here. The walk stops as soon as the body
    exceeds the size bound, which keeps the cost per edge constant.
    """
    blocks = cfg.get("blocks") or []
    predecessors: dict[int, list[int]] = {}
    for edge in cfg.get("edges") or []:
        predecessors.setdefault(edge["dst"], []).append(edge["src"])
    addresses = [record.address for record in records]
    bodies = []
    for edge in cfg.get("edges") or []:
        header, latch = edge["dst"], edge["src"]
        if header > latch:
            continue
        members = {header}
        pending = [latch]
        size = blocks[header]["instructions"]
        while pending and size <= _MAX_LOOP_BODY_RECORDS:
            block = pending.pop()
            if block in members:
                continue
            if block == 0:
                size = _MAX_LOOP_BODY_RECORDS + 1
                break
            members.add(block)
            size += blocks[block]["instructions"]
            incoming = predecessors.get(block, ())
            if len(incoming) > _MAX_LOOP_BODY_RECORDS:
                size = _MAX_LOOP_BODY_RECORDS + 1
                break
            pending.extend(incoming)
        if size > _MAX_LOOP_BODY_RECORDS:
            continue
        body = []
        for block in sorted(members):
            begin = bisect.bisect_left(addresses, int(blocks[block]["start"], 16))
            body.extend(records[begin : begin + blocks[block]["instructions"]])
        if body:
            bodies.append(body)
    return sorted(bodies, key=lambda body: body[0].address)


def _cancels_itself(record) -> bool:
    """True for ``xor eax, eax`` and its kin, whose result ignores the input."""
    if record.mnemonic not in _SELF_CANCELLING_MNEMONICS or record.memory:
        return False
    operands = [part.strip() for part in record.operand_text.lower().split(",")]
    return len(operands) >= 2 and operands[-1] == operands[-2]


def _only_counts(record) -> bool:
    """True for adding a constant to more than a byte, which counts or offsets.

    A byte-wide add or subtract of a constant is a decoding step.
    """
    if record.mnemonic not in _ADD_SUB_MNEMONICS or not record.immediates:
        return False
    if any(immediate.value in (1, -1) for immediate in record.immediates):
        return True
    if record.memory:
        return any(access.width != 1 for access in record.memory)
    return any(use.width != 8 for use in record.regs_written if use.width)


def _in_place_writes(records: list) -> list:
    """Memory writes in one loop body that store a transformed memory value."""
    loaded: set[str] = set()
    transformed: set[str] = set()
    writes = []
    for record in records:
        written = {use.family for use in record.regs_written if use.width}
        read = {use.family for use in record.regs_read if use.width}
        reads_memory = any(access.direction.value != "write" for access in record.memory)
        transforms = (
            record.mnemonic in _TRANSFORM_MNEMONICS
            and not _cancels_itself(record)
            and not _only_counts(record)
        )
        stored = set()
        for access in record.memory:
            address_registers = {use.family for use in (access.base, access.index) if use}
            if _on_frame(record, access):
                continue
            updates = access.direction.value == "read-write" and transforms
            stores = access.direction.value == "write" and (read - address_registers) & transformed
            if updates or stores:
                writes.append(access)
            stored |= address_registers
        from_memory = reads_memory or bool(read & loaded)
        for family in written:
            # A post-indexed base keeps its own value's history.
            if family in stored:
                continue
            if transforms and from_memory:
                loaded.add(family)
                transformed.add(family)
            elif record.mnemonic.startswith(("mov", "ldr", "ldur", "uxt", "sxt")) and from_memory:
                loaded.add(family)
                if not reads_memory and read & transformed:
                    transformed.add(family)
                else:
                    transformed.discard(family)
            else:
                loaded.discard(family)
                transformed.discard(family)
    return writes


def _track_pointers(record, pointers: dict[str, set[int]]) -> None:
    """Follow which registers hold a code-relative address past one record."""
    if record.kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL):
        clobbered = _CALL_CLOBBERED.get(record.arch)
        for family in list(pointers) if clobbered is None else clobbered:
            pointers.pop(family, None)
        return
    written = [use.family for use in record.regs_written if use.width]
    if not written:
        return
    read = {use.family for use in record.regs_read}
    family = written[0]
    targets: set[int] = set()
    if not record.memory and record.pc_relative_target is not None:
        targets = {record.pc_relative_target}
    elif record.mnemonic == "add" and record.immediates and not record.memory:
        # The AArch64 `adrp` + `add` pair, or a pointer moved by a constant.
        for source in read:
            targets |= {page + record.immediates[0].value for page in pointers.get(source, ())}
    elif record.mnemonic == "mov" and not record.memory and len(read) == 1:
        targets = pointers.get(next(iter(read)), set())
    elif record.mnemonic in ("inc", "dec", "add", "sub") and family in read:
        targets = pointers.get(family, set())
    elif record.memory and record.regs_written[0].family in {
        access.base.family for access in record.memory if access.base
    }:
        # A post-indexed access advances its base and leaves it a pointer.
        targets = pointers.get(family, set())
    for other in written:
        pointers.pop(other, None)
    if targets:
        pointers[family] = targets


def _is_hash_loop(records: list) -> bool:
    """True when a loop body folds loaded bytes into a mixed accumulator.

    Some register must receive an xor or add that joins a value derived from a
    byte load, and must hold a value mixed by a shift, rotate or multiply,
    directly or through a mixed value folded into it.
    """
    from_byte: set[str] = set()
    mixed: set[str] = set()
    fed: set[str] = set()
    # The second pass sees what the first one carries round the loop.
    for _iteration in range(2):
        for record in records:
            written = {use.family for use in record.regs_written if use.width}
            read = {use.family for use in record.regs_read if use.width}
            loads_byte = any(
                access.width == 1
                and access.direction.value == "read"
                and not _on_frame(record, access)
                for access in record.memory
            )
            if _cancels_itself(record):
                from_byte -= written
                continue
            folds = record.mnemonic in _HASH_FOLD_MNEMONICS
            if folds:
                for family in written:
                    # The byte may be folded into the accumulator or the
                    # accumulator into the byte's register.
                    others = read - {family}
                    if (
                        loads_byte
                        or others & from_byte
                        or (family in from_byte and others & mixed)
                    ):
                        fed.add(family)
                    if others & mixed:
                        mixed.add(family)
            if record.mnemonic in _HASH_MIX_MNEMONICS:
                mixed |= written
            elif loads_byte and not folds:
                from_byte |= written
                mixed -= written
                fed -= written
            elif not folds:
                carried = bool(read & from_byte)
                from_byte = from_byte | written if carried else from_byte - written
                if record.mnemonic.startswith("mov"):
                    mixed = mixed | written if read & mixed else mixed - written
            # Judged here: the register may be reloaded further down.
            if fed & mixed:
                return True
    return False


def record_facts(records: list, cfg: dict, exec_ranges: list) -> dict:
    """Facts for the function reviews that need operands and the block graph.

    Each field is present only when its evidence was found.
    """
    facts: dict = _branch_anomalies(records)
    if not cfg.get("loop_count"):
        return facts
    pointers: dict[str, set[int]] = {}
    position = 0
    transforms = hashes = executable = False
    for body in _loop_bodies(records, cfg):
        # Pointer registers as they stand on reaching the loop header.
        while position < len(records) and records[position].address < body[0].address:
            _track_pointers(records[position], pointers)
            position += 1
        hashes = hashes or _is_hash_loop(body)
        writes = _in_place_writes(body)
        if not writes:
            continue
        transforms = True
        inside = {family: set(targets) for family, targets in pointers.items()}
        for record in body:
            for access in record.memory:
                if access not in writes:
                    continue
                targets = (
                    {access.pc_relative_address}
                    if access.pc_relative_address is not None
                    else inside.get(access.base.family, set())
                    if access.base
                    else set()
                )
                executable = executable or any(
                    start <= target < end for target in targets for start, end in exec_ranges
                )
            _track_pointers(record, inside)
    if transforms:
        facts["memory_transform_loop"] = {"writes_executable_section": executable}
    if hashes:
        facts["hash_like_loop"] = True
    return facts
