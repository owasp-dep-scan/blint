"""Assembles small functions into COFF objects for the memory-safety tests.

``assembled`` takes the listing of one global function per name, in
Intel syntax for x64 and i386. A call to a name that no listing defines
becomes a relocation against an undefined symbol, the form in which a
compiler leaves every call of an object file.
"""

from __future__ import annotations

from tests.coff_fixtures import AMD64, ARM64, FUNCTION, I386, Section, Symbol, build_coff

TARGETS = {
    "x86_64": ("x86_64-linux-gnu", AMD64, 4, b"\xcc"),
    "i386": ("i386-linux-gnu", I386, 20, b"\xcc"),
    "aarch64": ("aarch64-linux-gnu", ARM64, 3, bytes.fromhex("000020d4")),
}
_ALIGNMENT = 16


def assembled(arch: str, functions: dict[str, str]) -> bytes:
    """One object whose ``.text`` holds ``functions`` in order."""
    from blint.lib.disassembler import Nyxstone

    triple, machine, relocation_type, filler = TARGETS[arch]
    assembler = Nyxstone(triple)
    code = bytearray()
    starts: dict[str, int] = {}
    calls: list[tuple[int, str]] = []
    for name, listing in functions.items():
        while len(code) % _ALIGNMENT:
            code += filler
        starts[name] = len(code)
        lines = [line.strip() for line in listing.replace(";", "\n").split("\n") if line.strip()]
        called = [line.split()[1] for line in lines if line.split()[0] in ("call", "bl")]
        # The address each callee stands at here is overwritten below.
        labels = dict.fromkeys(called, 0x100000)
        instructions = assembler.assemble_to_instructions("\n".join(lines), 0, labels)
        targets = iter(called)
        for instruction in instructions:
            data = bytearray(instruction.bytes)
            if instruction.assembly.split()[0] in ("call", "bl"):
                at = len(code) if arch == "aarch64" else len(code) + 1
                calls.append((at, next(targets)))
                data = bytearray(bytes.fromhex("00000094")) if arch == "aarch64" else data[:1] + bytes(4)
            code += data
    names = [*functions, *dict.fromkeys(name for _at, name in calls if name not in functions)]
    symbols = [
        Symbol(name, 1 if name in starts else 0, starts.get(name, 0), FUNCTION if name in starts else 0)
        for name in names
    ]
    relocations = [(at, names.index(name), relocation_type) for at, name in calls]
    return build_coff(machine, [Section(".text", bytes(code), relocations=relocations)], symbols)
