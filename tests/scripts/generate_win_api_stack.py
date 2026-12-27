#!/usr/bin/env python3
"""Regenerate blint/data/win_api_stack.json from Microsoft's SDK metadata.

The i386 stack pointer after a call to a ``__stdcall`` import depends on how
many argument bytes the callee pops, which the call site does not say. The
Windows SDK and WDK metadata packages describe every function's signature in
ECMA-335 ``.winmd`` files, and this script reduces each one to the derived
facts blint needs: DLL, entry point, argument bytes under the x86 rules,
argument count, and the calling convention when it is not ``__stdcall``. No
type names, parameter names, documentation or metadata are copied.

The x86 rules applied:

* each argument takes its size rounded up to four bytes: a structure or union
  passed by value takes its whole x86 size, 64-bit integers and doubles take
  eight, pointers, handles, references, function and interface pointers four,
  enums their underlying type;
* a structure returned by value that is not 1, 2, 4 or 8 bytes long comes back
  through a hidden pointer, which adds four bytes;
* ``__cdecl`` functions, variadic ones included, pop nothing.

A function is left out when anything about it cannot be proven: a type this
script cannot size, a type defined only for other architectures, two x86
definitions that disagree, a calling convention other than ``__stdcall`` and
``__cdecl``, the whole of ``ntoskrnl.exe`` and ``hal.dll``, or a name listed
in ``UNSETTLED``. Module names are lowercased and lose a ``.dll`` extension.

The output is deterministic for the same inputs.

Usage, with the two packages named in ``SOURCES`` unpacked:

    .venv/bin/python tests/scripts/generate_win_api_stack.py \\
        <sdk>/Windows.Win32.winmd <wdk>/Windows.Wdk.winmd

For newer packages, update ``SOURCES``: a file whose sha256 differs from the
recorded one is refused.
"""

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

import lief

from blint.lib import pe_dotnet

DEFAULT_OUTPUT = Path("blint/data/win_api_stack.json")

# The inputs the shipped table was generated from, by .winmd file name:
# NuGet package, version and the file's sha256.
SOURCES = {
    "Windows.Win32.winmd": (
        "Microsoft.Windows.SDK.Win32Metadata",
        "71.0.60-preview",
        "20af70cbd82b2c7e85940bcd88b0ebd05d9b762e71c8f2ad551f157e72ebe3f8",
    ),
    "Windows.Wdk.winmd": (
        "Microsoft.Windows.WDK.Win32Metadata",
        "0.13.25-experimental",
        "54b8e48866b0a7e066981b63bb6f82fc6947fe8c57e2b5cb4513b1537aa836c2",
    ),
}

# The 32-bit kernel and HAL export many ``__fastcall`` functions, and the
# metadata marks them with the platform default like every other function, so
# nothing in it proves a convention there. Both modules are left out whole.
CONVENTION_UNSTATED_MODULES = frozenset({"ntoskrnl.exe", "hal"})

# Entry points where the metadata and the 32-bit import libraries state
# different argument bytes and no public header or compiled check decides
# between them. Keys are (module, name).
_UNSETTLED_NAMES = {
    "chakra": "JsCreateContext JsCreateRuntime JsStartDebugging",
    "kernel32": "RegisterConsoleVDM",
    "slc": (
        "SLConsumeRight SLDepositOfflineConfirmationId SLFireEvent "
        "SLGenerateOfflineInstallationId SLGetInstalledProductKeyIds SLGetLicense "
        "SLGetLicenseFileId SLGetLicensingStatusInformation SLGetPKeyId SLGetSLIDList "
        "SLInstallLicense SLInstallProofOfPurchase SLRegisterEvent SLSetCurrentProductKey "
        "SLUninstallLicense SLUninstallProofOfPurchase SLUnregisterEvent"
    ),
    "slcext": "SLActivateProduct SLGetServerStatus",
}
UNSETTLED = frozenset(
    (module, name) for module, names in _UNSETTLED_NAMES.items() for name in names.split()
)

X86_ARCHITECTURE_BIT = 1
_PSEUDO_MODULES = frozenset({"forceinline"})

# ELEMENT_TYPE codes (ECMA-335 II.23.1.16).
_VOID = 0x01
_SCALAR_SIZES = {
    0x02: 1,  # boolean
    0x03: 2,  # char
    0x04: 1,
    0x05: 1,
    0x06: 2,
    0x07: 2,
    0x08: 4,
    0x09: 4,
    0x0A: 8,
    0x0B: 8,
    0x0C: 4,  # float
    0x0D: 8,  # double
    0x18: 4,  # native int
    0x19: 4,  # native unsigned int
}
_STRING = 0x0E
_PTR = 0x0F
_BYREF = 0x10
_VALUETYPE = 0x11
_CLASS = 0x12
_ARRAY = 0x14
_OBJECT = 0x1C
_FNPTR = 0x1B
_CMOD = (0x1F, 0x20)
_POINTER_BYTES = 4
_VARARG_CALLCONV = 0x05
_MAX_DEPTH = 32

# ImplMap MappingFlags calling-convention values (II.23.1.8).
_CALLCONV_MASK = 0x0700
_WINAPI = 0x0100
_CDECL = 0x0200
_STDCALL = 0x0300

# TypeDef flags (II.23.1.15) and Field flags (II.23.1.5).
_TYPE_INTERFACE = 0x20
_TYPE_EXPLICIT_LAYOUT = 0x10
_FIELD_STATIC = 0x10
_FIELD_LITERAL = 0x40

# Value types that live outside the .winmd files, as (size, alignment).
_EXTERNAL_LAYOUTS = {("System", "Guid"): (16, 4)}


class Unproven(Exception):
    """A size or convention that the metadata does not settle."""


def read_compressed(blob: bytes, pos: int) -> tuple[int, int]:
    decoded = pe_dotnet.read_compressed_uint(blob, pos)
    if decoded is None:
        raise Unproven("truncated signature")
    return decoded[0], pos + decoded[1]


class TypeSizer:
    """x86 sizes of signature types.

    ``resolve`` turns a TypeDefOrRef coded index into an opaque type key, and
    ``describe`` turns a key into ``(kind, size, alignment)`` with kind
    ``"struct"``, ``"enum"`` or ``"pointer"``. Both raise :class:`Unproven`.
    """

    def __init__(self, resolve, describe):
        self.resolve = resolve
        self.describe = describe

    def read_type(self, blob: bytes, pos: int, depth: int = 0) -> tuple[str, int, int, int]:
        """Decode one type at ``pos``: (kind, size, alignment, next position)."""
        if depth > _MAX_DEPTH or pos >= len(blob):
            raise Unproven("truncated or nested signature")
        element = blob[pos]
        pos += 1
        if element in _CMOD:
            _, pos = read_compressed(blob, pos)
            return self.read_type(blob, pos, depth + 1)
        if element == _VOID:
            return "void", 0, 1, pos
        if element in _SCALAR_SIZES:
            size = _SCALAR_SIZES[element]
            return "scalar", size, size, pos
        if element in (_STRING, _OBJECT):
            return "pointer", _POINTER_BYTES, _POINTER_BYTES, pos
        if element in (_PTR, _BYREF):
            pos = self.skip_type(blob, pos, depth + 1)
            return "pointer", _POINTER_BYTES, _POINTER_BYTES, pos
        if element in (_VALUETYPE, _CLASS):
            coded, pos = read_compressed(blob, pos)
            kind, size, align = self.describe(self.resolve(coded))
            if element == _CLASS:
                # A reference type is passed as a pointer: an interface or a
                # delegate. Anything else is not something to guess about.
                if kind != "pointer":
                    raise Unproven("class that is neither interface nor delegate")
            elif kind == "pointer":
                raise Unproven("reference type used as a value")
            return kind, size, align, pos
        if element == _ARRAY:
            kind, size, align, pos = self.read_type(blob, pos, depth + 1)
            count, pos = self._array_shape(blob, pos)
            if size <= 0 or count <= 0:
                raise Unproven("array without a size")
            return "array", size * count, align, pos
        raise Unproven(f"element type 0x{element:02x}")

    def skip_type(self, blob: bytes, pos: int, depth: int) -> int:
        """Pass over a pointed-at type without sizing it."""
        if depth > _MAX_DEPTH or pos >= len(blob):
            raise Unproven("truncated or nested signature")
        element = blob[pos]
        pos += 1
        if element in _CMOD:
            _, pos = read_compressed(blob, pos)
            return self.skip_type(blob, pos, depth + 1)
        if element == _VOID or element in _SCALAR_SIZES or element in (_STRING, _OBJECT):
            return pos
        if element in (_PTR, _BYREF):
            return self.skip_type(blob, pos, depth + 1)
        if element in (_VALUETYPE, _CLASS):
            return read_compressed(blob, pos)[1]
        if element == _ARRAY:
            pos = self.skip_type(blob, pos, depth + 1)
            return self._array_shape(blob, pos)[1]
        raise Unproven(f"element type 0x{element:02x}")

    @staticmethod
    def _array_shape(blob: bytes, pos: int) -> tuple[int, int]:
        rank, pos = read_compressed(blob, pos)
        sizes_count, pos = read_compressed(blob, pos)
        total = 1
        for _ in range(sizes_count):
            size, pos = read_compressed(blob, pos)
            total *= size
        bounds, pos = read_compressed(blob, pos)
        for _ in range(bounds):
            _, pos = read_compressed(blob, pos)
        return (total if rank and sizes_count == rank else 0), pos

    def stack_facts(self, blob: bytes, callconv: int) -> list:
        """The data-file entry for one MethodDefSig and ImplMap convention.

        ``[bytes, count]`` for ``__stdcall``, ``[bytes, count, "c"]`` for
        ``__cdecl``, and ``[None, None, "c"]`` for a variadic function.
        """
        if not blob:
            raise Unproven("empty signature")
        head = blob[0]
        if head & 0xF0:
            raise Unproven("generic or instance signature")
        if head & 0x0F == _VARARG_CALLCONV:
            return [None, None, "c"]
        if head & 0x0F:
            raise Unproven("unexpected signature calling convention")
        if callconv not in (_WINAPI, _CDECL, _STDCALL):
            raise Unproven("fastcall, thiscall or unstated convention")
        count, pos = read_compressed(blob, 1)
        kind, size, _, pos = self.read_type(blob, pos)
        hidden = _POINTER_BYTES if kind == "struct" and size not in (1, 2, 4, 8) else 0
        total = 0
        for _ in range(count):
            kind, size, _, pos = self.read_type(blob, pos)
            if kind in ("void", "array") or size <= 0:
                raise Unproven("argument without a size")
            total += (size + 3) // 4 * 4
        if pos != len(blob):
            raise Unproven("trailing bytes in the signature")
        if callconv == _CDECL:
            return [total, count, "c"]
        return [total + hidden, count]


def layout_struct(
    fields: list[tuple[int, int, int | None]], packing: int, class_size: int, explicit: bool
) -> tuple[int, int]:
    """(size, alignment) of a structure from ``(size, alignment, offset)`` fields.

    MSVC's x86 rules: a member aligns to the smaller of its own alignment and
    the packing (8 when none is stated), and the size rounds up to the largest
    member alignment.
    """
    limit = packing or 8
    end = 0
    alignment = 1
    for size, align, offset in fields:
        align = min(align, limit)
        alignment = max(alignment, align)
        if explicit:
            if offset is None:
                raise Unproven("explicit layout without an offset")
            end = max(end, offset + size)
        else:
            end = (end + align - 1) // align * align + size
    size = (end + alignment - 1) // alignment * alignment
    if not fields:
        if class_size <= 0:
            raise Unproven("opaque structure")
        return class_size, 1
    if class_size and class_size != size:
        raise Unproven("declared size disagrees with the members")
    return size, alignment


class Winmd:
    """The tables of one ``.winmd`` file that the sizes come from."""

    def __init__(self, path: Path):
        data = path.read_bytes()
        parsed = lief.PE.parse(str(path))
        directory = pe_dotnet.find_cli_directory(parsed)
        if not directory:
            raise ValueError(f"{path.name} has no CLI header")
        header = pe_dotnet.read_cli_header(
            data[pe_dotnet.rva_to_offset(parsed.sections, directory[0]) :][:128]
        )
        root = pe_dotnet.rva_to_offset(parsed.sections, header["metadata_rva"])
        self.degr = pe_dotnet._Degradations()
        _, streams = pe_dotnet._read_streams(data, root, header["metadata_size"], self.degr)
        start, size = streams["#~"]
        base = root + start
        heap_sizes = data[base + 6]
        valid = struct.unpack_from("<Q", data, base + 8)[0]
        pos = base + 24
        self.rows: dict[int, int] = {}
        for table in range(64):
            if valid >> table & 1:
                self.rows[table] = struct.unpack_from("<I", data, pos)[0]
                pos += 4
        layout, unknown_table = pe_dotnet._table_layout(self.rows, heap_sizes, self.degr)
        if unknown_table is not None:
            raise ValueError(f"{path.name}: unknown metadata table {unknown_table}")
        self.reader = pe_dotnet._TableReader(
            data, pos, base + size, layout, self.rows, heap_sizes, self.degr
        )
        self.strings = pe_dotnet._HeapReader(
            data, root + streams["#Strings"][0], streams["#Strings"][1], self.degr
        )
        self.blobs = pe_dotnet._HeapReader(
            data, root + streams["#Blob"][0], streams["#Blob"][1], self.degr
        )
        self._index()

    def table(self, number: int):
        for rid in range(1, self.rows.get(number, 0) + 1):
            yield rid, self.reader.row(number, rid)

    def string(self, index: int) -> str:
        return self.strings.string(index) or ""

    def _index(self) -> None:
        self.typedefs = [None] + [row for _, row in self.table(pe_dotnet.TYPE_DEF)]
        self.typerefs = [None] + [row for _, row in self.table(pe_dotnet.TYPE_REF)]
        self.enclosing = {row[0]: row[1] for _, row in self.table(0x29)}
        self.nested: dict[tuple[int, str], list[int]] = {}
        self.named: dict[tuple[str, str], list[int]] = {}
        for rid in range(1, len(self.typedefs)):
            row = self.typedefs[rid]
            name, namespace = self.string(row[1]), self.string(row[2])
            if rid in self.enclosing:
                self.nested.setdefault((self.enclosing[rid], name), []).append(rid)
            else:
                self.named.setdefault((namespace, name), []).append(rid)
        self.class_layouts = {row[2]: (row[0], row[1]) for _, row in self.table(0x0F)}
        self.field_offsets = {row[1]: row[0] for _, row in self.table(0x10)}
        # The architectures each TypeDef and MethodDef is restricted to.
        self.architectures: dict[tuple[int, int], int] = {}
        for _, row in self.table(pe_dotnet.CUSTOM_ATTRIBUTE):
            parent_table, parent = row[0]
            constructor_table, constructor = row[1]
            if parent_table not in (pe_dotnet.TYPE_DEF, pe_dotnet.METHOD_DEF):
                continue
            if constructor_table != pe_dotnet.MEMBER_REF:
                continue
            owner_table, owner = self.reader.row(pe_dotnet.MEMBER_REF, constructor)[0]
            if owner_table != pe_dotnet.TYPE_REF:
                continue
            if self.string(self.typerefs[owner][1]) != "SupportedArchitectureAttribute":
                continue
            blob = self.blobs.blob(row[2])
            if blob and len(blob) >= 6:
                self.architectures[(parent_table, parent)] = struct.unpack_from("<I", blob, 2)[0]

    def on_x86(self, table: int, rid: int) -> bool:
        mask = self.architectures.get((table, rid))
        return mask is None or bool(mask & X86_ARCHITECTURE_BIT)

    def extends(self, rid: int) -> str:
        coded = self.typedefs[rid][3]
        if coded[0] == pe_dotnet.TYPE_REF and coded[1]:
            return self.string(self.typerefs[coded[1]][1])
        return ""

    def field_rids(self, rid: int) -> range:
        start = self.typedefs[rid][4]
        if rid + 1 < len(self.typedefs):
            return range(start, self.typedefs[rid + 1][4])
        return range(start, self.rows.get(pe_dotnet.FIELD, 0) + 1)


class Catalog:
    """Types looked up across every loaded ``.winmd``.

    A type key is ``("def", file, rid)`` or ``("external", namespace, name)``;
    :meth:`candidates` gives every x86 definition a reference may mean.
    """

    def __init__(self, files: list[Winmd]):
        self.files = files
        self.layouts: dict[tuple, tuple[str, int, int]] = {}

    def candidates(self, file: Winmd, table: int, rid: int, depth: int = 0) -> list[tuple]:
        if depth > _MAX_DEPTH:
            raise Unproven("reference chain too deep")
        if table == pe_dotnet.TYPE_DEF:
            return [("def", file, rid)] if file.on_x86(table, rid) else []
        if table != pe_dotnet.TYPE_REF:
            raise Unproven("type specification")
        row = file.typerefs[rid]
        scope_table, scope = row[0]
        name, namespace = file.string(row[1]), file.string(row[2])
        if scope_table == pe_dotnet.TYPE_REF:
            found = []
            for key in self.candidates(file, pe_dotnet.TYPE_REF, scope, depth + 1):
                if key[0] != "def":
                    raise Unproven("type nested in an external type")
                _, owner, owner_rid = key
                for child in owner.nested.get((owner_rid, name), []):
                    if owner.on_x86(pe_dotnet.TYPE_DEF, child):
                        found.append(("def", owner, child))
            return found
        if (namespace, name) in _EXTERNAL_LAYOUTS:
            return [("external", namespace, name)]
        return [
            ("def", other, child)
            for other in self.files
            for child in other.named.get((namespace, name), [])
            if other.on_x86(pe_dotnet.TYPE_DEF, child)
        ]

    def sizer(self, file: Winmd, scope: int, active: frozenset) -> TypeSizer:
        """A sizer for signatures of ``file``; ``scope`` is the owning TypeDef."""

        def resolve(coded: int):
            table = (pe_dotnet.TYPE_DEF, pe_dotnet.TYPE_REF, 0x1B)[coded & 3]
            keys = self.candidates(file, table, coded >> 2)
            if not keys:
                raise Unproven("type with no x86 definition")
            return tuple(keys)

        def describe(keys):
            layouts = {self.describe_one(key, active) for key in keys}
            if len(layouts) != 1:
                raise Unproven("x86 definitions disagree")
            return next(iter(layouts))

        return TypeSizer(resolve, describe)

    def describe_one(self, key: tuple, active: frozenset) -> tuple[str, int, int]:
        if key[0] == "external":
            size, align = _EXTERNAL_LAYOUTS[key[1:]]
            return "struct", size, align
        if key in self.layouts:
            return self.layouts[key]
        if key in active or len(active) > _MAX_DEPTH:
            raise Unproven("recursive type")
        _, file, rid = key
        row = file.typedefs[rid]
        base = file.extends(rid)
        if row[0] & _TYPE_INTERFACE or base == "MulticastDelegate":
            layout = ("pointer", _POINTER_BYTES, _POINTER_BYTES)
        elif base in ("Enum", "ValueType"):
            layout = self._value_layout(file, rid, base, active | {key})
        else:
            raise Unproven("not a value type")
        self.layouts[key] = layout
        return layout

    def _value_layout(
        self, file: Winmd, rid: int, base: str, active: frozenset
    ) -> tuple[str, int, int]:
        sizer = self.sizer(file, rid, active)
        explicit = bool(file.typedefs[rid][0] & _TYPE_EXPLICIT_LAYOUT)
        fields = []
        for field_rid in file.field_rids(rid):
            row = file.reader.row(pe_dotnet.FIELD, field_rid)
            if row[0] & (_FIELD_STATIC | _FIELD_LITERAL):
                continue
            blob = file.blobs.blob(row[2])
            if not blob or blob[0] != 0x06:
                raise Unproven("field without a signature")
            _, size, align, _ = sizer.read_type(blob, 1)
            if size <= 0:
                raise Unproven("field without a size")
            fields.append((size, align, file.field_offsets.get(field_rid)))
        if base == "Enum":
            if len(fields) != 1:
                raise Unproven("enum without one underlying type")
            return "enum", fields[0][0], fields[0][1]
        packing, class_size = file.class_layouts.get(rid, (0, 0))
        size, align = layout_struct(fields, packing, class_size, explicit)
        return "struct", size, align


def module_key(name: str) -> str:
    return name.lower().removesuffix(".dll")


def collect(files: list[Winmd]) -> tuple[dict, dict]:
    """``{module: {entry point: facts}}`` and counts of what was left out."""
    catalog = Catalog(files)
    seen: dict[tuple[str, str], set] = {}
    reasons: dict[tuple[str, str], str] = {}
    for file in files:
        modules = {rid: file.string(row[0]) for rid, row in file.table(pe_dotnet.MODULE_REF)}
        for _, (flags, member, name_index, module) in file.table(pe_dotnet.IMPL_MAP):
            table, rid = member
            if table != pe_dotnet.METHOD_DEF or not file.on_x86(table, rid):
                continue
            dll = module_key(modules[module])
            if dll in _PSEUDO_MODULES:
                continue
            if dll in CONVENTION_UNSTATED_MODULES:
                omitted_name = (dll, file.string(name_index))
                reasons[omitted_name] = "kernel image, convention not stated"
                seen.setdefault(omitted_name, set()).add(None)
                continue
            key = (dll, file.string(name_index))
            method = file.reader.row(pe_dotnet.METHOD_DEF, rid)
            sizer = catalog.sizer(file, 0, frozenset())
            try:
                facts = tuple(
                    sizer.stack_facts(file.blobs.blob(method[4]), flags & _CALLCONV_MASK)
                )
            except Unproven as exc:
                reasons[key] = str(exc)
                facts = None
            seen.setdefault(key, set()).add(facts)
    table: dict[str, dict[str, list]] = {}
    omitted: dict[str, int] = {}
    for key, variants in seen.items():
        if key in UNSETTLED:
            reason = "listed as unsettled"
        elif None in variants:
            reason = reasons[key]
        elif len(variants) != 1:
            reason = "definitions disagree"
        else:
            table.setdefault(key[0], {})[key[1]] = list(next(iter(variants)))
            continue
        omitted[reason] = omitted.get(reason, 0) + 1
    return table, omitted


def render(table: dict, sources: list[dict]) -> str:
    """The data file: a header naming the sources, then one line per function."""
    lines = ["{", '"format": 1,', '"sources": [']
    lines.append(",\n".join(json.dumps(source, sort_keys=True) for source in sources))
    lines.append("],")
    lines.append('"modules": {')
    modules = []
    for dll in sorted(table):
        entries = ",\n".join(
            f"{json.dumps(name)}:{json.dumps(table[dll][name], separators=(',', ':'))}"
            for name in sorted(table[dll])
        )
        modules.append(f"{json.dumps(dll)}: {{\n{entries}\n}}")
    lines.append(",\n".join(modules))
    lines.extend(["}", "}"])
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("winmd", type=Path, nargs="+", help="the .winmd files")
    parser.add_argument("-o", "--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    sources = []
    for path in args.winmd:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        package, version, expected = SOURCES.get(path.name, ("", "", ""))
        if digest != expected:
            print(f"{path.name} is not the file SOURCES records ({digest})", file=sys.stderr)
            sys.exit(1)
        sources.append(
            {"package": package, "version": version, "file": path.name, "sha256": digest}
        )
    table, omitted = collect([Winmd(path) for path in args.winmd])
    args.output.write_text(render(table, sources), encoding="utf-8", newline="\n")
    total = sum(len(entries) for entries in table.values())
    print(f"wrote {args.output}: {len(table)} modules, {total} functions")
    for reason, count in sorted(omitted.items()):
        print(f"  omitted {count}: {reason}")


if __name__ == "__main__":
    main()
