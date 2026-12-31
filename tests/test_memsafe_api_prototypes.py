"""Every table entry against the platform's header prototypes.

The committed snapshot ``tests/data/memory-safety/apis-prototypes.json``
holds, per platform family zig ships headers for, each function's
parameter count, variadic mark and parameter kinds (``p`` for an
address, ``v`` for any other value) as the headers declare them, and
the names the headers do not declare. It is written by
``tests/scripts/memsafe_apis_prototypes.py`` from the headers alone, so
the comparison is against an independent source.

The first test checks every entry whose name a family's headers
declare. The second fails when the table lists a name the snapshot has
never looked up, so a new entry cannot go unchecked. The third re-runs
the generator where zig is on PATH and compares the result with the
committed snapshot.

Names the headers do not declare (compiler builtins such as
``__memcpy_chk``, the wasi imports, the C++ ABI and the ``$INODE64``
spellings) and the bionic and C++ runtime families are checked by hand
against the headers their entries cite.
"""

import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from blint.lib.memsafe.apis import load, prototype_count

HERE = Path(__file__).resolve().parent
SNAPSHOT = HERE / "data" / "memory-safety" / "apis-prototypes.json"
GENERATOR = HERE / "scripts" / "memsafe_apis_prototypes.py"

# The generator is a script, not a package module: load it by path for
# its family list and its name selection.
_SPEC = importlib.util.spec_from_file_location("memsafe_apis_prototypes", GENERATOR)
assert _SPEC is not None and _SPEC.loader is not None
_GENERATOR_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_GENERATOR_MODULE)
FAMILY_TRIPLES = _GENERATOR_MODULE.FAMILY_TRIPLES
checkable_names = _GENERATOR_MODULE.checkable_names

# Roles that name an address, and roles that name a plain value.
ADDRESS_ROLES = frozenset(
    {"destination", "source", "format", "freed_pointer", "callback", "output_pointer", "path", "argv", "envp", "va_list", "handler"}
)
VALUE_ROLES = frozenset(
    {"length", "count", "element_size", "allocation_size", "argc", "signal", "descriptor"}
)


def problems(entry, family: str, name: str, record) -> list[str]:
    """What an entry gets wrong about one header prototype."""
    count, variadic, kinds = record
    found: list[str] = []

    def kind_at(position: int) -> str | None:
        return kinds[position] if position < count else None

    variadic_positions = [position for position, role in entry.roles.items() if role == "variadic"]
    if entry.format is not None and entry.format.variadic_from is not None:
        variadic_positions.append(entry.format.variadic_from)
    for position in variadic_positions:
        if not variadic:
            found.append(f"names variadic arguments at {position}, the header has none")
        elif position != count:
            found.append(f"variadic arguments start at {count}, not {position}")
    if variadic and not variadic_positions and entry.effect != "conservative":
        found.append("the header is variadic and the narrow entry does not say where the variadic arguments start")
    for position, role in entry.roles.items():
        if role == "variadic":
            continue
        if position >= count:
            found.append(f"role {role} at {position} is past the {count} parameters")
        elif role in ADDRESS_ROLES and kind_at(position) != "p":
            found.append(f"role {role} at {position} is not an address")
        elif role in VALUE_ROLES and kind_at(position) != "v":
            found.append(f"role {role} at {position} is an address")
    addresses = [spec.position for spec in entry.writes] + list(entry.frees) + list(entry.callback_arguments)
    addresses += list(entry.deallocation.positions if entry.deallocation else ())
    if entry.format is not None:
        addresses.append(entry.format.argument)
    for position in addresses:
        # A descriptor position holds an integer resource handle, so
        # a deallocation of the descriptor family legitimately names
        # a plain value where an address would be required.
        if entry.roles.get(position) == "descriptor":
            continue
        if kind_at(position) != "p":
            found.append(f"position {position} is written, freed, called or read as a format, but is not an address")
    values = [spec.length.argument for spec in entry.writes if spec.length.argument is not None]
    if entry.returns.size is not None and entry.returns.size.argument is not None:
        values.append(entry.returns.size.argument)
    if entry.fortify is not None and entry.fortify.object_size_argument is not None:
        values.append(entry.fortify.object_size_argument)
    for position in values:
        if kind_at(position) != "v":
            found.append(f"position {position} is read as a size, but is not a plain value")
    return [f"{entry.name} [{family}: {name}] {message}" for message in found]


def test_entries_agree_with_the_prototype_snapshot():
    """Every position an entry names sits inside the header's
    parameters, has the kind its use needs, and the variadic arguments
    start where the header puts them."""
    snapshot = json.loads(SNAPSHOT.read_text(encoding="utf-8"))["families"]
    found: list[str] = []
    checked = 0
    for entry in load().entries:
        for family in entry.families:
            declared = snapshot.get(family, {}).get("declared", {})
            for name in entry.names:
                if name in declared:
                    found += problems(entry, family, name, declared[name])
                    checked += 1
    assert not found, "\n".join(sorted(set(found)))
    assert checked > 2000, checked


def test_the_parameter_count_of_every_entry_is_the_prototypes():
    """A stack slot past the last parameter is never read as an argument, so
    a count below the prototype's would hide one."""
    snapshot = json.loads(SNAPSHOT.read_text(encoding="utf-8"))["families"]
    found: list[str] = []
    checked = 0
    for entry in load().entries:
        count, open_ended = prototype_count(entry)
        if count is None:
            continue
        for family in entry.families:
            declared = snapshot.get(family, {}).get("declared", {})
            for name in entry.names:
                if name in declared:
                    fixed, variadic = declared[name][0], bool(declared[name][1])
                    checked += 1
                    if fixed != count or variadic != open_ended:
                        found.append(f"{name} [{family}] has {fixed} parameters, the table says {count}")
    assert not found, "\n".join(sorted(set(found)))
    assert checked > 2000, checked


def test_the_snapshot_looked_up_every_name_the_table_lists():
    """A name the table lists for a checked family is in the snapshot,
    declared or not; a new entry needs the snapshot regenerated."""
    snapshot = json.loads(SNAPSHOT.read_text(encoding="utf-8"))["families"]
    table = load()
    assert set(snapshot) == set(FAMILY_TRIPLES)
    for family, known in snapshot.items():
        looked_up = set(known["declared"]) | set(known["undeclared"])
        assert checkable_names(table, family) == looked_up, family


@pytest.mark.skipif(shutil.which("zig") is None, reason="regeneration needs zig on PATH")
def test_the_snapshot_regenerates_from_the_headers():
    """The generator, run again, reads the same prototypes from the
    headers as the committed snapshot holds."""
    with tempfile.TemporaryDirectory() as directory:
        out = Path(directory) / "regenerated.json"
        subprocess.run(
            [sys.executable, str(GENERATOR), "-o", str(out)],
            check=True,
            timeout=900,
            capture_output=True,
            cwd=directory,
        )
        regenerated = json.loads(out.read_text(encoding="utf-8"))
    committed = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    assert regenerated["families"] == committed["families"]
