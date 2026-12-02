"""Finding the file that holds a binary's debug information.

Three places can hold DWARF for a binary that does not carry it itself:

- a Mach-O .dSYM bundle next to the binary, produced by dsymutil;
- a GNU separate debug file named by the .gnu_debuglink section, whose
  CRC32 must match the file it points at;
- a GNU separate debug file placed under a debug directory by build id,
  at .build-id/<first two hex digits>/<remaining digits>.debug.

The search never leaves the directories the user passed (or the BLINT_
variable, or the default) and the binary's own directory. A name from
.gnu_debuglink is treated as a plain file name: separators in it are not
honoured, so a crafted link cannot point the reader at another tree.
"""

from __future__ import annotations

import zlib
from pathlib import Path
from typing import Any

import lief

from blint.logger import LOG


def macho_slices(path: str) -> list[lief.MachO.Binary]:
    """Every slice of a Mach-O file, thin binaries included."""
    fat = lief.MachO.parse(path)
    if not fat or isinstance(fat, lief.lief_errors):
        return []
    slices = []
    for index in range(len(fat)):
        slice_obj = fat.at(index)
        if slice_obj and not isinstance(slice_obj, lief.lief_errors):
            slices.append(slice_obj)
    return slices


def find_dsym_image(binary_path: str, binary_uuid: bytes | None) -> str | None:
    """The DWARF image of the .dSYM bundle beside a Mach-O binary.

    The bundle's UUID must match the binary's LC_UUID; a mismatched bundle
    is ignored with a warning, because line numbers from another build are
    worse than no source positions. A binary without a UUID cannot be
    checked, so its bundle is accepted as-is.
    """
    binary = Path(binary_path)
    candidate = binary.with_name(binary.name + ".dSYM") / "Contents" / "Resources" / "DWARF" / binary.name
    if not candidate.is_file():
        return None
    if binary_uuid is None:
        LOG.debug(f"{binary_path}: .dSYM bundle found but the binary carries no LC_UUID to check it against")
        return str(candidate)
    for slice_obj in macho_slices(str(candidate)):
        uuid = None
        try:
            if slice_obj.uuid and getattr(slice_obj.uuid, "uuid", None):
                uuid = bytes(slice_obj.uuid.uuid)
        except (AttributeError, TypeError, ValueError):
            uuid = None
        if uuid == binary_uuid:
            return str(candidate)
    LOG.warning(
        f"Ignoring {candidate}: its UUID does not match {binary_path}'s LC_UUID "
        f"({binary_uuid.hex()}); source positions would be wrong."
    )
    return None


def find_separate_debug_file(
    binary_path: str,
    gnu_debuglink: tuple[str, int] | None,
    build_id: str | None,
    debug_dirs: list[str],
) -> str | None:
    """The separate debug file a binary names, if one can be read.

    debug_dirs are the user's --debug-dir entries. The binary's own
    directory is always searched as well (and nothing beyond the two).
    The debug-link candidate is only returned when its CRC32 matches the
    candidate file's contents, and build-id candidates live under
    <root>/.build-id/xx/rest.debug.
    """
    binary = Path(binary_path)
    own_dir = binary.parent
    roots: list[Path] = [own_dir]
    for entry in debug_dirs:
        root = Path(entry)
        if root.is_dir() and root not in roots:
            roots.append(root)
    relative_dir = None
    if gnu_debuglink:
        link_name, crc = gnu_debuglink
        name = _plain_filename(link_name)
        if name:
            directories = [own_dir, own_dir / ".debug"]
            for root in roots[1:]:
                directories.append(root)
                if relative_dir is None:
                    relative_dir = _safe_relative_dir(own_dir)
                if relative_dir:
                    directories.append(root / relative_dir)
            for directory in directories:
                candidate = directory / name
                if candidate.is_file() and _crc_matches(candidate, crc):
                    return str(candidate)
            LOG.debug(
                f"{binary_path}: no separate debug file named {name} with CRC {crc:08x} in "
                f"{', '.join(str(d) for d in directories)}"
            )
    if build_id:
        for root in roots:
            candidate = root / ".build-id" / build_id[:2] / f"{build_id[2:]}.debug"
            if candidate.is_file():
                return str(candidate)
    return None


def _plain_filename(name: str) -> str | None:
    """The link name if it is a plain file name, else None.

    A .gnu_debuglink field holds a file name, not a path. Treating
    anything with a separator as unusable keeps a crafted binary from
    steering the reader outside the directories it is allowed to search.
    """
    stripped = name.strip()
    if not stripped or "/" in stripped or "\\" in stripped or stripped in (".", ".."):
        return None
    return stripped


def _safe_relative_dir(own_dir: Path) -> str | None:
    """The binary's directory as a single name, when it has one.

    Only the last path component is used: a debug directory mirrors the
    shape `<debug-dir>/<library directory>/<debug file>`, and a single
    component cannot climb out of the roots the search is allowed to use.
    """
    name = own_dir.name
    return name or None


def _crc_matches(candidate: Path, expected_crc: int) -> bool:
    """True when the candidate file's CRC32 equals the link's."""
    try:
        return zlib.crc32(candidate.read_bytes()) & 0xFFFFFFFF == expected_crc
    except OSError:
        return False


def elf_container(path: str, lief_obj: Any = None):
    """A parsed lief ELF object for a debug file, or None."""
    parsed_obj = lief_obj if isinstance(lief_obj, lief.ELF.Binary) else lief.parse(path)
    if not parsed_obj or isinstance(parsed_obj, lief.lief_errors):
        return None
    return parsed_obj
