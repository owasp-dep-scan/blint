"""Finding the file that holds a binary's debug information.

Three places can hold DWARF for a binary that does not carry it itself:

- a Mach-O .dSYM bundle next to the binary, produced by dsymutil;
- a GNU separate debug file named by the .gnu_debuglink section, whose
  CRC32 must match the file it points at;
- a GNU separate debug file placed under a debug directory by build id,
  at .build-id/<first two hex digits>/<remaining digits>.debug.

The search never leaves the directories the user passed (or the BLINT_
variable) and the binary's own directory: a name from .gnu_debuglink is
treated as a plain file name (separators and drive letters in it are not
honoured), and every candidate is resolved, symbolic links included, and
must still lie inside one of those directories.
"""

from __future__ import annotations

import zlib
from pathlib import Path
from typing import Any

import lief

from blint.lib.debuginfo.sections import elf_build_id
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
    if not candidate.is_file() or not _inside(candidate, [binary.parent]):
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
    candidate file's contents. It is looked for beside the binary, in its
    .debug subdirectory, and in each debug directory both directly and at
    the binary's absolute directory below it, the layout GDB and the
    distributions use (/usr/lib/debug/usr/lib/libz.so.1.debug). Build-id
    candidates live under <root>/.build-id/xx/rest.debug and must carry the
    same build id.
    """
    binary = Path(binary_path)
    own_dir = binary.parent
    roots: list[Path] = [own_dir]
    for entry in debug_dirs:
        root = Path(entry)
        if root.is_dir() and root not in roots:
            roots.append(root)
    if gnu_debuglink:
        link_name, crc = gnu_debuglink
        name = _plain_filename(link_name)
        if name:
            directories = [own_dir, own_dir / ".debug"]
            mirrored = _mirrored_dir(own_dir)
            for root in roots[1:]:
                directories.append(root)
                if mirrored is not None:
                    directories.append(root / mirrored)
            for directory in directories:
                candidate = directory / name
                if candidate.is_file() and _inside(candidate, roots) and _crc_matches(candidate, crc):
                    return str(candidate)
            LOG.debug(
                f"{binary_path}: no separate debug file named {name} with CRC {crc:08x} in "
                f"{', '.join(str(d) for d in directories)}"
            )
    if build_id:
        for root in roots:
            candidate = root / ".build-id" / build_id[:2] / f"{build_id[2:]}.debug"
            if candidate.is_file() and _inside(candidate, roots) and _build_id_matches(candidate, build_id):
                return str(candidate)
    return None


def _inside(candidate: Path, roots: list[Path]) -> bool:
    """True when the candidate, links resolved, lies inside one of the roots."""
    try:
        resolved = candidate.resolve()
        return any(resolved.is_relative_to(root.resolve()) for root in roots)
    except (OSError, RuntimeError, ValueError):
        return False


def _build_id_matches(candidate: Path, build_id: str) -> bool:
    """True when the candidate debug file carries the build id it is filed under."""
    parsed_obj = elf_container(str(candidate))
    return parsed_obj is not None and elf_build_id(parsed_obj) == build_id.lower()


def _plain_filename(name: str) -> str | None:
    """The link name if it is a plain file name, else None.

    A .gnu_debuglink field holds a file name, not a path. Treating
    anything with a separator as unusable keeps a crafted binary from
    steering the reader outside the directories it is allowed to search.
    """
    stripped = name.strip()
    if (
        not stripped
        or any(c in stripped for c in ("/", "\\", ":", "\0"))
        or stripped in (".", "..")
    ):
        # A colon would name a drive (D:x) or an NTFS stream on Windows.
        return None
    return stripped


def _mirrored_dir(own_dir: Path) -> Path | None:
    """The binary's absolute directory without its root, for <debug-dir>/<that>.

    The resolved path has no '..' parts, so joining it under a debug
    directory stays inside that directory.
    """
    try:
        parts = own_dir.resolve().parts[1:]
    except (OSError, RuntimeError):
        return None
    return Path(*parts) if parts else None


def _crc_matches(candidate: Path, expected_crc: int) -> bool:
    """True when the candidate file's CRC32 equals the link's."""
    crc = 0
    try:
        with candidate.open("rb") as handle:
            while chunk := handle.read(1 << 20):
                crc = zlib.crc32(chunk, crc)
    except OSError:
        return False
    return crc & 0xFFFFFFFF == expected_crc


def elf_container(path: str, lief_obj: Any = None):
    """A parsed lief ELF object for a debug file, or None."""
    parsed_obj = lief_obj if isinstance(lief_obj, lief.ELF.Binary) else lief.parse(path)
    if not parsed_obj or isinstance(parsed_obj, lief.lief_errors):
        return None
    return parsed_obj
