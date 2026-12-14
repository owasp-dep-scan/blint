#!/usr/bin/env python3
"""Snapshot the header prototypes of the library-function table.

For every platform family zig ships C headers for, this script asks the
compiler for each function declaration the headers hold, and writes,
for each name the table lists for that family, the parameter count, the
variadic mark and the kind of each parameter: ``p`` for a pointer (an
array, a function pointer, a ``va_list`` and glibc's transparent
socket-address unions included) and ``v`` for any other value. Names the
headers do not declare are listed as undeclared, so a table entry added
without regenerating the snapshot is caught by the test rather than
left unchecked. The snapshot is read from the headers, so it stays an
independent source: the table supplies only the names to look up.

zig ships headers for glibc, musl, mingw-w64 (which declares the msvcrt
and UCRT functions), the macOS SDK and wasi-libc. glibc is read a
second time with ``_FORTIFY_SOURCE=2`` at ``-O2`` for the names the
plain headers lack, which are the ``__*_chk`` wrappers. It ships no bionic headers, and the C++ runtime entries take
their prototypes from <new>, so those families are not in the snapshot.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from blint.lib.memsafe.apis import load

# The families zig can check: the triple, the feature macros the headers
# need, and any extra compiler flags.
FAMILY_TRIPLES = {
    "glibc": ("x86_64-linux-gnu", ["_GNU_SOURCE"], []),
    "musl": ("x86_64-linux-musl", ["_GNU_SOURCE"], []),
    "darwin": ("x86_64-macos", ["_DARWIN_C_SOURCE"], []),
    "msvcrt": ("x86_64-windows-gnu", [], []),
    "ucrt": ("x86_64-windows-gnu", ["_UCRT"], []),
    "mingw": ("x86_64-windows-gnu", [], []),
    "wasi": (
        "wasm32-wasi",
        [
            "_GNU_SOURCE",
            "_WASI_EMULATED_SIGNAL",
            "_WASI_EMULATED_MMAN",
            "_WASI_EMULATED_PROCESS_CLOCKS",
            "_WASI_EMULATED_GETPID",
        ],
        ["-D_WASI_EMULATED_SIGNAL", "-D_WASI_EMULATED_MMAN", "-D_WASI_EMULATED_PROCESS_CLOCKS"],
    ),
}

# glibc is read a second time with FORTIFY on, for the __*_chk
# wrappers only: under clang the fortified headers also redeclare open
# and friends as overloads with a fixed mode parameter, which is not
# the prototype the library exports.
FORTIFY_FLAGS = ["-O2", "-D_FORTIFY_SOURCE=2"]

# The ARM EABI helper declarations live in the headers an arm triple
# ships, so glibc and musl are read a second time at arm and the
# records merge into the family the way the fortified ones do.
ARM_TRIPLES = {"glibc": "arm-linux-gnueabihf", "musl": "arm-linux-musleabihf"}

# Every header a table entry cites. A header a family does not ship is
# skipped through __has_include.
HEADERS = (
    "stdlib.h", "string.h", "strings.h", "stdio.h", "unistd.h", "fcntl.h", "signal.h", "pthread.h",
    "sys/socket.h", "sys/stat.h", "sys/time.h", "time.h", "malloc.h", "sys/select.h", "err.h",
    "wchar.h", "wctype.h", "ctype.h", "locale.h", "getopt.h", "dlfcn.h", "sys/mman.h", "dirent.h",
    "setjmp.h", "netdb.h", "poll.h", "sys/ioctl.h", "sys/uio.h", "sys/wait.h", "spawn.h",
    "termios.h", "sys/resource.h", "sched.h", "iconv.h", "langinfo.h", "netinet/in.h",
    "arpa/inet.h", "sys/utsname.h", "pwd.h", "grp.h", "fnmatch.h", "glob.h", "regex.h", "syslog.h",
    "sys/random.h", "sys/epoll.h", "sys/prctl.h", "execinfo.h", "link.h", "sys/statvfs.h",
    "sys/statfs.h", "utime.h", "uchar.h", "stdio_ext.h", "sys/file.h", "sys/xattr.h", "inttypes.h",
    "libgen.h", "nl_types.h", "search.h", "sys/sysctl.h", "mach/mach.h", "mach-o/dyld.h",
    "libproc.h", "copyfile.h", "malloc/malloc.h", "sys/eventfd.h", "sys/timerfd.h",
    "sys/inotify.h", "sys/sendfile.h", "ifaddrs.h", "net/if.h", "unwind.h", "cxxabi.h",
    "windows.h", "winsock2.h", "ws2tcpip.h", "io.h", "process.h", "direct.h", "conio.h",
    "objbase.h", "combaseapi.h", "oleauto.h", "bcrypt.h", "tlhelp32.h", "shlobj.h", "shellapi.h",
    "ntsecapi.h", "userenv.h", "psapi.h", "dbghelp.h", "winternl.h", "synchapi.h",
    "processthreadsapi.h", "new.h", "wasi/api.h", "wasi/libc.h", "assert.h", "errno.h",
    "sys/errno.h", "math.h", "xlocale.h", "sys/auxv.h", "mach/mach_time.h", "dispatch/dispatch.h",
)


def probe_source(defines: list[str]) -> str:
    """One translation unit that includes every header the family has."""
    lines = [f"#define {macro} 1" for macro in defines]
    for header in HEADERS:
        lines += [f"#if __has_include(<{header}>)", f"#include <{header}>", "#endif"]
    return "\n".join(lines) + "\n"


def parameter_kind(node: dict) -> str:
    """``p`` for a parameter that carries an address, ``v`` otherwise."""
    kind = node.get("type", {})
    text = kind.get("desugaredQualType") or kind.get("qualType") or ""
    if "*" in text or "[" in text or "va_list" in text or "SOCKADDR_ARG" in text:
        return "p"
    return "v"


def declarations(triple: str, defines: list[str], flags: list[str], workdir: Path) -> dict[str, list]:
    """The header declarations of one triple: name to
    [parameter count, variadic, parameter kinds]."""
    probe = workdir / "probe.c"
    probe.write_text(probe_source(defines), encoding="utf-8")
    dump = subprocess.run(
        ["zig", "cc", "-target", triple, *flags, "-fsyntax-only", "-Wno-everything", "-Xclang", "-ast-dump=json", str(probe)],
        capture_output=True,
        text=True,
        timeout=600,
        cwd=workdir,
    )
    if not dump.stdout.strip():
        raise SystemExit(f"zig gave no AST dump for {triple}: {dump.stderr[-400:]}")
    found: dict[str, list] = {}
    stack = [json.loads(dump.stdout)]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
            continue
        if not isinstance(node, dict):
            continue
        if node.get("kind") == "FunctionDecl" and not node.get("isImplicit") and node.get("name"):
            params = [child for child in node.get("inner") or [] if child.get("kind") == "ParmVarDecl"]
            record = [len(params), 1 if node.get("variadic") else 0, "".join(parameter_kind(p) for p in params)]
            # A name declared more than once keeps the declaration with
            # the most parameters: a K&R-style repeat declares none.
            current = found.get(node["name"])
            if current is None or record[0] > current[0]:
                found[node["name"]] = record
        stack.extend(node.values())
    return found


def checkable_names(table, family: str) -> set[str]:
    """The C spellings the table lists for one family."""
    return {
        spelling
        for entry in table.entries
        if family in entry.families
        for spelling in entry.names
        if not spelling.startswith(("_Z", "?")) and " " not in spelling
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=HERE.parent / "data" / "memory-safety" / "apis-prototypes.json",
        help="the snapshot file to write",
    )
    args = parser.parse_args()
    zig = subprocess.run(["zig", "version"], capture_output=True, text=True, check=False).stdout.strip()
    if not zig:
        raise SystemExit("zig not found on PATH")
    table = load()
    families: dict[str, dict] = {}
    with tempfile.TemporaryDirectory() as directory:
        for family, (triple, defines, flags) in FAMILY_TRIPLES.items():
            declared = declarations(triple, defines, flags, Path(directory))
            if family == "glibc":
                fortified = declarations(triple, defines, flags + FORTIFY_FLAGS, Path(directory))
                for name, record in fortified.items():
                    declared.setdefault(name, record)
            if family in ARM_TRIPLES:
                for name, record in declarations(
                    ARM_TRIPLES[family], defines, flags, Path(directory)
                ).items():
                    declared.setdefault(name, record)
            wanted = checkable_names(table, family)
            families[family] = {
                "declared": {name: declared[name] for name in sorted(wanted & set(declared))},
                "undeclared": sorted(wanted - set(declared)),
            }
            print(f"{family}: {len(wanted & set(declared))} of {len(wanted)} names declared by {triple}")
    snapshot = {"generator": "tests/scripts/memsafe_apis_prototypes.py", "zig": zig, "families": families}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(snapshot, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
