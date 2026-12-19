#!/usr/bin/env python3
"""Rebuild the memory-safety fixtures in this directory.

Every source under src/ is compiled for the targets listed in TARGETS at -O0
and -O2 with nothing but the code (no stack protector, no FORTIFY, no
sanitizers), once with debug information and once stripped:

    bin/<toolchain>/<target>/plain-<opt>/<fixture>.<ext>       unstripped, DWARF
    stripped/<toolchain>/<target>/plain-<opt>/<fixture>.<ext>  same code, no symbols or debug info

A fixture's name flattens its path under src/: src/binary/bin01_libc_call_sizes.c
becomes binary__bin01_libc_call_sizes. Every build maps this directory to
/corpus in its debug paths, so no binary records where it was built.

Toolchains: zig (clang with zig's bundled C libraries) for ELF, PE and
WebAssembly, and Xcode clang for Mach-O. The tools needed are zig, wasm-ld,
Xcode's clang, strip and dsymutil, and llvm-strip and llvm-objcopy from LLVM
(set LLVM_BIN to their directory; the default is /opt/homebrew/opt/llvm/bin,
then PATH).

    ./build.py                                   # everything
    ./build.py --target linux-x86_64-gnu --opt O2
    ./build.py --out /tmp/rebuild                # write somewhere else
    ./build.py --check /tmp/rebuild              # compare line tables with this directory

After a build the script rewrites manifest.json, which holds the SHA-256 of
every file under bin/ and stripped/. truth.py then derives truth/ and
truth-index.json from the unstripped builds.

ELF debug sections are compressed in place with zlib, as distributions ship
them; DWARF readers decompress them transparently. zig writes a PDB beside
each DLL, which is deleted: every DLL carries DWARF as well (-gdwarf-4), and
that is what the truth files are derived from. Mach-O builds keep their
.dSYM bundles.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE_DIRS = ["src/binary", "src/c", "src/cpp"]
OPTS = ["O0", "O2"]
PROFILE = "plain"
PROFILE_FLAGS = [
    "-g",
    "-fno-stack-protector",
    "-U_FORTIFY_SOURCE",
    "-D_FORTIFY_SOURCE=0",
]

DSYMUTIL = shlex.split(os.environ.get("DSYMUTIL", "xcrun dsymutil"))

TOOLCHAINS = {
    "zig": {"cc": ["zig", "cc"], "cxx": ["zig", "c++"], "common": ["-fno-sanitize=all"], "dsym": False},
    "apple": {"cc": ["xcrun", "clang"], "cxx": ["xcrun", "clang++"], "common": [], "dsym": True},
    # GCC 14 cross compilers from the corpus image, run in Docker with
    # this directory mounted at /corpus. GCC's ARM builds are Thumb-2,
    # which zig's are not, so the two armhf targets together cover
    # both instruction sets.
    "gcc": {"cc": ["arm-linux-gnueabihf-gcc"], "cxx": ["arm-linux-gnueabihf-g++"], "common": [], "dsym": False,
            "docker": "blint-memsafe-gcc:trixie"},
}

TARGETS = [
    {"toolchain": "zig", "name": "linux-x86_64-gnu", "args": ["-target", "x86_64-linux-gnu"],
     "format": "elf", "arch": "x86_64", "ext": ".so", "link": "shared"},
    {"toolchain": "zig", "name": "linux-aarch64-gnu", "args": ["-target", "aarch64-linux-gnu"],
     "format": "elf", "arch": "aarch64", "ext": ".so", "link": "shared"},
    # zig's own link step puts compiler_rt into every 32-bit ARM shared
    # object (about 900 functions and 500 KB each), so these are compiled
    # first and linked with lld, which leaves the runtime calls undefined
    # like the libc ones.
    {"toolchain": "zig", "name": "linux-armhf-gnu", "args": ["-target", "arm-linux-gnueabihf", "-mthumb", "-fPIC"],
     "format": "elf", "arch": "arm", "ext": ".so", "link": "shared",
     "link_cmd": ["zig", "ld.lld", "-shared"]},
    {"toolchain": "zig", "name": "linux-i386-gnu", "args": ["-target", "x86-linux-gnu"],
     "format": "elf", "arch": "i386", "ext": ".so", "link": "shared"},
    {"toolchain": "zig", "name": "linux-riscv64-gnu", "args": ["-target", "riscv64-linux-gnu"],
     "format": "elf", "arch": "riscv64", "ext": ".so", "link": "shared"},
    # The n64 ABI suffix picks the doubleword ABI zig's glibc names;
    # the plain gnu triple reads as n32 there.
    {"toolchain": "zig", "name": "linux-mips64el-gnu", "args": ["-target", "mips64el-linux-gnuabi64"],
     "format": "elf", "arch": "mips64el", "ext": ".so", "link": "shared"},
    # GCC's ARM builds are Thumb-2 (Debian's default for the triple);
    # BIN17_THUMB picks the IT-block asm forms in bin17.
    {"toolchain": "gcc", "name": "linux-armhf-gnu", "args": ["-DBIN17_THUMB"],
     "format": "elf", "arch": "arm", "ext": ".so", "link": "shared"},
    # GCC x86-64 and AArch64 builds with -fstack-clash-protection, the
    # default of Ubuntu's and Fedora's GCC. The probe loop it puts in
    # front of every variable-length allocation moves the stack pointer
    # by a different amount on each iteration, which a rule reading the
    # stack pointer at the allocation alone mistakes for a leak.
    {"toolchain": "gcc", "name": "linux-x86_64-gnu", "cc": ["x86_64-linux-gnu-gcc"],
     "cxx": ["x86_64-linux-gnu-g++"], "args": ["-fstack-clash-protection"],
     "format": "elf", "arch": "x86_64", "ext": ".so", "link": "shared"},
    {"toolchain": "gcc", "name": "linux-aarch64-gnu", "cc": ["aarch64-linux-gnu-gcc"],
     "cxx": ["aarch64-linux-gnu-g++"], "args": ["-fstack-clash-protection"],
     "format": "elf", "arch": "aarch64", "ext": ".so", "link": "shared"},
    {"toolchain": "zig", "name": "windows-x86_64-gnu", "args": ["-target", "x86_64-windows-gnu", "-gdwarf-4"],
     "format": "pe", "arch": "x86_64", "ext": ".dll", "link": "shared"},
    {"toolchain": "zig", "name": "windows-i386-gnu", "args": ["-target", "x86-windows-gnu", "-gdwarf-4"],
     "format": "pe", "arch": "i386", "ext": ".dll", "link": "shared"},
    {"toolchain": "zig", "name": "wasm32-wasi", "args": ["-target", "wasm32-wasi"],
     "format": "wasm", "arch": "wasm32", "ext": ".wasm", "link": "wasm-ld",
     "link_cmd": ["wasm-ld", "--no-entry", "--export-all", "--allow-undefined"]},
    {"toolchain": "apple", "name": "macos-arm64", "args": ["-arch", "arm64"],
     "format": "macho", "arch": "arm64", "ext": ".dylib", "link": "two-step",
     "link_cmd": ["xcrun", "clang", "-arch", "arm64", "-dynamiclib", "-Wl,-undefined,dynamic_lookup"]},
]


CORE = "core"  # every fixture except the C++ ones
ALL = "all"
BINARY = "binary"  # only the src/binary fixtures except the C++ one
BIN17 = ["binary__bin17_arch_i386_arm32"]
STACK_CLASH = ["binary__bin21_gcc_stack_clash"]
BIN24 = ["binary__bin24_arch_riscv64"]
BIN25 = ["binary__bin25_arch_mips64"]

# What is committed: per target and optimisation level, the fixtures built.
# The C++ fixtures link libc++ statically on ELF and carry the mingw runtime
# on PE, which makes each of them several hundred kilobytes, and a PE build of
# any fixture is about 190 KB, so the directory stays small by building those
# only where the table says. `--full` builds every fixture for every target
# and level in TARGETS, including the ones left out here.
# The fixtures built for every format and level the table lists.
EVERY_FORMAT = [
    "binary__bin01_libc_call_sizes",
    "binary__bin02_format_strings",
    "binary__bin04_heap_state",
    "binary__bin05_index_bounds",
    "binary__bin06_wrappers_alloca",
    "binary__bin08_cpp_families",
    "binary__bin14_api_summaries",
    "binary__bin18_detector_traps",
    "binary__bin19_detector_traps2",
    "binary__bin22_return_traps",
    "binary__bin23_string_traps",
]
PE_I386_O0 = ["binary__bin05_index_bounds"]
PE_I386_O2 = ["binary__bin01_libc_call_sizes", "binary__bin14_api_summaries"]
COMMITTED: dict[str, dict[str, str | list[str]]] = {
    "linux-x86_64-gnu": {"O0": CORE, "O2": ALL},
    "linux-aarch64-gnu": {"O0": CORE, "O2": CORE},
    "linux-armhf-gnu": {"O0": BINARY, "O2": BINARY},
    "linux-i386-gnu": {"O0": BINARY, "O2": BINARY},
    # The RISC-V 64 builds carry the architecture traps of bin24.
    "linux-riscv64-gnu": {"O0": BIN24, "O2": BIN24},
    # The MIPS64 builds carry the architecture traps of bin25.
    "linux-mips64el-gnu": {"O0": BIN25, "O2": BIN25},
    # The gcc Thumb-2 build of the armhf target carries the bin17
    # forms the ARM-state zig build cannot show.
    "gcc/linux-armhf-gnu": {"O0": BIN17, "O2": BIN17},
    "gcc/linux-x86_64-gnu": {"O0": STACK_CLASH, "O2": STACK_CLASH},
    "gcc/linux-aarch64-gnu": {"O0": STACK_CLASH, "O2": STACK_CLASH},
    "wasm32-wasi": {"O0": ALL, "O2": ALL},
    "macos-arm64": {"O0": EVERY_FORMAT, "O2": ALL},
    "windows-x86_64-gnu": {"O2": EVERY_FORMAT},
    # 32-bit PE carries no unwind table, so function discovery rests on the
    # prologue and padding scans; these builds are its fixtures.
    "windows-i386-gnu": {"O0": PE_I386_O0, "O2": PE_I386_O2},
}


def committed(target: str, opt: str, fixture: str, toolchain: str = "") -> bool:
    rule = COMMITTED.get(f"{toolchain}/{target}", COMMITTED.get(target, {})).get(opt)
    if rule is None:
        return False
    if isinstance(rule, list):
        return fixture in rule
    if fixture.endswith(("arch_riscv64", "arch_mips64")):
        # The RISC-V 64 and MIPS64 fixtures are committed for their own
        # targets alone, whose builds their tests read.
        return False
    if rule == BINARY:
        return fixture.startswith("binary__") and "cpp_families" not in fixture
    return rule == ALL or not fixture.startswith("cpp__") and "cpp_families" not in fixture


def llvm_tool(name: str) -> str:
    candidate = Path(os.environ.get("LLVM_BIN", "/opt/homebrew/opt/llvm/bin")) / name
    if candidate.exists():
        return str(candidate)
    found = shutil.which(name)
    if not found:
        raise SystemExit(f"{name} not found; set LLVM_BIN to the directory of the LLVM tools")
    return found


def fixture_id(src: Path) -> str:
    return "__".join(src.relative_to(HERE / "src").with_suffix("").parts)


def collect_sources() -> list[Path]:
    found: list[Path] = []
    for d in SOURCE_DIRS:
        found.extend(p for p in sorted((HERE / d).iterdir()) if p.suffix in (".c", ".cpp"))
    return found


def build_jobs(
    out: Path, targets: list[str] | None, opts: list[str] | None, only: list[str] | None, full: bool
) -> list[dict]:
    jobs: list[dict] = []
    for target in TARGETS:
        if targets and target["name"] not in targets:
            continue
        tc = TOOLCHAINS[target["toolchain"]]
        for opt in OPTS:
            if opts and opt not in opts:
                continue
            for src in collect_sources():
                fid = fixture_id(src)
                if only and fid not in only:
                    continue
                if not full and not committed(target["name"], opt, fid, target["toolchain"]):
                    continue
                is_cxx = src.suffix == ".cpp"
                rel = Path(target["toolchain"]) / target["name"] / f"{PROFILE}-{opt}" / (fid + target["ext"])
                binary = out / "bin" / rel
                base = (
                    list(target.get("cxx", tc["cxx"]) if is_cxx else target.get("cc", tc["cc"]))
                    + target["args"]
                    + tc["common"]
                    + [f"-{opt}"]
                    + PROFILE_FLAGS
                    + [f"-ffile-prefix-map={HERE}=/corpus"]
                    + (["-std=c++20"] if is_cxx else ["-std=gnu11"])
                    + ["-w"]
                )
                job = {"target": target, "opt": opt, "source": src, "fixture": fid, "rel": rel,
                       "binary": binary, "stripped": out / "stripped" / rel, "dsym": tc["dsym"]}
                if "link_cmd" in target:
                    job["obj"] = OBJ_DIR / rel.with_suffix(".o")
                    job["compile"] = base + ["-c", str(src), "-o", str(job["obj"])]
                    job["link"] = list(target["link_cmd"]) + [str(job["obj"]), "-o", str(binary)]
                    if target["format"] == "macho":
                        # Without an install name the dylib records the absolute path it was
                        # linked to. Padding the load commands to their maximum keeps the code
                        # at the same addresses wherever the directory is.
                        job["link"] += [f"-Wl,-install_name,@rpath/{binary.name}", "-Wl,-headerpad_max_install_names"]
                else:
                    shared = ["-shared", "-fPIC"] if target["link"] == "shared" else []
                    job["compile"] = base + shared + [str(src), "-o", str(binary)]
                    job["link"] = None
                if "docker" in tc:
                    # The image mounts this directory at /corpus, so
                    # the command carries paths relative to it.
                    def mounted(path: Path) -> str:
                        return "/corpus/" + str(path.relative_to(HERE))

                    job["docker"] = tc["docker"]
                    job["compile"] = [mounted(Path(word)) if word.startswith(str(HERE)) else word for word in job["compile"]]
                    if job.get("link"):
                        job["link"] = [mounted(Path(word)) if word.startswith(str(HERE)) else word for word in job["link"]]
                jobs.append(job)
    return jobs


def tail(text: str, n: int = 6) -> str:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    return "\n".join(lines[-n:])


ZIG_CACHE = "/tmp/blint-memsafe-zig-cache"
# The linker derives a Mach-O UUID from its inputs, object path included.
OBJ_DIR = Path("/tmp/blint-memsafe-obj")
OBJ_MTIME = 1_700_000_000
# Everything is built here and copied to the output directory afterwards. The
# linkers and dsymutil take the path of their output into account (the PE
# timestamp is a hash that includes it, and dsymutil looks for an Info.plist in
# the directories above the binary), so a fixed path keeps the bytes the same
# wherever the output goes.
BUILD_DIR = Path("/tmp/blint-memsafe-build")


def job_env(job: dict) -> dict:
    """zig records the directory of its global cache in the debug information
    of the runtime pieces it builds (compiler_rt on 32-bit ARM, the mingw-w64
    start files on Windows). A fixed directory keeps the user's home out of
    the binaries.

    The cache is kept between builds. zig names the runtime objects it
    compiles into a new cache randomly, and those names feed the build ID and
    timestamp of a DLL, so a PE build from a fresh cache differs from an
    earlier one in about 20 bytes while its code and line table stay the same
    (`--check` compares line tables for that reason). The cache key also
    leaves out the working directory, so delete the cache if a build ever
    shows a compilation directory other than the build directory."""
    env = dict(os.environ)
    if job["target"]["toolchain"] == "zig":
        env["ZIG_GLOBAL_CACHE_DIR"] = ZIG_CACHE
    return env


def run_job(job: dict) -> dict:
    result = {"fixture": job["fixture"], "target": job["target"]["name"], "opt": job["opt"], "ok": False}
    binary: Path = job["binary"]
    binary.parent.mkdir(parents=True, exist_ok=True)
    if job.get("obj"):
        job["obj"].parent.mkdir(parents=True, exist_ok=True)
    env = job_env(job)
    if job.get("docker"):
        argv = ["docker", "run", "--rm", "-v", f"{HERE}:/corpus",
                # Compile and link write into the fixed build directory;
                # mounted at the same path, the command needs no rewriting.
                "-v", f"{BUILD_DIR}:{BUILD_DIR}", "-w", "/corpus",
                job["docker"], "sh", "-c", shlex.join(job["compile"])]
        proc = subprocess.run(argv, capture_output=True, text=True)
        result["compiler"] = " ".join(job["compile"][:2])
    else:
        # zig compiles the C++ runtime it links statically with the working
        # directory as the compilation directory of those units, which the prefix
        # map does not cover, so every command runs in the fixed build directory.
        proc = subprocess.run(job["compile"], cwd=BUILD_DIR, env=env, capture_output=True, text=True)
        if proc.returncode == 0 and job["link"]:
            # The debug map records the object's modification time, and the
            # linker derives the UUID from it.
            os.utime(job["obj"], (OBJ_MTIME, OBJ_MTIME))
            proc = subprocess.run(job["link"], cwd=BUILD_DIR, env=env, capture_output=True, text=True)
    if proc.returncode != 0 or not binary.exists():
        result["error"] = tail(proc.stderr or proc.stdout)
        return result
    if job["dsym"]:
        ds = subprocess.run([*DSYMUTIL, str(binary)], capture_output=True, text=True)
        if ds.returncode != 0:
            result["error"] = "dsymutil: " + tail(ds.stderr)
            return result
        # The relocation record names the absolute path of the dylib, and the
        # debug map in the dylib's symbol table (the stabs dsymutil has just
        # consumed) names the absolute path of the object file.
        shutil.rmtree(binary.with_name(binary.name + ".dSYM") / "Contents" / "Resources" / "Relocations", ignore_errors=True)
        st = subprocess.run(["strip", "-S", str(binary)], capture_output=True, text=True)
        if st.returncode != 0:
            result["error"] = "strip -S: " + tail(st.stderr)
            return result
    # zig writes an import library and a PDB beside a DLL; neither is kept.
    for stray in list(binary.parent.glob("*.lib")) + [binary.with_suffix(".pdb")]:
        stray.unlink(missing_ok=True)
    stripped: Path = job["stripped"]
    stripped.parent.mkdir(parents=True, exist_ok=True)
    if job["target"]["format"] == "macho":
        shutil.copy2(binary, stripped)
        proc = subprocess.run(["strip", "-x", "-S", str(stripped)], capture_output=True, text=True)
    else:
        proc = subprocess.run([llvm_tool("llvm-strip"), "--strip-all", str(binary), "-o", str(stripped)],
                              capture_output=True, text=True)
    if proc.returncode != 0:
        result["error"] = "strip: " + tail(proc.stderr)
        return result
    if job["target"]["format"] == "elf":
        proc = subprocess.run([llvm_tool("llvm-objcopy"), "--compress-debug-sections=zlib", str(binary)],
                              capture_output=True, text=True)
        if proc.returncode != 0:
            result["error"] = "compress: " + tail(proc.stderr)
            return result
    result["ok"] = True
    return result


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def tool_version(cmd: list[str]) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
    except OSError:
        return "unavailable"
    return (proc.stdout or proc.stderr).strip().splitlines()[0] if (proc.stdout or proc.stderr).strip() else "unknown"


def clean(text: str) -> str:
    """Compiler output with this directory and zig's cache shown as relative or fixed paths."""
    return text.replace(str(HERE) + "/", "").replace(str(HERE), ".")


def write_manifest(out: Path, failed: list[dict]) -> int:
    files = {}
    for top in ("bin", "stripped"):
        for path in sorted((out / top).rglob("*")):
            if path.is_file():
                files[path.relative_to(out).as_posix()] = {"sha256": sha256(path), "size": path.stat().st_size}
    manifest = {
        "description": "SHA-256 and size of every file under bin/ and stripped/, and the builds a target could not produce, written by build.py.",
        "tools": {
            "zig": tool_version(["zig", "version"]),
            "apple clang": tool_version(["xcrun", "clang", "--version"]),
            "dsymutil": tool_version([*DSYMUTIL, "--version"]),
            "llvm-strip": tool_version([llvm_tool("llvm-strip"), "--version"]),
            "wasm-ld": tool_version(["wasm-ld", "--version"]),
        },
        "not_built": [
            {"target": r["target"], "opt": r["opt"], "fixture": r["fixture"], "error": clean(r.get("error", ""))}
            for r in sorted(failed, key=lambda r: (r["target"], r["opt"], r["fixture"]))
        ],
        "files": files,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    return len(files)


def check(other: Path, here: Path) -> int:
    """Compare every file under `here`/bin with its twin under `other`: equal
    bytes, or for an object file, an equal line table."""
    dump = llvm_tool("llvm-dwarfdump")
    object_suffixes = {t["ext"] for t in TARGETS}
    same_bytes = same_lines = differing = 0
    for path in sorted((here / "bin").rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(here)
        twin = other / rel
        if not twin.exists():
            print(f"missing in {other}: {rel}")
            differing += 1
        elif sha256(path) == sha256(twin):
            same_bytes += 1
        elif path.suffix in object_suffixes or "DWARF" in rel.parts:
            tables = []
            for item in (path, twin):
                text = subprocess.run([dump, "--debug-line", str(item)], capture_output=True, text=True).stdout
                tables.append([ln for ln in text.splitlines() if ln.startswith("0x")])
            if tables[0] == tables[1] and tables[0]:
                same_lines += 1
            else:
                differing += 1
                print(f"line table differs: {rel}")
        else:
            differing += 1
            print(f"differs: {rel}")
    print(f"{same_bytes} files byte-identical, {same_lines} with identical line tables only, {differing} different")
    return 1 if differing else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", action="append", help="build only this target (linux-x86_64-gnu, ...)")
    ap.add_argument("--opt", action="append", choices=OPTS)
    ap.add_argument("--fixture", action="append", help="build only this fixture (binary__bin01_libc_call_sizes)")
    ap.add_argument("--full", action="store_true", help="build every fixture for every target and level, not only the committed set")
    ap.add_argument("--out", type=Path, default=HERE, help="directory that receives bin/ and stripped/ (default: this directory)")
    ap.add_argument("--check", type=Path, metavar="DIR", help="compare line tables of DIR/bin with this directory's bin and exit")
    args = ap.parse_args()
    if args.check:
        return check(args.check.resolve(), HERE)
    out = args.out.resolve()
    shutil.rmtree(BUILD_DIR, ignore_errors=True)
    jobs = build_jobs(BUILD_DIR, args.target, args.opt, args.fixture, args.full)
    workers = int(os.environ.get("JOBS", os.cpu_count() or 4))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(run_job, jobs))
    shutil.rmtree(OBJ_DIR, ignore_errors=True)
    for top in ("bin", "stripped"):
        if (BUILD_DIR / top).is_dir():
            shutil.copytree(BUILD_DIR / top, out / top, dirs_exist_ok=True)
    shutil.rmtree(BUILD_DIR, ignore_errors=True)
    failed = [r for r in results if not r["ok"]]
    for r in failed:
        print(f"not built: {r['target']}/{r['opt']}/{r['fixture']}: {r.get('error')}", file=sys.stderr)
    print(f"built {len(results) - len(failed)} of {len(results)}")
    if not (args.target or args.opt or args.fixture):
        print(f"manifest.json lists {write_manifest(out, failed)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
