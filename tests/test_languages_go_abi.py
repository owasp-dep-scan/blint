"""Go ABI0 detection from the pclntab.

Go names the stack-convention (ABI0) copy of a function ``<name>.abi0`` in
its symbol table, but the pclntab keeps only ``<name>``, so a stripped
build, or a PE build read from the pclntab, has to recover the convention
from the ``_func`` records. Expected addresses come from ``go tool nm`` on
the unstripped builds; the sources that fix the convention are the Go
runtime's assembly (``TEXT runtime·memmove<ABIInternal>`` in
memmove_amd64.s, ``TEXT runtime·gogo(SB)`` in asm_amd64.s) and cmd/cgo,
which writes every ``_Cfunc_`` call shim with ``//go:cgo_unsafe_args``.

Fixtures:

- ``tests/data/memory-safety/bin/go/linux-amd64/default/gofixtures`` and
  its ``stripped`` twin (go1.27.4, cgo on). ``go tool nm`` on the
  unstripped build lists 126 ``.abi0`` functions; the stripped build keeps
  the same layout.
- ``tests/data/languages/go-cgo/go-cgo-darwin-arm64-stripped`` (go1.27.5,
  ``go build -ldflags="-s -w" -trimpath``). The build reproduces byte for
  byte; the same command without ``-ldflags`` gives the unstripped twin,
  whose ``__text`` starts at 0x100001ac0 against 0x100000990 here
  (``otool -l``), so every address below is the twin's ``go tool nm``
  address less 0x1130. The twin lists 182 ``.abi0`` functions; 35 of them
  are runtime libc shims compiled straight to ABI0 with
  ``//go:cgo_unsafe_args`` in runtime/sys_darwin.go and
  sys_darwin_arm64.go (``runtime.pthread_create``), which carry no mark
  in the pclntab and come from the ``GO_UNMARKED_ABI0`` table.
- ``tests/data/languages/go-win/gowin-windows-amd64-stripped.exe`` from
  ``go-win/main.go`` (go1.27.5, ``GOOS=windows GOARCH=amd64
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w"``). The twin built
  without ``-ldflags`` keeps the same addresses and lists 95 ``.abi0``
  functions, among them ``time.now.abi0``, which runtime/time_windows_amd64.s
  defines for package time and so gets no ArgInfo funcdata.

The same rules, checked against ``go tool nm`` on go1.27.5 builds of a
small fmt program, find every ``.abi0`` function with no false positive
on darwin-arm64 (176), darwin-amd64 (177), windows-amd64 (98),
windows-arm64 (89), linux-amd64 (119), linux-arm64 (110) and linux-s390x
(119), with and without ``-ldflags=-s``.
"""

from pathlib import Path

import lief
import pytest

from blint.lib.binary import parse
from blint.lib.languages import attribute_functions, read_go_pclntab

DATA = Path(__file__).parent / "data"
GOFIXTURES = DATA / "memory-safety" / "bin" / "go" / "linux-amd64" / "default" / "gofixtures"
GOFIXTURES_STRIPPED = (
    DATA / "memory-safety" / "stripped" / "go" / "linux-amd64" / "default" / "gofixtures"
)
GO_CGO_DARWIN = DATA / "languages" / "go-cgo" / "go-cgo-darwin-arm64-stripped"

# go tool nm on the unstripped linux-amd64 gofixtures.
AMD64_ABI0 = {
    0x10D9BC0: "internal/bytealg.IndexByte",  # TEXT ·IndexByte(SB), assembly
    0x114EBE0: "runtime.gogo",  # assembly, single copy
    0x11504E0: "runtime.asmcgocall",  # assembly; the Go wrapper is 0x1152be0
    0x11528C0: "runtime.osinit",  # ABI0 wrapper of a Go function, no arguments
    0x1152820: "runtime.debugCallWrap",  # ABI0 wrapper of a Go function
    0x115F120: "reflect.callMethod",  # both copies carry the wrapper funcID
    0x116C460: "main._Cfunc_bad_cgo_copy",  # cgo shim
    0x116C4E0: "main._Cfunc_free",
    0x116C560: "main._Cfunc_good_cgo_copy",
    0x116C5E0: "main._cgo_cmalloc",
}
AMD64_ABIINTERNAL = {
    0x1150F40: "runtime.memmove",  # TEXT runtime·memmove<ABIInternal>
    0x10D9A40: "runtime.memequal",  # TEXT runtime·memequal<ABIInternal>
    0x10D96A0: "internal/bytealg.Compare",  # TEXT ·Compare<ABIInternal>
    0x1152BE0: "runtime.asmcgocall",  # ABIInternal wrapper of the assembly
    0x1113F80: "runtime.osinit",
    0x10E6B00: "runtime.debugCallWrap",
    0x115CA00: "reflect.callMethod",
    0x116C360: "main._Cfunc_CString",  # cgo builtin written as plain Go
}

# go tool nm on the unstripped darwin-arm64 twin, less 0x1130.
ARM64_ABI0 = {
    0x1000764D0: "runtime.asmcgocall",
    0x100077DA0: "runtime.osinit",
    0x100084E90: "reflect.callMethod",
    0x1000734D0: "runtime.fcntl",  # Go function pinned to ABI0; its wrapper is ABIInternal
    0x10009BAD0: "main._Cfunc_cfn",
    0x10009BB50: "main._cgo_cmalloc",
    0x10005B180: "runtime.pthread_create",  # cgo_unsafe_args, from the table
}
ARM64_ABIINTERNAL = {
    0x100076C40: "runtime.memmove",
    0x100007EB0: "runtime.memequal",
    0x100077F70: "runtime.asmcgocall",
    0x10003B3E0: "runtime.osinit",
    0x100082BD0: "reflect.callMethod",
    0x100077FA0: "runtime.fcntl",
    0x10009BA00: "main._Cfunc_CString",
}


@pytest.mark.parametrize("path", [GOFIXTURES, GOFIXTURES_STRIPPED], ids=["symbols", "stripped"])
def test_amd64_abi0_functions_match_go_tool_nm(path):
    abi0: set[int] = set()
    names = read_go_pclntab(lief.parse(str(path)), abi0=abi0)
    for address, name in {**AMD64_ABI0, **AMD64_ABIINTERNAL}.items():
        assert names[address] == name
    assert {address for address in AMD64_ABI0 if address not in abi0} == set()
    assert {address for address in AMD64_ABIINTERNAL if address in abi0} == set()
    assert len(abi0) == 126


def test_stripped_darwin_arm64_abi0_functions_match_the_twin():
    attribution = attribute_functions(parse(str(GO_CGO_DARWIN)), lief.parse(str(GO_CGO_DARWIN)))
    for address, name in {**ARM64_ABI0, **ARM64_ABIINTERNAL}.items():
        assert attribution.by_address[address].name == name
    assert {address for address in ARM64_ABI0 if address not in attribution.go_abi0} == set()
    assert {address for address in ARM64_ABIINTERNAL if address in attribution.go_abi0} == set()
    assert len(attribution.go_abi0) == 182


GO_WIN = DATA / "languages" / "go-win" / "gowin-windows-amd64-stripped.exe"
# go tool nm on the unstripped windows-amd64 twin.
WIN_ABI0 = {
    0x14007A060: "time.now",  # TEXT time·now(SB) in runtime/time_windows_amd64.s
    0x140078300: "runtime.asmcgocall",
    0x1400769C0: "runtime.gogo",
    0x14007CB00: "runtime.osinit",
}
WIN_ABIINTERNAL = {
    0x140081EC0: "main.Probe",
    0x14007CE20: "runtime.asmcgocall",
    0x140078D80: "runtime.memmove",
    0x14003DB40: "runtime.osinit",
}


def test_stripped_windows_amd64_abi0_functions_match_the_twin():
    attribution = attribute_functions(parse(str(GO_WIN)), lief.parse(str(GO_WIN)))
    for address, name in {**WIN_ABI0, **WIN_ABIINTERNAL}.items():
        # A pclntab-only record keeps the name in ``detail``.
        record = attribution.by_address[address]
        assert (record.name or record.detail) == name
    assert {address for address in WIN_ABI0 if address not in attribution.go_abi0} == set()
    assert {address for address in WIN_ABIINTERNAL if address in attribution.go_abi0} == set()
    assert len(attribution.go_abi0) == 95


def test_unmarked_abi0_rows_follow_the_build_target():
    from blint.lib.languages import _unmarked_abi0_names

    assert "time.now" in _unmarked_abi0_names(("windows", "amd64", 27))
    assert "time.now" not in _unmarked_abi0_names(("windows", "arm", 26))
    assert "time.now" not in _unmarked_abi0_names(("linux", "amd64", 27))
    # syscall.syscall9 was a cgo_unsafe_args shim in go1.20 to go1.24 only.
    assert "syscall.syscall9" in _unmarked_abi0_names(("darwin", "arm64", 22))
    assert "syscall.syscall9" not in _unmarked_abi0_names(("darwin", "arm64", 27))
    assert "syscall.syscall9" not in _unmarked_abi0_names(("darwin", "arm64", None))
    assert "runtime.pthread_create" in _unmarked_abi0_names(("darwin", "arm64", None))
    assert _unmarked_abi0_names(None) == frozenset()


# go1.18 to go1.21 builds of go-old/main.go (``GOOS=linux CGO_ENABLED=0
# go build -trimpath -ldflags="-s -w"`` with go1.18.10, go1.19.13,
# go1.20.14 and go1.21.13). The go1.18 and go1.19 pclntab is the go1.18
# layout, whose ``_func`` keeps funcID at byte 36 and nfuncdata at byte 39;
# go1.20 and go1.21 use the go1.20 layout, so their rows are chosen by the
# build version. All four assemblers gave ArgInfo only to assembly written
# without a package prefix, so ``runtime·gogo`` and the like are found
# through GO_ABIINTERNAL_ASSEMBLY. Expected values are ``go tool nm``
# on the unstripped twins, which keep the same addresses.
#
# Other builds checked the same way, all with every ``.abi0`` function found
# and no false positive, plain and stripped, but too large to keep (2.4 to
# 2.5 MB stripped): go1.18.10 and go1.19.13 cgo builds for linux-amd64 (98
# and 90) and linux-arm64 (93 and 86), linked with ``zig cc -target
# <arch>-linux-musl``; the go1.18.10 ones keep no readable build
# information, so GOARCH comes from the ELF machine. go1.20.14 and go1.21.13
# cgo builds for linux-amd64 (85 and 85) and linux-arm64 (81 and 82) match
# too. So do the non-cgo builds not kept here: go1.18.10 linux-arm64 (82),
# go1.19.13 linux-amd64 (84), go1.20.14 linux-amd64 (79) and go1.21.13
# linux-arm64 (74).
GO_OLD = DATA / "languages" / "go-old"
OLD_BUILDS = {
    "go1.18.10-linux-amd64-stripped": (
        88,
        {
            0x452160: "runtime.abort",
            0x451E00: "runtime.asminit",
            0x451E40: "runtime.gogo",
            0x4521A0: "runtime.cputicks",
            0x454120: "runtime.clone",
            0x452080: "runtime.asmcgocall",
            0x4545E0: "runtime.osinit",
        },
        {
            0x4552A0: "main.Probe",
            0x4530A0: "runtime.memmove",  # TEXT runtime·memmove<ABIInternal>
            0x402100: "runtime.memequal",
            0x451E60: "runtime.mcall",
            0x4548C0: "runtime.asmcgocall",
            0x428E00: "runtime.osinit",
            0x453940: "runtime.sigprofNonGoWrapper",  # file-static, C convention
        },
    ),
    "go1.19.13-linux-arm64-stripped": (
        79,
        {
            0x641A0: "runtime.abort",
            0x63DC0: "runtime.asminit",
            0x63DF0: "runtime.gogo",
            0x65660: "runtime.clone",
            0x640A0: "runtime.asmcgocall",
            0x65950: "runtime.osinit",
        },
        {
            0x66590: "main.Probe",
            0x64A40: "runtime.memmove",
            0x11DD0: "runtime.memequal",
            0x63E00: "runtime.mcall",
            0x65AA0: "runtime.asmcgocall",
            0x3A0A0: "runtime.osinit",
            0x64E20: "runtime.sigprofNonGoWrapper",
        },
    ),
    "go1.20.14-linux-arm64-stripped": (
        74,
        {
            0x62E50: "runtime.abort",
            0x62A70: "runtime.asminit",
            0x62AA0: "runtime.gogo",
            0x62D50: "runtime.asmcgocall",
            0x648C0: "runtime.osinit",
        },
        {
            0x65260: "main.Probe",
            0x636F0: "runtime.memmove",
            0x62AB0: "runtime.mcall",
            0x62E80: "runtime.gcWriteBarrier",  # <ABIInternal> up to go1.20
            0x64A10: "runtime.asmcgocall",
            0x38670: "runtime.osinit",
            0x63AD0: "runtime.sigprofNonGoWrapper",
        },
    ),
    "go1.21.13-linux-amd64-stripped": (
        78,
        {
            0x4548A0: "runtime.abort",
            0x454540: "runtime.asminit",
            0x454580: "runtime.gogo",
            0x4547C0: "runtime.asmcgocall",
            0x456DA0: "runtime.osinit",
        },
        {
            0x457800: "main.Probe",
            0x455760: "runtime.memmove",
            0x4545A0: "runtime.mcall",
            0x454A40: "runtime.gcWriteBarrier1",  # <ABIInternal> from go1.21
            0x4547A0: "runtime.publicationBarrier",
            0x457020: "runtime.asmcgocall",
            0x429BC0: "runtime.osinit",
            0x456000: "runtime.sigprofNonGoWrapper",
        },
    ),
}


@pytest.mark.parametrize("build", sorted(OLD_BUILDS))
def test_pre_go122_abi0_functions_match_go_tool_nm(build):
    path = GO_OLD / build
    count, stack, register = OLD_BUILDS[build]
    attribution = attribute_functions(parse(str(path)), lief.parse(str(path)))
    for address, name in {**stack, **register}.items():
        record = attribution.by_address[address]
        assert (record.name or record.detail) == name
    assert {address for address in stack if address not in attribution.go_abi0} == set()
    assert {address for address in register if address in attribution.go_abi0} == set()
    assert len(attribution.go_abi0) == count
