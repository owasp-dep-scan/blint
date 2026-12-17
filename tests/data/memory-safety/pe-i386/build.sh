#!/bin/sh
# Rebuild the 32-bit PE fixtures of tests/test_funcdisc_pe_i386.py:
#
#   unstripped/<name>.dll  COFF symbol table kept (the function starts the test expects)
#   stripped/<name>.dll    the same image with llvm-strip -s
#
# Needs Homebrew LLVM (clang, lld-link, llvm-strip) and zig. No C runtime is linked.
set -e
cd "$(dirname "$0")"
export PATH="${LLVM_BIN:-/opt/homebrew/opt/llvm/bin}:$PATH"
SRC=../src/binary
LINK="lld-link /dll /noentry /nodefaultlib /safeseh:no /Brepro /debug:symtab"
mkdir -p unstripped stripped obj

# Functions reached only through a table, with and without a frame pointer.
clang --target=i686-pc-windows-msvc -O1 -fno-omit-frame-pointer -fno-stack-protector -c i386_funcs.c -o obj/frame.obj
clang --target=i686-pc-windows-msvc -O1 -fomit-frame-pointer -fno-stack-protector -c i386_funcs.c -o obj/frameless.obj
clang-cl --target=i686-pc-windows-msvc /O1 /hotpatch /GS- /Oy- /c i386_funcs.c /Foobj/hotpatch.obj
# MSVC conventions: int3 padding and mov edi, edi hot-patch slots.
clang --target=i686-pc-windows-msvc -c msvc_style.s -o obj/msvc_style.obj
for name in frame frameless hotpatch msvc_style; do
  $LINK /export:entry /out:unstripped/funcs_$name.dll obj/$name.obj
done
mv unstripped/funcs_msvc_style.dll unstripped/msvc_style.dll

# Fixture sources compiled as mingw i386 objects and linked without a runtime;
# the unresolved libc imports are forced.
for opt in O0 O2; do
  objs=""
  for f in bin01_libc_call_sizes bin05_index_bounds bin14_api_summaries bin19_detector_traps2 bin12_contracts_and_input bin11_descriptors_and_pointers; do
    zig cc -target x86-windows-gnu -$opt -fomit-frame-pointer -fno-stack-protector -w -c $SRC/$f.c -o obj/$opt-$f.obj
    objs="$objs obj/$opt-$f.obj"
  done
  $LINK /force:unresolved /opt:noref /out:unstripped/fixtures_${opt}_frameless.dll $objs 2>/dev/null
done
for f in unstripped/*.dll; do llvm-strip -s "$f" -o "stripped/$(basename "$f")"; done
rm -rf obj unstripped/*.lib
