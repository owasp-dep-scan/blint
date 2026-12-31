#!/bin/sh
# Builds the CET and address-taken fixtures. README.md gives the container for
# each run; the script picks its part by platform and by the glibc it finds.
set -eu
cd "$(dirname "$0")"
# Without page alignment between the segments each file is about 10 KB.
small="-Wl,-z,noseparate-code -Wl,-z,max-page-size=4096"

if [ "$(uname -m)" = aarch64 ]; then
    mkdir -p aarch64
    gcc -O2 $small -fno-pie -no-pie -mbranch-protection=standard -o aarch64/gcc-nopie-standard taken.c
    exit 0
fi
mkdir -p x86_64
cd x86_64
if ldd --version | grep -q 2.31; then
    echo 'int main(void) { return 0; }' > /tmp/tiny.c
    gcc -O2 $small -fPIE -pie -fcf-protection=none -s -o glibc231-none-stripped /tmp/tiny.c
    exit 0
fi
gcc -O2 $small -fPIE -pie -fcf-protection=full -o gcc-pie-full ../taken.c
gcc -O2 $small -fno-pie -no-pie -fcf-protection=full -s -o gcc-nopie-full-stripped ../taken.c
clang -O2 $small -fno-pie -no-pie -fcf-protection=none -o clang-nopie-none ../taken.c
gcc -O2 $small -m32 -fPIE -pie -fcf-protection=full -o gcc-m32-pie-full ../taken.c
# One hand-written object without the property in the link.
gcc -c -Wa,-mx86-used-note=no -o /tmp/unmarked.o ../unmarked.S
for cf in full none; do
    gcc -O2 $small -fPIE -pie -fcf-protection=$cf -o gcc-mixed-$cf ../taken.c ../use_asm.c /tmp/unmarked.o
done
# A number that equals the start of victim(). The address moves with the code,
# so the link is repeated until it is stable.
for how in STORED AS_ARGUMENT; do
    n=0x401999
    for i in 1 2 3; do
        gcc -O2 $small -fno-pie -no-pie -fcf-protection=none -D$how -DNUMBER=$n -o gcc-number-$how ../constant.c
        n=0x$(nm gcc-number-$how | awk '$3 == "victim" {print $1}' | sed 's/^0*//')
    done
done
# What the two linkers say about the unmarked object (see README.md).
gcc -fcf-protection=full -Wl,-z,cet-report=error -o /dev/null ../taken.c ../use_asm.c /tmp/unmarked.o || true
gcc -fcf-protection=full -fuse-ld=lld -Wl,-z,cet-report=error -o /dev/null ../taken.c ../use_asm.c /tmp/unmarked.o || true
