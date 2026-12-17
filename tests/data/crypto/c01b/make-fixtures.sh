#!/usr/bin/env bash
# Rebuilds the fixtures that tests/test_crypto_review_c01b.py reads. Every
# key is generated in a temporary directory and deleted on exit; no key
# material is committed. Needs: Homebrew LLVM (clang, ld.lld, llvm-strip),
# zig, openssl and osslsigncode.
set -euo pipefail

out="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
PATH="/opt/homebrew/opt/llvm/bin:/opt/homebrew/bin:$PATH"

so() { # target, source, output, extra linker flags
  clang -target "$1" -O2 -fPIC -fno-stack-protector -c "$2" -o obj.o
  ld.lld -shared -soname "$(basename "$3")" ${4:-} obj.o -o "$3"
  llvm-strip --strip-all "$3"
}

# mbedtls_version_get_number as version.c writes it (MBEDTLS_VERSION_NUMBER
# 0x03060500 from build_info.h), with no banner string anywhere: the
# version is only in the function's code.
cat >mbed.c <<'EOF'
unsigned int mbedtls_version_get_number(void) { return 0x03060500; }
void mbedtls_version_get_string(char *s) { s[0] = '3'; s[1] = 0; }
void mbedtls_aes_init(void *ctx) { *(volatile char *)ctx = 0; }
EOF
for target in x86_64-linux-gnu aarch64-linux-gnu s390x-linux-gnu; do
  so "$target" mbed.c "$out/mbedtls-version-number-${target%%-*}.so"
done

# The liboqs entry points of liboqs 0.17.0 (oqs/kem_kyber.h, sig_falcon.h,
# sig_slh_dsa.h), the names llvm-nm -D prints for the corpus build.
cat >oqs.c <<'EOF'
const char *OQS_version(void) { return "0.17.0"; }
int OQS_KEM_kyber_768_keypair(void *a, void *b) { return a == b; }
int OQS_KEM_ml_kem_768_keypair(void *a, void *b) { return a != b; }
int OQS_SIG_falcon_512_sign(void *a) { return a == 0; }
int OQS_SIG_falcon_padded_1024_sign(void *a) { return a != 0; }
int OQS_SIG_slh_dsa_sha2_256_prehash_sha2_128s_sign(void *a) { return a == (void *)1; }
int OQS_SIG_slh_dsa_shake_256_prehash_shake_256f_sign(void *a) { return a == (void *)2; }
int OQS_SIG_slh_dsa_sha3_224_prehash_shake_128f_sign(void *a) { return a == (void *)3; }
EOF
so x86_64-linux-gnu oqs.c "$out/liboqs-round3-prehash.so"

# Two binaries for the provides links: a library that identifies itself as
# OpenSSL 3.5.4 and defines EVP_aes_128_gcm, and a program that imports
# EVP_sha256 and carries no OpenSSL identification of its own.
cat >ossl.c <<'EOF'
const char *OpenSSL_version(int t) { return t ? "" : "OpenSSL 3.5.4 30 Sep 2025"; }
const void *EVP_aes_128_gcm(void) { return OpenSSL_version; }
EOF
so x86_64-linux-gnu ossl.c "$out/libossl-mini.so"
cat >app.c <<'EOF'
extern const void *EVP_sha256(void);
const void *digest(void) { return EVP_sha256(); }
EOF
clang -target x86_64-linux-gnu -O2 -fPIC -c app.c -o app.o
ld.lld -shared --unresolved-symbols=ignore-all app.o -o "$out/app-imports-sha256.so"
llvm-strip --strip-all "$out/app-imports-sha256.so"

# A program on libsodium's secretstream and XChaCha20-Poly1305 AEAD only
# (sodium/crypto_secretstream_xchacha20poly1305.h,
# crypto_aead_xchacha20poly1305.h). XChaCha20 takes a 192-bit nonce
# through HChaCha20, so these calls are not ChaCha20-Poly1305.
cat >xchacha.c <<'EOF'
extern int crypto_secretstream_xchacha20poly1305_init_push(void *, unsigned char *, const unsigned char *);
extern int crypto_aead_xchacha20poly1305_ietf_encrypt(unsigned char *, unsigned long long *, const unsigned char *,
  unsigned long long, const unsigned char *, unsigned long long, const unsigned char *, const unsigned char *,
  const unsigned char *);
int seal(void *s, unsigned char *h, const unsigned char *k) {
  return crypto_secretstream_xchacha20poly1305_init_push(s, h, k)
       + crypto_aead_xchacha20poly1305_ietf_encrypt(h, 0, k, 0, 0, 0, 0, k, k);
}
EOF
clang -target x86_64-linux-gnu -O2 -fPIC -c xchacha.c -o xchacha.o
ld.lld -shared --unresolved-symbols=ignore-all xchacha.o -o "$out/app-imports-xchacha.so"
llvm-strip --strip-all "$out/app-imports-xchacha.so"

# Rust panic locations: rustc stores the source file of each panic site as
# a string without a terminator, so the paths of a stripped build sit next
# to each other in .rodata. The bytes below are the paths llvm-strings
# prints for the corpus ring_app and awslcrs_app linux-x86_64 builds.
cat >rust.c <<'EOF'
__attribute__((used)) static const char paths[] =
  "/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/ring-0.17.14/src/aead/aes_gcm.rs"
  "called `Option::unwrap()` on a `None` value"
  "/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/ring-0.17.14/src/ec/suite_b/ecdsa/signing.rs"
  "/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/aws-lc-rs-1.20.0/src/ed25519.rs"
  "/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/gimli-0.34.0/src/read/line.rs";
int main(void) { return 0; }
EOF
clang -target x86_64-linux-gnu -O2 -c rust.c -o rust.o
ld.lld -e main rust.o -o "$out/rust-panic-paths"
llvm-strip --strip-all "$out/rust-panic-paths"

# A PE signed by a brainpoolP256r1 key and one signed by a brainpoolP224r1
# key: the curve names a key asset of its own.
printf 'int start(void){return 0;}\n' >tiny.c
zig cc -target x86_64-windows-gnu -Os -s -nostdlib -Wl,--entry=start -Wl,--subsystem,console tiny.c -o tiny.exe
for curve in brainpoolP256r1 brainpoolP224r1; do
  openssl req -x509 -nodes -days 3650 -newkey ec -pkeyopt "ec_paramgen_curve:$curve" \
    -keyout "$curve.key" -out "$curve.crt" -subj "/CN=blint test $curve" 2>/dev/null
  rm -f "$out/pe-authenticode-$curve.exe"
  osslsigncode sign -certs "$curve.crt" -key "$curve.key" -h sha256 -in tiny.exe \
    -out "$out/pe-authenticode-$curve.exe" >/dev/null
done

# A kernel module signed the way scripts/sign-file signs, but with the
# brainpoolP224r1 certificate kept in the CMS so the reader sees the key.
cat >mod.c <<'EOF2'
static const char __attribute__((section(".modinfo"), used)) license[] = "license=GPL";
static int value = 7;
int init_module(void) { return value - 7; }
void cleanup_module(void) { value = 0; }
EOF2
clang -target x86_64-linux-gnu -O2 -c mod.c -o mod.o && llvm-strip --strip-debug mod.o
openssl cms -sign -binary -noattr -nosmimecap -keyid -md sha256 -outform DER \
  -signer brainpoolP224r1.crt -inkey brainpoolP224r1.key -in mod.o -out mod.p7s
python3 - "$out/kernel-module-brainpoolP224r1.ko" <<'EOF2'
import struct, sys
module, signature = open("mod.o", "rb").read(), open("mod.p7s", "rb").read()
trailer = struct.pack(">BBBBB3xI", 0, 0, 2, 0, 0, len(signature))
open(sys.argv[1], "wb").write(module + signature + trailer + b"~Module signature appended~\n")
EOF2

# A library linked against Mbed TLS 3.6 the way libmbedx509 is: its only
# tie to Mbed TLS is the DT_NEEDED entry libmbedcrypto.so.16 (SOVERSION 16
# in library/CMakeLists.txt). llvm-readelf -d lists that entry.
cat >needs.c <<'EOF'
extern int mbedtls_md_setup(void *, const void *, int);
int setup(void *ctx, const void *info) { return mbedtls_md_setup(ctx, info, 0); }
EOF
cat >stub.c <<'EOF'
int mbedtls_md_setup(void *c, const void *i, int h) { return c == i ? h : 0; }
EOF
clang -target x86_64-linux-gnu -O2 -fPIC -c stub.c -o stub.o
ld.lld -shared -soname libmbedcrypto.so.16 stub.o -o libmbedcrypto.so.16
clang -target x86_64-linux-gnu -O2 -fPIC -c needs.c -o needs.o
ld.lld -shared -soname libneeds-mbedcrypto.so needs.o ./libmbedcrypto.so.16 -o "$out/libneeds-mbedcrypto.so"
llvm-strip --strip-all "$out/libneeds-mbedcrypto.so"

# Relocatable objects, the members of static archives. EVP_sha256 is the
# first function of its section (symbol value 0) in all three. The ELF and
# COFF objects keep one section per function (-ffunction-sections), so a
# symbol value is an offset into its own section; the Mach-O object lays
# its one __text section out from address 0. llvm-readelf -S, llvm-readobj
# --sections and llvm-otool -l give the section file offsets, llvm-nm the
# symbol values. libobj-crypto.a holds all three, the way a .a or .lib
# reaches blint.
cat >objcrypto.c <<'EOF2'
const void *EVP_sha256(void) { return (const void *)0x5348; }
int helper_function(int x) { return x * 3 + 1; }
const void *EVP_aes_256_gcm(void) { return helper_function(0x4147) ? (const void *)0x4147 : 0; }
EOF2
clang -target x86_64-linux-gnu -O2 -ffunction-sections -c objcrypto.c -o "$out/obj-crypto-elf.o"
clang -target arm64-apple-macos12 -O2 -c objcrypto.c -o "$out/obj-crypto-macho.o"
clang -target x86_64-pc-windows-msvc -O2 -ffunction-sections -c objcrypto.c -o "$out/obj-crypto-coff.obj"
rm -f "$out/libobj-crypto.a"
(cd "$out" && llvm-ar rcD libobj-crypto.a obj-crypto-elf.o obj-crypto-macho.o obj-crypto-coff.obj)

# An archive member whose only tie to BoringSSL is a section name: gcc
# -fdata-sections puts the string literals of boringssl_self_test_ffdh in
# ".rodata.boringssl_self_test_ffdh.str1.1" (AWS-LC's bcm.c.o carries it),
# and the section attribute gives clang the same name. Like bcm.c.o it
# defines a symbol under the EVP_ prefix. llvm-readelf -S
# lists the section; the string table holds the name, not the code.
cat >sectname.c <<'EOF2'
__attribute__((section(".rodata.boringssl_self_test_ffdh.str1.1"))) const char ffdh_label[] = "FFDH";
const char *EVP_ffdh_name(void) { return ffdh_label; }
EOF2
clang -target x86_64-linux-gnu -O2 -c sectname.c -o "$out/obj-section-name-boringssl.o"

# dup-members.a holds two members named same.o with different contents,
# the way liboqs.a holds several kem.c.o; llvm-ar q appends without
# replacing, and llvm-ar t lists same.o twice.
mkdir -p one two
printf 'first member\n' >one/same.o
printf 'second member, longer\n' >two/same.o
rm -f "$out/dup-members.a"
llvm-ar qD --format=gnu "$out/dup-members.a" one/same.o two/same.o 2>/dev/null

# A static Mbed TLS in miniature: mbver.o defines mbedtls_version_get_number
# returning MBEDTLS_VERSION_NUMBER 0x03060500 and, as library/version.c
# does, mbedtls_version_get_string; mbaes.o defines
# mbedtls_aes_setkey_enc. libmb-one.a holds both; libmb-ver.a and
# libmb-aes.a hold one each, so the library and the asset sit in
# different archives.
cat >mbver.c <<'EOF2'
unsigned mbedtls_version_get_number(void) { return 0x03060500; }
void mbedtls_version_get_string(char *out) { out[0] = '3'; out[1] = '.'; out[2] = '6'; out[3] = '.'; out[4] = '5'; out[5] = 0; }
EOF2
cat >mbaes.c <<'EOF2'
int mbedtls_aes_setkey_enc(void *ctx, const unsigned char *key, unsigned bits) { return ctx == key ? (int)bits : 0; }
EOF2
clang -target x86_64-linux-gnu -O2 -c mbver.c -o mbver.o
clang -target x86_64-linux-gnu -O2 -c mbaes.c -o mbaes.o
rm -f "$out/libmb-one.a" "$out/libmb-ver.a" "$out/libmb-aes.a"
llvm-ar rcD --format=gnu "$out/libmb-one.a" mbver.o mbaes.o
llvm-ar rcD --format=gnu "$out/libmb-ver.a" mbver.o
llvm-ar rcD --format=gnu "$out/libmb-aes.a" mbaes.o
