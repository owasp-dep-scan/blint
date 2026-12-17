#!/usr/bin/env bash
# Rebuilds the signature fixtures that tests/test_crypto_review_signatures_*.py
# read. Every key is generated in a temporary directory and deleted on exit;
# no key material is committed. Needs: openssl, osslsigncode, zig, clang with
# the x86_64-linux-gnu target, llvm-strip, codesign and lipo (macOS), and the
# Android build-tools (apksigner) under $ANDROID_HOME.
set -euo pipefail

out="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
bt="${ANDROID_HOME:-$HOME/Library/Android/sdk}/build-tools/36.0.0"

newcert() { # name, key options, subject
  openssl req -x509 -nodes -days 3650 -newkey "$2" ${3:+-pkeyopt "$3"} \
    -keyout "$1.key" -out "$1.crt" -subj "/CN=$4" -addext "subjectKeyIdentifier=hash" 2>/dev/null
}
newcert rsa3072 rsa:3072 "" "blint test RSA-3072"
newcert p256 ec ec_paramgen_curve:P-256 "blint test P-256"
newcert ca4096 rsa:4096 "" "blint test CA RSA-4096"
newcert kmod rsa:4096 "" "blint test module signing key"
openssl req -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-384 -keyout leaf384.key \
  -out leaf384.csr -subj "/CN=blint test leaf P-384" 2>/dev/null
openssl x509 -req -in leaf384.csr -CA ca4096.crt -CAkey ca4096.key -CAcreateserial \
  -out leaf384.crt -days 3650 -sha512 2>/dev/null
cat leaf384.crt ca4096.crt >chain384.pem
openssl req -x509 -nodes -days 3650 -newkey ec -pkeyopt ec_paramgen_curve:P-384 \
  -keyout apk384.key -out apk384.crt -subj "/CN=blint test APK P-384" 2>/dev/null
for k in rsa3072 apk384; do
  openssl pkcs12 -export -inkey "$k.key" -in "$k.crt" -out "$k.p12" -passout pass:testpass -name k
done

# PE: a 3 KB image with no CRT, signed three ways; the last one carries a
# nested signature (osslsigncode -nest) whose leaf is issued by a CA.
printf 'int start(void){return 0;}\n' >tiny.c
zig cc -target x86_64-windows-gnu -Os -s -nostdlib -Wl,--entry=start -Wl,--subsystem,console tiny.c -o tiny.exe
osslsigncode sign -certs rsa3072.crt -key rsa3072.key -h sha256 -in tiny.exe -out "$out/pe-authenticode-rsa3072.exe"
osslsigncode sign -certs p256.crt -key p256.key -h sha256 -in tiny.exe -out "$out/pe-authenticode-p256.exe"
osslsigncode sign -certs rsa3072.crt -key rsa3072.key -h sha384 -in tiny.exe -out primary.exe
osslsigncode sign -certs chain384.pem -key leaf384.key -h sha512 -nest -in primary.exe \
  -out "$out/pe-authenticode-nested-chain.exe"

# Mach-O: ad hoc signatures with SHA-1 and SHA-256 CodeDirectories, and a
# universal binary whose slices are signed differently.
printf 'int main(void){return 0;}\n' >m.c
clang -Os -arch arm64 m.c -o arm64 && clang -Os -arch x86_64 m.c -o x86_64 && strip arm64 x86_64
cp arm64 "$out/macho-codesign-sha1-sha256"
codesign -f -s - --digest-algorithm=sha1,sha256 "$out/macho-codesign-sha1-sha256"
codesign -f -s - --digest-algorithm=sha256 x86_64
codesign -f -s - --digest-algorithm=sha1,sha256 arm64
lipo -create x86_64 arm64 -output "$out/macho-fat-codesign-mixed"

# Kernel module: signed the way scripts/sign-file signs (CMS_NOCERTS,
# CMS_NOATTR, the key identifier as the signer id, detached), then the
# module_signature trailer (id_type 2, big-endian sig_len) and the marker.
cat >mod.c <<'EOF'
static const char __attribute__((section(".modinfo"), used)) license[] = "license=GPL";
static int value = 7;
int init_module(void) { return value - 7; }
void cleanup_module(void) { value = 0; }
EOF
clang -target x86_64-linux-gnu -O2 -c mod.c -o mod.o && llvm-strip --strip-debug mod.o
openssl cms -sign -binary -noattr -nocerts -nosmimecap -keyid -md sha512 -outform DER \
  -signer kmod.crt -inkey kmod.key -in mod.o -out mod.p7s
python3 - "$out/kernel-module-sha512.ko" <<'EOF'
import struct, sys
module, signature = open("mod.o", "rb").read(), open("mod.p7s", "rb").read()
trailer = struct.pack(">BBBBB3xI", 0, 0, 2, 0, 0, len(signature))
open(sys.argv[1], "wb").write(module + signature + trailer + b"~Module signature appended~\n")
EOF

# MSIX: a stored-entry package with its block map, signed by osslsigncode.
python3 - tiny.exe unsigned.msix <<'EOF'
import base64, hashlib, sys, zipfile
manifest = b"""<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10">
  <Identity Name="Blint.TestPackage" Publisher="CN=blint test RSA-3072" Version="1.0.0.0" ProcessorArchitecture="x64"/>
  <Properties><DisplayName>blint test</DisplayName><PublisherDisplayName>blint</PublisherDisplayName><Logo>logo.png</Logo></Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.22621.0"/></Dependencies>
  <Resources><Resource Language="en-us"/></Resources>
  <Applications><Application Id="App" Executable="m.exe" EntryPoint="Windows.FullTrustApplication"><uap:VisualElements DisplayName="blint test" Description="blint test" BackgroundColor="transparent" Square150x150Logo="logo.png" Square44x44Logo="logo.png"/></Application></Applications>
</Package>
"""
files = {"AppxManifest.xml": manifest, "m.exe": open(sys.argv[1], "rb").read()}
def blocks(data):
    return "".join('<Block Hash="%s"/>' % base64.b64encode(hashlib.sha256(data[i:i + 65536]).digest()).decode()
                   for i in range(0, max(len(data), 1), 65536))
block_map = ('<?xml version="1.0" encoding="UTF-8"?>\n<BlockMap xmlns="http://schemas.microsoft.com/appx/2010/blockmap" '
             'HashMethod="http://www.w3.org/2001/04/xmlenc#sha256">')
for name, data in files.items():
    block_map += '<File Name="%s" Size="%d" LfhSize="%d">%s</File>' % (name, len(data), 30 + len(name), blocks(data))
block_map += "</BlockMap>"
types = (b'<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
         b'<Default Extension="xml" ContentType="application/vnd.ms-appx.manifest+xml"/>'
         b'<Default Extension="exe" ContentType="application/x-msdownload"/>'
         b'<Override PartName="/AppxBlockMap.xml" ContentType="application/vnd.ms-appx.blockmap+xml"/></Types>')
with zipfile.ZipFile(sys.argv[2], "w", zipfile.ZIP_STORED) as archive:
    for name, data in [*files.items(), ("AppxBlockMap.xml", block_map.encode()), ("[Content_Types].xml", types)]:
        archive.writestr(zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0)), data)
EOF
osslsigncode sign -certs rsa3072.crt -key rsa3072.key -in unsigned.msix -out "$out/msix-rsa3072.msix"

# APK: the EC corpus package re-signed with key rotation, the P-384 key for
# SDK 24-32 (v2, v3) and the RSA-3072 key from SDK 33 on (v3.1).
"$bt/apksigner" rotate --out lineage.bin --old-signer --ks apk384.p12 --ks-type PKCS12 \
  --ks-pass pass:testpass --new-signer --ks rsa3072.p12 --ks-type PKCS12 --ks-pass pass:testpass
"$bt/apksigner" sign --ks apk384.p12 --ks-type PKCS12 --ks-pass pass:testpass \
  --next-signer --ks rsa3072.p12 --ks-type PKCS12 --ks-pass pass:testpass \
  --lineage lineage.bin --rotation-min-sdk-version 33 \
  --out "$out/apk-v31-p384-rsa3072.apk" "$out/corpus-ec-signed.apk"
rm -f "$out/apk-v31-p384-rsa3072.apk.idsig"
