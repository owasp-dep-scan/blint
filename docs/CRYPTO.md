# Cryptography analysis: the crypto block and the CBOM

blint reads the cryptography a binary carries from four kinds of
evidence: the crypto libraries it was built against (with their
versions and FIPS modules), the algorithms its symbol, import, package
and string names state, the cryptography interfaces it uses without
naming what runs, and the signatures the binary itself carries. The
`crypto` block of the metadata JSON records all of it with the evidence
each fact was read from, and `blint sbom` turns the part that names an
algorithm outright into CycloneDX `cryptographic-asset` components.

Wave 0 reads names: symbol, import and package-path rules, library
identification and signatures. Instruction-level evidence (the decoded
cryptography instructions of stage 2's operand model) and the wider
constant scan are wave 1 deliverables and are not emitted here. Hints
never become assets: a generic SIMD instruction, a carry-less multiply,
a rotate, GFNI on its own, CRC, Adler or Base64 name no algorithm.

## The crypto block

`metadata["crypto"]` carries:

- `libraries`: one record per identified crypto library, with the exact
  `version` only where strong evidence backs it, a `purl`
  (`pkg:generic/openssl@3.5.4` and friends), the `evidence` list (each
  entry with a `kind` and a `strength`), and `fips` where an identified
  FIPS module was seen (the OpenSSL FIPS provider, the BoringCrypto
  blob bounds, AWS-LC FIPS, the Go Cryptographic Module).
- `algorithms`: one record per observation whose rule names an
  algorithm, with the registry `identity` (family, variant,
  parameter set, mode, OID), the rule's libraries and the citation of
  the naming header or manual, the evidence kind (`symbol`, `import`,
  `string`, `go-path`) and the address, section and file offset where
  the image maps it.
- `uses`: the interface records (Windows CNG, CryptoAPI, CommonCrypto,
  CryptoKit) that name no algorithm, one grade below a claim.
- `go`: the crypto package paths the pclntab of a Go binary keeps
  (stripped Go binaries still name every function), with the FIPS state
  when the `crypto/internal/fips140/` tree is present.
- `signatures`: what signs the file itself. `apk` (schemes v1 through
  v3.1 from the APK Signing Block, v4 from the `.idsig` sibling),
  `authenticode` (every nested signature's signer digest and
  public-key algorithms, each certificate's signature algorithm with
  its RSA key size or EC curve), `macho` (the CodeDirectory hash type
  of every slice and the CMS signer), `msix` (the AppxSignature.p7x
  CMS, from the bundle or the extracted file), `kernel_module` (the
  module_signature trailer and the PKCS#7 signer) and
  `dotnet_strongname` (the strong-name public key size).

Nothing here is a guess: a parameter set, key size, curve, mode or
padding appears only when the evidence showed it, an algorithm the
registry has no family for stays out of the CBOM with a note, and an
unreadable signature records its state (`absent`, `malformed`,
`parse_failed`) instead of an invention. A file no format parser takes
still runs the block: the readers that need no parser (a bare
`AppxSignature.p7x`, an APK) read the raw bytes, and a file that names
nothing carries no crypto key at all.

## Library identification

The records in `blint/data/crypto/libraries.yml` name each library by
its version strings, banner functions, symbol prefixes, dynamic
dependencies and FIPS markers. Two evidence strengths exist and both
are kept in the record: a banner function that returns the version
string, or a version string beside the library's own symbols, is
strong; a version string alone is weak, because the string may belong
to data the library only borrowed. A weak string never sets the
version on its own; the record notes it and leaves the version unset
unless a second record confirms it.

Only the symbols the binary defines corroborate a version. A program
that imports `EVP_aes_256_gcm` and lists `libcrypto.so.3` as a
dependency names OpenSSL, but the "OpenSSL 3.0.2" text it prints came
from the headers it was compiled against, not from the library that
runs, so the record keeps the version unset and says why in its
`note`. A version string with no symbol, import or dependency behind it
(a program that prints "libcurl/8.5.0 OpenSSL/3.0.13") names no library
at all, and BoringSSL's "OpenSSL 1.1.1 (compatible; BoringSSL)" banner
names BoringSSL only. Where a library's bare version pattern matches
several different values in one file, the match is weak and ambiguous
and sets no version.

The version strings are read from the whole file (a bounded scan for
printable runs around a digit-dot-digit pattern), because the metadata
`strings` list keeps only the strings the secret scan selected. A Go
binary names the `go` library only when its pclntab carries a
`crypto/`, `vendor/crypto/` or `golang.org/x/crypto/` package path;
being written in Go is not crypto evidence. The Go record's `purl`
(`pkg:golang/stdlib@v1.24.0`) is cdxgen's reference for the standard
library and is marked `purl_is_reference_only`, so the CBOM does not
write it as a purl.

Mbed TLS 3.6 at `-O2` on x86-64 builds its version banner from
immediate operands, so the "Mbed TLS 3.6.5" string is not in the file.
`mbedtls_version_get_number` returns `MBEDTLS_VERSION_NUMBER` as a
constant, and blint decodes that function's first instructions (x86-64,
i386, AArch64, ARM and Thumb, RISC-V, ppc64le, MIPS and s390x) to read
the version as strong `version-number` evidence.

A Rust program names its crypto crates (ring, rustls, aws-lc-rs,
aws-lc-sys and the RustCrypto and dalek crates listed under
`rust_crates` in `libraries.yml`) through three kinds of strong
evidence: a panic location path such as `ring-0.17.14/src/aead/aes_gcm.rs`
names the crate and its version and survives stripping; ring's
`ring_core_0_17_14_` symbol prefix names ring and its version; a defined
symbol whose demangled path starts with the crate's namespace
(`aes_gcm::...`) names the crate without a version. Each crate becomes
a library record with a `pkg:cargo` purl, and an algorithm a Rust rule
reads from a crate's path or namespace names that crate, so the CBOM
links the asset to the crate's library component.

BoringSSL has no version string, and a static copy built with hidden
symbols and then stripped keeps none of its names either. What it does
keep is the path of every source file that reports an error, because
`OPENSSL_PUT_ERROR` records `__FILE__`: the stripped arm64 `libflutter.so`
of Flutter 3.50.4 names 148 files such as
`boringssl/src/crypto/asn1/a_int.cc`. Three or more different
implementation files under a `boringssl/src/` directory (gRPC's
`boringssl-with-bazel/src/` included) are strong `source-path` evidence
and name the library without a version. The paths are read from the whole
file, and each has to be a complete C string, so a URL, a sentence or a
file list that quotes them does not count, and neither do headers. A
program that only mentions BoringSSL in its documentation, its user
agent or an OpenSSL-compatible banner still names nothing. The evidence
says the library is there and nothing about which algorithms are used, so
a stripped copy adds no algorithm asset.

The same strings in a host that is not Flutter, such as WebRTC's
`libjingle_peerconnection_so.so`, stay a hint in the `frameworks` block
(see [METADATA.md](./METADATA.md)). That block decides what the file is,
and a bundled copy must not rename its host. The crypto inventory only
says what the file carries, so here the same host does name BoringSSL.

The section header names of an object file built with
`-ffunction-sections` or `-fdata-sections` spell the function or
variable each section holds (`.rodata.boringssl_self_test_ffdh.str1.1`
in AWS-LC's `bcm.c.o`). Those names are the section table, not strings
the code carries, so they name no library.

Evidence comes from the binary's contents, never from its file name or
path.

## Algorithm rules

`blint/data/crypto/symbol_algorithms.yml` maps symbol, import, Go
package and string names onto algorithms, one citation per family
(openssl/evp.h, wolfssl's wolfcrypt headers, libsodium's crypto_*
headers, and so on). Rules with an `algorithm:` name the algorithm
outright, with named capture groups filling the key length, digest
length, mode or parameter set; rules with a `family:` record an
interface use without an algorithm and land under `uses`. A symbol
that looks Rust-mangled is matched a second time through its
demangled crate path, where the crates put the algorithm in the
namespace (`ring::aead::algorithm::AES_256_GCM`,
`aws_lc_rs::digest::sha::sha256_digest`), and a Go binary's pclntab
names feed the same rules with the `go-path` evidence kind, so a
stripped Go binary's stack reaches the CBOM. A function of a standard
library package that implements one algorithm (`crypto/sha256`,
`crypto/internal/fips140/aes/gcm`, `vendor/golang.org/x/crypto/chacha20`)
names that algorithm, and one record is kept per package and identity.

A stripped Rust program keeps no symbols, but rustc stores the source
path of every panic site, with the crate name and version, in
`.rodata`. Those paths (`ring-0.17.14/src/aead/aes_gcm.rs`,
`aes-0.8.4/src/soft/fixslice64.rs`,
`aws-lc-rs-1.20.0/src/ec/key_pair.rs`) name the module whose code is
in the binary, and the rules read them with the `string` evidence kind
and the path's file offset. Mach-O names lose their
one leading underscore and PE or Mach-O imports their `library::`
qualifier before matching. ELF `STT_FILE` entries and the source file
names a stripped Go binary keeps are not symbols and are not matched.

Every occurrence records the virtual address and the file offset the
image maps it to: through the PE section table (image base plus RVA),
the ELF `PT_LOAD` segments, or the Mach-O segments plus the slice's
offset inside a universal file.

A static archive (`.a`, `.rlib`, `.lib`) reaches the crypto block member
by member: the file walk unpacks it with `extract_ar`, one subdirectory
per member so that members sharing a name (liboqs.a holds several
`kem.c.o`) are all kept, and parses each member object. The output names
a member the way `ld` and `nm` do, `libfoo.a(member.o)`, with `#2` and up
for the later members of a repeated name, in occurrence locations and in
the exported metadata; the extraction directory is removed when the run
ends. In the BOM an occurrence location, like `internal:srcFile`, is the
path below the scan root (`lib/libfoo.a(member.o)`), so the BOM does not
record the layout of the machine that produced it. A relocatable object (an ELF `ET_REL` file, a Mach-O
`MH_OBJECT` or a COFF `.obj`) has no load segments and no virtual
addresses, so its occurrences carry the file offset of the symbol's own
section plus the symbol value, the section name, and no `vaddr`. In the
metadata the `address` of a COFF record is null, and a function the object
defines has a `section_location`. For a
COFF object the crypto block reads the raw external names of the COFF
symbol table itself, in place of the normalised lists in the metadata. Library records come per member: the member that carries the
naming evidence (Mbed TLS's `version.c.o`, every Nettle member through
the unique `nettle_` prefix) names the library, and the CBOM keeps one
library component for all of them. For provides links the members of
one archive count as one binary: the library `version.c.o` names
provides the assets `aes.c.o` and the other members name. Two archives
never share their libraries.

The registry (`blint/data/crypto/algorithm_registry.json`) is the
identity authority: the filled algorithm string maps onto a CycloneDX
family, its variant, the CSOR OID and the classical and NIST quantum
security levels. Its `cdxgen_identities` table holds the name, OID,
bom-ref, family, primitive, parameter set and quantum level cdxgen's
`canonicalAlgorithm` (lib/inventory/cryptoIdentity.js) gives each
variant blint can emit, generated by running that function, so a mode
variant such as `ARIA-128-GCM` keeps its mode-specific OID instead of
collapsing into the bare key length. Families the CycloneDX 1.7
registry lacks (FN-DSA, HQC, Streebog, Kuznyechik, Magma) sit in the
registry with a nearest-family note and make no asset.

## The CBOM

`blint sbom` emits, from the crypto block:

- one `cryptographic-asset` component of asset type `algorithm` per
  distinct algorithm identity, with `cryptoProperties` (asset type,
  OID, primitive, algorithm family, parameter set, mode, security
  levels, `software-plain-ram` execution environment) and
  `evidence.occurrences` listing each file, byte offset, section,
  virtual address, symbol and evidence kind that named it. The
  identity technique is `binary-analysis`, which is how a reader tells
  a binary occurrence from a source one. An observation becomes an
  occurrence only where the image maps it to a file offset; one without
  (a Go-path match the image does not map) still names the asset but
  carries no guessed occurrence.
- one `library` component per identified crypto library, with its
  evidence and FIPS state as properties. When a framework component of
  the same file already names the library (the BoringSSL nested in the
  Flutter engine is `pkg:github/google/boringssl`), that component
  carries the `blint:crypto-library` property and the `provides` links,
  and no `pkg:generic` twin is written.
- the signing algorithms, keys and certificates as assets, with
  cdxgen's identities: one signature asset per signature OID and no
  key size (`crypto/algorithm/SHA256-RSA@1.2.840.113549.1.1.11`), one
  key asset per key the record itself carries
  (`crypto/algorithm/RSA-3072@1.2.840.113549.1.1.1-3072`,
  `crypto/algorithm/EC-P384@1.2.840.10045.2.1-P384`), and one
  `certificate` asset per certificate serial
  (`crypto/certificate/<serial hex>`) linked to its signature algorithm
  through `signatureAlgorithmRef`. A certificate's key belongs to its
  subject, so it is never attached to the issuer's signature
  algorithm. Mach-O CodeDirectory hash types become SHA-1 and SHA-256
  assets, and an MSIX package's AppxSignature reaches the CBOM through
  the package route.

The bom-refs follow the cdxgen convention
(`crypto/algorithm/<name>@<oid>`): the variant name carries the key
size and mode, the OID distinguishes the modes that carry one, the
post-quantum OIDs encode their parameter set and take no suffix, and
the parameter set or curve follows the OID where cdxgen puts one
(`crypto/algorithm/EC-brainpoolP256r1@1.2.840.10045.2.1-brainpoolP256r1`).

An identity without an OID makes no asset, which is what cdxgen does:
`canonicalAlgorithm` returns nothing for a name without an OID
(lib/inventory/cryptoIdentity.js, lines 701 to 714), the producers skip
such a detection and only log it (lib/cbomutils.js, lines 2054 to 2058
and 2127 to 2130, through `recordUnmappedAlgorithmName` at 634 to 648),
and lib/cbomutils.js lines 212 to 214 state that AES-CTR, CFB1, CFB8,
OCB, SIV and GCM-SIV stay unmapped. The deep validator warns about an
algorithm component without an OID (lib/validator/bomValidator.js,
lines 729 to 735). blint therefore keeps AES-CTR, AES-CFB1, AES-CFB8,
AES-OCB, bare ChaCha20, XChaCha20-Poly1305, single DES, HQC, and the
round-3 Kyber and Falcon sets in the metadata block only, so a merged
source and binary inventory carries one component per bom-ref, with no
duplicates and no deep-check warnings. Put plainly: Kyber, Falcon, HQC
and the other variants without an OID appear in the `crypto` block of the
metadata, not as CBOM assets, until cdxgen's registry gives them an OID.
Certificates carry
`algorithmProperties` with an `unknown` execution environment and
implementation platform, as cdxgen writes them
(lib/inventory/certificates.js, lines 1731 to 1735), because the
validator also warns about a certificate without them (lines 736 to
742).

Each binary's identified libraries link to the algorithm assets that
the same binary's rules for that library named, through the dependency
graph's `provides` relationship. The links of one binary never depend
on which other binaries share the run or in what order they are read.
The signature assets ride the binary's component link.

The native libraries of an Android app take part like any other binary.
Their occurrences name the entry inside the app, as in
`app.apk(lib/arm64-v8a/libflutter.so)`.

Because the bom-refs match cdxgen's, a source CBOM and a binary CBOM
merge through cdxgen's own `mergeCryptoAssets` into one component with
occurrences from both sides.

## Measured precision and recall

The corpus (`blint-crypto-corpus`) scores blint against truth that does
not come from blint. Each build's labels are the symbol names of its
unstripped twin (`llvm-nm`, `go tool nm`, or a PE image's exports and
imports), mapped through a table written from the libraries' public
headers, together with the algorithms the library's own configuration
compiles in (`mbedtls_config.h`, OpenSSL's `crypto/` tree and
`Configure` defaults, wolfSSL's `config.log`, libgcrypt's
`configure.ac`). Findings are reduced to distinct (binary, algorithm)
pairs; a pair is correct when the truth of the same binary holds the
family with a compatible parameter set and mode. Recall counts the
identities the twin's own symbol names prove.

The scored subset is every non-archive `-O2` build, deduplicated by
content: 115 binaries. Every library appears on x86-64; every library
the corpus builds for AArch64 appears there; OpenSSL 3.5 and Mbed TLS
also appear on armv7, ppc64le, riscv64 and the big-endian s390x and
MIPS32; the Go and Rust programs appear on Linux x86-64, Linux AArch64
and macOS arm64, and the Go programs and Mbed TLS DLLs on Windows
x86-64. The hard negatives are zlib, libqrencode, libpng, libjpeg-turbo
(libjpeg and libturbojpeg) and FFmpeg's libavcodec on x86-64 and
AArch64, and the GF(2^8) matrix library on x86-64: 13 binaries. sqlite,
also a hard negative, is built only as a static archive and is scored
with the archives.

On the stripped builds, blint states 2214 (binary, algorithm) pairs and
all 2214 are correct, 1399 of them CBOM assets. No hard negative yields
an algorithm, an asset or a library. Precision is 1.0 on every
architecture, for all records and for assets alone:

| Architecture | Pairs | Precision | Recall |
| --- | --- | --- | --- |
| x86-64 (Linux) | 790 | 1.0 | 0.770 (893 of 1160) |
| AArch64 (Linux) | 564 | 1.0 | 0.795 (638 of 803) |
| arm64 (macOS) | 69 | 1.0 | 0.772 (98 of 127) |
| x86-64 (Windows) | 36 | 1.0 | 0.902 (55 of 61) |
| armv7, ppc64le, riscv64, s390x, MIPS32 BE | 151 each | 1.0 | 0.832 (188 of 226) each |

By evidence kind the stripped pairs are 2058 symbol, 137 Go path, 18
string (Rust panic paths) and 1 import, all correct. Library
identification states its libraries with no false one and finds 0.784
of the libraries the truth names (0.800 on the unstripped twins). The
truth for a Rust program is every crypto crate its `Cargo.lock` links;
the misses are crates whose code leaves no panic path when stripped
(aes-gcm's ghash, polyval, ctr and sha2, aws-lc-sys, and the ring that
rustls pulls into the aws-lc-rs program) and the Mbed TLS libraries on
macOS and Windows, whose dependencies are not ELF NEEDED entries.

On the unstripped twins blint states 2339 pairs, all correct (1491
assets), with recall 0.799 on x86-64, 0.807 on AArch64 and 0.854 on
each of armv7, ppc64le, riscv64, s390x and MIPS32; stripping costs
between 2 and 4 points of recall and no precision.

Decision 0007 asks for 95 percent precision per (binary, algorithm) on
the stripped builds of every architecture claimed and no asset on a hard
negative. The claim therefore covers Linux on x86-64, AArch64, armv7,
ppc64le, riscv64, s390x and MIPS32 big-endian, macOS on arm64 and
Windows on x86-64.

Static archives are scored on their own: 30 archives (5872 members)
from `manifests/score-archives.txt`, covering Mbed TLS on all nine
targets (Mach-O objects on macOS, COFF objects from zig on Windows),
libsodium, Nettle, BoringSSL, AWS-LC, libgcrypt, wolfSSL, OpenSSL 3.5
and 1.1.1, liboqs, and zlib, sqlite and the GF(2^8) matrix library as
hard negatives. Each archive is read the way the CLI reads it, member
by member, and an identity counts once per archive. The archives that
keep their symbols (the form a static library ships in, since a linker
needs them) give 860 (archive, algorithm) pairs, all correct, 515 of
them assets, with recall 0.829 on x86-64, 0.823 on AArch64, 0.906 on
macOS arm64, 0.875 on Windows x86-64 and 0.903 on armv7, ppc64le,
riscv64, s390x and MIPS32; 1217 members carry a finding. Library
identification finds 21 of the 27 libraries the truth names with no
false one; the misses are libmbedx509 and libmbedtls on Linux, macOS
and Windows, whose members carry only the weak `mbedtls_` prefix. The
corpus also keeps copies stripped with `strip
--strip-all`, which removes every member's symbol table: those yield no
algorithm and name only the libraries whose banner string survives
(Mbed TLS and AWS-LC, 9 of 27). No hard negative archive yields
anything.

Recall is where the gaps are. libsodium (0.41) and Nettle (0.51) lose the identities
their generic entry points and internal names carry; GnuTLS links Nettle
with hidden symbols and yields no algorithm when stripped; libgcrypt's
entry points take the algorithm as an argument, so its names state none;
the Linux Rust programs keep only panic paths (aws-lc-rs 0.22, ring
0.56); FFmpeg's libavutil names hash functions whose digest length is an
argument.

## Data files

- `blint/data/crypto/libraries.yml`: the library records.
- `blint/data/crypto/symbol_algorithms.yml`: the algorithm and use
  rules, with citations.
- `blint/data/crypto/algorithm_registry.json`: the CycloneDX families,
  variants, OIDs and security levels.
