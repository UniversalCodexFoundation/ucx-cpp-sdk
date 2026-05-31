English | [中文](README.md)

<!-- SPDX-License-Identifier: MIT -->
# Unicodex C++ SDK

Read-only reader SDK for parsing, integrity verification, signature verification, and decryption of `.ucx` / UCXE files.
The implementation follows [`../UCX-FORMAT.md`](../UCX-FORMAT.md) (byte-level wire-format) and
[`../SDK-API.md`](../SDK-API.md) (cross-language unified API contract).

- Language/Standard: C++17
- Namespace: `unicodex`
- Capability Level: **L3** (parse + signature verification + decryption), see capability matrix below
- License: MIT

> This SDK is a read-only reader: it implements parse / integrity / verify / decrypt.
> It does **not** implement writing, signing, or encryption.

---

## Capability Matrix (`capabilities()`)

| Capability | Status | Dependencies |
|------------|--------|--------------|
| `parse` (open/codex/structure/chapters/readChapter/listFiles) | ✅ | miniz(ZIP+DEFLATE) + nlohmann/json |
| `integrity` (BLAKE3 + Base64 vs MANIFEST) | ✅ | Official BLAKE3 C library |
| `verifySignatures` (Ed25519 dual-layer L1+L2) | ✅ | libsodium(Ed25519) + X.509 parsing |
| `decryptDirectKey` (KDF=None direct key) | ✅ | OpenSSL/mbedTLS + libsodium |
| `decryptPassphrase` (NFC -> KDF -> AEAD/CBC) | ✅ | + Argon2id + PBKDF2 + utf8proc(NFC) |
| Algorithms | `AES-256-GCM`, `AES-256-CBC`, `ChaCha20-Poly1305` | |
| KDF | `argon2id`, `pbkdf2` | |

---

## Dependencies and Backends

All dependencies are declared via CMake **FetchContent** and are automatically fetched on first configuration -- **no system pre-installation required**
(except for the OpenSSL backend, see below):

| Dependency | Purpose |
|------------|---------|
| [nlohmann/json](https://github.com/nlohmann/json) | codex.json / struct.json parsing |
| [BLAKE3](https://github.com/BLAKE3-team/BLAKE3) (official C library) | Integrity / signature digest |
| [miniz](https://github.com/richgel999/miniz) | ZIP entry DEFLATE decompression (minizip/libzip-compatible inflate engine) |
| [libsodium](https://github.com/jedisct1/libsodium) | ChaCha20-Poly1305, Ed25519 signature verification |
| [phc-winner-argon2](https://github.com/P-H-C/phc-winner-argon2) | Argon2id (**supports arbitrary parallelism**) |
| [utf8proc](https://github.com/JuliaStrings/utf8proc) | Unicode NFC normalization (optional) |

**Symmetric/X.509 backend (choose one via `-DUNICODEX_CRYPTO_BACKEND=...`):**

- `openssl` (**default**, recommended by spec): Uses `find_package(OpenSSL)`, requires system-installed OpenSSL development packages.
  Provides AES-GCM/CBC, HMAC, PBKDF2, X.509/PEM.
- `mbedtls` (**self-contained**): Builds [mbedTLS](https://github.com/Mbed-TLS/mbedtls) via FetchContent,
  **zero system dependencies**, suitable for pure MinGW / CI. X.509 Ed25519 public key / validity period / CN
  is extracted by this SDK's built-in minimal DER parser (`src/der_x509.cpp`) (because mbedTLS does not support
  Ed25519 X.509 by default).

> Why use phc-winner-argon2 instead of libsodium for Argon2id: The reference implementation uses `parallelism=4`,
> while libsodium's `crypto_pwhash` is fixed at lanes=1 and cannot reproduce the same key. phc-winner-argon2
> supports arbitrary parallelism and can correctly decrypt `plain-pass.ucxe`.

---

## Building

```bash
# Self-contained backend (recommended, no system OpenSSL required)
cmake -S . -B build -G Ninja -DUNICODEX_CRYPTO_BACKEND=mbedtls -DCMAKE_BUILD_TYPE=Release
cmake --build build

# Default OpenSSL backend (requires system OpenSSL development packages)
cmake -S . -B build -G Ninja -DUNICODEX_CRYPTO_BACKEND=openssl
cmake --build build

# Run conformance tests T1-T10
ctest --test-dir build --output-on-failure
# Or directly:
./build/unicodex_tests
```

CMake options:

| Option | Default | Description |
|--------|---------|-------------|
| `UNICODEX_CRYPTO_BACKEND` | `openssl` | `openssl` \| `mbedtls` |
| `UNICODEX_BUILD_TESTS` | `ON` | Build conformance tests |
| `UNICODEX_BUILD_EXAMPLES` | `ON` | Build example CLI `ucx_info` |

Integrating into your project:

```cmake
add_subdirectory(unicodex-cpp)
target_link_libraries(your_app PRIVATE unicodex)
```

---

## Usage Example

```cpp
#include <unicodex/unicodex.hpp>
#include <iostream>

int main() {
    // Open archive (validates ZIP magic / mimetype / parses codex/struct/manifest)
    auto archive = unicodex::UcxArchive::open("novel.ucx");

    // Metadata
    std::cout << archive.codex().title.main << "\n";
    std::cout << archive.codex().ucx_id << "\n";

    // Chapters (depth-first flattened)
    for (const auto& ch : archive.chapters()) {
        std::cout << ch.title << " -> " << ch.path << "\n";
        if (!archive.is_chapter_encrypted(ch.file)) {
            std::cout << archive.read_chapter_text(ch.file) << "\n";
        }
    }

    // Integrity (BLAKE3 vs MANIFEST, Base64 comparison)
    auto integ = archive.verify_integrity();
    std::cout << "integrity: " << (integ.valid ? "ok" : "FAILED") << "\n";

    // Dual-layer signature verification
    auto sig = archive.verify_signatures();
    // sig.status in {Unsigned, Verified, ValidWithWarnings, Invalid}

    // Decryption (module-level functions, operate on UCXE bytes)
    unicodex::Bytes ucxe = archive.read_chapter("chapter-001.md");
    if (unicodex::is_ucxe(ucxe)) {
        // Direct key (32 bytes)
        unicodex::Bytes key = /* 32 bytes */;
        unicodex::Bytes plain = unicodex::decrypt_with_key(ucxe, key);
        // Or passphrase (NFC normalization -> KDF -> decryption)
        unicodex::Bytes plain2 = unicodex::decrypt_with_passphrase(ucxe, u8"passphrase");
    }
    return 0;
}
```

Error model (exceptions): `unicodex::InvalidFormatError` / `NotFoundError` / `ParseError` /
`UnsupportedError` / `DecryptionError` (**opaque**, fixed messages, prevents oracle attacks) / `IoError`,
all derived from `unicodex::Error`, with `e.kind()` returning the `ErrorKind` category.

---

## Limitations (honestly declared)

1. **NFC normalization depends on utf8proc.** The default build fetches utf8proc and enables it; if disabled,
   `nfc_normalize` degrades to an identity mapping -- pure ASCII passphrases (e.g., fixture `sdktest-passphrase`)
   work correctly, but non-ASCII passphrases containing combining characters may be inconsistent with the
   reference implementation. The current CMake default **enables** utf8proc.
2. **The mbedTLS backend's X.509 only supports Ed25519.** The built-in DER parser only extracts Ed25519 SPKI
   public key / CN / validity period, which is sufficient for reference verification (the reference implementation
   also only uses Ed25519 + self-signed certificates, without CA chain verification). Non-Ed25519 certificates
   will be deemed invalid. The OpenSSL backend uses full X.509 parsing.
3. **No certificate chain / trust policy.** Consistent with the reference verifier: certificates are treated
   as self-signed, embedded public keys are trusted, and trust policy is delegated to the application layer.
   Only the validity window (notBefore/notAfter vs current time) is checked.
4. **Chunked mode** is implemented (concat sub-nonce, per-chunk AEAD), but the fixtures contain no >64 MiB
   chunked samples, so this path is not covered by conformance tests (code follows UCX-FORMAT section 7.7).
5. **Read-only.** Writing / signing / encryption are not implemented (outside the scope of this SDK).

---

## Conformance Test Results

T1-T10 are all implemented, with assertions derived from `testdata/expected.json`.
Local test (MinGW g++ 14.1 + Ninja + `mbedtls` backend): **10/10 passed**.

| Test Case | Content |
|-----------|---------|
| T1 | `open(sample.ucx).codex` fields |
| T2 | `chapters()` flattening |
| T3 | `readChapterText` |
| T4 | `verifyIntegrity` (Base64 digest) |
| T5 | `verifySignatures(sample-signed.ucx)` = VERIFIED, fingerprint matches |
| T6 | `verifySignatures(sample.ucx)` = UNSIGNED |
| T7 | `decryptWithKey` (AES-256-GCM direct key) |
| T8 | `decryptWithKey` (ChaCha20-Poly1305 direct key) |
| T9 | `decryptWithPassphrase` (Argon2id passphrase) |
| T10 | Tampered ciphertext -> `DecryptionError` |

---

## Directory Structure

```
sdk/cpp/
├── CMakeLists.txt              # Build script (all dependencies via FetchContent)
├── include/unicodex/          # Public headers (users only need #include <unicodex/unicodex.hpp>)
│   ├── unicodex.hpp           # Entry point: UcxArchive + decryption functions + capabilities
│   ├── constants.hpp          # Quantitative constants (section 6)
│   ├── error.hpp              # Error model (section 5)
│   └── types.hpp             # Data model (section 3)
├── src/                       # Implementation
│   ├── detail.{hpp,cpp}       # Encoding/hashing/minimal ZIP reader
│   ├── manifest.cpp           # MANIFEST.MF parsing
│   ├── json_model.cpp         # codex.json / struct.json parsing
│   ├── archive.cpp            # UcxArchive: open/chapters/integrity
│   ├── ucxe.cpp              # UCXE parsing + decryption dispatch + chunking
│   ├── primitives_common.cpp  # ChaCha20/Ed25519/Argon2id/NFC + backend forwarding
│   ├── primitives_openssl.cpp # Backend: OpenSSL (default)
│   ├── primitives_mbedtls.cpp # Backend: mbedTLS (self-contained)
│   ├── der_x509.cpp           # Self-contained X.509 DER parser (used by mbedTLS backend)
│   └── sign.cpp              # Dual-layer Ed25519 signature verification (section 6)
├── tests/conformance_test.cpp # T1-T10
├── examples/ucx_info.cpp      # Example CLI
├── testdata/                  # Self-contained fixture copies
├── LICENSE                    # MIT
└── README.md
```

---

## Versioning

This SDK uses `X.Y.Z` versioning (see project ADR-012):
- **`X.Y`** (first two digits) = the supported **UCX standard version** (major.minor). **Same first two digits => supports the same UCX standard with the same public API**.
- **`Z`** (last digit) = this SDK's own patch number (bug fixes, no public API changes).

Current version **0.4.0** corresponds to UCX standard **0.4.x**. When the UCX standard upgrades to the next minor version (e.g., 0.5), a new SDK line (0.5.x) will be created,
while the old standard line (0.4.x) **continues to receive patches and is not deprecated** (similar to how Python maintains multiple version series in parallel).
