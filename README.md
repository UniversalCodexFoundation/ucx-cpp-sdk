<!-- SPDX-License-Identifier: MIT -->

[English](README_en.md) | 中文

# Unicodex C++ SDK

只读阅读器 SDK，用于解析、校验完整性、验证签名、解密 `.ucx` / UCXE 文件。
实现遵循 [`../UCX-FORMAT.md`](../UCX-FORMAT.md)（字节级 wire-format）与
[`../SDK-API.md`](../SDK-API.md)（跨语言统一 API 契约）。

- 语言/标准：C++17
- 命名空间：`unicodex`
- 能力等级：**L3**（解析 + 验签 + 解密），见下方能力矩阵
- 许可：MIT OR Apache-2.0

> 本 SDK 是只读阅读器：实现 parse / integrity / verify / decrypt。
> **不实现**写入、签名、加密。

---

## 能力矩阵（`capabilities()`）

| 能力 | 状态 | 依赖 |
|------|------|------|
| `parse`（open/codex/structure/chapters/readChapter/listFiles） | ✅ | miniz(ZIP+DEFLATE) + nlohmann/json |
| `integrity`（BLAKE3 + Base64 vs MANIFEST） | ✅ | 官方 BLAKE3 C 库 |
| `verifySignatures`（Ed25519 双层 L1+L2） | ✅ | libsodium(Ed25519) + X.509 解析 |
| `decryptDirectKey`（KDF=None 直接密钥） | ✅ | OpenSSL/mbedTLS + libsodium |
| `decryptPassphrase`（NFC → KDF → AEAD/CBC） | ✅ | + Argon2id + PBKDF2 + utf8proc(NFC) |
| 算法 | `AES-256-GCM`、`AES-256-CBC`、`ChaCha20-Poly1305` | |
| KDF | `argon2id`、`pbkdf2` | |

---

## 依赖与后端

全部依赖通过 CMake **FetchContent** 声明，首次配置自动联网拉取，**无需系统预装**
（OpenSSL 后端除外，见下）：

| 依赖 | 用途 |
|------|------|
| [nlohmann/json](https://github.com/nlohmann/json) | codex.json / struct.json 解析 |
| [BLAKE3](https://github.com/BLAKE3-team/BLAKE3)（官方 C 库） | 完整性 / 签名摘要 |
| [miniz](https://github.com/richgel999/miniz) | ZIP 条目 DEFLATE 解压（minizip/libzip 同源的 inflate 引擎） |
| [libsodium](https://github.com/jedisct1/libsodium) | ChaCha20-Poly1305、Ed25519 验签 |
| [phc-winner-argon2](https://github.com/P-H-C/phc-winner-argon2) | Argon2id（**支持任意 parallelism**） |
| [utf8proc](https://github.com/JuliaStrings/utf8proc) | Unicode NFC 归一化（可选） |

**对称/X.509 后端（二选一，`-DUNICODEX_CRYPTO_BACKEND=...`）：**

- `openssl`（**默认**，规范推荐）：用 `find_package(OpenSSL)`，需系统安装 OpenSSL 开发包。
  提供 AES-GCM/CBC、HMAC、PBKDF2、X.509/PEM。
- `mbedtls`（**自包含**）：经 FetchContent 构建 [mbedTLS](https://github.com/Mbed-TLS/mbedtls)，
  **零系统依赖**，适合纯 MinGW / CI。X.509 的 Ed25519 公钥/有效期/CN 由本 SDK 自带的
  极简 DER 解析器（`src/der_x509.cpp`）提取（因 mbedTLS 默认不支持 Ed25519 X.509）。

> 为什么 Argon2id 用 phc-winner-argon2 而非 libsodium：参考实现使用 `parallelism=4`，
> 而 libsodium 的 `crypto_pwhash` 固定 lanes=1，无法复现同一密钥。phc-winner-argon2
> 支持任意 parallelism，能正确解密 `plain-pass.ucxe`。

---

## 构建

```bash
# 自包含后端（推荐，无需系统 OpenSSL）
cmake -S . -B build -G Ninja -DUNICODEX_CRYPTO_BACKEND=mbedtls -DCMAKE_BUILD_TYPE=Release
cmake --build build

# 默认 OpenSSL 后端（需系统 OpenSSL 开发包）
cmake -S . -B build -G Ninja -DUNICODEX_CRYPTO_BACKEND=openssl
cmake --build build

# 运行一致性测试 T1–T10
ctest --test-dir build --output-on-failure
# 或直接：
./build/unicodex_tests
```

CMake 选项：

| 选项 | 默认 | 说明 |
|------|------|------|
| `UNICODEX_CRYPTO_BACKEND` | `openssl` | `openssl` \| `mbedtls` |
| `UNICODEX_BUILD_TESTS` | `ON` | 构建一致性测试 |
| `UNICODEX_BUILD_EXAMPLES` | `ON` | 构建示例 CLI `ucx_info` |

集成到你的工程：

```cmake
add_subdirectory(unicodex-cpp)
target_link_libraries(your_app PRIVATE unicodex)
```

---

## 用法示例

```cpp
#include <unicodex/unicodex.hpp>
#include <iostream>

int main() {
    // 打开归档（校验 ZIP magic / mimetype / 解析 codex/struct/manifest）
    auto archive = unicodex::UcxArchive::open("novel.ucx");

    // 元数据
    std::cout << archive.codex().title.main << "\n";
    std::cout << archive.codex().ucx_id << "\n";

    // 章节（深度优先扁平化）
    for (const auto& ch : archive.chapters()) {
        std::cout << ch.title << " -> " << ch.path << "\n";
        if (!archive.is_chapter_encrypted(ch.file)) {
            std::cout << archive.read_chapter_text(ch.file) << "\n";
        }
    }

    // 完整性（BLAKE3 vs MANIFEST，Base64 比对）
    auto integ = archive.verify_integrity();
    std::cout << "integrity: " << (integ.valid ? "ok" : "FAILED") << "\n";

    // 双层签名验证
    auto sig = archive.verify_signatures();
    // sig.status ∈ {Unsigned, Verified, ValidWithWarnings, Invalid}

    // 解密（模块级函数，作用于 UCXE 字节）
    unicodex::Bytes ucxe = archive.read_chapter("chapter-001.md");
    if (unicodex::is_ucxe(ucxe)) {
        // 直接密钥（32 字节）
        unicodex::Bytes key = /* 32 bytes */;
        unicodex::Bytes plain = unicodex::decrypt_with_key(ucxe, key);
        // 或口令（NFC 归一化 → KDF → 解密）
        unicodex::Bytes plain2 = unicodex::decrypt_with_passphrase(ucxe, u8"passphrase");
    }
    return 0;
}
```

错误模型（异常）：`unicodex::InvalidFormatError` / `NotFoundError` / `ParseError` /
`UnsupportedError` / `DecryptionError`（**不透明**，文案固定，防 oracle）/ `IoError`，
均派生自 `unicodex::Error`，可用 `e.kind()` 取 `ErrorKind` 类别。

---

## Limitations（已知限制，如实声明）

1. **NFC 归一化依赖 utf8proc。** 默认构建会拉取 utf8proc 并启用；若禁用，
   `nfc_normalize` 退化为恒等映射——纯 ASCII 口令（如夹具 `sdktest-passphrase`）
   完全正确，但含组合字符的非 ASCII 口令可能与参考实现不一致。当前 CMake 默认
   **启用** utf8proc。
2. **mbedTLS 后端的 X.509 仅支持 Ed25519。** 自带 DER 解析器只提取 Ed25519 SPKI
   公钥 / CN / 有效期，足以完成参考验证（参考实现也只用 Ed25519+自签名，不做
   CA 链验证）。非 Ed25519 证书会被判为无效。OpenSSL 后端用完整 X.509 解析。
3. **不做证书链 / 信任策略。** 与参考验证器一致：证书按自签名处理，信任内嵌公钥，
   信任策略交给应用层。仅校验有效期窗口（notBefore/notAfter vs 当前时间）。
4. **分块（chunked）模式**已实现（concat 子 nonce、逐块 AEAD），但夹具中无 >64 MiB
   分块样本，故该路径未被一致性测试覆盖（代码按 UCX-FORMAT §7.7 实现）。
5. **只读。** 不实现写入 / 签名 / 加密（超出本 SDK 范围）。

---

## 一致性测试结果

T1–T10 全部实现，断言取自 `testdata/expected.json`。
本机（MinGW g++ 14.1 + Ninja + `mbedtls` 后端）实测：**10/10 通过**。

| 用例 | 内容 |
|------|------|
| T1 | `open(sample.ucx).codex` 字段 |
| T2 | `chapters()` 扁平化 |
| T3 | `readChapterText` |
| T4 | `verifyIntegrity`（Base64 摘要） |
| T5 | `verifySignatures(sample-signed.ucx)` = VERIFIED，fingerprint 匹配 |
| T6 | `verifySignatures(sample.ucx)` = UNSIGNED |
| T7 | `decryptWithKey`（AES-256-GCM 直接密钥） |
| T8 | `decryptWithKey`（ChaCha20-Poly1305 直接密钥） |
| T9 | `decryptWithPassphrase`（Argon2id 口令） |
| T10 | 篡改密文 → `DecryptionError` |

---

## 目录结构

```
sdk/cpp/
├── CMakeLists.txt              # 构建脚本（FetchContent 全依赖）
├── include/unicodex/          # 公共头（用户只需 #include <unicodex/unicodex.hpp>）
│   ├── unicodex.hpp           # 入口：UcxArchive + 解密函数 + capabilities
│   ├── constants.hpp          # 量化常量（§6）
│   ├── error.hpp              # 错误模型（§5）
│   └── types.hpp             # 数据模型（§3）
├── src/                       # 实现
│   ├── detail.{hpp,cpp}       # 编码/哈希/最小 ZIP 读取器
│   ├── manifest.cpp           # MANIFEST.MF 解析
│   ├── json_model.cpp         # codex.json / struct.json 解析
│   ├── archive.cpp            # UcxArchive：open/chapters/integrity
│   ├── ucxe.cpp              # UCXE 解析 + 解密分发 + 分块
│   ├── primitives_common.cpp  # ChaCha20/Ed25519/Argon2id/NFC + 后端转发
│   ├── primitives_openssl.cpp # 后端：OpenSSL（默认）
│   ├── primitives_mbedtls.cpp # 后端：mbedTLS（自包含）
│   ├── der_x509.cpp           # 自包含 X.509 DER 解析（mbedTLS 后端用）
│   └── sign.cpp              # 双层 Ed25519 签名验证（§6）
├── tests/conformance_test.cpp # T1–T10
├── examples/ucx_info.cpp      # 示例 CLI
├── testdata/                  # 自包含夹具副本
├── LICENSE                    # MIT OR Apache-2.0
└── README.md
```

---

## 版本号说明 (Versioning)

本 SDK 采用 `X.Y.Z` 版本号（见项目 ADR-012）：
- **`X.Y`**（前两位）= 所支持的 **UCX 标准版本**（major.minor）。**前两位相同 ⇒ 支持同一 UCX 标准、对外 API 相同**。
- **`Z`**（末位）= 本 SDK 自身的补丁号（修 bug、不改对外 API）。

当前版本 **0.4.0** 对应 UCX 标准 **0.4.x**。当 UCX 标准升级到下一个 minor（如 0.5）时会有新的 SDK 线（0.5.x），
而旧标准线（0.4.x）**持续发布补丁、不被废弃**（类似 Python 对多个版本系列并行维护）。
