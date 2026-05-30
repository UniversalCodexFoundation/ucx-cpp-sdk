// SPDX-License-Identifier: MIT OR Apache-2.0
//
// constants.hpp —— Unicodex C++ SDK 的量化常量（SDK-API.md §6）。
//
// 本文件集中暴露所有"魔数 / 算法 ID / 长度 / KDF 默认值"等量化常量，
// 数值全部来自 UCX-FORMAT.md（已逐条源码核验）。命名采用 SCREAMING_SNAKE
// （C++ 约定，见 SDK-API.md §2）。所有常量都在 namespace unicodex 下。
//
// 注释原则：每个常量都标注它在 wire-format 中的位置与含义，方便人类与 LLM
// 在不读源 Rust 实现的情况下理解为什么是这个值。
#ifndef UNICODEX_CONSTANTS_HPP
#define UNICODEX_CONSTANTS_HPP

#include <array>
#include <cstdint>
#include <string_view>

namespace unicodex {

// ZIP 容器固定 MIME 类型；它必须是归档第一个条目（STORED），内容为这 28 字节
// 且无尾随换行。UCX-FORMAT.md §2.1 / Appendix A。
inline constexpr std::string_view MIMETYPE = "application/vnd.unicodex+zip";

// ZIP 本地文件头魔数 "PK\x03\x04"，必须出现在文件 offset 0（否则拒绝）。
inline constexpr std::array<std::uint8_t, 4> ZIP_MAGIC = {0x50, 0x4B, 0x03, 0x04};

// UCXE 加密容器魔数 "UCXE"，出现在被加密条目的前 4 字节。
inline constexpr std::array<std::uint8_t, 4> UCXE_MAGIC = {0x55, 0x43, 0x58, 0x45};

// UCXE 二进制格式版本，解析时拒绝其它值。
inline constexpr std::uint8_t UCXE_FORMAT_VERSION = 0x01;

// 解析器接受的 UCX 主版本上限：MAJOR 大于该值则拒绝。
inline constexpr std::uint32_t SUPPORTED_UCX_MAJOR = 1;

// ── 对称算法 ID（UCXE 头部第 6 字节，offset 5）──────────────────────────
inline constexpr std::uint8_t ALGO_AES_256_GCM = 0x01;        // nonce 12, tag 16
inline constexpr std::uint8_t ALGO_AES_256_CBC = 0x02;        // iv 16, mac 32 (HMAC-SHA256, EtM)
inline constexpr std::uint8_t ALGO_CHACHA20_POLY1305 = 0x03;  // nonce 12, tag 16

// ── KDF ID（UCXE 头部第 7 字节，offset 6）──────────────────────────────
inline constexpr std::uint8_t KDF_NONE = 0x00;                // 直接密钥（无参数块）
inline constexpr std::uint8_t KDF_ARGON2ID = 0x01;            // 参数块 12B: mem_kib|time|par (u32 LE)
inline constexpr std::uint8_t KDF_PBKDF2_HMAC_SHA256 = 0x02;  // 参数块 4B: iterations (u32 LE)

// ── 长度（字节）────────────────────────────────────────────────────────
inline constexpr std::size_t AEAD_NONCE_LEN = 12;  // AES-GCM / ChaCha20-Poly1305 nonce
inline constexpr std::size_t CBC_IV_LEN = 16;      // AES-CBC IV
inline constexpr std::size_t GCM_TAG_LEN = 16;     // AES-GCM tag
inline constexpr std::size_t CHACHA_TAG_LEN = 16;  // Poly1305 tag
inline constexpr std::size_t CBC_MAC_LEN = 32;     // HMAC-SHA256 输出
inline constexpr std::size_t SALT_LEN = 16;        // 解密路径要求 salt 恰好 16 字节

// ── KDF 默认与边界 ────────────────────────────────────────────────────
inline constexpr std::uint8_t ARGON2_VERSION = 0x13;  // v19
inline constexpr std::uint32_t ARGON2_DEFAULT_MEM_KIB = 65536;       // 64 MiB
inline constexpr std::uint32_t ARGON2_MIN_MEM_KIB = 19456;           // 解析下界
inline constexpr std::uint32_t ARGON2_MAX_MEM_KIB = 4194304;         // 解析上界
inline constexpr std::uint32_t ARGON2_DEFAULT_TIME = 3;
inline constexpr std::uint32_t ARGON2_MIN_TIME = 2;
inline constexpr std::uint32_t ARGON2_MAX_TIME = 100;
inline constexpr std::uint32_t ARGON2_DEFAULT_PARALLELISM = 4;       // ≥1
inline constexpr std::uint32_t PBKDF2_DEFAULT_ITERS = 600000;
inline constexpr std::uint32_t PBKDF2_MIN_ITERS = 100000;
inline constexpr std::uint32_t PBKDF2_MAX_ITERS = 10000000;

// ── 分块加密（大文件）────────────────────────────────────────────────
// 明文 > 64 MiB 才分块（严格 >）。子 nonce = base_nonce[0..8] ‖ u32_be(idx)。
inline constexpr std::uint64_t CHUNK_THRESHOLD = 67108864;  // 64 MiB
inline constexpr std::uint32_t CHUNK_SIZE = 1048576;        // 1 MiB

// ── 签名 ──────────────────────────────────────────────────────────────
inline constexpr std::uint32_t SIG_ALGO_ED25519_BLAKE3 = 0x0001;  // Ed25519 + BLAKE3
inline constexpr std::size_t ED25519_SIG_LEN = 64;
inline constexpr std::size_t ED25519_PUBKEY_LEN = 32;
inline constexpr std::string_view ED25519_SPKI_OID = "1.3.101.112";

// Layer 2 签名块魔数，含尾随 NUL，共 16 字节。
inline constexpr std::array<std::uint8_t, 16> L2_BLOCK_MAGIC = {
    'U', 'C', 'X', ' ', 'S', 'i', 'g', ' ', 'B', 'l', 'o', 'c', 'k', ' ', '1', 0};
inline constexpr std::uint32_t L2_PAIR_ID = 0x55435801;
inline constexpr std::uint8_t L2_CHUNK_PREFIX = 0xA5;  // 分块摘要前缀
inline constexpr std::uint8_t L2_TOP_PREFIX = 0x5A;    // top 摘要前缀

}  // namespace unicodex

#endif  // UNICODEX_CONSTANTS_HPP
