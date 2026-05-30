// SPDX-License-Identifier: MIT OR Apache-2.0
//
// crypto_internal.hpp —— UCXE 解析与解密的内部声明（UCX-FORMAT §7/§8）。
#ifndef UNICODEX_CRYPTO_INTERNAL_HPP
#define UNICODEX_CRYPTO_INTERNAL_HPP

#include <cstdint>
#include <optional>

#include "unicodex/unicodex.hpp"

namespace unicodex {
namespace detail {

// 已解析的 UCXE 头部 + 切片（不含解密）。字段对应 UCX-FORMAT §7.2 的表。
struct UcxeParsed {
    std::uint8_t version = 0;      // 字段2
    std::uint8_t algo = 0;         // 字段3：算法 ID
    std::uint8_t kdf = 0;          // 字段4：KDF ID
    std::uint8_t flags = 0;        // 字段5：原始 flags 字节（含 reserved bits）

    // KDF 参数（按 KDF 解释）：
    std::uint32_t argon_mem_kib = 0;   // Argon2id memory_cost (KiB)
    std::uint32_t argon_time = 0;      // Argon2id time_cost
    std::uint32_t argon_par = 0;       // Argon2id parallelism
    std::uint32_t pbkdf2_iters = 0;    // PBKDF2 iterations

    Bytes header8;        // 字段1-5 的 8 字节原始头（magic|ver|algo|kdf|flags）
    Bytes kdf_params;     // 字段6 原始字节（0/4/12）
    Bytes salt;           // 字段8
    Bytes iv;             // 字段10（nonce 或 CBC IV，或分块 base nonce）
    Bytes ciphertext;     // 字段12（非分块=纯密文；分块=序列化 chunk 流）
    Bytes tag;            // 字段13（算法定长；分块模式为零占位）

    bool chunked = false;  // flags bit0
};

// 解析 UCXE 二进制（不解密）。任何结构性问题抛 DecryptionError（不透明）。
// 注意：公开 API 已统一折叠错误，这里也直接折叠以避免 oracle。
UcxeParsed parse_ucxe(const Bytes& data);

// 解密入口（直接密钥）。key 必须 32 字节。AES-CBC 在此模式被拒。
// 失败抛 DecryptionError。
Bytes decrypt_direct_key(const UcxeParsed& u, const Bytes& key);

// 解密入口（口令）。passphrase 已在上层 NFC 归一化后传入。失败抛 DecryptionError。
Bytes decrypt_passphrase(const UcxeParsed& u, const std::string& nfc_passphrase);

// ── 底层原语（成功 true / 失败 false，不抛，便于折叠错误）─────────────

// AES-256-GCM 解密：key32, nonce12, ct, tag16, aad → plaintext。
bool aes256gcm_decrypt(const Bytes& key, const Bytes& nonce, const Bytes& ct,
                       const Bytes& tag, const Bytes& aad, Bytes& out);

// ChaCha20-Poly1305 (IETF) 解密。
bool chacha20poly1305_decrypt(const Bytes& key, const Bytes& nonce, const Bytes& ct,
                              const Bytes& tag, const Bytes& aad, Bytes& out);

// AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC) 解密：
// 先在 (aad8 ‖ iv ‖ ct) 上验证 HMAC（mac_key），常数时间；通过后 AES-CBC 解密
// + PKCS#7 去填充。enc_key/mac_key 各 32 字节。
bool aes256cbc_hmac_decrypt(const Bytes& enc_key, const Bytes& mac_key, const Bytes& iv,
                            const Bytes& ct, const Bytes& mac_tag, const Bytes& aad8,
                            Bytes& out);

// Argon2id：nfc_passphrase + salt + 参数 → out_len 字节密钥。
bool argon2id_derive(const std::string& nfc_passphrase, const Bytes& salt,
                     std::uint32_t mem_kib, std::uint32_t time_cost,
                     std::uint32_t parallelism, std::size_t out_len, Bytes& out);

// PBKDF2-HMAC-SHA256：nfc_passphrase + salt + iters → out_len 字节密钥。
bool pbkdf2_sha256_derive(const std::string& nfc_passphrase, const Bytes& salt,
                          std::uint32_t iters, std::size_t out_len, Bytes& out);

// 构造 AEAD AAD = header8 ‖ kdf_params ‖ salt（UCX-FORMAT §7.6）。
Bytes build_aead_aad(const UcxeParsed& u);

// Unicode NFC 归一化（UTF-8 in/out）。若未编译 ICU/utf8proc，则原样返回并由调用
// 方在 capabilities 中如实标注（见实现注释）。
std::string nfc_normalize(const std::string& utf8);

}  // namespace detail
}  // namespace unicodex

#endif  // UNICODEX_CRYPTO_INTERNAL_HPP
