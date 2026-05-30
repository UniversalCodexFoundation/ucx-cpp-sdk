// SPDX-License-Identifier: MIT OR Apache-2.0
//
// primitives_common.cpp —— 与后端无关的密码学原语 + 后端转发。
//
// 这里实现：
//   - ChaCha20-Poly1305 (IETF)、Ed25519：libsodium。
//   - Argon2id：phc-winner-argon2（支持任意 parallelism，复现参考 p=4 密钥）。
//   - NFC 归一化：utf8proc（可选）。
//   - AES-GCM / AES-CBC+HMAC / PBKDF2：转发给 crypto_backend.hpp 后端实现
//     （OpenSSL 默认；mbedTLS 可自包含构建）。
//
// crypto_internal.hpp 里声明的原语在此给出"非 be_ 前缀"的最终实现；
// 后端相关的三个只做一层转发，保持 ucxe.cpp 的调用点不变。
#include "crypto_internal.hpp"

#include <cstring>

#include <sodium.h>
#include <argon2.h>

#include "crypto_backend.hpp"

#ifdef UNICODEX_HAVE_UTF8PROC
#include <utf8proc.h>
#endif

namespace unicodex {
namespace detail {

namespace {
// 进程级一次性初始化 libsodium（可重复调用，线程安全）。
bool ensure_sodium() {
    static int rc = sodium_init();  // 0 或 1 成功；-1 失败
    return rc >= 0;
}
}  // namespace

// ── AES-256-GCM（转发后端）───────────────────────────────────────────
bool aes256gcm_decrypt(const Bytes& key, const Bytes& nonce, const Bytes& ct,
                       const Bytes& tag, const Bytes& aad, Bytes& out) {
    return be_aes256gcm_decrypt(key, nonce, ct, tag, aad, out);
}

// ── ChaCha20-Poly1305 IETF（libsodium）───────────────────────────────
bool chacha20poly1305_decrypt(const Bytes& key, const Bytes& nonce, const Bytes& ct,
                              const Bytes& tag, const Bytes& aad, Bytes& out) {
    if (!ensure_sodium()) return false;
    if (key.size() != crypto_aead_chacha20poly1305_ietf_KEYBYTES /*32*/ ||
        nonce.size() != crypto_aead_chacha20poly1305_ietf_NPUBBYTES /*12*/ ||
        tag.size() != crypto_aead_chacha20poly1305_ietf_ABYTES /*16*/) {
        return false;
    }
    // *_detached：ct 与 mac(tag) 分离，正合 wire-format（字段12/13）。
    out.resize(ct.size());
    int rc = crypto_aead_chacha20poly1305_ietf_decrypt_detached(
        out.data(), nullptr /* nsec */, ct.data(), ct.size(), tag.data(),
        aad.empty() ? nullptr : aad.data(), aad.size(), nonce.data(), key.data());
    if (rc != 0) {
        out.clear();
        return false;
    }
    return true;
}

// ── AES-256-CBC + HMAC-SHA256（转发后端）─────────────────────────────
bool aes256cbc_hmac_decrypt(const Bytes& enc_key, const Bytes& mac_key, const Bytes& iv,
                            const Bytes& ct, const Bytes& mac_tag, const Bytes& aad8,
                            Bytes& out) {
    return be_aes256cbc_hmac_decrypt(enc_key, mac_key, iv, ct, mac_tag, aad8, out);
}

// ── Argon2id（phc-winner-argon2）─────────────────────────────────────
bool argon2id_derive(const std::string& nfc_passphrase, const Bytes& salt,
                     std::uint32_t mem_kib, std::uint32_t time_cost,
                     std::uint32_t parallelism, std::size_t out_len, Bytes& out) {
    // Argon2id v0x13(v19)。argon2id_hash_raw 默认 version=ARGON2_VERSION_NUMBER(0x13)，
    // 支持任意 parallelism，可复现参考实现 p=4 的密钥（libsodium 不能）。
    if (salt.empty()) return false;
    out.resize(out_len);
    int rc = argon2id_hash_raw(
        /*t_cost=*/time_cost,
        /*m_cost=*/mem_kib,            // KiB
        /*parallelism=*/parallelism,
        /*pwd=*/nfc_passphrase.data(),
        /*pwdlen=*/nfc_passphrase.size(),
        /*salt=*/salt.data(),
        /*saltlen=*/salt.size(),
        /*hash=*/out.data(),
        /*hashlen=*/out_len);
    if (rc != ARGON2_OK) {
        out.clear();
        return false;
    }
    return true;
}

// ── PBKDF2-HMAC-SHA256（转发后端）────────────────────────────────────
bool pbkdf2_sha256_derive(const std::string& nfc_passphrase, const Bytes& salt,
                          std::uint32_t iters, std::size_t out_len, Bytes& out) {
    return be_pbkdf2_sha256_derive(nfc_passphrase, salt, iters, out_len, out);
}

// ── NFC 归一化 ───────────────────────────────────────────────────────
std::string nfc_normalize(const std::string& utf8) {
#ifdef UNICODEX_HAVE_UTF8PROC
    utf8proc_uint8_t* result = nullptr;
    utf8proc_ssize_t len = utf8proc_map(
        reinterpret_cast<const utf8proc_uint8_t*>(utf8.data()),
        static_cast<utf8proc_ssize_t>(utf8.size()), &result,
        static_cast<utf8proc_option_t>(UTF8PROC_STABLE | UTF8PROC_COMPOSE));
    if (len < 0 || result == nullptr) {
        if (result) free(result);
        return utf8;  // 失败退回原串（ASCII 口令不受影响）
    }
    std::string out(reinterpret_cast<char*>(result), static_cast<std::size_t>(len));
    free(result);
    return out;
#else
    // 未编译 utf8proc：ASCII 口令 NFC 为恒等映射，原样返回安全且正确。
    // 含组合字符的非 ASCII 口令可能不匹配——已在 README/capabilities 标注。
    return utf8;
#endif
}

}  // namespace detail
}  // namespace unicodex
