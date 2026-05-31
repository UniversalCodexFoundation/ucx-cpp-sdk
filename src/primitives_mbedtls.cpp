// SPDX-License-Identifier: MIT OR Apache-2.0
//
// primitives_mbedtls.cpp —— crypto_backend.hpp 的 mbedTLS 实现（自包含后端）。
//
// 当 UNICODEX_CRYPTO_BACKEND=mbedtls 时编译进库。mbedTLS 完全可经 FetchContent
// 构建，无需任何系统库，便于"零系统依赖"环境（如纯 MinGW）真实构建与测试。
//
// 提供：AES-256-GCM、AES-256-CBC+HMAC-SHA256、PBKDF2-HMAC-SHA256、PEM→DER。
// X.509 解析交给自包含的 der_parse_cert（mbedTLS 默认不支持 Ed25519 X.509）。
#include "crypto_backend.hpp"
#include "der_x509.hpp"

#include <cstddef>
#include <cstring>

#include <mbedtls/gcm.h>
#include <mbedtls/aes.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/base64.h>

namespace unicodex {
namespace detail {

namespace {
// 常数时间比较 n 字节，相等返回 0（不依赖 mbedTLS 内部符号）。
int ct_memcmp(const void* a, const void* b, std::size_t n) {
    const unsigned char* pa = static_cast<const unsigned char*>(a);
    const unsigned char* pb = static_cast<const unsigned char*>(b);
    unsigned char diff = 0;
    for (std::size_t i = 0; i < n; ++i) diff |= static_cast<unsigned char>(pa[i] ^ pb[i]);
    return diff;  // 0 表示相等
}
}  // namespace

// ── AES-256-GCM ──────────────────────────────────────────────────────
bool be_aes256gcm_decrypt(const Bytes& key, const Bytes& nonce, const Bytes& ct,
                          const Bytes& tag, const Bytes& aad, Bytes& out) {
    if (key.size() != 32 || nonce.size() != 12 || tag.size() != 16) return false;
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    bool ok = false;
    do {
        if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key.data(), 256) != 0) break;
        out.resize(ct.size());
        // auth_decrypt 内部做常数时间 tag 校验，失败返回非 0。
        int rc = mbedtls_gcm_auth_decrypt(
            &gcm, ct.size(), nonce.data(), nonce.size(),
            aad.empty() ? nullptr : aad.data(), aad.size(), tag.data(), tag.size(),
            ct.data(), out.empty() ? nullptr : out.data());
        if (rc != 0) break;
        ok = true;
    } while (false);
    mbedtls_gcm_free(&gcm);
    if (!ok) out.clear();
    return ok;
}

// ── AES-256-CBC + HMAC-SHA256（EtM）──────────────────────────────────
bool be_aes256cbc_hmac_decrypt(const Bytes& enc_key, const Bytes& mac_key,
                               const Bytes& iv, const Bytes& ct, const Bytes& mac_tag,
                               const Bytes& aad8, Bytes& out) {
    if (enc_key.size() != 32 || mac_key.size() != 32 || iv.size() != 16 ||
        mac_tag.size() != 32) {
        return false;
    }
    if (ct.empty() || (ct.size() % 16) != 0) return false;

    // 1) HMAC over (aad8 ‖ iv ‖ ct)，常数时间比较。
    Bytes mac_input;
    mac_input.reserve(aad8.size() + iv.size() + ct.size());
    mac_input.insert(mac_input.end(), aad8.begin(), aad8.end());
    mac_input.insert(mac_input.end(), iv.begin(), iv.end());
    mac_input.insert(mac_input.end(), ct.begin(), ct.end());

    unsigned char computed[32];
    const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return false;
    if (mbedtls_md_hmac(md, mac_key.data(), mac_key.size(), mac_input.data(),
                        mac_input.size(), computed) != 0) {
        return false;
    }
    if (ct_memcmp(computed, mac_tag.data(), 32) != 0) return false;

    // 2) AES-256-CBC 解密。
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    Bytes buf(ct.size());
    unsigned char iv_copy[16];
    std::memcpy(iv_copy, iv.data(), 16);
    bool ok = false;
    do {
        if (mbedtls_aes_setkey_dec(&aes, enc_key.data(), 256) != 0) break;
        if (mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, ct.size(), iv_copy,
                                  ct.data(), buf.data()) != 0)
            break;
        // PKCS#7 去填充（手动；mbedTLS 的 cbc 不自动去 padding）。
        // [CT-PKCS7] 常数时间验证：XOR 累积所有 pad 字节的差异，避免时序泄露。
        unsigned char pad = buf.back();
        if (pad == 0 || pad > 16 || pad > buf.size()) break;
        unsigned char pad_diff = 0;
        for (std::size_t i = 0; i < pad; ++i) {
            pad_diff |= buf[buf.size() - 1 - i] ^ pad;
        }
        if (pad_diff != 0) break;
        buf.resize(buf.size() - pad);
        out = std::move(buf);
        ok = true;
    } while (false);
    mbedtls_aes_free(&aes);
    if (!ok) out.clear();
    return ok;
}

// ── PBKDF2-HMAC-SHA256 ───────────────────────────────────────────────
bool be_pbkdf2_sha256_derive(const std::string& nfc_passphrase, const Bytes& salt,
                             std::uint32_t iters, std::size_t out_len, Bytes& out) {
    out.resize(out_len);
    int rc = mbedtls_pkcs5_pbkdf2_hmac_ext(
        MBEDTLS_MD_SHA256, reinterpret_cast<const unsigned char*>(nfc_passphrase.data()),
        nfc_passphrase.size(), salt.data(), salt.size(), iters,
        static_cast<std::uint32_t>(out_len), out.data());
    if (rc != 0) {
        out.clear();
        return false;
    }
    return true;
}

// ── X.509（自包含 DER 解析）─────────────────────────────────────────
CertInfo be_parse_cert_der(const Bytes& der) { return der_parse_cert(der); }

// ── PEM→DER（手动剥离 PEM 包装并 Base64 解码）───────────────────────
Bytes be_pem_cert_to_der(const Bytes& pem_bytes) {
    std::string pem(pem_bytes.begin(), pem_bytes.end());
    const std::string begin = "-----BEGIN CERTIFICATE-----";
    const std::string end = "-----END CERTIFICATE-----";
    auto b = pem.find(begin);
    auto e = pem.find(end);
    if (b == std::string::npos || e == std::string::npos || e <= b) return {};
    std::string body = pem.substr(b + begin.size(), e - (b + begin.size()));
    // 去除空白。
    std::string b64;
    for (char c : body) {
        if (c != '\n' && c != '\r' && c != ' ' && c != '\t') b64.push_back(c);
    }
    // mbedtls_base64_decode：先问长度。
    std::size_t out_len = 0;
    mbedtls_base64_decode(nullptr, 0, &out_len,
                          reinterpret_cast<const unsigned char*>(b64.data()), b64.size());
    if (out_len == 0) return {};
    Bytes der(out_len);
    if (mbedtls_base64_decode(der.data(), der.size(), &out_len,
                              reinterpret_cast<const unsigned char*>(b64.data()),
                              b64.size()) != 0) {
        return {};
    }
    der.resize(out_len);
    return der;
}

}  // namespace detail
}  // namespace unicodex
