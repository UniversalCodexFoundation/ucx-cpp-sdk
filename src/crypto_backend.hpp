// SPDX-License-Identifier: MIT OR Apache-2.0
//
// crypto_backend.hpp —— 可切换密码学后端的抽象接口。
//
// 为了既满足"默认用 OpenSSL"的规范要求，又能在没有系统 OpenSSL 的环境里
// 真实构建/测试，我们把"后端相关"的原语抽到这里，由两个实现文件之一提供：
//   - primitives_openssl.cpp  （UNICODEX_CRYPTO_BACKEND=openssl，默认）
//   - primitives_mbedtls.cpp  （UNICODEX_CRYPTO_BACKEND=mbedtls，可 FetchContent 自包含）
//
// 两后端实现完全相同的语义；与后端无关的部分（ChaCha20-Poly1305、Ed25519、
// Argon2id、NFC）在 primitives_common.cpp 中用 libsodium / argon2 / utf8proc 实现。
//
// 这些函数都只在 .cpp 之间共享，不进入安装的公共头。
#ifndef UNICODEX_CRYPTO_BACKEND_HPP
#define UNICODEX_CRYPTO_BACKEND_HPP

#include <string>

#include "unicodex/unicodex.hpp"

namespace unicodex {
namespace detail {

// 从 X.509 DER 提取的、签名验证需要的信息。
struct CertInfo {
    bool ok = false;             // 是否成功解析且含 32 字节 Ed25519 公钥
    Bytes ed25519_pubkey;        // 32 字节 raw Ed25519 公钥
    std::string subject_cn;      // subject CN
    std::string issuer_cn;       // issuer CN
    bool time_valid = false;     // notBefore ≤ now ≤ notAfter
    bool self_signed = false;    // subject CN == issuer CN
};

// ── 后端相关原语（由 openssl / mbedtls 后端实现）──────────────────────

// AES-256-GCM 解密（含 AAD、tag 校验）。成功 true。
bool be_aes256gcm_decrypt(const Bytes& key, const Bytes& nonce, const Bytes& ct,
                          const Bytes& tag, const Bytes& aad, Bytes& out);

// AES-256-CBC + HMAC-SHA256 (EtM) 解密：先在 (aad8 ‖ iv ‖ ct) 上验 HMAC
// （常数时间），通过后 AES-CBC 解密 + PKCS#7 去填充。
bool be_aes256cbc_hmac_decrypt(const Bytes& enc_key, const Bytes& mac_key,
                               const Bytes& iv, const Bytes& ct, const Bytes& mac_tag,
                               const Bytes& aad8, Bytes& out);

// PBKDF2-HMAC-SHA256 派生。
bool be_pbkdf2_sha256_derive(const std::string& nfc_passphrase, const Bytes& salt,
                             std::uint32_t iters, std::size_t out_len, Bytes& out);

// 解析 X.509 DER → CertInfo（公钥/CN/有效期）。
CertInfo be_parse_cert_der(const Bytes& der);

// 从 PEM（必须 CERTIFICATE 标签）提取首块 DER；失败返回空。
Bytes be_pem_cert_to_der(const Bytes& pem_bytes);

}  // namespace detail
}  // namespace unicodex

#endif  // UNICODEX_CRYPTO_BACKEND_HPP
