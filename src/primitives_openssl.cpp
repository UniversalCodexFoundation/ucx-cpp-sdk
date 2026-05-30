// SPDX-License-Identifier: MIT OR Apache-2.0
//
// primitives_openssl.cpp —— crypto_backend.hpp 的 OpenSSL 实现（默认后端）。
//
// 提供：AES-256-GCM、AES-256-CBC+HMAC-SHA256(EtM)、PBKDF2-HMAC-SHA256、
//       X.509 DER 解析（Ed25519 SPKI / CN / 有效期）、PEM→DER。
//
// 仅当 UNICODEX_CRYPTO_BACKEND=openssl 时编译进库。
#include "crypto_backend.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/asn1.h>
#include <openssl/bio.h>

namespace unicodex {
namespace detail {

// ── AES-256-GCM ──────────────────────────────────────────────────────
bool be_aes256gcm_decrypt(const Bytes& key, const Bytes& nonce, const Bytes& ct,
                          const Bytes& tag, const Bytes& aad, Bytes& out) {
    if (key.size() != 32 || nonce.size() != 12 || tag.size() != 16) return false;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    bool ok = false;
    do {
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
            break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1) break;
        if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) != 1) break;
        int outlen = 0;
        if (!aad.empty()) {
            if (EVP_DecryptUpdate(ctx, nullptr, &outlen, aad.data(),
                                  static_cast<int>(aad.size())) != 1)
                break;
        }
        out.resize(ct.size());
        int written = 0;
        if (!ct.empty()) {
            if (EVP_DecryptUpdate(ctx, out.data(), &written, ct.data(),
                                  static_cast<int>(ct.size())) != 1)
                break;
        }
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                const_cast<std::uint8_t*>(tag.data())) != 1)
            break;
        int final_len = 0;
        if (EVP_DecryptFinal_ex(ctx, out.data() + written, &final_len) != 1) break;
        out.resize(static_cast<std::size_t>(written + final_len));
        ok = true;
    } while (false);
    EVP_CIPHER_CTX_free(ctx);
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
    // 1) 先验证 HMAC over (aad8 ‖ iv ‖ ct)，常数时间比较。
    Bytes mac_input;
    mac_input.reserve(aad8.size() + iv.size() + ct.size());
    mac_input.insert(mac_input.end(), aad8.begin(), aad8.end());
    mac_input.insert(mac_input.end(), iv.begin(), iv.end());
    mac_input.insert(mac_input.end(), ct.begin(), ct.end());

    unsigned char computed[EVP_MAX_MD_SIZE];
    unsigned int computed_len = 0;
    if (!HMAC(EVP_sha256(), mac_key.data(), static_cast<int>(mac_key.size()),
              mac_input.data(), mac_input.size(), computed, &computed_len)) {
        return false;
    }
    if (computed_len != 32) return false;
    if (CRYPTO_memcmp(computed, mac_tag.data(), 32) != 0) return false;

    // 2) HMAC 通过才解密；EVP 自动去 PKCS#7。
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    bool ok = false;
    do {
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, enc_key.data(),
                               iv.data()) != 1)
            break;
        out.resize(ct.size() + 16);
        int written = 0;
        if (EVP_DecryptUpdate(ctx, out.data(), &written, ct.data(),
                              static_cast<int>(ct.size())) != 1)
            break;
        int final_len = 0;
        if (EVP_DecryptFinal_ex(ctx, out.data() + written, &final_len) != 1) break;
        out.resize(static_cast<std::size_t>(written + final_len));
        ok = true;
    } while (false);
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) out.clear();
    return ok;
}

// ── PBKDF2-HMAC-SHA256 ───────────────────────────────────────────────
bool be_pbkdf2_sha256_derive(const std::string& nfc_passphrase, const Bytes& salt,
                             std::uint32_t iters, std::size_t out_len, Bytes& out) {
    out.resize(out_len);
    int rc = PKCS5_PBKDF2_HMAC(nfc_passphrase.data(),
                               static_cast<int>(nfc_passphrase.size()), salt.data(),
                               static_cast<int>(salt.size()), static_cast<int>(iters),
                               EVP_sha256(), static_cast<int>(out_len), out.data());
    if (rc != 1) {
        out.clear();
        return false;
    }
    return true;
}

// ── X.509 ────────────────────────────────────────────────────────────

namespace {
std::string name_cn(X509_NAME* name) {
    if (!name) return {};
    int idx = X509_NAME_get_index_by_NID(name, NID_commonName, -1);
    if (idx < 0) return {};
    X509_NAME_ENTRY* e = X509_NAME_get_entry(name, idx);
    if (!e) return {};
    ASN1_STRING* s = X509_NAME_ENTRY_get_data(e);
    if (!s) return {};
    unsigned char* utf8 = nullptr;
    int len = ASN1_STRING_to_UTF8(&utf8, s);
    if (len < 0 || !utf8) return {};
    std::string out(reinterpret_cast<char*>(utf8), static_cast<std::size_t>(len));
    OPENSSL_free(utf8);
    return out;
}
}  // namespace

CertInfo be_parse_cert_der(const Bytes& der) {
    CertInfo info;
    const unsigned char* p = der.data();
    X509* cert = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
    if (!cert) return info;

    info.subject_cn = name_cn(X509_get_subject_name(cert));
    info.issuer_cn = name_cn(X509_get_issuer_name(cert));
    info.self_signed = (!info.subject_cn.empty() && info.subject_cn == info.issuer_cn);

    EVP_PKEY* pkey = X509_get_pubkey(cert);
    if (pkey) {
        if (EVP_PKEY_id(pkey) == EVP_PKEY_ED25519) {
            std::size_t raw_len = 0;
            if (EVP_PKEY_get_raw_public_key(pkey, nullptr, &raw_len) == 1 &&
                raw_len == 32) {
                info.ed25519_pubkey.resize(32);
                if (EVP_PKEY_get_raw_public_key(pkey, info.ed25519_pubkey.data(),
                                                &raw_len) != 1) {
                    info.ed25519_pubkey.clear();
                }
            }
        }
        EVP_PKEY_free(pkey);
    }

    {
        const ASN1_TIME* nb = X509_get0_notBefore(cert);
        const ASN1_TIME* na = X509_get0_notAfter(cert);
        int nb_cmp = nb ? X509_cmp_time(nb, nullptr) : 1;   // notBefore vs now
        int na_cmp = na ? X509_cmp_time(na, nullptr) : -1;  // notAfter  vs now
        info.time_valid = (nb_cmp <= 0) && (na_cmp >= 0);
    }

    info.ok = (info.ed25519_pubkey.size() == 32);
    X509_free(cert);
    return info;
}

Bytes be_pem_cert_to_der(const Bytes& pem_bytes) {
    Bytes der;
    BIO* bio = BIO_new_mem_buf(pem_bytes.data(), static_cast<int>(pem_bytes.size()));
    if (!bio) return der;
    char* name = nullptr;
    char* header = nullptr;
    unsigned char* data = nullptr;
    long len = 0;
    if (PEM_read_bio(bio, &name, &header, &data, &len) == 1) {
        if (name && std::string(name) == "CERTIFICATE" && data && len > 0) {
            der.assign(data, data + len);
        }
    }
    if (name) OPENSSL_free(name);
    if (header) OPENSSL_free(header);
    if (data) OPENSSL_free(data);
    BIO_free(bio);
    return der;
}

}  // namespace detail
}  // namespace unicodex
