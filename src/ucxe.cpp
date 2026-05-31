// SPDX-License-Identifier: MIT OR Apache-2.0
//
// ucxe.cpp —— UCXE 容器解析 + 解密分发 + 分块处理（UCX-FORMAT §7）。
//
// 这里实现：
//   - parse_ucxe()：按字段表解析头部与切片，做边界检查；
//   - build_aead_aad()：AEAD 的 AAD 构造（header8 ‖ kdf_params ‖ salt）；
//   - decrypt_direct_key() / decrypt_passphrase()：派生密钥后按算法分发；
//   - 分块流的反序列化与逐块解密。
//
// 所有失败都折叠为 DecryptionError（公开层），但本文件大量使用
// "返回 false / 抛 DecryptionError" 来表达失败，避免泄露具体原因（防 oracle）。
#include "crypto_internal.hpp"

#include <sodium.h>

#include "detail.hpp"

namespace unicodex {
namespace detail {

namespace {
// 按算法返回 tag 长度（字段13）。未知算法返回 0 表示拒绝。
std::size_t tag_len_for(std::uint8_t algo) {
    switch (algo) {
        case ALGO_AES_256_GCM:
            return GCM_TAG_LEN;  // 16
        case ALGO_AES_256_CBC:
            return CBC_MAC_LEN;  // 32
        case ALGO_CHACHA20_POLY1305:
            return CHACHA_TAG_LEN;  // 16
        default:
            return 0;
    }
}

// 解析期边界上限（UCX-FORMAT §7.2）。
constexpr std::size_t kMaxSalt = 1024;
constexpr std::size_t kMaxIv = 256;
constexpr std::uint64_t kMaxCt = static_cast<std::uint64_t>(16) * 1024 * 1024 * 1024;  // 16 GiB

// 校验 KDF 参数是否在允许范围（UCX-FORMAT §8）。越界返回 false。
bool validate_kdf_params(const UcxeParsed& u) {
    if (u.kdf == KDF_ARGON2ID) {
        if (u.argon_mem_kib < ARGON2_MIN_MEM_KIB || u.argon_mem_kib > ARGON2_MAX_MEM_KIB)
            return false;
        if (u.argon_time < ARGON2_MIN_TIME || u.argon_time > ARGON2_MAX_TIME) return false;
        // [ARGON2-BOUND] parallelism 必须在 [1, 255] 范围内：
        // Argon2 参考 C 库内部用 uint8 存储 lanes，超过 255 会静默截断。
        if (u.argon_par < 1 || u.argon_par > 255) return false;
    } else if (u.kdf == KDF_PBKDF2_HMAC_SHA256) {
        if (u.pbkdf2_iters < PBKDF2_MIN_ITERS || u.pbkdf2_iters > PBKDF2_MAX_ITERS)
            return false;
    }
    return true;
}
}  // namespace

Bytes build_aead_aad(const UcxeParsed& u) {
    // AAD = header_bytes(8) ‖ kdf_params(0|4|12) ‖ salt(salt_len)。
    // header_bytes 用磁盘上的原始 8 字节（含 raw flags）。
    Bytes aad;
    aad.reserve(u.header8.size() + u.kdf_params.size() + u.salt.size());
    aad.insert(aad.end(), u.header8.begin(), u.header8.end());
    aad.insert(aad.end(), u.kdf_params.begin(), u.kdf_params.end());
    aad.insert(aad.end(), u.salt.begin(), u.salt.end());
    return aad;
}

UcxeParsed parse_ucxe(const Bytes& d) {
    UcxeParsed u;
    std::size_t pos = 0;

    // 字段1-5：固定 8 字节头。
    if (d.size() < 8) throw DecryptionError();
    // magic
    if (d[0] != UCXE_MAGIC[0] || d[1] != UCXE_MAGIC[1] || d[2] != UCXE_MAGIC[2] ||
        d[3] != UCXE_MAGIC[3]) {
        throw DecryptionError();
    }
    u.version = d[4];
    u.algo = d[5];
    u.kdf = d[6];
    u.flags = d[7];
    u.header8.assign(d.begin(), d.begin() + 8);
    pos = 8;

    if (u.version != UCXE_FORMAT_VERSION) throw DecryptionError();
    std::size_t tlen = tag_len_for(u.algo);
    if (tlen == 0) throw DecryptionError();  // 未知算法
    u.chunked = (u.flags & 0x01) != 0;

    // 字段6：KDF 参数（按 KDF 类型 0/4/12 字节）。
    if (u.kdf == KDF_NONE) {
        // 无参数块。
    } else if (u.kdf == KDF_ARGON2ID) {
        if (!read_u32_le(d, pos, u.argon_mem_kib)) throw DecryptionError();
        if (!read_u32_le(d, pos, u.argon_time)) throw DecryptionError();
        if (!read_u32_le(d, pos, u.argon_par)) throw DecryptionError();
        u.kdf_params.assign(d.begin() + 8, d.begin() + 8 + 12);
    } else if (u.kdf == KDF_PBKDF2_HMAC_SHA256) {
        if (!read_u32_le(d, pos, u.pbkdf2_iters)) throw DecryptionError();
        u.kdf_params.assign(d.begin() + 8, d.begin() + 8 + 4);
    } else {
        throw DecryptionError();  // 未知 KDF
    }

    // KDF 参数范围校验（解密前）。
    if (!validate_kdf_params(u)) throw DecryptionError();

    // 字段7-8：salt。
    std::uint16_t salt_len = 0;
    if (!read_u16_le(d, pos, salt_len)) throw DecryptionError();
    if (salt_len > kMaxSalt) throw DecryptionError();
    if (!read_bytes(d, pos, salt_len, u.salt)) throw DecryptionError();

    // 字段9-10：iv/nonce。
    std::uint16_t iv_len = 0;
    if (!read_u16_le(d, pos, iv_len)) throw DecryptionError();
    if (iv_len > kMaxIv) throw DecryptionError();
    if (!read_bytes(d, pos, iv_len, u.iv)) throw DecryptionError();

    // 字段11-12：ciphertext。
    std::uint64_t ct_len = 0;
    if (!read_u64_le(d, pos, ct_len)) throw DecryptionError();
    if (ct_len > kMaxCt) throw DecryptionError();
    // [OVERFLOW] 32-bit 平台 ct_len(uint64) -> size_t 溢出检查：
    // 拒绝超过 size_t 最大值的密文长度，防止截断后绕过边界检查。
    if (ct_len > static_cast<std::uint64_t>(SIZE_MAX)) throw DecryptionError();
    // ct_len + tag_len <= remaining。
    std::size_t remaining = d.size() - pos;
    if (static_cast<std::size_t>(ct_len) + tlen > remaining) throw DecryptionError();
    if (!read_bytes(d, pos, static_cast<std::size_t>(ct_len), u.ciphertext)) {
        throw DecryptionError();
    }

    // 字段13：tag（定长，无长度前缀）。
    if (!read_bytes(d, pos, tlen, u.tag)) throw DecryptionError();

    return u;
}

namespace {
// 构造分块 AAD = file_aad || u32_le(chunk_count)。
// [P0 anti-truncation] 将总分块数绑定到每块的 AEAD AAD 中，
// 防止攻击者截断分块后修改 chunk_count 字段而不被检测到。
// 参考 Rust ucx-crypto/src/chunked.rs:135-140 build_chunk_aad()。
Bytes build_chunk_aad(const Bytes& file_aad, std::uint32_t chunk_count) {
    Bytes aad;
    aad.reserve(file_aad.size() + 4);
    aad.insert(aad.end(), file_aad.begin(), file_aad.end());
    put_u32_le(aad, chunk_count);
    return aad;
}

// 反序列化分块流（字段12）并逐块 AEAD 解密，拼接明文。
// 流格式（UCX-FORMAT §7.7）：
//   [chunk_count u32 LE]
//   repeat: [chunk_ct_size u32 LE][ciphertext...][tag 16]
// base_nonce 来自字段10；每块 nonce = base[0..8] || u32_be(idx)。
Bytes decrypt_chunked(const UcxeParsed& u, const Bytes& key) {
    if (u.algo == ALGO_AES_256_CBC) throw DecryptionError();  // CBC 永不分块
    if (u.iv.size() != AEAD_NONCE_LEN) throw DecryptionError();

    Bytes file_aad = build_aead_aad(u);
    const Bytes& stream = u.ciphertext;
    std::size_t pos = 0;
    std::uint32_t chunk_count = 0;
    if (!read_u32_le(stream, pos, chunk_count)) throw DecryptionError();

    // [CHUNK-COUNT-BOUND] 防止攻击者注入巨大 chunk_count 导致无限循环 / DoS。
    // 上限 16777216 (16M 块 * 1MiB = 16 TiB) 已远超实际使用范围。
    constexpr std::uint32_t kMaxChunkCount = 16777216u;
    if (chunk_count > kMaxChunkCount) throw DecryptionError();

    // [P0] chunk_aad = file_aad || u32_le(chunk_count)
    Bytes chunk_aad = build_chunk_aad(file_aad, chunk_count);

    Bytes plaintext;
    for (std::uint32_t i = 0; i < chunk_count; ++i) {
        std::uint32_t ct_size = 0;
        if (!read_u32_le(stream, pos, ct_size)) throw DecryptionError();
        Bytes ct;
        if (!read_bytes(stream, pos, ct_size, ct)) throw DecryptionError();
        Bytes tag;
        if (!read_bytes(stream, pos, GCM_TAG_LEN, tag)) throw DecryptionError();

        // 子 nonce = base[0..8] || u32_be(i)。
        Bytes nonce(u.iv.begin(), u.iv.begin() + 8);
        put_u32_be(nonce, i);

        Bytes chunk_plain;
        bool ok = false;
        if (u.algo == ALGO_AES_256_GCM) {
            ok = aes256gcm_decrypt(key, nonce, ct, tag, chunk_aad, chunk_plain);
        } else if (u.algo == ALGO_CHACHA20_POLY1305) {
            ok = chacha20poly1305_decrypt(key, nonce, ct, tag, chunk_aad, chunk_plain);
        }
        if (!ok) throw DecryptionError();
        plaintext.insert(plaintext.end(), chunk_plain.begin(), chunk_plain.end());
    }
    return plaintext;
}

// 非分块解密：按算法分发。enc_key/mac_key 仅 CBC 用到（mac_key=后32）。
Bytes decrypt_single(const UcxeParsed& u, const Bytes& key /*32 or 64*/) {
    if (u.algo == ALGO_AES_256_GCM || u.algo == ALGO_CHACHA20_POLY1305) {
        if (key.size() < 32) throw DecryptionError();
        if (u.iv.size() != AEAD_NONCE_LEN) throw DecryptionError();
        if (u.tag.size() != GCM_TAG_LEN) throw DecryptionError();
        Bytes aad = build_aead_aad(u);
        Bytes key32(key.begin(), key.begin() + 32);
        Bytes out;
        bool ok = (u.algo == ALGO_AES_256_GCM)
                      ? aes256gcm_decrypt(key32, u.iv, u.ciphertext, u.tag, aad, out)
                      : chacha20poly1305_decrypt(key32, u.iv, u.ciphertext, u.tag, aad, out);
        if (!ok) throw DecryptionError();
        return out;
    }
    if (u.algo == ALGO_AES_256_CBC) {
        // CBC 需要 64 字节派生密钥：enc=前32，mac=后32。
        if (key.size() != 64) throw DecryptionError();
        if (u.iv.size() != CBC_IV_LEN) throw DecryptionError();
        if (u.tag.size() != CBC_MAC_LEN) throw DecryptionError();
        Bytes enc_key(key.begin(), key.begin() + 32);
        Bytes mac_key(key.begin() + 32, key.begin() + 64);
        Bytes out;
        // CBC 的 HMAC AAD = header8（仅 8 字节头），不含 kdf_params/salt。
        if (!aes256cbc_hmac_decrypt(enc_key, mac_key, u.iv, u.ciphertext, u.tag,
                                    u.header8, out)) {
            throw DecryptionError();
        }
        return out;
    }
    throw DecryptionError();
}
}  // namespace

Bytes decrypt_direct_key(const UcxeParsed& u, const Bytes& key) {
    // 直接密钥模式：KDF 必须为 None；key 必须 32 字节。
    if (u.kdf != KDF_NONE) throw DecryptionError();
    if (key.size() != 32) throw DecryptionError();
    // AES-CBC 在直接密钥模式被拒（需要 64 字节 = enc+mac）。
    if (u.algo == ALGO_AES_256_CBC) throw DecryptionError();
    if (u.chunked) return decrypt_chunked(u, key);
    return decrypt_single(u, key);
}

Bytes decrypt_passphrase(const UcxeParsed& u, const std::string& nfc_passphrase) {
    // 口令模式：KDF 必须 != None；salt 恰好 16 字节。
    if (u.kdf == KDF_NONE) throw DecryptionError();
    if (u.salt.size() != SALT_LEN) throw DecryptionError();
    if (nfc_passphrase.empty()) throw DecryptionError();  // 空口令拒绝

    // 派生长度：AEAD=32，CBC=64。
    std::size_t out_len = (u.algo == ALGO_AES_256_CBC) ? 64 : 32;
    Bytes derived;
    bool ok = false;
    if (u.kdf == KDF_ARGON2ID) {
        ok = argon2id_derive(nfc_passphrase, u.salt, u.argon_mem_kib, u.argon_time,
                             u.argon_par, out_len, derived);
    } else if (u.kdf == KDF_PBKDF2_HMAC_SHA256) {
        ok = pbkdf2_sha256_derive(nfc_passphrase, u.salt, u.pbkdf2_iters, out_len, derived);
    }
    if (!ok || derived.size() != out_len) throw DecryptionError();

    Bytes result;
    try {
        if (u.chunked) {
            // 分块只支持 AEAD；派生密钥取前 32 字节。
            Bytes key32(derived.begin(), derived.begin() + 32);
            result = decrypt_chunked(u, key32);
            // [P1] Best-effort 清零中间密钥材料。
            sodium_memzero(key32.data(), key32.size());
        } else {
            result = decrypt_single(u, derived);
        }
    } catch (...) {
        // [P1] 即使解密失败也清零派生密钥。
        sodium_memzero(derived.data(), derived.size());
        throw;
    }
    // [P1] Best-effort 清零派生密钥材料，减少内存中敏感数据残留。
    sodium_memzero(derived.data(), derived.size());
    return result;
}

}  // namespace detail

// ── 公开解密函数（折叠所有错误为 DecryptionError）────────────────────

Bytes decrypt_with_key(const Bytes& ucxe, const Bytes& key) {
    try {
        detail::UcxeParsed u = detail::parse_ucxe(ucxe);
        return detail::decrypt_direct_key(u, key);
    } catch (const DecryptionError&) {
        throw;  // 已是不透明错误
    } catch (const UnsupportedError&) {
        throw;  // 能力缺失：原样上抛（非 oracle 风险，明确告知未实现）
    } catch (...) {
        throw DecryptionError();  // 其它一律折叠
    }
}

Bytes decrypt_with_passphrase(const Bytes& ucxe, const std::string& passphrase) {
    try {
        detail::UcxeParsed u = detail::parse_ucxe(ucxe);
        // 口令先做 NFC 归一化，再进 KDF。
        std::string nfc = detail::nfc_normalize(passphrase);
        return detail::decrypt_passphrase(u, nfc);
    } catch (const DecryptionError&) {
        throw;
    } catch (const UnsupportedError&) {
        throw;
    } catch (...) {
        throw DecryptionError();
    }
}

}  // namespace unicodex
