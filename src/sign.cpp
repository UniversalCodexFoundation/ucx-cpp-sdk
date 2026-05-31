// SPDX-License-Identifier: MIT OR Apache-2.0
//
// sign.cpp —— 双层 Ed25519 签名验证（UCX-FORMAT §6）。
//
// Layer 1（JAR 风格 SF/EC，每签名者）：
//   - 读 {SIGNER}.SF（文本）与 {SIGNER}.EC（自定义二进制 blob）；
//   - .EC = algoId u32LE | sigLen u32LE | sig64 | certLen u32LE | certDER；
//   - Ed25519 对 .SF 原始字节验签，公钥取自内嵌证书的 SPKI（OID 1.3.101.112）；
//   - 校验 SF 内 BLAKE3-Digest-Manifest == Base64(BLAKE3(整个 MANIFEST.MF))；
//   - 校验证书有效期窗口；
//   - 若存在 {SIGNER}.cert.pem，其 DER 必须与 .EC 内嵌证书逐字节相等。
//
// Layer 2（APK-v2 风格签名块）：
//   - 块位于最后 local file 数据与 Central Directory 之间，magic "UCX Sig Block 1\0"；
//   - 验证 Ed25519(signed_data) 与分块 BLAKE3 摘要（chunk 前缀 0xA5 / top 0x5A）；
//   - 重构"去掉签名块"的原始 ZIP 并 patch EOCD 的 CD-offset。
//
// 状态判定严格按 UCX-FORMAT §6 状态表。任一在场层校验失败 → Invalid。
#include "sign_internal.hpp"

#include <algorithm>
#include <string>

#include <sodium.h>

#include "crypto_backend.hpp"

namespace unicodex {
namespace detail {

namespace {

// 解析 DER 证书（后端实现：OpenSSL X.509 或自包含 DER 解析）。
CertInfo parse_cert_der(const Bytes& der) { return be_parse_cert_der(der); }

// 从 PEM 提取首个 CERTIFICATE 块的 DER（后端实现）。
Bytes pem_cert_to_der(const Bytes& pem_bytes) { return be_pem_cert_to_der(pem_bytes); }

// Ed25519 验签（libsodium）：返回 true 表示签名有效。
bool ed25519_verify(const Bytes& pubkey32, const Bytes& msg, const Bytes& sig64) {
    if (pubkey32.size() != 32 || sig64.size() != 64) return false;
    return crypto_sign_ed25519_verify_detached(sig64.data(), msg.data(), msg.size(),
                                               pubkey32.data()) == 0;
}

// 解析 .SF 文本，取某个 header 的值（首次出现）。返回是否找到。
bool sf_get(const std::string& sf, const std::string& key, std::string& out) {
    // 行扫描；分隔符 ": "。
    std::size_t i = 0;
    while (i < sf.size()) {
        std::size_t eol = sf.find('\n', i);
        std::string line =
            (eol == std::string::npos) ? sf.substr(i) : sf.substr(i, eol - i);
        // 去尾 \r
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::size_t sep = line.find(": ");
        if (sep != std::string::npos && line.substr(0, sep) == key) {
            out = line.substr(sep + 2);
            return true;
        }
        if (eol == std::string::npos) break;
        i = eol + 1;
    }
    return false;
}

// 解析 .EC 二进制 blob。成功填充 sig64/cert_der 并返回 true。
bool parse_ec_blob(const Bytes& ec, Bytes& sig64, Bytes& cert_der) {
    std::size_t pos = 0;
    std::uint32_t algo_id = 0, sig_len = 0, cert_len = 0;
    if (!read_u32_le(ec, pos, algo_id)) return false;
    if (algo_id != SIG_ALGO_ED25519_BLAKE3) return false;
    if (!read_u32_le(ec, pos, sig_len)) return false;
    if (sig_len != ED25519_SIG_LEN) return false;
    if (!read_bytes(ec, pos, sig_len, sig64)) return false;
    if (!read_u32_le(ec, pos, cert_len)) return false;
    if (!read_bytes(ec, pos, cert_len, cert_der)) return false;
    return true;
}

// ── Layer 1 验证 ─────────────────────────────────────────────────────

// 返回该签名者是否 Layer1 有效，并填充 Signer 元信息。
bool verify_layer1_signer(const ZipReader& zip, const std::string& signer_id,
                          const Bytes& manifest_bytes, Signer& signer_out,
                          Bytes& cert_der_out) {
    std::string sf_path = "META-INF/signatures/" + signer_id + ".SF";
    std::string ec_path = "META-INF/signatures/" + signer_id + ".EC";
    std::string pem_path = "META-INF/certs/" + signer_id + ".cert.pem";

    if (!zip.contains(sf_path) || !zip.contains(ec_path)) return false;

    Bytes sf_bytes = zip.read(sf_path);
    Bytes ec_bytes = zip.read(ec_path);
    std::string sf(sf_bytes.begin(), sf_bytes.end());

    // 1) SF 中的 manifest 摘要 == Base64(BLAKE3(整个 MANIFEST.MF))。
    std::string sf_manifest_digest;
    if (!sf_get(sf, "BLAKE3-Digest-Manifest", sf_manifest_digest)) return false;
    std::string computed = base64_encode(blake3(manifest_bytes));
    // [CT-DIGEST] 常数时间比较 manifest digest，防止时序侧信道泄露摘要内容。
    bool digest_matches = (computed.size() == sf_manifest_digest.size() &&
        sodium_memcmp(computed.data(), sf_manifest_digest.data(), computed.size()) == 0);

    // 2) 解析 .EC，取 sig + 内嵌 cert。
    Bytes sig64, cert_der;
    if (!parse_ec_blob(ec_bytes, sig64, cert_der)) return false;
    cert_der_out = cert_der;

    // 3) 解析 cert，取 Ed25519 公钥 + CN + 有效期。
    CertInfo ci = parse_cert_der(cert_der);
    if (!ci.ok) return false;
    signer_out.subject_cn = ci.subject_cn;
    signer_out.cert_type = ci.self_signed ? "self-signed" : "ca-issued";
    signer_out.fingerprint = hex_encode(blake3(cert_der));

    // 4) Ed25519 验签：消息是 .SF 的原始字节。
    bool sig_valid = ed25519_verify(ci.ed25519_pubkey, sf_bytes, sig64);

    // 5) 有效期。
    bool cert_time_valid = ci.time_valid;

    // 6) cert PEM 交叉校验（存在则必须 DER 相等）。
    bool cert_pem_match = true;
    if (zip.contains(pem_path)) {
        Bytes pem_bytes = zip.read(pem_path);
        Bytes pem_der = pem_cert_to_der(pem_bytes);
        // [CT-DIGEST] 常数时间比较证书 DER 字节，防止时序侧信道。
        cert_pem_match = (!pem_der.empty() && pem_der.size() == cert_der.size() &&
            sodium_memcmp(pem_der.data(), cert_der.data(), pem_der.size()) == 0);
    }

    return digest_matches && sig_valid && cert_time_valid && cert_pem_match;
}

// ── Layer 2 验证 ─────────────────────────────────────────────────────

// L2 分块摘要：protected = section1(entries) ‖ section3(CD) ‖ section4(EOCD)
// 的重构 ZIP。chunk_digest[i]=BLAKE3(0xA5 ‖ u32le(len) ‖ chunk)，
// top=BLAKE3(0x5A ‖ u32le(count) ‖ digest...)。
Bytes l2_top_digest(const Bytes& protected_data) {
    // 切 1 MiB 块；空输入 → 一个空块。
    std::vector<Bytes> chunk_digests;
    std::size_t total = protected_data.size();
    std::size_t off = 0;
    if (total == 0) {
        // 单个空块。
        Bytes pre;
        pre.push_back(L2_CHUNK_PREFIX);
        put_u32_le(pre, 0);
        chunk_digests.push_back(blake3(pre));
    } else {
        while (off < total) {
            std::size_t len = std::min<std::size_t>(CHUNK_SIZE, total - off);
            Bytes buf;
            buf.reserve(1 + 4 + len);
            buf.push_back(L2_CHUNK_PREFIX);
            put_u32_le(buf, static_cast<std::uint32_t>(len));
            buf.insert(buf.end(), protected_data.begin() + off,
                       protected_data.begin() + off + len);
            chunk_digests.push_back(blake3(buf));
            off += len;
        }
    }
    // top。
    Bytes top;
    top.push_back(L2_TOP_PREFIX);
    put_u32_le(top, static_cast<std::uint32_t>(chunk_digests.size()));
    for (const Bytes& d : chunk_digests) {
        top.insert(top.end(), d.begin(), d.end());
    }
    return blake3(top);
}

// 在原始字节里反向找 EOCD（"PK\5\6"）；返回偏移，找不到返回 npos。
std::size_t find_eocd(const Bytes& d) {
    if (d.size() < 22) return std::string::npos;
    std::size_t scan_min = d.size() >= (22 + 65535) ? d.size() - (22 + 65535) : 0;
    for (std::size_t i = d.size() - 22 + 1; i-- > scan_min;) {
        if (d[i] == 0x50 && d[i + 1] == 0x4B && d[i + 2] == 0x05 && d[i + 3] == 0x06) {
            return i;
        }
    }
    return std::string::npos;
}

// [P1] 验证 Layer2（支持多签名者）。present=是否检测到块；
// 解析 signers_data 中所有签名者 blob，全部有效才返回 true。
// 同时填充 signers_out 向量中的 L2 元信息。
bool verify_layer2(const ZipReader& zip, bool& present,
                   std::vector<Signer>& signers_out) {
    present = false;
    const Bytes& d = zip.raw();

    std::size_t eocd = find_eocd(d);
    if (eocd == std::string::npos) return false;

    // CD offset 在 EOCD+16（u32 LE）。
    std::size_t p = eocd + 16;
    std::uint32_t cd_offset = 0;
    if (!read_u32_le(d, p, cd_offset)) return false;
    if (cd_offset > d.size() || cd_offset < 16) return false;

    // 块 magic 应紧贴 CD 之前 16 字节。
    std::size_t magic_start = cd_offset - 16;
    for (std::size_t i = 0; i < 16; ++i) {
        if (d[magic_start + i] != L2_BLOCK_MAGIC[i]) return false;  // 无 Layer2
    }
    present = true;

    // 尾部 size_of_block 在 magic_start-8（u64 LE）。
    if (magic_start < 8) return false;
    std::size_t sp = magic_start - 8;
    std::uint64_t size_of_block = 0;
    if (!read_u64_le(d, sp, size_of_block)) return false;
    // block_start = cd_offset - 8 - size_of_block。
    if (cd_offset < 8 + size_of_block) return false;
    std::size_t block_start = cd_offset - 8 - static_cast<std::size_t>(size_of_block);

    // 起始 size_of_block 应与尾部相等。
    std::size_t lp = block_start;
    std::uint64_t leading = 0;
    if (!read_u64_le(d, lp, leading)) return false;
    if (leading != size_of_block) return false;

    // 解析 pair：pair_size u64 | pair_id u32 | signers_data。
    std::uint64_t pair_size = 0;
    if (!read_u64_le(d, lp, pair_size)) return false;
    std::uint32_t pair_id = 0;
    if (!read_u32_le(d, lp, pair_id)) return false;
    if (pair_id != L2_PAIR_ID) return false;
    if (pair_size < 4) return false;
    // [PAIRSIZE-GUARD] 防止 pair_size(uint64) 转 size_t 时在 32-bit 平台溢出截断。
    if (pair_size - 4 > static_cast<std::uint64_t>(SIZE_MAX)) return false;
    std::size_t signers_len = static_cast<std::size_t>(pair_size - 4);
    Bytes signers_data;
    if (!read_bytes(d, lp, signers_len, signers_data)) return false;

    // 3) 重构"去掉签名块"的原始 ZIP，用于 top digest 比对。
    //    entries = file[0 .. block_start]
    //    cd_and_eocd = file[cd_offset .. end]
    //    original = entries || cd_and_eocd，并 patch 新 EOCD 的 CD-offset。
    std::size_t block_size = cd_offset - block_start;
    Bytes original;
    original.reserve(block_start + (d.size() - cd_offset));
    original.insert(original.end(), d.begin(), d.begin() + block_start);
    original.insert(original.end(), d.begin() + cd_offset, d.end());

    // 在 original 中定位 EOCD 并 patch CD-offset 字段（EOCD+16，u32 LE）。
    std::size_t new_eocd = find_eocd(original);
    if (new_eocd == std::string::npos) return false;
    std::uint32_t new_cd_offset = static_cast<std::uint32_t>(cd_offset - block_size);
    std::size_t patch = new_eocd + 16;
    if (patch + 4 > original.size()) return false;
    original[patch + 0] = static_cast<std::uint8_t>(new_cd_offset & 0xFF);
    original[patch + 1] = static_cast<std::uint8_t>((new_cd_offset >> 8) & 0xFF);
    original[patch + 2] = static_cast<std::uint8_t>((new_cd_offset >> 16) & 0xFF);
    original[patch + 3] = static_cast<std::uint8_t>((new_cd_offset >> 24) & 0xFF);

    Bytes recomputed_top = l2_top_digest(original);
    if (recomputed_top.size() != 32) return false;

    // 遍历 signers_data 中的所有签名者 blob（支持多签名者）。
    std::size_t q = 0;
    bool any_signer = false;
    bool all_valid = true;
    while (q < signers_data.size()) {
        // 解析单个 signer blob：
        //   signed_data_length u32 | signed_data | sig_algo u32 | sig_len u32 | sig64
        //   | pubkey_len u32 | pubkey32
        // signed_data = digest_algo u32 | digest32 | cert_len u32 | cert_der
        std::uint32_t signed_data_len = 0;
        if (!read_u32_le(signers_data, q, signed_data_len)) return false;
        Bytes signed_data;
        if (!read_bytes(signers_data, q, signed_data_len, signed_data)) return false;
        std::uint32_t sig_algo = 0, sig_len = 0, pubkey_len = 0;
        Bytes sig64, pubkey32;
        if (!read_u32_le(signers_data, q, sig_algo)) return false;
        if (!read_u32_le(signers_data, q, sig_len)) return false;
        if (sig_len != ED25519_SIG_LEN) return false;
        if (!read_bytes(signers_data, q, sig_len, sig64)) return false;
        if (!read_u32_le(signers_data, q, pubkey_len)) return false;
        if (pubkey_len != ED25519_PUBKEY_LEN) return false;
        if (!read_bytes(signers_data, q, pubkey_len, pubkey32)) return false;

        // 解析 signed_data 内部：digest + cert。
        std::size_t r = 0;
        std::uint32_t digest_algo = 0, cert_len = 0;
        if (!read_u32_le(signed_data, r, digest_algo)) return false;
        Bytes stored_digest;
        if (!read_bytes(signed_data, r, 32, stored_digest)) return false;
        if (!read_u32_le(signed_data, r, cert_len)) return false;
        Bytes cert_der;
        if (!read_bytes(signed_data, r, cert_len, cert_der)) return false;

        any_signer = true;

        // 1) Ed25519(signed_data) 验签。
        bool sig_valid = ed25519_verify(pubkey32, signed_data, sig64);

        // 2) 证书有效期。
        CertInfo ci = parse_cert_der(cert_der);
        bool cert_ok = ci.ok && ci.time_valid;

        // 3) top digest 比对。
        // [CT-DIGEST] 常数时间比较 L2 top digest，防止时序侧信道。
        bool digest_matches = (stored_digest.size() == 32 &&
            sodium_memcmp(recomputed_top.data(), stored_digest.data(), 32) == 0);

        bool signer_ok = sig_valid && cert_ok && digest_matches;
        if (!signer_ok) all_valid = false;

        // 关联签名者元信息。按证书指纹匹配已有 L1 签名者，否则新建。
        std::string fp = hex_encode(blake3(cert_der));
        Signer* target = nullptr;
        for (auto& s : signers_out) {
            if (s.fingerprint.has_value() && *s.fingerprint == fp) {
                target = &s;
                break;
            }
        }
        if (target) {
            // 已有匹配的 L1 签名者，更新 L2 信息。
            target->layer2_valid = signer_ok;
        } else {
            // 新签名者（L2 独有）。
            Signer ns;
            ns.signer_id = ci.subject_cn.empty() ? "UNKNOWN" : ci.subject_cn;
            ns.subject_cn = ci.subject_cn;
            ns.cert_type = ci.self_signed ? "self-signed" : "ca-issued";
            ns.fingerprint = fp;
            ns.layer2_valid = signer_ok;
            signers_out.push_back(std::move(ns));
        }
    }

    return any_signer && all_valid;
}

}  // namespace

SignatureResult verify_signatures(const ZipReader& zip) {
    SignatureResult result;

    // 读 MANIFEST.MF 原始字节（L1 需要）。
    Bytes manifest_bytes;
    if (zip.contains("META-INF/MANIFEST.MF")) {
        manifest_bytes = zip.read("META-INF/MANIFEST.MF");
    }

    // ── Layer 1：枚举所有 *.SF 签名者 ──
    std::vector<std::string> signer_ids;
    for (const std::string& name : zip.names()) {
        const std::string prefix = "META-INF/signatures/";
        const std::string suffix = ".SF";
        if (name.size() > prefix.size() + suffix.size() &&
            name.compare(0, prefix.size(), prefix) == 0 &&
            name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0) {
            std::string stem =
                name.substr(prefix.size(), name.size() - prefix.size() - suffix.size());
            // 排除嵌套路径（不应含 '/'）。
            if (stem.find('/') == std::string::npos) signer_ids.push_back(stem);
        }
    }

    bool l1_present = !signer_ids.empty();
    bool l1_all_valid = l1_present;  // 空时下面不进入 valid 判定
    std::vector<Signer> signers;

    for (const std::string& sid : signer_ids) {
        Signer s;
        s.signer_id = sid;
        s.subject_cn = std::string{};  // 初始化为空，便于 L2 回填
        Bytes cert_der;
        bool ok = false;
        try {
            ok = verify_layer1_signer(zip, sid, manifest_bytes, s, cert_der);
        } catch (...) {
            ok = false;
        }
        s.layer1_valid = ok;
        if (!ok) l1_all_valid = false;
        signers.push_back(std::move(s));
    }

    // ── Layer 2（支持多签名者）──
    bool l2_present = false;
    bool l2_valid = false;
    try {
        // [P1] 传入 signers 向量，verify_layer2 会按证书指纹匹配已有 L1 签名者，
        // 或新增 L2 独有的签名者。
        l2_valid = verify_layer2(zip, l2_present, signers);
    } catch (...) {
        l2_valid = false;
    }

    result.layer1_present = l1_present;
    result.layer1_valid = l1_present && l1_all_valid;
    result.layer2_present = l2_present;
    result.layer2_valid = l2_present && l2_valid;
    result.signers = std::move(signers);

    // ── 状态判定（UCX-FORMAT §6 状态表）──
    if (!result.layer1_present && !result.layer2_present) {
        result.status = SignatureStatus::Unsigned;
    } else if (result.layer1_present && result.layer2_present) {
        // 两层都在：任一失败即 Invalid。
        result.status = (result.layer1_valid && result.layer2_valid)
                            ? SignatureStatus::Verified
                            : SignatureStatus::Invalid;
    } else if (result.layer1_present && !result.layer2_present) {
        result.status = result.layer1_valid ? SignatureStatus::ValidWithWarnings
                                             : SignatureStatus::Invalid;
    } else {  // 仅 L2 在
        result.status = result.layer2_valid ? SignatureStatus::ValidWithWarnings
                                             : SignatureStatus::Invalid;
    }

    return result;
}

}  // namespace detail
}  // namespace unicodex
