// SPDX-License-Identifier: MIT OR Apache-2.0
//
// der_x509.cpp —— 极简 DER / X.509 字段提取实现（见 der_x509.hpp）。
//
// 解析的是标准 X.509 Certificate（RFC 5280）结构（仅取必要字段）：
//   Certificate ::= SEQUENCE {
//     tbsCertificate  SEQUENCE {
//       [0] version, serialNumber INTEGER, signature AlgId,
//       issuer  Name, validity SEQUENCE { notBefore Time, notAfter Time },
//       subject Name, subjectPublicKeyInfo SEQUENCE { AlgId, BIT STRING },
//       ... }
//     signatureAlgorithm, signatureValue }
//
// 对 Ed25519：subjectPublicKeyInfo.algorithm.algorithm == 1.3.101.112，
// subjectPublicKey BIT STRING 的内容（去掉首字节 unused-bits）即 32 字节公钥。
#include "der_x509.hpp"

#include <cstdint>
#include <cstring>
#include <vector>

namespace unicodex {
namespace detail {

namespace {

// DER 游走器：维护当前指针与上界。
struct Cursor {
    const std::uint8_t* p;
    const std::uint8_t* end;
};

// 读一个 TLV 头：返回 tag、内容指针/长度，并把 c.p 移到内容之后（caller 决定是否进入）。
// 这里把 c.p 停在"内容起点"，并通过 out_len 给出内容长度；调用方据此跳过或进入。
bool read_tlv(Cursor& c, std::uint8_t& tag, const std::uint8_t*& content,
              std::size_t& len) {
    if (c.p >= c.end) return false;
    tag = *c.p++;
    if (c.p >= c.end) return false;
    std::uint8_t lb = *c.p++;
    if ((lb & 0x80) == 0) {
        len = lb;  // 短形式
    } else {
        int nbytes = lb & 0x7F;
        if (nbytes == 0 || nbytes > 4) return false;  // 不支持不定长/超大
        if (c.p + nbytes > c.end) return false;
        std::size_t v = 0;
        for (int i = 0; i < nbytes; ++i) v = (v << 8) | *c.p++;
        len = v;
    }
    content = c.p;
    if (content + len > c.end) return false;
    return true;
}

// 进入一个 SEQUENCE/SET 容器：要求 tag 匹配，返回容器内部 Cursor。
bool enter(Cursor& c, std::uint8_t expect_tag, Cursor& inner) {
    std::uint8_t tag;
    const std::uint8_t* content;
    std::size_t len;
    Cursor save = c;
    if (!read_tlv(c, tag, content, len)) return false;
    if (tag != expect_tag) {
        c = save;
        return false;
    }
    inner.p = content;
    inner.end = content + len;
    c.p = content + len;  // 父游标跳过整个容器
    return true;
}

// 跳过下一个 TLV（任意 tag）。
bool skip(Cursor& c) {
    std::uint8_t tag;
    const std::uint8_t* content;
    std::size_t len;
    if (!read_tlv(c, tag, content, len)) return false;
    c.p = content + len;
    return true;
}

// 读下一个 TLV 的 tag（不前进）。
bool peek_tag(const Cursor& c, std::uint8_t& tag) {
    if (c.p >= c.end) return false;
    tag = *c.p;
    return true;
}

// Ed25519 算法 OID 1.3.101.112 的 DER 内容字节（OID value，不含 tag/len）。
// 1.3.101.112 -> 0x2B 0x65 0x70。
const std::uint8_t kEd25519Oid[] = {0x2B, 0x65, 0x70};

// 从一个 Name（RDNSequence）里取 CN（OID 2.5.4.3 = 0x55 0x04 0x03）。
std::string extract_cn(const std::uint8_t* data, std::size_t len) {
    const std::uint8_t kCnOid[] = {0x55, 0x04, 0x03};
    Cursor c{data, data + len};
    // Name ::= SEQUENCE OF RelativeDistinguishedName(SET OF AttributeTypeAndValue)
    while (c.p < c.end) {
        Cursor rdn;
        if (!enter(c, 0x31 /*SET*/, rdn)) {  // RDN is a SET
            // 若不是 SET，尝试跳过。
            if (!skip(c)) break;
            continue;
        }
        while (rdn.p < rdn.end) {
            Cursor atv;
            if (!enter(rdn, 0x30 /*SEQUENCE*/, atv)) {
                if (!skip(rdn)) break;
                continue;
            }
            // atv: OID, value。
            std::uint8_t tag;
            const std::uint8_t* oid_content;
            std::size_t oid_len;
            if (!read_tlv(atv, tag, oid_content, oid_len) || tag != 0x06) continue;
            bool is_cn = (oid_len == sizeof(kCnOid)) &&
                         (std::memcmp(oid_content, kCnOid, oid_len) == 0);
            atv.p = oid_content + oid_len;  // 移到 value
            std::uint8_t vtag;
            const std::uint8_t* vcontent;
            std::size_t vlen;
            if (!read_tlv(atv, vtag, vcontent, vlen)) continue;
            if (is_cn) {
                // 值是各种字符串类型（UTF8String/PrintableString...），按字节取。
                return std::string(reinterpret_cast<const char*>(vcontent), vlen);
            }
        }
    }
    return {};
}

// 把 ASN.1 UTCTime/GeneralizedTime 转成 time_t（UTC）。失败返回 (time_t)-1。
std::time_t parse_asn1_time(std::uint8_t tag, const std::uint8_t* p, std::size_t len) {
    // UTCTime(0x17): YYMMDDHHMMSSZ；GeneralizedTime(0x18): YYYYMMDDHHMMSSZ。
    std::string s(reinterpret_cast<const char*>(p), len);
    int year, mon, day, hour, min, sec;
    std::size_t idx = 0;
    auto two = [&](int& v) {
        if (idx + 2 > s.size()) return false;
        v = (s[idx] - '0') * 10 + (s[idx + 1] - '0');
        idx += 2;
        return true;
    };
    if (tag == 0x17) {  // UTCTime
        int yy;
        if (!two(yy)) return -1;
        year = (yy < 50) ? 2000 + yy : 1900 + yy;  // RFC 5280 规则
    } else if (tag == 0x18) {  // GeneralizedTime
        int hi, lo;
        if (!two(hi) || !two(lo)) return -1;
        year = hi * 100 + lo;
    } else {
        return -1;
    }
    if (!two(mon) || !two(day) || !two(hour) || !two(min) || !two(sec)) return -1;

    // 用 timegm 等价计算（避免本地时区）。自实现，避免平台差异。
    // days from civil（Howard Hinnant 算法）。
    auto days_from_civil = [](long y, unsigned m, unsigned d) -> long long {
        y -= m <= 2;
        long long era = (y >= 0 ? y : y - 399) / 400;
        unsigned yoe = static_cast<unsigned>(y - era * 400);
        unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
        unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        return era * 146097LL + static_cast<long long>(doe) - 719468;
    };
    long long days = days_from_civil(year, static_cast<unsigned>(mon),
                                     static_cast<unsigned>(day));
    long long secs = days * 86400LL + hour * 3600LL + min * 60LL + sec;
    return static_cast<std::time_t>(secs);
}

}  // namespace

CertInfo der_parse_cert(const Bytes& der) {
    CertInfo info;
    Cursor top{der.data(), der.data() + der.size()};

    // Certificate ::= SEQUENCE
    Cursor cert;
    if (!enter(top, 0x30, cert)) return info;

    // tbsCertificate ::= SEQUENCE
    Cursor tbs;
    if (!enter(cert, 0x30, tbs)) return info;

    // 可选 [0] version（context tag 0xA0）。若存在则跳过。
    {
        std::uint8_t tag;
        if (peek_tag(tbs, tag) && tag == 0xA0) {
            if (!skip(tbs)) return info;
        }
    }
    // serialNumber INTEGER
    if (!skip(tbs)) return info;
    // signature AlgorithmIdentifier
    if (!skip(tbs)) return info;
    // issuer Name (SEQUENCE)
    {
        std::uint8_t tag;
        const std::uint8_t* content;
        std::size_t len;
        Cursor save = tbs;
        if (!read_tlv(tbs, tag, content, len) || tag != 0x30) return info;
        info.issuer_cn = extract_cn(content, len);
        tbs.p = content + len;
    }
    // validity SEQUENCE { notBefore, notAfter }
    {
        Cursor val;
        if (!enter(tbs, 0x30, val)) return info;
        std::uint8_t tag1;
        const std::uint8_t* c1;
        std::size_t l1;
        if (!read_tlv(val, tag1, c1, l1)) return info;
        std::time_t nb = parse_asn1_time(tag1, c1, l1);
        val.p = c1 + l1;
        std::uint8_t tag2;
        const std::uint8_t* c2;
        std::size_t l2;
        if (!read_tlv(val, tag2, c2, l2)) return info;
        std::time_t na = parse_asn1_time(tag2, c2, l2);
        std::time_t now = std::time(nullptr);
        info.time_valid = (nb != static_cast<std::time_t>(-1)) &&
                          (na != static_cast<std::time_t>(-1)) && (nb <= now) &&
                          (now <= na);
    }
    // subject Name (SEQUENCE)
    {
        std::uint8_t tag;
        const std::uint8_t* content;
        std::size_t len;
        if (!read_tlv(tbs, tag, content, len) || tag != 0x30) return info;
        info.subject_cn = extract_cn(content, len);
        tbs.p = content + len;
    }
    info.self_signed = (!info.subject_cn.empty() && info.subject_cn == info.issuer_cn);

    // subjectPublicKeyInfo SEQUENCE { algorithm AlgId, subjectPublicKey BIT STRING }
    {
        Cursor spki;
        if (!enter(tbs, 0x30, spki)) return info;
        // algorithm ::= SEQUENCE { algorithm OID, parameters? }
        Cursor alg;
        if (!enter(spki, 0x30, alg)) return info;
        std::uint8_t tag;
        const std::uint8_t* oid;
        std::size_t oid_len;
        if (!read_tlv(alg, tag, oid, oid_len) || tag != 0x06) return info;
        bool is_ed25519 = (oid_len == sizeof(kEd25519Oid)) &&
                          (std::memcmp(oid, kEd25519Oid, oid_len) == 0);
        if (!is_ed25519) return info;  // 仅支持 Ed25519
        // subjectPublicKey BIT STRING
        std::uint8_t btag;
        const std::uint8_t* bcontent;
        std::size_t blen;
        if (!read_tlv(spki, btag, bcontent, blen) || btag != 0x03) return info;
        // BIT STRING 首字节是 unused-bits 计数（应为 0），其后是 32 字节公钥。
        if (blen != 33 || bcontent[0] != 0x00) return info;
        info.ed25519_pubkey.assign(bcontent + 1, bcontent + 33);
    }

    info.ok = (info.ed25519_pubkey.size() == 32);
    return info;
}

}  // namespace detail
}  // namespace unicodex
