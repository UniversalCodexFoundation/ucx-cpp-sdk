// SPDX-License-Identifier: MIT OR Apache-2.0
//
// conformance_test.cpp —— 一致性测试 T1–T10（SDK-API.md §8）。
//
// 断言全部来自 testdata/expected.json（不硬编码期望值，除非 expected.json 未
// 直接给出，如解密期望明文常量也从 expected.json 取）。
//
// 这是一个零依赖的极简测试 runner：自己统计通过/失败数，最后打印 "x/10" 并以
// 失败数作为退出码。CMake 通过 UNICODEX_TESTDATA_DIR 注入 testdata 目录。
#include <cstdint>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "unicodex/unicodex.hpp"

using json = nlohmann::json;
using unicodex::Bytes;

namespace {

// 测试统计。
int g_pass = 0;
int g_fail = 0;

// 报告单个用例结果。
void report(const std::string& id, bool ok, const std::string& detail = "") {
    if (ok) {
        ++g_pass;
        std::cout << "[PASS] " << id << "\n";
    } else {
        ++g_fail;
        std::cout << "[FAIL] " << id << "  " << detail << "\n";
    }
}

std::string testdata_path(const std::string& name) {
    return std::string(UNICODEX_TESTDATA_DIR) + "/" + name;
}

Bytes read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) throw std::runtime_error("cannot open " + path);
    std::streamsize n = f.tellg();
    f.seekg(0);
    Bytes b(static_cast<std::size_t>(n));
    if (n > 0) f.read(reinterpret_cast<char*>(b.data()), n);
    return b;
}

// Base64 解码（标准字母表）——测试自带，避免依赖 SDK 内部符号。
Bytes b64_decode(const std::string& s) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    Bytes out;
    int buf = 0, bits = 0;
    for (char c : s) {
        if (c == '=' ) break;
        int v = val(c);
        if (v < 0) continue;
        buf = (buf << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<std::uint8_t>((buf >> bits) & 0xFF));
        }
    }
    return out;
}

}  // namespace

int main() {
    json expected;
    try {
        std::ifstream ef(testdata_path("expected.json"));
        if (!ef) {
            std::cerr << "cannot open expected.json\n";
            return 99;
        }
        ef >> expected;
    } catch (const std::exception& e) {
        std::cerr << "expected.json parse error: " << e.what() << "\n";
        return 99;
    }

    const auto& arch = expected["archive"];
    const auto& sig = expected["signature"];
    const auto& dec = expected["decryption"];

    // ── T1：open(sample.ucx).codex ───────────────────────────────────
    try {
        auto a = unicodex::UcxArchive::open(testdata_path("sample.ucx"));
        const auto& c = a.codex();
        bool ok = c.ucx_id == arch["ucx_id"].get<std::string>() &&
                  c.title.main == arch["title"].get<std::string>() &&
                  !c.creators.empty() &&
                  c.creators[0].name == arch["author"].get<std::string>() &&
                  c.creators[0].role == "author" &&
                  c.language == arch["language"].get<std::string>();
        report("T1 codex", ok,
               ok ? "" : "ucxId=" + c.ucx_id + " title=" + c.title.main);
    } catch (const std::exception& e) {
        report("T1 codex", false, e.what());
    }

    // ── T2：chapters() ───────────────────────────────────────────────
    try {
        auto a = unicodex::UcxArchive::open(testdata_path("sample.ucx"));
        auto chs = a.chapters();
        const auto& exp = arch["chapters"];
        bool ok = chs.size() == exp.size();
        if (ok) {
            for (std::size_t i = 0; i < chs.size(); ++i) {
                if (chs[i].title != exp[i]["title"].get<std::string>() ||
                    chs[i].file != exp[i]["file"].get<std::string>() ||
                    chs[i].path != "content/" + exp[i]["file"].get<std::string>()) {
                    ok = false;
                    break;
                }
            }
        }
        report("T2 chapters", ok);
    } catch (const std::exception& e) {
        report("T2 chapters", false, e.what());
    }

    // ── T3：readChapterText ──────────────────────────────────────────
    try {
        auto a = unicodex::UcxArchive::open(testdata_path("sample.ucx"));
        std::string text = a.read_chapter_text("chapter-001.md");
        std::string want =
            arch["chapter_content"]["content/chapter-001.md"].get<std::string>();
        report("T3 readChapterText", text == want,
               text == want ? "" : "got: " + text);
    } catch (const std::exception& e) {
        report("T3 readChapterText", false, e.what());
    }

    // ── T4：verifyIntegrity(sample.ucx) ──────────────────────────────
    try {
        auto a = unicodex::UcxArchive::open(testdata_path("sample.ucx"));
        auto r = a.verify_integrity();
        bool ok = r.valid && r.entries.size() == arch["manifest_entries"].size();
        // 同时核对每条 digest 与 expected 的 base64 值。
        if (ok) {
            for (const auto& me : arch["manifest_entries"]) {
                std::string name = me["name"].get<std::string>();
                std::string b64 = me["blake3_base64"].get<std::string>();
                bool found = false;
                for (const auto& ie : r.entries) {
                    if (ie.name == name) {
                        found = true;
                        if (!ie.valid || ie.actual != b64) ok = false;
                    }
                }
                if (!found) ok = false;
            }
        }
        report("T4 verifyIntegrity", ok);
    } catch (const std::exception& e) {
        report("T4 verifyIntegrity", false, e.what());
    }

    // ── T5：verifySignatures(sample-signed.ucx) ──────────────────────
    try {
        auto a = unicodex::UcxArchive::open(testdata_path("sample-signed.ucx"));
        auto r = a.verify_signatures();
        bool ok = r.status == unicodex::SignatureStatus::Verified &&
                  r.layer1_valid && r.layer2_valid && !r.signers.empty();
        if (ok) {
            const auto& s = r.signers[0];
            // 注意：expected.json 中的指纹字段名为 fingerprint_sha256，但实际是
            // BLAKE3 指纹。此处使用该字段值（内容正确，仅命名有历史遗留问题）。
            ok = s.signer_id == sig["signer_id"].get<std::string>() &&
                 s.subject_cn.has_value() &&
                 *s.subject_cn == sig["subject_cn"].get<std::string>() &&
                 s.fingerprint.has_value() &&
                 *s.fingerprint == sig["fingerprint_sha256"].get<std::string>();
        }
        // [P1] 添加 certType 断言：expected.json 声明签名者为 self-signed。
        if (ok && !r.signers.empty()) {
            const auto& s = r.signers[0];
            if (!s.cert_type.has_value() ||
                *s.cert_type != sig["cert_type"].get<std::string>()) {
                ok = false;
            }
        }
        report("T5 verifySignatures(signed)", ok,
               ok ? "" : "status=" + std::to_string(static_cast<int>(r.status)));
    } catch (const std::exception& e) {
        report("T5 verifySignatures(signed)", false, e.what());
    }

    // ── T6：verifySignatures(sample.ucx) == UNSIGNED ─────────────────
    try {
        auto a = unicodex::UcxArchive::open(testdata_path("sample.ucx"));
        auto r = a.verify_signatures();
        report("T6 verifySignatures(unsigned)",
               r.status == unicodex::SignatureStatus::Unsigned);
    } catch (const std::exception& e) {
        report("T6 verifySignatures(unsigned)", false, e.what());
    }

    // 解密期望明文。
    std::string plaintext = dec["plaintext"].get<std::string>();
    Bytes key = b64_decode(dec["direct_key_base64"].get<std::string>());

    // ── T7：decryptWithKey(plain-aesgcm) ─────────────────────────────
    try {
        Bytes ucxe = read_file(testdata_path("plain-aesgcm.ucxe"));
        Bytes pt = unicodex::decrypt_with_key(ucxe, key);
        std::string s(pt.begin(), pt.end());
        report("T7 decryptWithKey(aesgcm)", s == plaintext,
               s == plaintext ? "" : "got: " + s);
    } catch (const std::exception& e) {
        report("T7 decryptWithKey(aesgcm)", false, e.what());
    }

    // ── T8：decryptWithKey(plain-chacha) ─────────────────────────────
    try {
        Bytes ucxe = read_file(testdata_path("plain-chacha.ucxe"));
        Bytes pt = unicodex::decrypt_with_key(ucxe, key);
        std::string s(pt.begin(), pt.end());
        report("T8 decryptWithKey(chacha)", s == plaintext,
               s == plaintext ? "" : "got: " + s);
    } catch (const std::exception& e) {
        report("T8 decryptWithKey(chacha)", false, e.what());
    }

    // ── T9：decryptWithPassphrase(plain-pass) ────────────────────────
    try {
        Bytes ucxe = read_file(testdata_path("plain-pass.ucxe"));
        std::string pass = dec["cases"][2]["passphrase"].get<std::string>();
        Bytes pt = unicodex::decrypt_with_passphrase(ucxe, pass);
        std::string s(pt.begin(), pt.end());
        report("T9 decryptWithPassphrase", s == plaintext,
               s == plaintext ? "" : "got: " + s);
    } catch (const std::exception& e) {
        report("T9 decryptWithPassphrase", false, e.what());
    }

    // ── T10：tampered ucxe → DecryptionError ─────────────────────────
    try {
        Bytes ucxe = read_file(testdata_path("plain-aesgcm.ucxe"));
        // 翻转最后一个密文字节（tag 前）。这里翻转倒数第 17 字节（密文末尾）。
        if (ucxe.size() >= 17) ucxe[ucxe.size() - 17] ^= 0x01;
        bool threw = false;
        try {
            unicodex::decrypt_with_key(ucxe, key);
        } catch (const unicodex::DecryptionError&) {
            threw = true;
        }
        report("T10 tampered->DecryptionError", threw);
    } catch (const std::exception& e) {
        report("T10 tampered->DecryptionError", false, e.what());
    }

    int total = g_pass + g_fail;
    std::cout << "\nResult: " << g_pass << "/" << total << " passed.\n";
    return g_fail;  // 退出码 = 失败数（0 = 全过）
}
