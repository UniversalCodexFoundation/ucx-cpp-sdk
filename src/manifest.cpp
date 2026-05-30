// SPDX-License-Identifier: MIT OR Apache-2.0
//
// manifest.cpp —— META-INF/MANIFEST.MF 文本格式解析（UCX-FORMAT §3）。
//
// 语法（RFC-822 风格）：
//   - 节(section)之间以空行（"\n\n"）分隔；
//   - 每行 "Key: Value"（注意：分隔符是冒号后跟一个空格 ": "）；
//   - 第一节是主节(main)，含 Manifest-Version / UCX-Version / Hash-Algorithm 等；
//   - 其后每节描述一个文件：Name / Size / {ALGO}-Digest，加密条目附 Encrypted /
//     Original-Size。
//
// 该解析器只读不写。digest 值保持原样（Base64 字符串）。
#include <sstream>
#include <string>
#include <vector>

#include "manifest_internal.hpp"

namespace unicodex {
namespace detail {

namespace {
// 把整段文本按行切分（保留逻辑空行），统一 "\r\n"/"\r" 为 "\n"。
std::vector<std::string> split_lines(const std::string& text) {
    std::vector<std::string> lines;
    std::string cur;
    for (std::size_t i = 0; i < text.size(); ++i) {
        char c = text[i];
        if (c == '\r') {
            // 把 \r 或 \r\n 视为一个换行。
            lines.push_back(cur);
            cur.clear();
            if (i + 1 < text.size() && text[i + 1] == '\n') ++i;
        } else if (c == '\n') {
            lines.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    // 末尾若有残留（无终止换行），也作为一行。
    if (!cur.empty()) lines.push_back(cur);
    return lines;
}

// 解析一行 "Key: Value"。分隔符是第一个 ": "（冒号 + 空格）。成功返回 true。
bool parse_kv(const std::string& line, std::string& key, std::string& value) {
    auto pos = line.find(": ");
    if (pos == std::string::npos) return false;
    key = line.substr(0, pos);
    value = line.substr(pos + 2);
    return true;
}
}  // namespace

Manifest parse_manifest(const std::string& text) {
    Manifest manifest;
    std::vector<std::string> lines = split_lines(text);

    // 把行分组为若干"节"，以空行为分隔。
    std::vector<std::vector<std::pair<std::string, std::string>>> sections;
    std::vector<std::pair<std::string, std::string>> current;
    for (const std::string& line : lines) {
        if (line.empty()) {
            if (!current.empty()) {
                sections.push_back(current);
                current.clear();
            }
            continue;
        }
        std::string k, v;
        if (parse_kv(line, k, v)) {
            current.emplace_back(k, v);
        }
        // 不能解析的行（无 ": "）忽略，保持宽松。
    }
    if (!current.empty()) sections.push_back(current);

    if (sections.empty()) {
        throw ParseError("empty MANIFEST.MF");
    }

    // 第一节 = 主节。
    {
        bool has_manifest_ver = false, has_ucx_ver = false, has_hash_algo = false;
        for (const auto& [k, v] : sections[0]) {
            if (k == "Manifest-Version") {
                manifest.manifest_version = v;
                has_manifest_ver = true;
            } else if (k == "UCX-Version") {
                manifest.ucx_version = v;
                has_ucx_ver = true;
            } else if (k == "Created-By") {
                manifest.created_by = v;
            } else if (k == "Hash-Algorithm") {
                manifest.hash_algorithm = v;
                has_hash_algo = true;
            }
        }
        if (!has_manifest_ver) throw ParseError("MANIFEST.MF missing Manifest-Version");
        if (!has_ucx_ver) throw ParseError("MANIFEST.MF missing UCX-Version");
        if (!has_hash_algo) throw ParseError("MANIFEST.MF missing Hash-Algorithm");
    }

    // 其余节 = 每文件条目。
    for (std::size_t i = 1; i < sections.size(); ++i) {
        ManifestEntry entry;
        bool has_name = false, has_size = false, has_digest = false;
        for (const auto& [k, v] : sections[i]) {
            if (k == "Name") {
                entry.name = v;
                has_name = true;
            } else if (k == "Size") {
                try {
                    entry.size = std::stoull(v);
                    has_size = true;
                } catch (...) {
                    throw ParseError("invalid Size in MANIFEST.MF: " + v);
                }
            } else if (k == "Encrypted") {
                entry.encrypted = (v == "true");
            } else if (k == "Original-Size") {
                try {
                    entry.original_size = std::stoull(v);
                } catch (...) {
                    throw ParseError("invalid Original-Size in MANIFEST.MF: " + v);
                }
            } else if (k.size() > 7 && k.compare(k.size() - 7, 7, "-Digest") == 0) {
                // 形如 "BLAKE3-Digest" / "SHA256-Digest"，取其值。
                entry.digest = v;
                has_digest = true;
            }
        }
        // 一节若缺 Name 视为非文件节，跳过；缺 digest/size 的 Name 节报错。
        if (!has_name) continue;
        if (!has_size || !has_digest) {
            throw ParseError("MANIFEST.MF entry missing Size or Digest: " + entry.name);
        }
        manifest.entries.push_back(std::move(entry));
    }

    return manifest;
}

}  // namespace detail
}  // namespace unicodex
