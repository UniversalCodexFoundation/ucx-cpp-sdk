// SPDX-License-Identifier: MIT OR Apache-2.0
//
// types.hpp —— Unicodex C++ SDK 的数据模型（SDK-API.md §3）。
//
// 这里定义解析后暴露给用户的结构体：Codex（作品元数据）、Structure（内容树）、
// Manifest（哈希清单）、以及各类校验/签名结果。字段名采用 C++ 约定的
// snake_case（SDK-API.md §2），与契约里的 camelCase 一一对应（注释里标出）。
//
// 可选字段用 std::optional 表达；契约要求每个主结构提供 `raw`（原始 JSON），
// 以便前向兼容未建模字段。我们用 nlohmann::json 作为 raw 类型。
#ifndef UNICODEX_TYPES_HPP
#define UNICODEX_TYPES_HPP

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace unicodex {

// 别名：原始 JSON 树类型（前向兼容字段）。
using Json = nlohmann::json;

// ── Codex 子结构 ──────────────────────────────────────────────────────

// 标题对象：main 必填，其余可选。
struct Title {
    std::string main;                      // title.main（必填）
    std::optional<std::string> subtitle;   // 副标题
    std::optional<std::string> original;   // 原始标题
    std::optional<std::string> short_;     // 简称（short 在 C++ 是关键字，用 short_）
};

// 创作者：name + role 必填；signature_ref 关联签名者 ID。
struct Creator {
    std::string name;                            // 姓名
    std::string role;                            // 角色，如 "author"
    std::optional<std::string> signature_ref;    // 关联 {SIGNER}
};

// 标识符：ucx_id 必填，形如 "urn:ucx:{uuidv4}"。
struct Identifier {
    std::string ucx_id;                                 // 主标识
    std::optional<std::string> isbn;
    std::optional<std::string> issn;
    std::optional<std::string> doi;
    std::optional<std::map<std::string, std::string>> custom;  // 自定义键值
};

// 系列信息。
struct Series {
    std::string name;                    // 系列名（必填）
    std::optional<std::uint32_t> index;  // 本作在系列中的序号
    std::optional<std::uint32_t> total;  // 系列总数
};

// 出版者。
struct Publisher {
    std::string name;                            // 出版者名（必填）
    std::optional<std::string> imprint;          // 品牌
    std::optional<std::string> signature_ref;    // 关联签名者
};

// 简介（短 / 长）。
struct Description {
    std::optional<std::string> short_;           // short（C++ 关键字，用 short_）
    std::optional<std::string> long_;            // long（C++ 关键字，用 long_）
};

// 权利信息。
struct Rights {
    std::optional<std::string> statement;
    std::optional<std::string> license;
};

// 日期（ISO-8601 字符串）。
struct Dates {
    std::optional<std::string> created;
    std::optional<std::string> published;
    std::optional<std::string> modified;
};

// 分级。
struct Rating {
    std::string system;                          // 分级系统（必填）
    std::string value;                           // 分级值（必填）
};

// [P2] 文件版本信息。之前缺失，现已补全。
struct FileVersion {
    std::optional<std::string> version;
    std::optional<std::uint64_t> revision;
    std::optional<std::string> released_at;
    std::optional<std::string> changelog;
};

// 作品元数据（metadata/codex.json）。
// [P2] 使用类型化嵌套结构而非扁平化字段，符合规范数据模型。
// 保留旧的扁平化字段以保持向后兼容，同时新增类型化字段。
struct Codex {
    std::string ucx_id;                       // = identifier.ucx_id（便捷镜像）
    Title title;                              // 标题
    std::vector<Creator> creators;           // >=1
    std::string language;                    // BCP-47
    std::optional<Series> series;
    std::optional<Publisher> publisher;
    std::optional<std::vector<std::string>> genre;
    std::optional<std::vector<std::string>> tags;
    std::optional<std::string> status;        // ongoing|completed|hiatus|abandoned|draft
    std::optional<std::uint64_t> word_count;
    // 扁平化字段（向后兼容，从类型化子结构镜像）。
    std::optional<std::string> description_short;  // description.short
    std::optional<std::string> description_long;   // description.long
    std::optional<std::string> rights_statement;   // rights.statement
    std::optional<std::string> rights_license;     // rights.license
    std::optional<std::string> date_created;       // dates.created
    std::optional<std::string> date_published;     // dates.published
    std::optional<std::string> date_modified;      // dates.modified
    std::optional<std::string> cover;
    std::optional<std::string> rating_system;      // rating.system
    std::optional<std::string> rating_value;       // rating.value
    // [P2] 类型化嵌套结构（规范要求）。
    std::optional<Description> description;
    std::optional<Rights> rights;
    std::optional<Dates> dates;
    std::optional<Rating> rating;
    std::optional<FileVersion> file_version;   // 之前完全缺失，现已补全
    Identifier identifier;
    std::string schema_version;               // = codex.json "version"
    Json raw;                                 // 原始 JSON
};

// ── Structure ─────────────────────────────────────────────────────────

// 内容树节点（递归）：leaf 有 file 无 children；container 有 children 无 file。
struct StructureNode {
    std::string title;                              // 唯一必填字段
    std::optional<std::string> file;                // 相对 content/ 的路径（leaf）
    std::vector<StructureNode> children;            // 子节点（container）
    std::optional<std::string> node_type;           // JSON key "type"
    std::optional<std::string> id;
    std::optional<std::string> name;
    std::optional<std::string> style;
    std::optional<Json> encryption;                 // 仅 leaf 有意义
};

// 内容树（content/struct.json）。
struct Structure {
    std::string schema_version;            // = struct.json "version"
    std::vector<StructureNode> nodes;      // 根节点列表
    Json raw;                              // 原始 JSON
};

// chapters() 扁平化后的叶子条目。
struct Chapter {
    std::string title;  // 章节标题
    std::string file;   // 相对 content/，如 "chapter-001.md"
    std::string path;   // 归档内绝对路径 "content/{file}"
};

// ── Manifest ──────────────────────────────────────────────────────────

// 单条 manifest 记录。
struct ManifestEntry {
    std::string name;                         // 归档相对路径
    std::uint64_t size = 0;                   // 存储(密文)字节数
    std::string digest;                       // Base64-standard(padded) 原始哈希（非 hex）
    bool encrypted = false;                   // 是否加密
    std::optional<std::uint64_t> original_size;  // 仅加密条目：明文大小
};

// 哈希清单（META-INF/MANIFEST.MF）。
struct Manifest {
    std::string manifest_version;             // "1.0"
    std::string ucx_version;                  // "1.0"
    std::optional<std::string> created_by;
    std::string hash_algorithm;               // "BLAKE3"|"SHA256"|"SHA512"
    std::vector<ManifestEntry> entries;
};

// ── 校验结果 ──────────────────────────────────────────────────────────

// 单条完整性校验记录。
struct IntegrityEntry {
    std::string name;       // 条目名
    std::string expected;   // manifest 中记录的 digest（Base64）
    std::string actual;     // 重新计算得到的 digest（Base64）
    bool valid = false;     // expected == actual
};

// verifyIntegrity() 的整体结果。
struct IntegrityResult {
    bool valid = false;                      // 所有条目均通过
    std::vector<IntegrityEntry> entries;
};

// ── 签名结果 ──────────────────────────────────────────────────────────

// 签名整体状态（SDK-API.md §3 枚举；判定遵循 UCX-FORMAT §6 状态表）。
enum class SignatureStatus {
    Unsigned,           // 两层都不在
    Verified,           // 两层都在且都有效（契约里写 VERIFIED）
    ValidWithWarnings,  // 仅一层在且有效（覆盖不完整）
    Invalid             // 任一在场层校验失败
};

// 单个签名者信息。
struct Signer {
    std::string signer_id;                   // {SIGNER}.SF 文件名 stem
    std::optional<std::string> subject_cn;   // 证书 subject CN
    std::optional<std::string> fingerprint;  // lowercase-hex BLAKE3(cert_der)，64 hex
    std::optional<std::string> cert_type;    // "self-signed" | "ca-issued"
    bool layer1_valid = false;
    bool layer2_valid = false;
};

// verifySignatures() 的整体结果。
struct SignatureResult {
    SignatureStatus status = SignatureStatus::Unsigned;
    bool layer1_present = false;
    bool layer1_valid = false;
    bool layer2_present = false;
    bool layer2_valid = false;
    std::vector<Signer> signers;
};

// ── 能力声明（SDK-API.md §7）──────────────────────────────────────────
struct Capabilities {
    bool parse = true;                       // 恒 true
    bool integrity = false;                  // BLAKE3 可用
    bool verify_signatures = false;          // Ed25519 双层验签
    bool decrypt_direct_key = false;         // KDF=None 直接密钥解密
    bool decrypt_passphrase = false;         // 口令解密
    std::vector<std::string> algorithms;     // 实际支持的对称算法子集
    std::vector<std::string> kdfs;           // 实际支持的 KDF 子集
};

}  // namespace unicodex

#endif  // UNICODEX_TYPES_HPP
