// SPDX-License-Identifier: MIT OR Apache-2.0
//
// json_model.cpp —— codex.json / struct.json 的解析（UCX-FORMAT §4）。
//
// 用 nlohmann::json 做宽松反序列化：未知字段忽略，缺失可选字段 -> 留空
// std::optional，不报错；仅在缺少"必填字段"时抛 ParseError。
#include "json_model_internal.hpp"

#include <string>

namespace unicodex {
namespace detail {

namespace {
// 安全取可选字符串：键存在且为字符串才返回。
std::optional<std::string> opt_str(const Json& j, const char* key) {
    auto it = j.find(key);
    if (it != j.end() && it->is_string()) return it->get<std::string>();
    return std::nullopt;
}

// 安全取可选 u64。
std::optional<std::uint64_t> opt_u64(const Json& j, const char* key) {
    auto it = j.find(key);
    if (it != j.end() && it->is_number_unsigned()) return it->get<std::uint64_t>();
    if (it != j.end() && it->is_number_integer()) {
        auto v = it->get<long long>();
        if (v >= 0) return static_cast<std::uint64_t>(v);
    }
    return std::nullopt;
}

// 安全取可选 u32。
std::optional<std::uint32_t> opt_u32(const Json& j, const char* key) {
    auto v = opt_u64(j, key);
    if (v) return static_cast<std::uint32_t>(*v);
    return std::nullopt;
}

// 安全取可选 string 数组。
std::optional<std::vector<std::string>> opt_str_array(const Json& j, const char* key) {
    auto it = j.find(key);
    if (it == j.end() || !it->is_array()) return std::nullopt;
    std::vector<std::string> out;
    for (const auto& e : *it) {
        if (e.is_string()) out.push_back(e.get<std::string>());
    }
    return out;
}

// 取必填字符串；缺失抛 ParseError。
std::string req_str(const Json& j, const char* key, const char* ctx) {
    auto it = j.find(key);
    if (it == j.end() || !it->is_string()) {
        throw ParseError(std::string("missing required string '") + key + "' in " + ctx);
    }
    return it->get<std::string>();
}
}  // namespace

Codex parse_codex(const Json& j) {
    if (!j.is_object()) throw ParseError("codex.json is not an object");

    Codex codex;
    codex.raw = j;

    // version（必填）
    codex.schema_version = req_str(j, "version", "codex.json");

    // language（必填）
    codex.language = req_str(j, "language", "codex.json");

    // identifier（必填对象，内含 ucx_id 必填）
    {
        auto it = j.find("identifier");
        if (it == j.end() || !it->is_object()) {
            throw ParseError("codex.json missing 'identifier' object");
        }
        const Json& id = *it;
        codex.identifier.ucx_id = req_str(id, "ucx_id", "codex.identifier");
        codex.identifier.isbn = opt_str(id, "isbn");
        codex.identifier.issn = opt_str(id, "issn");
        codex.identifier.doi = opt_str(id, "doi");
        auto cit = id.find("custom");
        if (cit != id.end() && cit->is_object()) {
            std::map<std::string, std::string> custom;
            for (auto cp = cit->begin(); cp != cit->end(); ++cp) {
                if (cp.value().is_string()) custom[cp.key()] = cp.value().get<std::string>();
            }
            codex.identifier.custom = custom;
        }
        codex.ucx_id = codex.identifier.ucx_id;  // 便捷镜像
    }

    // title（必填对象，main 必填）
    {
        auto it = j.find("title");
        if (it == j.end() || !it->is_object()) {
            throw ParseError("codex.json missing 'title' object");
        }
        const Json& t = *it;
        codex.title.main = req_str(t, "main", "codex.title");
        codex.title.subtitle = opt_str(t, "subtitle");
        codex.title.original = opt_str(t, "original");
        codex.title.short_ = opt_str(t, "short");
    }

    // creators（必填，≥1）
    {
        auto it = j.find("creators");
        if (it == j.end() || !it->is_array() || it->empty()) {
            throw ParseError("codex.json missing non-empty 'creators' array");
        }
        for (const auto& c : *it) {
            if (!c.is_object()) continue;
            Creator cr;
            cr.name = req_str(c, "name", "codex.creators[]");
            cr.role = req_str(c, "role", "codex.creators[]");
            cr.signature_ref = opt_str(c, "signature_ref");
            codex.creators.push_back(std::move(cr));
        }
        if (codex.creators.empty()) {
            throw ParseError("codex.json 'creators' had no valid entries");
        }
    }

    // series（可选）
    {
        auto it = j.find("series");
        if (it != j.end() && it->is_object()) {
            Series s;
            s.name = req_str(*it, "name", "codex.series");
            s.index = opt_u32(*it, "index");
            s.total = opt_u32(*it, "total");
            codex.series = s;
        }
    }

    // publisher（可选）
    {
        auto it = j.find("publisher");
        if (it != j.end() && it->is_object()) {
            Publisher pub;
            pub.name = req_str(*it, "name", "codex.publisher");
            pub.imprint = opt_str(*it, "imprint");
            pub.signature_ref = opt_str(*it, "signature_ref");
            codex.publisher = pub;
        }
    }

    codex.genre = opt_str_array(j, "genre");
    codex.tags = opt_str_array(j, "tags");
    codex.status = opt_str(j, "status");
    codex.word_count = opt_u64(j, "word_count");
    codex.cover = opt_str(j, "cover");

    // description（可选对象）
    {
        auto it = j.find("description");
        if (it != j.end() && it->is_object()) {
            // 扁平化字段（向后兼容）。
            codex.description_short = opt_str(*it, "short");
            codex.description_long = opt_str(*it, "long");
            // [P2] 类型化嵌套结构。
            Description desc;
            desc.short_ = opt_str(*it, "short");
            desc.long_ = opt_str(*it, "long");
            codex.description = desc;
        }
    }
    // rights（可选对象）
    {
        auto it = j.find("rights");
        if (it != j.end() && it->is_object()) {
            codex.rights_statement = opt_str(*it, "statement");
            codex.rights_license = opt_str(*it, "license");
            // [P2] 类型化嵌套结构。
            Rights r;
            r.statement = opt_str(*it, "statement");
            r.license = opt_str(*it, "license");
            codex.rights = r;
        }
    }
    // dates（可选对象）
    {
        auto it = j.find("dates");
        if (it != j.end() && it->is_object()) {
            codex.date_created = opt_str(*it, "created");
            codex.date_published = opt_str(*it, "published");
            codex.date_modified = opt_str(*it, "modified");
            // [P2] 类型化嵌套结构。
            Dates d;
            d.created = opt_str(*it, "created");
            d.published = opt_str(*it, "published");
            d.modified = opt_str(*it, "modified");
            codex.dates = d;
        }
    }
    // rating（可选对象，system+value）
    {
        auto it = j.find("rating");
        if (it != j.end() && it->is_object()) {
            codex.rating_system = opt_str(*it, "system");
            codex.rating_value = opt_str(*it, "value");
            // [P2] 类型化嵌套结构。
            auto sys = opt_str(*it, "system");
            auto val = opt_str(*it, "value");
            if (sys && val) {
                Rating rt;
                rt.system = *sys;
                rt.value = *val;
                codex.rating = rt;
            }
        }
    }
    // [P2] file_version（可选对象）-- 之前完全缺失。
    {
        auto it = j.find("file_version");
        if (it != j.end() && it->is_object()) {
            FileVersion fv;
            fv.version = opt_str(*it, "version");
            fv.revision = opt_u64(*it, "revision");
            fv.released_at = opt_str(*it, "released_at");
            fv.changelog = opt_str(*it, "changelog");
            codex.file_version = fv;
        }
    }

    return codex;
}

namespace {
// 递归解析单个 StructureNode。
StructureNode parse_node(const Json& j) {
    if (!j.is_object()) throw ParseError("struct.json node is not an object");
    StructureNode node;
    node.title = req_str(j, "title", "struct.json node");
    node.file = opt_str(j, "file");
    node.node_type = opt_str(j, "type");
    node.id = opt_str(j, "id");
    node.name = opt_str(j, "name");
    node.style = opt_str(j, "style");

    auto enc = j.find("encryption");
    if (enc != j.end() && enc->is_object()) {
        node.encryption = *enc;
    }

    auto ch = j.find("children");
    if (ch != j.end() && ch->is_array()) {
        for (const auto& c : *ch) {
            node.children.push_back(parse_node(c));
        }
    }
    return node;
}
}  // namespace

Structure parse_structure(const Json& j) {
    if (!j.is_object()) throw ParseError("struct.json is not an object");
    Structure structure;
    structure.raw = j;
    structure.schema_version = req_str(j, "version", "struct.json");

    auto it = j.find("structure");
    if (it == j.end() || !it->is_array()) {
        throw ParseError("struct.json missing 'structure' array");
    }
    for (const auto& n : *it) {
        structure.nodes.push_back(parse_node(n));
    }
    return structure;
}

}  // namespace detail
}  // namespace unicodex
