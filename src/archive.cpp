// SPDX-License-Identifier: MIT OR Apache-2.0
//
// archive.cpp —— UcxArchive 的实现（open/parse/chapters/integrity 等）。
//
// 流程（UCX-FORMAT §1/§2/§5，SDK-API §4）：
//   open_bytes() → ZipReader::parse（校验 PK\3\4@0）
//                → 校验 index 0 == "mimetype" 且 STORED 且内容(去尾空白)==MIMETYPE
//                → 读 META-INF/MANIFEST.MF 解析（含 UCX-Version MAJOR≤1 检查）
//                → 读 metadata/codex.json、content/struct.json 解析
//   verify_integrity() → 对每条 manifest：BLAKE3(解压字节)→Base64→比对。
#include "unicodex/unicodex.hpp"

#include <algorithm>
#include <cctype>
#include <string>

#include "crypto_internal.hpp"
#include "detail.hpp"
#include "json_model_internal.hpp"
#include "manifest_internal.hpp"
#include "sign_internal.hpp"

namespace unicodex {

// ── PImpl 定义 ───────────────────────────────────────────────────────
struct UcxArchive::ArchiveImpl {
    detail::ZipReader zip;                     // 底层 ZIP 读取器
    Codex codex;                               // 已解析 codex
    Structure structure;                       // 已解析 structure
    Manifest manifest;                         // 已解析 manifest
    std::optional<std::string> file_path;      // 来源路径（如有）

    explicit ArchiveImpl(detail::ZipReader z) : zip(std::move(z)) {}
};

namespace {
// 去除字符串首尾空白（空格/制表/CR/LF），用于 mimetype 比较。
std::string trim(const std::string& s) {
    std::size_t b = 0, e = s.size();
    auto is_ws = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (b < e && is_ws(s[b])) ++b;
    while (e > b && is_ws(s[e - 1])) --e;
    return s.substr(b, e - b);
}

// 解析 "MAJOR.MINOR" 取 MAJOR；失败抛 ParseError。
std::uint32_t parse_major(const std::string& version) {
    std::size_t dot = version.find('.');
    std::string major = (dot == std::string::npos) ? version : version.substr(0, dot);
    try {
        return static_cast<std::uint32_t>(std::stoul(major));
    } catch (...) {
        throw ParseError("invalid UCX-Version: " + version);
    }
}
}  // namespace

// ── 工厂与构造 ───────────────────────────────────────────────────────

UcxArchive::UcxArchive(std::unique_ptr<ArchiveImpl> impl) : impl_(std::move(impl)) {}
UcxArchive::UcxArchive(UcxArchive&&) noexcept = default;
UcxArchive& UcxArchive::operator=(UcxArchive&&) noexcept = default;
UcxArchive::~UcxArchive() = default;

UcxArchive UcxArchive::open(const std::string& path) {
    Bytes data = detail::read_file(path);  // IoError on failure
    UcxArchive a = open_bytes(data);
    a.impl_->file_path = path;
    return a;
}

UcxArchive UcxArchive::open_bytes(const Bytes& data) {
    // 1) ZIP 解析（含 offset-0 magic 检查）。
    detail::ZipReader zip = detail::ZipReader::parse(data);
    auto impl = std::make_unique<ArchiveImpl>(std::move(zip));

    // 2) mimetype 校验：必须是第一个条目、STORED、内容(去尾空白)==MIMETYPE。
    if (impl->zip.first_name() != "mimetype") {
        throw InvalidFormatError("first ZIP entry is not 'mimetype'");
    }
    if (!impl->zip.first_is_stored()) {
        throw InvalidFormatError("'mimetype' entry is not STORED");
    }
    {
        Bytes mt = impl->zip.read("mimetype");
        std::string mts(mt.begin(), mt.end());
        if (trim(mts) != std::string(MIMETYPE)) {
            throw InvalidFormatError("mimetype mismatch");
        }
    }

    // 3) MANIFEST.MF 解析 + UCX-Version MAJOR ≤ 1。
    {
        if (!impl->zip.contains("META-INF/MANIFEST.MF")) {
            throw InvalidFormatError("missing META-INF/MANIFEST.MF");
        }
        Bytes mf = impl->zip.read("META-INF/MANIFEST.MF");
        std::string mft(mf.begin(), mf.end());
        impl->manifest = detail::parse_manifest(mft);
        if (parse_major(impl->manifest.ucx_version) > SUPPORTED_UCX_MAJOR) {
            throw InvalidFormatError("unsupported UCX major version: " +
                                     impl->manifest.ucx_version);
        }
    }

    // 4) codex.json / struct.json 解析。
    {
        if (!impl->zip.contains("metadata/codex.json")) {
            throw InvalidFormatError("missing metadata/codex.json");
        }
        Bytes cj = impl->zip.read("metadata/codex.json");
        Json jc = Json::parse(cj.begin(), cj.end(), nullptr, /*allow_exceptions=*/false);
        if (jc.is_discarded()) throw ParseError("codex.json is not valid JSON");
        impl->codex = detail::parse_codex(jc);
    }
    {
        if (!impl->zip.contains("content/struct.json")) {
            throw InvalidFormatError("missing content/struct.json");
        }
        Bytes sj = impl->zip.read("content/struct.json");
        Json js = Json::parse(sj.begin(), sj.end(), nullptr, /*allow_exceptions=*/false);
        if (js.is_discarded()) throw ParseError("struct.json is not valid JSON");
        impl->structure = detail::parse_structure(js);
    }

    return UcxArchive(std::move(impl));
}

// ── 访问器 ───────────────────────────────────────────────────────────

const Codex& UcxArchive::codex() const { return impl_->codex; }
const Structure& UcxArchive::structure() const { return impl_->structure; }
const Manifest& UcxArchive::manifest() const { return impl_->manifest; }
const std::optional<std::string>& UcxArchive::file_path() const { return impl_->file_path; }

std::vector<std::string> UcxArchive::list_files() const { return impl_->zip.names(); }

namespace {
// 深度优先收集所有 leaf（有 file 的节点）。
void collect_chapters(const std::vector<StructureNode>& nodes,
                      std::vector<Chapter>& out) {
    for (const StructureNode& n : nodes) {
        if (n.file.has_value()) {
            Chapter ch;
            ch.title = n.title;
            ch.file = *n.file;
            ch.path = "content/" + *n.file;
            out.push_back(std::move(ch));
        }
        if (!n.children.empty()) {
            collect_chapters(n.children, out);
        }
    }
}
}  // namespace

std::vector<Chapter> UcxArchive::chapters() const {
    std::vector<Chapter> out;
    collect_chapters(impl_->structure.nodes, out);
    return out;
}

// ── 章节读取 ─────────────────────────────────────────────────────────

Bytes UcxArchive::read_entry(const std::string& name) const {
    return impl_->zip.read(name);  // NotFoundError if absent
}

Bytes UcxArchive::read_chapter(const std::string& file) const {
    return impl_->zip.read("content/" + file);
}

std::string UcxArchive::read_chapter_text(const std::string& file) const {
    Bytes b = read_chapter(file);
    return std::string(b.begin(), b.end());
}

bool UcxArchive::is_chapter_encrypted(const std::string& file) const {
    Bytes b = read_chapter(file);
    return is_ucxe(b);
}

// ── 完整性校验（UCX-FORMAT §5）──────────────────────────────────────

IntegrityResult UcxArchive::verify_integrity() const {
    IntegrityResult result;
    result.valid = true;
    for (const ManifestEntry& entry : impl_->manifest.entries) {
        IntegrityEntry ie;
        ie.name = entry.name;
        ie.expected = entry.digest;
        try {
            Bytes bytes = impl_->zip.read(entry.name);  // 解压字节
            Bytes hash = detail::blake3(bytes);          // 32 字节原始
            ie.actual = detail::base64_encode(hash);     // Base64-standard(padded)
            ie.valid = (ie.actual == ie.expected);
        } catch (const Error&) {
            // 条目缺失或解压失败 → 视为不通过，不抛出（returns 结果）。
            ie.actual.clear();
            ie.valid = false;
        }
        if (!ie.valid) result.valid = false;
        result.entries.push_back(std::move(ie));
    }
    return result;
}

// ── 签名验证（委托 sign 模块）────────────────────────────────────────

SignatureResult UcxArchive::verify_signatures() const {
    return detail::verify_signatures(impl_->zip);
}

// ── 解密便捷封装 ─────────────────────────────────────────────────────

Bytes UcxArchive::read_chapter_decrypted_with_key(const std::string& file,
                                                  const Bytes& key) const {
    Bytes ucxe = read_chapter(file);
    return decrypt_with_key(ucxe, key);
}

Bytes UcxArchive::read_chapter_decrypted_with_passphrase(
    const std::string& file, const std::string& passphrase) const {
    Bytes ucxe = read_chapter(file);
    return decrypt_with_passphrase(ucxe, passphrase);
}

// ── 模块级 is_ucxe ───────────────────────────────────────────────────

bool is_ucxe(const Bytes& data) {
    return data.size() >= 4 && data[0] == UCXE_MAGIC[0] && data[1] == UCXE_MAGIC[1] &&
           data[2] == UCXE_MAGIC[2] && data[3] == UCXE_MAGIC[3];
}

}  // namespace unicodex
