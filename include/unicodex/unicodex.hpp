// SPDX-License-Identifier: MIT OR Apache-2.0
//
// unicodex.hpp —— Unicodex C++ SDK 的统一入口（公开 API，SDK-API.md §4）。
//
// 这是用户唯一需要 #include 的头文件。它聚合了常量、错误、类型，并声明：
//   - UcxArchive：open()/open_bytes() 返回的归档句柄；
//   - 模块级解密函数 is_ucxe / decrypt_with_key / decrypt_with_passphrase；
//   - capabilities()：本 SDK 的能力声明。
//
// 设计：UcxArchive 使用 PImpl（指向内部实现 ArchiveImpl），把 ZIP/解析细节
// 隔离在 .cpp 中，保持头文件干净、依赖最小（仅 STL + nlohmann + 本 SDK 类型）。
#ifndef UNICODEX_UNICODEX_HPP
#define UNICODEX_UNICODEX_HPP

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "unicodex/constants.hpp"
#include "unicodex/error.hpp"
#include "unicodex/types.hpp"

namespace unicodex {

// 字节序列别名，统一全 SDK 的二进制缓冲表示。
using Bytes = std::vector<std::uint8_t>;

// ── UcxArchive ────────────────────────────────────────────────────────
//
// open() 返回的归档句柄：持有已解析的 codex/structure/manifest，并可按需
// 读取归档内任意条目。构造时已完成 ZIP magic@0 校验、mimetype 校验、
// codex/struct/manifest 解析（解析失败即在 open 阶段抛错）。
class UcxArchive {
public:
    // 仅可通过 open()/open_bytes() 工厂创建，禁止直接构造。
    UcxArchive(const UcxArchive&) = delete;
    UcxArchive& operator=(const UcxArchive&) = delete;
    UcxArchive(UcxArchive&&) noexcept;
    UcxArchive& operator=(UcxArchive&&) noexcept;
    ~UcxArchive();

    // ── 工厂（§4.1）─────────────────────────────────────────────────
    // 从磁盘路径打开。失败抛 InvalidFormatError / IoError / ParseError。
    static UcxArchive open(const std::string& path);
    // 从内存字节打开（推荐用于嵌入/网络场景）。
    static UcxArchive open_bytes(const Bytes& data);

    // ── 元数据与结构（§4.2，open 时已解析）─────────────────────────
    const Codex& codex() const;          // 作品元数据
    const Structure& structure() const;  // 内容树
    const Manifest& manifest() const;    // 哈希清单
    // 文件路径（仅 open(path) 时存在）。
    const std::optional<std::string>& file_path() const;

    // 深度优先扁平化所有 leaf，按文档顺序返回章节列表。
    std::vector<Chapter> chapters() const;
    // 归档内全部条目名（ZIP 中央目录顺序）。
    std::vector<std::string> list_files() const;

    // ── 章节读取（§4.3）─────────────────────────────────────────────
    // 读 content/{file} 的原始（解压后）字节，可能是 UCXE 密文。
    Bytes read_chapter(const std::string& file) const;
    // 上者的 UTF-8 文本便捷封装。
    std::string read_chapter_text(const std::string& file) const;
    // content/{file} 前 4 字节是否等于 UCXE magic。
    bool is_chapter_encrypted(const std::string& file) const;

    // 读任意归档条目（解压后字节）。条目不存在抛 NotFoundError。
    Bytes read_entry(const std::string& name) const;

    // ── 完整性校验（§4.4）───────────────────────────────────────────
    // 对每个 manifest 条目：BLAKE3(解压字节)→Base64→比对 digest。
    IntegrityResult verify_integrity() const;

    // ── 签名验证（§4.5）─────────────────────────────────────────────
    // Layer1(SF/EC Ed25519) + Layer2(签名块 Ed25519)，按 UCX-FORMAT §6。
    SignatureResult verify_signatures() const;

    // ── 解密便捷封装（§4.6 可选）────────────────────────────────────
    // 读取 content/{file} 并用直接密钥解密（密钥必须 32 字节）。
    Bytes read_chapter_decrypted_with_key(const std::string& file, const Bytes& key) const;
    // 读取 content/{file} 并用口令解密。
    Bytes read_chapter_decrypted_with_passphrase(const std::string& file,
                                                 const std::string& passphrase) const;

private:
    // 前向声明的内部实现（PImpl）。
    struct ArchiveImpl;
    explicit UcxArchive(std::unique_ptr<ArchiveImpl> impl);
    std::unique_ptr<ArchiveImpl> impl_;
};

// ── 模块级解密函数（§4.6）────────────────────────────────────────────

// 前 4 字节是否等于 UCXE magic。
bool is_ucxe(const Bytes& data);

// 直接密钥模式解密（KDF=None）。key 必须 32 字节；AES-CBC 在此模式被拒绝。
// 任何失败折叠为 DecryptionError。
Bytes decrypt_with_key(const Bytes& ucxe, const Bytes& key);

// 口令模式解密：passphrase 先 NFC 归一化 → KDF → AEAD/CBC。
// 任何失败折叠为 DecryptionError。
Bytes decrypt_with_passphrase(const Bytes& ucxe, const std::string& passphrase);

// ── 能力查询（§4.7 / §7）─────────────────────────────────────────────
// 返回本 SDK 实际达到的能力集合（编译期能力由 CMake 选项决定）。
Capabilities capabilities();

}  // namespace unicodex

#endif  // UNICODEX_UNICODEX_HPP
