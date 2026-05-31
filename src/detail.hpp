// SPDX-License-Identifier: MIT OR Apache-2.0
//
// detail.hpp —— SDK 内部共享工具（非公开 API）。
//
// 这里集中实现一些跨模块复用的纯函数/工具：
//   - 整数小端读取（解析 UCXE / 签名块时大量使用）；
//   - Base64 标准编码（manifest digest 比对）；
//   - hex 编码（证书指纹）；
//   - 文件读取；
//   - BLAKE3 哈希封装；
//   - 一个最小 ZIP 读取器（基于 miniz，支持 STORED + DEFLATE）。
//
// 这些声明只在 .cpp 之间共享，不进入安装的公共头。
#ifndef UNICODEX_DETAIL_HPP
#define UNICODEX_DETAIL_HPP

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "unicodex/unicodex.hpp"  // Bytes 等

namespace unicodex {
namespace detail {

// ── 小端整数读取（带边界检查；越界返回 false）─────────────────────────
// 从 buf[pos] 读 u16 LE，成功则写入 out 并把 pos 前移 2。
bool read_u16_le(const Bytes& buf, std::size_t& pos, std::uint16_t& out);
// 从 buf[pos] 读 u32 LE。
bool read_u32_le(const Bytes& buf, std::size_t& pos, std::uint32_t& out);
// 从 buf[pos] 读 u64 LE。
bool read_u64_le(const Bytes& buf, std::size_t& pos, std::uint64_t& out);
// 从 buf[pos] 读 len 字节到 out。
bool read_bytes(const Bytes& buf, std::size_t& pos, std::size_t len, Bytes& out);

// 把 u32 编码为 4 字节小端，追加到 out。
void put_u32_le(Bytes& out, std::uint32_t v);
// 把 u32 编码为 4 字节大端，追加到 out（分块 nonce 用）。
void put_u32_be(Bytes& out, std::uint32_t v);

// ── 编码 ──────────────────────────────────────────────────────────────
// 标准 Base64（RFC 4648 标准字母表，带 '=' padding）编码。
std::string base64_encode(const Bytes& data);
// 标准 Base64 解码；失败返回 std::nullopt。容忍输入中的空白。
std::optional<Bytes> base64_decode(const std::string& s);
// 小写 hex 编码。
std::string hex_encode(const Bytes& data);

// ── 文件 I/O ─────────────────────────────────────────────────────────
// 读整个文件到字节缓冲；失败抛 IoError。
Bytes read_file(const std::string& path);

// ── 哈希 ──────────────────────────────────────────────────────────────
// BLAKE3，返回 32 字节原始摘要。
Bytes blake3(const Bytes& data);
// 对子区间 [data+off, off+len) 做 BLAKE3（避免拷贝）。
Bytes blake3(const std::uint8_t* data, std::size_t len);

// ── 路径安全验证（Zip-Slip 防护）────────────────────────────────────
// 验证 ZIP 条目路径是安全的相对路径。不安全时抛 InvalidFormatError。
// 参考 Rust ucx-types/src/path_safety.rs validate_safe_relative_path()。
void validate_safe_relative_path(const std::string& path);

// ── 最小 ZIP 读取器 ──────────────────────────────────────────────────
//
// 仅支持读取：扫描中央目录，按名取条目并解压（STORED / DEFLATE）。
// 不依赖外部 ZIP 库的高层 API，便于精确控制字节与顺序。
class ZipReader {
public:
    // 解析内存中的 ZIP。要求 offset 0 处为本地文件头魔数，否则抛
    // InvalidFormatError（UCX-FORMAT §1）。其它结构性错误抛 ParseError。
    static ZipReader parse(Bytes data);

    // 按中央目录顺序的条目名列表。
    const std::vector<std::string>& names() const { return names_; }
    // 第一个条目名（用于 mimetype 校验）。空归档返回空串。
    std::string first_name() const { return names_.empty() ? std::string{} : names_[0]; }

    // 条目是否存在。
    bool contains(const std::string& name) const;
    // 读取并解压指定条目；不存在抛 NotFoundError，解压失败抛 ParseError。
    Bytes read(const std::string& name) const;

    // 原始 ZIP 字节（Layer 2 需要对整文件字节做切片）。
    const Bytes& raw() const { return data_; }
    // 第一个条目（index 0）是否为 STORED。用于 mimetype 必须 STORED 的检查。
    bool first_is_stored() const { return first_is_stored_; }

private:
    ZipReader() = default;

    struct Entry {
        std::string name;        // 条目名
        std::uint16_t method;    // 压缩方法：0=STORED, 8=DEFLATE
        std::uint64_t comp_size; // 压缩后大小
        std::uint64_t uncomp_size;  // 解压后大小
        std::uint64_t lfh_offset;   // 本地文件头在文件中的偏移
    };

    Bytes data_;                              // 原始 ZIP 字节
    std::vector<std::string> names_;          // 按 CD 顺序
    std::map<std::string, Entry> entries_;    // name -> 元信息
    bool first_is_stored_ = false;            // index 0 是否 STORED
};

}  // namespace detail
}  // namespace unicodex

#endif  // UNICODEX_DETAIL_HPP
