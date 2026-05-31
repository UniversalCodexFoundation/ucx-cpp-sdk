// SPDX-License-Identifier: MIT OR Apache-2.0
//
// detail.cpp —— detail.hpp 中共享工具的实现。
//
// 依赖：
//   - BLAKE3 官方 C 库（头 blake3.h）做完整性/签名摘要；
//   - miniz（tinfl_*）做 DEFLATE 解压，用于 ZIP 条目解压。
//
// 我们手写一个极简 ZIP 读取器（而非使用 libzip 的高层 API），原因是：
// UCX 校验/签名要求对"解压后的精确字节"以及"整文件原始字节切片"有完全控制，
// 自写读取器最透明、最易审计，也避免不同 ZIP 库对扩展字段/数据描述符的差异。
#include "detail.hpp"

#include <array>
#include <cctype>
#include <cstring>
#include <fstream>

// BLAKE3 官方 C 头。
#include "blake3.h"

// miniz：仅用其 tinfl（raw inflate）。MINIZ_NO_ZLIB_APIS 等宏在 CMake 里已设。
#include "miniz.h"

namespace unicodex {
namespace detail {

// ── 小端读取 ─────────────────────────────────────────────────────────

bool read_u16_le(const Bytes& buf, std::size_t& pos, std::uint16_t& out) {
    if (pos + 2 > buf.size()) return false;
    out = static_cast<std::uint16_t>(buf[pos]) |
          (static_cast<std::uint16_t>(buf[pos + 1]) << 8);
    pos += 2;
    return true;
}

bool read_u32_le(const Bytes& buf, std::size_t& pos, std::uint32_t& out) {
    if (pos + 4 > buf.size()) return false;
    out = static_cast<std::uint32_t>(buf[pos]) |
          (static_cast<std::uint32_t>(buf[pos + 1]) << 8) |
          (static_cast<std::uint32_t>(buf[pos + 2]) << 16) |
          (static_cast<std::uint32_t>(buf[pos + 3]) << 24);
    pos += 4;
    return true;
}

bool read_u64_le(const Bytes& buf, std::size_t& pos, std::uint64_t& out) {
    if (pos + 8 > buf.size()) return false;
    out = 0;
    for (int i = 0; i < 8; ++i) {
        out |= static_cast<std::uint64_t>(buf[pos + i]) << (8 * i);
    }
    pos += 8;
    return true;
}

bool read_bytes(const Bytes& buf, std::size_t& pos, std::size_t len, Bytes& out) {
    if (pos + len > buf.size()) return false;
    out.assign(buf.begin() + static_cast<std::ptrdiff_t>(pos),
               buf.begin() + static_cast<std::ptrdiff_t>(pos + len));
    pos += len;
    return true;
}

void put_u32_le(Bytes& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xFF));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFF));
}

void put_u32_be(Bytes& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFF));
    out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<std::uint8_t>(v & 0xFF));
}

// ── Base64 ───────────────────────────────────────────────────────────

namespace {
constexpr char kB64Alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// 反查表：字符 -> 6bit 值；非法字符为 -1。
std::array<int, 256> make_b64_decode_table() {
    std::array<int, 256> t{};
    t.fill(-1);
    for (int i = 0; i < 64; ++i) t[static_cast<unsigned char>(kB64Alphabet[i])] = i;
    return t;
}
const std::array<int, 256> kB64Decode = make_b64_decode_table();
}  // namespace

std::string base64_encode(const Bytes& data) {
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    std::size_t i = 0;
    while (i + 3 <= data.size()) {
        std::uint32_t n = (static_cast<std::uint32_t>(data[i]) << 16) |
                          (static_cast<std::uint32_t>(data[i + 1]) << 8) |
                          static_cast<std::uint32_t>(data[i + 2]);
        out.push_back(kB64Alphabet[(n >> 18) & 0x3F]);
        out.push_back(kB64Alphabet[(n >> 12) & 0x3F]);
        out.push_back(kB64Alphabet[(n >> 6) & 0x3F]);
        out.push_back(kB64Alphabet[n & 0x3F]);
        i += 3;
    }
    std::size_t rem = data.size() - i;
    if (rem == 1) {
        std::uint32_t n = static_cast<std::uint32_t>(data[i]) << 16;
        out.push_back(kB64Alphabet[(n >> 18) & 0x3F]);
        out.push_back(kB64Alphabet[(n >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        std::uint32_t n = (static_cast<std::uint32_t>(data[i]) << 16) |
                          (static_cast<std::uint32_t>(data[i + 1]) << 8);
        out.push_back(kB64Alphabet[(n >> 18) & 0x3F]);
        out.push_back(kB64Alphabet[(n >> 12) & 0x3F]);
        out.push_back(kB64Alphabet[(n >> 6) & 0x3F]);
        out.push_back('=');
    }
    return out;
}

std::optional<Bytes> base64_decode(const std::string& s) {
    // 收集非空白字符；遇到 '=' 视为 padding 结束。
    Bytes out;
    int buffer = 0;
    int bits = 0;
    for (char c : s) {
        if (c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
        if (c == '=') break;  // padding，后续忽略
        int v = kB64Decode[static_cast<unsigned char>(c)];
        if (v < 0) return std::nullopt;  // 非法字符
        buffer = (buffer << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<std::uint8_t>((buffer >> bits) & 0xFF));
        }
    }
    return out;
}

std::string hex_encode(const Bytes& data) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (std::uint8_t b : data) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

// ── 路径安全验证（Zip-Slip 防护）────────────────────────────────────
// [P0] 验证 ZIP 条目路径是安全的相对路径。拒绝以下情况：
// 1. 空字符串
// 2. 包含控制字符（code < 0x20，含 NUL）
// 3. 包含反斜杠 '\'
// 4. 以 '/' 开头（POSIX 绝对路径）
// 5. 第二字符为 ':' 且第一字符为 ASCII 字母（Windows 盘符，如 "C:/"）
// 6. 任一路径段为 ".."（父目录遍历）
// 7. 任一路径段匹配 Windows 保留设备名（不区分大小写，去扩展名后也检查）：
//    CON, PRN, AUX, NUL, COM1-COM9, LPT1-LPT9
// 8. 任一路径段以 '.' 或空格结尾（单独的 "." 允许）
//
// 参考 Rust ucx-types/src/path_safety.rs:97-170。
namespace {

// 不区分大小写地检查是否为 Windows 保留设备名。
bool is_windows_reserved_name(const std::string& name) {
    // 先转换为大写进行比较。
    std::string upper;
    upper.reserve(name.size());
    for (char c : name) {
        upper.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    }
    // 保留名列表。
    static const std::vector<std::string> reserved = {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };
    for (const auto& r : reserved) {
        if (upper == r) return true;
    }
    return false;
}

// 去掉文件名的扩展名（最后一个 '.' 及之后的部分）。无 '.' 则返回原串。
std::string strip_extension(const std::string& name) {
    auto dot = name.rfind('.');
    if (dot != std::string::npos && dot > 0) return name.substr(0, dot);
    return name;
}

}  // namespace

void validate_safe_relative_path(const std::string& path) {
    // 1) 空字符串。
    if (path.empty()) {
        throw InvalidFormatError("ZIP entry path is empty");
    }

    // 2) 控制字符（code < 0x20）。
    for (unsigned char c : path) {
        if (c < 0x20) {
            throw InvalidFormatError("ZIP entry path contains control character: " + path);
        }
    }

    // 3) 反斜杠。
    if (path.find('\\') != std::string::npos) {
        throw InvalidFormatError("ZIP entry path contains backslash: " + path);
    }

    // 4) 以 '/' 开头（POSIX 绝对路径）。
    if (path[0] == '/') {
        throw InvalidFormatError("ZIP entry path starts with '/': " + path);
    }

    // 5) Windows 盘符：第二字符为 ':' 且第一字符为 ASCII 字母。
    if (path.size() >= 2 && path[1] == ':' && std::isalpha(static_cast<unsigned char>(path[0]))) {
        throw InvalidFormatError("ZIP entry path has Windows drive prefix: " + path);
    }

    // 6-8) 逐段检查。按 '/' 分割路径。
    std::size_t start = 0;
    while (start <= path.size()) {
        std::size_t slash = path.find('/', start);
        std::string segment;
        if (slash == std::string::npos) {
            segment = path.substr(start);
            start = path.size() + 1;  // 终止循环
        } else {
            segment = path.substr(start, slash - start);
            start = slash + 1;
        }

        // 空段（连续 '/'）跳过。
        if (segment.empty()) continue;

        // 6) 父目录遍历。
        if (segment == "..") {
            throw InvalidFormatError("ZIP entry path contains '..': " + path);
        }

        // 7) Windows 保留设备名检查（不区分大小写）。
        if (is_windows_reserved_name(segment) || is_windows_reserved_name(strip_extension(segment))) {
            throw InvalidFormatError("ZIP entry path contains Windows reserved name: " + path);
        }

        // 8) 段以 '.' 或空格结尾（但单独的 "." 允许）。
        if (segment != "." && (segment.back() == '.' || segment.back() == ' ')) {
            throw InvalidFormatError("ZIP entry path segment ends with '.' or space: " + path);
        }
    }
}

// ── 文件读取 ─────────────────────────────────────────────────────────

Bytes read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) throw IoError("cannot open file: " + path);
    std::streamsize size = f.tellg();
    if (size < 0) throw IoError("cannot determine file size: " + path);
    f.seekg(0, std::ios::beg);
    Bytes buf(static_cast<std::size_t>(size));
    if (size > 0 && !f.read(reinterpret_cast<char*>(buf.data()), size)) {
        throw IoError("read failed: " + path);
    }
    return buf;
}

// ── BLAKE3 ───────────────────────────────────────────────────────────

Bytes blake3(const std::uint8_t* data, std::size_t len) {
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, data, len);
    Bytes out(BLAKE3_OUT_LEN);  // 32
    blake3_hasher_finalize(&hasher, out.data(), out.size());
    return out;
}

Bytes blake3(const Bytes& data) {
    return blake3(data.data(), data.size());
}

// ── ZipReader ────────────────────────────────────────────────────────

namespace {
// ZIP 各结构魔数。
constexpr std::uint32_t kLfhSig = 0x04034b50;   // local file header "PK\3\4"
constexpr std::uint32_t kCdSig = 0x02014b50;    // central directory "PK\1\2"
constexpr std::uint32_t kEocdSig = 0x06054b50;  // EOCD "PK\5\6"
}  // namespace

ZipReader ZipReader::parse(Bytes data) {
    ZipReader zr;
    zr.data_ = std::move(data);
    const Bytes& d = zr.data_;

    // UCX-FORMAT §1：要求 offset 0 处为本地文件头魔数。
    if (d.size() < 4 || d[0] != 0x50 || d[1] != 0x4B || d[2] != 0x03 || d[3] != 0x04) {
        throw InvalidFormatError("not a ZIP/UCX: missing PK\\x03\\x04 at offset 0");
    }

    // 反向扫描 EOCD（"PK\5\6"）。从文件末尾减去最小 EOCD 大小(22) 开始往前找，
    // 最多回溯 65557 字节（EOCD 固定 22 + 注释最大 65535）。
    // [P1] 验证 comment_length 字段与文件大小的一致性，防止误匹配。
    if (d.size() < 22) throw ParseError("ZIP too small for EOCD");
    std::size_t eocd = 0;
    bool found = false;
    std::size_t scan_min = d.size() >= (22 + 65535) ? d.size() - (22 + 65535) : 0;
    for (std::size_t i = d.size() - 22 + 1; i-- > scan_min;) {
        if (d[i] == 0x50 && d[i + 1] == 0x4B && d[i + 2] == 0x05 && d[i + 3] == 0x06) {
            // EOCD comment_length 在 offset+20（u16 LE）。
            // eocd_offset + 22 + comment_length 必须等于文件大小。
            if (i + 22 <= d.size()) {
                std::uint16_t comment_len =
                    static_cast<std::uint16_t>(d[i + 20]) |
                    (static_cast<std::uint16_t>(d[i + 21]) << 8);
                if (i + 22 + comment_len == d.size()) {
                    eocd = i;
                    found = true;
                    break;
                }
            }
        }
    }
    if (!found) throw ParseError("ZIP EOCD not found");

    // 读 EOCD：total entries (offset 10, u16)、CD size (12, u32)、CD offset (16, u32)。
    std::size_t p = eocd + 10;
    std::uint16_t total_entries = 0;
    std::uint32_t cd_size = 0, cd_offset = 0;
    if (!read_u16_le(d, p, total_entries)) throw ParseError("EOCD truncated");
    if (!read_u32_le(d, p, cd_size)) throw ParseError("EOCD truncated");
    if (!read_u32_le(d, p, cd_offset)) throw ParseError("EOCD truncated");
    if (cd_offset > d.size()) throw ParseError("CD offset out of range");

    // 遍历中央目录条目。
    std::size_t cp = cd_offset;
    for (std::uint16_t e = 0; e < total_entries; ++e) {
        std::size_t sig_pos = cp;
        std::uint32_t sig = 0;
        if (!read_u32_le(d, cp, sig)) throw ParseError("CD header truncated");
        if (sig != kCdSig) {
            // 不再是 CD 记录（可能遇到我们不解析的尾部）；停止。
            (void)sig_pos;
            break;
        }
        // CD 固定头部 46 字节。我们只取需要的字段。
        // offset 内字段（相对 sig 起点）：method@10(u16)，comp@20(u32)，
        // uncomp@24(u32)，nameLen@28(u16)，extraLen@30(u16)，commentLen@32(u16)，
        // lfhOffset@42(u32)。
        if (sig_pos + 46 > d.size()) throw ParseError("CD record truncated");
        std::size_t base = sig_pos;
        std::uint16_t method = static_cast<std::uint16_t>(d[base + 10]) |
                               (static_cast<std::uint16_t>(d[base + 11]) << 8);
        auto rd_u32 = [&](std::size_t off) {
            return static_cast<std::uint32_t>(d[base + off]) |
                   (static_cast<std::uint32_t>(d[base + off + 1]) << 8) |
                   (static_cast<std::uint32_t>(d[base + off + 2]) << 16) |
                   (static_cast<std::uint32_t>(d[base + off + 3]) << 24);
        };
        auto rd_u16 = [&](std::size_t off) {
            return static_cast<std::uint16_t>(d[base + off]) |
                   (static_cast<std::uint16_t>(d[base + off + 1]) << 8);
        };
        std::uint32_t comp = rd_u32(20);
        std::uint32_t uncomp = rd_u32(24);
        std::uint16_t name_len = rd_u16(28);
        std::uint16_t extra_len = rd_u16(30);
        std::uint16_t comment_len = rd_u16(32);
        std::uint32_t lfh_off = rd_u32(42);

        std::size_t name_pos = base + 46;
        if (name_pos + name_len > d.size()) throw ParseError("CD name truncated");
        std::string name(reinterpret_cast<const char*>(d.data() + name_pos), name_len);

        // 跳过目录条目（以 '/' 结尾），但仍需对非目录条目做路径安全验证。
        if (!name.empty() && name.back() != '/') {
            // [P0] 完整的 Zip-Slip 路径安全验证。
            validate_safe_relative_path(name);
        }

        Entry ent;
        ent.name = name;
        ent.method = method;
        ent.comp_size = comp;
        ent.uncomp_size = uncomp;
        ent.lfh_offset = lfh_off;
        zr.names_.push_back(name);
        zr.entries_[name] = ent;
        if (e == 0) zr.first_is_stored_ = (method == 0);

        // 前进到下一条 CD 记录。
        cp = name_pos + name_len + extra_len + comment_len;
    }

    return zr;
}

bool ZipReader::contains(const std::string& name) const {
    return entries_.find(name) != entries_.end();
}

Bytes ZipReader::read(const std::string& name) const {
    auto it = entries_.find(name);
    if (it == entries_.end()) throw NotFoundError("entry not found: " + name);
    const Entry& e = it->second;
    const Bytes& d = data_;

    // 解析本地文件头以定位真正的数据起点（CD 的 nameLen/extraLen 可能与 LFH 不同）。
    std::size_t p = e.lfh_offset;
    std::uint32_t sig = 0;
    if (!read_u32_le(d, p, sig) || sig != kLfhSig) {
        throw ParseError("bad local file header for: " + name);
    }
    // LFH 固定头 30 字节；nameLen@26(u16)，extraLen@28(u16)（相对 sig 起点）。
    std::size_t base = e.lfh_offset;
    if (base + 30 > d.size()) throw ParseError("LFH truncated: " + name);
    std::uint16_t lfh_name_len = static_cast<std::uint16_t>(d[base + 26]) |
                                 (static_cast<std::uint16_t>(d[base + 27]) << 8);
    std::uint16_t lfh_extra_len = static_cast<std::uint16_t>(d[base + 28]) |
                                  (static_cast<std::uint16_t>(d[base + 29]) << 8);
    std::size_t data_start = base + 30 + lfh_name_len + lfh_extra_len;
    if (data_start + e.comp_size > d.size()) {
        throw ParseError("entry data out of range: " + name);
    }
    const std::uint8_t* comp_ptr = d.data() + data_start;

    if (e.method == 0) {
        // STORED：直接拷贝。
        return Bytes(comp_ptr, comp_ptr + e.comp_size);
    }
    if (e.method == 8) {
        // DEFLATE：用 miniz tinfl 做 raw inflate。
        Bytes out(e.uncomp_size);
        std::size_t out_len = out.size();
        std::size_t in_len = e.comp_size;
        int status = tinfl_decompress_mem_to_mem(
            out.data(), out_len, comp_ptr, in_len, 0 /* no zlib header */);
        if (status == TINFL_DECOMPRESS_MEM_TO_MEM_FAILED) {
            throw ParseError("DEFLATE decompression failed: " + name);
        }
        // tinfl_decompress_mem_to_mem 返回写入的字节数（!=FAILED）。
        out.resize(static_cast<std::size_t>(status));
        return out;
    }
    throw ParseError("unsupported compression method for: " + name);
}

}  // namespace detail
}  // namespace unicodex
