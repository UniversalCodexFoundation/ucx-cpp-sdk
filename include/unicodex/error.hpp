// SPDX-License-Identifier: MIT OR Apache-2.0
//
// error.hpp —— Unicodex C++ SDK 的统一错误模型（SDK-API.md §5）。
//
// 所有错误以 C++ 异常表达，根类型为 unicodex::Error（继承 std::runtime_error）。
// 错误"类别"通过 ErrorKind 枚举区分，并由具体子类承载。这样调用方既可以
// `catch (const unicodex::Error&)` 统一处理，也可以按子类型精细处理。
//
// 关键约束：解密失败必须折叠为单一不透明的 DecryptionError，文案固定，
// 不泄露失败的具体原因（防 padding/auth oracle，对齐参考实现
// ucx-crypto/src/lib.rs:138-152）。
#ifndef UNICODEX_ERROR_HPP
#define UNICODEX_ERROR_HPP

#include <stdexcept>
#include <string>

namespace unicodex {

// 错误类别枚举，对应 SDK-API.md §5 的统一类别表。
enum class ErrorKind {
    InvalidFormat,    // 非 ZIP / mimetype 不符 / UCX MAJOR>1 / UCXE magic|version 非法
    NotFound,         // 请求的条目/章节不存在
    ParseError,       // JSON / MANIFEST 解析失败
    Unsupported,      // 该 SDK 未实现的算法/KDF/能力
    DecryptionError,  // 任何解密失败（不透明）
    IoError           // 文件读写失败
};

// 所有 SDK 错误的基类。message 已经是面向用户的安全文案。
class Error : public std::runtime_error {
public:
    Error(ErrorKind kind, const std::string& message)
        : std::runtime_error(message), kind_(kind) {}

    // 返回该错误所属类别，便于调用方做分支处理。
    ErrorKind kind() const noexcept { return kind_; }

private:
    ErrorKind kind_;
};

// 非 ZIP、mimetype 不符、UCX 主版本过高、UCXE 头部非法等格式问题。
class InvalidFormatError : public Error {
public:
    explicit InvalidFormatError(const std::string& msg)
        : Error(ErrorKind::InvalidFormat, msg) {}
};

// 请求的归档条目 / 章节不存在。
class NotFoundError : public Error {
public:
    explicit NotFoundError(const std::string& msg)
        : Error(ErrorKind::NotFound, msg) {}
};

// JSON 或 MANIFEST.MF 解析失败。
class ParseError : public Error {
public:
    explicit ParseError(const std::string& msg)
        : Error(ErrorKind::ParseError, msg) {}
};

// 该 SDK 未实现的算法 / KDF / 能力（对应 §7 未实现项）。
class UnsupportedError : public Error {
public:
    explicit UnsupportedError(const std::string& msg)
        : Error(ErrorKind::Unsupported, msg) {}
};

// 解密失败的"不透明"错误。所有内部失败原因（参数越界、tag 不匹配、
// padding 错误、KDF 失败……）都必须经此类抛出，且文案固定。
class DecryptionError : public Error {
public:
    // 固定文案，调用方不应依赖此字符串区分原因。
    DecryptionError() : Error(ErrorKind::DecryptionError, "decryption failed") {}
};

// 文件读写失败；I/O 错误可携带底层信息透传（非敏感）。
class IoError : public Error {
public:
    explicit IoError(const std::string& msg) : Error(ErrorKind::IoError, msg) {}
};

}  // namespace unicodex

#endif  // UNICODEX_ERROR_HPP
