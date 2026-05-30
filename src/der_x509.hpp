// SPDX-License-Identifier: MIT OR Apache-2.0
//
// der_x509.hpp —— 极简自包含 DER / X.509 解析（仅取签名验证所需字段）。
//
// 动机：mbedTLS 后端不依赖 OpenSSL，而 mbedTLS 的 X.509/PK 默认不支持
// Ed25519（OID 1.3.101.112）。但我们只需从证书里取四样东西：
//   - 32 字节 raw Ed25519 公钥（SubjectPublicKeyInfo 内）；
//   - subject CN / issuer CN；
//   - notBefore / notAfter（用于有效期判定）。
// 这些都能用一个小型 DER 游走器精确提取，避免对完整 X.509 库的依赖。
//
// 本解析器是只读、防御式的：所有读取都带边界检查，任何异常输入返回失败。
#ifndef UNICODEX_DER_X509_HPP
#define UNICODEX_DER_X509_HPP

#include <ctime>
#include <string>

#include "crypto_backend.hpp"

namespace unicodex {
namespace detail {

// 纯手写的 X.509 字段提取。成功时填充 CertInfo（time_valid 用系统时间判定）。
// 任何结构异常都安全降级（ok=false）。
CertInfo der_parse_cert(const Bytes& der);

}  // namespace detail
}  // namespace unicodex

#endif  // UNICODEX_DER_X509_HPP
