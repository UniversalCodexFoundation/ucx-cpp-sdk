// SPDX-License-Identifier: MIT OR Apache-2.0
//
// manifest_internal.hpp —— MANIFEST.MF 解析的内部声明。
#ifndef UNICODEX_MANIFEST_INTERNAL_HPP
#define UNICODEX_MANIFEST_INTERNAL_HPP

#include <string>

#include "unicodex/error.hpp"
#include "unicodex/types.hpp"

namespace unicodex {
namespace detail {

// 解析 MANIFEST.MF 文本为 Manifest。解析失败抛 ParseError。
Manifest parse_manifest(const std::string& text);

}  // namespace detail
}  // namespace unicodex

#endif  // UNICODEX_MANIFEST_INTERNAL_HPP
