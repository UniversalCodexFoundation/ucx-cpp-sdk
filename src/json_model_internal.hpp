// SPDX-License-Identifier: MIT OR Apache-2.0
//
// json_model_internal.hpp —— codex.json / struct.json 的内部解析声明。
#ifndef UNICODEX_JSON_MODEL_INTERNAL_HPP
#define UNICODEX_JSON_MODEL_INTERNAL_HPP

#include "unicodex/error.hpp"
#include "unicodex/types.hpp"

namespace unicodex {
namespace detail {

// 解析 metadata/codex.json（已含尾随 '\n' 也无妨，JSON 解析容忍）。
// 必填字段缺失抛 ParseError；未知字段忽略（宽松反序列化）。
Codex parse_codex(const Json& j);

// 解析 content/struct.json。
Structure parse_structure(const Json& j);

}  // namespace detail
}  // namespace unicodex

#endif  // UNICODEX_JSON_MODEL_INTERNAL_HPP
