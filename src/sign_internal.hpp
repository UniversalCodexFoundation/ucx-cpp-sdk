// SPDX-License-Identifier: MIT OR Apache-2.0
//
// sign_internal.hpp —— 双层签名验证的内部声明（UCX-FORMAT §6）。
#ifndef UNICODEX_SIGN_INTERNAL_HPP
#define UNICODEX_SIGN_INTERNAL_HPP

#include "detail.hpp"
#include "unicodex/types.hpp"

namespace unicodex {
namespace detail {

// 验证整个归档的双层签名。返回 SignatureResult（含状态、每签名者）。
SignatureResult verify_signatures(const ZipReader& zip);

}  // namespace detail
}  // namespace unicodex

#endif  // UNICODEX_SIGN_INTERNAL_HPP
