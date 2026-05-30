// SPDX-License-Identifier: MIT OR Apache-2.0
//
// capabilities.cpp —— capabilities() 实现（SDK-API.md §7）。
//
// 本 SDK 达到 L3（解析 + 验签 + 解密）：
//   - parse / integrity：恒可用（自带 ZIP + miniz + BLAKE3 + Base64 + nlohmann）。
//   - verify_signatures：可用（OpenSSL X.509 + libsodium Ed25519）。
//   - decrypt_direct_key / decrypt_passphrase：可用
//       算法：AES-256-GCM、AES-256-CBC、ChaCha20-Poly1305
//       KDF ：argon2id、pbkdf2
//
// 注意：Argon2id 经由 phc-winner-argon2 参考库实现，支持任意 parallelism
//      （含参考实现使用的 p=4），可正确复现 plain-pass.ucxe 的密钥。
//      ChaCha20-Poly1305 / Ed25519 用 libsodium；其余对称/KDF/X.509 用 OpenSSL。
#include "unicodex/unicodex.hpp"

namespace unicodex {

Capabilities capabilities() {
    Capabilities caps;
    caps.parse = true;
    caps.integrity = true;
    caps.verify_signatures = true;
    caps.decrypt_direct_key = true;
    caps.decrypt_passphrase = true;
    caps.algorithms = {"AES-256-GCM", "AES-256-CBC", "ChaCha20-Poly1305"};
    caps.kdfs = {"argon2id", "pbkdf2"};
    return caps;
}

}  // namespace unicodex
