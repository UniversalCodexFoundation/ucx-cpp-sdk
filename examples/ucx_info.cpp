// SPDX-License-Identifier: MIT OR Apache-2.0
//
// ucx_info.cpp —— 示例 CLI：打印一个 .ucx 的元数据、章节、完整性与签名状态。
//
// 用法：ucx_info <path-to.ucx>
#include <iostream>
#include <string>

#include "unicodex/unicodex.hpp"

namespace {
const char* status_name(unicodex::SignatureStatus s) {
    using S = unicodex::SignatureStatus;
    switch (s) {
        case S::Unsigned: return "UNSIGNED";
        case S::Verified: return "VERIFIED";
        case S::ValidWithWarnings: return "VALID_WITH_WARNINGS";
        case S::Invalid: return "INVALID";
    }
    return "?";
}
}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: ucx_info <file.ucx>\n";
        return 2;
    }
    try {
        auto a = unicodex::UcxArchive::open(argv[1]);
        const auto& c = a.codex();
        std::cout << "Title    : " << c.title.main << "\n";
        std::cout << "UCX ID   : " << c.ucx_id << "\n";
        std::cout << "Language : " << c.language << "\n";
        std::cout << "Authors  :";
        for (const auto& cr : c.creators) std::cout << " " << cr.name << "(" << cr.role << ")";
        std::cout << "\n";

        std::cout << "Chapters :\n";
        for (const auto& ch : a.chapters()) {
            std::cout << "  - " << ch.title << "  [" << ch.path << "]"
                      << (a.is_chapter_encrypted(ch.file) ? " (encrypted)" : "") << "\n";
        }

        auto integ = a.verify_integrity();
        std::cout << "Integrity: " << (integ.valid ? "OK" : "FAILED") << " ("
                  << integ.entries.size() << " entries)\n";

        auto sigr = a.verify_signatures();
        std::cout << "Signature: " << status_name(sigr.status) << "\n";
        for (const auto& s : sigr.signers) {
            std::cout << "  signer " << s.signer_id;
            if (s.subject_cn) std::cout << " CN=\"" << *s.subject_cn << "\"";
            if (s.fingerprint) std::cout << " fp=" << *s.fingerprint;
            std::cout << " L1=" << (s.layer1_valid ? "ok" : "no")
                      << " L2=" << (s.layer2_valid ? "ok" : "no") << "\n";
        }
        return 0;
    } catch (const unicodex::Error& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}
