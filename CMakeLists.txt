# SPDX-License-Identifier: MIT OR Apache-2.0
#
# CMakeLists.txt —— Unicodex C++ SDK 构建脚本（C++17, namespace unicodex）。
#
# 依赖（全部用 FetchContent 声明，无需系统预装；首次配置会联网拉取）：
#   - nlohmann/json     头文件 JSON
#   - BLAKE3            官方 C 库（完整性 / 签名摘要）
#   - miniz            DEFLATE 解压（ZIP 条目解压；libzip/minizip 的等价 inflate 引擎）
#   - libsodium        ChaCha20-Poly1305 / Ed25519 验签
#   - phc-winner-argon2 Argon2id（支持任意 parallelism，必须用它而非 libsodium）
#   - utf8proc         Unicode NFC 归一化（可选；缺失则 ASCII 口令仍正确）
#   - 对称/X.509 后端（二选一，UNICODEX_CRYPTO_BACKEND）：
#       openssl  ：OpenSSL，find_package 系统查找（规范默认）
#       mbedtls  ：mbedTLS，FetchContent 自包含构建（零系统依赖，适合纯 MinGW）
#     两后端提供完全相同的语义（AES-GCM/CBC、HMAC、PBKDF2、X.509、PEM）。
#
# 选项：
#   UNICODEX_BUILD_TESTS    (默认 ON)        构建一致性测试
#   UNICODEX_BUILD_EXAMPLES (默认 ON)        构建示例 CLI
#   UNICODEX_CRYPTO_BACKEND (默认 "openssl") 对称/X.509 后端：openssl | mbedtls
cmake_minimum_required(VERSION 3.20)
project(unicodex_cpp LANGUAGES C CXX VERSION 0.4.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(UNICODEX_BUILD_TESTS "Build conformance tests" ON)
option(UNICODEX_BUILD_EXAMPLES "Build example CLI" ON)
set(UNICODEX_CRYPTO_BACKEND "openssl" CACHE STRING "Crypto backend: openssl | mbedtls")
set_property(CACHE UNICODEX_CRYPTO_BACKEND PROPERTY STRINGS openssl mbedtls)

include(FetchContent)
set(FETCHCONTENT_QUIET OFF)

# ── nlohmann/json（头文件库）─────────────────────────────────────────
FetchContent_Declare(
  nlohmann_json
  GIT_REPOSITORY https://github.com/nlohmann/json.git
  GIT_TAG        v3.11.3
  GIT_SHALLOW    TRUE
)
set(JSON_BuildTests OFF CACHE INTERNAL "")
FetchContent_MakeAvailable(nlohmann_json)

# ── BLAKE3 官方 C 库 ─────────────────────────────────────────────────
# 仓库的 CMake 工程在子目录 c/ 下。
FetchContent_Declare(
  blake3
  GIT_REPOSITORY https://github.com/BLAKE3-team/BLAKE3.git
  GIT_TAG        1.5.4
  GIT_SHALLOW    TRUE
  SOURCE_SUBDIR  c
)
FetchContent_MakeAvailable(blake3)

# ── miniz（DEFLATE 解压）─────────────────────────────────────────────
FetchContent_Declare(
  miniz
  GIT_REPOSITORY https://github.com/richgel999/miniz.git
  GIT_TAG        3.0.2
  GIT_SHALLOW    TRUE
)
# 关掉 miniz 的安装/示例，仅要库目标与头。
set(BUILD_EXAMPLES OFF CACHE INTERNAL "")
set(BUILD_TESTS OFF CACHE INTERNAL "")
set(BUILD_SHARED_LIBS OFF CACHE INTERNAL "")
FetchContent_MakeAvailable(miniz)

# ── libsodium（ChaCha20-Poly1305 / Ed25519）─────────────────────────
# 使用 robinlinden 的 CMake 封装（上游 libsodium 不带 CMake）。
FetchContent_Declare(
  libsodium
  GIT_REPOSITORY https://github.com/robinlinden/libsodium-cmake.git
  GIT_TAG        99f14233eab1d4f7f49c2af4ec836f2e701c445e
  GIT_SHALLOW    FALSE
)
set(SODIUM_DISABLE_TESTS ON CACHE INTERNAL "")
FetchContent_MakeAvailable(libsodium)

# ── phc-winner-argon2（Argon2id）─────────────────────────────────────
# 上游无 CMake，这里把参考源直接编进一个静态库目标 argon2_ref。
FetchContent_Declare(
  argon2_src
  GIT_REPOSITORY https://github.com/P-H-C/phc-winner-argon2.git
  GIT_TAG        20190702
  GIT_SHALLOW    TRUE
)
FetchContent_MakeAvailable(argon2_src)
# 参考库的核心源（不含 blake2 的命令行/测试）。
add_library(argon2_ref STATIC
  ${argon2_src_SOURCE_DIR}/src/argon2.c
  ${argon2_src_SOURCE_DIR}/src/core.c
  ${argon2_src_SOURCE_DIR}/src/blake2/blake2b.c
  ${argon2_src_SOURCE_DIR}/src/thread.c
  ${argon2_src_SOURCE_DIR}/src/encoding.c
  # ref.c 是可移植 SIMD-free 实现；opt.c 需 SSE，故用 ref.c 保证可移植。
  ${argon2_src_SOURCE_DIR}/src/ref.c
)
target_include_directories(argon2_ref PUBLIC ${argon2_src_SOURCE_DIR}/include)
target_include_directories(argon2_ref PRIVATE ${argon2_src_SOURCE_DIR}/src)

# ── utf8proc（Unicode NFC，可选）─────────────────────────────────────
set(UNICODEX_HAVE_UTF8PROC OFF)
FetchContent_Declare(
  utf8proc
  GIT_REPOSITORY https://github.com/JuliaStrings/utf8proc.git
  GIT_TAG        v2.9.0
  GIT_SHALLOW    TRUE
)
FetchContent_MakeAvailable(utf8proc)
if(TARGET utf8proc)
  set(UNICODEX_HAVE_UTF8PROC ON)
endif()

# ── 对称/X.509 后端 ─────────────────────────────────────────────────
set(UNICODEX_BACKEND_SOURCES "")
set(UNICODEX_BACKEND_LIBS "")
if(UNICODEX_CRYPTO_BACKEND STREQUAL "openssl")
  find_package(OpenSSL REQUIRED)
  list(APPEND UNICODEX_BACKEND_SOURCES src/primitives_openssl.cpp)
  list(APPEND UNICODEX_BACKEND_LIBS OpenSSL::Crypto)
elseif(UNICODEX_CRYPTO_BACKEND STREQUAL "mbedtls")
  FetchContent_Declare(
    mbedtls
    GIT_REPOSITORY https://github.com/Mbed-TLS/mbedtls.git
    GIT_TAG        v3.6.2
    GIT_SHALLOW    TRUE
  )
  set(ENABLE_TESTING OFF CACHE INTERNAL "")
  set(ENABLE_PROGRAMS OFF CACHE INTERNAL "")
  set(MBEDTLS_FATAL_WARNINGS OFF CACHE INTERNAL "")
  FetchContent_MakeAvailable(mbedtls)
  # 自包含 DER 解析 + mbedTLS 原语。
  list(APPEND UNICODEX_BACKEND_SOURCES src/primitives_mbedtls.cpp src/der_x509.cpp)
  list(APPEND UNICODEX_BACKEND_LIBS mbedcrypto)
else()
  message(FATAL_ERROR "UNICODEX_CRYPTO_BACKEND must be 'openssl' or 'mbedtls'")
endif()

# ── 主库目标 ─────────────────────────────────────────────────────────
add_library(unicodex STATIC
  src/detail.cpp
  src/manifest.cpp
  src/json_model.cpp
  src/archive.cpp
  src/ucxe.cpp
  src/primitives_common.cpp
  src/sign.cpp
  src/capabilities.cpp
  ${UNICODEX_BACKEND_SOURCES}
)

target_include_directories(unicodex
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
  PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${miniz_SOURCE_DIR}
    ${miniz_BINARY_DIR}        # miniz 的 amalgamation 头在 build 目录
)

# BLAKE3 的目标名在不同版本叫 blake3 或 BLAKE3::blake3；做兼容。
if(TARGET blake3)
  set(UNICODEX_BLAKE3_TGT blake3)
elseif(TARGET BLAKE3::blake3)
  set(UNICODEX_BLAKE3_TGT BLAKE3::blake3)
else()
  message(FATAL_ERROR "BLAKE3 target not found")
endif()

# libsodium 目标名兼容（sodium 或 libsodium::sodium）。
if(TARGET sodium)
  set(UNICODEX_SODIUM_TGT sodium)
elseif(TARGET libsodium::sodium)
  set(UNICODEX_SODIUM_TGT libsodium::sodium)
else()
  message(FATAL_ERROR "libsodium target not found")
endif()

target_link_libraries(unicodex
  PUBLIC
    nlohmann_json::nlohmann_json
  PRIVATE
    ${UNICODEX_BLAKE3_TGT}
    miniz
    ${UNICODEX_SODIUM_TGT}
    argon2_ref
    ${UNICODEX_BACKEND_LIBS}
)

if(UNICODEX_HAVE_UTF8PROC)
  target_link_libraries(unicodex PRIVATE utf8proc)
  target_compile_definitions(unicodex PRIVATE UNICODEX_HAVE_UTF8PROC=1)
endif()

# Windows 上 OpenSSL 可能需要这些系统库。
if(WIN32 AND UNICODEX_CRYPTO_BACKEND STREQUAL "openssl")
  target_link_libraries(unicodex PRIVATE ws2_32 crypt32 bcrypt)
endif()

# ── 测试 ─────────────────────────────────────────────────────────────
if(UNICODEX_BUILD_TESTS)
  enable_testing()
  add_executable(unicodex_tests tests/conformance_test.cpp)
  target_link_libraries(unicodex_tests PRIVATE unicodex nlohmann_json::nlohmann_json)
  target_include_directories(unicodex_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
  # 把 testdata 路径传给测试。
  target_compile_definitions(unicodex_tests PRIVATE
    UNICODEX_TESTDATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/testdata")
  add_test(NAME conformance COMMAND unicodex_tests)
endif()

# ── 示例 CLI ─────────────────────────────────────────────────────────
if(UNICODEX_BUILD_EXAMPLES)
  add_executable(ucx_info examples/ucx_info.cpp)
  target_link_libraries(ucx_info PRIVATE unicodex)
  target_include_directories(ucx_info PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
endif()
