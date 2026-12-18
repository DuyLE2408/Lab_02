cmake_minimum_required(VERSION 3.20)
project(secnote LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
add_compile_options(-Wall -Wextra -Wpedantic -fstack-protector-strong)

find_package(OpenSSL REQUIRED)
# Cac thu vien duoi day duoc dung boi server/client/test; bat buoc khi co code dung chung.
find_package(SQLite3 QUIET)
find_package(nlohmann_json QUIET)
find_package(GTest QUIET)
find_library(ZSTD_LIB zstd)

# ---------------- libcrypto_core (TV1) ----------------
add_library(crypto_core STATIC
  src/common/random.cpp
  src/common/hkdf.cpp
  src/common/aes_gcm.cpp
  src/common/enc_format.cpp
  src/common/file_crypto.cpp
)
target_include_directories(crypto_core PUBLIC include)
target_link_libraries(crypto_core PUBLIC OpenSSL::Crypto)
if(WIN32)
  target_link_libraries(crypto_core PUBLIC ws2_32 crypt32)
endif()

# ---------------- Tests ----------------
enable_testing()
set(TEST_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../project_02_test/unit_tests)

if(GTest_FOUND AND EXISTS ${TEST_DIR}/test_crypto.cpp AND EXISTS ${TEST_DIR}/test_file_crypto.cpp)
  add_executable(tests ${TEST_DIR}/test_crypto.cpp ${TEST_DIR}/test_file_crypto.cpp)
  target_link_libraries(tests PRIVATE crypto_core GTest::gtest GTest::gtest_main)
  add_test(NAME crypto COMMAND tests)
else()
  message(WARNING "GoogleTest not found: target 'tests' is skipped")
endif()

# server, client: them khi co file nguon (TV2/TV3/TV4)
