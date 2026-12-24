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
find_package(nlohmann_json REQUIRED)
find_package(GTest QUIET)
find_library(ZSTD_LIB zstd REQUIRED)
find_path(ZSTD_INCLUDE_DIR zstd.h REQUIRED)

# ---------------- libcrypto_core (TV1 + TV2 + TV3 + TV4) ----------------
add_library(crypto_core STATIC
  src/common/random.cpp
  src/common/hkdf.cpp
  src/common/hmac.cpp
  src/common/argon2id.cpp
  src/common/aes_gcm.cpp
  src/common/enc_format.cpp
  src/common/file_crypto.cpp
  src/common/zstd_stream.cpp
  src/common/e2ee_core.cpp
  src/common/url_share.cpp
)
target_include_directories(crypto_core PUBLIC include)
target_include_directories(crypto_core PUBLIC ${ZSTD_INCLUDE_DIR})
target_link_libraries(crypto_core PUBLIC OpenSSL::Crypto ${ZSTD_LIB})
if(WIN32)
  target_link_libraries(crypto_core PUBLIC ws2_32 crypt32)
endif()

# ---------------- storage_core: Blob Storage (server) + Local Vault (client), TV1 ----------------
add_library(storage_core STATIC
  src/server/blob_storage.cpp
  src/client/vault.cpp
)
target_link_libraries(storage_core PUBLIC crypto_core nlohmann_json::nlohmann_json)

# ---------------- server_core & server (TV2 + TV3 + TV4) ----------------
if(SQLite3_FOUND)
  add_library(server_core STATIC
    src/server/jwt.cpp
    src/server/rate_limiter.cpp
    src/server/database.cpp
    src/server/reaper.cpp
    src/server/server.cpp
  )
  target_compile_definitions(server_core PUBLIC CPPHTTPLIB_OPENSSL_SUPPORT)
  target_include_directories(server_core PUBLIC include)
  target_include_directories(server_core SYSTEM PUBLIC third_party)
  if(TARGET SQLite3::SQLite3)
    set(SN_SQLITE_TARGET SQLite3::SQLite3)
  else()
    set(SN_SQLITE_TARGET SQLite::SQLite3)
  endif()
  target_link_libraries(server_core PUBLIC
    storage_core
    crypto_core
    OpenSSL::SSL
    OpenSSL::Crypto
    ${SN_SQLITE_TARGET}
    nlohmann_json::nlohmann_json
  )
  if(WIN32)
    target_link_libraries(server_core PUBLIC ws2_32 crypt32)
  endif()

  add_executable(server src/server/main.cpp)
  target_link_libraries(server PRIVATE server_core)
else()
  message(WARNING "SQLite3 not found: targets 'server_core' and 'server' are skipped")
endif()

# ---------------- Tests ----------------
enable_testing()
set(TEST_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../project_02_test/unit_tests)

if(GTest_FOUND AND EXISTS ${TEST_DIR}/test_crypto.cpp AND EXISTS ${TEST_DIR}/test_file_crypto.cpp AND EXISTS ${TEST_DIR}/test_zstd.cpp AND EXISTS ${TEST_DIR}/test_storage.cpp)
  add_executable(tests ${TEST_DIR}/test_crypto.cpp ${TEST_DIR}/test_file_crypto.cpp ${TEST_DIR}/test_zstd.cpp ${TEST_DIR}/test_storage.cpp ${TEST_DIR}/test_e2ee.cpp)
  target_link_libraries(tests PRIVATE storage_core crypto_core GTest::gtest GTest::gtest_main)
  add_test(NAME crypto COMMAND tests)
else()
  message(WARNING "GoogleTest not found: target 'tests' is skipped")
endif()

if(GTest_FOUND AND SQLite3_FOUND AND EXISTS ${TEST_DIR}/test_auth.cpp AND EXISTS ${TEST_DIR}/test_jwt.cpp AND EXISTS ${TEST_DIR}/test_server_auth.cpp)
  add_executable(tests_tv2
    ${TEST_DIR}/test_auth.cpp
    ${TEST_DIR}/test_jwt.cpp
    ${TEST_DIR}/test_server_auth.cpp
    ${TEST_DIR}/test_e2ee_server.cpp
  )
  target_link_libraries(tests_tv2 PRIVATE server_core storage_core crypto_core GTest::gtest GTest::gtest_main)
  add_test(NAME auth_and_server COMMAND tests_tv2)
endif()

if(GTest_FOUND AND SQLite3_FOUND AND EXISTS ${TEST_DIR}/test_access_control.cpp)
  add_executable(tests_tv4
    ${TEST_DIR}/test_access_control.cpp
  )
  target_link_libraries(tests_tv4 PRIVATE server_core storage_core crypto_core GTest::gtest GTest::gtest_main)
  add_test(NAME access_control COMMAND tests_tv4)
endif()

# ---------------- client CLI: secnote (TV3 E2EE + TV4 Unified CLI) ----------------
add_executable(secnote src/client/main.cpp)
target_compile_definitions(secnote PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
target_include_directories(secnote PRIVATE include)
target_include_directories(secnote SYSTEM PRIVATE third_party)
target_link_libraries(secnote PRIVATE
  storage_core
  crypto_core
  OpenSSL::SSL
  OpenSSL::Crypto
  nlohmann_json::nlohmann_json
)
if(WIN32)
  target_link_libraries(secnote PRIVATE ws2_32 crypt32)
endif()

# ---------------- Benchmark TV1 (khong nam trong ctest) ----------------
set(BENCH_SRC ${CMAKE_CURRENT_SOURCE_DIR}/../project_02_test/scripts/bench_tv1.cpp)
if(EXISTS ${BENCH_SRC})
  add_executable(bench_tv1 ${BENCH_SRC})
  target_link_libraries(bench_tv1 PRIVATE storage_core crypto_core)
  if(WIN32)
    target_link_libraries(bench_tv1 PRIVATE psapi)
  endif()
endif()

# ---------------- Benchmark TV2 (khong nam trong ctest) ----------------
set(BENCH_TV2_SRC ${CMAKE_CURRENT_SOURCE_DIR}/../project_02_test/scripts/bench_tv2.cpp)
if(SQLite3_FOUND AND EXISTS ${BENCH_TV2_SRC})
  add_executable(bench_tv2 ${BENCH_TV2_SRC})
  target_link_libraries(bench_tv2 PRIVATE server_core crypto_core)
endif()

# ---------------- Benchmark TV3 (khong nam trong ctest) ----------------
set(BENCH_TV3_SRC ${CMAKE_CURRENT_SOURCE_DIR}/../project_02_test/scripts/bench_tv3.cpp)
if(EXISTS ${BENCH_TV3_SRC})
  add_executable(bench_tv3 ${BENCH_TV3_SRC})
  target_link_libraries(bench_tv3 PRIVATE crypto_core)
endif()

# ---------------- Benchmark TV4 (khong nam trong ctest) ----------------
set(BENCH_TV4_SRC ${CMAKE_CURRENT_SOURCE_DIR}/../project_02_test/scripts/bench_tv4.cpp)
if(SQLite3_FOUND AND EXISTS ${BENCH_TV4_SRC})
  add_executable(bench_tv4 ${BENCH_TV4_SRC})
  target_link_libraries(bench_tv4 PRIVATE server_core storage_core crypto_core)
endif()
