cmake_minimum_required(VERSION 3.20)
project(secnote LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
add_compile_options(-Wall -Wextra -Wpedantic -fstack-protector-strong)

find_package(OpenSSL 3.0 REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(nlohmann_json REQUIRED)
find_package(GTest REQUIRED)
find_library(ZSTD zstd REQUIRED)

add_library(crypto_core STATIC
  src/common/aes_gcm.cpp src/common/hkdf.cpp src/common/random.cpp)
target_include_directories(crypto_core PUBLIC include)
target_link_libraries(crypto_core PUBLIC OpenSSL::Crypto ${ZSTD})

# server, client, tests: thêm khi có file nguồn
enable_testing()
