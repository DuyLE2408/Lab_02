#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>
#include "common/secure_bytes.hpp"

namespace sn {
// CSPRNG (RAND_bytes). Nem std::runtime_error neu OpenSSL that bai.
std::vector<std::uint8_t> random_bytes(std::size_t n);
SecureBytes random_secure(std::size_t n);  // dung cho khoa (DEK, VaultKEK...)
}
