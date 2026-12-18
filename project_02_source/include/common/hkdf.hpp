#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include "common/secure_bytes.hpp"

namespace sn {
// HKDF-SHA256 (RFC 5869). `info` la nhan mien (domain separation), vd "auth-key-v1".
// TV2 dung de tach AuthKey / VaultKEK, TV3 dung de dan xuat SessionKey.
SecureBytes hkdf_sha256(std::span<const std::uint8_t> ikm,
                        std::span<const std::uint8_t> salt,
                        std::span<const std::uint8_t> info,
                        std::size_t out_len);
}
