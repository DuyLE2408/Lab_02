#pragma once
// HMAC-SHA256 (RFC 2104) qua OpenSSL 3.4 EVP_MAC API va so sanh constant-time.
// TV2 dung cho Server Pepper & Anti-User-Enumeration; TV4 dung cho URL Token signing.
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace sn {

inline constexpr std::size_t kHmacSha256Len = 32;

std::array<std::uint8_t, kHmacSha256Len> hmac_sha256(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> data);

std::array<std::uint8_t, kHmacSha256Len> hmac_sha256(
    std::span<const std::uint8_t> key,
    std::string_view data);

// So sanh bang thoi gian hang (CRYPTO_memcmp), chong timing side-channel.
bool constant_time_eq(std::span<const std::uint8_t> a,
                      std::span<const std::uint8_t> b) noexcept;

} // namespace sn
