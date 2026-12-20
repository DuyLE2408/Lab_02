#pragma once
// Argon2id (RFC 9106) qua OpenSSL 3.4 EVP_KDF API va Zero-Knowledge Split-Key Derivation (TV2).
// - Client: MasterSecret = Argon2id(password, client_salt, m=64MiB, t=3, p=1)
//           AuthKey  = HKDF-SHA256(MasterSecret, client_salt, "secnote-auth-key-v1", 32)  -> gui server
//           VaultKEK = HKDF-SHA256(MasterSecret, client_salt, "secnote-vault-kek-v1", 32) -> giu RAM client
// - Server: auth_hash = Argon2id(HMAC-SHA256(pepper, AuthKey), server_salt, m=16MiB, t=2, p=1)
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include "common/secure_bytes.hpp"

namespace sn {

inline constexpr std::size_t kSaltLen = 16;
inline constexpr std::size_t kAuthKeyLen = 32;
inline constexpr std::size_t kVaultKekLen = 32;
inline constexpr std::size_t kAuthHashLen = 32;
inline constexpr std::size_t kServerPepperLen = 32;

struct Argon2idParams {
    std::uint32_t memcost_kib = 65536;  // KiB (65536 = 64 MiB)
    std::uint32_t iterations = 3;
    std::uint32_t lanes = 1;
};

// Cau hinh chuan theo Ke hoach trien khai (Trang 3 & Trang 5)
inline constexpr Argon2idParams kClientArgon2idParams{65536, 3, 1};  // 64 MiB, t=3, p=1
inline constexpr Argon2idParams kServerArgon2idParams{16384, 2, 1};  // 16 MiB, t=2, p=1

// Dan xuat khoa bang Argon2id (OpenSSL 3.4 EVP_KDF "ARGON2ID").
SecureBytes argon2id_derive(std::span<const std::uint8_t> password,
                            std::span<const std::uint8_t> salt,
                            const Argon2idParams& params,
                            std::size_t out_len = 32);

// Ket qua Split-Key phia Client. Ca hai khoa duoc boc trong SecureBytes (VirtualLock + OPENSSL_cleanse).
struct SplitKeys {
    SecureBytes auth_key;   // 32B: gui len server de dang ky/dang nhap
    SecureBytes vault_kek;  // 32B: giu trong RAM client, KHONG bao gio gui len server
};

// Trick 2.1: Zero-Knowledge Split-Key Derivation phia Client.
SplitKeys derive_split_keys(std::string_view password,
                            std::span<const std::uint8_t> client_salt,
                            const Argon2idParams& params = kClientArgon2idParams);

// Trick 2.1: Bam AuthKey phia Server voi Server Pepper (tach khoi DB) + server_salt + Argon2id.
SecureBytes compute_server_auth_hash(std::span<const std::uint8_t> pepper,
                                     std::span<const std::uint8_t> auth_key,
                                     std::span<const std::uint8_t> server_salt,
                                     const Argon2idParams& params = kServerArgon2idParams);

// Trick 2.3: Anti-User-Enumeration deterministic dummy client_salt cho username khong ton tai.
// fake_salt = HMAC-SHA256(pepper, "salt:" + username)[0..15]
std::array<std::uint8_t, kSaltLen> compute_dummy_client_salt(
    std::span<const std::uint8_t> pepper,
    std::string_view username);

// Kiem tra do manh mat khau (phia Client truoc khi dang ky) & ten dang nhap.
struct PasswordCheckResult {
    bool ok = false;
    std::string reason;
};

PasswordCheckResult validate_password_strength(std::string_view password);
bool validate_username(std::string_view username);

} // namespace sn
