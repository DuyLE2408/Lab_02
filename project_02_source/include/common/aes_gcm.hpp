#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

namespace sn {

inline constexpr std::size_t kAesKeyLen = 32;   // AES-256
inline constexpr std::size_t kGcmNonceLen = 12;
inline constexpr std::size_t kGcmTagLen = 16;

// Loi xac thuc (sai tag/AAD/khoa, du lieu bi sua) -> ném AuthError.
struct AuthError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// Ma hoa mot khoi: tra ve ciphertext, tag ghi vao `tag`.
// QUY TAC: khong bao gio dung lai cap (key, nonce).
std::vector<std::uint8_t> aes256gcm_encrypt(std::span<const std::uint8_t> key,
                                            std::span<const std::uint8_t> nonce,
                                            std::span<const std::uint8_t> aad,
                                            std::span<const std::uint8_t> plaintext,
                                            std::span<std::uint8_t, kGcmTagLen> tag);

// Giai ma + xac thuc. Chi tra ve plaintext neu EVP_DecryptFinal_ex == 1,
// nguoc lai ném AuthError.
std::vector<std::uint8_t> aes256gcm_decrypt(std::span<const std::uint8_t> key,
                                            std::span<const std::uint8_t> nonce,
                                            std::span<const std::uint8_t> aad,
                                            std::span<const std::uint8_t> ciphertext,
                                            std::span<const std::uint8_t, kGcmTagLen> tag);

// Tien ich bo khoa (wrap) DEK: dau ra = nonce(12) || ct || tag(16). Nonce moi lan.
std::vector<std::uint8_t> wrap_key(std::span<const std::uint8_t> kek,
                                   std::span<const std::uint8_t> aad,
                                   std::span<const std::uint8_t> key_to_wrap);
std::vector<std::uint8_t> unwrap_key(std::span<const std::uint8_t> kek,
                                     std::span<const std::uint8_t> aad,
                                     std::span<const std::uint8_t> wrapped);

}
