#include "common/hmac.hpp"
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <memory>
#include <stdexcept>

namespace sn {

namespace {
struct MacDel { void operator()(EVP_MAC* p) const { EVP_MAC_free(p); } };
struct MctxDel { void operator()(EVP_MAC_CTX* p) const { EVP_MAC_CTX_free(p); } };
}

std::array<std::uint8_t, kHmacSha256Len> hmac_sha256(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> data) {
    // Cache EVP_MAC va EVP_MAC_CTX theo tung luong (OpenSSL 3/4 best practice):
    // tranh lap lai provider lookup EVP_MAC_fetch() tren moi request O(1).
    thread_local std::unique_ptr<EVP_MAC, MacDel> mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr));
    if (!mac) throw std::runtime_error("HMAC not available in OpenSSL");
    thread_local std::unique_ptr<EVP_MAC_CTX, MctxDel> ctx(EVP_MAC_CTX_new(mac.get()));
    if (!ctx) throw std::runtime_error("EVP_MAC_CTX_new failed");

    static char digest[] = "SHA256";
    static const OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_end()
    };

    static const std::uint8_t kZero = 0;
    const std::uint8_t* key_ptr = key.empty() ? &kZero : key.data();
    if (EVP_MAC_init(ctx.get(), key_ptr, key.size(), params) != 1)
        throw std::runtime_error("EVP_MAC_init failed");

    if (!data.empty()) {
        if (EVP_MAC_update(ctx.get(), data.data(), data.size()) != 1)
            throw std::runtime_error("EVP_MAC_update failed");
    }

    std::array<std::uint8_t, kHmacSha256Len> out{};
    std::size_t out_len = 0;
    if (EVP_MAC_final(ctx.get(), out.data(), &out_len, out.size()) != 1 || out_len != kHmacSha256Len)
        throw std::runtime_error("EVP_MAC_final failed");
    return out;
}

std::array<std::uint8_t, kHmacSha256Len> hmac_sha256(
    std::span<const std::uint8_t> key,
    std::string_view data) {
    return hmac_sha256(key, std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(data.data()), data.size()));
}

bool constant_time_eq(std::span<const std::uint8_t> a,
                      std::span<const std::uint8_t> b) noexcept {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

} // namespace sn
