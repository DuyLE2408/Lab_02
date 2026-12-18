#include "common/aes_gcm.hpp"
#include <openssl/evp.h>
#include <limits>
#include <memory>
#include <stdexcept>
#include "common/random.hpp"

namespace sn {

namespace {
struct CtxDel { void operator()(EVP_CIPHER_CTX* p) const { EVP_CIPHER_CTX_free(p); } };
using Ctx = std::unique_ptr<EVP_CIPHER_CTX, CtxDel>;

void check_sizes(std::span<const std::uint8_t> key, std::span<const std::uint8_t> nonce,
                 std::size_t aad, std::size_t data) {
    if (key.size() != kAesKeyLen) throw std::invalid_argument("AES-256 key must be 32 bytes");
    if (nonce.size() != kGcmNonceLen) throw std::invalid_argument("GCM nonce must be 12 bytes");
    constexpr auto kMax = static_cast<std::size_t>(std::numeric_limits<int>::max());
    if (aad > kMax || data > kMax) throw std::invalid_argument("input too large for one GCM call");
}
}

std::vector<std::uint8_t> aes256gcm_encrypt(std::span<const std::uint8_t> key,
                                            std::span<const std::uint8_t> nonce,
                                            std::span<const std::uint8_t> aad,
                                            std::span<const std::uint8_t> pt,
                                            std::span<std::uint8_t, kGcmTagLen> tag) {
    check_sizes(key, nonce, aad.size(), pt.size());
    Ctx ctx(EVP_CIPHER_CTX_new());
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");

    if (EVP_EncryptInit_ex2(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, kGcmNonceLen, nullptr) != 1 ||
        EVP_EncryptInit_ex2(ctx.get(), nullptr, key.data(), nonce.data(), nullptr) != 1)
        throw std::runtime_error("GCM encrypt init failed");

    int len = 0;
    if (!aad.empty() &&
        EVP_EncryptUpdate(ctx.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1)
        throw std::runtime_error("GCM AAD failed");

    std::vector<std::uint8_t> ct(pt.size());
    int total = 0;
    if (!pt.empty()) {
        if (EVP_EncryptUpdate(ctx.get(), ct.data(), &len, pt.data(), static_cast<int>(pt.size())) != 1)
            throw std::runtime_error("GCM encrypt failed");
        total = len;
    }
    if (EVP_EncryptFinal_ex(ctx.get(), ct.data() + total, &len) != 1)
        throw std::runtime_error("GCM final failed");
    total += len;
    ct.resize(static_cast<std::size_t>(total));

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, kGcmTagLen, tag.data()) != 1)
        throw std::runtime_error("GCM get tag failed");
    return ct;
}

std::vector<std::uint8_t> aes256gcm_decrypt(std::span<const std::uint8_t> key,
                                            std::span<const std::uint8_t> nonce,
                                            std::span<const std::uint8_t> aad,
                                            std::span<const std::uint8_t> ct,
                                            std::span<const std::uint8_t, kGcmTagLen> tag) {
    check_sizes(key, nonce, aad.size(), ct.size());
    Ctx ctx(EVP_CIPHER_CTX_new());
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");

    if (EVP_DecryptInit_ex2(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, kGcmNonceLen, nullptr) != 1 ||
        EVP_DecryptInit_ex2(ctx.get(), nullptr, key.data(), nonce.data(), nullptr) != 1)
        throw std::runtime_error("GCM decrypt init failed");

    int len = 0;
    if (!aad.empty() &&
        EVP_DecryptUpdate(ctx.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1)
        throw std::runtime_error("GCM AAD failed");

    std::vector<std::uint8_t> pt(ct.size());
    int total = 0;
    if (!ct.empty()) {
        if (EVP_DecryptUpdate(ctx.get(), pt.data(), &len, ct.data(), static_cast<int>(ct.size())) != 1)
            throw std::runtime_error("GCM decrypt failed");
        total = len;
    }
    // Tag phai duoc nap truoc Final.
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, kGcmTagLen,
                            const_cast<std::uint8_t*>(tag.data())) != 1)
        throw std::runtime_error("GCM set tag failed");

    if (EVP_DecryptFinal_ex(ctx.get(), pt.data() + total, &len) != 1) {
        OPENSSL_cleanse(pt.data(), pt.size());   // khong de lo plaintext chua xac thuc
        throw AuthError("GCM authentication failed");
    }
    total += len;
    pt.resize(static_cast<std::size_t>(total));
    return pt;
}

std::vector<std::uint8_t> wrap_key(std::span<const std::uint8_t> kek,
                                   std::span<const std::uint8_t> aad,
                                   std::span<const std::uint8_t> key_to_wrap) {
    auto nonce = random_bytes(kGcmNonceLen);
    std::array<std::uint8_t, kGcmTagLen> tag{};
    auto ct = aes256gcm_encrypt(kek, nonce, aad, key_to_wrap, tag);
    std::vector<std::uint8_t> out;
    out.reserve(nonce.size() + ct.size() + tag.size());
    out.insert(out.end(), nonce.begin(), nonce.end());
    out.insert(out.end(), ct.begin(), ct.end());
    out.insert(out.end(), tag.begin(), tag.end());
    return out;
}

std::vector<std::uint8_t> unwrap_key(std::span<const std::uint8_t> kek,
                                     std::span<const std::uint8_t> aad,
                                     std::span<const std::uint8_t> wrapped) {
    if (wrapped.size() < kGcmNonceLen + kGcmTagLen)
        throw AuthError("wrapped key too short");
    auto nonce = wrapped.first(kGcmNonceLen);
    auto tag = wrapped.last(kGcmTagLen);
    auto ct = wrapped.subspan(kGcmNonceLen, wrapped.size() - kGcmNonceLen - kGcmTagLen);
    return aes256gcm_decrypt(kek, nonce, aad, ct,
                             std::span<const std::uint8_t, kGcmTagLen>(tag.data(), kGcmTagLen));
}

}
