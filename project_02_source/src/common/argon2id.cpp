#include "common/argon2id.hpp"
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <algorithm>
#include <cctype>
#include <memory>
#include <stdexcept>
#include "common/hkdf.hpp"
#include "common/hmac.hpp"

namespace sn {

namespace {
struct KdfDel { void operator()(EVP_KDF* p) const { EVP_KDF_free(p); } };
struct KctxDel { void operator()(EVP_KDF_CTX* p) const { EVP_KDF_CTX_free(p); } };

std::span<const std::uint8_t> as_bytes(std::string_view s) noexcept {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}
} // namespace

SecureBytes argon2id_derive(std::span<const std::uint8_t> password,
                            std::span<const std::uint8_t> salt,
                            const Argon2idParams& params,
                            std::size_t out_len) {
    if (salt.size() < 8)
        throw std::invalid_argument("argon2id: salt must be at least 8 bytes");
    if (out_len < 4 || out_len > 1024)
        throw std::invalid_argument("argon2id: invalid output length");
    if (params.memcost_kib < 8 * params.lanes || params.iterations < 1 || params.lanes < 1)
        throw std::invalid_argument("argon2id: invalid parameters");

    std::unique_ptr<EVP_KDF, KdfDel> kdf(EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr));
    if (!kdf) throw std::runtime_error("ARGON2ID not available (requires OpenSSL >= 3.2)");
    std::unique_ptr<EVP_KDF_CTX, KctxDel> ctx(EVP_KDF_CTX_new(kdf.get()));
    if (!ctx) throw std::runtime_error("EVP_KDF_CTX_new failed");

    std::uint32_t threads = params.lanes;
    std::uint32_t lanes = params.lanes;
    std::uint32_t iter = params.iterations;
    std::uint32_t memcost = params.memcost_kib;

    static const std::uint8_t kZero = 0;
    OSSL_PARAM ossl_params[7];
    std::size_t n = 0;
    ossl_params[n++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_PASSWORD,
        const_cast<std::uint8_t*>(password.empty() ? &kZero : password.data()),
        password.size());
    ossl_params[n++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_SALT,
        const_cast<std::uint8_t*>(salt.data()),
        salt.size());
    ossl_params[n++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads);
    ossl_params[n++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes);
    ossl_params[n++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iter);
    ossl_params[n++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memcost);
    ossl_params[n] = OSSL_PARAM_construct_end();

    SecureBytes out(out_len);
    if (EVP_KDF_derive(ctx.get(), out.data(), out.size(), ossl_params) != 1)
        throw std::runtime_error("ARGON2ID derive failed");
    return out;
}

SplitKeys derive_split_keys(std::string_view password,
                            std::span<const std::uint8_t> client_salt,
                            const Argon2idParams& params) {
    if (client_salt.size() != kSaltLen)
        throw std::invalid_argument("derive_split_keys: client_salt must be 16 bytes");

    // MasterSecret chi ton tai tam trong scope nay, tu xoa bang OPENSSL_cleanse khi huy.
    SecureBytes master = argon2id_derive(as_bytes(password), client_salt, params, 32);

    SplitKeys keys;
    keys.auth_key = hkdf_sha256(master.span(), client_salt, as_bytes("secnote-auth-key-v1"), kAuthKeyLen);
    keys.vault_kek = hkdf_sha256(master.span(), client_salt, as_bytes("secnote-vault-kek-v1"), kVaultKekLen);
    return keys;
}

SecureBytes compute_server_auth_hash(std::span<const std::uint8_t> pepper,
                                     std::span<const std::uint8_t> auth_key,
                                     std::span<const std::uint8_t> server_salt,
                                     const Argon2idParams& params) {
    if (pepper.size() != kServerPepperLen)
        throw std::invalid_argument("compute_server_auth_hash: pepper must be 32 bytes");
    if (auth_key.size() != kAuthKeyLen)
        throw std::invalid_argument("compute_server_auth_hash: auth_key must be 32 bytes");
    if (server_salt.size() != kSaltLen)
        throw std::invalid_argument("compute_server_auth_hash: server_salt must be 16 bytes");

    auto peppered = hmac_sha256(pepper, auth_key);
    try {
        SecureBytes hash = argon2id_derive(peppered, server_salt, params, kAuthHashLen);
        OPENSSL_cleanse(peppered.data(), peppered.size());
        return hash;
    } catch (...) {
        OPENSSL_cleanse(peppered.data(), peppered.size());
        throw;
    }
}

std::array<std::uint8_t, kSaltLen> compute_dummy_client_salt(
    std::span<const std::uint8_t> pepper,
    std::string_view username) {
    if (pepper.size() != kServerPepperLen)
        throw std::invalid_argument("compute_dummy_client_salt: pepper must be 32 bytes");

    std::string msg;
    msg.reserve(5 + username.size());
    msg.append("salt:");
    msg.append(username);

    auto mac = hmac_sha256(pepper, msg);
    std::array<std::uint8_t, kSaltLen> fake_salt{};
    std::copy_n(mac.begin(), kSaltLen, fake_salt.begin());
    OPENSSL_cleanse(mac.data(), mac.size());
    return fake_salt;
}

PasswordCheckResult validate_password_strength(std::string_view password) {
    if (password.size() < 10)
        return {false, "Password must be at least 10 characters long"};
    if (password.size() > 128)
        return {false, "Password must not exceed 128 characters"};

    bool has_lower = false, has_upper = false, has_digit = false, has_special = false;
    for (unsigned char c : password) {
        if (std::islower(c)) has_lower = true;
        else if (std::isupper(c)) has_upper = true;
        else if (std::isdigit(c)) has_digit = true;
        else if (std::ispunct(c) || c == ' ') has_special = true;
    }
    if (!has_lower || !has_upper || !has_digit || !has_special) {
        return {false, "Password must contain uppercase, lowercase, digit, and special character"};
    }
    return {true, {}};
}

bool validate_username(std::string_view username) {
    if (username.size() < 3 || username.size() > 32) return false;
    for (unsigned char c : username) {
        const bool ok = std::isalnum(c) || c == '_' || c == '-' || c == '.';
        if (!ok) return false;
    }
    return true;
}

} // namespace sn
