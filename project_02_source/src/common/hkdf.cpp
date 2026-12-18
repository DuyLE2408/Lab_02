#include "common/hkdf.hpp"
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <memory>
#include <stdexcept>

namespace sn {

namespace {
struct KdfDel { void operator()(EVP_KDF* p) const { EVP_KDF_free(p); } };
struct KctxDel { void operator()(EVP_KDF_CTX* p) const { EVP_KDF_CTX_free(p); } };
}

SecureBytes hkdf_sha256(std::span<const std::uint8_t> ikm,
                        std::span<const std::uint8_t> salt,
                        std::span<const std::uint8_t> info,
                        std::size_t out_len) {
    if (out_len == 0 || out_len > 255 * 32)
        throw std::invalid_argument("hkdf: invalid output length");

    std::unique_ptr<EVP_KDF, KdfDel> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
    if (!kdf) throw std::runtime_error("HKDF not available");
    std::unique_ptr<EVP_KDF_CTX, KctxDel> ctx(EVP_KDF_CTX_new(kdf.get()));
    if (!ctx) throw std::runtime_error("EVP_KDF_CTX_new failed");

    // Tham so rong (salt/info) phai bi BO QUA, khong duoc truyen con tro null:
    // OpenSSL moi tu choi octet_string co data == nullptr.
    // RFC 5869: salt rong tuong duong salt = HashLen byte 0, info rong hop le.
    char digest[] = "SHA256";
    int mode = EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND;
    OSSL_PARAM params[6];
    std::size_t n = 0;
    params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
    params[n++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    static const std::uint8_t kZero = 0;
    params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
        const_cast<std::uint8_t*>(ikm.empty() ? &kZero : ikm.data()), ikm.size());
    if (!salt.empty())
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
            const_cast<std::uint8_t*>(salt.data()), salt.size());
    if (!info.empty())
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
            const_cast<std::uint8_t*>(info.data()), info.size());
    params[n] = OSSL_PARAM_construct_end();

    SecureBytes out(out_len);
    if (EVP_KDF_derive(ctx.get(), out.data(), out.size(), params) != 1)
        throw std::runtime_error("HKDF derive failed");
    return out;
}

}
