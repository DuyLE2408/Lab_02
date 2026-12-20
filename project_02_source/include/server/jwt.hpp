#pragma once
// Stateless Ed25519 JWT (RFC 8037) + In-Memory TTL Revocation Cache (Trick 2.2 - TV2).
// - Hardcode duy nhat alg="EdDSA" (mien nhiem alg:none va nham lan HS256/RS256).
// - Verify 100% tren RAM (0 DB read).
// - Ho tro logout tuc thi va refresh token rotation qua RevocationCache (std::shared_mutex).
#include <cstdint>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>

typedef struct evp_pkey_st EVP_PKEY;

namespace sn {

enum class TokenType {
    Access,
    Refresh
};

struct JwtClaims {
    std::int64_t user_id = 0;
    std::string username;
    std::string jti;
    std::int64_t iat = 0;
    std::int64_t exp = 0;
    TokenType type = TokenType::Access;
};

// Bo nho dem thu hoi token (jti -> exp_unix) bao ve boi std::shared_mutex.
// Doc da luong khong chan nhau; tu dong don entry het han.
class RevocationCache {
public:
    void revoke(const std::string& jti, std::int64_t exp_unix, std::int64_t now_unix = 0);
    bool is_revoked(const std::string& jti, std::int64_t now_unix = 0) const;
    std::size_t prune(std::int64_t now_unix = 0);
    std::size_t size() const;

private:
    mutable std::shared_mutex mtx_;
    std::unordered_map<std::string, std::int64_t> revoked_;
};

class JwtManager {
public:
    // Sinh cap khoa Ed25519 moi trong RAM (dung cho test hoac khoi dong nhanh).
    static JwtManager generate(std::int64_t access_ttl_sec = 900,
                               std::int64_t refresh_ttl_sec = 7 * 24 * 3600);

    // Khoi tao tu 32-byte raw private key seed Ed25519 (de giu phien khi restart server).
    static JwtManager from_private_seed(std::span<const std::uint8_t> seed_32b,
                                        std::int64_t access_ttl_sec = 900,
                                        std::int64_t refresh_ttl_sec = 7 * 24 * 3600);

    JwtManager(JwtManager&&) noexcept;
    JwtManager& operator=(JwtManager&&) noexcept;
    ~JwtManager();

    JwtManager(const JwtManager&) = delete;
    JwtManager& operator=(const JwtManager&) = delete;

    // Ky JWT voi header {"alg":"EdDSA","typ":"JWT"}.
    std::string sign(std::int64_t user_id,
                     std::string_view username,
                     TokenType type,
                     std::int64_t ttl_override = 0,
                     std::int64_t now_override = 0) const;

    // Verify chu ky Ed25519, kiem tra alg=="EdDSA", kiem tra exp/iat, type va RevocationCache.
    // Tra ve std::nullopt neu bat ky kiem tra nao that bai.
    std::optional<JwtClaims> verify(std::string_view token,
                                    TokenType expected_type = TokenType::Access,
                                    std::int64_t now_override = 0) const;

    void revoke(const JwtClaims& claims, std::int64_t now_override = 0);
    void revoke_jti(const std::string& jti, std::int64_t exp_unix, std::int64_t now_override = 0);
    std::size_t prune_revoked(std::int64_t now_override = 0);

    std::int64_t access_ttl() const noexcept { return access_ttl_; }
    std::int64_t refresh_ttl() const noexcept { return refresh_ttl_; }

    static std::int64_t now_unix() noexcept;

private:
    struct PKeyDeleter { void operator()(EVP_PKEY* p) const; };
    JwtManager(std::unique_ptr<EVP_PKEY, PKeyDeleter> key,
               std::int64_t access_ttl,
               std::int64_t refresh_ttl);

    std::unique_ptr<EVP_PKEY, PKeyDeleter> pkey_;
    std::int64_t access_ttl_;
    std::int64_t refresh_ttl_;
    std::unique_ptr<RevocationCache> revocation_;
};

} // namespace sn
