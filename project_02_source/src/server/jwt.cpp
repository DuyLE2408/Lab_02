#include "server/jwt.hpp"
#include <openssl/evp.h>
#include <chrono>
#include <mutex>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <vector>
#include "common/base64url.hpp"
#include "common/hex.hpp"
#include "common/random.hpp"

namespace sn {

namespace {
constexpr std::size_t kMaxJwtLen = 4096;
constexpr std::size_t kEd25519SigLen = 64;
constexpr std::int64_t kMaxClockSkewSec = 30;
constexpr std::size_t kPruneThreshold = 1024;

struct MdCtxDeleter { void operator()(EVP_MD_CTX* p) const { EVP_MD_CTX_free(p); } };
struct PKeyCtxDeleter { void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); } };

std::string_view token_type_str(TokenType t) noexcept {
    return t == TokenType::Access ? "access" : "refresh";
}
} // namespace

// ---------------- RevocationCache ----------------

void RevocationCache::revoke(const std::string& jti, std::int64_t exp_unix, std::int64_t now_unix) {
    if (jti.empty()) return;
    const std::int64_t now = now_unix > 0 ? now_unix : JwtManager::now_unix();
    if (exp_unix <= now) return;  // token da het han san, khong can luu

    std::unique_lock lock(mtx_);
    revoked_[jti] = exp_unix;
    if (revoked_.size() >= kPruneThreshold) {
        for (auto it = revoked_.begin(); it != revoked_.end();) {
            if (it->second <= now) it = revoked_.erase(it);
            else ++it;
        }
    }
}

bool RevocationCache::is_revoked(const std::string& jti, std::int64_t now_unix) const {
    const std::int64_t now = now_unix > 0 ? now_unix : JwtManager::now_unix();
    std::shared_lock lock(mtx_);
    auto it = revoked_.find(jti);
    if (it == revoked_.end()) return false;
    return it->second > now;
}

std::size_t RevocationCache::prune(std::int64_t now_unix) {
    const std::int64_t now = now_unix > 0 ? now_unix : JwtManager::now_unix();
    std::unique_lock lock(mtx_);
    std::size_t removed = 0;
    for (auto it = revoked_.begin(); it != revoked_.end();) {
        if (it->second <= now) {
            it = revoked_.erase(it);
            ++removed;
        } else {
            ++it;
        }
    }
    return removed;
}

std::size_t RevocationCache::size() const {
    std::shared_lock lock(mtx_);
    return revoked_.size();
}

// ---------------- JwtManager ----------------

void JwtManager::PKeyDeleter::operator()(EVP_PKEY* p) const {
    EVP_PKEY_free(p);
}

JwtManager::JwtManager(std::unique_ptr<EVP_PKEY, PKeyDeleter> key,
                       std::int64_t access_ttl,
                       std::int64_t refresh_ttl)
    : pkey_(std::move(key)),
      access_ttl_(access_ttl),
      refresh_ttl_(refresh_ttl),
      revocation_(std::make_unique<RevocationCache>()) {}

JwtManager::JwtManager(JwtManager&&) noexcept = default;
JwtManager& JwtManager::operator=(JwtManager&&) noexcept = default;
JwtManager::~JwtManager() = default;

std::int64_t JwtManager::now_unix() noexcept {
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

JwtManager JwtManager::generate(std::int64_t access_ttl_sec, std::int64_t refresh_ttl_sec) {
    std::unique_ptr<EVP_PKEY_CTX, PKeyCtxDeleter> pctx(
        EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
    if (!pctx || EVP_PKEY_keygen_init(pctx.get()) != 1)
        throw std::runtime_error("Ed25519 keygen init failed");

    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen(pctx.get(), &raw) != 1 || !raw)
        throw std::runtime_error("Ed25519 keygen failed");

    return JwtManager(std::unique_ptr<EVP_PKEY, PKeyDeleter>(raw), access_ttl_sec, refresh_ttl_sec);
}

JwtManager JwtManager::from_private_seed(std::span<const std::uint8_t> seed_32b,
                                         std::int64_t access_ttl_sec,
                                         std::int64_t refresh_ttl_sec) {
    if (seed_32b.size() != 32)
        throw std::invalid_argument("Ed25519 private seed must be 32 bytes");
    EVP_PKEY* raw = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_ED25519, nullptr, seed_32b.data(), seed_32b.size());
    if (!raw) throw std::runtime_error("EVP_PKEY_new_raw_private_key(ED25519) failed");
    return JwtManager(std::unique_ptr<EVP_PKEY, PKeyDeleter>(raw), access_ttl_sec, refresh_ttl_sec);
}

std::string JwtManager::sign(std::int64_t user_id,
                             std::string_view username,
                             TokenType type,
                             std::int64_t ttl_override,
                             std::int64_t now_override) const {
    const std::int64_t now = now_override > 0 ? now_override : now_unix();
    const std::int64_t ttl = ttl_override > 0
                                 ? ttl_override
                                 : (type == TokenType::Access ? access_ttl_ : refresh_ttl_);
    const std::string jti = to_hex(random_bytes(16));

    // Header co dinh alg=EdDSA, typ=JWT
    static constexpr std::string_view kHeaderJson = R"({"alg":"EdDSA","typ":"JWT"})";
    const std::string header_b64 = base64url_encode(kHeaderJson);

    nlohmann::json payload = {
        {"sub", user_id},
        {"usr", username},
        {"jti", jti},
        {"iat", now},
        {"exp", now + ttl},
        {"type", token_type_str(type)}
    };
    const std::string payload_b64 = base64url_encode(payload.dump());

    std::string signing_input;
    signing_input.reserve(header_b64.size() + 1 + payload_b64.size());
    signing_input.append(header_b64);
    signing_input.push_back('.');
    signing_input.append(payload_b64);

    std::unique_ptr<EVP_MD_CTX, MdCtxDeleter> mctx(EVP_MD_CTX_new());
    if (!mctx) throw std::runtime_error("EVP_MD_CTX_new failed");
    // PureEdDSA (Ed25519): md phai la nullptr
    if (EVP_DigestSignInit_ex(mctx.get(), nullptr, nullptr, nullptr, nullptr, pkey_.get(), nullptr) != 1)
        throw std::runtime_error("EVP_DigestSignInit_ex(Ed25519) failed");

    std::size_t sig_len = kEd25519SigLen;
    std::array<std::uint8_t, kEd25519SigLen> sig{};
    if (EVP_DigestSign(mctx.get(),
                       sig.data(), &sig_len,
                       reinterpret_cast<const std::uint8_t*>(signing_input.data()),
                       signing_input.size()) != 1 ||
        sig_len != kEd25519SigLen) {
        throw std::runtime_error("EVP_DigestSign(Ed25519) failed");
    }

    std::string token;
    token.reserve(signing_input.size() + 1 + 86);
    token.append(signing_input);
    token.push_back('.');
    token.append(base64url_encode(sig));
    return token;
}

std::optional<JwtClaims> JwtManager::verify(std::string_view token,
                                            TokenType expected_type,
                                            std::int64_t now_override) const {
    if (token.empty() || token.size() > kMaxJwtLen) return std::nullopt;

    const std::size_t dot1 = token.find('.');
    if (dot1 == std::string_view::npos) return std::nullopt;
    const std::size_t dot2 = token.find('.', dot1 + 1);
    if (dot2 == std::string_view::npos) return std::nullopt;
    if (token.find('.', dot2 + 1) != std::string_view::npos) return std::nullopt;  // nhieu hon 3 phan

    const std::string_view header_b64 = token.substr(0, dot1);
    const std::string_view payload_b64 = token.substr(dot1 + 1, dot2 - dot1 - 1);
    const std::string_view sig_b64 = token.substr(dot2 + 1);
    const std::string_view signing_input = token.substr(0, dot2);

    // 1. Kiem tra header: BAT BUOC alg=="EdDSA" & typ=="JWT" (chong alg:none & HS256 confusion)
    const auto header_bytes = base64url_decode(header_b64);
    if (!header_bytes) return std::nullopt;
    try {
        const auto hdr = nlohmann::json::parse(header_bytes->begin(), header_bytes->end());
        if (!hdr.is_object()) return std::nullopt;
        if (!hdr.contains("alg") || !hdr["alg"].is_string() || hdr["alg"].get<std::string>() != "EdDSA")
            return std::nullopt;
        if (!hdr.contains("typ") || !hdr["typ"].is_string() || hdr["typ"].get<std::string>() != "JWT")
            return std::nullopt;
    } catch (const nlohmann::json::exception&) {
        return std::nullopt;
    }

    // 2. Xac thuc chu ky Ed25519 truoc khi tin tuong payload
    const auto sig_bytes = base64url_decode(sig_b64);
    if (!sig_bytes || sig_bytes->size() != kEd25519SigLen) return std::nullopt;

    std::unique_ptr<EVP_MD_CTX, MdCtxDeleter> mctx(EVP_MD_CTX_new());
    if (!mctx) return std::nullopt;
    if (EVP_DigestVerifyInit_ex(mctx.get(), nullptr, nullptr, nullptr, nullptr, pkey_.get(), nullptr) != 1)
        return std::nullopt;

    const int ok = EVP_DigestVerify(
        mctx.get(),
        sig_bytes->data(), sig_bytes->size(),
        reinterpret_cast<const std::uint8_t*>(signing_input.data()),
        signing_input.size());
    if (ok != 1) return std::nullopt;

    // 3. Parse payload & kiem tra claims
    const auto payload_bytes = base64url_decode(payload_b64);
    if (!payload_bytes) return std::nullopt;

    JwtClaims claims;
    try {
        const auto pl = nlohmann::json::parse(payload_bytes->begin(), payload_bytes->end());
        if (!pl.is_object()) return std::nullopt;
        if (!pl.contains("sub") || !pl["sub"].is_number_integer()) return std::nullopt;
        if (!pl.contains("usr") || !pl["usr"].is_string()) return std::nullopt;
        if (!pl.contains("jti") || !pl["jti"].is_string()) return std::nullopt;
        if (!pl.contains("iat") || !pl["iat"].is_number_integer()) return std::nullopt;
        if (!pl.contains("exp") || !pl["exp"].is_number_integer()) return std::nullopt;
        if (!pl.contains("type") || !pl["type"].is_string()) return std::nullopt;

        const std::string t = pl["type"].get<std::string>();
        if (t != token_type_str(expected_type)) return std::nullopt;

        claims.user_id = pl["sub"].get<std::int64_t>();
        claims.username = pl["usr"].get<std::string>();
        claims.jti = pl["jti"].get<std::string>();
        claims.iat = pl["iat"].get<std::int64_t>();
        claims.exp = pl["exp"].get<std::int64_t>();
        claims.type = expected_type;
    } catch (const nlohmann::json::exception&) {
        return std::nullopt;
    }

    if (claims.user_id <= 0 || claims.jti.empty()) return std::nullopt;

    // 4. Kiem tra han dung (exp/iat) va RevocationCache tren RAM
    const std::int64_t now = now_override > 0 ? now_override : now_unix();
    if (claims.exp <= now) return std::nullopt;
    if (claims.iat > now + kMaxClockSkewSec) return std::nullopt;
    if (revocation_ && revocation_->is_revoked(claims.jti, now)) return std::nullopt;

    return claims;
}

void JwtManager::revoke(const JwtClaims& claims, std::int64_t now_override) {
    if (revocation_) revocation_->revoke(claims.jti, claims.exp, now_override);
}

void JwtManager::revoke_jti(const std::string& jti, std::int64_t exp_unix, std::int64_t now_override) {
    if (revocation_) revocation_->revoke(jti, exp_unix, now_override);
}

std::size_t JwtManager::prune_revoked(std::int64_t now_override) {
    return revocation_ ? revocation_->prune(now_override) : 0;
}

} // namespace sn
