#pragma once
// ============================================================================
// url_share.hpp — TV4: Zero-Knowledge Temporary URL Engine & Stateless HMAC
// ============================================================================
// Cai dat Trick 4.1 trong Ke hoach Lab 02:
//   - Cau truc URL:
//       https://<host>:<port>/s/<share_id>.<exp_unix>.<flags>.<hmac_sig>#<url_key_b64url>
//   - Theo RFC 3986, phan #<url_key_b64url> KHONG BAO GIO duoc gui len Server
//     hay ghi vao HTTP access log (CLI tu tach cuc bo).
//   - Phia Server: Stateless HMAC-SHA256 Pre-Filter O(1) tren RAM su dung
//     CRYPTO_memcmp() — chan dung link gia mao (403) va link het han (410)
//     trong vai microsecond ma khong ton 1 truy van SQLite.
//   - Boc khoa DEK bang url_key (AES-256-GCM) kem AAD = share_id || expires_at
//     chong server hoac ke tan cong trao doi metadata / gia han trai phep.
// ============================================================================
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "common/secure_bytes.hpp"

namespace sn {

inline constexpr std::size_t kUrlKeyLen = 32;       // 256-bit url_key trong #fragment
inline constexpr std::size_t kUrlHmacKeyLen = 32;   // 256-bit key ky HMAC token tren server
inline constexpr std::size_t kUrlHmacSigLen = 32;   // 256-bit HMAC-SHA256 tag

inline constexpr std::uint32_t kUrlFlagNone = 0u;
inline constexpr std::uint32_t kUrlFlagRequireAuth = 1u << 0;

// Dan xuat khoa ky HMAC URL doc lap tu Server Pepper bang HKDF-SHA256 (Domain Separation).
SecureBytes derive_url_hmac_key(std::span<const std::uint8_t> server_pepper);

// Kiem tra cu phap share_id hop le cho URL (3..64 ky tu [A-Za-z0-9_-], khong dung tu khoa route).
bool is_valid_url_share_id(std::string_view share_id) noexcept;

enum class UrlTokenStatus {
    Valid,       // HMAC hop le va chua het han
    Malformed,   // Sai cu phap / ky tu / base64url -> HTTP 403
    InvalidMac,  // Sai chu ky HMAC (bi sua share_id, exp, flags hoac sig) -> HTTP 403
    Expired      // Chu ky hop le nhung now_unix >= expires_at -> HTTP 410 Gone
};

struct ParsedUrlToken {
    std::string share_id;
    std::int64_t expires_at = 0;
    std::uint32_t flags = 0;

    bool require_auth() const noexcept { return (flags & kUrlFlagRequireAuth) != 0; }
};

struct UrlTokenVerifyResult {
    UrlTokenStatus status = UrlTokenStatus::Malformed;
    ParsedUrlToken token;
};

// Phia Server: ky token <share_id>.<exp_unix>.<flags>.<base64url(HMAC-SHA256)>.
std::string sign_url_token(std::span<const std::uint8_t> hmac_key,
                           std::string_view share_id,
                           std::int64_t expires_at,
                           std::uint32_t flags = kUrlFlagNone);

// Phia Server: Stateless HMAC Pre-Filter O(1) tren RAM (0 truy van SQLite).
// Kiem tra cu phap -> verify HMAC bang CRYPTO_memcmp -> kiem tra now_unix >= expires_at.
UrlTokenVerifyResult verify_url_token(std::span<const std::uint8_t> hmac_key,
                                      std::string_view token_str,
                                      std::int64_t now_unix);

// Phia Client: tach metadata (share_id, expires_at, flags) tu token ma khong can server HMAC key.
// Chi dung de dung AAD va kiem tra cheo voi response headers; server van xac thuc HMAC.
std::optional<ParsedUrlToken> parse_url_token_unverified(std::string_view token_str);

// Xay dung AAD chuan cho AES-256-GCM wrap DEK: "url-share-v1|" || share_id || '\0' || u64_be(expires_at).
std::vector<std::uint8_t> build_url_wrap_aad(std::string_view share_id,
                                             std::int64_t expires_at);

// Boc DEK (32B) bang url_key (32B) voi AAD rang buoc share_id va expires_at.
// Tra ve 60 byte: nonce(12) || ct(32) || tag(16).
std::vector<std::uint8_t> wrap_dek_for_url(std::span<const std::uint8_t> url_key,
                                           std::span<const std::uint8_t> dek,
                                           std::string_view share_id,
                                           std::int64_t expires_at);

// Mo boc DEK (32B) vao SecureBytes. Nem AuthError neu sai url_key, share_id, expires_at hoac bi sua.
SecureBytes unwrap_dek_from_url(std::span<const std::uint8_t> url_key,
                                std::span<const std::uint8_t> wrapped_dek,
                                std::string_view share_id,
                                std::int64_t expires_at);

struct ParsedShareUrl {
    std::string scheme;         // "https" hoac "http"
    std::string host;
    int port = 8443;
    std::string token;          // phan sau /s/ va truoc # (KHONG chua #url_key)
    SecureBytes url_key;        // 32B giai ma tu #<url_key_b64url> (giu cuc bo tren RAM)
    ParsedUrlToken parsed_token;
};

// Ghep URL hoan chinh cuc bo tren Client: https://<host>:<port>/s/<token>#<b64url(url_key)>.
std::string build_temp_share_url(std::string_view host,
                                 int port,
                                 std::string_view token,
                                 std::span<const std::uint8_t> url_key);

// Tach URL cuc bo tren Client (giu #url_key lai trong RAM, khong bao gio gui qua HTTP).
// Nem std::invalid_argument neu URL sai dinh dang hoac thieu/sai #key.
ParsedShareUrl parse_temp_share_url(std::string_view full_url);

// Phan tich chuoi thoi luong cho CLI --ttl: ho tro "3600", "2s", "10m", "1h", "24h", "7d", "1h30m".
// Tra ve so giay duong, hoac std::nullopt neu khong hop le.
std::optional<std::int64_t> parse_duration_seconds(std::string_view spec);

} // namespace sn
