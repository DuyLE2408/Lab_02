#include "common/url_share.hpp"

#include <openssl/crypto.h>
#include <algorithm>
#include <cctype>
#include <charconv>
#include <limits>
#include <stdexcept>

#include "common/aes_gcm.hpp"
#include "common/base64url.hpp"
#include "common/hkdf.hpp"
#include "common/hmac.hpp"

namespace sn {

namespace {

std::span<const std::uint8_t> as_bytes(std::string_view s) noexcept {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

std::string build_token_mac_input(std::string_view share_id,
                                  std::string_view exp_str,
                                  std::string_view flags_str) {
    // Domain-separated canonical signing input: "url-tok-v1|<share_id>|<exp>|<flags>"
    std::string msg;
    msg.reserve(11 + share_id.size() + 1 + exp_str.size() + 1 + flags_str.size());
    msg.append("url-tok-v1|");
    msg.append(share_id);
    msg.push_back('|');
    msg.append(exp_str);
    msg.push_back('|');
    msg.append(flags_str);
    return msg;
}

bool parse_strict_i64(std::string_view s, std::int64_t& out) noexcept {
    if (s.empty() || s.size() > 19) return false;
    for (unsigned char c : s) {
        if (!std::isdigit(c)) return false;
    }
    if (s.size() > 1 && s[0] == '0') return false;  // khong cho phep leading zero non-canonical
    std::int64_t val = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), val);
    if (ec != std::errc{} || ptr != s.data() + s.size()) return false;
    out = val;
    return true;
}

bool parse_strict_u32(std::string_view s, std::uint32_t& out) noexcept {
    if (s.empty() || s.size() > 10) return false;
    for (unsigned char c : s) {
        if (!std::isdigit(c)) return false;
    }
    if (s.size() > 1 && s[0] == '0') return false;
    std::uint32_t val = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), val);
    if (ec != std::errc{} || ptr != s.data() + s.size()) return false;
    out = val;
    return true;
}

struct SplitTokenParts {
    std::string_view share_id;
    std::string_view exp_str;
    std::string_view flags_str;
    std::string_view sig_b64;
};

bool split_token(std::string_view token_str, SplitTokenParts& parts) noexcept {
    if (token_str.empty() || token_str.size() > 256) return false;

    const std::size_t d1 = token_str.find('.');
    if (d1 == std::string_view::npos) return false;
    const std::size_t d2 = token_str.find('.', d1 + 1);
    if (d2 == std::string_view::npos) return false;
    const std::size_t d3 = token_str.find('.', d2 + 1);
    if (d3 == std::string_view::npos) return false;
    if (token_str.find('.', d3 + 1) != std::string_view::npos) return false;

    parts.share_id = token_str.substr(0, d1);
    parts.exp_str = token_str.substr(d1 + 1, d2 - d1 - 1);
    parts.flags_str = token_str.substr(d2 + 1, d3 - d2 - 1);
    parts.sig_b64 = token_str.substr(d3 + 1);
    return !parts.share_id.empty() && !parts.exp_str.empty() &&
           !parts.flags_str.empty() && !parts.sig_b64.empty();
}

} // namespace

SecureBytes derive_url_hmac_key(std::span<const std::uint8_t> server_pepper) {
    if (server_pepper.size() != kUrlHmacKeyLen) {
        throw std::invalid_argument("derive_url_hmac_key: server_pepper must be 32 bytes");
    }
    return hkdf_sha256(server_pepper, {}, as_bytes("secnote-url-token-hmac-v1"), kUrlHmacKeyLen);
}

bool is_valid_url_share_id(std::string_view share_id) noexcept {
    if (share_id.size() < 3 || share_id.size() > 64) return false;
    if (share_id == "received" || share_id == "mine" || share_id == "url" || share_id == "e2ee") {
        return false;
    }
    return std::all_of(share_id.begin(), share_id.end(), [](unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9') || c == '_' || c == '-';
    });
}

std::string sign_url_token(std::span<const std::uint8_t> hmac_key,
                           std::string_view share_id,
                           std::int64_t expires_at,
                           std::uint32_t flags) {
    if (hmac_key.size() != kUrlHmacKeyLen) {
        throw std::invalid_argument("sign_url_token: hmac_key must be 32 bytes");
    }
    if (!is_valid_url_share_id(share_id)) {
        throw std::invalid_argument("sign_url_token: invalid share_id");
    }
    if (expires_at <= 0) {
        throw std::invalid_argument("sign_url_token: expires_at must be positive");
    }

    const std::string exp_str = std::to_string(expires_at);
    const std::string flags_str = std::to_string(flags);
    const std::string mac_input = build_token_mac_input(share_id, exp_str, flags_str);
    const auto mac = hmac_sha256(hmac_key, mac_input);
    const std::string sig_b64 = base64url_encode(mac);

    std::string token;
    token.reserve(share_id.size() + 1 + exp_str.size() + 1 + flags_str.size() + 1 + sig_b64.size());
    token.append(share_id);
    token.push_back('.');
    token.append(exp_str);
    token.push_back('.');
    token.append(flags_str);
    token.push_back('.');
    token.append(sig_b64);
    return token;
}

UrlTokenVerifyResult verify_url_token(std::span<const std::uint8_t> hmac_key,
                                      std::string_view token_str,
                                      std::int64_t now_unix) {
    UrlTokenVerifyResult out;
    if (hmac_key.size() != kUrlHmacKeyLen) {
        out.status = UrlTokenStatus::Malformed;
        return out;
    }

    SplitTokenParts parts;
    if (!split_token(token_str, parts)) {
        out.status = UrlTokenStatus::Malformed;
        return out;
    }
    if (!is_valid_url_share_id(parts.share_id)) {
        out.status = UrlTokenStatus::Malformed;
        return out;
    }

    std::int64_t expires_at = 0;
    std::uint32_t flags = 0;
    if (!parse_strict_i64(parts.exp_str, expires_at) || expires_at <= 0 ||
        !parse_strict_u32(parts.flags_str, flags)) {
        out.status = UrlTokenStatus::Malformed;
        return out;
    }

    const auto decoded_sig = base64url_decode(parts.sig_b64);
    if (!decoded_sig || decoded_sig->size() != kUrlHmacSigLen) {
        out.status = UrlTokenStatus::Malformed;
        return out;
    }

    // Verify HMAC-SHA256 bang CRYPTO_memcmp() truoc khi tin tuong expires_at hoac flags.
    // Neu ke tan cong sua exp_unix -> bi chan ngay tai day (403 Forbidden), 0 truy van DB.
    const std::string mac_input = build_token_mac_input(parts.share_id, parts.exp_str, parts.flags_str);
    const auto expected_mac = hmac_sha256(hmac_key, mac_input);
    if (!constant_time_eq(*decoded_sig, expected_mac)) {
        out.status = UrlTokenStatus::InvalidMac;
        return out;
    }

    out.token.share_id = std::string(parts.share_id);
    out.token.expires_at = expires_at;
    out.token.flags = flags;

    // Chu ky hop le: kiem tra han dung tren RAM (0 truy van DB).
    if (now_unix >= expires_at) {
        out.status = UrlTokenStatus::Expired;
        return out;
    }

    out.status = UrlTokenStatus::Valid;
    return out;
}

std::optional<ParsedUrlToken> parse_url_token_unverified(std::string_view token_str) {
    SplitTokenParts parts;
    if (!split_token(token_str, parts)) return std::nullopt;
    if (!is_valid_url_share_id(parts.share_id)) return std::nullopt;

    std::int64_t expires_at = 0;
    std::uint32_t flags = 0;
    if (!parse_strict_i64(parts.exp_str, expires_at) || expires_at <= 0 ||
        !parse_strict_u32(parts.flags_str, flags)) {
        return std::nullopt;
    }
    const auto decoded_sig = base64url_decode(parts.sig_b64);
    if (!decoded_sig || decoded_sig->size() != kUrlHmacSigLen) {
        return std::nullopt;
    }

    ParsedUrlToken tok;
    tok.share_id = std::string(parts.share_id);
    tok.expires_at = expires_at;
    tok.flags = flags;
    return tok;
}

std::vector<std::uint8_t> build_url_wrap_aad(std::string_view share_id,
                                             std::int64_t expires_at) {
    std::vector<std::uint8_t> aad;
    static constexpr std::string_view kPrefix = "url-share-v1|";
    aad.reserve(kPrefix.size() + share_id.size() + 1 + 8);
    aad.insert(aad.end(), kPrefix.begin(), kPrefix.end());
    aad.insert(aad.end(), share_id.begin(), share_id.end());
    aad.push_back(0x00);
    const std::uint64_t exp_u64 = static_cast<std::uint64_t>(expires_at);
    for (int i = 7; i >= 0; --i) {
        aad.push_back(static_cast<std::uint8_t>((exp_u64 >> (8 * i)) & 0xFFu));
    }
    return aad;
}

std::vector<std::uint8_t> wrap_dek_for_url(std::span<const std::uint8_t> url_key,
                                           std::span<const std::uint8_t> dek,
                                           std::string_view share_id,
                                           std::int64_t expires_at) {
    if (url_key.size() != kUrlKeyLen) {
        throw std::invalid_argument("wrap_dek_for_url: url_key must be 32 bytes");
    }
    if (dek.size() != kAesKeyLen) {
        throw std::invalid_argument("wrap_dek_for_url: dek must be 32 bytes");
    }
    const auto aad = build_url_wrap_aad(share_id, expires_at);
    return wrap_key(url_key, aad, dek);
}

SecureBytes unwrap_dek_from_url(std::span<const std::uint8_t> url_key,
                                std::span<const std::uint8_t> wrapped_dek,
                                std::string_view share_id,
                                std::int64_t expires_at) {
    if (url_key.size() != kUrlKeyLen) {
        throw std::invalid_argument("unwrap_dek_from_url: url_key must be 32 bytes");
    }
    const auto aad = build_url_wrap_aad(share_id, expires_at);
    auto raw = unwrap_key(url_key, aad, wrapped_dek);
    if (raw.size() != kAesKeyLen) {
        if (!raw.empty()) OPENSSL_cleanse(raw.data(), raw.size());
        throw AuthError("unwrap_dek_from_url: unexpected DEK length");
    }
    SecureBytes out(raw);
    OPENSSL_cleanse(raw.data(), raw.size());
    return out;
}

std::string build_temp_share_url(std::string_view host,
                                 int port,
                                 std::string_view token,
                                 std::span<const std::uint8_t> url_key) {
    if (host.empty()) throw std::invalid_argument("build_temp_share_url: empty host");
    if (port <= 0 || port > 65535) throw std::invalid_argument("build_temp_share_url: invalid port");
    if (token.empty()) throw std::invalid_argument("build_temp_share_url: empty token");
    if (url_key.size() != kUrlKeyLen) {
        throw std::invalid_argument("build_temp_share_url: url_key must be 32 bytes");
    }

    const std::string key_b64 = base64url_encode(url_key);
    std::string url;
    url.reserve(8 + host.size() + 7 + 3 + token.size() + 1 + key_b64.size());
    url.append("https://");
    if (host.find(':') != std::string_view::npos && host.front() != '[') {
        url.push_back('[');
        url.append(host);
        url.push_back(']');
    } else {
        url.append(host);
    }
    url.push_back(':');
    url.append(std::to_string(port));
    url.append("/s/");
    url.append(token);
    url.push_back('#');
    url.append(key_b64);
    return url;
}

ParsedShareUrl parse_temp_share_url(std::string_view full_url) {
    // 1. Tach fragment #<url_key_b64url> cuc bo — KHONG BAO GIO gui len server
    const std::size_t hash_pos = full_url.find('#');
    if (hash_pos == std::string_view::npos) {
        throw std::invalid_argument("Temporary URL is missing #<url_key> fragment");
    }
    const std::string_view base_part = full_url.substr(0, hash_pos);
    const std::string_view frag_part = full_url.substr(hash_pos + 1);

    auto key_raw = base64url_decode(frag_part);
    if (!key_raw || key_raw->size() != kUrlKeyLen) {
        if (key_raw && !key_raw->empty()) OPENSSL_cleanse(key_raw->data(), key_raw->size());
        throw std::invalid_argument("Invalid #<url_key> fragment (expected 32-byte Base64URL key)");
    }

    ParsedShareUrl out;
    out.url_key = SecureBytes(*key_raw);
    OPENSSL_cleanse(key_raw->data(), key_raw->size());

    // 2. Parse scheme://host[:port]/s/<token>
    const std::size_t scheme_pos = base_part.find("://");
    if (scheme_pos == std::string_view::npos) {
        throw std::invalid_argument("Temporary URL must start with https://");
    }
    out.scheme = std::string(base_part.substr(0, scheme_pos));
    if (out.scheme != "https" && out.scheme != "http") {
        throw std::invalid_argument("Unsupported URL scheme: " + out.scheme);
    }

    const std::string_view rest = base_part.substr(scheme_pos + 3);
    const std::size_t slash_pos = rest.find('/');
    if (slash_pos == std::string_view::npos) {
        throw std::invalid_argument("Temporary URL missing /s/<token> path");
    }

    const std::string_view authority = rest.substr(0, slash_pos);
    std::string_view path = rest.substr(slash_pos);
    // Cat bo query string neu co (khong dung trong giao thuc)
    if (const std::size_t qpos = path.find('?'); qpos != std::string_view::npos) {
        path = path.substr(0, qpos);
    }

    if (authority.empty()) {
        throw std::invalid_argument("Temporary URL missing host");
    }

    if (authority.front() == '[') {
        // IPv6 literal: [::1]:8443
        const std::size_t close_br = authority.find(']');
        if (close_br == std::string_view::npos) {
            throw std::invalid_argument("Malformed IPv6 host in URL");
        }
        out.host = std::string(authority.substr(1, close_br - 1));
        if (close_br + 1 < authority.size()) {
            if (authority[close_br + 1] != ':') {
                throw std::invalid_argument("Malformed host:port in URL");
            }
            std::uint32_t port_u32 = 0;
            if (!parse_strict_u32(authority.substr(close_br + 2), port_u32) ||
                port_u32 == 0 || port_u32 > 65535) {
                throw std::invalid_argument("Invalid port in URL");
            }
            out.port = static_cast<int>(port_u32);
        } else {
            out.port = (out.scheme == "https") ? 443 : 80;
        }
    } else {
        const std::size_t colon_pos = authority.rfind(':');
        if (colon_pos != std::string_view::npos) {
            out.host = std::string(authority.substr(0, colon_pos));
            std::uint32_t port_u32 = 0;
            if (!parse_strict_u32(authority.substr(colon_pos + 1), port_u32) ||
                port_u32 == 0 || port_u32 > 65535) {
                throw std::invalid_argument("Invalid port in URL");
            }
            out.port = static_cast<int>(port_u32);
        } else {
            out.host = std::string(authority);
            out.port = (out.scheme == "https") ? 443 : 80;
        }
    }
    if (out.host.empty()) {
        throw std::invalid_argument("Empty host in URL");
    }

    static constexpr std::string_view kPathPrefix = "/s/";
    if (path.size() <= kPathPrefix.size() || path.substr(0, kPathPrefix.size()) != kPathPrefix) {
        throw std::invalid_argument("Temporary URL path must start with /s/");
    }

    out.token = std::string(path.substr(kPathPrefix.size()));
    auto parsed = parse_url_token_unverified(out.token);
    if (!parsed) {
        throw std::invalid_argument("Malformed share token in temporary URL");
    }
    out.parsed_token = std::move(*parsed);
    return out;
}

std::optional<std::int64_t> parse_duration_seconds(std::string_view spec) {
    if (spec.empty()) return std::nullopt;

    // Truong hop thuan so giay (tuong thich nguoc voi TV3 --ttl 3600)
    if (std::all_of(spec.begin(), spec.end(), [](unsigned char c) { return std::isdigit(c); })) {
        std::int64_t sec = 0;
        const auto [ptr, ec] = std::from_chars(spec.data(), spec.data() + spec.size(), sec);
        if (ec != std::errc{} || ptr != spec.data() + spec.size() || sec <= 0) return std::nullopt;
        return sec;
    }

    // Dinh dang chuoi co don vi: 2s, 10m, 1h, 24h, 7d, 1h30m
    std::int64_t total = 0;
    std::size_t i = 0;
    constexpr std::int64_t kMaxSec = 10LL * 365 * 24 * 3600;  // toi da 10 nam
    while (i < spec.size()) {
        const std::size_t num_start = i;
        while (i < spec.size() && std::isdigit(static_cast<unsigned char>(spec[i]))) ++i;
        if (i == num_start || i >= spec.size()) return std::nullopt;

        std::int64_t num = 0;
        const auto [ptr, ec] = std::from_chars(spec.data() + num_start, spec.data() + i, num);
        if (ec != std::errc{} || ptr != spec.data() + i || num < 0) return std::nullopt;

        const char unit = static_cast<char>(std::tolower(static_cast<unsigned char>(spec[i++])));
        std::int64_t mult = 0;
        switch (unit) {
            case 's': mult = 1; break;
            case 'm': mult = 60; break;
            case 'h': mult = 3600; break;
            case 'd': mult = 86400; break;
            default: return std::nullopt;
        }
        if (num > kMaxSec / mult) return std::nullopt;
        const std::int64_t part = num * mult;
        if (total > kMaxSec - part) return std::nullopt;
        total += part;
    }
    if (total <= 0) return std::nullopt;
    return total;
}

} // namespace sn
