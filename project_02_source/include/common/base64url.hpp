#pragma once
// Base64URL khong padding '=' theo RFC 4648 muc 5.
// Dung chung cho Ed25519 JWT (TV2) va Temporary URL / Fragment #key (TV4).
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sn {

inline std::string base64url_encode(std::span<const std::uint8_t> data) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((data.size() * 4 + 2) / 3);

    std::size_t i = 0;
    while (i + 3 <= data.size()) {
        const std::uint32_t v = (static_cast<std::uint32_t>(data[i]) << 16) |
                                (static_cast<std::uint32_t>(data[i + 1]) << 8) |
                                static_cast<std::uint32_t>(data[i + 2]);
        out.push_back(kAlphabet[(v >> 18) & 0x3Fu]);
        out.push_back(kAlphabet[(v >> 12) & 0x3Fu]);
        out.push_back(kAlphabet[(v >> 6) & 0x3Fu]);
        out.push_back(kAlphabet[v & 0x3Fu]);
        i += 3;
    }

    const std::size_t rem = data.size() - i;
    if (rem == 1) {
        const std::uint32_t v = static_cast<std::uint32_t>(data[i]) << 16;
        out.push_back(kAlphabet[(v >> 18) & 0x3Fu]);
        out.push_back(kAlphabet[(v >> 12) & 0x3Fu]);
    } else if (rem == 2) {
        const std::uint32_t v = (static_cast<std::uint32_t>(data[i]) << 16) |
                                (static_cast<std::uint32_t>(data[i + 1]) << 8);
        out.push_back(kAlphabet[(v >> 18) & 0x3Fu]);
        out.push_back(kAlphabet[(v >> 12) & 0x3Fu]);
        out.push_back(kAlphabet[(v >> 6) & 0x3Fu]);
    }
    return out;
}

inline std::string base64url_encode(std::string_view text) {
    return base64url_encode(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(text.data()), text.size()));
}

inline std::optional<std::vector<std::uint8_t>> base64url_decode(std::string_view encoded) {
    if (encoded.empty()) return std::vector<std::uint8_t>{};
    if (encoded.size() % 4 == 1) return std::nullopt;  // do dai bat hop le

    auto decode_char = [](unsigned char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '-') return 62;
        if (c == '_') return 63;
        return -1;
    };

    const std::size_t full_groups = encoded.size() / 4;
    const std::size_t rem = encoded.size() % 4;
    std::vector<std::uint8_t> out;
    out.reserve(full_groups * 3 + (rem ? rem - 1 : 0));

    for (std::size_t g = 0; g < full_groups; ++g) {
        const int a = decode_char(static_cast<unsigned char>(encoded[g * 4 + 0]));
        const int b = decode_char(static_cast<unsigned char>(encoded[g * 4 + 1]));
        const int c = decode_char(static_cast<unsigned char>(encoded[g * 4 + 2]));
        const int d = decode_char(static_cast<unsigned char>(encoded[g * 4 + 3]));
        if (a < 0 || b < 0 || c < 0 || d < 0) return std::nullopt;

        const std::uint32_t v = (static_cast<std::uint32_t>(a) << 18) |
                                (static_cast<std::uint32_t>(b) << 12) |
                                (static_cast<std::uint32_t>(c) << 6) |
                                static_cast<std::uint32_t>(d);
        out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFFu));
        out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFu));
        out.push_back(static_cast<std::uint8_t>(v & 0xFFu));
    }

    const std::size_t tail = full_groups * 4;
    if (rem == 2) {
        const int a = decode_char(static_cast<unsigned char>(encoded[tail + 0]));
        const int b = decode_char(static_cast<unsigned char>(encoded[tail + 1]));
        if (a < 0 || b < 0) return std::nullopt;
        // Kiem tra 4 bit duoi phai bang 0 (chong malleability / non-canonical encoding)
        if ((b & 0x0F) != 0) return std::nullopt;
        out.push_back(static_cast<std::uint8_t>((a << 2) | (b >> 4)));
    } else if (rem == 3) {
        const int a = decode_char(static_cast<unsigned char>(encoded[tail + 0]));
        const int b = decode_char(static_cast<unsigned char>(encoded[tail + 1]));
        const int c = decode_char(static_cast<unsigned char>(encoded[tail + 2]));
        if (a < 0 || b < 0 || c < 0) return std::nullopt;
        // Kiem tra 2 bit duoi phai bang 0
        if ((c & 0x03) != 0) return std::nullopt;
        out.push_back(static_cast<std::uint8_t>((a << 2) | (b >> 4)));
        out.push_back(static_cast<std::uint8_t>(((b & 0x0F) << 4) | (c >> 2)));
    }

    return out;
}

} // namespace sn
