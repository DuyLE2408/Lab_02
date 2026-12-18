#include "common/enc_format.hpp"
#include <algorithm>

namespace sn::enc {

void put_u16(std::vector<std::uint8_t>& v, std::uint16_t x) {
    v.push_back(static_cast<std::uint8_t>(x >> 8));
    v.push_back(static_cast<std::uint8_t>(x));
}
void put_u32(std::vector<std::uint8_t>& v, std::uint32_t x) {
    for (int s = 24; s >= 0; s -= 8) v.push_back(static_cast<std::uint8_t>(x >> s));
}
std::uint32_t get_u32(const std::uint8_t* p) {
    return (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) |
           (std::uint32_t(p[2]) << 8) | std::uint32_t(p[3]);
}
std::uint16_t get_u16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>((p[0] << 8) | p[1]);
}

HeaderBytes serialize_header(const Header& h) {
    HeaderBytes out{};
    std::copy(kMagic.begin(), kMagic.end(), out.begin());
    out[4] = h.version;
    out[5] = h.flags;
    out[6] = static_cast<std::uint8_t>(h.chunk_size >> 24);
    out[7] = static_cast<std::uint8_t>(h.chunk_size >> 16);
    out[8] = static_cast<std::uint8_t>(h.chunk_size >> 8);
    out[9] = static_cast<std::uint8_t>(h.chunk_size);
    std::copy(h.base_nonce.begin(), h.base_nonce.end(), out.begin() + 10);
    return out;
}

Header parse_header(std::span<const std::uint8_t> raw) {
    if (raw.size() != kHeaderLen) throw FormatError("header: wrong size");
    if (!std::equal(kMagic.begin(), kMagic.end(), raw.begin()))
        throw FormatError("header: bad magic (not a .enc file)");
    Header h;
    h.version = raw[4];
    if (h.version != kVersion) throw FormatError("header: unsupported version");
    h.flags = raw[5];
    h.chunk_size = get_u32(raw.data() + 6);
    if (h.chunk_size == 0 || h.chunk_size > kMaxChunk)
        throw FormatError("header: invalid chunk size");
    std::copy(raw.begin() + 10, raw.begin() + 18, h.base_nonce.begin());
    return h;
}

std::array<std::uint8_t, 12> chunk_nonce(const Header& h, std::uint32_t index, std::uint8_t is_final) {
    if (index > 0x00FFFFFF) throw std::invalid_argument("chunk index exceeds 24 bits");
    std::array<std::uint8_t, 12> n{};
    std::copy(h.base_nonce.begin(), h.base_nonce.end(), n.begin());
    n[8] = static_cast<std::uint8_t>(index >> 16);
    n[9] = static_cast<std::uint8_t>(index >> 8);
    n[10] = static_cast<std::uint8_t>(index);
    n[11] = is_final;
    return n;
}

std::vector<std::uint8_t> chunk_aad(const HeaderBytes& raw, const NoteId& note_id,
                                    std::uint32_t index, std::uint8_t is_final) {
    std::vector<std::uint8_t> aad;
    aad.reserve(kHeaderLen + kNoteIdLen + 5);
    aad.insert(aad.end(), raw.begin(), raw.end());
    aad.insert(aad.end(), note_id.begin(), note_id.end());
    put_u32(aad, index);
    aad.push_back(is_final);
    return aad;
}

} // namespace sn::enc
