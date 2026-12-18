#pragma once
// Dinh dang tep ma hoa .enc (hop dong chung, TV1 so huu).
//
//  Header (18 byte, cung la phan dau cua moi AAD):
//    MAGIC "SNOT"(4) | VER(1) | FLAGS(1) | CHUNK_SZ(4, big-endian) | BASE_NONCE(8)
//  ENC_METADATA:  LEN(2, BE) | CT(LEN) | TAG(16)      -- ten file/MIME, ma hoa bang DEK
//  CHUNK i:       CIPHER_LEN(4, BE) | CT | TAG(16)    -- CIPHER_LEN <= CHUNK_SZ
//
//  Nonce 12B = BASE_NONCE(8) | index(3, BE) | is_final(1)
//  AAD       = Header(18) | note_id(16) | index(4, BE) | is_final(1)
//  is_final: 0 = chunk thuong, 1 = chunk cuoi, 2 = metadata (index = kMetaIndex).
//  is_final KHONG luu trong tep: nguoi doc tu suy ra (chunk cuoi <=> het du lieu),
//  nen cat duoi / noi them du lieu deu lam hong xac thuc GCM.
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

namespace sn::enc {

struct FormatError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

inline constexpr std::array<std::uint8_t, 4> kMagic{'S', 'N', 'O', 'T'};
inline constexpr std::uint8_t kVersion = 1;
inline constexpr std::uint8_t kFlagZstd = 0x01;
inline constexpr std::uint32_t kDefaultChunk = 65536;
inline constexpr std::uint32_t kMaxChunk = 1u << 20;       // tran khi doc (chong tep doc hai)
inline constexpr std::size_t kHeaderLen = 18;
inline constexpr std::size_t kNoteIdLen = 16;
inline constexpr std::size_t kBaseNonceLen = 8;
inline constexpr std::uint32_t kMaxChunks = 0x00FFFFFF;    // index hop le: 0 .. 0xFFFFFE
inline constexpr std::uint32_t kMetaIndex = 0x00FFFFFF;
inline constexpr std::uint8_t kFinalNo = 0, kFinalYes = 1, kFinalMeta = 2;

using NoteId = std::array<std::uint8_t, kNoteIdLen>;
using HeaderBytes = std::array<std::uint8_t, kHeaderLen>;

struct Header {
    std::uint8_t version = kVersion;
    std::uint8_t flags = 0;
    std::uint32_t chunk_size = kDefaultChunk;
    std::array<std::uint8_t, kBaseNonceLen> base_nonce{};
};

HeaderBytes serialize_header(const Header& h);
Header parse_header(std::span<const std::uint8_t> raw);   // nem FormatError neu sai

std::array<std::uint8_t, 12> chunk_nonce(const Header& h, std::uint32_t index, std::uint8_t is_final);
std::vector<std::uint8_t> chunk_aad(const HeaderBytes& raw, const NoteId& note_id,
                                    std::uint32_t index, std::uint8_t is_final);

void put_u16(std::vector<std::uint8_t>& v, std::uint16_t x);
void put_u32(std::vector<std::uint8_t>& v, std::uint32_t x);
std::uint32_t get_u32(const std::uint8_t* p);
std::uint16_t get_u16(const std::uint8_t* p);

} // namespace sn::enc
