#pragma once
// Ma hoa / giai ma tep theo luong (chunk 64 KB, AES-256-GCM) + envelope encryption.
#include <cstdint>
#include <filesystem>
#include <istream>
#include <ostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "common/enc_format.hpp"

namespace sn {

struct EncryptStats {
    std::uint64_t plaintext_bytes = 0;
    std::uint32_t chunks = 0;
};
struct DecryptResult {
    std::string metadata;          // ten tep / MIME da duoc xac thuc
    std::uint8_t flags = 0;        // vd. enc::kFlagZstd: caller tu giai nen
    std::uint64_t plaintext_bytes = 0;
};

// --- Muc luong: RAM dinh ~ 1 chunk, khong phu thuoc kich thuoc tep ---
EncryptStats encrypt_stream(std::istream& in, std::ostream& out,
                            std::span<const std::uint8_t> dek, const enc::NoteId& note_id,
                            std::string_view metadata, std::uint8_t flags = 0,
                            std::uint32_t chunk_size = enc::kDefaultChunk);

// Nem AuthError (sai khoa / bi sua / bi cat / sai note_id) hoac enc::FormatError.
// Du lieu da ghi ra `out` truoc khi gap loi KHONG duoc tin cay -> caller phai bo.
DecryptResult decrypt_stream(std::istream& in, std::ostream& out,
                             std::span<const std::uint8_t> dek, const enc::NoteId& note_id);

// --- Muc tep (envelope): moi note co DEK rieng, DEK duoc boc bang VaultKEK ---
struct EncryptOptions {
    bool adaptive_compression = true;   // false = khong bao gio nen (dung de benchmark baseline)
    bool force_compression = false;     // true = nen mu moi loai tep (baseline "nen mu")
    int zstd_level = 3;
    std::uint32_t chunk_size = enc::kDefaultChunk;
};
struct EncryptedFile {
    std::vector<std::uint8_t> wrapped_dek;   // nonce|ct|tag, AAD = note_id. Luu o server/DB.
    EncryptStats stats;                      // stats.plaintext_bytes = so byte dua vao ma hoa (sau nen)
    std::uint64_t original_bytes = 0;        // kich thuoc tep goc
    bool compressed = false;
    std::string gate_reason;                 // ly do Gate quyet dinh nen / khong nen
};
EncryptedFile encrypt_file(const std::filesystem::path& in_path,
                           const std::filesystem::path& out_path,
                           std::span<const std::uint8_t> vault_kek,
                           const enc::NoteId& note_id, std::string_view filename,
                           const EncryptOptions& opt = {});

// Ghi vao <out>.part, chi doi ten thanh out_path khi xac thuc xong 100%.
// Tu giai nen neu header co co kFlagZstd; tran giai nen mac dinh 4 GiB.
DecryptResult decrypt_file(const std::filesystem::path& in_path,
                           const std::filesystem::path& out_path,
                           std::span<const std::uint8_t> vault_kek,
                           std::span<const std::uint8_t> wrapped_dek,
                           const enc::NoteId& note_id,
                           std::uint64_t max_decompressed = 4ull << 30);

} // namespace sn
