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
struct EncryptedFile {
    std::vector<std::uint8_t> wrapped_dek;   // nonce|ct|tag, AAD = note_id. Luu o server/DB.
    EncryptStats stats;
};
EncryptedFile encrypt_file(const std::filesystem::path& in_path,
                           const std::filesystem::path& out_path,
                           std::span<const std::uint8_t> vault_kek,
                           const enc::NoteId& note_id, std::string_view filename);

// Ghi vao <out>.part, chi doi ten thanh out_path khi xac thuc xong 100%.
DecryptResult decrypt_file(const std::filesystem::path& in_path,
                           const std::filesystem::path& out_path,
                           std::span<const std::uint8_t> vault_kek,
                           std::span<const std::uint8_t> wrapped_dek,
                           const enc::NoteId& note_id);

} // namespace sn
