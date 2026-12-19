#pragma once
// Encrypted Local Vault (CLIENT): thu muc luu cac note da ma hoa + danh muc (index).
//   <dir>/index.sv           : index duoc ma hoa AES-256-GCM bang VaultKEK (ten tep khong lo ra o dang ro)
//   <dir>/blobs/<hex>.enc    : moi note mot tep .enc (DEK rieng)
// Khoa VaultKEK chi nam trong RAM (SecureBytes); vault khong tu luu khoa xuong dia.
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "common/enc_format.hpp"
#include "common/file_crypto.hpp"
#include "common/secure_bytes.hpp"

namespace sn {

struct VaultEntry {
    enc::NoteId note_id{};
    std::string filename;
    std::vector<std::uint8_t> wrapped_dek;
    std::uint64_t original_bytes = 0;
    std::uint64_t stored_bytes = 0;
    bool compressed = false;
    std::int64_t created_at = 0;     // unix seconds
};

class LocalVault {
public:
    // Mo (hoac tao moi) vault. Neu da co index ma sai khoa / bi sua -> nem AuthError.
    LocalVault(std::filesystem::path dir, std::span<const std::uint8_t> vault_kek);

    VaultEntry add_file(const std::filesystem::path& src, std::string_view filename = {},
                        const EncryptOptions& opt = {});
    std::vector<VaultEntry> list() const { return entries_; }
    std::optional<VaultEntry> find(const enc::NoteId& id) const;
    DecryptResult extract(const enc::NoteId& id, const std::filesystem::path& out_path) const;
    bool remove(const enc::NoteId& id);                       // xoa blob + DEK (crypto-shredding)
    std::filesystem::path blob_path(const enc::NoteId& id) const;

private:
    void load_index();
    void save_index() const;

    std::filesystem::path dir_;
    SecureBytes kek_;
    std::vector<VaultEntry> entries_;
};

} // namespace sn
