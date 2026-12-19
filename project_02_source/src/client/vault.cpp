#include "common/vault.hpp"
#include <openssl/crypto.h>
#include <nlohmann/json.hpp>
#include <algorithm>
#include <chrono>
#include <fstream>
#include <iterator>
#include "common/aes_gcm.hpp"
#include "common/hex.hpp"
#include "common/random.hpp"

namespace sn {

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace {
const std::string kIndexAad = "snvault-index-v1";
std::span<const std::uint8_t> as_bytes(const std::string& s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}
}

LocalVault::LocalVault(fs::path dir, std::span<const std::uint8_t> vault_kek)
    : dir_(std::move(dir)), kek_(vault_kek) {
    if (vault_kek.size() != kAesKeyLen) throw std::invalid_argument("VaultKEK must be 32 bytes");
    fs::create_directories(dir_ / "blobs");
    load_index();
}

fs::path LocalVault::blob_path(const enc::NoteId& id) const {
    return dir_ / "blobs" / (to_hex(id) + ".enc");
}

void LocalVault::load_index() {
    const fs::path p = dir_ / "index.sv";
    if (!fs::exists(p)) return;
    std::ifstream in(p, std::ios::binary);
    std::vector<std::uint8_t> raw((std::istreambuf_iterator<char>(in)), {});
    auto plain = unwrap_key(kek_.span(), as_bytes(kIndexAad), raw);   // AuthError neu sai khoa / bi sua
    try {
        auto j = json::parse(plain.begin(), plain.end());
        if (j.at("version").get<int>() != 1) throw enc::FormatError("unsupported vault index version");
        for (const auto& e : j.at("entries")) {
            VaultEntry v;
            auto id = from_hex(e.at("id").get<std::string>());
            auto dek = from_hex(e.at("dek").get<std::string>());
            if (!id || id->size() != enc::kNoteIdLen || !dek) throw enc::FormatError("bad vault entry");
            std::copy(id->begin(), id->end(), v.note_id.begin());
            v.wrapped_dek = std::move(*dek);
            v.filename = e.at("name").get<std::string>();
            v.original_bytes = e.at("orig").get<std::uint64_t>();
            v.stored_bytes = e.at("stored").get<std::uint64_t>();
            v.compressed = e.at("zstd").get<bool>();
            v.created_at = e.at("ts").get<std::int64_t>();
            entries_.push_back(std::move(v));
        }
    } catch (const json::exception& ex) {
        if (!plain.empty()) OPENSSL_cleanse(plain.data(), plain.size());
        throw enc::FormatError(std::string("corrupt vault index: ") + ex.what());
    }
    if (!plain.empty()) OPENSSL_cleanse(plain.data(), plain.size());
}

void LocalVault::save_index() const {
    json j;
    j["version"] = 1;
    j["entries"] = json::array();
    for (const auto& v : entries_)
        j["entries"].push_back({{"id", to_hex(v.note_id)}, {"name", v.filename},
                                {"dek", to_hex(v.wrapped_dek)}, {"orig", v.original_bytes},
                                {"stored", v.stored_bytes}, {"zstd", v.compressed},
                                {"ts", v.created_at}});
    std::string text = j.dump();
    auto sealed = wrap_key(kek_.span(), as_bytes(kIndexAad), as_bytes(text));   // nonce moi moi lan luu
    OPENSSL_cleanse(text.data(), text.size());

    const fs::path p = dir_ / "index.sv";
    fs::path tmp = p;
    tmp += ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(sealed.data()), static_cast<std::streamsize>(sealed.size()));
        out.close();
        if (!out) throw std::runtime_error("cannot write vault index");
    }
    std::error_code ec;
    fs::remove(p, ec);
    fs::rename(tmp, p);
}

VaultEntry LocalVault::add_file(const fs::path& src, std::string_view filename, const EncryptOptions& opt) {
    VaultEntry v;
    auto idv = random_bytes(enc::kNoteIdLen);
    std::copy(idv.begin(), idv.end(), v.note_id.begin());
    v.filename = filename.empty() ? src.filename().string() : std::string(filename);

    const fs::path blob = blob_path(v.note_id);
    auto ef = encrypt_file(src, blob, kek_.span(), v.note_id, v.filename, opt);
    v.wrapped_dek = std::move(ef.wrapped_dek);
    v.original_bytes = ef.original_bytes;
    v.compressed = ef.compressed;
    std::error_code ec;
    v.stored_bytes = fs::file_size(blob, ec);
    v.created_at = std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch()).count();

    entries_.push_back(v);
    try {
        save_index();
    } catch (...) {
        entries_.pop_back();
        fs::remove(blob, ec);
        throw;
    }
    return v;
}

std::optional<VaultEntry> LocalVault::find(const enc::NoteId& id) const {
    for (const auto& e : entries_) if (e.note_id == id) return e;
    return std::nullopt;
}

DecryptResult LocalVault::extract(const enc::NoteId& id, const fs::path& out_path) const {
    auto e = find(id);
    if (!e) throw std::runtime_error("note not in vault");
    return decrypt_file(blob_path(id), out_path, kek_.span(), e->wrapped_dek, id);
}

bool LocalVault::remove(const enc::NoteId& id) {
    for (auto it = entries_.begin(); it != entries_.end(); ++it) {
        if (it->note_id != id) continue;
        auto saved = *it;
        entries_.erase(it);
        try { save_index(); }
        catch (...) { entries_.push_back(std::move(saved)); throw; }
        std::error_code ec;
        fs::remove(blob_path(id), ec);
        return true;
    }
    return false;
}

} // namespace sn
