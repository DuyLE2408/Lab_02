#pragma once
// Tang truy cap SQLite3 (WAL mode, Connection Pool, Prepared Statement Cache, Schema Migration).
// Dam bao 100% Prepared Statements chong SQL Injection va cai dat du 4 bang theo hop dong:
//   users | notes | prekeys | share_links
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

struct sqlite3;
struct sqlite3_stmt;

namespace sn {

struct UserRecord {
    std::int64_t id = 0;
    std::string username;
    std::vector<std::uint8_t> client_salt;     // 16B
    std::vector<std::uint8_t> server_salt;     // 16B
    std::vector<std::uint8_t> auth_hash;       // 32B
    std::vector<std::uint8_t> ed25519_pub;     // TV3 (tuy chon luc register)
    std::vector<std::uint8_t> x25519_spk_pub;  // TV3
    std::vector<std::uint8_t> spk_sig;         // TV3
    std::vector<std::uint8_t> enc_priv_bundle; // TV3 (boc bang VaultKEK)
    std::int64_t created_at = 0;
};

struct NoteRecord {
    std::string note_id;                       // 32 ky tu hex (16B UUID)
    std::int64_t owner_id = 0;
    std::string blob_path;
    std::uint64_t size_bytes = 0;
    std::vector<std::uint8_t> wrapped_dek_owner;
    std::int64_t created_at = 0;
    bool deleted = false;
};

enum class CreateUserStatus {
    Ok,
    DuplicateUsername
};

// Lop Database quan ly pool ket noi SQLite3 WAL + cache Prepared Statements.
class Database {
public:
    explicit Database(const std::filesystem::path& db_path, std::size_t pool_size = 4);
    ~Database();

    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    // --- Users (TV2) ---
    std::pair<CreateUserStatus, std::int64_t> create_user(const UserRecord& user);
    std::optional<UserRecord> find_user_by_username(std::string_view username);
    std::optional<UserRecord> find_user_by_id(std::int64_t id);

    // --- Notes (TV1+2) ---
    bool create_note(const NoteRecord& note);
    std::vector<NoteRecord> list_notes_by_owner(std::int64_t owner_id);
    std::optional<NoteRecord> find_note(std::string_view note_id);
    // Xoa mem note + xoa wrapped_dek_owner (crypto-shredding) + revoke share_links lien quan.
    bool soft_delete_note(std::string_view note_id, std::int64_t owner_id);

    // Kiem tra trang thai WAL mode (phuc vu unit test & chan doan).
    std::string journal_mode();

    // Cho phep TV3/TV4 thuc thi truy van tren cung connection pool (da bat WAL + foreign_keys).
    void with_connection(const std::function<void(sqlite3*)>& fn);

private:
    struct ConnSlot {
        sqlite3* db = nullptr;
        std::unordered_map<const char*, sqlite3_stmt*> stmts;
    };

    class ConnLease {
    public:
        ConnLease(Database& owner, std::unique_ptr<ConnSlot> slot);
        ~ConnLease();
        ConnLease(const ConnLease&) = delete;
        ConnLease& operator=(const ConnLease&) = delete;

        sqlite3* db() const noexcept { return slot_->db; }
        sqlite3_stmt* prepare_cached(const char* sql);

    private:
        Database& owner_;
        std::unique_ptr<ConnSlot> slot_;
    };

    ConnLease acquire();
    void release(std::unique_ptr<ConnSlot> slot);
    std::unique_ptr<ConnSlot> open_connection(const std::string& path_utf8);
    void run_migrations(sqlite3* db);

    std::mutex pool_mtx_;
    std::condition_variable pool_cv_;
    std::vector<std::unique_ptr<ConnSlot>> pool_;
};

} // namespace sn
