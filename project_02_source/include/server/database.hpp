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
    std::int64_t expires_at = 0;               // 0 = khong het han (TV4 --ttl)
};

enum class CreateUserStatus {
    Ok,
    DuplicateUsername
};

// --- TV3 (E2EE): One-Time PreKey record ---
struct PreKeyRecord {
    std::string opk_id;                    // hex 8 chars (4B uint32)
    std::int64_t user_id = 0;
    std::vector<std::uint8_t> x25519_opk_pub;
    std::vector<std::uint8_t> opk_sig;
    bool consumed = false;
};

// --- TV3 (E2EE): Share record ---
struct ShareRecord {
    std::string share_id;
    std::string note_id;
    std::int64_t owner_id = 0;
    std::string mode;                      // "URL" hoac "E2EE"
    std::optional<std::int64_t> target_user_id;
    std::vector<std::uint8_t> wrapped_dek; // EncryptedDekEnvelope serialized
    std::vector<std::uint8_t> eph_pub;
    std::string opk_id;
    bool require_auth = false;
    std::int64_t expires_at = 0;
    std::int64_t max_views = 0;
    std::int64_t view_count = 0;
    bool revoked = false;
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

    // --- PreKeys (TV3) ---
    // Upload mot lo opk: INSERT OR IGNORE. Tra ve so luong da chen thanh cong.
    int upload_opk_batch(std::int64_t user_id,
                         const std::vector<PreKeyRecord>& opks);
    // Lay 1 opk chua consumed cua user (chon opk_id be nhat).
    std::optional<PreKeyRecord> take_unconsumed_opk(std::int64_t user_id);
    // Danh dau opk da dung (consumed=1). Tra ve false neu khong ton tai.
    bool consume_opk(std::string_view opk_id, std::int64_t user_id);
    // Dem so opk con lai chua consumed cua user.
    std::int64_t count_unconsumed_opks(std::int64_t user_id);

    // --- Shares (TV3/TV4) ---
    bool create_share(const ShareRecord& share);
    std::optional<ShareRecord> find_share(std::string_view share_id);
    // Lay danh sach share nhan duoc (mode='E2EE', target_user_id=user_id, chua revoked).
    std::vector<ShareRecord> list_received_shares(std::int64_t user_id);
    // Lay tat ca share do owner_id tao ra (URL + E2EE) cho GET /api/shares/mine (TV4).
    std::vector<ShareRecord> list_shares_by_owner(std::int64_t owner_id);
    bool revoke_share(std::string_view share_id, std::int64_t owner_id);

    // --- TV4: Atomic Single-Query Access Enforcement (Trick 4.2) ---
    // Thuc thi duy nhat 1 lenh UPDATE ... WHERE ... RETURNING nguyen tu de tang view_count
    // va triet tieu Race Condition TOCTOU duoi tai 50+ luong dong thoi.
    std::optional<ShareRecord> consume_url_share_atomic(std::string_view share_id,
                                                        std::int64_t now_unix,
                                                        bool is_authenticated);
    // Crypto-shred wrapped_dek & eph_pub cua 1 share (vi du ngay sau luot xem cuoi cung).
    bool shred_share_key(std::string_view share_id);

    // --- TV4: Min-Heap Reaper & Crypto-Shredding helpers (Trick 4.3) ---
    std::vector<std::pair<std::int64_t, std::string>> list_expiring_shares();
    std::vector<std::pair<std::int64_t, std::string>> list_expiring_notes();
    std::optional<std::string> crypto_shred_expired_share(std::string_view share_id,
                                                          std::int64_t now_unix);
    bool crypto_shred_expired_note(std::string_view note_id, std::int64_t now_unix);
    bool is_note_blob_orphan(std::string_view note_id, std::int64_t now_unix);
    // Baseline helper (O(N) full scan) phuc vu benchmark so sanh Polling vs Min-Heap Reaper.
    std::size_t sweep_expired_shares_full_scan(std::int64_t now_unix);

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
