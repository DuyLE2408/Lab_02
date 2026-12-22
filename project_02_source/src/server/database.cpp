#include "server/database.hpp"
#include <sqlite3.h>
#include <chrono>
#include <cstring>
#include <stdexcept>

namespace sn {

namespace {

std::int64_t now_unix() noexcept {
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

void exec_sql(sqlite3* db, const char* sql) {
    char* err = nullptr;
    const int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        std::string msg = err ? err : sqlite3_errmsg(db);
        if (err) sqlite3_free(err);
        throw std::runtime_error("SQLite exec failed: " + msg);
    }
}

struct StmtResetGuard {
    sqlite3_stmt* stmt;
    ~StmtResetGuard() {
        if (stmt) {
            sqlite3_reset(stmt);
            sqlite3_clear_bindings(stmt);
        }
    }
};

void bind_blob(sqlite3_stmt* stmt, int idx, const std::vector<std::uint8_t>& data) {
    if (data.empty()) {
        sqlite3_bind_blob(stmt, idx, "", 0, SQLITE_STATIC);
    } else {
        sqlite3_bind_blob(stmt, idx, data.data(), static_cast<int>(data.size()), SQLITE_TRANSIENT);
    }
}

void bind_optional_blob(sqlite3_stmt* stmt, int idx, const std::vector<std::uint8_t>& data) {
    if (data.empty()) {
        sqlite3_bind_null(stmt, idx);
    } else {
        sqlite3_bind_blob(stmt, idx, data.data(), static_cast<int>(data.size()), SQLITE_TRANSIENT);
    }
}

std::vector<std::uint8_t> col_blob(sqlite3_stmt* stmt, int col) {
    if (sqlite3_column_type(stmt, col) == SQLITE_NULL) return {};
    const auto* ptr = static_cast<const std::uint8_t*>(sqlite3_column_blob(stmt, col));
    const int len = sqlite3_column_bytes(stmt, col);
    if (!ptr || len <= 0) return {};
    return {ptr, ptr + len};
}

std::string col_text(sqlite3_stmt* stmt, int col) {
    const auto* ptr = reinterpret_cast<const char*>(sqlite3_column_text(stmt, col));
    const int len = sqlite3_column_bytes(stmt, col);
    if (!ptr || len <= 0) return {};
    return std::string(ptr, static_cast<std::size_t>(len));
}

UserRecord read_user_row(sqlite3_stmt* stmt) {
    UserRecord u;
    u.id = sqlite3_column_int64(stmt, 0);
    u.username = col_text(stmt, 1);
    u.client_salt = col_blob(stmt, 2);
    u.server_salt = col_blob(stmt, 3);
    u.auth_hash = col_blob(stmt, 4);
    u.ed25519_pub = col_blob(stmt, 5);
    u.x25519_spk_pub = col_blob(stmt, 6);
    u.spk_sig = col_blob(stmt, 7);
    u.enc_priv_bundle = col_blob(stmt, 8);
    u.created_at = sqlite3_column_int64(stmt, 9);
    return u;
}

NoteRecord read_note_row(sqlite3_stmt* stmt) {
    NoteRecord n;
    n.note_id = col_text(stmt, 0);
    n.owner_id = sqlite3_column_int64(stmt, 1);
    n.blob_path = col_text(stmt, 2);
    n.size_bytes = static_cast<std::uint64_t>(sqlite3_column_int64(stmt, 3));
    n.wrapped_dek_owner = col_blob(stmt, 4);
    n.created_at = sqlite3_column_int64(stmt, 5);
    n.deleted = sqlite3_column_int(stmt, 6) != 0;
    return n;
}

} // namespace

// ---------------- ConnLease ----------------

Database::ConnLease::ConnLease(Database& owner, std::unique_ptr<ConnSlot> slot)
    : owner_(owner), slot_(std::move(slot)) {}

Database::ConnLease::~ConnLease() {
    if (slot_) owner_.release(std::move(slot_));
}

sqlite3_stmt* Database::ConnLease::prepare_cached(const char* sql) {
    auto it = slot_->stmts.find(sql);
    if (it != slot_->stmts.end()) return it->second;

    sqlite3_stmt* stmt = nullptr;
    const int rc = sqlite3_prepare_v2(slot_->db, sql, -1, &stmt, nullptr);
    if (rc != SQLITE_OK || !stmt) {
        throw std::runtime_error(std::string("sqlite3_prepare_v2 failed: ") + sqlite3_errmsg(slot_->db));
    }
    slot_->stmts.emplace(sql, stmt);
    return stmt;
}

// ---------------- Database ----------------

Database::Database(const std::filesystem::path& db_path, std::size_t pool_size) {
    const std::string path_str = db_path.string();
    const bool is_memory = (path_str == ":memory:");
    if (!is_memory && db_path.has_parent_path()) {
        std::filesystem::create_directories(db_path.parent_path());
    }

    const std::size_t count = is_memory ? 1 : (pool_size == 0 ? 1 : pool_size);
    // Mo ket noi dau tien va chay migration truoc khi mo cac ket noi con lai
    auto first = open_connection(path_str);
    run_migrations(first->db);
    pool_.push_back(std::move(first));

    for (std::size_t i = 1; i < count; ++i) {
        pool_.push_back(open_connection(path_str));
    }
}

Database::~Database() {
    std::lock_guard lock(pool_mtx_);
    for (auto& slot : pool_) {
        if (!slot) continue;
        for (auto& [_, stmt] : slot->stmts) {
            sqlite3_finalize(stmt);
        }
        slot->stmts.clear();
        if (slot->db) sqlite3_close(slot->db);
    }
    pool_.clear();
}

std::unique_ptr<Database::ConnSlot> Database::open_connection(const std::string& path_utf8) {
    auto slot = std::make_unique<ConnSlot>();
    const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX;
    const int rc = sqlite3_open_v2(path_utf8.c_str(), &slot->db, flags, nullptr);
    if (rc != SQLITE_OK || !slot->db) {
        std::string msg = slot->db ? sqlite3_errmsg(slot->db) : "out of memory";
        if (slot->db) sqlite3_close(slot->db);
        throw std::runtime_error("Cannot open SQLite DB: " + msg);
    }

    // Trick 2.4: WAL mode + synchronous=NORMAL + busy_timeout=5000 + foreign_keys=ON
    exec_sql(slot->db, "PRAGMA journal_mode=WAL;");
    exec_sql(slot->db, "PRAGMA synchronous=NORMAL;");
    exec_sql(slot->db, "PRAGMA busy_timeout=5000;");
    exec_sql(slot->db, "PRAGMA foreign_keys=ON;");
    return slot;
}

void Database::run_migrations(sqlite3* db) {
    exec_sql(db, R"SQL(
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at INTEGER NOT NULL
        );
    )SQL");

    // Kiem tra phien ban migration hien tai
    sqlite3_stmt* stmt = nullptr;
    int current_ver = 0;
    if (sqlite3_prepare_v2(db, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations;", -1, &stmt, nullptr) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            current_ver = sqlite3_column_int(stmt, 0);
        }
        sqlite3_finalize(stmt);
    }

    if (current_ver < 1) {
        exec_sql(db, "BEGIN IMMEDIATE;");
        try {
            // Luoc do 4 bang chuan theo Hop dong giao tiep (Trang 3)
            exec_sql(db, R"SQL(
                CREATE TABLE IF NOT EXISTS users (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    username        TEXT NOT NULL UNIQUE,
                    client_salt     BLOB NOT NULL,
                    server_salt     BLOB NOT NULL,
                    auth_hash       BLOB NOT NULL,
                    ed25519_pub     BLOB,
                    x25519_spk_pub  BLOB,
                    spk_sig         BLOB,
                    enc_priv_bundle BLOB,
                    created_at      INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS notes (
                    note_id           TEXT PRIMARY KEY,
                    owner_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    blob_path         TEXT NOT NULL,
                    size_bytes        INTEGER NOT NULL,
                    wrapped_dek_owner BLOB NOT NULL,
                    created_at        INTEGER NOT NULL,
                    deleted           INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS prekeys (
                    opk_id          TEXT PRIMARY KEY,
                    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    x25519_opk_pub  BLOB NOT NULL,
                    opk_sig         BLOB NOT NULL,
                    consumed        INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS share_links (
                    share_id        TEXT PRIMARY KEY,
                    note_id         TEXT NOT NULL REFERENCES notes(note_id) ON DELETE CASCADE,
                    owner_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    mode            TEXT NOT NULL CHECK(mode IN ('URL', 'E2EE')),
                    target_user_id  INTEGER REFERENCES users(id),
                    wrapped_dek     BLOB,
                    eph_pub         BLOB,
                    opk_id          TEXT,
                    require_auth    INTEGER NOT NULL DEFAULT 0,
                    expires_at      INTEGER NOT NULL,
                    max_views       INTEGER NOT NULL DEFAULT 0,
                    view_count      INTEGER NOT NULL DEFAULT 0,
                    revoked         INTEGER NOT NULL DEFAULT 0
                );

                -- Composite indexes (Trick 2.4)
                CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username
                    ON users(username);
                CREATE INDEX IF NOT EXISTS idx_notes_owner
                    ON notes(owner_id, deleted);
                CREATE INDEX IF NOT EXISTS idx_prekeys_user_consumed
                    ON prekeys(user_id, consumed);
                CREATE INDEX IF NOT EXISTS idx_share_links_exp_revoked
                    ON share_links(expires_at, revoked);
                CREATE INDEX IF NOT EXISTS idx_share_links_note
                    ON share_links(note_id);
            )SQL");

            sqlite3_stmt* ins = nullptr;
            if (sqlite3_prepare_v2(db, "INSERT INTO schema_migrations(version, applied_at) VALUES (1, ?);",
                                   -1, &ins, nullptr) != SQLITE_OK) {
                throw std::runtime_error("migration insert prepare failed");
            }
            sqlite3_bind_int64(ins, 1, now_unix());
            const int rc = sqlite3_step(ins);
            sqlite3_finalize(ins);
            if (rc != SQLITE_DONE) throw std::runtime_error("migration insert step failed");

            exec_sql(db, "COMMIT;");
        } catch (...) {
            sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
            throw;
        }
    }
}

Database::ConnLease Database::acquire() {
    std::unique_lock lock(pool_mtx_);
    pool_cv_.wait(lock, [this] { return !pool_.empty(); });
    auto slot = std::move(pool_.back());
    pool_.pop_back();
    return ConnLease(*this, std::move(slot));
}

void Database::release(std::unique_ptr<ConnSlot> slot) {
    {
        std::lock_guard lock(pool_mtx_);
        pool_.push_back(std::move(slot));
    }
    pool_cv_.notify_one();
}

void Database::with_connection(const std::function<void(sqlite3*)>& fn) {
    auto lease = acquire();
    fn(lease.db());
}

std::string Database::journal_mode() {
    auto lease = acquire();
    static constexpr const char* kSql = "PRAGMA journal_mode;";
    sqlite3_stmt* stmt = lease.prepare_cached(kSql);
    StmtResetGuard guard{stmt};
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        return col_text(stmt, 0);
    }
    return {};
}

std::pair<CreateUserStatus, std::int64_t> Database::create_user(const UserRecord& user) {
    auto lease = acquire();
    static constexpr const char* kSql =
        "INSERT INTO users(username, client_salt, server_salt, auth_hash, "
        "ed25519_pub, x25519_spk_pub, spk_sig, enc_priv_bundle, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);";

    sqlite3_stmt* stmt = lease.prepare_cached(kSql);
    StmtResetGuard guard{stmt};

    sqlite3_bind_text(stmt, 1, user.username.data(), static_cast<int>(user.username.size()), SQLITE_TRANSIENT);
    bind_blob(stmt, 2, user.client_salt);
    bind_blob(stmt, 3, user.server_salt);
    bind_blob(stmt, 4, user.auth_hash);
    bind_optional_blob(stmt, 5, user.ed25519_pub);
    bind_optional_blob(stmt, 6, user.x25519_spk_pub);
    bind_optional_blob(stmt, 7, user.spk_sig);
    bind_optional_blob(stmt, 8, user.enc_priv_bundle);
    sqlite3_bind_int64(stmt, 9, user.created_at > 0 ? user.created_at : now_unix());

    const int rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) {
        return {CreateUserStatus::Ok, sqlite3_last_insert_rowid(lease.db())};
    }
    if (rc == SQLITE_CONSTRAINT) {
        const int ext = sqlite3_extended_errcode(lease.db());
        if (ext == SQLITE_CONSTRAINT_UNIQUE || ext == SQLITE_CONSTRAINT_PRIMARYKEY) {
            return {CreateUserStatus::DuplicateUsername, 0};
        }
    }
    throw std::runtime_error(std::string("create_user failed: ") + sqlite3_errmsg(lease.db()));
}

std::optional<UserRecord> Database::find_user_by_username(std::string_view username) {
    auto lease = acquire();
    static constexpr const char* kSql =
        "SELECT id, username, client_salt, server_salt, auth_hash, "
        "ed25519_pub, x25519_spk_pub, spk_sig, enc_priv_bundle, created_at "
        "FROM users WHERE username = ?;";

    sqlite3_stmt* stmt = lease.prepare_cached(kSql);
    StmtResetGuard guard{stmt};
    sqlite3_bind_text(stmt, 1, username.data(), static_cast<int>(username.size()), SQLITE_TRANSIENT);

    const int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) return read_user_row(stmt);
    if (rc == SQLITE_DONE) return std::nullopt;
    throw std::runtime_error(std::string("find_user_by_username failed: ") + sqlite3_errmsg(lease.db()));
}

std::optional<UserRecord> Database::find_user_by_id(std::int64_t id) {
    auto lease = acquire();
    static constexpr const char* kSql =
        "SELECT id, username, client_salt, server_salt, auth_hash, "
        "ed25519_pub, x25519_spk_pub, spk_sig, enc_priv_bundle, created_at "
        "FROM users WHERE id = ?;";

    sqlite3_stmt* stmt = lease.prepare_cached(kSql);
    StmtResetGuard guard{stmt};
    sqlite3_bind_int64(stmt, 1, id);

    const int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) return read_user_row(stmt);
    if (rc == SQLITE_DONE) return std::nullopt;
    throw std::runtime_error(std::string("find_user_by_id failed: ") + sqlite3_errmsg(lease.db()));
}

bool Database::create_note(const NoteRecord& note) {
    auto lease = acquire();
    static constexpr const char* kSql =
        "INSERT INTO notes(note_id, owner_id, blob_path, size_bytes, wrapped_dek_owner, created_at, deleted) "
        "VALUES (?, ?, ?, ?, ?, ?, 0);";

    sqlite3_stmt* stmt = lease.prepare_cached(kSql);
    StmtResetGuard guard{stmt};

    sqlite3_bind_text(stmt, 1, note.note_id.data(), static_cast<int>(note.note_id.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, note.owner_id);
    sqlite3_bind_text(stmt, 3, note.blob_path.data(), static_cast<int>(note.blob_path.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 4, static_cast<std::int64_t>(note.size_bytes));
    bind_blob(stmt, 5, note.wrapped_dek_owner);
    sqlite3_bind_int64(stmt, 6, note.created_at > 0 ? note.created_at : now_unix());

    const int rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) return true;
    if (rc == SQLITE_CONSTRAINT) return false;
    throw std::runtime_error(std::string("create_note failed: ") + sqlite3_errmsg(lease.db()));
}

std::vector<NoteRecord> Database::list_notes_by_owner(std::int64_t owner_id) {
    auto lease = acquire();
    static constexpr const char* kSql =
        "SELECT note_id, owner_id, blob_path, size_bytes, wrapped_dek_owner, created_at, deleted "
        "FROM notes WHERE owner_id = ? AND deleted = 0 ORDER BY created_at DESC;";

    sqlite3_stmt* stmt = lease.prepare_cached(kSql);
    StmtResetGuard guard{stmt};
    sqlite3_bind_int64(stmt, 1, owner_id);

    std::vector<NoteRecord> out;
    while (true) {
        const int rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            out.push_back(read_note_row(stmt));
        } else if (rc == SQLITE_DONE) {
            break;
        } else {
            throw std::runtime_error(std::string("list_notes_by_owner failed: ") + sqlite3_errmsg(lease.db()));
        }
    }
    return out;
}

std::optional<NoteRecord> Database::find_note(std::string_view note_id) {
    auto lease = acquire();
    static constexpr const char* kSql =
        "SELECT note_id, owner_id, blob_path, size_bytes, wrapped_dek_owner, created_at, deleted "
        "FROM notes WHERE note_id = ? AND deleted = 0;";

    sqlite3_stmt* stmt = lease.prepare_cached(kSql);
    StmtResetGuard guard{stmt};
    sqlite3_bind_text(stmt, 1, note_id.data(), static_cast<int>(note_id.size()), SQLITE_TRANSIENT);

    const int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) return read_note_row(stmt);
    if (rc == SQLITE_DONE) return std::nullopt;
    throw std::runtime_error(std::string("find_note failed: ") + sqlite3_errmsg(lease.db()));
}

bool Database::soft_delete_note(std::string_view note_id, std::int64_t owner_id) {
    auto lease = acquire();
    exec_sql(lease.db(), "BEGIN IMMEDIATE;");
    try {
        // 1. Danh dau deleted=1 va xoa wrapped_dek_owner (Crypto-Shredding)
        static constexpr const char* kDelNoteSql =
            "UPDATE notes SET deleted = 1, wrapped_dek_owner = X'' "
            "WHERE note_id = ? AND owner_id = ? AND deleted = 0;";
        int changed = 0;
        {
            sqlite3_stmt* stmt = lease.prepare_cached(kDelNoteSql);
            StmtResetGuard guard{stmt};
            sqlite3_bind_text(stmt, 1, note_id.data(), static_cast<int>(note_id.size()), SQLITE_TRANSIENT);
            sqlite3_bind_int64(stmt, 2, owner_id);
            const int rc = sqlite3_step(stmt);
            if (rc != SQLITE_DONE) {
                throw std::runtime_error(std::string("soft_delete_note failed: ") + sqlite3_errmsg(lease.db()));
            }
            changed = sqlite3_changes(lease.db());
        }

        // 2. Neu note da bi xoa -> vo hieu hoa luon toan bo share_links cua note do
        if (changed > 0) {
            static constexpr const char* kRevokeSharesSql =
                "UPDATE share_links SET revoked = 1, wrapped_dek = NULL WHERE note_id = ?;";
            sqlite3_stmt* stmt = lease.prepare_cached(kRevokeSharesSql);
            StmtResetGuard guard{stmt};
            sqlite3_bind_text(stmt, 1, note_id.data(), static_cast<int>(note_id.size()), SQLITE_TRANSIENT);
            const int rc = sqlite3_step(stmt);
            if (rc != SQLITE_DONE) {
                throw std::runtime_error(std::string("revoke note shares failed: ") + sqlite3_errmsg(lease.db()));
            }
        }

        exec_sql(lease.db(), "COMMIT;");
        return changed > 0;
    } catch (...) {
        sqlite3_exec(lease.db(), "ROLLBACK;", nullptr, nullptr, nullptr);
        throw;
    }
}

// ============================================================================
// PreKeys (TV3 — E2EE)
// ============================================================================
int Database::upload_opk_batch(std::int64_t user_id,
                               const std::vector<PreKeyRecord>& opks) {
    if (opks.empty()) return 0;
    auto lease = acquire();
    int inserted = 0;
    static constexpr const char* kInsertOpkSql =
        "INSERT OR IGNORE INTO prekeys(opk_id, user_id, x25519_opk_pub, opk_sig, consumed) "
        "VALUES (?, ?, ?, ?, 0);";
    for (const auto& opk : opks) {
        sqlite3_stmt* stmt = lease.prepare_cached(kInsertOpkSql);
        StmtResetGuard guard{stmt};
        sqlite3_bind_text(stmt, 1, opk.opk_id.data(), static_cast<int>(opk.opk_id.size()),
                          SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, user_id);
        sqlite3_bind_blob(stmt, 3, opk.x25519_opk_pub.data(),
                          static_cast<int>(opk.x25519_opk_pub.size()), SQLITE_TRANSIENT);
        sqlite3_bind_blob(stmt, 4, opk.opk_sig.data(),
                          static_cast<int>(opk.opk_sig.size()), SQLITE_TRANSIENT);
        const int rc = sqlite3_step(stmt);
        if (rc != SQLITE_DONE) {
            throw std::runtime_error(std::string("upload_opk_batch failed: ") +
                                     sqlite3_errmsg(lease.db()));
        }
        if (sqlite3_changes(lease.db()) > 0) ++inserted;
    }
    return inserted;
}

std::optional<PreKeyRecord> Database::take_unconsumed_opk(std::int64_t user_id) {
    auto lease = acquire();
    exec_sql(lease.db(), "BEGIN IMMEDIATE;");
    try {
        static constexpr const char* kSelectOpkSql =
            "SELECT opk_id, x25519_opk_pub, opk_sig, consumed FROM prekeys "
            "WHERE user_id = ? AND consumed = 0 ORDER BY opk_id LIMIT 1;";
        std::optional<PreKeyRecord> out;
        {
            sqlite3_stmt* stmt = lease.prepare_cached(kSelectOpkSql);
            StmtResetGuard guard{stmt};
            sqlite3_bind_int64(stmt, 1, user_id);
            const int rc = sqlite3_step(stmt);
            if (rc == SQLITE_ROW) {
                PreKeyRecord rec;
                rec.opk_id = col_text(stmt, 0);
                rec.user_id = user_id;
                rec.x25519_opk_pub = col_blob(stmt, 1);
                rec.opk_sig = col_blob(stmt, 2);
                rec.consumed = true;
                out = std::move(rec);
            } else if (rc != SQLITE_DONE) {
                throw std::runtime_error(std::string("take_unconsumed_opk failed: ") +
                                         sqlite3_errmsg(lease.db()));
            }
        }
        if (out) {
            static constexpr const char* kConsumeOpkSql =
                "UPDATE prekeys SET consumed = 1 WHERE opk_id = ? AND user_id = ? AND consumed = 0;";
            sqlite3_stmt* stmt = lease.prepare_cached(kConsumeOpkSql);
            StmtResetGuard guard{stmt};
            sqlite3_bind_text(stmt, 1, out->opk_id.data(), static_cast<int>(out->opk_id.size()),
                              SQLITE_TRANSIENT);
            sqlite3_bind_int64(stmt, 2, user_id);
            const int rc = sqlite3_step(stmt);
            if (rc != SQLITE_DONE) {
                throw std::runtime_error(std::string("take_unconsumed_opk consume failed: ") +
                                         sqlite3_errmsg(lease.db()));
            }
        }
        exec_sql(lease.db(), "COMMIT;");
        return out;
    } catch (...) {
        sqlite3_exec(lease.db(), "ROLLBACK;", nullptr, nullptr, nullptr);
        throw;
    }
}

bool Database::consume_opk(std::string_view opk_id, std::int64_t user_id) {
    auto lease = acquire();
    static constexpr const char* kConsumeOpkSql =
        "UPDATE prekeys SET consumed = 1 WHERE opk_id = ? AND user_id = ? AND consumed = 0;";
    sqlite3_stmt* stmt = lease.prepare_cached(kConsumeOpkSql);
    StmtResetGuard guard{stmt};
    sqlite3_bind_text(stmt, 1, opk_id.data(), static_cast<int>(opk_id.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, user_id);
    const int rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        throw std::runtime_error(std::string("consume_opk failed: ") +
                                 sqlite3_errmsg(lease.db()));
    }
    return sqlite3_changes(lease.db()) > 0;
}

std::int64_t Database::count_unconsumed_opks(std::int64_t user_id) {
    auto lease = acquire();
    static constexpr const char* kCountOpkSql =
        "SELECT COUNT(*) FROM prekeys WHERE user_id = ? AND consumed = 0;";
    sqlite3_stmt* stmt = lease.prepare_cached(kCountOpkSql);
    StmtResetGuard guard{stmt};
    sqlite3_bind_int64(stmt, 1, user_id);
    const int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) return sqlite3_column_int64(stmt, 0);
    throw std::runtime_error(std::string("count_unconsumed_opks failed: ") +
                             sqlite3_errmsg(lease.db()));
}

// ============================================================================
// Shares (TV3 — E2EE / TV4 — Temp URL)
// ============================================================================
bool Database::create_share(const ShareRecord& share) {
    auto lease = acquire();
    static constexpr const char* kInsertShareSql =
        "INSERT INTO share_links(share_id, note_id, owner_id, mode, target_user_id, "
        "  wrapped_dek, eph_pub, opk_id, require_auth, expires_at, max_views, view_count, revoked) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0);";
    sqlite3_stmt* stmt = lease.prepare_cached(kInsertShareSql);
    StmtResetGuard guard{stmt};
    sqlite3_bind_text(stmt, 1, share.share_id.data(), static_cast<int>(share.share_id.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, share.note_id.data(), static_cast<int>(share.note_id.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 3, share.owner_id);
    sqlite3_bind_text(stmt, 4, share.mode.data(), static_cast<int>(share.mode.size()),
                      SQLITE_TRANSIENT);
    if (share.target_user_id) {
        sqlite3_bind_int64(stmt, 5, *share.target_user_id);
    } else {
        sqlite3_bind_null(stmt, 5);
    }
    sqlite3_bind_blob(stmt, 6, share.wrapped_dek.data(),
                      static_cast<int>(share.wrapped_dek.size()), SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 7, share.eph_pub.data(),
                      static_cast<int>(share.eph_pub.size()), SQLITE_TRANSIENT);
    if (!share.opk_id.empty()) {
        sqlite3_bind_text(stmt, 8, share.opk_id.data(), static_cast<int>(share.opk_id.size()),
                          SQLITE_TRANSIENT);
    } else {
        sqlite3_bind_null(stmt, 8);
    }
    sqlite3_bind_int(stmt, 9, share.require_auth ? 1 : 0);
    sqlite3_bind_int64(stmt, 10, share.expires_at);
    sqlite3_bind_int64(stmt, 11, share.max_views);
    const int rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        throw std::runtime_error(std::string("create_share failed: ") +
                                 sqlite3_errmsg(lease.db()));
    }
    return sqlite3_changes(lease.db()) > 0;
}

std::optional<ShareRecord> Database::find_share(std::string_view share_id) {
    auto lease = acquire();
    static constexpr const char* kSelectShareSql =
        "SELECT share_id, note_id, owner_id, mode, target_user_id, wrapped_dek, eph_pub, "
        "       opk_id, require_auth, expires_at, max_views, view_count, revoked "
        "FROM share_links WHERE share_id = ?;";
    sqlite3_stmt* stmt = lease.prepare_cached(kSelectShareSql);
    StmtResetGuard guard{stmt};
    sqlite3_bind_text(stmt, 1, share_id.data(), static_cast<int>(share_id.size()),
                      SQLITE_TRANSIENT);
    const int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        ShareRecord s;
        s.share_id = col_text(stmt, 0);
        s.note_id = col_text(stmt, 1);
        s.owner_id = sqlite3_column_int64(stmt, 2);
        s.mode = col_text(stmt, 3);
        if (sqlite3_column_type(stmt, 4) != SQLITE_NULL) {
            s.target_user_id = sqlite3_column_int64(stmt, 4);
        }
        s.wrapped_dek = col_blob(stmt, 5);
        s.eph_pub = col_blob(stmt, 6);
        if (sqlite3_column_type(stmt, 7) != SQLITE_NULL) {
            s.opk_id = col_text(stmt, 7);
        }
        s.require_auth = sqlite3_column_int(stmt, 8) != 0;
        s.expires_at = sqlite3_column_int64(stmt, 9);
        s.max_views = sqlite3_column_int64(stmt, 10);
        s.view_count = sqlite3_column_int64(stmt, 11);
        s.revoked = sqlite3_column_int(stmt, 12) != 0;
        return s;
    }
    if (rc == SQLITE_DONE) return std::nullopt;
    throw std::runtime_error(std::string("find_share failed: ") +
                             sqlite3_errmsg(lease.db()));
}

std::vector<ShareRecord> Database::list_received_shares(std::int64_t user_id) {
    auto lease = acquire();
    std::vector<ShareRecord> out;
    static constexpr const char* kSelectReceivedSql =
        "SELECT share_id, note_id, owner_id, mode, target_user_id, wrapped_dek, eph_pub, "
        "       opk_id, require_auth, expires_at, max_views, view_count, revoked "
        "FROM share_links WHERE mode = 'E2EE' AND target_user_id = ? AND revoked = 0 "
        "ORDER BY expires_at DESC;";
    sqlite3_stmt* stmt = lease.prepare_cached(kSelectReceivedSql);
    StmtResetGuard guard{stmt};
    sqlite3_bind_int64(stmt, 1, user_id);
    while (true) {
        const int rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            ShareRecord s;
            s.share_id = col_text(stmt, 0);
            s.note_id = col_text(stmt, 1);
            s.owner_id = sqlite3_column_int64(stmt, 2);
            s.mode = col_text(stmt, 3);
            if (sqlite3_column_type(stmt, 4) != SQLITE_NULL) {
                s.target_user_id = sqlite3_column_int64(stmt, 4);
            }
            s.wrapped_dek = col_blob(stmt, 5);
            s.eph_pub = col_blob(stmt, 6);
            if (sqlite3_column_type(stmt, 7) != SQLITE_NULL) {
                s.opk_id = col_text(stmt, 7);
            }
            s.require_auth = sqlite3_column_int(stmt, 8) != 0;
            s.expires_at = sqlite3_column_int64(stmt, 9);
            s.max_views = sqlite3_column_int64(stmt, 10);
            s.view_count = sqlite3_column_int64(stmt, 11);
            s.revoked = sqlite3_column_int(stmt, 12) != 0;
            out.push_back(std::move(s));
        } else if (rc == SQLITE_DONE) {
            break;
        } else {
            throw std::runtime_error(std::string("list_received_shares failed: ") +
                                     sqlite3_errmsg(lease.db()));
        }
    }
    return out;
}

bool Database::revoke_share(std::string_view share_id, std::int64_t owner_id) {
    auto lease = acquire();
    static constexpr const char* kRevokeShareSql =
        "UPDATE share_links SET revoked = 1, wrapped_dek = NULL "
        "WHERE share_id = ? AND owner_id = ? AND revoked = 0;";
    sqlite3_stmt* stmt = lease.prepare_cached(kRevokeShareSql);
    StmtResetGuard guard{stmt};
    sqlite3_bind_text(stmt, 1, share_id.data(), static_cast<int>(share_id.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, owner_id);
    const int rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        throw std::runtime_error(std::string("revoke_share failed: ") +
                                 sqlite3_errmsg(lease.db()));
    }
    return sqlite3_changes(lease.db()) > 0;
}

} // namespace sn
