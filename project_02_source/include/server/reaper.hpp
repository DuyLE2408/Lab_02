#pragma once
// ============================================================================
// reaper.hpp — TV4: Background Min-Heap Reaper & Crypto-Shredding (Trick 4.3)
// ============================================================================
// Thay vi polling quet toan bang SQLite moi giay (O(N)), server duy tri mot
// Min-Heap (expires_at, target, id) tren RAM va cho luong nen ngu dung den
// moc top.expires_at bang std::condition_variable::wait_until().
//   - Khi idle: 0% CPU, 0 truy van SQLite, 0 Disk I/O.
//   - Khi den han: thuc hien Crypto-Shredding (xoa wrapped_dek = NULL / X'')
//     va xoa tep .enc khoi BlobStorage neu note da het tham chieu.
// ============================================================================
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <vector>

#include "common/blob_storage.hpp"
#include "server/database.hpp"

namespace sn {

enum class ReaperTarget : std::uint8_t {
    Share = 0,
    Note = 1
};

struct ReaperItem {
    std::int64_t expires_at = 0;
    ReaperTarget target = ReaperTarget::Share;
    std::string id;

    bool operator>(const ReaperItem& other) const noexcept {
        if (expires_at != other.expires_at) return expires_at > other.expires_at;
        if (target != other.target) return target > other.target;
        return id > other.id;
    }
};

struct ReaperStats {
    std::uint64_t wakeups = 0;
    std::uint64_t shares_shredded = 0;
    std::uint64_t notes_shredded = 0;
    std::uint64_t blobs_deleted = 0;
    std::uint64_t db_queries = 0;
    std::size_t pending_items = 0;
};

class ExpirationReaper {
public:
    ExpirationReaper(Database& db, BlobStorage& blobs);
    ~ExpirationReaper();

    ExpirationReaper(const ExpirationReaper&) = delete;
    ExpirationReaper& operator=(const ExpirationReaper&) = delete;

    // Khoi dong luong nen Min-Heap Reaper (dong thoi nap lai cac muc con han tu SQLite).
    void start();
    // Dung luong nen an toan (idempotent).
    void stop();

    // Dang ky 1 share (URL/E2EE) co expires_at > 0 vao Min-Heap.
    void schedule_share(std::int64_t expires_at, std::string share_id);
    // Dang ky 1 note co TTL (expires_at > 0) vao Min-Heap.
    void schedule_note(std::int64_t expires_at, std::string note_id);

    // Kiem tra ngay & don tep .enc mo coi (neu note da xoa/het han va khong con share active).
    bool try_cleanup_orphan_blob(std::string_view note_id, std::int64_t now_unix);

    ReaperStats stats() const;

private:
    void run_loop();
    void reap_batch(const std::vector<ReaperItem>& due, std::int64_t now_unix);

    Database& db_;
    BlobStorage& blobs_;

    mutable std::mutex mtx_;
    std::condition_variable cv_;
    std::priority_queue<ReaperItem, std::vector<ReaperItem>, std::greater<ReaperItem>> heap_;
    bool running_ = false;
    bool stop_requested_ = false;
    std::thread worker_;

    std::atomic<std::uint64_t> wakeups_{0};
    std::atomic<std::uint64_t> shares_shredded_{0};
    std::atomic<std::uint64_t> notes_shredded_{0};
    std::atomic<std::uint64_t> blobs_deleted_{0};
    std::atomic<std::uint64_t> db_queries_{0};
};

} // namespace sn
