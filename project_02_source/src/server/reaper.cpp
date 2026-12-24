#include "server/reaper.hpp"

#include <algorithm>
#include <chrono>
#include <utility>

namespace sn {

namespace {

std::int64_t now_unix_sec() noexcept {
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

} // namespace

ExpirationReaper::ExpirationReaper(Database& db, BlobStorage& blobs)
    : db_(db), blobs_(blobs) {}

ExpirationReaper::~ExpirationReaper() {
    stop();
}

void ExpirationReaper::start() {
    std::lock_guard lock(mtx_);
    if (running_) return;

    stop_requested_ = false;

    // Nap lai cac share & note co expires_at > 0 tu SQLite (phuc hoi sau restart server)
    const auto expiring_shares = db_.list_expiring_shares();
    const auto expiring_notes = db_.list_expiring_notes();
    db_queries_.fetch_add(2, std::memory_order_relaxed);

    for (const auto& [exp, sid] : expiring_shares) {
        if (exp > 0) heap_.push(ReaperItem{exp, ReaperTarget::Share, sid});
    }
    for (const auto& [exp, nid] : expiring_notes) {
        if (exp > 0) heap_.push(ReaperItem{exp, ReaperTarget::Note, nid});
    }

    running_ = true;
    worker_ = std::thread([this] { run_loop(); });
}

void ExpirationReaper::stop() {
    std::thread to_join;
    {
        std::lock_guard lock(mtx_);
        if (!running_) return;
        stop_requested_ = true;
        running_ = false;
        to_join = std::move(worker_);
    }
    cv_.notify_all();
    if (to_join.joinable()) {
        to_join.join();
    }
}

void ExpirationReaper::schedule_share(std::int64_t expires_at, std::string share_id) {
    if (expires_at <= 0 || share_id.empty()) return;
    bool should_notify = false;
    {
        std::lock_guard lock(mtx_);
        const bool was_empty = heap_.empty();
        const std::int64_t prev_top = was_empty ? 0 : heap_.top().expires_at;
        heap_.push(ReaperItem{expires_at, ReaperTarget::Share, std::move(share_id)});
        // Chi danh thuc luong nen neu muc moi het han som hon top cu (tranh wakeup thua)
        should_notify = was_empty || (expires_at < prev_top);
    }
    if (should_notify) {
        cv_.notify_one();
    }
}

void ExpirationReaper::schedule_note(std::int64_t expires_at, std::string note_id) {
    if (expires_at <= 0 || note_id.empty()) return;
    bool should_notify = false;
    {
        std::lock_guard lock(mtx_);
        const bool was_empty = heap_.empty();
        const std::int64_t prev_top = was_empty ? 0 : heap_.top().expires_at;
        heap_.push(ReaperItem{expires_at, ReaperTarget::Note, std::move(note_id)});
        should_notify = was_empty || (expires_at < prev_top);
    }
    if (should_notify) {
        cv_.notify_one();
    }
}

bool ExpirationReaper::try_cleanup_orphan_blob(std::string_view note_id, std::int64_t now_unix) {
    db_queries_.fetch_add(1, std::memory_order_relaxed);
    if (!db_.is_note_blob_orphan(note_id, now_unix)) return false;

    enc::NoteId id{};
    if (!BlobStorage::parse_note_id(note_id, id)) return false;
    if (blobs_.remove(id)) {
        blobs_deleted_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    return false;
}

ReaperStats ExpirationReaper::stats() const {
    ReaperStats s;
    s.wakeups = wakeups_.load(std::memory_order_relaxed);
    s.shares_shredded = shares_shredded_.load(std::memory_order_relaxed);
    s.notes_shredded = notes_shredded_.load(std::memory_order_relaxed);
    s.blobs_deleted = blobs_deleted_.load(std::memory_order_relaxed);
    s.db_queries = db_queries_.load(std::memory_order_relaxed);
    std::lock_guard lock(mtx_);
    s.pending_items = heap_.size();
    return s;
}

void ExpirationReaper::run_loop() {
    std::unique_lock lock(mtx_);
    while (!stop_requested_) {
        if (heap_.empty()) {
            // Ngu hoan toan khi khong co muc het han -> 0% CPU, 0 DB query
            cv_.wait(lock, [this] { return stop_requested_ || !heap_.empty(); });
            continue;
        }

        const std::int64_t next_exp = heap_.top().expires_at;
        const std::int64_t now = now_unix_sec();
        if (now < next_exp) {
            // Tinh khoang ngu tuong doi va gioi han <= 24h moi lan cho de tranh tran so
            // int64 nanosecond khi expires_at rat xa (vd. 9999999999 trong test E2EE).
            constexpr std::int64_t kMaxWaitSec = 86400;
            const std::int64_t wait_sec = std::min(next_exp - now, kMaxWaitSec);
            const auto wake_tp = std::chrono::steady_clock::now() + std::chrono::seconds(wait_sec);
            cv_.wait_until(lock, wake_tp, [this, next_exp] {
                return stop_requested_ || heap_.empty() || heap_.top().expires_at < next_exp;
            });
            continue;
        }

        // Rut toan bo muc da den han tai thoi diem hien tai
        std::vector<ReaperItem> due;
        while (!heap_.empty() && heap_.top().expires_at <= now) {
            due.push_back(heap_.top());
            heap_.pop();
        }

        if (due.empty()) continue;
        wakeups_.fetch_add(1, std::memory_order_relaxed);

        lock.unlock();
        try {
            reap_batch(due, now);
        } catch (...) {
            // Khong de loi DB tam thoi lam chet background reaper thread
        }
        lock.lock();
    }
}

void ExpirationReaper::reap_batch(const std::vector<ReaperItem>& due, std::int64_t now_unix) {
    for (const auto& item : due) {
        if (item.target == ReaperTarget::Share) {
            db_queries_.fetch_add(1, std::memory_order_relaxed);
            auto shredded_note_id = db_.crypto_shred_expired_share(item.id, now_unix);
            if (shredded_note_id) {
                shares_shredded_.fetch_add(1, std::memory_order_relaxed);
                try_cleanup_orphan_blob(*shredded_note_id, now_unix);
            }
        } else {
            db_queries_.fetch_add(1, std::memory_order_relaxed);
            if (db_.crypto_shred_expired_note(item.id, now_unix)) {
                notes_shredded_.fetch_add(1, std::memory_order_relaxed);
                try_cleanup_orphan_blob(item.id, now_unix);
            }
        }
    }
}

} // namespace sn
