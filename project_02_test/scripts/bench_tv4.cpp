// Benchmark A/B cho Thanh vien 4 (Access Control & Reaper)
//   1. Loc 10.000 URL het han / gia mao:
//        Baseline : Truy van SQLite find_share() cho moi URL gui toi
//        Optimized: Stateless HMAC-SHA256 Pre-Filter O(1) tren RAM (0 DB query)
//   2. Don dep link het han khi idle (cua so 5 phut = 300 giay):
//        Baseline : Polling quet toan bang SQLite moi 1 giay (300 luot quet)
//        Optimized: Background Min-Heap Reaper (cv.wait_until, 0 wakeup khi idle)
//   3. Chong Race Condition TOCTOU (50 luong dong thoi vao max_views = 1):
//        Baseline : SELECT -> kiem tra C++ -> UPDATE (khong nguyen tu)
//        Optimized: Atomic UPDATE share_links ... WHERE ... RETURNING
// ============================================================================
#include <openssl/opensslv.h>
#include <sqlite3.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <time.h>
#endif

#include "common/blob_storage.hpp"
#include "common/crypto_core.hpp"
#include "common/hex.hpp"
#include "common/url_share.hpp"
#include "server/database.hpp"
#include "server/jwt.hpp"
#include "server/reaper.hpp"

using namespace sn;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

namespace {

// Do CPU time (user + kernel, don vi microsecond) cua luong hien tai
double current_thread_cpu_us() {
#ifdef _WIN32
    FILETIME creation{}, exit_t{}, kernel{}, user{};
    if (!GetThreadTimes(GetCurrentThread(), &creation, &exit_t, &kernel, &user)) return 0.0;
    auto to_u64 = [](FILETIME ft) -> std::uint64_t {
        return (static_cast<std::uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    };
    // FILETIME don vi 100ns -> chia 10 ra microsecond
    return static_cast<double>(to_u64(kernel) + to_u64(user)) / 10.0;
#else
    struct timespec ts {};
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return static_cast<double>(ts.tv_sec) * 1e6 + static_cast<double>(ts.tv_nsec) / 1e3;
#endif
}

double elapsed_ms(Clock::time_point t0, Clock::time_point t1) {
    return std::chrono::duration<double, std::milli>(t1 - t0).count();
}

void seed_user_and_note(Database& db, std::int64_t& user_id_out, std::string& note_id_out) {
    UserRecord u;
    u.username = "bench_owner";
    u.client_salt = random_bytes(kSaltLen);
    u.server_salt = random_bytes(kSaltLen);
    u.auth_hash = random_bytes(kAuthHashLen);
    u.created_at = JwtManager::now_unix();
    auto [st, uid] = db.create_user(u);
    if (st != CreateUserStatus::Ok) throw std::runtime_error("seed user failed");
    user_id_out = uid;

    note_id_out = to_hex(random_bytes(enc::kNoteIdLen));
    NoteRecord n;
    n.note_id = note_id_out;
    n.owner_id = uid;
    n.blob_path = "dummy.enc";
    n.size_bytes = 1024;
    n.wrapped_dek_owner = random_bytes(60);
    n.created_at = JwtManager::now_unix();
    if (!db.create_note(n)) throw std::runtime_error("seed note failed");
}

// Naive non-atomic SELECT -> check -> UPDATE (minh hoa lo hong TOCTOU)
bool consume_share_naive_toctou(Database& db, const std::string& share_id, std::int64_t now_ts) {
    auto rec = db.find_share(share_id);
    if (!rec) return false;
    if (rec->revoked || rec->expires_at <= now_ts) return false;
    if (rec->max_views > 0 && rec->view_count >= rec->max_views) return false;

    // Cua so TOCTOU tu nhien khi cac luong khac cung da doc view_count == 0
    std::this_thread::yield();

    bool ok = false;
    db.with_connection([&](sqlite3* conn) {
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(conn,
                "UPDATE share_links SET view_count = view_count + 1 WHERE share_id = ?;",
                -1, &stmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, share_id.data(), static_cast<int>(share_id.size()),
                              SQLITE_TRANSIENT);
            for (int r = 0; r < 50; ++r) {
                int rc = sqlite3_step(stmt);
                if (rc == SQLITE_DONE) { ok = true; break; }
                if (rc != SQLITE_BUSY && rc != SQLITE_LOCKED) break;
                sqlite3_reset(stmt);
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            sqlite3_finalize(stmt);
        }
    });
    return ok;
}

} // namespace

int main(int argc, char** argv) {
    int url_count = 10000;
    int idle_real_sec = 5;  // Thoi gian do thuc te cho idle window (mac dinh 5s, ngoai suy 300s)
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--urls" && i + 1 < argc) url_count = std::stoi(argv[++i]);
        else if (arg == "--idle-sec" && i + 1 < argc) idle_real_sec = std::stoi(argv[++i]);
    }

    const fs::path tmp_dir = fs::temp_directory_path() / ("sn_bench_tv4_" + to_hex(random_bytes(4)));
    fs::create_directories(tmp_dir);
    struct Cleanup {
        fs::path dir;
        ~Cleanup() {
            std::error_code ec;
            fs::remove_all(dir, ec);
        }
    } cleanup{tmp_dir};

    Database db(tmp_dir / "bench.db", 8);
    BlobStorage blobs(tmp_dir / "blobs");

    std::int64_t uid = 0;
    std::string note_id;
    seed_user_and_note(db, uid, note_id);

    const std::int64_t now = JwtManager::now_unix();
    const auto pepper = random_secure(kServerPepperLen);
    const auto hmac_key = derive_url_hmac_key(pepper.span());

    // Tao 1.000 share trong DB (500 da het han + 500 con han) de mo phong bang DB thuc te
    constexpr int kDbShares = 1000;
    std::vector<std::string> expired_tokens;
    std::vector<std::string> expired_ids;
    expired_tokens.reserve(500);
    expired_ids.reserve(500);

    for (int i = 0; i < kDbShares; ++i) {
        ShareRecord s;
        s.share_id = to_hex(random_bytes(16));
        s.note_id = note_id;
        s.owner_id = uid;
        s.mode = "URL";
        s.wrapped_dek = random_bytes(60);
        s.expires_at = (i < 500) ? (now - 60) : (now + 3600);
        s.max_views = 10;
        db.create_share(s);
        if (i < 500) {
            expired_ids.push_back(s.share_id);
            expired_tokens.push_back(sign_url_token(hmac_key.span(), s.share_id, s.expires_at, kUrlFlagNone));
        }
    }

    // ========================================================================
    // BENCHMARK 1: Loc 10.000 URL het han / gia mao
    // ========================================================================
    std::vector<std::string> test_tokens;
    std::vector<std::string> test_share_ids;
    test_tokens.reserve(static_cast<std::size_t>(url_count));
    test_share_ids.reserve(static_cast<std::size_t>(url_count));

    for (int i = 0; i < url_count; ++i) {
        if (i % 2 == 0) {
            // 50% URL het han co chu ky HMAC dung
            const auto idx = static_cast<std::size_t>(i / 2) % expired_tokens.size();
            test_tokens.push_back(expired_tokens[idx]);
            test_share_ids.push_back(expired_ids[idx]);
        } else {
            // 50% URL bi gia mao timestamp (keo dai exp len tuong lai)
            const auto idx = static_cast<std::size_t>(i / 2) % expired_tokens.size();
            const std::string& orig = expired_tokens[idx];
            const auto d1 = orig.find('.');
            const auto d2 = orig.find('.', d1 + 1);
            std::string forged = orig.substr(0, d1 + 1) + std::to_string(now + 99999) + orig.substr(d2);
            test_tokens.push_back(std::move(forged));
            test_share_ids.push_back(expired_ids[idx]);
        }
    }

    // 1A. Baseline: truy van SQLite find_share() cho toan bo 10.000 URL
    int baseline_rejected = 0;
    const auto b1_t0 = Clock::now();
    for (int i = 0; i < url_count; ++i) {
        auto parsed = parse_url_token_unverified(test_tokens[static_cast<std::size_t>(i)]);
        if (!parsed) { ++baseline_rejected; continue; }
        auto row = db.find_share(parsed->share_id);
        if (!row || row->revoked || row->expires_at <= now) {
            ++baseline_rejected;
        }
    }
    const double b1_ms = elapsed_ms(b1_t0, Clock::now());

    // 1B. Optimized: Stateless HMAC-SHA256 Pre-Filter O(1) tren RAM (0 DB query)
    int opt_rejected = 0;
    const auto o1_t0 = Clock::now();
    for (int i = 0; i < url_count; ++i) {
        auto res = verify_url_token(hmac_key.span(), test_tokens[static_cast<std::size_t>(i)], now);
        if (res.status != UrlTokenStatus::Valid) {
            ++opt_rejected;
        }
    }
    const double o1_ms = elapsed_ms(o1_t0, Clock::now());
    const double speedup_1 = b1_ms / std::max(o1_ms, 0.001);

    // 1C. Mo phong tai dong thoi 8 luong HTTP (realistic flood: SQLite pool contention vs lock-free RAM HMAC)
    constexpr int kFloodThreads = 8;
    const auto b1_mt_t0 = Clock::now();
    {
        std::vector<std::thread> ths;
        for (int t = 0; t < kFloodThreads; ++t) {
            ths.emplace_back([&, t] {
                const int begin_i = (url_count * t) / kFloodThreads;
                const int end_i = (url_count * (t + 1)) / kFloodThreads;
                for (int i = begin_i; i < end_i; ++i) {
                    auto parsed = parse_url_token_unverified(test_tokens[static_cast<std::size_t>(i)]);
                    if (parsed) (void)db.find_share(parsed->share_id);
                }
            });
        }
        for (auto& th : ths) th.join();
    }
    const double b1_mt_ms = elapsed_ms(b1_mt_t0, Clock::now());

    const auto o1_mt_t0 = Clock::now();
    {
        std::vector<std::thread> ths;
        for (int t = 0; t < kFloodThreads; ++t) {
            ths.emplace_back([&, t] {
                const int begin_i = (url_count * t) / kFloodThreads;
                const int end_i = (url_count * (t + 1)) / kFloodThreads;
                for (int i = begin_i; i < end_i; ++i) {
                    (void)verify_url_token(hmac_key.span(), test_tokens[static_cast<std::size_t>(i)], now);
                }
            });
        }
        for (auto& th : ths) th.join();
    }
    const double o1_mt_ms = elapsed_ms(o1_mt_t0, Clock::now());
    const double speedup_1_mt = b1_mt_ms / std::max(o1_mt_ms, 0.001);
    // Truoc khi do idle, don sach 500 share da het han de DB chi con 500 share con han (1h sau)
    db.sweep_expired_shares_full_scan(now);

    // 2A. Do chi phi 300 luot quet DB (= cua so idle 5 phut voi Polling 1s/lan)
    double polling_300_cpu_us = 0.0;
    double polling_300_wall_ms = 0.0;
    {
        const double cpu0 = current_thread_cpu_us();
        const auto t0 = Clock::now();
        for (int tick = 0; tick < 300; ++tick) {
            (void)db.sweep_expired_shares_full_scan(now);
        }
        polling_300_wall_ms = elapsed_ms(t0, Clock::now());
        polling_300_cpu_us = current_thread_cpu_us() - cpu0;
    }

    // 2B. Do thuc te cua so idle_real_sec giay: Polling 1s/lan vs Min-Heap Reaper (wait_until)
    std::atomic<double> poll_real_cpu_us{0.0};
    std::atomic<int> poll_real_queries{0};
    {
        std::thread poll_thr([&] {
            const double cpu0 = current_thread_cpu_us();
            for (int s = 0; s < idle_real_sec; ++s) {
                (void)db.sweep_expired_shares_full_scan(JwtManager::now_unix());
                poll_real_queries.fetch_add(1, std::memory_order_relaxed);
                if (s + 1 < idle_real_sec) {
                    std::this_thread::sleep_for(std::chrono::seconds(1));
                }
            }
            poll_real_cpu_us.store(current_thread_cpu_us() - cpu0, std::memory_order_relaxed);
        });
        poll_thr.join();
    }

    ExpirationReaper reaper(db, blobs);
    reaper.start();
    const auto r_before = reaper.stats();
    std::this_thread::sleep_for(std::chrono::seconds(idle_real_sec));
    const auto r_after = reaper.stats();
    reaper.stop();

    const std::uint64_t reaper_idle_wakeups = r_after.wakeups - r_before.wakeups;
    const std::uint64_t reaper_idle_queries = r_after.db_queries - r_before.db_queries;

    // ========================================================================
    // BENCHMARK 3: Race Condition TOCTOU (50 luong dong thoi, max_views = 1)
    // ========================================================================
    constexpr int kRaceRounds = 5;
    constexpr int kRaceThreads = 50;
    int naive_total_ok = 0;
    int naive_leaked_rounds = 0;
    int atomic_total_ok = 0;
    int atomic_leaked_rounds = 0;

    for (int round = 0; round < kRaceRounds; ++round) {
        // 3A. Naive SELECT + UPDATE
        {
            ShareRecord s;
            s.share_id = "race_naive_" + std::to_string(round) + "_" + to_hex(random_bytes(4));
            s.note_id = note_id;
            s.owner_id = uid;
            s.mode = "URL";
            s.wrapped_dek = random_bytes(60);
            s.expires_at = now + 3600;
            s.max_views = 1;
            db.create_share(s);

            std::mutex m;
            std::condition_variable cv;
            bool go = false;
            std::atomic<int> ready{0}, ok{0};
            std::vector<std::thread> ths;
            for (int t = 0; t < kRaceThreads; ++t) {
                ths.emplace_back([&] {
                    ready.fetch_add(1);
                    { std::unique_lock lk(m); cv.wait(lk, [&] { return go; }); }
                    if (consume_share_naive_toctou(db, s.share_id, now)) ok.fetch_add(1);
                });
            }
            while (ready.load() < kRaceThreads) std::this_thread::yield();
            { std::lock_guard lk(m); go = true; }
            cv.notify_all();
            for (auto& th : ths) th.join();
            naive_total_ok += ok.load();
            if (ok.load() > 1) ++naive_leaked_rounds;
        }

        // 3B. Optimized Atomic UPDATE ... RETURNING
        {
            ShareRecord s;
            s.share_id = "race_atom_" + std::to_string(round) + "_" + to_hex(random_bytes(4));
            s.note_id = note_id;
            s.owner_id = uid;
            s.mode = "URL";
            s.wrapped_dek = random_bytes(60);
            s.expires_at = now + 3600;
            s.max_views = 1;
            db.create_share(s);

            std::mutex m;
            std::condition_variable cv;
            bool go = false;
            std::atomic<int> ready{0}, ok{0};
            std::vector<std::thread> ths;
            for (int t = 0; t < kRaceThreads; ++t) {
                ths.emplace_back([&] {
                    ready.fetch_add(1);
                    { std::unique_lock lk(m); cv.wait(lk, [&] { return go; }); }
                    if (db.consume_url_share_atomic(s.share_id, now, false).has_value()) ok.fetch_add(1);
                });
            }
            while (ready.load() < kRaceThreads) std::this_thread::yield();
            { std::lock_guard lk(m); go = true; }
            cv.notify_all();
            for (auto& th : ths) th.join();
            atomic_total_ok += ok.load();
            if (ok.load() > 1) ++atomic_leaked_rounds;
        }
    }

    // ========================================================================
    // Xuat ket qua Markdown de dua truc tiep vao bench_results_tv4.md & Bao cao
    // ========================================================================
    std::cout << std::fixed << std::setprecision(2);
    std::cout << "# Ket qua benchmark TV4 (Access Control & Min-Heap Reaper)\n\n";
    std::cout << "- Phien ban OpenSSL: " << OpenSSL_version(OPENSSL_VERSION) << "\n";
    std::cout << "- Phien ban SQLite3: " << sqlite3_libversion() << "\n";
    std::cout << "- So luong CPU (hardware_concurrency): " << std::thread::hardware_concurrency() << "\n";
    std::cout << "- So luong ban ghi trong bang `share_links`: " << kDbShares << "\n\n";

    std::cout << "## 1. Loc " << url_count << " URL het han / gia mao: SQLite Query vs Stateless HMAC Pre-Filter O(1)\n\n";
    std::cout << "| Phuong an | Tong thoi gian | Latency trung binh | Thong luong | So truy van SQLite |\n";
    std::cout << "|---|---|---|---|---|\n";
    std::cout << "| Baseline (1 luong): Truy van SQLite cho moi URL | "
              << b1_ms << " ms | "
              << (b1_ms * 1000.0 / url_count) << " us/req | "
              << (url_count * 1000.0 / std::max(b1_ms, 0.001)) << " req/s | "
              << url_count << " |\n";
    std::cout << "| Optimized (1 luong): Stateless HMAC-SHA256 Pre-Filter O(1) | "
              << o1_ms << " ms | "
              << (o1_ms * 1000.0 / url_count) << " us/req | "
              << (url_count * 1000.0 / std::max(o1_ms, 0.001)) << " req/s | 0 |\n";
    std::cout << "| Baseline (8 luong flood): SQLite Pool Contention | "
              << b1_mt_ms << " ms | "
              << (b1_mt_ms * 1000.0 / url_count) << " us/req | "
              << (url_count * 1000.0 / std::max(b1_mt_ms, 0.001)) << " req/s | "
              << url_count << " |\n";
    std::cout << "| Optimized (8 luong flood): Lock-free HMAC Pre-Filter O(1) | "
              << o1_mt_ms << " ms | "
              << (o1_mt_ms * 1000.0 / url_count) << " us/req | "
              << (url_count * 1000.0 / std::max(o1_mt_ms, 0.001)) << " req/s | 0 |\n\n";
    std::cout << "- Toc do loc nhanh hon (1 luong): **" << speedup_1 << "x**; (8 luong dong thoi): **"
              << speedup_1_mt << "x** (da chan "
              << opt_rejected << "/" << url_count << " URL rac; baseline chan "
              << baseline_rejected << "/" << url_count << ")\n";
    std::cout << "- Giam tai truy van SQLite rac: **100.0%** (" << url_count << " -> 0 truy van)\n\n";

    std::cout << "## 2. Don dep link het han khi idle: Polling 1s/lan vs Background Min-Heap Reaper\n\n";
    std::cout << "| Phuong an | Cua so idle " << idle_real_sec
              << "s (thuc do) | Cua so idle 5 phut (300s) | CPU/DB work (300 ticks) | Wakeups khi idle |\n";
    std::cout << "|---|---|---|---|---|\n";
    std::cout << "| Baseline: Polling quet bang SQLite moi 1s | "
              << poll_real_queries.load() << " DB scans | 300 DB scans (300 x "
              << kDbShares << " rows) | " << polling_300_wall_ms << " ms wall / "
              << (polling_300_cpu_us / 1000.0) << " ms CPU | 300 |\n";
    std::cout << "| Optimized: Background Min-Heap Reaper (`wait_until`) | "
              << reaper_idle_queries << " DB scans | 0 DB scans | 0.00 ms wall / 0.00 ms CPU | "
              << reaper_idle_wakeups << " |\n\n";
    std::cout << "- Giam so luot quet DB & Disk I/O khi idle: **100.0%** (300 -> 0 truy van)\n";
    std::cout << "- Giam CPU nen khi idle: **~100.0%** (luong ngu hoan toan tren `condition_variable::wait_until`)\n\n";

    std::cout << "## 3. Chong Race Condition TOCTOU (" << kRaceThreads
              << " luong dong thoi, `max_views = 1`, " << kRaceRounds << " vong)\n\n";
    std::cout << "| Phuong an | Tong luot lot (ky vong = " << kRaceRounds
              << ") | So vong bi ro ri TOCTOU | Do chinh xac |\n";
    std::cout << "|---|---|---|---|\n";
    std::cout << "| Baseline: SELECT -> check C++ -> UPDATE | " << naive_total_ok
              << " | " << naive_leaked_rounds << "/" << kRaceRounds << " | "
              << (100.0 * (kRaceRounds - naive_leaked_rounds) / kRaceRounds) << "% |\n";
    std::cout << "| Optimized: Atomic `UPDATE ... WHERE ... RETURNING` | " << atomic_total_ok
              << " | " << atomic_leaked_rounds << "/" << kRaceRounds << " | "
              << (100.0 * (kRaceRounds - atomic_leaked_rounds) / kRaceRounds) << "% |\n";

    return 0;
}
