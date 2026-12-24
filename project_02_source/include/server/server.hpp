#pragma once
// HTTPS TLS 1.3 Server Core (TV2 + TV3 E2EE + TV4 Temp URL / Reaper):
// - httplib::SSLServer ep buoc TLS 1.3 toi thieu
// - Zero-Knowledge Split-Key Auth (/prelogin, /register, /login, /logout, /refresh)
// - Anti-User-Enumeration (Trick 2.3), Ed25519 JWT + Revocation (Trick 2.2), Rate Limiter
// - Notes API (TV1+2): POST/GET/DELETE /api/notes voi streaming .enc va ownership check
// - E2EE API (TV3): /api/keys/opk, /api/keys/:user/bundle, /api/shares/e2ee, /api/shares/received
// - Temp URL & ACL (TV4): POST /api/shares/url, GET /s/:token (HMAC Pre-Filter + Atomic UPDATE),
//   DELETE /api/shares/:share_id, GET /api/shares/mine, Background Min-Heap Reaper
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include "common/argon2id.hpp"
#include "common/blob_storage.hpp"
#include "common/secure_bytes.hpp"
#include "server/database.hpp"
#include "server/jwt.hpp"
#include "server/rate_limiter.hpp"
#include "server/reaper.hpp"

namespace httplib {
class SSLServer;
struct Request;
struct Response;
} // namespace httplib

namespace sn {

struct ServerConfig {
    std::string host = "127.0.0.1";
    int port = 8443;
    std::filesystem::path cert_path;
    std::filesystem::path key_path;
    std::filesystem::path db_path = "data/secnote.db";
    std::filesystem::path blob_root = "data/blobs";

    // Server Pepper 32B doc tu bien moi truong NOTE_SERVER_PEPPER (tach khoi .db)
    SecureBytes pepper;
    // Tuy chon: 32B seed Ed25519 cho JWT (neu rong se sinh ngau nhien moi lan khoi dong)
    std::optional<SecureBytes> jwt_seed;
    // Tuy chon: 32B khoa ky HMAC cho Temporary URL (neu rong se dan xuat tu pepper qua HKDF)
    std::optional<SecureBytes> url_hmac_key;
    // Bat background Min-Heap Reaper (Trick 4.3)
    bool enable_reaper = true;

    Argon2idParams server_argon2_params = kServerArgon2idParams;  // 16 MiB, t=2, p=1
    std::size_t db_pool_size = 4;
    std::uint64_t max_note_bytes = 256ULL * 1024 * 1024;          // 256 MB
    std::int64_t access_ttl_sec = 900;                            // 15 phut
    std::int64_t refresh_ttl_sec = 7 * 24 * 3600;                 // 7 ngay

    // Rate limit dang nhap chong brute-force
    double login_rate_capacity = 5.0;
    double login_rate_refill_per_sec = 5.0 / 60.0;
};

class SecNoteServer {
public:
    explicit SecNoteServer(ServerConfig cfg);
    ~SecNoteServer();

    SecNoteServer(const SecNoteServer&) = delete;
    SecNoteServer& operator=(const SecNoteServer&) = delete;

    // Bind & listen blocking (tra ve false neu bind that bai).
    bool listen();
    // Bind truoc roi chay tren thread rieng (rat tien cho integration test voi port=0).
    int bind_to_any_port();
    bool listen_after_bind();
    void stop();
    bool is_running() const;

    // Auth Middleware: verify Ed25519 Access JWT tren RAM (0 DB read).
    // Neu that bai, tu dien response 401 Unauthorized va tra std::nullopt.
    std::optional<JwtClaims> authenticate(const httplib::Request& req,
                                          httplib::Response& res) const;

    // Expose cac thanh phan loi de TV3 (E2EE) va TV4 (Temp URL) dang ky them route / kiem thu.
    httplib::SSLServer& http_server();
    Database& db() noexcept { return db_; }
    BlobStorage& blobs() noexcept { return blobs_; }
    JwtManager& jwt() noexcept { return jwt_; }
    ExpirationReaper& reaper() noexcept { return reaper_; }
    std::span<const std::uint8_t> url_hmac_key() const noexcept { return url_hmac_key_.span(); }

    // Chi so chan doan Stateless HMAC Pre-Filter (Trick 4.1) phuc vu unit test & QA.
    std::uint64_t url_prefilter_rejected_count() const noexcept {
        return url_prefilter_rejected_.load(std::memory_order_relaxed);
    }
    std::uint64_t url_db_hit_count() const noexcept {
        return url_db_hits_.load(std::memory_order_relaxed);
    }

private:
    void register_routes();

    // Auth handlers (TV2)
    void handle_prelogin(const httplib::Request& req, httplib::Response& res);
    void handle_register(const httplib::Request& req, httplib::Response& res);
    void handle_login(const httplib::Request& req, httplib::Response& res);
    void handle_logout(const httplib::Request& req, httplib::Response& res);
    void handle_refresh(const httplib::Request& req, httplib::Response& res);

    // Notes handlers (TV1+2)
    void handle_list_notes(const httplib::Request& req, httplib::Response& res);
    void handle_get_note(const httplib::Request& req, httplib::Response& res);
    void handle_delete_note(const httplib::Request& req, httplib::Response& res);

    // E2EE handlers (TV3)
    // POST /api/keys/opk — upload lo OPK moi (JWT bat buoc)
    void handle_upload_opk(const httplib::Request& req, httplib::Response& res);
    // GET /api/keys/:username/bundle — lay PreKey bundle (identity_pub, spk, 1 opk)
    void handle_get_key_bundle(const httplib::Request& req, httplib::Response& res);
    // POST /api/shares/e2ee — tao share E2EE (JWT bat buoc)
    void handle_create_e2ee_share(const httplib::Request& req, httplib::Response& res);
    // GET /api/shares/received — danh sach share nhan duoc (JWT bat buoc)
    void handle_list_received_shares(const httplib::Request& req, httplib::Response& res);
    // GET /api/shares/:share_id — chi tiet 1 share (de Bob lay envelope + eph_pub)
    void handle_get_share(const httplib::Request& req, httplib::Response& res);
    // GET /api/shares/:share_id/blob — tai file .enc cua share E2EE (JWT bat buoc)
    void handle_get_share_blob(const httplib::Request& req, httplib::Response& res);
    // GET /api/keys/:username/identity — lay identity_pub cho verify-key (khong dot OPK)
    void handle_get_user_identity(const httplib::Request& req, httplib::Response& res);

    // Temp URL & Access Control handlers (TV4)
    // POST /api/shares/url — tao link chia se tam thoi (JWT bat buoc)
    void handle_create_url_share(const httplib::Request& req, httplib::Response& res);
    // GET /s/:token — truy cap link tam thoi (HMAC Pre-Filter O(1) + Atomic UPDATE RETURNING)
    void handle_access_temp_url(const httplib::Request& req, httplib::Response& res);
    // DELETE /api/shares/:share_id — huy chia se tuc thi + crypto-shredding (JWT bat buoc)
    void handle_revoke_share(const httplib::Request& req, httplib::Response& res);
    // GET /api/shares/mine — liet ke cac chia se cua nguoi dung (JWT bat buoc)
    void handle_list_my_shares(const httplib::Request& req, httplib::Response& res);

    ServerConfig cfg_;
    Database db_;
    BlobStorage blobs_;
    JwtManager jwt_;
    SecureBytes url_hmac_key_;
    ExpirationReaper reaper_;
    RateLimiter login_limiter_;
    RateLimiter general_auth_limiter_;

    std::atomic<std::uint64_t> url_prefilter_rejected_{0};
    std::atomic<std::uint64_t> url_db_hits_{0};

    // Tham so gia (co dinh theo phien server) de chay Argon2id gia khi user khong ton tai (Trick 2.3)
    std::array<std::uint8_t, kSaltLen> dummy_server_salt_{};
    std::array<std::uint8_t, kAuthHashLen> dummy_auth_hash_{};

    std::unique_ptr<httplib::SSLServer> server_;
};

} // namespace sn
