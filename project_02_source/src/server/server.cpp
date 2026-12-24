#ifndef CPPHTTPLIB_OPENSSL_SUPPORT
#define CPPHTTPLIB_OPENSSL_SUPPORT
#endif
#include "httplib.h"
#include "server/server.hpp"

#include <openssl/crypto.h>
#include <openssl/ssl.h>
#include <algorithm>
#include <fstream>
#include <memory>
#include <nlohmann/json.hpp>
#include <sstream>
#include <stdexcept>
#include <vector>
#include "common/enc_format.hpp"
#include "common/hex.hpp"
#include "common/hmac.hpp"
#include "common/random.hpp"
#include "common/e2ee_core.hpp"
#include "common/url_share.hpp"

namespace sn {

namespace {

constexpr std::size_t kInMemoryUploadThreshold = 4 * 1024 * 1024;  // 4 MB: lon hon se spill sang tep tam
constexpr std::size_t kMaxWrappedDekLen = 512;
constexpr std::size_t kMinWrappedDekLen = 12 + 32 + 16;  // nonce(12) + DEK(32) + tag(16)
constexpr std::size_t kMaxOptionalBlobLen = 64 * 1024;   // 64 KB cho enc_priv_bundle / pubkeys

void send_json(httplib::Response& res, int status, const nlohmann::json& body) {
    res.status = status;
    res.set_content(body.dump(), "application/json");
}

void send_error(httplib::Response& res, int status, std::string_view message) {
    send_json(res, status, nlohmann::json{{"error", message}});
}

std::string client_ip(const httplib::Request& req) {
    return req.remote_addr.empty() ? "unknown" : req.remote_addr;
}

bool parse_optional_hex_field(const nlohmann::json& body,
                              const char* key,
                              std::size_t max_bytes,
                              std::vector<std::uint8_t>& out) {
    if (!body.contains(key) || body[key].is_null()) {
        out.clear();
        return true;
    }
    if (!body[key].is_string()) return false;
    const auto s = body[key].get<std::string>();
    if (s.empty()) {
        out.clear();
        return true;
    }
    if (s.size() > max_bytes * 2) return false;
    auto decoded = from_hex(s);
    if (!decoded) return false;
    out = std::move(*decoded);
    return true;
}

} // namespace

SecNoteServer::SecNoteServer(ServerConfig cfg)
    : cfg_(std::move(cfg)),
      db_(cfg_.db_path, cfg_.db_pool_size),
      blobs_(cfg_.blob_root),
      jwt_(cfg_.jwt_seed && !cfg_.jwt_seed->empty()
               ? JwtManager::from_private_seed(cfg_.jwt_seed->span(), cfg_.access_ttl_sec, cfg_.refresh_ttl_sec)
               : JwtManager::generate(cfg_.access_ttl_sec, cfg_.refresh_ttl_sec)),
      url_hmac_key_([&]() {
          if (cfg_.pepper.size() != kServerPepperLen) {
              throw std::invalid_argument("SecNoteServer: pepper must be exactly 32 bytes");
          }
          if (cfg_.url_hmac_key && !cfg_.url_hmac_key->empty()) {
              if (cfg_.url_hmac_key->size() != kUrlHmacKeyLen) {
                  throw std::invalid_argument("SecNoteServer: url_hmac_key must be exactly 32 bytes");
              }
              return SecureBytes(cfg_.url_hmac_key->span());
          }
          return derive_url_hmac_key(cfg_.pepper.span());
      }()),
      reaper_(db_, blobs_),
      login_limiter_(cfg_.login_rate_capacity, cfg_.login_rate_refill_per_sec),
      general_auth_limiter_(std::max(20.0, cfg_.login_rate_capacity * 4.0),
                            std::max(1.0, cfg_.login_rate_refill_per_sec * 4.0)) {
    if (cfg_.cert_path.empty() || cfg_.key_path.empty()) {
        throw std::invalid_argument("SecNoteServer: TLS certificate and private key paths are required");
    }

    // Sinh dummy salt & dummy hash de chay Argon2id gia cho user khong ton tai (Trick 2.3)
    const auto ds = random_bytes(kSaltLen);
    std::copy_n(ds.begin(), kSaltLen, dummy_server_salt_.begin());
    const auto dh = random_bytes(kAuthHashLen);
    std::copy_n(dh.begin(), kAuthHashLen, dummy_auth_hash_.begin());

    server_ = std::make_unique<httplib::SSLServer>(
        cfg_.cert_path.string().c_str(), cfg_.key_path.string().c_str());
    if (!server_->is_valid()) {
        throw std::runtime_error("SecNoteServer: failed to initialize TLS SSLServer (check cert/key)");
    }

    // Bat buoc TLS 1.3 toi thieu
    SSL_CTX* ctx = server_->ssl_context();
    if (!ctx || SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1) {
        throw std::runtime_error("SecNoteServer: failed to enforce TLS 1.3 minimum version");
    }

    // Gioi han timeout & kich thuoc body chong DoS
    server_->set_read_timeout(30, 0);
    server_->set_write_timeout(30, 0);
    server_->set_payload_max_length(static_cast<std::size_t>(cfg_.max_note_bytes + 1024 * 1024));

    register_routes();

    if (cfg_.enable_reaper) {
        reaper_.start();
    }
}

SecNoteServer::~SecNoteServer() {
    stop();
}

httplib::SSLServer& SecNoteServer::http_server() {
    return *server_;
}

bool SecNoteServer::listen() {
    return server_->listen(cfg_.host, cfg_.port);
}

int SecNoteServer::bind_to_any_port() {
    return server_->bind_to_any_port(cfg_.host);
}

bool SecNoteServer::listen_after_bind() {
    return server_->listen_after_bind();
}

void SecNoteServer::stop() {
    reaper_.stop();
    if (server_ && server_->is_running()) {
        server_->stop();
    }
}

bool SecNoteServer::is_running() const {
    return server_ && server_->is_running();
}

// ---------------- Auth Middleware (Ed25519 JWT, 0 DB read) ----------------

std::optional<JwtClaims> SecNoteServer::authenticate(const httplib::Request& req,
                                                     httplib::Response& res) const {
    if (!req.has_header("Authorization")) {
        send_error(res, 401, "Missing Authorization header");
        return std::nullopt;
    }
    const std::string auth = req.get_header_value("Authorization");
    static constexpr std::string_view kPrefix = "Bearer ";
    if (auth.size() <= kPrefix.size() ||
        std::string_view(auth).substr(0, kPrefix.size()) != kPrefix) {
        send_error(res, 401, "Invalid Authorization scheme");
        return std::nullopt;
    }

    const std::string_view token = std::string_view(auth).substr(kPrefix.size());
    auto claims = jwt_.verify(token, TokenType::Access);
    if (!claims) {
        send_error(res, 401, "Invalid or expired token");
        return std::nullopt;
    }
    return claims;
}

// ---------------- Route Registration ----------------

void SecNoteServer::register_routes() {
    server_->Get("/api/health", [](const httplib::Request&, httplib::Response& res) {
        send_json(res, 200, nlohmann::json{{"status", "ok"}, {"tls", "1.3"}});
    });

    // Auth routes (TV2)
    server_->Post("/api/auth/prelogin", [this](const httplib::Request& req, httplib::Response& res) {
        handle_prelogin(req, res);
    });
    server_->Post("/api/auth/register", [this](const httplib::Request& req, httplib::Response& res) {
        handle_register(req, res);
    });
    server_->Post("/api/auth/login", [this](const httplib::Request& req, httplib::Response& res) {
        handle_login(req, res);
    });
    server_->Post("/api/auth/logout", [this](const httplib::Request& req, httplib::Response& res) {
        handle_logout(req, res);
    });
    server_->Post("/api/auth/refresh", [this](const httplib::Request& req, httplib::Response& res) {
        handle_refresh(req, res);
    });

    // Notes routes (TV1+2)
    // POST /api/notes dung ContentReader streaming de khong nap nguyen file lon vao RAM.
    server_->Post("/api/notes",
                  [this](const httplib::Request& req,
                         httplib::Response& res,
                         const httplib::ContentReader& content_reader) {
        auto claims = authenticate(req, res);
        if (!claims) return;

        // Kiem tra header bat buoc: X-Note-Id (32 hex) va X-Wrapped-Dek (hex)
        if (!req.has_header("X-Note-Id") || !req.has_header("X-Wrapped-Dek")) {
            send_error(res, 400, "Missing X-Note-Id or X-Wrapped-Dek header");
            return;
        }
        const std::string note_id_hex = req.get_header_value("X-Note-Id");
        enc::NoteId note_id{};
        if (!BlobStorage::parse_note_id(note_id_hex, note_id)) {
            send_error(res, 400, "Invalid X-Note-Id (expected 32 hex chars)");
            return;
        }
        const std::string normalized_id = BlobStorage::note_id_to_hex(note_id);

        const auto wrapped_dek = from_hex(req.get_header_value("X-Wrapped-Dek"));
        if (!wrapped_dek || wrapped_dek->size() < kMinWrappedDekLen ||
            wrapped_dek->size() > kMaxWrappedDekLen) {
            send_error(res, 400, "Invalid X-Wrapped-Dek");
            return;
        }

        // Tuy chon TV4: X-Note-Expires-At (unix seconds > now) cho lenh `secnote upload --ttl`
        std::int64_t note_expires_at = 0;
        if (req.has_header("X-Note-Expires-At")) {
            const std::string exp_val = req.get_header_value("X-Note-Expires-At");
            try {
                std::size_t pos = 0;
                note_expires_at = std::stoll(exp_val, &pos, 10);
                if (pos != exp_val.size() || note_expires_at < 0) {
                    send_error(res, 400, "Invalid X-Note-Expires-At");
                    return;
                }
            } catch (...) {
                send_error(res, 400, "Invalid X-Note-Expires-At");
                return;
            }
            if (note_expires_at > 0 && note_expires_at <= JwtManager::now_unix()) {
                send_error(res, 400, "X-Note-Expires-At must be in the future");
                return;
            }
        }

        // Nhan body theo tung chunk: < 4 MB giu RAM, >= 4 MB tu dong spill sang tep tam (RAM co dinh)
        std::string mem_buf;
        std::filesystem::path spill_path;
        std::ofstream spill_out;
        std::uint64_t received = 0;
        bool too_large = false;
        bool io_error = false;

        const bool read_ok = content_reader([&](const char* data, std::size_t len) -> bool {
            if (received + len > cfg_.max_note_bytes) {
                too_large = true;
                return false;
            }
            if (!spill_out.is_open() && received + len > kInMemoryUploadThreshold) {
                spill_path = cfg_.blob_root / ("upload_" + to_hex(random_bytes(8)) + ".part");
                std::filesystem::create_directories(cfg_.blob_root);
                spill_out.open(spill_path, std::ios::binary | std::ios::trunc);
                if (!spill_out) {
                    io_error = true;
                    return false;
                }
                if (!mem_buf.empty()) {
                    spill_out.write(mem_buf.data(), static_cast<std::streamsize>(mem_buf.size()));
                    mem_buf.clear();
                    mem_buf.shrink_to_fit();
                }
            }
            if (spill_out.is_open()) {
                spill_out.write(data, static_cast<std::streamsize>(len));
                if (!spill_out) {
                    io_error = true;
                    return false;
                }
            } else {
                mem_buf.append(data, len);
            }
            received += len;
            return true;
        });

        struct SpillCleanup {
            std::filesystem::path p;
            ~SpillCleanup() {
                if (!p.empty()) {
                    std::error_code ec;
                    std::filesystem::remove(p, ec);
                }
            }
        } cleanup{spill_path};

        if (too_large) {
            if (spill_out.is_open()) spill_out.close();
            send_error(res, 413, "Note exceeds maximum allowed size");
            return;
        }
        if (io_error || !read_ok) {
            if (spill_out.is_open()) spill_out.close();
            send_error(res, 500, "Failed to receive note stream");
            return;
        }

        std::uint64_t stored_bytes = 0;
        try {
            if (spill_out.is_open()) {
                spill_out.close();
                std::ifstream spill_in(spill_path, std::ios::binary);
                stored_bytes = blobs_.put(note_id, spill_in, cfg_.max_note_bytes);
            } else {
                std::istringstream ss(mem_buf);
                stored_bytes = blobs_.put(note_id, ss, cfg_.max_note_bytes);
            }
        } catch (const BlobExists&) {
            send_error(res, 409, "Note ID already exists");
            return;
        } catch (const BlobTooLarge&) {
            send_error(res, 413, "Note exceeds maximum allowed size");
            return;
        } catch (const enc::FormatError& e) {
            send_error(res, 400, std::string("Invalid .enc format: ") + e.what());
            return;
        } catch (const std::exception&) {
            send_error(res, 500, "Storage error");
            return;
        }

        NoteRecord rec;
        rec.note_id = normalized_id;
        rec.owner_id = claims->user_id;
        rec.blob_path = blobs_.path_for(note_id).string();
        rec.size_bytes = stored_bytes;
        rec.wrapped_dek_owner = *wrapped_dek;
        rec.created_at = JwtManager::now_unix();
        rec.expires_at = note_expires_at;

        try {
            if (!db_.create_note(rec)) {
                blobs_.remove(note_id);  // rollback blob tranh file rac
                send_error(res, 409, "Note ID already exists");
                return;
            }
        } catch (const std::exception&) {
            blobs_.remove(note_id);
            send_error(res, 500, "Database error");
            return;
        }

        if (rec.expires_at > 0) {
            reaper_.schedule_note(rec.expires_at, rec.note_id);
        }

        send_json(res, 201, nlohmann::json{
            {"note_id", rec.note_id},
            {"size_bytes", rec.size_bytes},
            {"created_at", rec.created_at},
            {"expires_at", rec.expires_at}
        });
    });

    server_->Get("/api/notes", [this](const httplib::Request& req, httplib::Response& res) {
        handle_list_notes(req, res);
    });

    server_->Get(R"(/api/notes/([0-9a-fA-F]{32}))",
                 [this](const httplib::Request& req, httplib::Response& res) {
        handle_get_note(req, res);
    });

    server_->Delete(R"(/api/notes/([0-9a-fA-F]{32}))",
                    [this](const httplib::Request& req, httplib::Response& res) {
        handle_delete_note(req, res);
    });

    // ============ TV3: E2EE routes ============
    // Upload lo One-Time PreKey moi (JWT bat buoc)
    server_->Post("/api/keys/opk", [this](const httplib::Request& req, httplib::Response& res) {
        handle_upload_opk(req, res);
    });
    // Lay PreKey bundle cua mot user (de Alice chia se E2EE)
    server_->Get(R"(/api/keys/([A-Za-z0-9._-]{3,64})/bundle)",
                 [this](const httplib::Request& req, httplib::Response& res) {
        handle_get_key_bundle(req, res);
    });
    // Lay Identity Public Key cua mot user (khong dot OPK — phuc vu `secnote verify-key`)
    server_->Get(R"(/api/keys/([A-Za-z0-9._-]{3,64})/identity)",
                 [this](const httplib::Request& req, httplib::Response& res) {
        handle_get_user_identity(req, res);
    });
    // Tao share E2EE (Alice -> Bob)
    server_->Post("/api/shares/e2ee", [this](const httplib::Request& req, httplib::Response& res) {
        handle_create_e2ee_share(req, res);
    });
    // ============ TV4: Temp URL & Access Control routes ============
    // Tao link chia se tam thoi (Zero-Knowledge Fragment #key)
    server_->Post("/api/shares/url", [this](const httplib::Request& req, httplib::Response& res) {
        handle_create_url_share(req, res);
    });
    // Liet ke tat ca share cua user dang dang nhap (PHAI dang ky truoc /api/shares/:share_id)
    server_->Get("/api/shares/mine", [this](const httplib::Request& req, httplib::Response& res) {
        handle_list_my_shares(req, res);
    });
    // Danh sach share ma Bob nhan duoc
    server_->Get("/api/shares/received", [this](const httplib::Request& req, httplib::Response& res) {
        handle_list_received_shares(req, res);
    });
    // Huy chia se tuc thi (URL & E2EE) + Crypto-Shredding
    server_->Delete(R"(/api/shares/([A-Za-z0-9._-]{3,64}))",
                    [this](const httplib::Request& req, httplib::Response& res) {
        handle_revoke_share(req, res);
    });
    // Truy cap link chia se tam thoi: Stateless HMAC Pre-Filter O(1) + Atomic UPDATE RETURNING
    server_->Get(R"(/s/([A-Za-z0-9._-]{1,256}))",
                 [this](const httplib::Request& req, httplib::Response& res) {
        handle_access_temp_url(req, res);
    });
    // Chi tiet 1 share (de Bob lay envelope + eph_pub)
    server_->Get(R"(/api/shares/([A-Za-z0-9._-]{3,64}))",
                 [this](const httplib::Request& req, httplib::Response& res) {
        handle_get_share(req, res);
    });
    // Tai file .enc cua share E2EE (cho nguoi nhan hoac chu so huu)
    server_->Get(R"(/api/shares/([A-Za-z0-9._-]{3,64})/blob)",
                 [this](const httplib::Request& req, httplib::Response& res) {
        handle_get_share_blob(req, res);
    });
}

// ---------------- Auth Handlers ----------------

void SecNoteServer::handle_prelogin(const httplib::Request& req, httplib::Response& res) {
    const auto rl = general_auth_limiter_.allow("prelogin:" + client_ip(req));
    if (!rl.allowed) {
        res.set_header("Retry-After", std::to_string(rl.retry_after_seconds));
        send_error(res, 429, "Too many requests");
        return;
    }

    try {
        const auto body = nlohmann::json::parse(req.body);
        if (!body.is_object() || !body.contains("username") || !body["username"].is_string()) {
            send_error(res, 400, "Missing or invalid username");
            return;
        }
        const std::string username = body["username"].get<std::string>();
        if (username.empty() || username.size() > 64) {
            send_error(res, 400, "Invalid username length");
            return;
        }

        const auto user = db_.find_user_by_username(username);
        if (user) {
            send_json(res, 200, nlohmann::json{
                {"client_salt", to_hex(user->client_salt)}
            });
            return;
        }

        // Trick 2.3: Anti-User-Enumeration — tra ve fake_salt nhat quan cho username khong ton tai
        const auto fake_salt = compute_dummy_client_salt(cfg_.pepper.span(), username);
        send_json(res, 200, nlohmann::json{
            {"client_salt", to_hex(fake_salt)}
        });
    } catch (const nlohmann::json::exception&) {
        send_error(res, 400, "Malformed JSON body");
    } catch (const std::exception&) {
        send_error(res, 500, "Internal server error");
    }
}

void SecNoteServer::handle_register(const httplib::Request& req, httplib::Response& res) {
    const auto rl = general_auth_limiter_.allow("register:" + client_ip(req));
    if (!rl.allowed) {
        res.set_header("Retry-After", std::to_string(rl.retry_after_seconds));
        send_error(res, 429, "Too many requests");
        return;
    }

    try {
        const auto body = nlohmann::json::parse(req.body);
        if (!body.is_object() ||
            !body.contains("username") || !body["username"].is_string() ||
            !body.contains("client_salt") || !body["client_salt"].is_string() ||
            !body.contains("auth_key") || !body["auth_key"].is_string()) {
            send_error(res, 400, "Missing required fields: username, client_salt, auth_key");
            return;
        }

        const std::string username = body["username"].get<std::string>();
        if (!validate_username(username)) {
            send_error(res, 400, "Username must be 3-32 chars [a-zA-Z0-9._-]");
            return;
        }

        const auto client_salt = from_hex(body["client_salt"].get<std::string>());
        if (!client_salt || client_salt->size() != kSaltLen) {
            send_error(res, 400, "client_salt must be 16 bytes (32 hex chars)");
            return;
        }

        auto auth_key_raw = from_hex(body["auth_key"].get<std::string>());
        if (!auth_key_raw || auth_key_raw->size() != kAuthKeyLen) {
            send_error(res, 400, "auth_key must be 32 bytes (64 hex chars)");
            return;
        }
        // Chuyen auth_key sang SecureBytes de tu xoa khoi RAM khi ra khoi scope
        SecureBytes auth_key(*auth_key_raw);
        OPENSSL_cleanse(auth_key_raw->data(), auth_key_raw->size());

        UserRecord u;
        u.username = username;
        u.client_salt = *client_salt;
        u.server_salt = random_bytes(kSaltLen);

        // Tuy chon cac truong khoa E2EE cua TV3
        if (!parse_optional_hex_field(body, "ed25519_pub", 64, u.ed25519_pub) ||
            !parse_optional_hex_field(body, "x25519_spk_pub", 64, u.x25519_spk_pub) ||
            !parse_optional_hex_field(body, "spk_sig", 128, u.spk_sig) ||
            !parse_optional_hex_field(body, "enc_priv_bundle", kMaxOptionalBlobLen, u.enc_priv_bundle)) {
            send_error(res, 400, "Invalid optional key bundle fields");
            return;
        }

        // Trick 2.1: Bam AuthKey bang Server Pepper + server_salt + Argon2id
        SecureBytes hash = compute_server_auth_hash(
            cfg_.pepper.span(), auth_key.span(), u.server_salt, cfg_.server_argon2_params);
        u.auth_hash.assign(hash.data(), hash.data() + hash.size());
        u.created_at = JwtManager::now_unix();

        const auto [status, user_id] = db_.create_user(u);
        if (status == CreateUserStatus::DuplicateUsername) {
            send_error(res, 409, "Username already exists");
            return;
        }

        send_json(res, 201, nlohmann::json{
            {"user_id", user_id},
            {"username", u.username}
        });
    } catch (const nlohmann::json::exception&) {
        send_error(res, 400, "Malformed JSON body");
    } catch (const std::exception&) {
        send_error(res, 500, "Internal server error");
    }
}

void SecNoteServer::handle_login(const httplib::Request& req, httplib::Response& res) {
    try {
        const auto body = nlohmann::json::parse(req.body);
        if (!body.is_object() ||
            !body.contains("username") || !body["username"].is_string() ||
            !body.contains("auth_key") || !body["auth_key"].is_string()) {
            send_error(res, 400, "Missing required fields: username, auth_key");
            return;
        }

        const std::string username = body["username"].get<std::string>();
        if (username.empty() || username.size() > 64) {
            send_error(res, 400, "Invalid username");
            return;
        }

        // Rate limit theo cap (IP + username) chong brute-force tai khoan
        const std::string rl_key = client_ip(req) + ":" + username;
        const auto rl = login_limiter_.allow(rl_key);
        if (!rl.allowed) {
            res.set_header("Retry-After", std::to_string(rl.retry_after_seconds));
            send_error(res, 429, "Too many login attempts. Please try again later");
            return;
        }

        auto auth_key_raw = from_hex(body["auth_key"].get<std::string>());
        if (!auth_key_raw || auth_key_raw->size() != kAuthKeyLen) {
            send_error(res, 400, "auth_key must be 32 bytes (64 hex chars)");
            return;
        }
        SecureBytes auth_key(*auth_key_raw);
        OPENSSL_cleanse(auth_key_raw->data(), auth_key_raw->size());

        const auto user = db_.find_user_by_username(username);
        if (!user) {
            // Trick 2.3: Anti-User-Enumeration — van chay 1 vong Argon2id gia de thoi gian
            // phan hoi tuong duong truong hop sai mat khau.
            SecureBytes dummy = compute_server_auth_hash(
                cfg_.pepper.span(), auth_key.span(), dummy_server_salt_, cfg_.server_argon2_params);
            (void)constant_time_eq(dummy.span(), dummy_auth_hash_);
            send_error(res, 401, "Invalid credentials");
            return;
        }

        SecureBytes computed = compute_server_auth_hash(
            cfg_.pepper.span(), auth_key.span(), user->server_salt, cfg_.server_argon2_params);
        if (!constant_time_eq(computed.span(), user->auth_hash)) {
            send_error(res, 401, "Invalid credentials");
            return;
        }

        // Dang nhap thanh cong: reset rate-limit bucket va cap cap Ed25519 JWT
        login_limiter_.reset(rl_key);
        const std::string access_token = jwt_.sign(user->id, user->username, TokenType::Access);
        const std::string refresh_token = jwt_.sign(user->id, user->username, TokenType::Refresh);

        nlohmann::json resp = {
            {"user_id", user->id},
            {"username", user->username},
            {"access_token", access_token},
            {"refresh_token", refresh_token},
            {"token_type", "Bearer"},
            {"expires_in", jwt_.access_ttl()}
        };
        // Them cac khoa E2EE cua TV3 nguoi dung dang dang nhap (neu da duoc register)
        if (!user->ed25519_pub.empty()) {
            resp["identity_pub"] = to_hex(user->ed25519_pub);
        }
        if (!user->x25519_spk_pub.empty()) {
            resp["spk_pub"] = to_hex(user->x25519_spk_pub);
        }
        if (!user->spk_sig.empty()) {
            resp["spk_sig"] = to_hex(user->spk_sig);
        }
        if (!user->enc_priv_bundle.empty()) {
            resp["enc_priv_bundle"] = to_hex(user->enc_priv_bundle);
        }
        send_json(res, 200, resp);
    } catch (const nlohmann::json::exception&) {
        send_error(res, 400, "Malformed JSON body");
    } catch (const std::exception&) {
        send_error(res, 500, "Internal server error");
    }
}

void SecNoteServer::handle_logout(const httplib::Request& req, httplib::Response& res) {
    auto access_claims = authenticate(req, res);
    if (!access_claims) return;

    // Thu hoi tuc thi access token trong RevocationCache tren RAM
    jwt_.revoke(*access_claims);

    // Neu client gui kem refresh_token trong JSON body -> thu hoi luon refresh_token
    if (!req.body.empty()) {
        try {
            const auto body = nlohmann::json::parse(req.body);
            if (body.is_object() && body.contains("refresh_token") && body["refresh_token"].is_string()) {
                const auto refresh_claims = jwt_.verify(
                    body["refresh_token"].get<std::string>(), TokenType::Refresh);
                if (refresh_claims && refresh_claims->user_id == access_claims->user_id) {
                    jwt_.revoke(*refresh_claims);
                }
            }
        } catch (const nlohmann::json::exception&) {
            send_error(res, 400, "Malformed JSON body");
            return;
        }
    }

    send_json(res, 200, nlohmann::json{{"status", "logged_out"}});
}

void SecNoteServer::handle_refresh(const httplib::Request& req, httplib::Response& res) {
    try {
        const auto body = nlohmann::json::parse(req.body);
        if (!body.is_object() || !body.contains("refresh_token") || !body["refresh_token"].is_string()) {
            send_error(res, 400, "Missing refresh_token");
            return;
        }

        const auto refresh_claims = jwt_.verify(
            body["refresh_token"].get<std::string>(), TokenType::Refresh);
        if (!refresh_claims) {
            send_error(res, 401, "Invalid or expired refresh token");
            return;
        }

        // Kiem tra user van ton tai
        const auto user = db_.find_user_by_id(refresh_claims->user_id);
        if (!user) {
            send_error(res, 401, "User no longer exists");
            return;
        }

        // Refresh Token Rotation: thu hoi ngay refresh token cu chong replay
        jwt_.revoke(*refresh_claims);

        const std::string new_access = jwt_.sign(user->id, user->username, TokenType::Access);
        const std::string new_refresh = jwt_.sign(user->id, user->username, TokenType::Refresh);

        send_json(res, 200, nlohmann::json{
            {"access_token", new_access},
            {"refresh_token", new_refresh},
            {"token_type", "Bearer"},
            {"expires_in", jwt_.access_ttl()}
        });
    } catch (const nlohmann::json::exception&) {
        send_error(res, 400, "Malformed JSON body");
    } catch (const std::exception&) {
        send_error(res, 500, "Internal server error");
    }
}

// ---------------- Notes Handlers (TV1 + TV2) ----------------

void SecNoteServer::handle_list_notes(const httplib::Request& req, httplib::Response& res) {
    auto claims = authenticate(req, res);
    if (!claims) return;

    try {
        const auto notes = db_.list_notes_by_owner(claims->user_id);
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& n : notes) {
            arr.push_back({
                {"note_id", n.note_id},
                {"size_bytes", n.size_bytes},
                {"wrapped_dek_owner", to_hex(n.wrapped_dek_owner)},
                {"created_at", n.created_at},
                {"expires_at", n.expires_at}
            });
        }
        send_json(res, 200, nlohmann::json{{"notes", std::move(arr)}});
    } catch (const std::exception&) {
        send_error(res, 500, "Database error");
    }
}

void SecNoteServer::handle_get_note(const httplib::Request& req, httplib::Response& res) {
    auto claims = authenticate(req, res);
    if (!claims) return;

    const std::string note_id_hex = req.matches[1];
    enc::NoteId note_id{};
    if (!BlobStorage::parse_note_id(note_id_hex, note_id)) {
        send_error(res, 400, "Invalid note_id");
        return;
    }
    const std::string normalized_id = BlobStorage::note_id_to_hex(note_id);

    try {
        const auto note = db_.find_note(normalized_id);
        if (!note) {
            send_error(res, 404, "Note not found");
            return;
        }
        if (note->owner_id != claims->user_id) {
            send_error(res, 403, "Forbidden");
            return;
        }

        const std::uint64_t blob_size = blobs_.size(note_id);
        auto stream = std::make_shared<std::ifstream>(blobs_.open(note_id));

        res.set_header("X-Note-Id", note->note_id);
        res.set_header("X-Wrapped-Dek", to_hex(note->wrapped_dek_owner));
        res.status = 200;

        // Streaming HTTP chunk I/O voi RAM co dinh ~64 KB
        res.set_content_provider(
            static_cast<std::size_t>(blob_size),
            "application/octet-stream",
            [stream](std::size_t offset, std::size_t length, httplib::DataSink& sink) -> bool {
                constexpr std::size_t kChunk = 64 * 1024;
                std::vector<char> buf(std::min(length, kChunk));
                stream->seekg(static_cast<std::streamoff>(offset), std::ios::beg);
                stream->read(buf.data(), static_cast<std::streamsize>(buf.size()));
                const auto got = static_cast<std::size_t>(stream->gcount());
                if (got == 0) return false;
                return sink.write(buf.data(), got);
            });
    } catch (const BlobNotFound&) {
        send_error(res, 404, "Encrypted blob not found");
    } catch (const std::exception&) {
        send_error(res, 500, "Failed to read note");
    }
}

void SecNoteServer::handle_delete_note(const httplib::Request& req, httplib::Response& res) {
    auto claims = authenticate(req, res);
    if (!claims) return;

    const std::string note_id_hex = req.matches[1];
    enc::NoteId note_id{};
    if (!BlobStorage::parse_note_id(note_id_hex, note_id)) {
        send_error(res, 400, "Invalid note_id");
        return;
    }
    const std::string normalized_id = BlobStorage::note_id_to_hex(note_id);

    try {
        const auto note = db_.find_note(normalized_id);
        if (!note) {
            send_error(res, 404, "Note not found");
            return;
        }
        if (note->owner_id != claims->user_id) {
            send_error(res, 403, "Forbidden");
            return;
        }

        if (!db_.soft_delete_note(normalized_id, claims->user_id)) {
            send_error(res, 404, "Note not found");
            return;
        }
        blobs_.remove(note_id);
        send_json(res, 200, nlohmann::json{{"status", "deleted"}, {"note_id", normalized_id}});
    } catch (const std::exception&) {
        send_error(res, 500, "Failed to delete note");
    }
}

// ============================================================================
// TV3: E2EE Handlers
// ============================================================================

void SecNoteServer::handle_upload_opk(const httplib::Request& req, httplib::Response& res) {
    auto claims = authenticate(req, res);
    if (!claims) return;

    try {
        const auto body = nlohmann::json::parse(req.body);
        if (!body.is_object() || !body.contains("opks") || !body["opks"].is_array()) {
            send_error(res, 400, "Missing 'opks' array");
            return;
        }

        std::vector<PreKeyRecord> batch;
        for (const auto& item : body["opks"]) {
            if (!item.is_object() || !item.contains("opk_id") || !item["opk_id"].is_string() ||
                !item.contains("pub") || !item["pub"].is_string() ||
                !item.contains("sig") || !item["sig"].is_string()) {
                send_error(res, 400, "Each opk needs opk_id (hex), pub (hex), sig (hex)");
                return;
            }
            const auto opk_id = item["opk_id"].get<std::string>();
            if (opk_id.size() != 8) {  // 4 byte -> 8 hex
                send_error(res, 400, "opk_id must be 8 hex chars (32-bit)");
                return;
            }
            auto pub = from_hex(item["pub"].get<std::string>());
            auto sig = from_hex(item["sig"].get<std::string>());
            if (!pub || pub->size() != 32 || !sig || sig->size() != 64) {
                send_error(res, 400, "pub must be 32 bytes, sig must be 64 bytes");
                return;
            }
            PreKeyRecord rec;
            rec.opk_id = opk_id;
            rec.user_id = claims->user_id;
            rec.x25519_opk_pub = *pub;
            rec.opk_sig = *sig;
            batch.push_back(std::move(rec));
        }

        if (batch.empty()) {
            send_error(res, 400, "opks array is empty");
            return;
        }
        if (batch.size() > 100) {
            send_error(res, 400, "Too many OPKs (max 100)");
            return;
        }

        const int inserted = db_.upload_opk_batch(claims->user_id, batch);
        send_json(res, 201, nlohmann::json{
            {"inserted", inserted},
            {"total_unconsumed", db_.count_unconsumed_opks(claims->user_id)}
        });
    } catch (const nlohmann::json::exception&) {
        send_error(res, 400, "Malformed JSON body");
    } catch (const std::exception&) {
        send_error(res, 500, "Internal server error");
    }
}

void SecNoteServer::handle_get_key_bundle(const httplib::Request& req, httplib::Response& res) {
    const std::string username = req.matches[1];

    try {
        const auto user = db_.find_user_by_username(username);
        if (!user) {
            send_error(res, 404, "User not found");
            return;
        }
        if (user->ed25519_pub.empty() || user->x25519_spk_pub.empty() ||
            user->spk_sig.empty()) {
            send_error(res, 404, "User has no E2EE keys registered");
            return;
        }

        // Lay 1 OPK chua consumed (server cap phat; client se consume sau khi dung)
        auto opk = db_.take_unconsumed_opk(user->id);
        if (!opk) {
            send_error(res, 409, "User has no available one-time prekeys");
            return;
        }

        send_json(res, 200, nlohmann::json{
            {"username", user->username},
            {"identity_pub", to_hex(user->ed25519_pub)},
            {"spk_pub", to_hex(user->x25519_spk_pub)},
            {"spk_sig", to_hex(user->spk_sig)},
            {"opk_id", opk->opk_id},
            {"opk_pub", to_hex(opk->x25519_opk_pub)},
            {"opk_sig", to_hex(opk->opk_sig)}
        });
    } catch (const std::exception&) {
        send_error(res, 500, "Internal server error");
    }
}

void SecNoteServer::handle_create_e2ee_share(const httplib::Request& req, httplib::Response& res) {
    auto claims = authenticate(req, res);
    if (!claims) return;

    try {
        const auto body = nlohmann::json::parse(req.body);
        if (!body.is_object() ||
            !body.contains("note_id") || !body["note_id"].is_string() ||
            !body.contains("target_username") || !body["target_username"].is_string() ||
            !body.contains("envelope") || !body["envelope"].is_object() ||
            !body.contains("expires_at") || !body["expires_at"].is_number_integer()) {
            send_error(res, 400,
                       "Missing fields: note_id, target_username, envelope, expires_at");
            return;
        }

        const std::string note_id_hex = body["note_id"].get<std::string>();
        enc::NoteId note_id{};
        if (!BlobStorage::parse_note_id(note_id_hex, note_id)) {
            send_error(res, 400, "Invalid note_id");
            return;
        }
        const std::string normalized_id = BlobStorage::note_id_to_hex(note_id);

        // Kiem tra note ton tai va thuoc ve Alice
        const auto note = db_.find_note(normalized_id);
        if (!note) {
            send_error(res, 404, "Note not found");
            return;
        }
        if (note->owner_id != claims->user_id) {
            send_error(res, 403, "Forbidden");
            return;
        }

        // Kiem tra target user ton tai
        const std::string target_username = body["target_username"].get<std::string>();
        const auto target = db_.find_user_by_username(target_username);
        if (!target) {
            send_error(res, 404, "Target user not found");
            return;
        }

        // Doc envelope (serialized bytes cua EncryptedDekEnvelope)
        const auto& env_json = body["envelope"];
        if (!env_json.contains("eph_pub") || !env_json["eph_pub"].is_string() ||
            !env_json.contains("opk_id") || !env_json["opk_id"].is_string() ||
            !env_json.contains("nonce") || !env_json["nonce"].is_string() ||
            !env_json.contains("ct") || !env_json["ct"].is_string() ||
            !env_json.contains("tag") || !env_json["tag"].is_string()) {
            send_error(res, 400, "Malformed envelope");
            return;
        }

        auto eph_pub = from_hex(env_json["eph_pub"].get<std::string>());
        auto nonce = from_hex(env_json["nonce"].get<std::string>());
        auto ct = from_hex(env_json["ct"].get<std::string>());
        auto tag = from_hex(env_json["tag"].get<std::string>());
        if (!eph_pub || eph_pub->size() != 32 ||
            !nonce || nonce->size() != 12 ||
            !ct || ct->size() != 32 ||
            !tag || tag->size() != 16) {
            send_error(res, 400, "Invalid envelope field sizes");
            return;
        }

        // Kiem tra opk_id ma Alice dung co thuoc ve Bob khong va chua consumed
        const std::string opk_id = env_json["opk_id"].get<std::string>();
        // (Server co the kiem tra prekeys: opk_id + user_id=target->id + consumed=0)

        // Tao ShareRecord (cho phep client gui share_id da dung trong HKDF/AAD)
        std::string share_id;
        if (body.contains("share_id") && !body["share_id"].is_null()) {
            if (!body["share_id"].is_string()) {
                send_error(res, 400, "Invalid share_id");
                return;
            }
            share_id = body["share_id"].get<std::string>();
            const bool valid_len = share_id.size() >= 3 && share_id.size() <= 64;
            const bool valid_chars = std::all_of(share_id.begin(), share_id.end(), [](unsigned char c) {
                return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                       (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
            });
            if (!valid_len || !valid_chars || share_id == "received" ||
                share_id == "mine" || share_id == "url" || share_id == "e2ee") {
                send_error(res, 400, "Invalid share_id format");
                return;
            }
            if (db_.find_share(share_id)) {
                send_error(res, 409, "Share ID already exists");
                return;
            }
        } else {
            share_id = to_hex(random_bytes(8));   // 16 hex
        }

        ShareRecord share;
        share.share_id = std::move(share_id);
        share.note_id = normalized_id;
        share.owner_id = claims->user_id;
        share.mode = "E2EE";
        share.target_user_id = target->id;
        // Serialize envelope thanh 1 blob: eph_pub || opk_id(8 ascii) || nonce || ct || tag
        {
            std::vector<std::uint8_t> blob;
            blob.insert(blob.end(), eph_pub->begin(), eph_pub->end());
            blob.insert(blob.end(), opk_id.begin(), opk_id.end());
            blob.insert(blob.end(), nonce->begin(), nonce->end());
            blob.insert(blob.end(), ct->begin(), ct->end());
            blob.insert(blob.end(), tag->begin(), tag->end());
            share.wrapped_dek = std::move(blob);
        }
        share.eph_pub = *eph_pub;
        share.opk_id = opk_id;
        share.require_auth = true;
        share.expires_at = body["expires_at"].get<std::int64_t>();

        if (!db_.create_share(share)) {
            send_error(res, 500, "Failed to create share");
            return;
        }
        if (share.expires_at > 0) {
            reaper_.schedule_share(share.expires_at, share.share_id);
        }

        send_json(res, 201, nlohmann::json{
            {"share_id", share.share_id},
            {"note_id", share.note_id},
            {"target_username", target_username},
            {"expires_at", share.expires_at}
        });
    } catch (const nlohmann::json::exception&) {
        send_error(res, 400, "Malformed JSON body");
    } catch (const std::exception&) {
        send_error(res, 500, "Internal server error");
    }
}

void SecNoteServer::handle_list_received_shares(const httplib::Request& req, httplib::Response& res) {
    auto claims = authenticate(req, res);
    if (!claims) return;

    try {
        const auto shares = db_.list_received_shares(claims->user_id);
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& s : shares) {
            nlohmann::json item = {
                {"share_id", s.share_id},
                {"note_id", s.note_id},
                {"owner_id", s.owner_id},
                {"mode", s.mode},
                {"expires_at", s.expires_at},
                {"revoked", s.revoked}
            };
            if (const auto owner = db_.find_user_by_id(s.owner_id)) {
                item["sender_username"] = owner->username;
            }
            if (s.target_user_id) {
                item["target_user_id"] = *s.target_user_id;
                if (const auto target = db_.find_user_by_id(*s.target_user_id)) {
                    item["target_username"] = target->username;
                }
            }
            if (!s.wrapped_dek.empty()) item["wrapped_dek"] = to_hex(s.wrapped_dek);
            if (!s.eph_pub.empty()) item["eph_pub"] = to_hex(s.eph_pub);
            if (!s.opk_id.empty()) item["opk_id"] = s.opk_id;
            arr.push_back(std::move(item));
        }
        send_json(res, 200, nlohmann::json{{"shares", std::move(arr)}});
    } catch (const std::exception&) {
        send_error(res, 500, "Internal server error");
    }
}

void SecNoteServer::handle_get_share(const httplib::Request& req, httplib::Response& res) {
    auto claims = authenticate(req, res);
    if (!claims) return;

    const std::string share_id = req.matches[1];
    try {
        const auto share = db_.find_share(share_id);
        if (!share) {
            send_error(res, 404, "Share not found");
            return;
        }
        // Chi nguoi nhan (E2EE) hoac chu so huu duoc xem
        const bool is_target = share->target_user_id.has_value() &&
                               *share->target_user_id == claims->user_id;
        const bool is_owner = share->owner_id == claims->user_id;
        if (!is_target && !is_owner) {
            send_error(res, 403, "Forbidden");
            return;
        }
        if (share->revoked) {
            send_error(res, 410, "Share is revoked");
            return;
        }

        nlohmann::json item = {
            {"share_id", share->share_id},
            {"note_id", share->note_id},
            {"owner_id", share->owner_id},
            {"mode", share->mode},
            {"expires_at", share->expires_at},
            {"revoked", share->revoked}
        };
        if (const auto owner = db_.find_user_by_id(share->owner_id)) {
            item["sender_username"] = owner->username;
        }
        if (share->target_user_id) {
            item["target_user_id"] = *share->target_user_id;
            if (const auto target = db_.find_user_by_id(*share->target_user_id)) {
                item["target_username"] = target->username;
            }
        }
        if (!share->wrapped_dek.empty()) item["wrapped_dek"] = to_hex(share->wrapped_dek);
        if (!share->eph_pub.empty()) item["eph_pub"] = to_hex(share->eph_pub);
        if (!share->opk_id.empty()) item["opk_id"] = share->opk_id;
        send_json(res, 200, std::move(item));
    } catch (const std::exception&) {
        send_error(res, 500, "Internal server error");
    }
}

void SecNoteServer::handle_get_share_blob(const httplib::Request& req, httplib::Response& res) {
    auto claims = authenticate(req, res);
    if (!claims) return;

    const std::string share_id = req.matches[1];
    try {
        const auto share = db_.find_share(share_id);
        if (!share) {
            send_error(res, 404, "Share not found");
            return;
        }
        const bool is_target = share->target_user_id.has_value() &&
                               *share->target_user_id == claims->user_id;
        const bool is_owner = share->owner_id == claims->user_id;
        if (!is_target && !is_owner) {
            send_error(res, 403, "Forbidden");
            return;
        }
        if (share->revoked) {
            send_error(res, 410, "Share is revoked");
            return;
        }
        if (share->expires_at > 0 && share->expires_at <= JwtManager::now_unix()) {
            send_error(res, 410, "Share has expired");
            return;
        }

        enc::NoteId note_id{};
        if (!BlobStorage::parse_note_id(share->note_id, note_id)) {
            send_error(res, 500, "Invalid note_id in share");
            return;
        }

        const std::uint64_t blob_size = blobs_.size(note_id);
        auto stream = std::make_shared<std::ifstream>(blobs_.open(note_id));

        res.set_header("X-Note-Id", share->note_id);
        res.status = 200;

        // Streaming HTTP chunk I/O voi RAM co dinh ~64 KB (khong lo wrapped_dek_owner)
        res.set_content_provider(
            static_cast<std::size_t>(blob_size),
            "application/octet-stream",
            [stream](std::size_t offset, std::size_t length, httplib::DataSink& sink) -> bool {
                constexpr std::size_t kChunk = 64 * 1024;
                std::vector<char> buf(std::min(length, kChunk));
                stream->seekg(static_cast<std::streamoff>(offset), std::ios::beg);
                stream->read(buf.data(), static_cast<std::streamsize>(buf.size()));
                const auto got = static_cast<std::size_t>(stream->gcount());
                if (got == 0) return false;
                return sink.write(buf.data(), got);
            });
    } catch (const BlobNotFound&) {
        send_error(res, 404, "Encrypted blob not found");
    } catch (const std::exception&) {
        send_error(res, 500, "Failed to read shared note");
    }
}

void SecNoteServer::handle_get_user_identity(const httplib::Request& req, httplib::Response& res) {
    const std::string username = req.matches[1];
    try {
        const auto user = db_.find_user_by_username(username);
        if (!user) {
            send_error(res, 404, "User not found");
            return;
        }
        if (user->ed25519_pub.empty()) {
            send_error(res, 404, "User has no E2EE identity key registered");
            return;
        }
        send_json(res, 200, nlohmann::json{
            {"username", user->username},
            {"identity_pub", to_hex(user->ed25519_pub)}
        });
    } catch (const std::exception&) {
        send_error(res, 500, "Internal server error");
    }
}

// ============================================================================
// TV4: Temporary URL Engine, Atomic Access Control & Share Management
// ============================================================================

void SecNoteServer::handle_create_url_share(const httplib::Request& req, httplib::Response& res) {
    auto claims = authenticate(req, res);
    if (!claims) return;

    try {
        const auto body = nlohmann::json::parse(req.body);
        if (!body.is_object() ||
            !body.contains("note_id") || !body["note_id"].is_string() ||
            !body.contains("wrapped_dek") || !body["wrapped_dek"].is_string() ||
            !body.contains("expires_at") || !body["expires_at"].is_number_integer()) {
            send_error(res, 400, "Missing required fields: note_id, wrapped_dek, expires_at");
            return;
        }

        const std::string note_id_hex = body["note_id"].get<std::string>();
        enc::NoteId note_id{};
        if (!BlobStorage::parse_note_id(note_id_hex, note_id)) {
            send_error(res, 400, "Invalid note_id (expected 32 hex chars)");
            return;
        }
        const std::string normalized_id = BlobStorage::note_id_to_hex(note_id);

        const auto note = db_.find_note(normalized_id);
        if (!note) {
            send_error(res, 404, "Note not found");
            return;
        }
        if (note->owner_id != claims->user_id) {
            send_error(res, 403, "Forbidden");
            return;
        }

        const auto wrapped_dek = from_hex(body["wrapped_dek"].get<std::string>());
        if (!wrapped_dek || wrapped_dek->size() < kMinWrappedDekLen ||
            wrapped_dek->size() > kMaxWrappedDekLen) {
            send_error(res, 400, "Invalid wrapped_dek (expected AES-256-GCM wrapped 32B DEK)");
            return;
        }

        const std::int64_t now = JwtManager::now_unix();
        const std::int64_t expires_at = body["expires_at"].get<std::int64_t>();
        if (expires_at <= now) {
            send_error(res, 400, "expires_at must be in the future");
            return;
        }
        if (note->expires_at > 0 && expires_at > note->expires_at) {
            send_error(res, 400, "Share expires_at cannot exceed note expiration");
            return;
        }

        std::int64_t max_views = 0;
        if (body.contains("max_views") && !body["max_views"].is_null()) {
            if (!body["max_views"].is_number_integer()) {
                send_error(res, 400, "max_views must be a non-negative integer");
                return;
            }
            max_views = body["max_views"].get<std::int64_t>();
            if (max_views < 0) {
                send_error(res, 400, "max_views must be >= 0");
                return;
            }
        }

        bool require_auth = false;
        if (body.contains("require_auth") && !body["require_auth"].is_null()) {
            if (!body["require_auth"].is_boolean()) {
                send_error(res, 400, "require_auth must be a boolean");
                return;
            }
            require_auth = body["require_auth"].get<bool>();
        }

        std::string share_id;
        if (body.contains("share_id") && !body["share_id"].is_null()) {
            if (!body["share_id"].is_string()) {
                send_error(res, 400, "Invalid share_id");
                return;
            }
            share_id = body["share_id"].get<std::string>();
            if (!is_valid_url_share_id(share_id)) {
                send_error(res, 400, "Invalid share_id format (3-64 chars [A-Za-z0-9_-])");
                return;
            }
            if (db_.find_share(share_id)) {
                send_error(res, 409, "Share ID already exists");
                return;
            }
        } else {
            share_id = to_hex(random_bytes(16));  // 128-bit CSPRNG share_id
        }

        ShareRecord share;
        share.share_id = share_id;
        share.note_id = normalized_id;
        share.owner_id = claims->user_id;
        share.mode = "URL";
        share.wrapped_dek = *wrapped_dek;
        share.require_auth = require_auth;
        share.expires_at = expires_at;
        share.max_views = max_views;

        if (!db_.create_share(share)) {
            send_error(res, 409, "Share ID already exists");
            return;
        }

        // Dang ky vao Background Min-Heap Reaper (Trick 4.3)
        reaper_.schedule_share(share.expires_at, share.share_id);

        // Ky token URL bang HMAC-SHA256 (Trick 4.1) — url_key KHONG bao gio gui len server
        const std::uint32_t flags = require_auth ? kUrlFlagRequireAuth : kUrlFlagNone;
        const std::string token = sign_url_token(
            url_hmac_key_.span(), share.share_id, share.expires_at, flags);

        send_json(res, 201, nlohmann::json{
            {"share_id", share.share_id},
            {"note_id", share.note_id},
            {"token", token},
            {"url_path", "/s/" + token},
            {"expires_at", share.expires_at},
            {"max_views", share.max_views},
            {"require_auth", share.require_auth}
        });
    } catch (const nlohmann::json::exception&) {
        send_error(res, 400, "Malformed JSON body");
    } catch (const std::exception&) {
        send_error(res, 500, "Internal server error");
    }
}

void SecNoteServer::handle_access_temp_url(const httplib::Request& req, httplib::Response& res) {
    const std::string token_str = req.matches[1];
    const std::int64_t now = JwtManager::now_unix();

    // [Trick 4.1] Stateless HMAC-SHA256 Pre-Filter O(1) tren RAM — 0 truy van SQLite
    const auto vres = verify_url_token(url_hmac_key_.span(), token_str, now);
    if (vres.status == UrlTokenStatus::Malformed || vres.status == UrlTokenStatus::InvalidMac) {
        url_prefilter_rejected_.fetch_add(1, std::memory_order_relaxed);
        send_error(res, 403, "Invalid or tampered share link");
        return;
    }
    if (vres.status == UrlTokenStatus::Expired) {
        url_prefilter_rejected_.fetch_add(1, std::memory_order_relaxed);
        send_error(res, 410, "Share link has expired");
        return;
    }

    // Neu flag require_auth duoc ky trong token -> xac thuc Ed25519 JWT tren RAM (0 DB read)
    // truoc khi cham DB de KHONG tang view_count cho request chua dang nhap.
    bool is_authenticated = false;
    if (vres.token.require_auth()) {
        auto claims = authenticate(req, res);
        if (!claims) return;  // da tra 401 Unauthorized
        is_authenticated = true;
    } else if (req.has_header("Authorization")) {
        // Neu client tu nguyen gui JWT thi kiem tra (nhung khong bat buoc cho link cong khai)
        const std::string auth = req.get_header_value("Authorization");
        static constexpr std::string_view kPrefix = "Bearer ";
        if (auth.size() > kPrefix.size() &&
            std::string_view(auth).substr(0, kPrefix.size()) == kPrefix) {
            if (jwt_.verify(std::string_view(auth).substr(kPrefix.size()), TokenType::Access)) {
                is_authenticated = true;
            }
        }
    }

    try {
        // [Trick 4.2] Atomic Single-Query Access Enforcement (triet tieu Race Condition TOCTOU)
        url_db_hits_.fetch_add(1, std::memory_order_relaxed);
        const auto consumed = db_.consume_url_share_atomic(
            vres.token.share_id, now, is_authenticated);
        if (!consumed) {
            const auto existing = db_.find_share(vres.token.share_id);
            if (!existing) {
                send_error(res, 404, "Share link not found");
                return;
            }
            if (existing->require_auth && !is_authenticated) {
                send_error(res, 401, "Authentication required to access this link");
                return;
            }
            if (existing->revoked) {
                send_error(res, 410, "Share link has been revoked");
                return;
            }
            if (existing->expires_at > 0 && existing->expires_at <= now) {
                send_error(res, 410, "Share link has expired");
                return;
            }
            if (existing->max_views > 0 && existing->view_count >= existing->max_views) {
                send_error(res, 410, "Share link view limit reached");
                return;
            }
            send_error(res, 410, "Share link is no longer available");
            return;
        }

        // Burn-after-reading: neu vua dat max_views -> crypto-shred wrapped_dek ngay trong DB
        if (consumed->max_views > 0 && consumed->view_count >= consumed->max_views) {
            (void)db_.shred_share_key(consumed->share_id);
        }

        // Kiem tra note goc van ton tai va chua bi xoa/het han
        const auto note = db_.find_note(consumed->note_id);
        if (!note) {
            send_error(res, 410, "Shared note is no longer available");
            return;
        }

        enc::NoteId note_id{};
        if (!BlobStorage::parse_note_id(consumed->note_id, note_id)) {
            send_error(res, 500, "Invalid note_id in share");
            return;
        }

        const std::uint64_t blob_size = blobs_.size(note_id);
        auto stream = std::make_shared<std::ifstream>(blobs_.open(note_id));

        res.set_header("X-Note-Id", consumed->note_id);
        res.set_header("X-Share-Id", consumed->share_id);
        res.set_header("X-Wrapped-Dek", to_hex(consumed->wrapped_dek));
        res.set_header("X-Expires-At", std::to_string(consumed->expires_at));
        res.set_header("X-View-Count", std::to_string(consumed->view_count));
        res.set_header("X-Max-Views", std::to_string(consumed->max_views));
        res.set_header("Cache-Control", "no-store");
        res.status = 200;

        // Streaming HTTP chunk I/O voi RAM co dinh ~64 KB
        res.set_content_provider(
            static_cast<std::size_t>(blob_size),
            "application/octet-stream",
            [stream](std::size_t offset, std::size_t length, httplib::DataSink& sink) -> bool {
                constexpr std::size_t kChunk = 64 * 1024;
                std::vector<char> buf(std::min(length, kChunk));
                stream->seekg(static_cast<std::streamoff>(offset), std::ios::beg);
                stream->read(buf.data(), static_cast<std::streamsize>(buf.size()));
                const auto got = static_cast<std::size_t>(stream->gcount());
                if (got == 0) return false;
                return sink.write(buf.data(), got);
            });
    } catch (const BlobNotFound&) {
        send_error(res, 410, "Encrypted blob no longer available");
    } catch (const std::exception&) {
        send_error(res, 500, "Failed to access share link");
    }
}

void SecNoteServer::handle_revoke_share(const httplib::Request& req, httplib::Response& res) {
    auto claims = authenticate(req, res);
    if (!claims) return;

    const std::string share_id = req.matches[1];
    try {
        const auto share = db_.find_share(share_id);
        if (!share) {
            send_error(res, 404, "Share not found");
            return;
        }
        if (share->owner_id != claims->user_id) {
            send_error(res, 403, "Forbidden");
            return;
        }
        const bool newly_revoked = db_.revoke_share(share_id, claims->user_id);
        (void)reaper_.try_cleanup_orphan_blob(share->note_id, JwtManager::now_unix());

        send_json(res, 200, nlohmann::json{
            {"status", "revoked"},
            {"share_id", share_id},
            {"already_revoked", !newly_revoked}
        });
    } catch (const std::exception&) {
        send_error(res, 500, "Failed to revoke share");
    }
}

void SecNoteServer::handle_list_my_shares(const httplib::Request& req, httplib::Response& res) {
    auto claims = authenticate(req, res);
    if (!claims) return;

    try {
        const std::int64_t now = JwtManager::now_unix();
        const auto shares = db_.list_shares_by_owner(claims->user_id);
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& s : shares) {
            const bool expired = (s.expires_at > 0 && s.expires_at <= now);
            const bool exhausted = (s.max_views > 0 && s.view_count >= s.max_views);
            const bool active = !s.revoked && !expired && !exhausted && !s.wrapped_dek.empty();

            nlohmann::json item = {
                {"share_id", s.share_id},
                {"note_id", s.note_id},
                {"mode", s.mode},
                {"require_auth", s.require_auth},
                {"expires_at", s.expires_at},
                {"max_views", s.max_views},
                {"view_count", s.view_count},
                {"revoked", s.revoked},
                {"expired", expired},
                {"active", active}
            };
            if (s.target_user_id) {
                item["target_user_id"] = *s.target_user_id;
                if (const auto target = db_.find_user_by_id(*s.target_user_id)) {
                    item["target_username"] = target->username;
                }
            }
            arr.push_back(std::move(item));
        }
        send_json(res, 200, nlohmann::json{{"shares", std::move(arr)}});
    } catch (const std::exception&) {
        send_error(res, 500, "Failed to list shares");
    }
}

} // namespace sn
