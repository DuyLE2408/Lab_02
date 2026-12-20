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
      login_limiter_(cfg_.login_rate_capacity, cfg_.login_rate_refill_per_sec),
      general_auth_limiter_(std::max(20.0, cfg_.login_rate_capacity * 4.0),
                            std::max(1.0, cfg_.login_rate_refill_per_sec * 4.0)) {
    if (cfg_.pepper.size() != kServerPepperLen) {
        throw std::invalid_argument("SecNoteServer: pepper must be exactly 32 bytes");
    }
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

        send_json(res, 201, nlohmann::json{
            {"note_id", rec.note_id},
            {"size_bytes", rec.size_bytes},
            {"created_at", rec.created_at}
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
                {"created_at", n.created_at}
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

} // namespace sn
