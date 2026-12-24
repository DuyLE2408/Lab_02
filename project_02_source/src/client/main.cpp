// Entry point cho SecNote Unified Client CLI (TV3 E2EE + TV4 Access Control & CLI).
// Chuc nang day du theo Ke hoach Lab 02:
//   register, login, logout, upload, list, download, delete,
//   share-url, share-user, open (<temp_url> hoac E2EE), shares-list, revoke, verify-key, vault.
#ifndef CPPHTTPLIB_OPENSSL_SUPPORT
#define CPPHTTPLIB_OPENSSL_SUPPORT
#endif
#include "httplib.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <nlohmann/json.hpp>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

#include "common/aes_gcm.hpp"
#include "common/argon2id.hpp"
#include "common/base64url.hpp"
#include "common/e2ee_core.hpp"
#include "common/enc_format.hpp"
#include "common/file_crypto.hpp"
#include "common/hex.hpp"
#include "common/random.hpp"
#include "common/secure_bytes.hpp"
#include "common/url_share.hpp"
#include "common/vault.hpp"
#include "common/zstd_stream.hpp"

namespace sn::cli {

namespace fs = std::filesystem;
using json = nlohmann::json;

constexpr std::size_t kSerializedEnvelopeLen = 32 + 8 + 12 + 32 + 16;  // 100 bytes
constexpr std::uint64_t kDefaultShareTtlSec = 24ULL * 3600ULL;         // 24 gio
constexpr std::uint64_t kMaxDecompressedBytes = 4ULL << 30;            // 4 GiB

struct ClientConfig {
    std::string host = "localhost";
    int port = 8443;
    fs::path ca_cert_path = "certs/ca.crt";
    bool insecure = false;

    fs::path data_dir = ".secnote";
    std::optional<fs::path> vault_dir_override;
    std::optional<fs::path> keystore_dir_override;
    std::optional<fs::path> known_hosts_override;
    std::optional<fs::path> session_path_override;

    std::string username;
    std::string token;
    std::string password;
    bool has_password_arg = false;

    // Tuy chon Argon2id (mac dinh kClientArgon2idParams = 64 MiB, t=3, p=1)
    Argon2idParams argon2_params = kClientArgon2idParams;

    fs::path vault_dir() const {
        return vault_dir_override ? *vault_dir_override : (data_dir / "vault");
    }
    fs::path keystore_dir() const {
        return keystore_dir_override ? *keystore_dir_override : (data_dir / "keystore");
    }
    fs::path known_hosts_path() const {
        return known_hosts_override ? *known_hosts_override : (data_dir / "known_hosts.json");
    }
    fs::path session_path() const {
        return session_path_override ? *session_path_override : (data_dir / "session.json");
    }
};

struct SessionData {
    std::string username;
    std::string access_token;
    std::string refresh_token;
    std::string client_salt_hex;
    std::string host;
    int port = 8443;
};

// ---------------------------------------------------------------------------
// Helpers: thoi gian, hex, parse, bao mat dau vao
// ---------------------------------------------------------------------------

std::uint64_t now_unix_u64() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

std::string format_u32_hex8(std::uint32_t v) {
    std::ostringstream oss;
    oss << std::hex << std::setw(8) << std::setfill('0') << v;
    return oss.str();
}

std::optional<std::uint32_t> parse_u32_hex8(std::string_view s) {
    if (s.size() != 8) return std::nullopt;
    auto bytes = from_hex(s);
    if (!bytes || bytes->size() != 4) return std::nullopt;
    return (static_cast<std::uint32_t>((*bytes)[0]) << 24) |
           (static_cast<std::uint32_t>((*bytes)[1]) << 16) |
           (static_cast<std::uint32_t>((*bytes)[2]) << 8) |
           static_cast<std::uint32_t>((*bytes)[3]);
}

bool parse_note_id_hex(std::string_view s, enc::NoteId& out) {
    if (s.size() != enc::kNoteIdLen * 2) return false;
    auto bytes = from_hex(s);
    if (!bytes || bytes->size() != enc::kNoteIdLen) return false;
    std::copy(bytes->begin(), bytes->end(), out.begin());
    return true;
}

bool parse_u64_strict(std::string_view s, std::uint64_t& out) {
    if (s.empty()) return false;
    std::string tmp(s);
    std::size_t idx = 0;
    try {
        out = std::stoull(tmp, &idx, 10);
    } catch (...) {
        return false;
    }
    return idx == tmp.size();
}

bool parse_i64_port(std::string_view s, int& out) {
    std::uint64_t v = 0;
    if (!parse_u64_strict(s, v) || v == 0 || v > 65535) return false;
    out = static_cast<int>(v);
    return true;
}

bool is_stdin_tty() {
#ifdef _WIN32
    DWORD mode = 0;
    return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) != 0;
#else
    return isatty(STDIN_FILENO) != 0;
#endif
}

std::string prompt_line(std::string_view prompt) {
    std::cerr << prompt << std::flush;
    std::string line;
    std::getline(std::cin, line);
    return line;
}

std::string prompt_password(std::string_view prompt) {
    std::cerr << prompt << std::flush;
    std::string pw;
#ifdef _WIN32
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    const bool is_console = GetConsoleMode(hIn, &mode) != 0;
    if (is_console) {
        SetConsoleMode(hIn, mode & ~ENABLE_ECHO_INPUT);
        std::getline(std::cin, pw);
        SetConsoleMode(hIn, mode);
        std::cerr << "\n";
    } else {
        std::getline(std::cin, pw);
    }
#else
    const bool is_tty = isatty(STDIN_FILENO) != 0;
    struct termios oldt {};
    if (is_tty) {
        tcgetattr(STDIN_FILENO, &oldt);
        struct termios newt = oldt;
        newt.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &newt);
    }
    std::getline(std::cin, pw);
    if (is_tty) {
        tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
        std::cerr << "\n";
    }
#endif
    if (!pw.empty() && pw.back() == '\r') pw.pop_back();
    return pw;
}

std::string get_env_str(const char* name) {
    const char* val = std::getenv(name);
    return val ? std::string(val) : std::string{};
}

std::string resolve_password(const ClientConfig& cfg, std::string_view prompt = "Password: ") {
    if (cfg.has_password_arg) return cfg.password;
    if (auto env_pw = get_env_str("SECNOTE_PASSWORD"); !env_pw.empty()) return env_pw;
    return prompt_password(prompt);
}

void wipe_string(std::string& s) {
    if (!s.empty()) {
        OPENSSL_cleanse(s.data(), s.size());
        s.clear();
    }
}

std::string extract_error_message(const httplib::Result& res) {
    if (!res) {
        return "Network/TLS error: " + httplib::to_string(res.error());
    }
    try {
        auto j = json::parse(res->body);
        if (j.is_object() && j.contains("error") && j["error"].is_string()) {
            return "HTTP " + std::to_string(res->status) + ": " + j["error"].get<std::string>();
        }
    } catch (...) {
    }
    return "HTTP " + std::to_string(res->status) +
           (res->body.empty() ? "" : ": " + res->body);
}

fs::path sanitize_output_filename(std::string_view raw_meta, const std::string& fallback_note_id) {
    if (raw_meta.empty()) return fs::path(fallback_note_id + ".bin");
    fs::path p = fs::path(raw_meta).filename();
    const std::string name = p.string();
    if (name.empty() || name == "." || name == "..") {
        return fs::path(fallback_note_id + ".bin");
    }
    // Loai bo ky tu dieu khien / khong hop le tren Windows
    std::string safe;
    safe.reserve(name.size());
    for (unsigned char c : name) {
        if (c < 0x20 || c == '<' || c == '>' || c == ':' || c == '"' ||
            c == '/' || c == '\\' || c == '|' || c == '?' || c == '*') {
            safe.push_back('_');
        } else {
            safe.push_back(static_cast<char>(c));
        }
    }
    if (safe.empty() || safe == "." || safe == "..") {
        return fs::path(fallback_note_id + ".bin");
    }
    return fs::path(safe);
}

// ---------------------------------------------------------------------------
// Session file (chi luu token/salt, KHONG bao gio luu password/VaultKEK)
// ---------------------------------------------------------------------------

std::optional<SessionData> load_session(const fs::path& path) {
    if (!fs::exists(path)) return std::nullopt;
    std::ifstream in(path);
    if (!in) return std::nullopt;
    try {
        json j = json::parse(in);
        SessionData s;
        s.username = j.value("username", "");
        s.access_token = j.value("access_token", "");
        s.refresh_token = j.value("refresh_token", "");
        s.client_salt_hex = j.value("client_salt", "");
        s.host = j.value("host", "");
        s.port = j.value("port", 8443);
        return s;
    } catch (...) {
        return std::nullopt;
    }
}

void save_session(const fs::path& path, const SessionData& s) {
    if (path.has_parent_path()) fs::create_directories(path.parent_path());
    json j = {
        {"username", s.username},
        {"access_token", s.access_token},
        {"refresh_token", s.refresh_token},
        {"client_salt", s.client_salt_hex},
        {"host", s.host},
        {"port", s.port}
    };
    const fs::path tmp = path.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        out << j.dump(2);
        out.close();
        if (!out) throw std::runtime_error("Cannot write session file: " + path.string());
    }
    std::error_code ec;
    fs::remove(path, ec);
    fs::rename(tmp, path, ec);
    if (ec) throw std::runtime_error("Cannot replace session file: " + path.string());
}

std::string resolve_token(const ClientConfig& cfg, const std::optional<SessionData>& sess) {
    if (!cfg.token.empty()) return cfg.token;
    if (auto env_tok = get_env_str("SECNOTE_TOKEN"); !env_tok.empty()) return env_tok;
    if (sess && !sess->access_token.empty()) return sess->access_token;
    return {};
}

std::string resolve_username(const ClientConfig& cfg, const std::optional<SessionData>& sess) {
    if (!cfg.username.empty()) return cfg.username;
    if (sess && !sess->username.empty()) return sess->username;
    return {};
}

// ---------------------------------------------------------------------------
// HTTPS TLS 1.3 Client factory
// ---------------------------------------------------------------------------

std::unique_ptr<httplib::SSLClient> make_https_client(const ClientConfig& cfg) {
    auto cli = std::make_unique<httplib::SSLClient>(cfg.host, cfg.port);
    cli->set_address_family(AF_INET);
    cli->set_connection_timeout(15, 0);
    cli->set_read_timeout(60, 0);
    cli->set_write_timeout(60, 0);

    if (cfg.insecure) {
        std::cerr << "[WARN] TLS certificate verification disabled (--insecure)\n";
        cli->enable_server_certificate_verification(false);
    } else {
        if (!cfg.ca_cert_path.empty() && fs::exists(cfg.ca_cert_path)) {
            cli->set_ca_cert_path(cfg.ca_cert_path.string().c_str());
        }
        cli->enable_server_certificate_verification(true);
    }
    return cli;
}

std::vector<std::uint8_t> fetch_client_salt(const ClientConfig& cfg, const std::string& username) {
    auto cli = make_https_client(cfg);
    auto r = cli->Post("/api/auth/prelogin",
                       json{{"username", username}}.dump(),
                       "application/json");
    if (!r || r->status != 200) {
        throw std::runtime_error("Prelogin failed: " + extract_error_message(r));
    }
    auto j = json::parse(r->body);
    auto salt = from_hex(j.at("client_salt").get<std::string>());
    if (!salt || salt->size() != kSaltLen) {
        throw std::runtime_error("Server returned invalid client_salt");
    }
    return *salt;
}

SplitKeys derive_keys_for_user(const ClientConfig& cfg,
                               const std::string& username,
                               const std::optional<SessionData>& sess,
                               std::string& password_inout) {
    std::vector<std::uint8_t> salt;
    if (sess && sess->username == username && !sess->client_salt_hex.empty()) {
        if (auto cached = from_hex(sess->client_salt_hex); cached && cached->size() == kSaltLen) {
            salt = std::move(*cached);
        }
    }
    if (salt.empty()) {
        salt = fetch_client_salt(cfg, username);
    }
    auto keys = derive_split_keys(password_inout, salt, cfg.argon2_params);
    return keys;
}

// ---------------------------------------------------------------------------
// File crypto helpers (giai ma voi DEK plaintext da unwrap tu Mini-X3DH)
// ---------------------------------------------------------------------------

DecryptResult decrypt_file_with_dek(const fs::path& in_path,
                                    const fs::path& out_path,
                                    std::span<const std::uint8_t> dek,
                                    const enc::NoteId& note_id,
                                    std::uint64_t max_decompressed = kMaxDecompressedBytes) {
    std::ifstream in(in_path, std::ios::binary);
    if (!in) throw std::runtime_error("Cannot open encrypted blob: " + in_path.string());

    enc::HeaderBytes raw{};
    in.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
    if (static_cast<std::size_t>(in.gcount()) != raw.size()) {
        throw enc::FormatError("truncated header");
    }
    const enc::Header hdr = enc::parse_header(raw);
    in.clear();
    in.seekg(0);

    if (out_path.has_parent_path()) fs::create_directories(out_path.parent_path());
    fs::path part = out_path;
    part += ".part";

    DecryptResult res;
    try {
        std::ofstream out(part, std::ios::binary | std::ios::trunc);
        if (!out) throw std::runtime_error("Cannot create output file: " + part.string());
        if (hdr.flags & enc::kFlagZstd) {
            ZstdDecompressBuf dbuf(out, max_decompressed);
            std::ostream zout(&dbuf);
            zout.exceptions(std::ios::badbit);
            res = decrypt_stream(in, zout, dek, note_id);
            dbuf.finish();
            res.plaintext_bytes = dbuf.bytes_out();
        } else {
            res = decrypt_stream(in, out, dek, note_id);
        }
        out.close();
        if (!out) throw std::runtime_error("Write failed: " + part.string());
    } catch (...) {
        std::error_code ec;
        fs::remove(part, ec);
        throw;
    }

    std::error_code ec;
    fs::remove(out_path, ec);
    fs::rename(part, out_path, ec);
    if (ec) {
        std::error_code ec2;
        fs::remove(part, ec2);
        throw std::runtime_error("Cannot move decrypted file to " + out_path.string());
    }
    return res;
}

// Deserialize 100-byte blob tu server:
//   eph_pub(32) || opk_id(8 ascii hex) || nonce(12) || ct(32) || tag(16)
e2ee::EncryptedDekEnvelope deserialize_envelope_blob(const std::vector<std::uint8_t>& blob,
                                                     std::string& opk_id_hex_out) {
    if (blob.size() != kSerializedEnvelopeLen) {
        throw e2ee::ProtocolError("Invalid serialized envelope size: expected 100 bytes, got " +
                                  std::to_string(blob.size()));
    }
    e2ee::EncryptedDekEnvelope env;
    std::size_t off = 0;

    std::copy_n(blob.begin() + static_cast<std::ptrdiff_t>(off), 32, env.eph_pub.begin());
    off += 32;

    opk_id_hex_out.assign(reinterpret_cast<const char*>(blob.data() + off), 8);
    off += 8;
    auto opk_id = parse_u32_hex8(opk_id_hex_out);
    if (!opk_id) {
        throw e2ee::ProtocolError("Invalid opk_id inside serialized envelope");
    }
    env.opk_id = *opk_id;

    std::copy_n(blob.begin() + static_cast<std::ptrdiff_t>(off), 12, env.nonce.begin());
    off += 12;

    env.ct.assign(blob.begin() + static_cast<std::ptrdiff_t>(off),
                  blob.begin() + static_cast<std::ptrdiff_t>(off + 32));
    off += 32;

    std::copy_n(blob.begin() + static_cast<std::ptrdiff_t>(off), 16, env.tag.begin());
    return env;
}

// Upload note tu LocalVault len server (streaming fixed 64 KB buffer)
bool upload_note_streaming(const ClientConfig& cfg,
                           const std::string& token,
                           const LocalVault& vault,
                           const VaultEntry& entry,
                           bool allow_already_exists,
                           std::int64_t expires_at = 0) {
    const fs::path blob_path = vault.blob_path(entry.note_id);
    std::error_code ec;
    const auto file_size = fs::file_size(blob_path, ec);
    if (ec) {
        throw std::runtime_error("Encrypted blob missing in local vault: " + blob_path.string());
    }
    auto stream = std::make_shared<std::ifstream>(blob_path, std::ios::binary);
    if (!*stream) {
        throw std::runtime_error("Cannot open encrypted blob: " + blob_path.string());
    }

    auto cli = make_https_client(cfg);
    httplib::Headers headers = {
        {"Authorization", "Bearer " + token},
        {"X-Note-Id", to_hex(entry.note_id)},
        {"X-Wrapped-Dek", to_hex(entry.wrapped_dek)}
    };
    if (expires_at > 0) {
        headers.emplace("X-Note-Expires-At", std::to_string(expires_at));
    }

    auto r = cli->Post(
        "/api/notes",
        headers,
        static_cast<std::size_t>(file_size),
        [stream](std::size_t offset, std::size_t length, httplib::DataSink& sink) -> bool {
            constexpr std::size_t kChunk = 64 * 1024;
            std::vector<char> buf(std::min(length, kChunk));
            stream->seekg(static_cast<std::streamoff>(offset), std::ios::beg);
            stream->read(buf.data(), static_cast<std::streamsize>(buf.size()));
            const auto got = static_cast<std::size_t>(stream->gcount());
            if (got == 0) return false;
            return sink.write(buf.data(), got);
        },
        "application/octet-stream");

    if (!r) {
        throw std::runtime_error("Upload failed: " + extract_error_message(r));
    }
    if (r->status == 201) {
        std::cout << "Uploaded note " << to_hex(entry.note_id) << " (" << file_size << " bytes)\n";
        return true;
    }
    if (allow_already_exists && r->status == 409) {
        std::cout << "Note " << to_hex(entry.note_id) << " already exists on server.\n";
        return true;
    }
    throw std::runtime_error("Upload failed: " + extract_error_message(r));
}

// Download .enc blob cua mot share E2EE ve file tam (streaming)
void download_share_blob_streaming(const ClientConfig& cfg,
                                   const std::string& token,
                                   const std::string& share_id,
                                   const fs::path& dest_path) {
    if (dest_path.has_parent_path()) fs::create_directories(dest_path.parent_path());

    std::ofstream out(dest_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Cannot create temporary blob file: " + dest_path.string());
    }
    std::string err_body;
    int status_code = 0;

    auto cli = make_https_client(cfg);
    httplib::Headers headers = {{"Authorization", "Bearer " + token}};
    auto r = cli->Get(
        "/api/shares/" + share_id + "/blob",
        headers,
        [&](const httplib::Response& resp) -> bool {
            status_code = resp.status;
            return true;
        },
        [&](const char* data, std::size_t data_length) -> bool {
            if (status_code == 200) {
                out.write(data, static_cast<std::streamsize>(data_length));
                return static_cast<bool>(out);
            }
            if (err_body.size() < 4096) err_body.append(data, data_length);
            return true;
        });

    out.close();
    if (!r || status_code != 200) {
        std::error_code ec;
        fs::remove(dest_path, ec);
        if (!r) {
            throw std::runtime_error("Failed to download shared blob: " + extract_error_message(r));
        }
        try {
            auto j = json::parse(err_body);
            if (j.is_object() && j.contains("error") && j["error"].is_string()) {
                throw std::runtime_error("Download blob HTTP " + std::to_string(status_code) +
                                         ": " + j["error"].get<std::string>());
            }
        } catch (const json::exception&) {
        }
        throw std::runtime_error("Download blob HTTP " + std::to_string(status_code) +
                                 (err_body.empty() ? "" : ": " + err_body));
    }
}

void upload_opk_batch_to_server(const ClientConfig& cfg,
                                const std::string& token,
                                const e2ee::E2eeKeyStore& ks) {
    json opk_arr = json::array();
    for (const auto& [opk_id, pub, sig] : ks.opk_pub_batch()) {
        opk_arr.push_back({
            {"opk_id", format_u32_hex8(opk_id)},
            {"pub", to_hex(pub)},
            {"sig", to_hex(sig)}
        });
    }
    auto cli = make_https_client(cfg);
    httplib::Headers headers = {{"Authorization", "Bearer " + token}};
    auto r = cli->Post("/api/keys/opk", headers,
                       json{{"opks", opk_arr}}.dump(),
                       "application/json");
    if (!r || r->status != 201) {
        throw std::runtime_error("Failed to upload OPK batch: " + extract_error_message(r));
    }
}

// Download .enc blob cua chu so huu tu GET /api/notes/:id (streaming, tra ve X-Wrapped-Dek)
std::vector<std::uint8_t> download_own_note_streaming(const ClientConfig& cfg,
                                                      const std::string& token,
                                                      const std::string& note_id_hex,
                                                      const fs::path& dest_path) {
    if (dest_path.has_parent_path()) fs::create_directories(dest_path.parent_path());

    std::ofstream out(dest_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Cannot create temporary blob file: " + dest_path.string());
    }
    std::string err_body;
    std::string wrapped_dek_hex;
    int status_code = 0;

    auto cli = make_https_client(cfg);
    httplib::Headers headers = {{"Authorization", "Bearer " + token}};
    auto r = cli->Get(
        "/api/notes/" + note_id_hex,
        headers,
        [&](const httplib::Response& resp) -> bool {
            status_code = resp.status;
            if (resp.has_header("X-Wrapped-Dek")) {
                wrapped_dek_hex = resp.get_header_value("X-Wrapped-Dek");
            }
            return true;
        },
        [&](const char* data, std::size_t data_length) -> bool {
            if (status_code == 200) {
                out.write(data, static_cast<std::streamsize>(data_length));
                return static_cast<bool>(out);
            }
            if (err_body.size() < 4096) err_body.append(data, data_length);
            return true;
        });

    out.close();
    if (!r || status_code != 200) {
        std::error_code ec;
        fs::remove(dest_path, ec);
        if (!r) {
            throw std::runtime_error("Failed to download note: " + extract_error_message(r));
        }
        try {
            auto j = json::parse(err_body);
            if (j.is_object() && j.contains("error") && j["error"].is_string()) {
                throw std::runtime_error("Download note HTTP " + std::to_string(status_code) +
                                         ": " + j["error"].get<std::string>());
            }
        } catch (const json::exception&) {
        }
        throw std::runtime_error("Download note HTTP " + std::to_string(status_code) +
                                 (err_body.empty() ? "" : ": " + err_body));
    }
    auto dek_wrapped = from_hex(wrapped_dek_hex);
    if (!dek_wrapped || dek_wrapped->empty()) {
        std::error_code ec;
        fs::remove(dest_path, ec);
        throw std::runtime_error("Server response missing valid X-Wrapped-Dek header");
    }
    return *dek_wrapped;
}

struct TempUrlDownloadInfo {
    std::string note_id_hex;
    std::string share_id;
    std::vector<std::uint8_t> wrapped_dek;
    std::int64_t expires_at = 0;
    std::int64_t view_count = 0;
    std::int64_t max_views = 0;
};

// Download .enc blob qua Temporary URL GET /s/<token> (KHONG BAO GIO gui #url_key len server)
TempUrlDownloadInfo download_temp_url_streaming(const ClientConfig& url_cfg,
                                                const std::string& token_path_segment,
                                                const std::string& jwt_token,
                                                const fs::path& dest_path) {
    if (dest_path.has_parent_path()) fs::create_directories(dest_path.parent_path());

    std::ofstream out(dest_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Cannot create temporary blob file: " + dest_path.string());
    }

    TempUrlDownloadInfo info;
    std::string err_body;
    std::string wrapped_hex;
    int status_code = 0;

    auto cli = make_https_client(url_cfg);
    httplib::Headers headers;
    if (!jwt_token.empty()) {
        headers.emplace("Authorization", "Bearer " + jwt_token);
    }

    auto r = cli->Get(
        "/s/" + token_path_segment,
        headers,
        [&](const httplib::Response& resp) -> bool {
            status_code = resp.status;
            if (resp.has_header("X-Note-Id")) info.note_id_hex = resp.get_header_value("X-Note-Id");
            if (resp.has_header("X-Share-Id")) info.share_id = resp.get_header_value("X-Share-Id");
            if (resp.has_header("X-Wrapped-Dek")) wrapped_hex = resp.get_header_value("X-Wrapped-Dek");
            try {
                if (resp.has_header("X-Expires-At"))
                    info.expires_at = std::stoll(resp.get_header_value("X-Expires-At"));
                if (resp.has_header("X-View-Count"))
                    info.view_count = std::stoll(resp.get_header_value("X-View-Count"));
                if (resp.has_header("X-Max-Views"))
                    info.max_views = std::stoll(resp.get_header_value("X-Max-Views"));
            } catch (...) {
            }
            return true;
        },
        [&](const char* data, std::size_t data_length) -> bool {
            if (status_code == 200) {
                out.write(data, static_cast<std::streamsize>(data_length));
                return static_cast<bool>(out);
            }
            if (err_body.size() < 4096) err_body.append(data, data_length);
            return true;
        });

    out.close();
    if (!r || status_code != 200) {
        std::error_code ec;
        fs::remove(dest_path, ec);
        if (!r) {
            throw std::runtime_error("Failed to open temporary URL: " + extract_error_message(r));
        }
        try {
            auto j = json::parse(err_body);
            if (j.is_object() && j.contains("error") && j["error"].is_string()) {
                throw std::runtime_error("HTTP " + std::to_string(status_code) +
                                         ": " + j["error"].get<std::string>());
            }
        } catch (const json::exception&) {
        }
        throw std::runtime_error("HTTP " + std::to_string(status_code) +
                                 (err_body.empty() ? "" : ": " + err_body));
    }

    auto wrapped = from_hex(wrapped_hex);
    if (!wrapped || wrapped->empty() || info.note_id_hex.empty()) {
        std::error_code ec;
        fs::remove(dest_path, ec);
        throw std::runtime_error("Server response missing required X-Note-Id / X-Wrapped-Dek headers");
    }
    info.wrapped_dek = std::move(*wrapped);
    return info;
}

// Lay wrapped_dek_owner cua 1 note tu server (dung khi note khong nam trong LocalVault cuc bo)
std::optional<std::vector<std::uint8_t>> fetch_owner_wrapped_dek_from_server(
    const ClientConfig& cfg,
    const std::string& token,
    const std::string& norm_note_id) {
    auto cli = make_https_client(cfg);
    httplib::Headers headers = {{"Authorization", "Bearer " + token}};
    auto r = cli->Get("/api/notes", headers);
    if (!r || r->status != 200) return std::nullopt;
    auto j = json::parse(r->body);
    for (const auto& n : j.value("notes", json::array())) {
        if (n.value("note_id", "") == norm_note_id && n.contains("wrapped_dek_owner")) {
            return from_hex(n["wrapped_dek_owner"].get<std::string>());
        }
    }
    return std::nullopt;
}

// Dinh dang Safety Number 60 chu so (12 nhom 5 chu so) tu SHA-256(IdPub_A || IdPub_B)
std::string format_safety_number_60_digits(const e2ee::RawKey& id_a, const e2ee::RawKey& id_b) {
    std::array<std::uint8_t, 64> buf{};
    std::copy(id_a.begin(), id_a.end(), buf.begin());
    std::copy(id_b.begin(), id_b.end(), buf.begin() + 32);

    std::array<std::uint8_t, 32> digest{};
    unsigned int dlen = 0;
    if (EVP_Digest(buf.data(), buf.size(), digest.data(), &dlen, EVP_sha256(), nullptr) != 1) {
        throw std::runtime_error("SHA-256 failed");
    }
    // 12 nhom 5 chu so (moi nhom lay 20 bit -> mod 100000) tu 30 byte dau cua SHA-256
    std::ostringstream oss;
    for (int g = 0; g < 12; ++g) {
        const std::size_t bit_pos = static_cast<std::size_t>(g) * 20;
        const std::size_t byte_idx = bit_pos / 8;
        const std::size_t bit_off = bit_pos % 8;
        const std::uint32_t chunk24 =
            (static_cast<std::uint32_t>(digest[byte_idx]) << 16) |
            (static_cast<std::uint32_t>(digest[byte_idx + 1]) << 8) |
            static_cast<std::uint32_t>(digest[byte_idx + 2]);
        const std::uint32_t val20 = (chunk24 >> (4 - bit_off)) & 0xFFFFFu;
        if (g > 0) oss << ' ';
        oss << std::setw(5) << std::setfill('0') << (val20 % 100000u);
    }
    return oss.str();
}

// Doc identity_pub cong khai tu keystore.json cuc bo (khong can mat khau vi la khoa cong khai)
std::optional<e2ee::RawKey> load_local_identity_pub(const fs::path& ks_dir) {
    const fs::path p = ks_dir / "keystore.json";
    if (!fs::exists(p)) return std::nullopt;
    std::ifstream in(p);
    if (!in) return std::nullopt;
    try {
        auto j = json::parse(in);
        auto raw = from_hex(j.at("identity_pub").get<std::string>());
        if (!raw || raw->size() != e2ee::kIdPubLen) return std::nullopt;
        e2ee::RawKey out{};
        std::copy(raw->begin(), raw->end(), out.begin());
        return out;
    } catch (...) {
        return std::nullopt;
    }
}

// ---------------------------------------------------------------------------
// Usage
// ---------------------------------------------------------------------------

void print_usage(const char* prog) {
    std::cout
        << "Usage: " << prog << " <command> [options]\n"
        << "\nCommands:\n"
        << "  register [user]      Register a new user and upload E2EE keys (Identity/SPK/OPK)\n"
        << "  login [user]         Login and save local session (outputs access_token)\n"
        << "  logout               Revoke active JWT tokens on server and clear local session\n"
        << "  upload <file>        Encrypt (Chunked AES-256-GCM + Adaptive Zstd) & upload note\n"
        << "  list                 List all notes stored on server for current user\n"
        << "  download <note_id>   Download & decrypt personal note (-o <out>)\n"
        << "  delete <note_id>     Delete note on server (crypto-shred + revoke shares)\n"
        << "  share-url <note_id>  Create temporary URL with Zero-Knowledge #key fragment\n"
        << "  share-user <note_id> Create E2EE share for another user (Mini-X3DH + TOFU)\n"
        << "  open <url|options>   Open temporary URL (<url> -o <out>) or received E2EE share\n"
        << "  shares-list          List all URL and E2EE shares created by current user\n"
        << "  revoke <share_id>    Immediately revoke & crypto-shred a share\n"
        << "  verify-key <user>    Verify peer Identity Key (TOFU status & Safety Number)\n"
        << "  vault <subcmd>       Local encrypted vault (add, list, extract, remove, upload)\n"
        << "\nCommon Options:\n"
        << "  --host <ip>              Server host (default: localhost)\n"
        << "  --port <port>            Server HTTPS port (default: 8443)\n"
        << "  --ca-cert <path>         TLS CA certificate (default: certs/ca.crt)\n"
        << "  --cert <path>            Alias for --ca-cert\n"
        << "  --insecure               Disable TLS cert verification (dev only)\n"
        << "  --data-dir <dir>         Client data dir (default: .secnote)\n"
        << "  --vault-dir <dir>        Override local vault directory\n"
        << "  --keystore-dir <dir>     Override E2EE keystore directory\n"
        << "  --known-hosts <path>     Override TOFU known_hosts.json path\n"
        << "  --session <path>         Override session.json path\n"
        << "  --username <user>        Username (defaults to saved session)\n"
        << "  --token <jwt>            JWT access token (or env SECNOTE_TOKEN / session.json)\n"
        << "  --password <pw>          Password (or env SECNOTE_PASSWORD; prompt is safer)\n"
        << "  --fast-kdf               Use fast Argon2id params (1 MiB, t=1) for local testing\n"
        << "  --ttl <dur>              Time-to-live (e.g. 2s, 10m, 1h, 24h, 7d, or seconds)\n"
        << "  --max-views <n>          Maximum view count for share-url (0 = unlimited)\n"
        << "  --require-auth           Require logged-in JWT to open share-url\n"
        << "  --to / --target <user>   Target username for share-user\n"
        << "  -o / --out <path>        Output file path for download / open\n"
        << "  --help, -h               Show this help\n"
        << "\nExamples:\n"
        << "  " << prog << " register alice --data-dir .secnote_alice\n"
        << "  " << prog << " login alice --data-dir .secnote_alice\n"
        << "  " << prog << " upload secret.pdf --ttl 24h --data-dir .secnote_alice\n"
        << "  " << prog << " list --data-dir .secnote_alice\n"
        << "  " << prog << " download <note_id> -o restored.pdf --data-dir .secnote_alice\n"
        << "  " << prog << " share-url <note_id> --ttl 10m --max-views 3 --require-auth\n"
        << "  " << prog << " share-user <note_id> --to bob --ttl 1h --data-dir .secnote_alice\n"
        << "  " << prog << " open \"https://127.0.0.1:8443/s/<token>#<key>\" -o out.pdf\n"
        << "  " << prog << " shares-list | revoke <share_id> | verify-key bob | logout\n";
}

// ---------------------------------------------------------------------------
// Command: register
// ---------------------------------------------------------------------------

int cmd_register(const ClientConfig& cfg) {
    std::string username = cfg.username;
    if (username.empty()) username = prompt_line("Username: ");
    if (!validate_username(username)) {
        std::cerr << "Invalid username: must be 3-32 chars [a-zA-Z0-9._-]\n";
        return 1;
    }

    std::string pw = resolve_password(cfg, "Password: ");
    const auto pw_check = validate_password_strength(pw);
    if (!pw_check.ok) {
        wipe_string(pw);
        std::cerr << "Weak password: " << pw_check.reason << "\n";
        return 1;
    }

    const auto client_salt = random_bytes(kSaltLen);
    auto keys = derive_split_keys(pw, client_salt, cfg.argon2_params);
    wipe_string(pw);

    // Sinh bo khoa E2EE 3 tang (Identity/SPK/OPK) boc bang VaultKEK
    const fs::path ks_dir = cfg.keystore_dir();
    auto ks = e2ee::E2eeKeyStore::create(ks_dir, keys.vault_kek.span());

    // Dang ky len server (KHONG bao gio gui VaultKEK hay private key)
    json reg_body = {
        {"username", username},
        {"client_salt", to_hex(client_salt)},
        {"auth_key", to_hex(keys.auth_key.span())},
        {"ed25519_pub", to_hex(ks.identity_pub())},
        {"x25519_spk_pub", to_hex(ks.spk_pub())},
        {"spk_sig", to_hex(ks.spk_sig())}
    };

    auto cli = make_https_client(cfg);
    auto r1 = cli->Post("/api/auth/register", reg_body.dump(), "application/json");
    if (!r1 || r1->status != 201) {
        std::cerr << "Register failed: " << extract_error_message(r1) << "\n";
        return 1;
    }

    // Dang nhap ngay de lay JWT va upload lo OPK ban dau
    auto r2 = cli->Post("/api/auth/login",
                        json{
                            {"username", username},
                            {"auth_key", to_hex(keys.auth_key.span())}
                        }.dump(),
                        "application/json");
    if (!r2 || r2->status != 200) {
        std::cerr << "Account created, but auto-login failed: " << extract_error_message(r2) << "\n";
        return 1;
    }

    auto lj = json::parse(r2->body);
    SessionData sess;
    sess.username = username;
    sess.access_token = lj.at("access_token").get<std::string>();
    sess.refresh_token = lj.value("refresh_token", "");
    sess.client_salt_hex = to_hex(client_salt);
    sess.host = cfg.host;
    sess.port = cfg.port;
    save_session(cfg.session_path(), sess);

    upload_opk_batch_to_server(cfg, sess.access_token, ks);

    std::cout << "Registered user '" << username << "' successfully.\n"
              << "Keystore saved to: " << ks_dir.string() << "\n"
              << "Uploaded " << ks.opk_count() << " one-time prekeys.\n"
              << "Session saved to: " << cfg.session_path().string() << "\n";
    return 0;
}

// ---------------------------------------------------------------------------
// Command: login
// ---------------------------------------------------------------------------

int cmd_login(const ClientConfig& cfg) {
    auto existing_sess = load_session(cfg.session_path());
    std::string username = resolve_username(cfg, existing_sess);
    if (username.empty()) username = prompt_line("Username: ");
    if (username.empty()) {
        std::cerr << "Username is required.\n";
        return 1;
    }

    std::string pw = resolve_password(cfg, "Password: ");
    const auto client_salt = fetch_client_salt(cfg, username);
    auto keys = derive_split_keys(pw, client_salt, cfg.argon2_params);
    wipe_string(pw);

    auto cli = make_https_client(cfg);
    auto r = cli->Post("/api/auth/login",
                       json{
                           {"username", username},
                           {"auth_key", to_hex(keys.auth_key.span())}
                       }.dump(),
                       "application/json");
    if (!r || r->status != 200) {
        std::cerr << "Login failed: " << extract_error_message(r) << "\n";
        return 1;
    }

    auto j = json::parse(r->body);
    SessionData sess;
    sess.username = username;
    sess.access_token = j.at("access_token").get<std::string>();
    sess.refresh_token = j.value("refresh_token", "");
    sess.client_salt_hex = to_hex(client_salt);
    sess.host = cfg.host;
    sess.port = cfg.port;
    save_session(cfg.session_path(), sess);

    std::cout << sess.access_token << "\n";
    return 0;
}

// ---------------------------------------------------------------------------
// Command: logout (TV4)
// ---------------------------------------------------------------------------

int cmd_logout(const ClientConfig& cfg) {
    auto sess = load_session(cfg.session_path());
    const std::string token = resolve_token(cfg, sess);
    if (token.empty()) {
        std::cerr << "No active session or JWT token found.\n";
        return 1;
    }

    auto cli = make_https_client(cfg);
    httplib::Headers headers = {{"Authorization", "Bearer " + token}};
    json body = json::object();
    if (sess && !sess->refresh_token.empty()) {
        body["refresh_token"] = sess->refresh_token;
    }

    auto r = cli->Post("/api/auth/logout", headers, body.dump(), "application/json");
    if (!r || r->status != 200) {
        std::cerr << "Logout failed: " << extract_error_message(r) << "\n";
        return 1;
    }

    std::error_code ec;
    fs::remove(cfg.session_path(), ec);
    std::cout << "Logged out successfully (JWT revoked on server & local session cleared).\n";
    return 0;
}

// ---------------------------------------------------------------------------
// Command: upload (TV4 — Chunked AES-256-GCM + Adaptive Zstd + Stream Upload)
// ---------------------------------------------------------------------------

int cmd_upload(const ClientConfig& cfg,
               const std::string& filepath,
               std::optional<std::uint64_t> ttl_opt,
               const std::string& custom_name) {
    if (filepath.empty()) {
        std::cerr << "Usage: secnote upload <filepath> [--ttl 24h] [--name <name>]\n";
        return 1;
    }

    auto sess = load_session(cfg.session_path());
    const std::string token = resolve_token(cfg, sess);
    if (token.empty()) {
        std::cerr << "Missing JWT token. Run 'secnote login', set SECNOTE_TOKEN, or pass --token.\n";
        return 1;
    }
    const std::string username = resolve_username(cfg, sess);
    if (username.empty()) {
        std::cerr << "Missing username. Run 'secnote login' or pass --username.\n";
        return 1;
    }

    std::int64_t expires_at = 0;
    if (ttl_opt && *ttl_opt > 0) {
        expires_at = static_cast<std::int64_t>(now_unix_u64() + *ttl_opt);
    }

    std::string pw = resolve_password(cfg, "Password (to unlock vault): ");
    auto split_keys = derive_keys_for_user(cfg, username, sess, pw);
    wipe_string(pw);

    LocalVault vault(cfg.vault_dir(), split_keys.vault_kek.span());
    auto entry = vault.add_file(filepath, custom_name);
    upload_note_streaming(cfg, token, vault, entry, false, expires_at);

    std::cout << "  note_id    : " << to_hex(entry.note_id) << "\n"
              << "  filename   : " << entry.filename << "\n"
              << "  original   : " << entry.original_bytes << " bytes\n"
              << "  encrypted  : " << entry.stored_bytes << " bytes"
              << (entry.compressed ? " (zstd)" : "") << "\n";
    if (expires_at > 0) {
        std::cout << "  expires_at : " << expires_at << "\n";
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Command: list (TV4)
// ---------------------------------------------------------------------------

int cmd_list(const ClientConfig& cfg) {
    auto sess = load_session(cfg.session_path());
    const std::string token = resolve_token(cfg, sess);
    if (token.empty()) {
        std::cerr << "Missing JWT token. Run 'secnote login', set SECNOTE_TOKEN, or pass --token.\n";
        return 1;
    }

    auto cli = make_https_client(cfg);
    auto r = cli->Get("/api/notes", {{"Authorization", "Bearer " + token}});
    if (!r || r->status != 200) {
        std::cerr << "Failed to list notes: " << extract_error_message(r) << "\n";
        return 1;
    }

    auto j = json::parse(r->body);
    const auto notes = j.value("notes", json::array());
    if (notes.empty()) {
        std::cout << "No notes on server.\n";
        return 0;
    }

    std::cout << "Server notes (" << notes.size() << "):\n";
    for (std::size_t i = 0; i < notes.size(); ++i) {
        const auto& n = notes[i];
        const std::int64_t exp = n.value("expires_at", 0LL);
        std::cout << "  [" << (i + 1) << "] note_id=" << n.value("note_id", "")
                  << "  size=" << n.value("size_bytes", 0ULL) << "B"
                  << "  created_at=" << n.value("created_at", 0LL);
        if (exp > 0) std::cout << "  expires_at=" << exp;
        std::cout << "\n";
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Command: download (TV4)
// ---------------------------------------------------------------------------

int cmd_download(const ClientConfig& cfg,
                 const std::string& note_id_hex,
                 const std::optional<fs::path>& out_path_opt) {
    if (note_id_hex.empty()) {
        std::cerr << "Usage: secnote download <note_id> [-o <out>]\n";
        return 1;
    }

    enc::NoteId note_id{};
    if (!parse_note_id_hex(note_id_hex, note_id)) {
        std::cerr << "Invalid note_id: expected 32 hex chars (16 bytes)\n";
        return 1;
    }
    const std::string norm_id = to_hex(note_id);

    auto sess = load_session(cfg.session_path());
    const std::string token = resolve_token(cfg, sess);
    if (token.empty()) {
        std::cerr << "Missing JWT token. Run 'secnote login', set SECNOTE_TOKEN, or pass --token.\n";
        return 1;
    }
    const std::string username = resolve_username(cfg, sess);
    if (username.empty()) {
        std::cerr << "Missing username. Run 'secnote login' or pass --username.\n";
        return 1;
    }

    std::string pw = resolve_password(cfg, "Password (to derive VaultKEK): ");
    auto split_keys = derive_keys_for_user(cfg, username, sess, pw);
    wipe_string(pw);

    const fs::path temp_enc = fs::temp_directory_path() /
                              ("secnote_dl_" + norm_id + "_" + to_hex(random_bytes(4)) + ".enc");
    struct TempGuard {
        fs::path path;
        ~TempGuard() {
            std::error_code ec;
            fs::remove(path, ec);
        }
    } guard{temp_enc};

    auto wrapped_dek = download_own_note_streaming(cfg, token, norm_id, temp_enc);

    fs::path final_out = out_path_opt ? *out_path_opt : fs::path(norm_id + ".dec");
    if (final_out.has_parent_path()) fs::create_directories(final_out.parent_path());

    DecryptResult res = decrypt_file(temp_enc, final_out, split_keys.vault_kek.span(),
                                     wrapped_dek, note_id);
    if (!out_path_opt && !res.metadata.empty()) {
        fs::path suggested = sanitize_output_filename(res.metadata, norm_id);
        std::error_code ec;
        if (!fs::exists(suggested, ec)) {
            fs::rename(final_out, suggested, ec);
            if (!ec) final_out = suggested;
        }
    }

    std::cout << "Downloaded and decrypted note successfully!\n"
              << "  note_id  : " << norm_id << "\n"
              << "  metadata : " << res.metadata << "\n"
              << "  output   : " << final_out.string() << "\n"
              << "  bytes    : " << res.plaintext_bytes << "\n";
    return 0;
}

// ---------------------------------------------------------------------------
// Command: delete (TV4)
// ---------------------------------------------------------------------------

int cmd_delete(const ClientConfig& cfg, const std::string& note_id_hex) {
    if (note_id_hex.empty()) {
        std::cerr << "Usage: secnote delete <note_id>\n";
        return 1;
    }

    enc::NoteId note_id{};
    if (!parse_note_id_hex(note_id_hex, note_id)) {
        std::cerr << "Invalid note_id: expected 32 hex chars (16 bytes)\n";
        return 1;
    }
    const std::string norm_id = to_hex(note_id);

    auto sess = load_session(cfg.session_path());
    const std::string token = resolve_token(cfg, sess);
    if (token.empty()) {
        std::cerr << "Missing JWT token. Run 'secnote login', set SECNOTE_TOKEN, or pass --token.\n";
        return 1;
    }

    auto cli = make_https_client(cfg);
    auto r = cli->Delete("/api/notes/" + norm_id, {{"Authorization", "Bearer " + token}});
    if (!r || r->status != 200) {
        std::cerr << "Delete failed: " << extract_error_message(r) << "\n";
        return 1;
    }

    std::cout << "Deleted note " << norm_id
              << " on server (crypto-shredded & active shares revoked).\n";
    return 0;
}

// ---------------------------------------------------------------------------
// Command: share-url (TV4 — Zero-Knowledge Fragment URL #key)
// ---------------------------------------------------------------------------

int cmd_share_url(const ClientConfig& cfg,
                  const std::string& note_id_hex,
                  std::optional<std::uint64_t> expires_at_opt,
                  std::optional<std::uint64_t> ttl_opt,
                  std::int64_t max_views,
                  bool require_auth) {
    if (note_id_hex.empty()) {
        std::cerr << "Usage: secnote share-url <note_id> [--ttl 10m] [--max-views 3] [--require-auth]\n";
        return 1;
    }

    enc::NoteId note_id{};
    if (!parse_note_id_hex(note_id_hex, note_id)) {
        std::cerr << "Invalid note_id: expected 32 hex chars (16 bytes)\n";
        return 1;
    }
    const std::string norm_id = to_hex(note_id);

    auto sess = load_session(cfg.session_path());
    const std::string token = resolve_token(cfg, sess);
    if (token.empty()) {
        std::cerr << "Missing JWT token. Run 'secnote login', set SECNOTE_TOKEN, or pass --token.\n";
        return 1;
    }
    const std::string username = resolve_username(cfg, sess);
    if (username.empty()) {
        std::cerr << "Missing username. Run 'secnote login' or pass --username.\n";
        return 1;
    }

    const std::int64_t now = static_cast<std::int64_t>(now_unix_u64());
    std::int64_t expires_at = 0;
    if (expires_at_opt) {
        expires_at = static_cast<std::int64_t>(*expires_at_opt);
    } else if (ttl_opt && *ttl_opt > 0) {
        expires_at = now + static_cast<std::int64_t>(*ttl_opt);
    } else {
        expires_at = now + 3600;  // mac dinh 1 gio
    }
    if (expires_at <= now) {
        std::cerr << "Expiration time must be in the future.\n";
        return 1;
    }

    // 1. Dan xuat VaultKEK va lay wrapped_dek_owner (uu tien LocalVault, fallback server)
    std::string pw = resolve_password(cfg, "Password (to unlock note DEK): ");
    auto split_keys = derive_keys_for_user(cfg, username, sess, pw);
    wipe_string(pw);

    std::vector<std::uint8_t> wrapped_dek_owner;
    if (fs::exists(cfg.vault_dir() / "index.sv")) {
        LocalVault vault(cfg.vault_dir(), split_keys.vault_kek.span());
        if (auto entry = vault.find(note_id)) {
            wrapped_dek_owner = entry->wrapped_dek;
        }
    }
    if (wrapped_dek_owner.empty()) {
        auto remote = fetch_owner_wrapped_dek_from_server(cfg, token, norm_id);
        if (!remote || remote->empty()) {
            std::cerr << "Note " << norm_id << " not found in local vault or on server.\n";
            return 1;
        }
        wrapped_dek_owner = std::move(*remote);
    }

    // 2. Unwrap DEK (32B) vao SecureBytes
    auto dek_raw = unwrap_key(split_keys.vault_kek.span(), note_id, wrapped_dek_owner);
    SecureBytes dek(dek_raw);
    if (!dek_raw.empty()) OPENSSL_cleanse(dek_raw.data(), dek_raw.size());
    if (dek.size() != kAesKeyLen) {
        std::cerr << "Invalid DEK length.\n";
        return 1;
    }

    // 3. Sinh url_key 256-bit (CSPRNG) va share_id 128-bit; boc DEK voi AAD(share_id, expires_at)
    //    url_key chi nam trong RAM Client va se gan sau #fragment (KHONG bao gio gui len server).
    SecureBytes url_key = random_secure(kUrlKeyLen);
    const std::string share_id = to_hex(random_bytes(16));
    const auto wrapped_for_url = wrap_dek_for_url(url_key.span(), dek.span(), share_id, expires_at);

    json req_body = {
        {"share_id", share_id},
        {"note_id", norm_id},
        {"wrapped_dek", to_hex(wrapped_for_url)},
        {"expires_at", expires_at},
        {"max_views", max_views},
        {"require_auth", require_auth}
    };

    auto cli = make_https_client(cfg);
    auto r = cli->Post("/api/shares/url",
                       {{"Authorization", "Bearer " + token}},
                       req_body.dump(),
                       "application/json");
    if (!r || r->status != 201) {
        std::cerr << "Failed to create temporary URL: " << extract_error_message(r) << "\n";
        return 1;
    }

    auto j = json::parse(r->body);
    const std::string signed_token = j.at("token").get<std::string>();
    const std::string full_url = build_temp_share_url(cfg.host, cfg.port, signed_token, url_key.span());

    std::cout << "Temporary share URL created (Zero-Knowledge #fragment key):\n"
              << "  share_id     : " << j.value("share_id", share_id) << "\n"
              << "  note_id      : " << norm_id << "\n"
              << "  expires_at   : " << expires_at << "\n"
              << "  max_views    : " << (max_views == 0 ? "unlimited" : std::to_string(max_views)) << "\n"
              << "  require_auth : " << (require_auth ? "yes" : "no") << "\n"
              << "  url          : " << full_url << "\n";
    return 0;
}

// ---------------------------------------------------------------------------
// Command: open "<temp_url>" (TV4 — Zero-Knowledge Fragment URL decrypt)
// ---------------------------------------------------------------------------

int cmd_open_url(const ClientConfig& cfg,
                 const std::string& full_url,
                 const std::optional<fs::path>& out_path_opt) {
    // 1. Tach #url_key cuc bo (RFC 3986) — url_key KHONG BAO GIO duoc gui len server
    ParsedShareUrl parsed = parse_temp_share_url(full_url);

    ClientConfig url_cfg = cfg;
    url_cfg.host = parsed.host;
    url_cfg.port = parsed.port;

    auto sess = load_session(cfg.session_path());
    const std::string jwt_token = resolve_token(cfg, sess);

    const fs::path temp_enc = fs::temp_directory_path() /
                              ("secnote_url_" + parsed.parsed_token.share_id + "_" +
                               to_hex(random_bytes(4)) + ".enc");
    struct TempGuard {
        fs::path path;
        ~TempGuard() {
            std::error_code ec;
            fs::remove(path, ec);
        }
    } guard{temp_enc};

    // 2. Goi GET /s/<token> (+JWT neu co) va stream .enc ve tep tam
    TempUrlDownloadInfo dl = download_temp_url_streaming(url_cfg, parsed.token, jwt_token, temp_enc);

    // 3. Doi chieu metadata server tra ve voi token URL (chong server thay the share)
    if (!dl.share_id.empty() && dl.share_id != parsed.parsed_token.share_id) {
        std::cerr << "[SECURITY] X-Share-Id mismatch between URL token and server response.\n";
        return 1;
    }
    if (dl.expires_at != 0 && dl.expires_at != parsed.parsed_token.expires_at) {
        std::cerr << "[SECURITY] X-Expires-At mismatch between URL token and server response.\n";
        return 1;
    }

    enc::NoteId note_id{};
    if (!parse_note_id_hex(dl.note_id_hex, note_id)) {
        std::cerr << "Server returned invalid X-Note-Id.\n";
        return 1;
    }

    // 4. Mo boc DEK bang url_key + AAD(share_id || expires_at) vao SecureBytes
    SecureBytes dek = unwrap_dek_from_url(
        parsed.url_key.span(),
        dl.wrapped_dek,
        parsed.parsed_token.share_id,
        parsed.parsed_token.expires_at);

    // 5. Giai ma streaming .enc -> tep dich
    fs::path final_out = out_path_opt ? *out_path_opt : fs::path(dl.note_id_hex + ".dec");
    DecryptResult res = decrypt_file_with_dek(temp_enc, final_out, dek.span(), note_id);

    if (!out_path_opt && !res.metadata.empty()) {
        fs::path suggested = sanitize_output_filename(res.metadata, dl.note_id_hex);
        std::error_code ec;
        if (!fs::exists(suggested, ec)) {
            fs::rename(final_out, suggested, ec);
            if (!ec) final_out = suggested;
        }
    }

    std::cout << "Temporary URL opened and decrypted successfully!\n"
              << "  share_id   : " << parsed.parsed_token.share_id << "\n"
              << "  note_id    : " << dl.note_id_hex << "\n"
              << "  views      : " << dl.view_count
              << (dl.max_views > 0 ? ("/" + std::to_string(dl.max_views)) : "/unlimited") << "\n"
              << "  metadata   : " << res.metadata << "\n"
              << "  output     : " << final_out.string() << "\n"
              << "  bytes      : " << res.plaintext_bytes << "\n";
    return 0;
}

// ---------------------------------------------------------------------------
// Command: shares-list (TV4)
// ---------------------------------------------------------------------------

int cmd_shares_list(const ClientConfig& cfg) {
    auto sess = load_session(cfg.session_path());
    const std::string token = resolve_token(cfg, sess);
    if (token.empty()) {
        std::cerr << "Missing JWT token. Run 'secnote login', set SECNOTE_TOKEN, or pass --token.\n";
        return 1;
    }

    auto cli = make_https_client(cfg);
    auto r = cli->Get("/api/shares/mine", {{"Authorization", "Bearer " + token}});
    if (!r || r->status != 200) {
        std::cerr << "Failed to list shares: " << extract_error_message(r) << "\n";
        return 1;
    }

    auto j = json::parse(r->body);
    const auto shares = j.value("shares", json::array());
    if (shares.empty()) {
        std::cout << "No shares created yet.\n";
        return 0;
    }

    std::cout << "My shares (" << shares.size() << "):\n";
    for (std::size_t i = 0; i < shares.size(); ++i) {
        const auto& s = shares[i];
        const bool revoked = s.value("revoked", false);
        const bool expired = s.value("expired", false);
        const bool active = s.value("active", false);
        const std::int64_t views = s.value("view_count", 0LL);
        const std::int64_t max_v = s.value("max_views", 0LL);

        std::string status = "ACTIVE";
        if (revoked) status = "REVOKED";
        else if (expired) status = "EXPIRED";
        else if (!active) status = "EXHAUSTED";

        std::cout << "  [" << (i + 1) << "] share_id=" << s.value("share_id", "")
                  << "  mode=" << s.value("mode", "")
                  << "  note_id=" << s.value("note_id", "")
                  << "  status=" << status;
        if (s.value("mode", "") == "URL") {
            std::cout << "  views=" << views << "/"
                      << (max_v > 0 ? std::to_string(max_v) : "inf")
                      << "  auth=" << (s.value("require_auth", false) ? "yes" : "no");
        } else if (s.contains("target_username")) {
            std::cout << "  to=" << s["target_username"].get<std::string>();
        }
        std::cout << "  expires_at=" << s.value("expires_at", 0LL) << "\n";
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Command: revoke (TV4)
// ---------------------------------------------------------------------------

int cmd_revoke(const ClientConfig& cfg, const std::string& share_id) {
    if (share_id.empty()) {
        std::cerr << "Usage: secnote revoke <share_id>\n";
        return 1;
    }

    auto sess = load_session(cfg.session_path());
    const std::string token = resolve_token(cfg, sess);
    if (token.empty()) {
        std::cerr << "Missing JWT token. Run 'secnote login', set SECNOTE_TOKEN, or pass --token.\n";
        return 1;
    }

    auto cli = make_https_client(cfg);
    auto r = cli->Delete("/api/shares/" + share_id, {{"Authorization", "Bearer " + token}});
    if (!r || r->status != 200) {
        std::cerr << "Failed to revoke share '" << share_id << "': " << extract_error_message(r) << "\n";
        return 1;
    }

    auto j = json::parse(r->body);
    if (j.value("already_revoked", false)) {
        std::cout << "Share '" << share_id << "' was already revoked.\n";
    } else {
        std::cout << "Share '" << share_id << "' revoked and crypto-shredded immediately.\n";
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Command: verify-key (TV4 + TV3 TOFU & Safety Number)
// ---------------------------------------------------------------------------

int cmd_verify_key(const ClientConfig& cfg, const std::string& target_username, bool do_pin) {
    if (target_username.empty()) {
        std::cerr << "Usage: secnote verify-key <username> [--pin]\n";
        return 1;
    }

    auto cli = make_https_client(cfg);
    auto r = cli->Get("/api/keys/" + target_username + "/identity");
    if (!r || r->status != 200) {
        std::cerr << "Failed to fetch identity key for '" << target_username
                  << "': " << extract_error_message(r) << "\n";
        return 1;
    }

    auto j = json::parse(r->body);
    const std::string peer_pub_hex = j.at("identity_pub").get<std::string>();
    auto peer_pub_vec = from_hex(peer_pub_hex);
    if (!peer_pub_vec || peer_pub_vec->size() != e2ee::kIdPubLen) {
        std::cerr << "Server returned malformed identity_pub.\n";
        return 1;
    }
    e2ee::RawKey peer_pub{};
    std::copy(peer_pub_vec->begin(), peer_pub_vec->end(), peer_pub.begin());

    auto existing = e2ee::tofu_lookup(cfg.known_hosts_path(), target_username);
    std::string tofu_status;
    bool mismatch = false;
    if (!existing) {
        if (do_pin) {
            std::string warn;
            e2ee::tofu_pin(cfg.known_hosts_path(), target_username, peer_pub_hex, warn);
            tofu_status = "PINNED (newly trusted)";
        } else {
            tofu_status = "UNPINNED (run with --pin or share-user to trust on first use)";
        }
    } else if (existing->identity_pub_hex == peer_pub_hex) {
        tofu_status = "VERIFIED (matches pinned key in known_hosts.json)";
    } else {
        tofu_status = "MISMATCH! Server key DIFFERS from pinned key — POSSIBLE MITM!";
        mismatch = true;
    }

    std::cout << "Identity Key Verification for '" << target_username << "':\n"
              << "  identity_pub (Ed25519) : " << peer_pub_hex << "\n"
              << "  TOFU status            : " << tofu_status << "\n";

    if (auto my_pub = load_local_identity_pub(cfg.keystore_dir())) {
        std::cout << "  safety_number (60-dig) : "
                  << format_safety_number_60_digits(*my_pub, peer_pub) << "\n"
                  << "  safety_number (hex)    : "
                  << e2ee::safety_number_hex(*my_pub, peer_pub) << "\n";
    }
    return mismatch ? 2 : 0;
}

// ---------------------------------------------------------------------------
// Command: share-user
// ---------------------------------------------------------------------------

int cmd_share_user(const ClientConfig& cfg,
                   const std::string& note_id_hex,
                   const std::string& target_username,
                   std::optional<std::uint64_t> expires_at_opt,
                   std::optional<std::uint64_t> ttl_opt,
                   bool auto_upload) {
    if (note_id_hex.empty() || target_username.empty()) {
        std::cerr << "Usage: secnote share-user --note-id <32-hex> --target <username> "
                     "[--expires-at <unix> | --ttl <sec>] [--upload]\n";
        return 1;
    }

    enc::NoteId note_id{};
    if (!parse_note_id_hex(note_id_hex, note_id)) {
        std::cerr << "Invalid --note-id: expected 32 hex chars (16 bytes)\n";
        return 1;
    }
    const std::string norm_note_id = to_hex(note_id);

    auto sess = load_session(cfg.session_path());
    const std::string token = resolve_token(cfg, sess);
    if (token.empty()) {
        std::cerr << "Missing JWT token. Run 'secnote login', set SECNOTE_TOKEN, or pass --token.\n";
        return 1;
    }

    const std::string sender_username = resolve_username(cfg, sess);
    if (sender_username.empty()) {
        std::cerr << "Missing sender username. Run 'secnote login' or pass --username.\n";
        return 1;
    }

    std::uint64_t expires_at = 0;
    if (expires_at_opt) {
        expires_at = *expires_at_opt;
    } else if (ttl_opt) {
        expires_at = (*ttl_opt == 0) ? 0 : (now_unix_u64() + *ttl_opt);
    } else {
        expires_at = now_unix_u64() + kDefaultShareTtlSec;
    }

    // 1. Dan xuat VaultKEK (Zero-Knowledge: chi giu trong RAM)
    std::string pw = resolve_password(cfg, "Password (to unlock vault & keystore): ");
    auto split_keys = derive_keys_for_user(cfg, sender_username, sess, pw);
    wipe_string(pw);

    // 2. Mo LocalVault + E2eeKeyStore
    LocalVault vault(cfg.vault_dir(), split_keys.vault_kek.span());
    auto entry = vault.find(note_id);
    if (!entry) {
        std::cerr << "Note " << norm_note_id << " not found in local vault: "
                  << cfg.vault_dir().string() << "\n";
        return 1;
    }
    auto alice_ks = e2ee::E2eeKeyStore::load(cfg.keystore_dir(), split_keys.vault_kek.span());

    // 3. Neu co --upload thi dam bao file .enc da co tren server
    if (auto_upload) {
        upload_note_streaming(cfg, token, vault, *entry, true);
    }

    // 4. Unwrap DEK 32B tu VaultKEK vao SecureBytes (tu dong xoa khi ra khoi scope)
    auto dek_raw = unwrap_key(split_keys.vault_kek.span(), note_id, entry->wrapped_dek);
    SecureBytes dek(dek_raw);
    if (!dek_raw.empty()) OPENSSL_cleanse(dek_raw.data(), dek_raw.size());
    if (dek.size() != e2ee::kDekLen) {
        std::cerr << "Invalid DEK length in local vault.\n";
        return 1;
    }

    // 5. Lay PreKey bundle cua nguoi nhan tu server
    auto cli = make_https_client(cfg);
    auto rb = cli->Get("/api/keys/" + target_username + "/bundle");
    if (!rb || rb->status != 200) {
        std::cerr << "Failed to fetch PreKey bundle for '" << target_username
                  << "': " << extract_error_message(rb) << "\n";
        return 1;
    }

    auto bj = json::parse(rb->body);
    const std::string id_pub_hex = bj.at("identity_pub").get<std::string>();
    auto id_pub = from_hex(id_pub_hex);
    auto spk_pub = from_hex(bj.at("spk_pub").get<std::string>());
    auto spk_sig = from_hex(bj.at("spk_sig").get<std::string>());
    auto opk_pub = from_hex(bj.at("opk_pub").get<std::string>());
    auto opk_sig = from_hex(bj.at("opk_sig").get<std::string>());
    const std::string opk_id_hex = bj.at("opk_id").get<std::string>();
    auto opk_id_u32 = parse_u32_hex8(opk_id_hex);

    if (!id_pub || id_pub->size() != e2ee::kIdPubLen ||
        !spk_pub || spk_pub->size() != e2ee::kX25519KeyLen ||
        !spk_sig || spk_sig->size() != e2ee::kSigLen ||
        !opk_pub || opk_pub->size() != e2ee::kX25519KeyLen ||
        !opk_sig || opk_sig->size() != e2ee::kSigLen ||
        !opk_id_u32) {
        std::cerr << "Server returned malformed PreKey bundle.\n";
        return 1;
    }

    // 6. Verify chu ky Ed25519 (chong server gia mao SPK/OPK)
    if (!e2ee::verify_ed25519(*id_pub, *spk_pub,
                              std::span<const std::uint8_t, e2ee::kSigLen>(*spk_sig))) {
        std::cerr << "[SECURITY] SPK signature verification FAILED for '" << target_username
                  << "'! Possible MITM attack.\n";
        return 1;
    }
    if (!e2ee::verify_ed25519(*id_pub, *opk_pub,
                              std::span<const std::uint8_t, e2ee::kSigLen>(*opk_sig))) {
        std::cerr << "[SECURITY] OPK signature verification FAILED for '" << target_username
                  << "'! Possible MITM attack.\n";
        return 1;
    }

    // 7. TOFU Pinning (known_hosts.json)
    std::string tofu_warning;
    if (!e2ee::tofu_pin(cfg.known_hosts_path(), target_username, id_pub_hex, tofu_warning)) {
        std::cerr << "[SECURITY] " << tofu_warning << "\n"
                  << "Identity key changed! Refusing to share (possible MITM).\n"
                  << "Known hosts file: " << cfg.known_hosts_path().string() << "\n";
        return 1;
    }

    // Tinh Safety Number de doi chieu thu cong (out-of-band)
    e2ee::RawKey alice_id_pub{};
    auto alice_id_vec = alice_ks.identity_pub();
    std::copy(alice_id_vec.begin(), alice_id_vec.end(), alice_id_pub.begin());
    e2ee::RawKey bob_id_pub{};
    std::copy(id_pub->begin(), id_pub->end(), bob_id_pub.begin());
    const std::string safety = e2ee::safety_number_hex(alice_id_pub, bob_id_pub);

    // 8. Dung PreKeyBundle & tao E2eeShare (Mini-X3DH + AES-256-GCM wrap DEK)
    e2ee::PreKeyBundle bob_bundle;
    bob_bundle.identity_pub = bob_id_pub;
    std::copy(spk_pub->begin(), spk_pub->end(), bob_bundle.spk.pub.begin());
    std::copy(spk_sig->begin(), spk_sig->end(), bob_bundle.spk.sig.begin());
    std::copy(opk_pub->begin(), opk_pub->end(), bob_bundle.opk.pub.begin());
    std::copy(opk_sig->begin(), opk_sig->end(), bob_bundle.opk.sig.begin());
    bob_bundle.opk_id = *opk_id_u32;

    const std::string share_id = to_hex(random_bytes(8));  // 16 hex chars
    e2ee::E2eeShare share = e2ee::create_e2ee_share(
        alice_ks, bob_bundle, dek.span(), note_id,
        sender_username, target_username, share_id, expires_at);

    // 9. Gui envelope len server (POST /api/shares/e2ee)
    json envelope_json = {
        {"eph_pub", to_hex(share.envelope.eph_pub)},
        {"opk_id", format_u32_hex8(share.envelope.opk_id)},
        {"nonce", to_hex(share.envelope.nonce)},
        {"ct", to_hex(share.envelope.ct)},
        {"tag", to_hex(share.envelope.tag)}
    };
    json req_body = {
        {"share_id", share.share_id},
        {"note_id", norm_note_id},
        {"target_username", target_username},
        {"expires_at", static_cast<std::int64_t>(expires_at)},
        {"envelope", envelope_json}
    };

    httplib::Headers headers = {{"Authorization", "Bearer " + token}};
    auto rs = cli->Post("/api/shares/e2ee", headers, req_body.dump(), "application/json");
    if (!rs || rs->status != 201) {
        std::cerr << "Failed to create E2EE share: " << extract_error_message(rs) << "\n";
        if (rs && rs->status == 404) {
            std::cerr << "Hint: upload the note first using '--upload' or 'secnote vault upload "
                      << norm_note_id << "'.\n";
        }
        return 1;
    }

    auto sj = json::parse(rs->body);
    std::cout << "E2EE share created successfully!\n"
              << "  share_id      : " << sj.value("share_id", share.share_id) << "\n"
              << "  note_id       : " << norm_note_id << "\n"
              << "  from -> to    : " << sender_username << " -> " << target_username << "\n"
              << "  opk_id        : " << format_u32_hex8(share.envelope.opk_id) << "\n"
              << "  expires_at    : " << expires_at << "\n"
              << "  safety_number : " << safety << "\n";
    return 0;
}

// ---------------------------------------------------------------------------
// Command: open
// ---------------------------------------------------------------------------

int cmd_open(const ClientConfig& cfg,
             bool list_only,
             std::string share_id,
             const std::optional<fs::path>& out_path_opt) {
    auto sess = load_session(cfg.session_path());
    const std::string token = resolve_token(cfg, sess);
    if (token.empty()) {
        std::cerr << "Missing JWT token. Run 'secnote login', set SECNOTE_TOKEN, or pass --token.\n";
        return 1;
    }

    auto cli = make_https_client(cfg);
    httplib::Headers headers = {{"Authorization", "Bearer " + token}};

    // 1. Lay danh sach share nhan duoc neu can liet ke / chon
    json shares_arr = json::array();
    if (list_only || share_id.empty()) {
        auto r = cli->Get("/api/shares/received", headers);
        if (!r || r->status != 200) {
            std::cerr << "Failed to list received shares: " << extract_error_message(r) << "\n";
            return 1;
        }
        auto j = json::parse(r->body);
        shares_arr = j.value("shares", json::array());

        if (shares_arr.empty()) {
            std::cout << "No received E2EE shares.\n";
            return 0;
        }

        std::cout << "Received E2EE shares (" << shares_arr.size() << "):\n";
        for (std::size_t i = 0; i < shares_arr.size(); ++i) {
            const auto& s = shares_arr[i];
            const std::string sid = s.value("share_id", "");
            const std::string nid = s.value("note_id", "");
            const std::string sender = s.value("sender_username",
                                               "uid:" + std::to_string(s.value("owner_id", 0LL)));
            const std::string opk = s.value("opk_id", "");
            const std::int64_t exp = s.value("expires_at", 0LL);
            std::cout << "  [" << (i + 1) << "] share_id=" << sid
                      << "  note_id=" << nid
                      << "  from=" << sender
                      << "  opk_id=" << opk
                      << "  expires_at=" << exp << "\n";
        }

        if (list_only) return 0;

        if (!is_stdin_tty()) {
            std::cerr << "Specify --share-id <id> when running non-interactively.\n";
            return 1;
        }
        const std::string choice = prompt_line("Select share number or share_id: ");
        if (choice.empty()) return 1;
        std::uint64_t idx = 0;
        if (parse_u64_strict(choice, idx) && idx >= 1 && idx <= shares_arr.size()) {
            share_id = shares_arr[idx - 1].value("share_id", "");
        } else {
            share_id = choice;
        }
    }

    // 2. Lay chi tiet share (envelope + metadata)
    auto rs = cli->Get("/api/shares/" + share_id, headers);
    if (!rs || rs->status != 200) {
        std::cerr << "Failed to fetch share '" << share_id << "': "
                  << extract_error_message(rs) << "\n";
        return 1;
    }
    auto sj = json::parse(rs->body);

    const std::string note_id_hex = sj.at("note_id").get<std::string>();
    enc::NoteId note_id{};
    if (!parse_note_id_hex(note_id_hex, note_id)) {
        std::cerr << "Server returned invalid note_id.\n";
        return 1;
    }

    const std::uint64_t expires_at = sj.at("expires_at").get<std::uint64_t>();
    if (expires_at > 0 && expires_at <= now_unix_u64()) {
        std::cerr << "Share '" << share_id << "' has expired.\n";
        return 1;
    }

    const std::string sender_username = sj.value("sender_username", "");
    std::string receiver_username = sj.value("target_username", "");
    if (receiver_username.empty()) receiver_username = resolve_username(cfg, sess);
    if (sender_username.empty() || receiver_username.empty()) {
        std::cerr << "Share metadata missing sender_username/target_username.\n";
        return 1;
    }

    auto wrapped_blob = from_hex(sj.at("wrapped_dek").get<std::string>());
    if (!wrapped_blob) {
        std::cerr << "Invalid hex in wrapped_dek.\n";
        return 1;
    }

    std::string env_opk_id_hex;
    e2ee::EncryptedDekEnvelope env = deserialize_envelope_blob(*wrapped_blob, env_opk_id_hex);

    // Doi chieu eph_pub va opk_id voi truong JSON neu server cung cap
    if (sj.contains("opk_id") && sj["opk_id"].is_string() &&
        sj["opk_id"].get<std::string>() != env_opk_id_hex) {
        std::cerr << "[SECURITY] opk_id mismatch between JSON and envelope.\n";
        return 1;
    }
    if (sj.contains("eph_pub") && sj["eph_pub"].is_string()) {
        auto json_eph = from_hex(sj["eph_pub"].get<std::string>());
        if (!json_eph || json_eph->size() != 32 ||
            !std::equal(json_eph->begin(), json_eph->end(), env.eph_pub.begin())) {
            std::cerr << "[SECURITY] eph_pub mismatch between JSON and envelope.\n";
            return 1;
        }
    }

    // 3. Mo E2eeKeyStore cua nguoi nhan
    std::string pw = resolve_password(cfg, "Password (to unlock keystore): ");
    auto split_keys = derive_keys_for_user(cfg, receiver_username, sess, pw);
    wipe_string(pw);

    auto bob_ks = e2ee::E2eeKeyStore::load(cfg.keystore_dir(), split_keys.vault_kek.span());

    // Tim opk_pub + opk_sig cua Bob truoc khi open_e2ee_share dot OPK
    std::optional<std::tuple<std::uint32_t, e2ee::RawKey, e2ee::Signature>> matched_opk;
    for (const auto& entry : bob_ks.opk_pub_batch()) {
        if (std::get<0>(entry) == env.opk_id) {
            matched_opk = entry;
            break;
        }
    }
    if (!matched_opk || !bob_ks.has_opk(env.opk_id)) {
        std::cerr << "OPK " << env_opk_id_hex
                  << " not found or already consumed (PFS / replay protection).\n";
        return 1;
    }

    e2ee::PreKeyBundle bob_bundle;
    {
        auto idp = bob_ks.identity_pub();
        auto spkp = bob_ks.spk_pub();
        auto spks = bob_ks.spk_sig();
        std::copy(idp.begin(), idp.end(), bob_bundle.identity_pub.begin());
        std::copy(spkp.begin(), spkp.end(), bob_bundle.spk.pub.begin());
        std::copy(spks.begin(), spks.end(), bob_bundle.spk.sig.begin());
        bob_bundle.opk_id = env.opk_id;
        bob_bundle.opk.pub = std::get<1>(*matched_opk);
        bob_bundle.opk.sig = std::get<2>(*matched_opk);
    }

    // 4. Tai file .enc ve tep tam (RAII cleanup)
    const fs::path temp_enc = fs::temp_directory_path() /
                              ("secnote_share_" + share_id + "_" + to_hex(random_bytes(4)) + ".enc");
    struct TempFileGuard {
        fs::path path;
        ~TempFileGuard() {
            std::error_code ec;
            fs::remove(path, ec);
        }
    } temp_guard{temp_enc};

    download_share_blob_streaming(cfg, token, share_id, temp_enc);

    // 5. Giai ma DEK bang Mini-X3DH (dot OPK trong RAM)
    e2ee::E2eeShare share;
    share.share_id = share_id;
    share.expires_at = expires_at;
    share.envelope = env;
    share.sender = sender_username;
    share.receiver = receiver_username;
    share.note_id = note_id;

    auto dek_raw = e2ee::open_e2ee_share(bob_ks, bob_bundle, share);
    SecureBytes dek(dek_raw);
    if (!dek_raw.empty()) OPENSSL_cleanse(dek_raw.data(), dek_raw.size());

    // Luu lai keystore da xoa OPK de dam bao Async Forward Secrecy (PFS) tren dia
    bob_ks.save(cfg.keystore_dir(), split_keys.vault_kek.span());

    // 6. Xac dinh ten file dau ra an toan va giai ma .enc
    fs::path final_out;
    if (out_path_opt) {
        final_out = *out_path_opt;
    } else {
        // Tam giai ma vao file cung thu muc roi doi ten theo metadata da xac thuc
        final_out = fs::path(note_id_hex + ".dec");
    }

    DecryptResult res = decrypt_file_with_dek(temp_enc, final_out, dek.span(), note_id);

    if (!out_path_opt && !res.metadata.empty()) {
        fs::path suggested = sanitize_output_filename(res.metadata, note_id_hex);
        std::error_code ec;
        if (!fs::exists(suggested, ec)) {
            fs::rename(final_out, suggested, ec);
            if (!ec) final_out = suggested;
        }
    }

    std::cout << "Share opened and decrypted successfully!\n"
              << "  share_id    : " << share_id << "\n"
              << "  note_id     : " << note_id_hex << "\n"
              << "  sender      : " << sender_username << "\n"
              << "  metadata    : " << res.metadata << "\n"
              << "  output      : " << final_out.string() << "\n"
              << "  bytes       : " << res.plaintext_bytes << "\n"
              << "  opk_burned  : " << env_opk_id_hex << " (remaining: "
              << bob_ks.opk_count() << ")\n";
    return 0;
}

// ---------------------------------------------------------------------------
// Command: vault
// ---------------------------------------------------------------------------

int cmd_vault(const ClientConfig& cfg,
              const std::string& subcmd,
              const std::vector<std::string>& pos_args,
              const std::string& custom_name,
              bool do_upload) {
    if (subcmd.empty()) {
        std::cerr << "Usage: secnote vault <add|list|extract|remove|upload> ...\n";
        return 1;
    }

    auto sess = load_session(cfg.session_path());
    const std::string username = resolve_username(cfg, sess);
    if (username.empty()) {
        std::cerr << "Missing username. Run 'secnote login' or pass --username.\n";
        return 1;
    }

    std::string pw = resolve_password(cfg, "Password (to unlock vault): ");
    auto split_keys = derive_keys_for_user(cfg, username, sess, pw);
    wipe_string(pw);

    LocalVault vault(cfg.vault_dir(), split_keys.vault_kek.span());

    if (subcmd == "add") {
        if (pos_args.empty()) {
            std::cerr << "Usage: secnote vault add <file> [--name <name>] [--upload]\n";
            return 1;
        }
        auto entry = vault.add_file(pos_args[0], custom_name);
        std::cout << "Added to vault:\n"
                  << "  note_id  : " << to_hex(entry.note_id) << "\n"
                  << "  filename : " << entry.filename << "\n"
                  << "  orig     : " << entry.original_bytes << " bytes\n"
                  << "  stored   : " << entry.stored_bytes << " bytes"
                  << (entry.compressed ? " (zstd)" : "") << "\n";
        if (do_upload) {
            const std::string token = resolve_token(cfg, sess);
            if (token.empty()) {
                std::cerr << "Missing JWT token for --upload.\n";
                return 1;
            }
            upload_note_streaming(cfg, token, vault, entry, false);
        }
        return 0;
    }

    if (subcmd == "list") {
        const auto items = vault.list();
        if (items.empty()) {
            std::cout << "Vault is empty.\n";
            return 0;
        }
        for (const auto& v : items) {
            std::cout << to_hex(v.note_id) << "  " << v.filename
                      << "  orig=" << v.original_bytes
                      << "  stored=" << v.stored_bytes
                      << (v.compressed ? "  [zstd]" : "") << "\n";
        }
        return 0;
    }

    if (subcmd == "extract") {
        if (pos_args.size() < 2) {
            std::cerr << "Usage: secnote vault extract <note_id> <out_path>\n";
            return 1;
        }
        enc::NoteId id{};
        if (!parse_note_id_hex(pos_args[0], id)) {
            std::cerr << "Invalid note_id (expected 32 hex chars)\n";
            return 1;
        }
        auto res = vault.extract(id, pos_args[1]);
        std::cout << "Extracted " << res.plaintext_bytes << " bytes to " << pos_args[1] << "\n";
        return 0;
    }

    if (subcmd == "remove") {
        if (pos_args.empty()) {
            std::cerr << "Usage: secnote vault remove <note_id>\n";
            return 1;
        }
        enc::NoteId id{};
        if (!parse_note_id_hex(pos_args[0], id)) {
            std::cerr << "Invalid note_id (expected 32 hex chars)\n";
            return 1;
        }
        if (!vault.remove(id)) {
            std::cerr << "Note not found in vault.\n";
            return 1;
        }
        std::cout << "Removed note " << to_hex(id) << "\n";
        return 0;
    }

    if (subcmd == "upload") {
        if (pos_args.empty()) {
            std::cerr << "Usage: secnote vault upload <note_id>\n";
            return 1;
        }
        enc::NoteId id{};
        if (!parse_note_id_hex(pos_args[0], id)) {
            std::cerr << "Invalid note_id (expected 32 hex chars)\n";
            return 1;
        }
        auto entry = vault.find(id);
        if (!entry) {
            std::cerr << "Note not found in vault.\n";
            return 1;
        }
        const std::string token = resolve_token(cfg, sess);
        if (token.empty()) {
            std::cerr << "Missing JWT token. Run 'secnote login' or pass --token.\n";
            return 1;
        }
        upload_note_streaming(cfg, token, vault, *entry, false);
        return 0;
    }

    std::cerr << "Unknown vault subcommand: " << subcmd << "\n";
    return 1;
}

} // namespace sn::cli

int main(int argc, char** argv) {
    try {
        if (argc < 2) {
            sn::cli::print_usage(argv[0]);
            return 1;
        }

        const std::string command = argv[1];
        if (command == "--help" || command == "-h") {
            sn::cli::print_usage(argv[0]);
            return 0;
        }

        sn::cli::ClientConfig cfg;

        // Command-specific flags
        std::string note_id_hex;
        std::string target_username;
        std::optional<std::uint64_t> expires_at_opt;
        std::optional<std::uint64_t> ttl_opt;
        std::int64_t max_views = 0;
        bool require_auth = false;
        bool do_pin = false;
        bool auto_upload = false;
        bool list_only = false;
        std::string share_id;
        std::optional<std::filesystem::path> out_path_opt;
        std::string custom_name;
        std::vector<std::string> positional;

        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            auto next_val = [&]() -> std::string {
                if (i + 1 >= argc) {
                    throw std::invalid_argument("Missing value for " + std::string(arg));
                }
                return argv[++i];
            };

            if (arg == "--help" || arg == "-h") {
                sn::cli::print_usage(argv[0]);
                return 0;
            } else if (arg == "--host") {
                cfg.host = next_val();
            } else if (arg == "--port") {
                if (!sn::cli::parse_i64_port(next_val(), cfg.port)) {
                    throw std::invalid_argument("Invalid --port (expected 1-65535)");
                }
            } else if (arg == "--ca-cert" || arg == "--cert") {
                cfg.ca_cert_path = next_val();
            } else if (arg == "--insecure") {
                cfg.insecure = true;
            } else if (arg == "--data-dir") {
                cfg.data_dir = next_val();
            } else if (arg == "--vault-dir") {
                cfg.vault_dir_override = next_val();
            } else if (arg == "--keystore-dir") {
                cfg.keystore_dir_override = next_val();
            } else if (arg == "--known-hosts") {
                cfg.known_hosts_override = next_val();
            } else if (arg == "--session") {
                cfg.session_path_override = next_val();
            } else if (arg == "--username") {
                cfg.username = next_val();
            } else if (arg == "--token") {
                cfg.token = next_val();
            } else if (arg == "--password") {
                cfg.password = next_val();
                cfg.has_password_arg = true;
            } else if (arg == "--fast-kdf") {
                cfg.argon2_params = {1024, 1, 1};
            } else if (arg == "--note-id") {
                note_id_hex = next_val();
            } else if (arg == "--target" || arg == "--to") {
                target_username = next_val();
            } else if (arg == "--expires-at") {
                std::uint64_t v = 0;
                if (!sn::cli::parse_u64_strict(next_val(), v)) {
                    throw std::invalid_argument("Invalid --expires-at");
                }
                expires_at_opt = v;
            } else if (arg == "--ttl") {
                const std::string raw_ttl = next_val();
                if (raw_ttl == "0") {
                    ttl_opt = 0;
                } else {
                    auto sec = sn::parse_duration_seconds(raw_ttl);
                    if (!sec) {
                        throw std::invalid_argument("Invalid --ttl (examples: 2s, 10m, 1h, 24h, 3600)");
                    }
                    ttl_opt = static_cast<std::uint64_t>(*sec);
                }
            } else if (arg == "--max-views") {
                std::uint64_t v = 0;
                if (!sn::cli::parse_u64_strict(next_val(), v)) {
                    throw std::invalid_argument("Invalid --max-views (expected >= 0)");
                }
                max_views = static_cast<std::int64_t>(v);
            } else if (arg == "--require-auth") {
                require_auth = true;
            } else if (arg == "--pin") {
                do_pin = true;
            } else if (arg == "--upload") {
                auto_upload = true;
            } else if (arg == "--list") {
                list_only = true;
            } else if (arg == "--share-id") {
                share_id = next_val();
            } else if (arg == "--out" || arg == "-o") {
                out_path_opt = next_val();
            } else if (arg == "--name") {
                custom_name = next_val();
            } else if (!arg.empty() && arg[0] == '-') {
                throw std::invalid_argument("Unknown option: " + std::string(arg));
            } else {
                positional.emplace_back(arg);
            }
        }

        int rc = 0;
        if (command == "register") {
            if (cfg.username.empty() && !positional.empty()) cfg.username = positional[0];
            rc = sn::cli::cmd_register(cfg);
        } else if (command == "login") {
            if (cfg.username.empty() && !positional.empty()) cfg.username = positional[0];
            rc = sn::cli::cmd_login(cfg);
        } else if (command == "logout") {
            rc = sn::cli::cmd_logout(cfg);
        } else if (command == "upload") {
            const std::string filepath = positional.empty() ? std::string{} : positional[0];
            rc = sn::cli::cmd_upload(cfg, filepath, ttl_opt, custom_name);
        } else if (command == "list") {
            rc = sn::cli::cmd_list(cfg);
        } else if (command == "download") {
            if (note_id_hex.empty() && !positional.empty()) note_id_hex = positional[0];
            rc = sn::cli::cmd_download(cfg, note_id_hex, out_path_opt);
        } else if (command == "delete") {
            if (note_id_hex.empty() && !positional.empty()) note_id_hex = positional[0];
            rc = sn::cli::cmd_delete(cfg, note_id_hex);
        } else if (command == "share-url") {
            if (note_id_hex.empty() && !positional.empty()) note_id_hex = positional[0];
            rc = sn::cli::cmd_share_url(cfg, note_id_hex, expires_at_opt, ttl_opt,
                                        max_views, require_auth);
        } else if (command == "share-user") {
            if (note_id_hex.empty() && !positional.empty()) note_id_hex = positional[0];
            rc = sn::cli::cmd_share_user(cfg, note_id_hex, target_username,
                                         expires_at_opt, ttl_opt, auto_upload);
        } else if (command == "open") {
            const bool is_temp_url =
                !positional.empty() &&
                (positional[0].rfind("https://", 0) == 0 ||
                 positional[0].rfind("http://", 0) == 0 ||
                 positional[0].find('#') != std::string::npos);
            if (is_temp_url) {
                rc = sn::cli::cmd_open_url(cfg, positional[0], out_path_opt);
            } else {
                if (share_id.empty() && !list_only && !positional.empty()) {
                    share_id = positional[0];
                }
                rc = sn::cli::cmd_open(cfg, list_only, share_id, out_path_opt);
            }
        } else if (command == "shares-list") {
            rc = sn::cli::cmd_shares_list(cfg);
        } else if (command == "revoke") {
            if (share_id.empty() && !positional.empty()) share_id = positional[0];
            rc = sn::cli::cmd_revoke(cfg, share_id);
        } else if (command == "verify-key") {
            if (target_username.empty() && !positional.empty()) target_username = positional[0];
            rc = sn::cli::cmd_verify_key(cfg, target_username, do_pin);
        } else if (command == "vault") {
            std::string subcmd;
            std::vector<std::string> sub_args;
            if (!positional.empty()) {
                subcmd = positional[0];
                sub_args.assign(positional.begin() + 1, positional.end());
            }
            rc = sn::cli::cmd_vault(cfg, subcmd, sub_args, custom_name, auto_upload);
        } else {
            std::cerr << "Unknown command: " << command << "\n";
            sn::cli::print_usage(argv[0]);
            rc = 1;
        }

        sn::cli::wipe_string(cfg.password);
        return rc;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }
}
