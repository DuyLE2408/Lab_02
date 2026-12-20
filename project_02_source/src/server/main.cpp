// Entry point cho SecNote HTTPS TLS 1.3 Server (TV2).
#include <atomic>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>
#include "common/hex.hpp"
#include "common/random.hpp"
#include "server/server.hpp"

namespace {

sn::SecNoteServer* g_server = nullptr;
std::atomic<bool> g_stop_requested{false};

void handle_signal(int) {
    g_stop_requested.store(true);
    if (g_server) g_server->stop();
}

sn::SecureBytes load_hex_env_key(const char* name, std::size_t expected_bytes, bool required) {
    const char* raw = std::getenv(name);
    if (!raw || raw[0] == '\0') {
        if (required) {
            throw std::runtime_error(
                std::string("Missing required environment variable: ") + name +
                " (expected " + std::to_string(expected_bytes * 2) + " hex chars)");
        }
        return {};
    }
    auto decoded = sn::from_hex(raw);
    if (!decoded || decoded->size() != expected_bytes) {
        throw std::runtime_error(
            std::string("Invalid ") + name + ": expected " +
            std::to_string(expected_bytes * 2) + " hex chars");
    }
    sn::SecureBytes out(*decoded);
    OPENSSL_cleanse(decoded->data(), decoded->size());
    return out;
}

void print_usage(const char* prog) {
    std::cout
        << "Usage: " << prog << " [options]\n"
        << "  --host <ip>          Bind address (default: 127.0.0.1)\n"
        << "  --port <port>        HTTPS port (default: 8443)\n"
        << "  --cert <path>        TLS server certificate PEM (default: certs/server.crt)\n"
        << "  --key  <path>        TLS server private key PEM (default: certs/server.key)\n"
        << "  --db   <path>        SQLite database path (default: data/secnote.db)\n"
        << "  --blobs <dir>        Encrypted blob directory (default: data/blobs)\n"
        << "Environment:\n"
        << "  NOTE_SERVER_PEPPER   Required 64-hex-char (32B) server pepper (kept outside DB)\n"
        << "  NOTE_JWT_SEED        Optional 64-hex-char (32B) Ed25519 JWT signing seed\n";
}

} // namespace

int main(int argc, char** argv) {
    try {
        sn::ServerConfig cfg;
        cfg.cert_path = "certs/server.crt";
        cfg.key_path = "certs/server.key";

        for (int i = 1; i < argc; ++i) {
            const std::string_view arg = argv[i];
            auto next = [&]() -> std::string {
                if (i + 1 >= argc) throw std::invalid_argument("Missing value for " + std::string(arg));
                return argv[++i];
            };
            if (arg == "--host") cfg.host = next();
            else if (arg == "--port") cfg.port = std::stoi(next());
            else if (arg == "--cert") cfg.cert_path = next();
            else if (arg == "--key") cfg.key_path = next();
            else if (arg == "--db") cfg.db_path = next();
            else if (arg == "--blobs") cfg.blob_root = next();
            else if (arg == "-h" || arg == "--help") {
                print_usage(argv[0]);
                return 0;
            } else {
                std::cerr << "Unknown option: " << arg << "\n";
                print_usage(argv[0]);
                return 1;
            }
        }

        cfg.pepper = load_hex_env_key("NOTE_SERVER_PEPPER", sn::kServerPepperLen, true);
        sn::SecureBytes jwt_seed = load_hex_env_key("NOTE_JWT_SEED", 32, false);
        if (!jwt_seed.empty()) cfg.jwt_seed = std::move(jwt_seed);

        const std::string host = cfg.host;
        const int port = cfg.port;

        sn::SecNoteServer server(std::move(cfg));
        g_server = &server;
        std::signal(SIGINT, handle_signal);
        std::signal(SIGTERM, handle_signal);

        std::cout << "[secnote-server] Listening on https://" << host << ":" << port
                  << " (TLS 1.3 enforced, SQLite WAL mode)\n";
        const bool ok = server.listen();
        g_server = nullptr;

        if (!ok && !g_stop_requested.load()) {
            std::cerr << "[secnote-server] Failed to bind/listen on " << host << ":" << port << "\n";
            return 1;
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[secnote-server] Fatal error: " << e.what() << "\n";
        return 1;
    }
}
