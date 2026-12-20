#ifndef CPPHTTPLIB_OPENSSL_SUPPORT
#define CPPHTTPLIB_OPENSSL_SUPPORT
#endif
#include "httplib.h"

#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "common/argon2id.hpp"
#include "common/base64url.hpp"
#include "common/crypto_core.hpp"
#include "common/hex.hpp"
#include "server/server.hpp"

using namespace sn;
namespace fs = std::filesystem;

namespace {

// Sinh self-signed TLS cert (CN=localhost, SAN=DNS:localhost,IP:127.0.0.1) bang OpenSSL C API
// de integration test chay doc lap 100%, khong phu thuoc file ngoai.
void generate_self_signed_cert(const fs::path& cert_path, const fs::path& key_path) {
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    ASSERT_NE(kctx, nullptr);
    ASSERT_EQ(EVP_PKEY_keygen_init(kctx), 1);
    ASSERT_EQ(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1), 1);
    EVP_PKEY* pkey = nullptr;
    ASSERT_EQ(EVP_PKEY_keygen(kctx, &pkey), 1);
    EVP_PKEY_CTX_free(kctx);

    X509* x509 = X509_new();
    ASSERT_NE(x509, nullptr);
    X509_set_version(x509, 2);  // v3
    ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
    X509_gmtime_adj(X509_get_notBefore(x509), -60);
    X509_gmtime_adj(X509_get_notAfter(x509), 86400);
    X509_set_pubkey(x509, pkey);

    X509_NAME* name = X509_NAME_new();
    ASSERT_NE(name, nullptr);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
    ASSERT_EQ(X509_set_subject_name(x509, name), 1);
    ASSERT_EQ(X509_set_issuer_name(x509, name), 1);
    X509_NAME_free(name);

    X509V3_CTX v3ctx;
    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, x509, x509, nullptr, nullptr, 0);
    auto add_ext = [&](int nid, const char* value) {
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &v3ctx, nid, value);
        ASSERT_NE(ext, nullptr);
        ASSERT_EQ(X509_add_ext(x509, ext, -1), 1);
        X509_EXTENSION_free(ext);
    };
    add_ext(NID_basic_constraints, "critical,CA:TRUE");
    add_ext(NID_key_usage, "critical,digitalSignature,keyEncipherment,keyCertSign");
    add_ext(NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1");

    ASSERT_GT(X509_sign(x509, pkey, EVP_sha256()), 0);

    FILE* kf = std::fopen(key_path.string().c_str(), "wb");
    ASSERT_NE(kf, nullptr);
    ASSERT_EQ(PEM_write_PrivateKey(kf, pkey, nullptr, nullptr, 0, nullptr, nullptr), 1);
    std::fclose(kf);

    FILE* cf = std::fopen(cert_path.string().c_str(), "wb");
    ASSERT_NE(cf, nullptr);
    ASSERT_EQ(PEM_write_X509(cf, x509), 1);
    std::fclose(cf);

    X509_free(x509);
    EVP_PKEY_free(pkey);
}

class ServerAuthFixture : public ::testing::Test {
protected:
    void SetUp() override {
        tmp_dir_ = fs::temp_directory_path() / ("sn_tv2_test_" + to_hex(random_bytes(6)));
        fs::create_directories(tmp_dir_);

        cert_path_ = tmp_dir_ / "server.crt";
        key_path_ = tmp_dir_ / "server.key";
        generate_self_signed_cert(cert_path_, key_path_);

        ServerConfig cfg;
        cfg.host = "127.0.0.1";
        cfg.cert_path = cert_path_;
        cfg.key_path = key_path_;
        cfg.db_path = tmp_dir_ / "secnote.db";
        cfg.blob_root = tmp_dir_ / "blobs";
        cfg.pepper = random_secure(kServerPepperLen);
        cfg.server_argon2_params = {1024, 1, 1};  // nhanh cho test tu dong
        cfg.login_rate_capacity = 3.0;
        cfg.login_rate_refill_per_sec = 0.01;     // de test 429 on dinh
        cfg.access_ttl_sec = 120;
        cfg.refresh_ttl_sec = 3600;

        server_ = std::make_unique<SecNoteServer>(std::move(cfg));
        port_ = server_->bind_to_any_port();
        ASSERT_GT(port_, 0);
        server_thread_ = std::thread([this] { server_->listen_after_bind(); });

        // Doi server san sang
        for (int i = 0; i < 50 && !server_->is_running(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }

    void TearDown() override {
        if (server_) server_->stop();
        if (server_thread_.joinable()) server_thread_.join();
        server_.reset();
        std::error_code ec;
        fs::remove_all(tmp_dir_, ec);
    }

    std::unique_ptr<httplib::SSLClient> make_client() const {
        auto cli = std::make_unique<httplib::SSLClient>("localhost", port_);
        cli->set_address_family(AF_INET);
        cli->set_ca_cert_path(cert_path_.string().c_str());
        cli->enable_server_certificate_verification(true);
        cli->set_connection_timeout(5, 0);
        cli->set_read_timeout(5, 0);
        return cli;
    }

    // Helper dang ky + dang nhap theo dung luong Zero-Knowledge Split-Key
    struct LoggedInUser {
        std::int64_t user_id = 0;
        std::string access_token;
        std::string refresh_token;
        SecureBytes vault_kek;
    };

    LoggedInUser register_and_login(const std::string& username, const std::string& password) {
        auto cli = make_client();
        const auto client_salt = random_bytes(kSaltLen);
        auto keys = derive_split_keys(password, client_salt, {1024, 1, 1});

        nlohmann::json reg_body = {
            {"username", username},
            {"client_salt", to_hex(client_salt)},
            {"auth_key", to_hex(keys.auth_key.span())}
        };
        auto r1 = cli->Post("/api/auth/register", reg_body.dump(), "application/json");
        EXPECT_TRUE(r1 && r1->status == 201) << (r1 ? std::to_string(r1->status) : httplib::to_string(r1.error()));
        if (!r1 || r1->status != 201) return {};

        // Pre-login -> lay lai client_salt -> derive lai -> login
        auto r2 = cli->Post("/api/auth/prelogin",
                            nlohmann::json{{"username", username}}.dump(),
                            "application/json");
        EXPECT_TRUE(r2 && r2->status == 200) << (r2 ? std::to_string(r2->status) : httplib::to_string(r2.error()));
        if (!r2 || r2->status != 200) return {};
        const auto pre_json = nlohmann::json::parse(r2->body);
        EXPECT_EQ(pre_json["client_salt"].get<std::string>(), to_hex(client_salt));

        auto r3 = cli->Post("/api/auth/login",
                            nlohmann::json{
                                {"username", username},
                                {"auth_key", to_hex(keys.auth_key.span())}
                            }.dump(),
                            "application/json");
        EXPECT_TRUE(r3 && r3->status == 200) << (r3 ? std::to_string(r3->status) : httplib::to_string(r3.error()));
        if (!r3 || r3->status != 200) return {};
        const auto login_json = nlohmann::json::parse(r3->body);

        LoggedInUser out;
        out.user_id = login_json["user_id"].get<std::int64_t>();
        out.access_token = login_json["access_token"].get<std::string>();
        out.refresh_token = login_json["refresh_token"].get<std::string>();
        out.vault_kek = std::move(keys.vault_kek);
        return out;
    }

    fs::path tmp_dir_;
    fs::path cert_path_;
    fs::path key_path_;
    int port_ = 0;
    std::unique_ptr<SecNoteServer> server_;
    std::thread server_thread_;
};

} // namespace

TEST_F(ServerAuthFixture, HealthCheckAndWalMode) {
    EXPECT_EQ(server_->db().journal_mode(), "wal");
    auto cli = make_client();
    auto res = cli->Get("/api/health");
    ASSERT_TRUE(res) << httplib::to_string(res.error());
    EXPECT_EQ(res->status, 200);
    auto j = nlohmann::json::parse(res->body);
    EXPECT_EQ(j["tls"], "1.3");
}

TEST_F(ServerAuthFixture, AuthFunctionalNegativeAndAntiEnumeration) {
    auto cli = make_client();
    const auto salt = random_bytes(kSaltLen);
    auto keys = derive_split_keys("Str0ng!Pass#2026", salt, {1024, 1, 1});

    // 1. Dang ky hop le -> 201
    nlohmann::json reg = {
        {"username", "alice"},
        {"client_salt", to_hex(salt)},
        {"auth_key", to_hex(keys.auth_key.span())}
    };
    auto r_ok = cli->Post("/api/auth/register", reg.dump(), "application/json");
    ASSERT_TRUE(r_ok);
    EXPECT_EQ(r_ok->status, 201);

    // 2. Trung username -> 409 Conflict
    auto r_dup = cli->Post("/api/auth/register", reg.dump(), "application/json");
    ASSERT_TRUE(r_dup);
    EXPECT_EQ(r_dup->status, 409);

    // 3. Anti-User-Enumeration o /prelogin: user khong ton tai van tra 200 + salt nhat quan
    auto pre_ghost1 = cli->Post("/api/auth/prelogin", R"({"username":"nonexistent"})", "application/json");
    auto pre_ghost2 = cli->Post("/api/auth/prelogin", R"({"username":"nonexistent"})", "application/json");
    ASSERT_TRUE(pre_ghost1 && pre_ghost2);
    EXPECT_EQ(pre_ghost1->status, 200);
    EXPECT_EQ(pre_ghost2->status, 200);
    const auto g1 = nlohmann::json::parse(pre_ghost1->body)["client_salt"].get<std::string>();
    const auto g2 = nlohmann::json::parse(pre_ghost2->body)["client_salt"].get<std::string>();
    EXPECT_EQ(g1.size(), 32u);
    EXPECT_EQ(g1, g2);

    // 4. Sai mat khau -> 401; Sai user -> 401 (cung thong diep loi)
    auto wrong_keys = derive_split_keys("Wr0ng!Pass#2026", salt, {1024, 1, 1});
    nlohmann::json bad_login = {
        {"username", "alice"},
        {"auth_key", to_hex(wrong_keys.auth_key.span())}
    };
    auto r_bad1 = cli->Post("/api/auth/login", bad_login.dump(), "application/json");
    ASSERT_TRUE(r_bad1);
    EXPECT_EQ(r_bad1->status, 401);

    nlohmann::json ghost_login = {
        {"username", "nonexistent"},
        {"auth_key", to_hex(wrong_keys.auth_key.span())}
    };
    auto r_ghost = cli->Post("/api/auth/login", ghost_login.dump(), "application/json");
    ASSERT_TRUE(r_ghost);
    EXPECT_EQ(r_ghost->status, 401);
    EXPECT_EQ(r_bad1->body, r_ghost->body);

    // 5. Rate limiter: capacity=3 -> lan thu 2, 3 van 401, lan thu 4 bi 429 Too Many Requests
    auto r_bad2 = cli->Post("/api/auth/login", bad_login.dump(), "application/json");
    auto r_bad3 = cli->Post("/api/auth/login", bad_login.dump(), "application/json");
    auto r_429 = cli->Post("/api/auth/login", bad_login.dump(), "application/json");
    ASSERT_TRUE(r_bad2 && r_bad3 && r_429);
    EXPECT_EQ(r_bad2->status, 401);
    EXPECT_EQ(r_bad3->status, 401);
    EXPECT_EQ(r_429->status, 429);
    EXPECT_TRUE(r_429->has_header("Retry-After"));
}

TEST_F(ServerAuthFixture, JwtLogoutRefreshRotationAndSecurity) {
    auto u = register_and_login("bob", "B0b!Secure#2026");
    auto cli = make_client();

    // 1. Token hop le truy cap duoc /api/notes
    httplib::Headers h_ok{{"Authorization", "Bearer " + u.access_token}};
    auto r_list = cli->Get("/api/notes", h_ok);
    ASSERT_TRUE(r_list);
    EXPECT_EQ(r_list->status, 200);

    // 2. Sua header sang alg:none -> 401
    const auto dot1 = u.access_token.find('.');
    const auto dot2 = u.access_token.find('.', dot1 + 1);
    const std::string alg_none_tok =
        base64url_encode(R"({"alg":"none","typ":"JWT"})") +
        u.access_token.substr(dot1, dot2 - dot1 + 1);
    auto r_none = cli->Get("/api/notes", {{"Authorization", "Bearer " + alg_none_tok}});
    ASSERT_TRUE(r_none);
    EXPECT_EQ(r_none->status, 401);

    // 3. Refresh token -> cap cap token moi, refresh token cu bi thu hoi (rotation)
    auto r_ref1 = cli->Post("/api/auth/refresh",
                            nlohmann::json{{"refresh_token", u.refresh_token}}.dump(),
                            "application/json");
    ASSERT_TRUE(r_ref1);
    EXPECT_EQ(r_ref1->status, 200);
    const auto ref_json = nlohmann::json::parse(r_ref1->body);
    const std::string new_access = ref_json["access_token"].get<std::string>();
    const std::string new_refresh = ref_json["refresh_token"].get<std::string>();

    // Dung lai refresh token cu -> 401
    auto r_replay = cli->Post("/api/auth/refresh",
                              nlohmann::json{{"refresh_token", u.refresh_token}}.dump(),
                              "application/json");
    ASSERT_TRUE(r_replay);
    EXPECT_EQ(r_replay->status, 401);

    // 4. Logout -> thu hoi ca new_access lan new_refresh
    auto r_out = cli->Post("/api/auth/logout",
                           {{"Authorization", "Bearer " + new_access}},
                           nlohmann::json{{"refresh_token", new_refresh}}.dump(),
                           "application/json");
    ASSERT_TRUE(r_out);
    EXPECT_EQ(r_out->status, 200);

    // Token da logout -> 401 ngay lap tuc
    auto r_after = cli->Get("/api/notes", {{"Authorization", "Bearer " + new_access}});
    ASSERT_TRUE(r_after);
    EXPECT_EQ(r_after->status, 401);

    auto r_ref_after = cli->Post("/api/auth/refresh",
                                 nlohmann::json{{"refresh_token", new_refresh}}.dump(),
                                 "application/json");
    ASSERT_TRUE(r_ref_after);
    EXPECT_EQ(r_ref_after->status, 401);
}

TEST_F(ServerAuthFixture, NotesUploadDownloadOwnershipAndDeleteE2E) {
    auto alice = register_and_login("alice_e2e", "Al1ce!Pass#2026");
    auto bob = register_and_login("bob_e2e", "B0b!Pass#2026");

    // 1. Alice ma hoa tep bang libcrypto_core (TV1) va wrap DEK bang VaultKEK
    const fs::path plain_path = tmp_dir_ / "secret.txt";
    const fs::path enc_path = tmp_dir_ / "secret.enc";
    const fs::path dec_path = tmp_dir_ / "secret_out.txt";
    const std::string secret_text = "Zero-knowledge note encrypted with Chunked AES-256-GCM!";
    {
        std::ofstream f(plain_path, std::ios::binary);
        f << secret_text;
    }

    enc::NoteId note_id{};
    auto raw_id = random_bytes(enc::kNoteIdLen);
    std::copy(raw_id.begin(), raw_id.end(), note_id.begin());
    const std::string note_id_hex = BlobStorage::note_id_to_hex(note_id);

    auto enc_info = encrypt_file(plain_path, enc_path, alice.vault_kek.span(), note_id, "secret.txt");
    const auto& wrapped_dek = enc_info.wrapped_dek;

    std::ifstream enc_in(enc_path, std::ios::binary);
    std::string enc_bytes((std::istreambuf_iterator<char>(enc_in)), std::istreambuf_iterator<char>());

    // 2. Alice upload qua POST /api/notes
    auto cli = make_client();
    httplib::Headers alice_hdrs{
        {"Authorization", "Bearer " + alice.access_token},
        {"X-Note-Id", note_id_hex},
        {"X-Wrapped-Dek", to_hex(wrapped_dek)}
    };
    auto r_up = cli->Post("/api/notes", alice_hdrs, enc_bytes, "application/octet-stream");
    ASSERT_TRUE(r_up);
    EXPECT_EQ(r_up->status, 201);

    // 3. Bob khong duoc tai hoac xoa note cua Alice -> 403 Forbidden
    httplib::Headers bob_hdrs{{"Authorization", "Bearer " + bob.access_token}};
    auto r_bob_get = cli->Get("/api/notes/" + note_id_hex, bob_hdrs);
    ASSERT_TRUE(r_bob_get);
    EXPECT_EQ(r_bob_get->status, 403);

    auto r_bob_del = cli->Delete("/api/notes/" + note_id_hex, bob_hdrs);
    ASSERT_TRUE(r_bob_del);
    EXPECT_EQ(r_bob_del->status, 403);

    // 4. Alice tai ve & giai ma -> khop 100% ban goc
    auto r_dl = cli->Get("/api/notes/" + note_id_hex, {{"Authorization", "Bearer " + alice.access_token}});
    ASSERT_TRUE(r_dl);
    EXPECT_EQ(r_dl->status, 200);
    ASSERT_TRUE(r_dl->has_header("X-Wrapped-Dek"));

    const fs::path dl_enc_path = tmp_dir_ / "downloaded.enc";
    {
        std::ofstream f(dl_enc_path, std::ios::binary);
        f.write(r_dl->body.data(), static_cast<std::streamsize>(r_dl->body.size()));
    }
    auto dl_wrapped = from_hex(r_dl->get_header_value("X-Wrapped-Dek"));
    ASSERT_TRUE(dl_wrapped.has_value());
    decrypt_file(dl_enc_path, dec_path, alice.vault_kek.span(), *dl_wrapped, note_id);

    std::ifstream dec_in(dec_path, std::ios::binary);
    std::string restored((std::istreambuf_iterator<char>(dec_in)), std::istreambuf_iterator<char>());
    EXPECT_EQ(restored, secret_text);

    // 5. Alice xoa note -> 200, tai lai -> 404
    auto r_del = cli->Delete("/api/notes/" + note_id_hex, {{"Authorization", "Bearer " + alice.access_token}});
    ASSERT_TRUE(r_del);
    EXPECT_EQ(r_del->status, 200);

    auto r_gone = cli->Get("/api/notes/" + note_id_hex, {{"Authorization", "Bearer " + alice.access_token}});
    ASSERT_TRUE(r_gone);
    EXPECT_EQ(r_gone->status, 404);
}
