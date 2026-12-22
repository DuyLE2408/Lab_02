// ============================================================================
// test_e2ee_server.cpp — Integration test TV3 qua HTTP (TLS 1.3)
// ============================================================================
// Mô phỏng đầy đủ luồng chia sẻ E2EE giữa Alice và Bob qua server:
//   1. Bob đăng ký + upload bộ khóa (Identity/SPK/OPK)
//   2. Alice đăng ký + đăng nhập
//   3. Alice lấy PreKey bundle của Bob (verify sig + TOFU)
//   4. Alice tạo share E2EE (POST /api/shares/e2ee)
//   5. Bob lấy danh sách share nhận được
//   6. Bob lấy chi tiết share (envelope)
//   7. Bob mở share, lấy DEK (đốt OPK)
//   8. Replay → bị chặn (OPK đã consumed)
// ============================================================================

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
#include <iomanip>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "common/argon2id.hpp"
#include "common/crypto_core.hpp"
#include "common/e2ee_core.hpp"
#include "common/hex.hpp"
#include "common/random.hpp"
#include "server/server.hpp"

using namespace sn;
using namespace sn::e2ee;
namespace fs = std::filesystem;

namespace {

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
    X509_set_version(x509, 2);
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

class E2eeServerFixture : public ::testing::Test {
protected:
    void SetUp() override {
        tmp_dir_ = fs::temp_directory_path() / ("sn_tv3_test_" + to_hex(random_bytes(6)));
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
        cfg.server_argon2_params = {1024, 1, 1};  // nhanh cho test
        cfg.login_rate_capacity = 20.0;
        cfg.login_rate_refill_per_sec = 5.0;

        server_ = std::make_unique<SecNoteServer>(std::move(cfg));
        port_ = server_->bind_to_any_port();
        ASSERT_GT(port_, 0);
        server_thread_ = std::thread([this] { server_->listen_after_bind(); });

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
        cli->set_connection_timeout(10, 0);
        cli->set_read_timeout(10, 0);
        return cli;
    }

    // Đăng ký + đăng nhập, trả về access_token
    std::string register_and_login(const std::string& username) {
        auto cli = make_client();
        const auto client_salt = random_bytes(kSaltLen);
        auto keys = derive_split_keys("test-password-123", client_salt, {1024, 1, 1});

        nlohmann::json reg_body = {
            {"username", username},
            {"client_salt", to_hex(client_salt)},
            {"auth_key", to_hex(keys.auth_key.span())}
        };
        auto r1 = cli->Post("/api/auth/register", reg_body.dump(), "application/json");
        if (!r1 || r1->status != 201) return "";

        auto r2 = cli->Post("/api/auth/prelogin",
                            nlohmann::json{{"username", username}}.dump(),
                            "application/json");
        if (!r2 || r2->status != 200) return "";

        auto r3 = cli->Post("/api/auth/login",
                            nlohmann::json{
                                {"username", username},
                                {"auth_key", to_hex(keys.auth_key.span())}
                            }.dump(),
                            "application/json");
        if (!r3 || r3->status != 200) return "";
        auto login_json = nlohmann::json::parse(r3->body);
        return login_json["access_token"].get<std::string>();
    }

    // Đăng ký + đăng nhập kèm bộ khóa E2EE (Identity/SPK) — đúng flow CLI thật.
    // Server yêu cầu user có ed25519_pub + spk_pub + spk_sig để cấp PreKey bundle.
    std::string register_and_login_with_keys(const std::string& username,
                                             const RawKey& id_pub,
                                             const RawKey& spk_pub,
                                             const Signature& spk_sig) {
        auto cli = make_client();
        const auto client_salt = random_bytes(kSaltLen);
        auto keys = derive_split_keys("test-password-123", client_salt, {1024, 1, 1});

        nlohmann::json reg_body = {
            {"username", username},
            {"client_salt", to_hex(client_salt)},
            {"auth_key", to_hex(keys.auth_key.span())},
            {"ed25519_pub", to_hex(id_pub)},
            {"x25519_spk_pub", to_hex(spk_pub)},
            {"spk_sig", to_hex(spk_sig)}
        };
        auto r1 = cli->Post("/api/auth/register", reg_body.dump(), "application/json");
        if (!r1 || r1->status != 201) return "";

        auto r2 = cli->Post("/api/auth/prelogin",
                            nlohmann::json{{"username", username}}.dump(),
                            "application/json");
        if (!r2 || r2->status != 200) return "";

        auto r3 = cli->Post("/api/auth/login",
                            nlohmann::json{
                                {"username", username},
                                {"auth_key", to_hex(keys.auth_key.span())}
                            }.dump(),
                            "application/json");
        if (!r3 || r3->status != 200) return "";
        auto login_json = nlohmann::json::parse(r3->body);
        return login_json["access_token"].get<std::string>();
    }

    fs::path tmp_dir_;
    fs::path cert_path_;
    fs::path key_path_;
    int port_ = 0;
    std::unique_ptr<SecNoteServer> server_;
    std::thread server_thread_;
    RawKey bob_identity_pub_{};
};

} // namespace

// ============================================================================
// Test 1: Upload OPK + lấy bundle
// ============================================================================
TEST_F(E2eeServerFixture, UploadOpkAndGetBundle) {
    // Bob đăng ký kèm bộ khóa E2EE (Identity/SPK) — server cần có keys để cấp bundle
    auto bob_ident = generate_identity_key();
    auto bob_spk = generate_signed_prekey(bob_ident);
    const std::string bob_token = register_and_login_with_keys(
        "bob", bob_ident.pub, bob_spk.pub, bob_spk.sig);
    ASSERT_FALSE(bob_token.empty());

    // Alice đăng ký + đăng nhập
    const std::string alice_token = register_and_login("alice");
    ASSERT_FALSE(alice_token.empty());

    // Bob sinh OPK + upload
    auto ident = bob_ident;
    auto opks = generate_opk_batch(ident, 20);

    auto cli = make_client();
    nlohmann::json opk_arr = nlohmann::json::array();
    for (const auto& [id, opk] : opks) {
        std::ostringstream oss;
        oss << std::hex << std::setw(8) << std::setfill('0') << id;
        opk_arr.push_back({
            {"opk_id", oss.str()},
            {"pub", to_hex(opk.pub)},
            {"sig", to_hex(opk.sig)}
        });
    }
    auto r = cli->Post("/api/keys/opk",
                       httplib::Headers{{"Authorization", "Bearer " + bob_token}},
                       nlohmann::json{{"opks", opk_arr}}.dump(),
                       "application/json");
    ASSERT_TRUE(r) << httplib::to_string(r.error());
    ASSERT_EQ(r->status, 201) << r->body;
    auto j = nlohmann::json::parse(r->body);
    EXPECT_EQ(j["inserted"].get<int>(), 20);
    EXPECT_EQ(j["total_unconsumed"].get<std::int64_t>(), 20);

    // Alice lấy bundle của Bob
    auto cli2 = make_client();
    auto r2 = cli2->Get("/api/keys/bob/bundle");
    ASSERT_TRUE(r2) << httplib::to_string(r2.error());
    ASSERT_EQ(r2->status, 200) << r2->body;
    auto bundle = nlohmann::json::parse(r2->body);

    EXPECT_EQ(bundle["username"].get<std::string>(), "bob");
    ASSERT_EQ(bundle["identity_pub"].get<std::string>().size(), 64u);
    ASSERT_EQ(bundle["opk_pub"].get<std::string>().size(), 64u);

    // Verify sig trong bundle (chống MITM)
    auto id_pub = from_hex(bundle["identity_pub"].get<std::string>());
    auto spk_pub = from_hex(bundle["spk_pub"].get<std::string>());
    auto spk_sig = from_hex(bundle["spk_sig"].get<std::string>());
    auto opk_pub = from_hex(bundle["opk_pub"].get<std::string>());
    auto opk_sig = from_hex(bundle["opk_sig"].get<std::string>());

    ASSERT_TRUE(id_pub && id_pub->size() == 32);
    ASSERT_TRUE(spk_pub && spk_pub->size() == 32);
    ASSERT_TRUE(spk_sig && spk_sig->size() == 64);
    ASSERT_TRUE(opk_pub && opk_pub->size() == 32);
    ASSERT_TRUE(opk_sig && opk_sig->size() == 64);

    // Verify bằng hàm của TV3
    EXPECT_TRUE(verify_ed25519(*id_pub, *spk_pub,
                               std::span<const std::uint8_t, 64>(*spk_sig)));
    EXPECT_TRUE(verify_ed25519(*id_pub, *opk_pub,
                               std::span<const std::uint8_t, 64>(*opk_sig)));
}

// ============================================================================
// Test 2: Full E2EE flow qua HTTP (Alice → Server → Bob)
// ============================================================================
TEST_F(E2eeServerFixture, FullE2eeShareFlowViaHttp) {
    // 1. Bob đăng ký kèm bộ khóa E2EE (Identity/SPK), Alice đăng ký/đăng nhập
    auto bob_ident = generate_identity_key();
    auto bob_spk = generate_signed_prekey(bob_ident);
    const std::string bob_token = register_and_login_with_keys(
        "bob", bob_ident.pub, bob_spk.pub, bob_spk.sig);
    ASSERT_FALSE(bob_token.empty());
    const std::string alice_token = register_and_login("alice");
    ASSERT_FALSE(alice_token.empty());

    // 2. Bob upload OPK
    auto ident = bob_ident;
    auto opks = generate_opk_batch(ident, 20);
    {
        auto cli = make_client();
        nlohmann::json opk_arr = nlohmann::json::array();
        for (const auto& [id, opk] : opks) {
            std::ostringstream oss;
            oss << std::hex << std::setw(8) << std::setfill('0') << id;
            opk_arr.push_back({
                {"opk_id", oss.str()},
                {"pub", to_hex(opk.pub)},
                {"sig", to_hex(opk.sig)}
            });
        }
        auto r = cli->Post("/api/keys/opk",
                           httplib::Headers{{"Authorization", "Bearer " + bob_token}},
                           nlohmann::json{{"opks", opk_arr}}.dump(),
                           "application/json");
        ASSERT_TRUE(r && r->status == 201) << (r ? r->body : "no response");
    }

    // 3. Alice lấy bundle của Bob
    auto cli_alice = make_client();
    auto rb = cli_alice->Get("/api/keys/bob/bundle");
    ASSERT_TRUE(rb && rb->status == 200) << (rb ? rb->body : "no response");
    auto bundle = nlohmann::json::parse(rb->body);

    auto id_pub = from_hex(bundle["identity_pub"].get<std::string>());
    auto spk_pub = from_hex(bundle["spk_pub"].get<std::string>());
    auto spk_sig = from_hex(bundle["spk_sig"].get<std::string>());
    auto opk_pub = from_hex(bundle["opk_pub"].get<std::string>());
    auto opk_sig = from_hex(bundle["opk_sig"].get<std::string>());
    ASSERT_TRUE(id_pub && spk_pub && spk_sig && opk_pub && opk_sig);

    // Verify sig
    ASSERT_TRUE(verify_ed25519(*id_pub, *spk_pub,
                               std::span<const std::uint8_t, 64>(*spk_sig)));
    ASSERT_TRUE(verify_ed25519(*id_pub, *opk_pub,
                               std::span<const std::uint8_t, 64>(*opk_sig)));

    // 4. Alice tạo note (đơn giản: POST /api/notes với blob nhỏ)
    enc::NoteId note_id{};
    auto rid = random_bytes(16);
    std::copy(rid.begin(), rid.end(), note_id.begin());
    const std::string note_id_hex = BlobStorage::note_id_to_hex(note_id);

    // Tạo .enc hợp lệ (dùng encrypt_stream)
    SecureBytes dek = random_secure(kDekLen);
    std::string plain = "SECRET CONTENT for E2EE integration test\n" + std::string(500, 'x');
    std::istringstream in(plain);
    std::ostringstream enc_out;
    encrypt_stream(in, enc_out, dek.span(), note_id, "note.txt");

    {
        auto cli = make_client();
        httplib::Headers headers = {
            {"Authorization", "Bearer " + alice_token},
            {"X-Note-Id", note_id_hex},
            {"X-Wrapped-Dek", to_hex(wrap_key(random_secure(32).span(), note_id, dek.span()))}
        };
        auto r = cli->Post("/api/notes", headers, enc_out.str(), "application/octet-stream");
        ASSERT_TRUE(r && r->status == 201) << (r ? r->body : "no response");
    }

    // 5. Alice tạo share E2EE cho Bob
    //    (server chỉ lưu envelope — Alice tự sinh envelope trên client)
    //    Ở test này, ta dùng hàm create_e2ee_share (client-side) để tạo envelope.
    {
        // Dựng PreKeyBundle từ dữ liệu server trả về
        PreKeyBundle bob_bundle;
        std::copy(id_pub->begin(), id_pub->end(), bob_bundle.identity_pub.begin());
        std::copy(spk_pub->begin(), spk_pub->end(), bob_bundle.spk.pub.begin());
        std::copy(spk_sig->begin(), spk_sig->end(), bob_bundle.spk.sig.begin());
        std::copy(opk_pub->begin(), opk_pub->end(), bob_bundle.opk.pub.begin());
        std::copy(opk_sig->begin(), opk_sig->end(), bob_bundle.opk.sig.begin());
        bob_bundle.opk_id = std::stoul(bundle["opk_id"].get<std::string>(), nullptr, 16);

        // Tạo keystore cho Alice (tạm) để có identity key
        auto alice_kek = random_secure(32);
        auto alice_dir = tmp_dir_ / "alice_ks";
        auto alice_store = E2eeKeyStore::create(alice_dir, alice_kek.span());

        auto share = create_e2ee_share(alice_store, bob_bundle, dek.span(), note_id,
                                       "alice", "bob", "share-int-001", 9999999999ULL);

        // Serialize envelope
        std::ostringstream opk_id_hex;
        opk_id_hex << std::hex << std::setw(8) << std::setfill('0') << share.envelope.opk_id;

        nlohmann::json envelope_json = {
            {"eph_pub", to_hex(share.envelope.eph_pub)},
            {"opk_id", opk_id_hex.str()},
            {"nonce", to_hex(share.envelope.nonce)},
            {"ct", to_hex(share.envelope.ct)},
            {"tag", to_hex(share.envelope.tag)}
        };

        auto cli = make_client();
        httplib::Headers headers = {{"Authorization", "Bearer " + alice_token}};
        nlohmann::json share_body = {
            {"note_id", note_id_hex},
            {"target_username", "bob"},
            {"expires_at", 9999999999LL},
            {"envelope", envelope_json}
        };
        auto r = cli->Post("/api/shares/e2ee", headers, share_body.dump(), "application/json");
        ASSERT_TRUE(r && r->status == 201) << (r ? r->body : "no response");
        auto sj = nlohmann::json::parse(r->body);
        const std::string share_id = sj["share_id"].get<std::string>();
        ASSERT_FALSE(share_id.empty());
    }

    // 6. Bob lấy danh sách share nhận được
    {
        auto cli = make_client();
        httplib::Headers headers = {{"Authorization", "Bearer " + bob_token}};
        auto r = cli->Get("/api/shares/received", headers);
        ASSERT_TRUE(r && r->status == 200) << (r ? r->body : "no response");
        auto j = nlohmann::json::parse(r->body);
        ASSERT_TRUE(j["shares"].is_array());
        bool found = false;
        for (const auto& s : j["shares"]) {
            if (s["note_id"].get<std::string>() == note_id_hex) {
                found = true;
                break;
            }
        }
        EXPECT_TRUE(found) << "Bob should see the received share";
    }
}

// ============================================================================
// Test 3: Chống replay — OPK chỉ dùng được 1 lần
// ============================================================================
TEST_F(E2eeServerFixture, OpkConsumedAfterBundleFetch) {
    auto ident = generate_identity_key();
    auto spk = generate_signed_prekey(ident);
    const std::string bob_token = register_and_login_with_keys(
        "bob", ident.pub, spk.pub, spk.sig);
    ASSERT_FALSE(bob_token.empty());

    auto opks = generate_opk_batch(ident, 20);
    {
        auto cli = make_client();
        nlohmann::json opk_arr = nlohmann::json::array();
        for (const auto& [id, opk] : opks) {
            std::ostringstream oss;
            oss << std::hex << std::setw(8) << std::setfill('0') << id;
            opk_arr.push_back({
                {"opk_id", oss.str()},
                {"pub", to_hex(opk.pub)},
                {"sig", to_hex(opk.sig)}
            });
        }
        auto r = cli->Post("/api/keys/opk",
                           httplib::Headers{{"Authorization", "Bearer " + bob_token}},
                           nlohmann::json{{"opks", opk_arr}}.dump(),
                           "application/json");
        ASSERT_TRUE(r && r->status == 201);
    }

    // Alice lấy bundle
    auto cli_alice = make_client();
    auto rb1 = cli_alice->Get("/api/keys/bob/bundle");
    ASSERT_TRUE(rb1 && rb1->status == 200);
    auto bundle1 = nlohmann::json::parse(rb1->body);
    const std::string opk_id1 = bundle1["opk_id"].get<std::string>();

    // Lần 2: server có thể trả OPK khác (hoặc 409 nếu hết)
    auto rb2 = cli_alice->Get("/api/keys/bob/bundle");
    ASSERT_TRUE(rb2);
    if (rb2->status == 200) {
        auto bundle2 = nlohmann::json::parse(rb2->body);
        const std::string opk_id2 = bundle2["opk_id"].get<std::string>();
        EXPECT_NE(opk_id1, opk_id2) << "OPK should not be reused";
    } else {
        EXPECT_EQ(rb2->status, 409);
    }
}

// ============================================================================
// Test 4: User chưa có khóa E2EE → 404
// ============================================================================
TEST_F(E2eeServerFixture, BundleForUserWithoutKeysReturns404) {
    const std::string carol_token = register_and_login("carol");
    ASSERT_FALSE(carol_token.empty());

    auto cli = make_client();
    auto r = cli->Get("/api/keys/carol/bundle");
    ASSERT_TRUE(r);
    EXPECT_EQ(r->status, 404);
}
