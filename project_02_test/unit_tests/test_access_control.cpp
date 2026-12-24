// ============================================================================
// test_access_control.cpp — Unit, Integration, Concurrency Race & Reaper Tests (TV4)
// ============================================================================
// Kiem thu day du 4 nhom yeu cau cua Thanh vien 4 theo Ke hoach Lab 02:
//   1. Stateless HMAC-SHA256 Pre-Filter O(1) & Fragment URL #key (Trick 4.1)
//   2. Expiration (ttl=2s -> 410 Gone), Tampered exp (403), Revocation & My Shares
//   3. Concurrency Race Test: 50 luong dong thoi vao max_views=1 -> dung 1 OK, 49 Gone (Trick 4.2)
//   4. Background Min-Heap Reaper & Crypto-Shredding + don tep .enc mo coi (Trick 4.3)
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

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "common/argon2id.hpp"
#include "common/crypto_core.hpp"
#include "common/hex.hpp"
#include "common/url_share.hpp"
#include "server/server.hpp"

using namespace sn;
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

std::string sha256_hex(std::string_view data) {
    std::array<std::uint8_t, 32> digest{};
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), digest.data(), &len, EVP_sha256(), nullptr);
    return to_hex(digest);
}

class AccessControlFixture : public ::testing::Test {
protected:
    void SetUp() override {
        tmp_dir_ = fs::temp_directory_path() / ("sn_tv4_test_" + to_hex(random_bytes(6)));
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
        cfg.server_argon2_params = {1024, 1, 1};
        cfg.db_pool_size = 8;
        cfg.login_rate_capacity = 50.0;
        cfg.login_rate_refill_per_sec = 20.0;
        cfg.enable_reaper = true;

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
        cli->set_connection_timeout(15, 0);
        cli->set_read_timeout(15, 0);
        return cli;
    }

    struct UserSession {
        std::int64_t user_id = 0;
        std::string access_token;
        SecureBytes vault_kek;
    };

    UserSession register_and_login(const std::string& username) {
        auto cli = make_client();
        const auto salt = random_bytes(kSaltLen);
        auto keys = derive_split_keys("Str0ng!Pass#2026", salt, {1024, 1, 1});

        nlohmann::json reg = {
            {"username", username},
            {"client_salt", to_hex(salt)},
            {"auth_key", to_hex(keys.auth_key.span())}
        };
        auto r1 = cli->Post("/api/auth/register", reg.dump(), "application/json");
        EXPECT_TRUE(r1 && r1->status == 201);

        auto r2 = cli->Post("/api/auth/login",
                            nlohmann::json{
                                {"username", username},
                                {"auth_key", to_hex(keys.auth_key.span())}
                            }.dump(),
                            "application/json");
        EXPECT_TRUE(r2 && r2->status == 200);
        auto lj = nlohmann::json::parse(r2->body);
        return {
            lj["user_id"].get<std::int64_t>(),
            lj["access_token"].get<std::string>(),
            std::move(keys.vault_kek)
        };
    }

    struct UploadedNote {
        enc::NoteId note_id{};
        std::string note_id_hex;
        SecureBytes dek;
        std::string plaintext;
    };

    UploadedNote upload_note(const UserSession& user,
                             const std::string& content,
                             std::string_view filename = "secret.txt",
                             std::int64_t note_expires_at = 0) {
        UploadedNote out;
        out.plaintext = content;
        out.dek = random_secure(kAesKeyLen);
        auto rid = random_bytes(enc::kNoteIdLen);
        std::copy(rid.begin(), rid.end(), out.note_id.begin());
        out.note_id_hex = BlobStorage::note_id_to_hex(out.note_id);

        std::istringstream in(content);
        std::ostringstream enc_out;
        encrypt_stream(in, enc_out, out.dek.span(), out.note_id, filename);

        const auto wrapped_owner = wrap_key(user.vault_kek.span(), out.note_id, out.dek.span());
        httplib::Headers hdrs = {
            {"Authorization", "Bearer " + user.access_token},
            {"X-Note-Id", out.note_id_hex},
            {"X-Wrapped-Dek", to_hex(wrapped_owner)}
        };
        if (note_expires_at > 0) {
            hdrs.emplace("X-Note-Expires-At", std::to_string(note_expires_at));
        }
        auto cli = make_client();
        auto r = cli->Post("/api/notes", hdrs, enc_out.str(), "application/octet-stream");
        EXPECT_TRUE(r && r->status == 201) << (r ? r->body : httplib::to_string(r.error()));
        return out;
    }

    struct CreatedUrlShare {
        std::string share_id;
        std::string token;
        std::string full_url;
        std::int64_t expires_at = 0;
        SecureBytes url_key;
    };

    CreatedUrlShare create_url_share(const UserSession& owner,
                                     const UploadedNote& note,
                                     std::int64_t ttl_sec,
                                     std::int64_t max_views = 0,
                                     bool require_auth = false) {
        CreatedUrlShare out;
        out.share_id = to_hex(random_bytes(16));
        out.expires_at = JwtManager::now_unix() + ttl_sec;
        out.url_key = random_secure(kUrlKeyLen);

        const auto wrapped = wrap_dek_for_url(
            out.url_key.span(), note.dek.span(), out.share_id, out.expires_at);

        nlohmann::json body = {
            {"share_id", out.share_id},
            {"note_id", note.note_id_hex},
            {"wrapped_dek", to_hex(wrapped)},
            {"expires_at", out.expires_at},
            {"max_views", max_views},
            {"require_auth", require_auth}
        };

        auto cli = make_client();
        auto r = cli->Post("/api/shares/url",
                           {{"Authorization", "Bearer " + owner.access_token}},
                           body.dump(),
                           "application/json");
        EXPECT_TRUE(r && r->status == 201) << (r ? r->body : httplib::to_string(r.error()));
        auto j = nlohmann::json::parse(r->body);
        out.token = j["token"].get<std::string>();
        out.full_url = build_temp_share_url("localhost", port_, out.token, out.url_key.span());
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

// ============================================================================
// [1] Unit Tests: Duration parser, Stateless HMAC, AAD Wrap, Fragment URL
// ============================================================================

TEST(UrlShareUnit, DurationParserAcceptsValidAndRejectsInvalid) {
    EXPECT_EQ(parse_duration_seconds("2s"), 2);
    EXPECT_EQ(parse_duration_seconds("10m"), 600);
    EXPECT_EQ(parse_duration_seconds("1h"), 3600);
    EXPECT_EQ(parse_duration_seconds("24h"), 86400);
    EXPECT_EQ(parse_duration_seconds("7d"), 7 * 86400);
    EXPECT_EQ(parse_duration_seconds("1h30m"), 5400);
    EXPECT_EQ(parse_duration_seconds("3600"), 3600);

    EXPECT_FALSE(parse_duration_seconds("").has_value());
    EXPECT_FALSE(parse_duration_seconds("0").has_value());
    EXPECT_FALSE(parse_duration_seconds("0s").has_value());
    EXPECT_FALSE(parse_duration_seconds("-10s").has_value());
    EXPECT_FALSE(parse_duration_seconds("10x").has_value());
    EXPECT_FALSE(parse_duration_seconds("abc").has_value());
}

TEST(UrlShareUnit, StatelessHmacSignVerifyAndTamperRejection) {
    const auto pepper = random_secure(kUrlHmacKeyLen);
    const auto hmac_key = derive_url_hmac_key(pepper.span());
    const auto wrong_key = random_secure(kUrlHmacKeyLen);
    const std::int64_t now = 1750000000;
    const std::int64_t exp = now + 600;

    const std::string token = sign_url_token(hmac_key.span(), "share_abcdef0123", exp, kUrlFlagRequireAuth);

    // 1. Hop le truoc han
    const auto ok = verify_url_token(hmac_key.span(), token, now + 10);
    EXPECT_EQ(ok.status, UrlTokenStatus::Valid);
    EXPECT_EQ(ok.token.share_id, "share_abcdef0123");
    EXPECT_EQ(ok.token.expires_at, exp);
    EXPECT_TRUE(ok.token.require_auth());

    // 2. Het han (chu ky hop le nhung now >= exp) -> Expired (410 Gone)
    const auto expired = verify_url_token(hmac_key.span(), token, exp);
    EXPECT_EQ(expired.status, UrlTokenStatus::Expired);

    // 3. Sai khoa ky -> InvalidMac (403)
    EXPECT_EQ(verify_url_token(wrong_key.span(), token, now + 10).status, UrlTokenStatus::InvalidMac);

    // 4. Gia mao timestamp exp (ke ca gia han len tuong lai) -> bi chan boi HMAC (InvalidMac)
    const auto d1 = token.find('.');
    const auto d2 = token.find('.', d1 + 1);
    const auto d3 = token.find('.', d2 + 1);
    const std::string tampered_exp =
        token.substr(0, d1 + 1) + std::to_string(exp + 86400) + token.substr(d2);
    EXPECT_EQ(verify_url_token(hmac_key.span(), tampered_exp, now + 10).status,
              UrlTokenStatus::InvalidMac);

    // 5. Gia mao flags (bo require_auth 1 -> 0) -> InvalidMac
    const std::string tampered_flags = token.substr(0, d2 + 1) + "0" + token.substr(d3);
    EXPECT_EQ(verify_url_token(hmac_key.span(), tampered_flags, now + 10).status,
              UrlTokenStatus::InvalidMac);

    // 6. Sua 1 ky tu trong share_id -> InvalidMac
    std::string tampered_id = token;
    tampered_id[0] = (tampered_id[0] == 's') ? 'x' : 's';
    EXPECT_EQ(verify_url_token(hmac_key.span(), tampered_id, now + 10).status,
              UrlTokenStatus::InvalidMac);

    // 7. Dinh dang rac -> Malformed
    EXPECT_EQ(verify_url_token(hmac_key.span(), "not-a-valid-token", now).status,
              UrlTokenStatus::Malformed);
}

TEST(UrlShareUnit, UrlKeyWrapAadBindingAndFragmentUrlParsing) {
    const auto url_key = random_secure(kUrlKeyLen);
    const auto wrong_key = random_secure(kUrlKeyLen);
    const auto dek = random_secure(kAesKeyLen);
    const std::string sid = "deadbeef00112233";
    const std::int64_t exp = 1790000000;

    const auto w1 = wrap_dek_for_url(url_key.span(), dek.span(), sid, exp);
    const auto w2 = wrap_dek_for_url(url_key.span(), dek.span(), sid, exp);
    EXPECT_EQ(w1.size(), 12u + 32u + 16u);
    EXPECT_NE(w1, w2);  // Nonce moi moi lan wrap

    const auto unwrapped = unwrap_dek_from_url(url_key.span(), w1, sid, exp);
    EXPECT_TRUE(constant_time_eq(unwrapped.span(), dek.span()));

    // Sai key / sai share_id / sai expires_at -> AuthError
    EXPECT_THROW(unwrap_dek_from_url(wrong_key.span(), w1, sid, exp), AuthError);
    EXPECT_THROW(unwrap_dek_from_url(url_key.span(), w1, "other_share_id", exp), AuthError);
    EXPECT_THROW(unwrap_dek_from_url(url_key.span(), w1, sid, exp + 1), AuthError);

    // Fragment URL build & parse: tach #url_key cuc bo
    const auto hmac_key = random_secure(kUrlHmacKeyLen);
    const std::string tok = sign_url_token(hmac_key.span(), sid, exp, kUrlFlagNone);
    const std::string full = build_temp_share_url("127.0.0.1", 8443, tok, url_key.span());

    const auto parsed = parse_temp_share_url(full);
    EXPECT_EQ(parsed.scheme, "https");
    EXPECT_EQ(parsed.host, "127.0.0.1");
    EXPECT_EQ(parsed.port, 8443);
    EXPECT_EQ(parsed.token, tok);
    EXPECT_EQ(parsed.token.find('#'), std::string::npos);  // Khong bao gio lot # vao HTTP path
    EXPECT_EQ(parsed.parsed_token.share_id, sid);
    EXPECT_EQ(parsed.parsed_token.expires_at, exp);
    EXPECT_TRUE(constant_time_eq(parsed.url_key.span(), url_key.span()));

    // URL thieu fragment #key -> loi
    EXPECT_THROW(parse_temp_share_url("https://127.0.0.1:8443/s/" + tok), std::invalid_argument);
}

// ============================================================================
// [2] Integration Tests: Public & Auth-Required URL, Zero-Knowledge, Max-Views
// ============================================================================

TEST_F(AccessControlFixture, PublicFragmentUrlEndToEndAndBurnAfterMaxViews) {
    auto alice = register_and_login("alice_url");
    const std::string secret = "Zero-Knowledge Fragment URL secret content!\n" + std::string(4096, 'Z');
    auto note = upload_note(alice, secret, "report.txt");
    auto share = create_url_share(alice, note, 60, /*max_views=*/2, /*require_auth=*/false);

    // Kiem tra Zero-Knowledge: server DB KHONG chua url_key
    auto db_row = server_->db().find_share(share.share_id);
    ASSERT_TRUE(db_row.has_value());
    EXPECT_NE(db_row->wrapped_dek, std::vector<std::uint8_t>(note.dek.data(), note.dek.data() + 32));

    // Client an danh (KHONG co JWT) tach #url_key cuc bo va truy cap GET /s/<token>
    const auto parsed = parse_temp_share_url(share.full_url);
    auto anon = make_client();

    for (int view = 1; view <= 2; ++view) {
        auto r = anon->Get("/s/" + parsed.token);
        ASSERT_TRUE(r) << httplib::to_string(r.error());
        ASSERT_EQ(r->status, 200) << r->body;
        EXPECT_EQ(r->get_header_value("X-Share-Id"), share.share_id);
        EXPECT_EQ(r->get_header_value("X-View-Count"), std::to_string(view));
        EXPECT_EQ(r->get_header_value("X-Max-Views"), "2");

        auto wrapped_hex = r->get_header_value("X-Wrapped-Dek");
        auto wrapped = from_hex(wrapped_hex);
        ASSERT_TRUE(wrapped.has_value());
        SecureBytes dek = unwrap_dek_from_url(
            parsed.url_key.span(), *wrapped, parsed.parsed_token.share_id, parsed.parsed_token.expires_at);

        std::istringstream in(r->body);
        std::ostringstream out;
        auto res = decrypt_stream(in, out, dek.span(), note.note_id);
        EXPECT_EQ(res.metadata, "report.txt");
        EXPECT_EQ(sha256_hex(out.str()), sha256_hex(secret));
    }

    // Sau luot xem thu 2 (max_views=2): wrapped_dek da bi crypto-shred trong DB & luot thu 3 -> 410 Gone
    auto after_burn = server_->db().find_share(share.share_id);
    ASSERT_TRUE(after_burn.has_value());
    EXPECT_TRUE(after_burn->wrapped_dek.empty());

    auto r3 = anon->Get("/s/" + parsed.token);
    ASSERT_TRUE(r3);
    EXPECT_EQ(r3->status, 410);
}

TEST_F(AccessControlFixture, RequireAuthLinkRejectsAnonWithoutConsumingView) {
    auto alice = register_and_login("alice_auth_link");
    auto bob = register_and_login("bob_auth_link");
    auto note = upload_note(alice, "Confidential document for authenticated users");
    auto share = create_url_share(alice, note, 60, /*max_views=*/1, /*require_auth=*/true);
    const auto parsed = parse_temp_share_url(share.full_url);

    const auto db_hits_before = server_->url_db_hit_count();

    // 1. An danh khong co JWT -> 401 Unauthorized, 0 DB hit, view_count van bang 0
    auto cli = make_client();
    auto r_anon = cli->Get("/s/" + parsed.token);
    ASSERT_TRUE(r_anon);
    EXPECT_EQ(r_anon->status, 401);
    EXPECT_EQ(server_->url_db_hit_count(), db_hits_before);

    auto row_check = server_->db().find_share(share.share_id);
    ASSERT_TRUE(row_check.has_value());
    EXPECT_EQ(row_check->view_count, 0);

    // 2. Bob co JWT hop le -> 200 OK va giai ma dung
    auto r_bob = cli->Get("/s/" + parsed.token, {{"Authorization", "Bearer " + bob.access_token}});
    ASSERT_TRUE(r_bob);
    EXPECT_EQ(r_bob->status, 200);

    // 3. Truy cap tiep theo -> 410 Gone (da het max_views=1)
    auto r_again = cli->Get("/s/" + parsed.token, {{"Authorization", "Bearer " + bob.access_token}});
    ASSERT_TRUE(r_again);
    EXPECT_EQ(r_again->status, 410);
}

// ============================================================================
// [3] Expiration (ttl=2s -> 410), Tampered exp (403), Revocation & My Shares
// ============================================================================

TEST_F(AccessControlFixture, ExpirationTamperHmacFilterAndRevocation) {
    auto alice = register_and_login("alice_exp");
    auto bob = register_and_login("bob_exp");
    auto note = upload_note(alice, "Time-sensitive note payload");

    // 1. Link ttl=2s -> cho 3s -> 410 Gone tai Stateless HMAC Pre-Filter (0 DB query!)
    auto short_share = create_url_share(alice, note, /*ttl_sec=*/2, /*max_views=*/5, false);
    const auto short_parsed = parse_temp_share_url(short_share.full_url);

    // Sua exp trong token (keo dai +9999s) -> bi chan ngay o HMAC Filter (403), 0 DB hit
    const auto d1 = short_parsed.token.find('.');
    const auto d2 = short_parsed.token.find('.', d1 + 1);
    const std::string tampered_token =
        short_parsed.token.substr(0, d1 + 1) +
        std::to_string(short_share.expires_at + 9999) +
        short_parsed.token.substr(d2);

    auto cli = make_client();
    const auto hits_before_tamper = server_->url_db_hit_count();
    auto r_tamper = cli->Get("/s/" + tampered_token);
    ASSERT_TRUE(r_tamper);
    EXPECT_EQ(r_tamper->status, 403);
    EXPECT_EQ(server_->url_db_hit_count(), hits_before_tamper);  // 0 DB query!

    // Cho 3 giay de link ttl=2s het han
    std::this_thread::sleep_for(std::chrono::seconds(3));
    const auto hits_before_exp = server_->url_db_hit_count();
    auto r_exp = cli->Get("/s/" + short_parsed.token);
    ASSERT_TRUE(r_exp);
    EXPECT_EQ(r_exp->status, 410);
    EXPECT_EQ(server_->url_db_hit_count(), hits_before_exp);  // 0 DB query!

    // 2. Link hop le -> GET /api/shares/mine -> revoke -> chan ngay (410 Gone)
    auto live_share = create_url_share(alice, note, /*ttl_sec=*/120, /*max_views=*/10, false);
    auto r_mine = cli->Get("/api/shares/mine", {{"Authorization", "Bearer " + alice.access_token}});
    ASSERT_TRUE(r_mine && r_mine->status == 200);
    auto mj = nlohmann::json::parse(r_mine->body);
    ASSERT_GE(mj["shares"].size(), 2u);

    // Bob khong duoc revoke share cua Alice -> 403
    auto r_bob_rev = cli->Delete("/api/shares/" + live_share.share_id,
                                 {{"Authorization", "Bearer " + bob.access_token}});
    ASSERT_TRUE(r_bob_rev);
    EXPECT_EQ(r_bob_rev->status, 403);

    // Alice revoke -> 200 OK
    auto r_rev = cli->Delete("/api/shares/" + live_share.share_id,
                             {{"Authorization", "Bearer " + alice.access_token}});
    ASSERT_TRUE(r_rev);
    EXPECT_EQ(r_rev->status, 200);

    // Truy cap ngay sau revoke -> 410 Gone & DB wrapped_dek da bi xoa (crypto-shredded)
    const auto live_parsed = parse_temp_share_url(live_share.full_url);
    auto r_after_rev = cli->Get("/s/" + live_parsed.token);
    ASSERT_TRUE(r_after_rev);
    EXPECT_EQ(r_after_rev->status, 410);

    auto revoked_row = server_->db().find_share(live_share.share_id);
    ASSERT_TRUE(revoked_row.has_value());
    EXPECT_TRUE(revoked_row->revoked);
    EXPECT_TRUE(revoked_row->wrapped_dek.empty());
}

// ============================================================================
// [4] Concurrency Race Test (Trick 4.2): 50 luong dong thoi vao max_views=1
// ============================================================================

TEST_F(AccessControlFixture, ConcurrencyRaceTest50ThreadsMaxViews1) {
    auto alice = register_and_login("alice_race1");
    const std::string payload = "BURN-AFTER-READING ONE-TIME SECRET!";
    auto note = upload_note(alice, payload);
    auto share = create_url_share(alice, note, /*ttl_sec=*/60, /*max_views=*/1, false);
    const auto parsed = parse_temp_share_url(share.full_url);

    constexpr int kThreads = 50;
    std::mutex start_mtx;
    std::condition_variable start_cv;
    bool go = false;
    std::atomic<int> ready{0};

    std::atomic<int> ok_200{0};
    std::atomic<int> gone_410{0};
    std::atomic<int> other{0};
    std::atomic<int> decrypted_ok{0};

    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int i = 0; i < kThreads; ++i) {
        threads.emplace_back([&] {
            auto cli = make_client();
            ready.fetch_add(1, std::memory_order_relaxed);
            {
                std::unique_lock lk(start_mtx);
                start_cv.wait(lk, [&] { return go; });
            }
            auto r = cli->Get("/s/" + parsed.token);
            if (!r) {
                other.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            if (r->status == 200) {
                ok_200.fetch_add(1, std::memory_order_relaxed);
                auto wrapped = from_hex(r->get_header_value("X-Wrapped-Dek"));
                if (wrapped) {
                    auto dek = unwrap_dek_from_url(
                        parsed.url_key.span(), *wrapped,
                        parsed.parsed_token.share_id, parsed.parsed_token.expires_at);
                    std::istringstream in(r->body);
                    std::ostringstream out;
                    decrypt_stream(in, out, dek.span(), note.note_id);
                    if (out.str() == payload) {
                        decrypted_ok.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            } else if (r->status == 410) {
                gone_410.fetch_add(1, std::memory_order_relaxed);
            } else {
                other.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }

    while (ready.load(std::memory_order_relaxed) < kThreads) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    {
        std::lock_guard lk(start_mtx);
        go = true;
    }
    start_cv.notify_all();
    for (auto& t : threads) t.join();

    // Yeu cau Ke hoach TV4: dung 1 luong 200 OK, 49 luong con lai 410 Gone
    EXPECT_EQ(ok_200.load(), 1);
    EXPECT_EQ(decrypted_ok.load(), 1);
    EXPECT_EQ(gone_410.load(), kThreads - 1);
    EXPECT_EQ(other.load(), 0);

    auto row = server_->db().find_share(share.share_id);
    ASSERT_TRUE(row.has_value());
    EXPECT_EQ(row->view_count, 1);
    EXPECT_TRUE(row->wrapped_dek.empty());
}

TEST_F(AccessControlFixture, ConcurrencyRaceTest50ThreadsMaxViews5) {
    auto alice = register_and_login("alice_race5");
    auto note = upload_note(alice, "FIVE-VIEW CONCURRENT SECRET");
    auto share = create_url_share(alice, note, /*ttl_sec=*/60, /*max_views=*/5, false);
    const auto parsed = parse_temp_share_url(share.full_url);

    constexpr int kThreads = 50;
    std::mutex start_mtx;
    std::condition_variable start_cv;
    bool go = false;
    std::atomic<int> ready{0};

    std::atomic<int> ok_200{0};
    std::atomic<int> gone_410{0};
    std::atomic<int> other{0};

    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int i = 0; i < kThreads; ++i) {
        threads.emplace_back([&] {
            auto cli = make_client();
            ready.fetch_add(1, std::memory_order_relaxed);
            {
                std::unique_lock lk(start_mtx);
                start_cv.wait(lk, [&] { return go; });
            }
            auto r = cli->Get("/s/" + parsed.token);
            if (!r) other.fetch_add(1);
            else if (r->status == 200) ok_200.fetch_add(1);
            else if (r->status == 410) gone_410.fetch_add(1);
            else other.fetch_add(1);
        });
    }

    while (ready.load(std::memory_order_relaxed) < kThreads) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    {
        std::lock_guard lk(start_mtx);
        go = true;
    }
    start_cv.notify_all();
    for (auto& t : threads) t.join();

    EXPECT_EQ(ok_200.load(), 5);
    EXPECT_EQ(gone_410.load(), kThreads - 5);
    EXPECT_EQ(other.load(), 0);
}

// ============================================================================
// [5] Background Min-Heap Reaper & Crypto-Shredding (Trick 4.3)
// ============================================================================

TEST_F(AccessControlFixture, MinHeapReaperAutoShredsExpiredShareAndOrphanBlob) {
    auto alice = register_and_login("alice_reaper");

    // 1. Kiem tra idle: tao share het han sau 1 gio -> reaper KHONG polling trong 500ms
    auto long_note = upload_note(alice, "Long lived note");
    auto long_share = create_url_share(alice, long_note, /*ttl_sec=*/3600, 0, false);
    const auto wakeups_before = server_->reaper().stats().wakeups;
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    EXPECT_EQ(server_->reaper().stats().wakeups, wakeups_before);

    // 2. Tao share het han sau 1 giay -> Reaper tu dong thuc day va crypto-shred wrapped_dek
    auto short_share = create_url_share(alice, long_note, /*ttl_sec=*/1, 0, false);

    // 3. Upload 1 note co TTL=1s -> Reaper tu dong crypto-shred note + xoa file .enc mo coi
    const std::int64_t note_exp = JwtManager::now_unix() + 1;
    auto exp_note = upload_note(alice, "Ephemeral self-destructing note", "temp.txt", note_exp);
    ASSERT_TRUE(server_->blobs().exists(exp_note.note_id));

    // Doi toi da 4 giay de Min-Heap Reaper xu ly (thuong < 1.5s)
    bool share_shredded = false;
    bool blob_cleaned = false;
    for (int i = 0; i < 40; ++i) {
        auto srow = server_->db().find_share(short_share.share_id);
        share_shredded = srow && srow->revoked && srow->wrapped_dek.empty();
        blob_cleaned = !server_->blobs().exists(exp_note.note_id);
        if (share_shredded && blob_cleaned) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    EXPECT_TRUE(share_shredded) << "Min-Heap Reaper must auto crypto-shred expired share";
    EXPECT_TRUE(blob_cleaned) << "Min-Heap Reaper must remove orphaned .enc blob of expired note";
    EXPECT_FALSE(server_->db().find_note(exp_note.note_id_hex).has_value());
    // Note con han khong bi anh huong
    EXPECT_TRUE(server_->blobs().exists(long_note.note_id));

    const auto st = server_->reaper().stats();
    EXPECT_GE(st.shares_shredded, 1u);
    EXPECT_GE(st.notes_shredded, 1u);
    EXPECT_GE(st.blobs_deleted, 1u);
}
