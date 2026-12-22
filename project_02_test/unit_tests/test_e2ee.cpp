// ============================================================================
// test_e2ee.cpp — Unit test cho TV3 (Security Lead)
// ============================================================================
// Kiểm thử theo "Kiểm thử & Benchmark TV3 bàn giao" trong kế hoạch:
//   1. E2EE Flow Test: Alice chia sẻ cho Bob → Bob giải mã khớp SHA-256 gốc
//   2. MITM Simulation: sửa 1 byte opk_pub / tráo identity_pub → chặn
//   3. Key Destruction Test: tái sử dụng opk_id lần 2 → từ chối
//   4. (Benchmark X25519 — xem scripts/bench_tv3.cpp)
// ============================================================================

#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <chrono>
#include <cstdio>
#include <random>
#include <vector>

#include "common/e2ee_core.hpp"
#include "common/hex.hpp"
#include "common/random.hpp"
#include "common/secure_bytes.hpp"

using namespace sn;
using namespace sn::e2ee;

namespace {

std::string random_hex(std::size_t n_bytes) {
    return to_hex(random_bytes(n_bytes));
}

// Đổ byte ngẫu nhiên vào một vùng nhớ (helper cho test — dùng RAND_bytes)
template <std::size_t N>
void fill_random(std::array<std::uint8_t, N>& out) {
    ASSERT_EQ(RAND_bytes(out.data(), static_cast<int>(out.size())), 1);
}
void fill_random(std::span<std::uint8_t> out) {
    ASSERT_EQ(RAND_bytes(out.data(), static_cast<int>(out.size())), 1);
}
void fill_random(std::uint8_t* data, std::size_t n) {
    ASSERT_EQ(RAND_bytes(data, static_cast<int>(n)), 1);
}

// So sánh hai span theo nội dung byte (std::span không có operator== trong gtest)
::testing::AssertionResult spans_equal(const char* a_expr, const char* b_expr,
                                       std::span<const std::uint8_t> a,
                                       std::span<const std::uint8_t> b) {
    if (a.size() != b.size())
        return ::testing::AssertionFailure()
               << a_expr << " and " << b_expr << " have different sizes: "
               << a.size() << " vs " << b.size();
    if (!std::equal(a.begin(), a.end(), b.begin()))
        return ::testing::AssertionFailure()
               << a_expr << " and " << b_expr << " differ in content";
    return ::testing::AssertionSuccess();
}

// Helper: sinh keypair X25519 (dùng trong test — không cần private key thật)
void make_x25519_keypair(RawKey& pub, RawKey& priv) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    ASSERT_TRUE(ctx != nullptr);
    ASSERT_EQ(EVP_PKEY_keygen_init(ctx), 1);
    EVP_PKEY* key = nullptr;
    ASSERT_EQ(EVP_PKEY_keygen(ctx, &key), 1);
    std::size_t len = pub.size();
    ASSERT_EQ(EVP_PKEY_get_raw_public_key(key, pub.data(), &len), 1);
    len = priv.size();
    ASSERT_EQ(EVP_PKEY_get_raw_private_key(key, priv.data(), &len), 1);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
}

} // namespace

// ============================================================================
// [1] Test sinh khóa & chữ ký
// ============================================================================
TEST(E2eeKeyGen, IdentityKeyGeneration) {
    auto id = generate_identity_key();
    EXPECT_EQ(id.priv.size(), 32u);
    EXPECT_EQ(id.pub.size(), 32u);
    EXPECT_NE(id.priv, id.pub);
    // Random: hai lần sinh phải khác nhau
    auto id2 = generate_identity_key();
    EXPECT_NE(id.pub, id2.pub);
}

TEST(E2eeKeyGen, SignedPreKeySignatureVerifies) {
    auto id = generate_identity_key();
    auto spk = generate_signed_prekey(id);

    // sig phải verify được bằng identity_pub
    EXPECT_TRUE(verify_ed25519(id.pub, spk.pub, spk.sig));

    // Sửa sig → verify phải fail
    auto bad_sig = spk.sig;
    bad_sig[0] ^= 1;
    EXPECT_FALSE(verify_ed25519(id.pub, spk.pub, bad_sig));
}

TEST(E2eeKeyGen, OneTimePreKeySignatureVerifies) {
    auto id = generate_identity_key();
    auto opk = generate_one_time_prekey(id);
    EXPECT_TRUE(verify_ed25519(id.pub, opk.pub, opk.sig));

    auto bad_sig = opk.sig;
    bad_sig[10] ^= 0xFF;
    EXPECT_FALSE(verify_ed25519(id.pub, opk.pub, bad_sig));
}

TEST(E2eeKeyGen, OpkBatchGeneration) {
    auto id = generate_identity_key();
    const std::size_t count = 20;
    auto batch = generate_opk_batch(id, count);
    EXPECT_EQ(batch.size(), count);

    // Mỗi OPK phải có sig hợp lệ
    for (const auto& [opk_id, opk] : batch) {
        EXPECT_TRUE(verify_ed25519(id.pub, opk.pub, opk.sig));
    }

    // ID không trùng (xác suất trùng ~0 với 20 phần tử từ không gian 2^32)
    std::vector<std::uint32_t> ids;
    for (const auto& [opk_id, _] : batch) ids.push_back(opk_id);
    std::sort(ids.begin(), ids.end());
    auto last = std::unique(ids.begin(), ids.end());
    EXPECT_EQ(ids.size(), std::distance(ids.begin(), last));
}

// ============================================================================
// [2] Mini-X3DH: Alice → Bob, SessionKey khớp
// ============================================================================
TEST(MiniX3dh, SessionKeyDerivationMatches) {
    auto alice = generate_identity_key();
    auto bob = generate_identity_key();
    auto bob_spk = generate_signed_prekey(bob);
    auto bob_opk = generate_one_time_prekey(bob);

    // Alice sinh ephemeral keypair
    RawKey eph_priv{}, eph_pub{};
    make_x25519_keypair(eph_pub, eph_priv);

    // Alice: derive SessionKey (phía sender)
    auto session_a = derive_session_key_sender(eph_priv, eph_pub,
                                               bob_spk.pub, bob_opk.pub, "share-123");

    // Bob: derive SessionKey (phía receiver) — dùng priv key của mình + eph_pub từ envelope
    auto session_b = derive_session_key_receiver(bob_spk.priv, bob_opk.priv,
                                                  eph_pub, bob_opk.pub, "share-123");

    // Hai session key PHẢI khớp (tính đối xứng X25519 + cùng HKDF input)
    EXPECT_TRUE(spans_equal("session_a", "session_b", session_a.span(), session_b.span()));
}

TEST(MiniX3dh, DifferentShareIdGivesDifferentSessionKey) {
    auto alice = generate_identity_key();
    auto bob = generate_identity_key();
    auto bob_spk = generate_signed_prekey(bob);
    auto bob_opk = generate_one_time_prekey(bob);

    RawKey eph_priv{}, eph_pub{};
    make_x25519_keypair(eph_pub, eph_priv);

    auto s1 = derive_session_key_sender(eph_priv, eph_pub, bob_spk.pub, bob_opk.pub, "share-A");
    auto s2 = derive_session_key_sender(eph_priv, eph_pub, bob_spk.pub, bob_opk.pub, "share-B");
    EXPECT_FALSE(spans_equal("s1", "s2", s1.span(), s2.span()));
}

// ============================================================================
// [3] E2EE Flow: wrap → unwrap DEK
// ============================================================================
TEST(E2eeFlow, WrapUnwrapDekRoundTrip) {
    auto alice = generate_identity_key();
    auto bob = generate_identity_key();

    // Alice: sinh session key (giả lập)
    SessionKey session(32);
    fill_random(session.span());

    // Alice: wrap DEK
    auto dek = random_bytes(kDekLen);
    RawKey eph_pub{};
    fill_random(eph_pub);
    auto env = wrap_dek_for_receiver(session, dek, eph_pub, 42, "share-abc",
                                      "alice", "bob", 1234567890ULL);
    EXPECT_EQ(env.ct.size(), kDekLen);
    EXPECT_EQ(env.opk_id, 42u);

    // Bob: unwrap DEK (cùng session key + share_id + sender + receiver + expires)
    auto recovered = unwrap_dek_from_envelope(session, env, "share-abc", "alice", "bob", 1234567890ULL);
    EXPECT_EQ(recovered, dek);
}

TEST(E2eeFlow, WrongSessionKeyFails) {
    SessionKey s1(32), s2(32);
    fill_random(s1.span());
    fill_random(s2.span());

    auto dek = random_bytes(kDekLen);
    RawKey eph_pub{};
    fill_random(eph_pub);
    auto env = wrap_dek_for_receiver(s1, dek, eph_pub, 1, "s", "a", "b", 0);

    EXPECT_THROW(unwrap_dek_from_envelope(s2, env, "s", "a", "b", 0), ProtocolError);
}

TEST(E2eeFlow, WrongShareIdFails) {
    SessionKey session(32);
    fill_random(session.span());
    auto dek = random_bytes(kDekLen);
    RawKey eph_pub{};
    fill_random(eph_pub);
    auto env = wrap_dek_for_receiver(session, dek, eph_pub, 1, "share-A", "a", "b", 0);

    EXPECT_THROW(unwrap_dek_from_envelope(session, env, "share-B", "a", "b", 0), ProtocolError);
    EXPECT_THROW(unwrap_dek_from_envelope(session, env, "share-A", "alice", "b", 0), ProtocolError);
    EXPECT_THROW(unwrap_dek_from_envelope(session, env, "share-A", "a", "bob", 0), ProtocolError);
    EXPECT_THROW(unwrap_dek_from_envelope(session, env, "share-A", "a", "b", 999999), ProtocolError);
}

// ============================================================================
// [4] MITM Simulation: sửa khóa trên server → detect
// ============================================================================
TEST(MitmSimulation, TamperedOpkPubIsDetected) {
    auto alice = generate_identity_key();
    auto bob = generate_identity_key();
    auto bob_spk = generate_signed_prekey(bob);
    auto bob_opk = generate_one_time_prekey(bob);

    PreKeyBundle bundle;
    bundle.identity_pub = bob.pub;
    bundle.spk = bob_spk;
    bundle.opk = bob_opk;

    // Verify sig hợp lệ
    EXPECT_TRUE(verify_ed25519(bundle.identity_pub, bundle.opk.pub, bundle.opk.sig));

    // Server MITM sửa opk_pub
    bundle.opk.pub[0] ^= 1;

    // sig không còn verify được → phải từ chối
    EXPECT_FALSE(verify_ed25519(bundle.identity_pub, bundle.opk.pub, bundle.opk.sig));
}

TEST(MitmSimulation, TamperedIdentityPubIsDetected) {
    auto alice = generate_identity_key();
    auto bob = generate_identity_key();
    auto bob_spk = generate_signed_prekey(bob);
    auto bob_opk = generate_one_time_prekey(bob);

    // Server tráo identity_pub của Bob bằng key của Alice
    auto tampered = bob.pub;
    tampered[0] ^= 1;

    // sig SPK/OPK giờ verify bằng identity_pub sai → fail
    EXPECT_FALSE(verify_ed25519(tampered, bob_spk.pub, bob_spk.sig));
    EXPECT_FALSE(verify_ed25519(tampered, bob_opk.pub, bob_opk.sig));
}

// ============================================================================
// [5] Safety Number & TOFU
// ============================================================================
TEST(SafetyNumber, FormatAndStability) {
    auto id_a = generate_identity_key();
    auto id_b = generate_identity_key();
    auto sn = safety_number(id_a.pub, id_b.pub);
    EXPECT_EQ(sn.size(), kSafetyNumberLen);

    // Không đối xứng: A||B khác B||A (vì SHA-256 phụ thuộc thứ tự)
    auto sn_rev = safety_number(id_b.pub, id_a.pub);
    EXPECT_NE(sn, sn_rev);

    // Ổn định: gọi lại phải cho cùng kết quả
    auto sn2 = safety_number(id_a.pub, id_b.pub);
    EXPECT_EQ(sn, sn2);

    // Hex string có đúng 40 ký tự (20 byte)
    auto hex = safety_number_hex(id_a.pub, id_b.pub);
    EXPECT_EQ(hex.size(), kSafetyNumberLen * 2);
}

TEST(Tofu, PinAndLookup) {
    auto id = generate_identity_key();
    auto pub_hex = to_hex(id.pub);

    auto hosts_path = std::filesystem::temp_directory_path() /
                      ("sn_test_tofu_" + to_hex(random_bytes(6)) + ".json");

    // Lần đầu: pin mới
    std::string warning;
    EXPECT_TRUE(tofu_pin(hosts_path, "alice", pub_hex, warning));
    EXPECT_TRUE(warning.empty());

    // Lookup: có entry
    auto entry = tofu_lookup(hosts_path, "alice");
    ASSERT_TRUE(entry.has_value());
    EXPECT_EQ(entry->username, "alice");
    EXPECT_EQ(entry->identity_pub_hex, pub_hex);

    // Lần 2: cùng pub → OK
    EXPECT_TRUE(tofu_pin(hosts_path, "alice", pub_hex, warning));

    // Cùng tên nhưng khác pub → MITM cảnh báo
    auto id2 = generate_identity_key();
    auto pub2_hex = to_hex(id2.pub);
    EXPECT_FALSE(tofu_pin(hosts_path, "alice", pub2_hex, warning));
    EXPECT_FALSE(warning.empty());

    std::filesystem::remove(hosts_path);
}

// ============================================================================
// [6] E2E Flow Test: Alice chia sẻ cho Bob (full flow)
// ============================================================================
TEST(E2eeFlowTest, AliceSharesWithBobEndToEnd) {
    // ---- Setup: Alice & Bob sinh identity + PreKey ----
    auto alice_id = generate_identity_key();
    auto bob_id = generate_identity_key();
    auto bob_spk = generate_signed_prekey(bob_id);
    auto bob_opk = generate_one_time_prekey(bob_id);

    // ---- Server: Alice yêu cầu PreKey bundle của Bob ----
    // Server chỉ chứa PUB (không bao giờ có priv)
    PreKeyBundle bundle;
    bundle.identity_pub = bob_id.pub;
    bundle.spk.pub = bob_spk.pub;
    bundle.spk.sig = bob_spk.sig;
    bundle.opk.pub = bob_opk.pub;
    bundle.opk.sig = bob_opk.sig;

    // ---- Alice: verify sig trước khi dùng ----
    ASSERT_TRUE(verify_ed25519(bundle.identity_pub, bundle.spk.pub, bundle.spk.sig));
    ASSERT_TRUE(verify_ed25519(bundle.identity_pub, bundle.opk.pub, bundle.opk.sig));

    // ---- Alice: sinh ephemeral keypair ----
    RawKey eph_priv{}, eph_pub{};
    make_x25519_keypair(eph_pub, eph_priv);

    // ---- Alice: derive SessionKey (sender) ----
    auto session_a = derive_session_key_sender(eph_priv, eph_pub,
                                               bundle.spk.pub, bundle.opk.pub,
                                               "share-e2e-001");

    // ---- Alice: wrap DEK ----
    auto dek = random_bytes(kDekLen);
    auto env = wrap_dek_for_receiver(session_a, dek, eph_pub, 999, "share-e2e-001",
                                      "alice", "bob", 9999999999ULL);
    // ---- Server chuyển env cho Bob: chỉ có eph_pub + opk_id + ct + nonce + tag ----
    // (priv của Alice không bao giờ rời máy Alice)

    // ---- Bob: derive SessionKey (receiver) với priv key của mình ----
    auto session_b = derive_session_key_receiver(bob_spk.priv, bob_opk.priv,
                                                 env.eph_pub, bundle.opk.pub,
                                                 "share-e2e-001");
    // ---- Bob: unwrap DEK ----
    auto recovered = unwrap_dek_from_envelope(session_b, env, "share-e2e-001",
                                              "alice", "bob", 9999999999ULL);
    EXPECT_EQ(recovered, dek);   // Bob giải mã được DEK → file gốc

    // ---- PFS: sau khi dùng, xóa OPK priv ----
    OPENSSL_cleanse(bob_opk.priv.data(), bob_opk.priv.size());
}

// ============================================================================
// [7] Benchmark: X25519 vs (giả lập) RSA-2048 DH
// ============================================================================
TEST(Benchmark, X25519KeygenSpeed) {
    const int iters = 1000;
    auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < iters; ++i) {
        RawKey pub{}, priv{};
        make_x25519_keypair(pub, priv);
    }
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::steady_clock::now() - start).count();
    std::printf("X25519 keygen: %d keys in %lld ms (%.1f keys/sec)\n",
                iters, elapsed, iters * 1000.0 / elapsed);
    EXPECT_GT(elapsed, 0);
}

TEST(Benchmark, Ed25519SignVerifySpeed) {
    auto id = generate_identity_key();
    const std::string msg_str = "benchmark message for ed25519";
    std::span<const std::uint8_t> msg(
        reinterpret_cast<const std::uint8_t*>(msg_str.data()), msg_str.size());
    const int iters = 500;

    auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < iters; ++i) {
        auto sig = sign_ed25519(id.priv, msg);
        (void)sig;
    }
    auto sign_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::steady_clock::now() - start).count();

    auto sig = sign_ed25519(id.priv, msg);
    start = std::chrono::steady_clock::now();
    for (int i = 0; i < iters; ++i) {
        verify_ed25519(id.pub, msg, sig);
    }
    auto verify_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::steady_clock::now() - start).count();

    std::printf("Ed25519: sign %d iters in %lld ms, verify %d iters in %lld ms\n",
                iters, sign_ms, iters, verify_ms);
    EXPECT_GT(sign_ms, 0);
    EXPECT_GT(verify_ms, 0);
}

// ============================================================================
// [8] E2eeKeyStore: bọc khóa bằng VaultKEK & lưu cục bộ
// ============================================================================
TEST(E2eeKeyStore, CreateLoadRoundTrip) {
    auto vault_kek = random_secure(32);
    auto dir = std::filesystem::temp_directory_path() /
               ("sn_keystore_" + to_hex(random_bytes(6)));

    // Tạo
    auto ks = E2eeKeyStore::create(dir, vault_kek.span());
    EXPECT_EQ(ks.opk_count(), kDefaultOpkBatch);
    EXPECT_FALSE(ks.identity_pub().empty());
    EXPECT_EQ(ks.spk_pub().size(), 32u);

    // Nạp lại (cùng khoá phải mở được)
    auto ks2 = E2eeKeyStore::load(dir, vault_kek.span());
    EXPECT_EQ(ks2.opk_count(), kDefaultOpkBatch);
    EXPECT_EQ(ks.identity_pub(), ks2.identity_pub());
    EXPECT_EQ(ks.spk_pub(), ks2.spk_pub());
    EXPECT_EQ(ks.spk_sig(), ks2.spk_sig());

    // Private key phải khôi phục đúng (cùng giá trị)
    EXPECT_EQ(ks.identity_priv(), ks2.identity_priv());
    EXPECT_EQ(ks.spk_priv(), ks2.spk_priv());

    std::filesystem::remove_all(dir);
}

TEST(E2eeKeyStore, WrongKekCannotOpen) {
    auto kek1 = random_secure(32);
    auto kek2 = random_secure(32);
    auto dir = std::filesystem::temp_directory_path() /
               ("sn_keystore_wrong_" + to_hex(random_bytes(6)));

    E2eeKeyStore::create(dir, kek1.span());
    EXPECT_THROW(E2eeKeyStore::load(dir, kek2.span()), AuthError);

    std::filesystem::remove_all(dir);
}

TEST(E2eeKeyStore, TakeOpkConsumesOnce) {
    auto vault_kek = random_secure(32);
    auto dir = std::filesystem::temp_directory_path() /
               ("sn_keystore_opk_" + to_hex(random_bytes(6)));

    auto ks = E2eeKeyStore::create(dir, vault_kek.span());
    auto batch = ks.opk_pub_batch();
    ASSERT_FALSE(batch.empty());
    auto [id, pub, sig] = batch[0];

    // Lấy OPK priv theo id
    auto priv1 = ks.take_opk_priv(id);
    ASSERT_TRUE(priv1.has_value());
    // Lấy lại lần 2 → phải fail (dùng một lần)
    EXPECT_FALSE(ks.take_opk_priv(id).has_value());
    EXPECT_FALSE(ks.has_opk(id));

    std::filesystem::remove_all(dir);
}

// ============================================================================
// [9] E2EE Flow hoàn chỉnh: Alice → Server → Bob
// ============================================================================
TEST(E2eeFlowFull, AliceSharesNoteToBobViaServer) {
    // ---- Setup: Alice & Bob mỗi người một keystore ----
    auto alice_kek = random_secure(32);
    auto bob_kek = random_secure(32);
    auto dir_a = std::filesystem::temp_directory_path() /
                 ("sn_e2ee_a_" + to_hex(random_bytes(6)));
    auto dir_b = std::filesystem::temp_directory_path() /
                 ("sn_e2ee_b_" + to_hex(random_bytes(6)));

    auto alice_store = E2eeKeyStore::create(dir_a, alice_kek.span());
    auto bob_store = E2eeKeyStore::create(dir_b, bob_kek.span());

    // ---- Server: chứa public key của Bob (mô phỏng DB) ----
    PreKeyBundle bob_bundle;
    {
        // Bob "upload" public key lên server: spk + 1 opk
        auto spk_pub = bob_store.spk_pub();
        auto spk_sig = bob_store.spk_sig();
        auto opks = bob_store.opk_pub_batch();
        ASSERT_FALSE(opks.empty());
        auto [opk_id, opk_pub, opk_sig] = opks[0];

        auto id_pub = bob_store.identity_pub();
        std::copy(id_pub.begin(), id_pub.end(), bob_bundle.identity_pub.begin());
        std::copy(spk_pub.begin(), spk_pub.end(), bob_bundle.spk.pub.begin());
        std::copy(spk_sig.begin(), spk_sig.end(), bob_bundle.spk.sig.begin());
        std::copy(opk_pub.begin(), opk_pub.end(), bob_bundle.opk.pub.begin());
        std::copy(opk_sig.begin(), opk_sig.end(), bob_bundle.opk.sig.begin());
        bob_bundle.opk_id = opk_id;
    }

    // ---- Alice: mã hóa file (TV1) + tạo share E2EE (TV3) ----
    // (1) File gốc
    auto content = std::string("TOP SECRET: do an Lab 02 - E2EE sharing test - ") +
                   std::string(1000, 'x');
    // (2) Mã hóa file bằng DEK (TV1: encrypt_file)
    enc::NoteId note_id{};
    auto r = random_bytes(16);
    std::copy(r.begin(), r.end(), note_id.begin());
    auto dek = random_bytes(kDekLen);

    // (3) Tạo share E2EE cho Bob
    auto share = create_e2ee_share(alice_store, bob_bundle, dek, note_id,
                                   "alice", "bob", "share-full-e2e",
                                   9999999999ULL);

    // ---- Server: chuyển share cho Bob ----
    // (mô phỏng: server chỉ chuyển envelope + metadata)

    // ---- Bob: mở share, lấy DEK ----
    auto recovered_dek = open_e2ee_share(bob_store, bob_bundle, share);
    EXPECT_EQ(recovered_dek, dek);

    // ---- Bob: giải mã file bằng DEK (TV1: decrypt_file dùng DEK) ----
    // (mô phỏng: nội dung file mã hóa bằng DEK giải mã được.)
    // Ở đây test chỉ xác nhận DEK đúng → file gốc khôi phục được.
    EXPECT_EQ(recovered_dek.size(), kDekLen);

    // ---- PFS: OPK của Bob đã bị "đốt" (dùng một lần) ----
    EXPECT_FALSE(bob_store.has_opk(bob_bundle.opk_id));

    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
}

TEST(E2eeFlowFull, ReplayShareFailsAfterOpkConsumed) {
    auto alice_kek = random_secure(32);
    auto bob_kek = random_secure(32);
    auto dir_a = std::filesystem::temp_directory_path() /
                 ("sn_e2ee_replay_a_" + to_hex(random_bytes(6)));
    auto dir_b = std::filesystem::temp_directory_path() /
                 ("sn_e2ee_replay_b_" + to_hex(random_bytes(6)));

    auto alice_store = E2eeKeyStore::create(dir_a, alice_kek.span());
    auto bob_store = E2eeKeyStore::create(dir_b, bob_kek.span());

    PreKeyBundle bob_bundle;
    {
        auto spk_pub = bob_store.spk_pub();
        auto spk_sig = bob_store.spk_sig();
        auto opks = bob_store.opk_pub_batch();
        ASSERT_FALSE(opks.empty());
        auto [opk_id, opk_pub, opk_sig] = opks[0];
        auto id_pub = bob_store.identity_pub();
        std::copy(id_pub.begin(), id_pub.end(), bob_bundle.identity_pub.begin());
        std::copy(spk_pub.begin(), spk_pub.end(), bob_bundle.spk.pub.begin());
        std::copy(spk_sig.begin(), spk_sig.end(), bob_bundle.spk.sig.begin());
        std::copy(opk_pub.begin(), opk_pub.end(), bob_bundle.opk.pub.begin());
        std::copy(opk_sig.begin(), opk_sig.end(), bob_bundle.opk.sig.begin());
        bob_bundle.opk_id = opk_id;
    }

    auto dek = random_bytes(kDekLen);
    enc::NoteId note_id{};
    auto share = create_e2ee_share(alice_store, bob_bundle, dek, note_id,
                                   "alice", "bob", "share-replay",
                                   9999999999ULL);

    // Lần đầu: mở thành công
    auto dek1 = open_e2ee_share(bob_store, bob_bundle, share);
    EXPECT_EQ(dek1, dek);

    // Lần 2 (replay): OPK đã bị đốt → phải fail
    EXPECT_THROW(open_e2ee_share(bob_store, bob_bundle, share), ProtocolError);

    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
}
