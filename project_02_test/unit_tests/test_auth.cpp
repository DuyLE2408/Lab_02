#include <gtest/gtest.h>
#include <string>
#include <vector>
#include "common/argon2id.hpp"
#include "common/base64url.hpp"
#include "common/hex.hpp"
#include "common/hmac.hpp"
#include "common/random.hpp"
#include "server/rate_limiter.hpp"

using namespace sn;

namespace {
// Tham so nhe cho unit test nhanh (van test dung API OpenSSL ARGON2ID)
constexpr Argon2idParams kFastArgon{1024, 1, 1};
}

TEST(Base64Url, RoundTripAndStrictValidation) {
    for (std::size_t n : {0u, 1u, 2u, 3u, 4u, 31u, 32u, 64u, 100u}) {
        auto raw = random_bytes(n);
        auto enc = base64url_encode(raw);
        EXPECT_EQ(enc.find('='), std::string::npos);
        EXPECT_EQ(enc.find('+'), std::string::npos);
        EXPECT_EQ(enc.find('/'), std::string::npos);
        auto dec = base64url_decode(enc);
        ASSERT_TRUE(dec.has_value());
        EXPECT_EQ(*dec, raw);
    }

    // Tu choi padding, do dai du 1, ky tu sai va non-canonical trailing bits
    EXPECT_FALSE(base64url_decode("abc=").has_value());
    EXPECT_FALSE(base64url_decode("a").has_value());
    EXPECT_FALSE(base64url_decode("ab+c").has_value());
    EXPECT_FALSE(base64url_decode("AB").has_value());  // 'B' = 1 -> 4 bit duoi != 0
}

// RFC 4231 Test Case 2 (Jefe / what do ya want for nothing?)
TEST(HmacSha256, Rfc4231Case2) {
    std::string key_str = "Jefe";
    std::vector<std::uint8_t> key(key_str.begin(), key_str.end());
    auto mac = hmac_sha256(key, "what do ya want for nothing?");
    EXPECT_EQ(to_hex(mac), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    auto mac2 = mac;
    EXPECT_TRUE(constant_time_eq(mac, mac2));
    mac2[0] ^= 0x01;
    EXPECT_FALSE(constant_time_eq(mac, mac2));
}

TEST(SplitKeyAuth, KeySeparationAndDeterminism) {
    auto salt1 = random_bytes(kSaltLen);
    auto salt2 = random_bytes(kSaltLen);

    auto k1a = derive_split_keys("S3cure!Pass#2026", salt1, kFastArgon);
    auto k1b = derive_split_keys("S3cure!Pass#2026", salt1, kFastArgon);
    auto k2 = derive_split_keys("S3cure!Pass#2026", salt2, kFastArgon);

    ASSERT_EQ(k1a.auth_key.size(), kAuthKeyLen);
    ASSERT_EQ(k1a.vault_kek.size(), kVaultKekLen);

    // Cung password + salt -> cung ket qua
    EXPECT_TRUE(constant_time_eq(k1a.auth_key.span(), k1b.auth_key.span()));
    EXPECT_TRUE(constant_time_eq(k1a.vault_kek.span(), k1b.vault_kek.span()));

    // AuthKey va VaultKEK phai doc lap mat ma
    EXPECT_FALSE(constant_time_eq(k1a.auth_key.span(), k1a.vault_kek.span()));

    // Khac salt -> khac ca AuthKey lan VaultKEK
    EXPECT_FALSE(constant_time_eq(k1a.auth_key.span(), k2.auth_key.span()));
    EXPECT_FALSE(constant_time_eq(k1a.vault_kek.span(), k2.vault_kek.span()));
}

TEST(SplitKeyAuth, ServerHashDependsOnPepperAndSalt) {
    auto pepper1 = random_secure(kServerPepperLen);
    auto pepper2 = random_secure(kServerPepperLen);
    auto auth_key = random_secure(kAuthKeyLen);
    auto server_salt = random_bytes(kSaltLen);

    auto h1 = compute_server_auth_hash(pepper1.span(), auth_key.span(), server_salt, kFastArgon);
    auto h1_again = compute_server_auth_hash(pepper1.span(), auth_key.span(), server_salt, kFastArgon);
    auto h2 = compute_server_auth_hash(pepper2.span(), auth_key.span(), server_salt, kFastArgon);

    EXPECT_TRUE(constant_time_eq(h1.span(), h1_again.span()));
    EXPECT_FALSE(constant_time_eq(h1.span(), h2.span()));
}

TEST(SplitKeyAuth, DummySaltIsDeterministicPerUsername) {
    auto pepper = random_secure(kServerPepperLen);
    auto s1 = compute_dummy_client_salt(pepper.span(), "ghost_user");
    auto s2 = compute_dummy_client_salt(pepper.span(), "ghost_user");
    auto s3 = compute_dummy_client_salt(pepper.span(), "other_ghost");
    EXPECT_EQ(s1, s2);
    EXPECT_NE(s1, s3);
}

TEST(PasswordPolicy, RejectsWeakAcceptsStrong) {
    EXPECT_FALSE(validate_password_strength("123456").ok);
    EXPECT_FALSE(validate_password_strength("alllowercase1!").ok);
    EXPECT_FALSE(validate_password_strength("ALLUPPERCASE1!").ok);
    EXPECT_FALSE(validate_password_strength("NoDigitsHere!!").ok);
    EXPECT_FALSE(validate_password_strength("NoSpecial1234").ok);
    EXPECT_TRUE(validate_password_strength("Str0ng!Pass#2026").ok);

    EXPECT_FALSE(validate_username("ab"));
    EXPECT_FALSE(validate_username("bad user!"));
    EXPECT_FALSE(validate_username("../etc/passwd"));
    EXPECT_TRUE(validate_username("alice_01.vn"));
}

TEST(RateLimiterTest, EnforcesBurstAndReset) {
    RateLimiter rl(3.0, 0.01);
    EXPECT_TRUE(rl.allow("127.0.0.1:alice").allowed);
    EXPECT_TRUE(rl.allow("127.0.0.1:alice").allowed);
    EXPECT_TRUE(rl.allow("127.0.0.1:alice").allowed);

    auto blocked = rl.allow("127.0.0.1:alice");
    EXPECT_FALSE(blocked.allowed);
    EXPECT_GE(blocked.retry_after_seconds, 1);

    // Key khac khong bi anh huong
    EXPECT_TRUE(rl.allow("127.0.0.1:bob").allowed);

    rl.reset("127.0.0.1:alice");
    EXPECT_TRUE(rl.allow("127.0.0.1:alice").allowed);
}
