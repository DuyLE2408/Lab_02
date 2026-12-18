#include <gtest/gtest.h>
#include <array>
#include <string>
#include <vector>
#include "common/crypto_core.hpp"

using namespace sn;

namespace {
std::vector<std::uint8_t> bytes(const std::string& s) { return {s.begin(), s.end()}; }
}

TEST(Random, DifferentEachCallAndRightSize) {
    auto a = random_bytes(32), b = random_bytes(32);
    EXPECT_EQ(a.size(), 32u);
    EXPECT_NE(a, b);
    EXPECT_TRUE(random_bytes(0).empty());
}

TEST(SecureBytes, MoveLeavesSourceEmpty) {
    SecureBytes a(16);
    a.data()[0] = 0x42;
    SecureBytes b(std::move(a));
    EXPECT_TRUE(a.empty());
    EXPECT_EQ(b.size(), 16u);
    EXPECT_EQ(b.data()[0], 0x42);
}

TEST(SecureBytes, ZeroizeClears) {
    SecureBytes a(8);
    for (std::size_t i = 0; i < 8; ++i) a.data()[i] = 0xFF;
    a.zeroize();
    for (std::size_t i = 0; i < 8; ++i) EXPECT_EQ(a.data()[i], 0);
}

// RFC 5869, Test Case 1
TEST(Hkdf, Rfc5869Case1) {
    std::vector<std::uint8_t> ikm(22, 0x0b);
    std::vector<std::uint8_t> salt{0,1,2,3,4,5,6,7,8,9,10,11,12};
    std::vector<std::uint8_t> info{0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9};
    auto okm = hkdf_sha256(ikm, salt, info, 42);
    const std::uint8_t expect[42] = {
        0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,0x4f,0x64,0xd0,0x36,0x2f,0x2a,
        0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,0xec,0xc4,0xc5,0xbf,
        0x34,0x00,0x72,0x08,0xd5,0xb8,0x87,0x18,0x58,0x65};
    ASSERT_EQ(okm.size(), 42u);
    EXPECT_EQ(std::vector<std::uint8_t>(okm.data(), okm.data() + 42),
              std::vector<std::uint8_t>(expect, expect + 42));
}

TEST(Hkdf, DomainSeparationGivesDifferentKeys) {
    auto ikm = random_bytes(32);
    auto a = hkdf_sha256(ikm, {}, bytes("auth-key-v1"), 32);
    auto b = hkdf_sha256(ikm, {}, bytes("vault-kek-v1"), 32);
    EXPECT_NE(std::vector<std::uint8_t>(a.data(), a.data() + 32),
              std::vector<std::uint8_t>(b.data(), b.data() + 32));
}

// Salt rong phai tuong duong salt = 32 byte 0 (RFC 5869, muc 2.2) va info rong phai hop le.
TEST(Hkdf, EmptySaltEqualsZeroSaltAndEmptyInfoWorks) {
    auto ikm = random_bytes(32);
    std::vector<std::uint8_t> zeros(32, 0);
    auto a = hkdf_sha256(ikm, {}, bytes("x"), 32);
    auto b = hkdf_sha256(ikm, zeros, bytes("x"), 32);
    EXPECT_EQ(std::vector<std::uint8_t>(a.data(), a.data() + 32),
              std::vector<std::uint8_t>(b.data(), b.data() + 32));
    EXPECT_NO_THROW(hkdf_sha256(ikm, bytes("salt"), {}, 32));
}

// NIST GCM test case 14 (key=0, iv=0, pt=16 zero bytes)
TEST(AesGcm, KnownAnswer) {
    std::array<std::uint8_t, 32> key{};
    std::array<std::uint8_t, 12> nonce{};
    std::vector<std::uint8_t> pt(16, 0);
    std::array<std::uint8_t, 16> tag{};
    auto ct = aes256gcm_encrypt(key, nonce, {}, pt, tag);
    const std::uint8_t ect[16] = {0xce,0xa7,0x40,0x3d,0x4d,0x60,0x6b,0x6e,
                                  0x07,0x4e,0xc5,0xd3,0xba,0xf3,0x9d,0x18};
    const std::uint8_t etag[16] = {0xd0,0xd1,0xc8,0xa7,0x99,0x99,0x6b,0xf0,
                                   0x26,0x5b,0x98,0xb5,0xd4,0x8a,0xb9,0x19};
    EXPECT_EQ(ct, std::vector<std::uint8_t>(ect, ect + 16));
    EXPECT_EQ(std::vector<std::uint8_t>(tag.begin(), tag.end()),
              std::vector<std::uint8_t>(etag, etag + 16));
}

TEST(AesGcm, RoundTripVariousSizes) {
    auto key = random_secure(32);
    for (std::size_t n : {0u, 1u, 15u, 16u, 17u, 1000u, 65536u}) {
        auto nonce = random_bytes(12);
        auto pt = random_bytes(n);
        std::array<std::uint8_t, 16> tag{};
        auto ct = aes256gcm_encrypt(key.span(), nonce, bytes("hdr"), pt, tag);
        auto back = aes256gcm_decrypt(key.span(), nonce, bytes("hdr"), ct, tag);
        EXPECT_EQ(back, pt) << "size " << n;
    }
}

TEST(AesGcm, TamperIsRejected) {
    auto key = random_secure(32);
    auto nonce = random_bytes(12);
    auto pt = bytes("hello secure notes");
    std::array<std::uint8_t, 16> tag{};
    auto ct = aes256gcm_encrypt(key.span(), nonce, bytes("aad"), pt, tag);

    auto bad_ct = ct;   bad_ct[0] ^= 1;
    EXPECT_THROW(aes256gcm_decrypt(key.span(), nonce, bytes("aad"), bad_ct, tag), AuthError);

    auto bad_tag = tag; bad_tag[3] ^= 1;
    EXPECT_THROW(aes256gcm_decrypt(key.span(), nonce, bytes("aad"), ct, bad_tag), AuthError);

    EXPECT_THROW(aes256gcm_decrypt(key.span(), nonce, bytes("AAD"), ct, tag), AuthError);

    auto bad_nonce = nonce; bad_nonce[0] ^= 1;
    EXPECT_THROW(aes256gcm_decrypt(key.span(), bad_nonce, bytes("aad"), ct, tag), AuthError);

    auto other_key = random_secure(32);
    EXPECT_THROW(aes256gcm_decrypt(other_key.span(), nonce, bytes("aad"), ct, tag), AuthError);
}

TEST(AesGcm, RejectsBadKeyAndNonceSize) {
    std::array<std::uint8_t, 16> shortkey{};
    std::array<std::uint8_t, 12> nonce{};
    std::array<std::uint8_t, 16> tag{};
    EXPECT_THROW(aes256gcm_encrypt(shortkey, nonce, {}, bytes("x"), tag), std::invalid_argument);
    std::array<std::uint8_t, 32> key{};
    std::array<std::uint8_t, 8> shortnonce{};
    EXPECT_THROW(aes256gcm_encrypt(key, shortnonce, {}, bytes("x"), tag), std::invalid_argument);
}

TEST(KeyWrap, RoundTripAndFreshNonce) {
    auto kek = random_secure(32);
    auto dek = random_secure(32);
    auto w1 = wrap_key(kek.span(), bytes("note-1"), dek.span());
    auto w2 = wrap_key(kek.span(), bytes("note-1"), dek.span());
    EXPECT_EQ(w1.size(), 12u + 32u + 16u);
    EXPECT_NE(w1, w2);                       // nonce moi moi lan
    auto back = unwrap_key(kek.span(), bytes("note-1"), w1);
    EXPECT_EQ(back, std::vector<std::uint8_t>(dek.data(), dek.data() + 32));
    EXPECT_THROW(unwrap_key(kek.span(), bytes("note-2"), w1), AuthError);   // sai AAD
    w1[20] ^= 1;
    EXPECT_THROW(unwrap_key(kek.span(), bytes("note-1"), w1), AuthError);
    EXPECT_THROW(unwrap_key(kek.span(), bytes("note-1"), std::vector<std::uint8_t>(10)), AuthError);
}
