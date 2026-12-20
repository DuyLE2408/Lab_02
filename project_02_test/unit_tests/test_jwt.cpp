#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <string>
#include "common/base64url.hpp"
#include "server/jwt.hpp"

using namespace sn;

TEST(JwtEd25519, SignAndVerifyAccessAndRefresh) {
    auto mgr = JwtManager::generate(900, 3600);
    const std::int64_t now = 1700000000;

    const std::string access = mgr.sign(42, "alice", TokenType::Access, 0, now);
    const std::string refresh = mgr.sign(42, "alice", TokenType::Refresh, 0, now);

    auto ac = mgr.verify(access, TokenType::Access, now + 10);
    ASSERT_TRUE(ac.has_value());
    EXPECT_EQ(ac->user_id, 42);
    EXPECT_EQ(ac->username, "alice");
    EXPECT_EQ(ac->type, TokenType::Access);
    EXPECT_EQ(ac->exp, now + 900);

    // Khong duoc dung Refresh token nhu Access token va nguoc lai
    EXPECT_FALSE(mgr.verify(refresh, TokenType::Access, now + 10).has_value());
    EXPECT_FALSE(mgr.verify(access, TokenType::Refresh, now + 10).has_value());

    auto rc = mgr.verify(refresh, TokenType::Refresh, now + 10);
    ASSERT_TRUE(rc.has_value());
    EXPECT_EQ(rc->type, TokenType::Refresh);
}

TEST(JwtSecurity, RejectsTamperedPayloadWithOriginalSignature) {
    auto mgr = JwtManager::generate(900, 3600);
    const std::int64_t now = 1700000000;
    const std::string token = mgr.sign(1, "alice", TokenType::Access, 0, now);

    const auto dot1 = token.find('.');
    const auto dot2 = token.find('.', dot1 + 1);
    ASSERT_NE(dot1, std::string::npos);
    ASSERT_NE(dot2, std::string::npos);

    // Sua payload thanh sub=999 (leo thang quyen) nhung giu nguyen chu ky cu
    nlohmann::json forged_payload = {
        {"sub", 999},
        {"usr", "admin"},
        {"jti", "00000000000000000000000000000000"},
        {"iat", now},
        {"exp", now + 900},
        {"type", "access"}
    };
    const std::string forged = token.substr(0, dot1 + 1) +
                               base64url_encode(forged_payload.dump()) +
                               token.substr(dot2);
    EXPECT_FALSE(mgr.verify(forged, TokenType::Access, now + 1).has_value());
}

TEST(JwtSecurity, RejectsAlgNoneAndAlgConfusion) {
    auto mgr = JwtManager::generate(900, 3600);
    const std::int64_t now = 1700000000;
    const std::string valid = mgr.sign(1, "alice", TokenType::Access, 0, now);
    const auto dot1 = valid.find('.');
    const auto dot2 = valid.find('.', dot1 + 1);

    const std::string payload_b64 = valid.substr(dot1 + 1, dot2 - dot1 - 1);
    const std::string sig_b64 = valid.substr(dot2 + 1);

    // 1. alg: "none" khong chu ky
    const std::string none_hdr = base64url_encode(R"({"alg":"none","typ":"JWT"})");
    EXPECT_FALSE(mgr.verify(none_hdr + "." + payload_b64 + ".", TokenType::Access, now).has_value());
    EXPECT_FALSE(mgr.verify(none_hdr + "." + payload_b64 + "." + sig_b64, TokenType::Access, now).has_value());

    // 2. alg: "HS256" confusion
    const std::string hs_hdr = base64url_encode(R"({"alg":"HS256","typ":"JWT"})");
    EXPECT_FALSE(mgr.verify(hs_hdr + "." + payload_b64 + "." + sig_b64, TokenType::Access, now).has_value());
}

TEST(JwtSecurity, RejectsExpiredAndRevokedAndWrongKey) {
    auto mgr1 = JwtManager::generate(60, 3600);
    auto mgr2 = JwtManager::generate(60, 3600);
    const std::int64_t now = 1700000000;

    const std::string tok = mgr1.sign(7, "bob", TokenType::Access, 60, now);

    // Het han (now >= exp)
    EXPECT_FALSE(mgr1.verify(tok, TokenType::Access, now + 60).has_value());
    EXPECT_FALSE(mgr1.verify(tok, TokenType::Access, now + 120).has_value());

    // Sai khoa ky
    EXPECT_FALSE(mgr2.verify(tok, TokenType::Access, now + 5).has_value());

    // Revoke (logout tuc thi)
    auto claims = mgr1.verify(tok, TokenType::Access, now + 5);
    ASSERT_TRUE(claims.has_value());
    mgr1.revoke(*claims, now + 5);
    EXPECT_FALSE(mgr1.verify(tok, TokenType::Access, now + 6).has_value());

    // Tu dong don revocation cache khi qua exp
    EXPECT_EQ(mgr1.prune_revoked(now + 61), 1u);
}
