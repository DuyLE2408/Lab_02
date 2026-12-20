// Benchmark A/B cho Thanh vien 2 (Auth, Ed25519 JWT & Split-Key Argon2id).
// So sanh theo Bang Ma tran Benchmark A/B (Trang 8):
//   1. Xac thuc 10.000 JWT: RS256 (RSA-2048) vs Stateless Ed25519 JWT + In-Memory TTL Revocation
//   2. Dang nhap dong thoi 20 user: Server-only Argon2id 64 MiB vs Split-Key (Server 16 MiB + Pepper)
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include <chrono>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "common/argon2id.hpp"
#include "common/base64url.hpp"
#include "common/hex.hpp"
#include "common/random.hpp"
#include "server/jwt.hpp"

using namespace sn;
using Clock = std::chrono::steady_clock;

namespace {

struct PKeyDel { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
struct PKeyCtxDel { void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); } };
struct MdCtxDel { void operator()(EVP_MD_CTX* p) const { EVP_MD_CTX_free(p); } };

double elapsed_ms(Clock::time_point t0, Clock::time_point t1) {
    return std::chrono::duration<double, std::milli>(t1 - t0).count();
}

std::unique_ptr<EVP_PKEY, PKeyDel> generate_rsa2048() {
    std::unique_ptr<EVP_PKEY_CTX, PKeyCtxDel> ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), 2048) != 1) {
        throw std::runtime_error("RSA-2048 keygen init failed");
    }
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &raw) != 1 || !raw)
        throw std::runtime_error("RSA-2048 keygen failed");
    return std::unique_ptr<EVP_PKEY, PKeyDel>(raw);
}

std::string sign_rs256_jwt(EVP_PKEY* rsa_key, std::int64_t user_id, std::int64_t now) {
    static constexpr std::string_view kHdr = R"({"alg":"RS256","typ":"JWT"})";
    nlohmann::json payload = {
        {"sub", user_id},
        {"usr", "alice"},
        {"jti", to_hex(random_bytes(16))},
        {"iat", now},
        {"exp", now + 900},
        {"type", "access"}
    };
    std::string input = base64url_encode(kHdr) + "." + base64url_encode(payload.dump());

    std::unique_ptr<EVP_MD_CTX, MdCtxDel> mctx(EVP_MD_CTX_new());
    if (!mctx || EVP_DigestSignInit(mctx.get(), nullptr, EVP_sha256(), nullptr, rsa_key) != 1)
        throw std::runtime_error("RS256 sign init failed");
    std::size_t sig_len = 0;
    EVP_DigestSign(mctx.get(), nullptr, &sig_len,
                   reinterpret_cast<const std::uint8_t*>(input.data()), input.size());
    std::vector<std::uint8_t> sig(sig_len);
    if (EVP_DigestSign(mctx.get(), sig.data(), &sig_len,
                       reinterpret_cast<const std::uint8_t*>(input.data()), input.size()) != 1)
        throw std::runtime_error("RS256 sign failed");
    sig.resize(sig_len);
    return input + "." + base64url_encode(sig);
}

bool verify_rs256_jwt(EVP_PKEY* rsa_key, std::string_view token) {
    const auto dot1 = token.find('.');
    const auto dot2 = token.find('.', dot1 + 1);
    if (dot1 == std::string_view::npos || dot2 == std::string_view::npos) return false;
    const auto input = token.substr(0, dot2);
    const auto sig = base64url_decode(token.substr(dot2 + 1));
    if (!sig) return false;

    std::unique_ptr<EVP_MD_CTX, MdCtxDel> mctx(EVP_MD_CTX_new());
    if (!mctx || EVP_DigestVerifyInit(mctx.get(), nullptr, EVP_sha256(), nullptr, rsa_key) != 1)
        return false;
    return EVP_DigestVerify(mctx.get(), sig->data(), sig->size(),
                            reinterpret_cast<const std::uint8_t*>(input.data()), input.size()) == 1;
}

} // namespace

int main(int argc, char** argv) {
    std::string out_md;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string_view(argv[i]) == "--out") out_md = argv[i + 1];
    }

    std::ostringstream md;
    md << "# Ket qua benchmark TV2\n\n";
    md << "- Phien ban OpenSSL: " << OpenSSL_version(OPENSSL_VERSION) << "\n";
    md << "- So luong CPU (hardware_concurrency): " << std::thread::hardware_concurrency() << "\n\n";

    // ---------------- Benchmark 1: 10,000 JWT (RS256 vs Ed25519) ----------------
    constexpr int kJwtCount = 10000;
    const std::int64_t now = JwtManager::now_unix();
    auto rsa_key = generate_rsa2048();
    auto ed_mgr = JwtManager::generate(900, 3600);

    std::vector<std::string> rs_tokens;
    rs_tokens.reserve(kJwtCount);
    auto t0 = Clock::now();
    for (int i = 0; i < kJwtCount; ++i) {
        rs_tokens.push_back(sign_rs256_jwt(rsa_key.get(), i + 1, now));
    }
    auto t1 = Clock::now();
    const double rs_sign_ms = elapsed_ms(t0, t1);

    int rs_ok = 0;
    t0 = Clock::now();
    for (const auto& tok : rs_tokens) {
        if (verify_rs256_jwt(rsa_key.get(), tok)) ++rs_ok;
    }
    t1 = Clock::now();
    const double rs_verify_ms = elapsed_ms(t0, t1);

    std::vector<std::string> ed_tokens;
    ed_tokens.reserve(kJwtCount);
    t0 = Clock::now();
    for (int i = 0; i < kJwtCount; ++i) {
        ed_tokens.push_back(ed_mgr.sign(i + 1, "alice", TokenType::Access, 0, now));
    }
    t1 = Clock::now();
    const double ed_sign_ms = elapsed_ms(t0, t1);

    int ed_ok = 0;
    t0 = Clock::now();
    for (const auto& tok : ed_tokens) {
        if (ed_mgr.verify(tok, TokenType::Access, now + 1).has_value()) ++ed_ok;
    }
    t1 = Clock::now();
    const double ed_verify_ms = elapsed_ms(t0, t1);

    if (rs_ok != kJwtCount || ed_ok != kJwtCount) {
        std::cerr << "JWT verification mismatch!\n";
        return 1;
    }

    const std::size_t rs_size = rs_tokens[0].size();
    const std::size_t ed_size = ed_tokens[0].size();
    const double size_reduction_pct = 100.0 * (1.0 - static_cast<double>(ed_size) / static_cast<double>(rs_size));
    const double sign_speedup = rs_sign_ms / ed_sign_ms;
    const double verify_speedup = rs_verify_ms / ed_verify_ms;

    md << std::fixed << std::setprecision(2);
    md << "## 1. Xac thuc " << kJwtCount << " JWT: RS256 (RSA-2048) vs Ed25519 (EdDSA)\n\n";
    md << "| Phuong an | Kich thuoc token | Sign 10.000 JWT | Verify 10.000 JWT |\n";
    md << "|---|---|---|---|\n";
    md << "| Baseline: JWT RS256 (RSA-2048) | " << rs_size << " B | " << rs_sign_ms << " ms | " << rs_verify_ms << " ms |\n";
    md << "| Optimized: Stateless Ed25519 JWT + TTL Revocation | " << ed_size << " B | " << ed_sign_ms << " ms | " << ed_verify_ms << " ms |\n\n";
    md << "- Giam kich thuoc token: **" << size_reduction_pct << "%**\n";
    md << "- Toc do Sign nhanh hon: **" << sign_speedup << "x**\n";
    md << "- Toc do Verify (kem kiem tra RevocationCache tren RAM): **" << verify_speedup << "x** so voi RS256\n\n";

    // ---------------- Benchmark 2: 20 Concurrent Logins ----------------
    constexpr int kConcurrentUsers = 20;
    auto pepper = random_secure(kServerPepperLen);
    std::vector<std::vector<std::uint8_t>> salts(kConcurrentUsers);
    std::vector<SecureBytes> auth_keys;
    auth_keys.reserve(kConcurrentUsers);
    for (int i = 0; i < kConcurrentUsers; ++i) {
        salts[i] = random_bytes(kSaltLen);
        auth_keys.push_back(random_secure(kAuthKeyLen));
    }

    // Baseline: Server ganh toan bo Argon2id 64 MiB (t=3, p=1)
    auto run_concurrent_logins = [&](const Argon2idParams& params) -> double {
        std::vector<std::thread> workers;
        workers.reserve(kConcurrentUsers);
        const auto start = Clock::now();
        for (int i = 0; i < kConcurrentUsers; ++i) {
            workers.emplace_back([&, i] {
                auto h = compute_server_auth_hash(pepper.span(), auth_keys[i].span(), salts[i], params);
                (void)h.size();
            });
        }
        for (auto& w : workers) w.join();
        const auto end = Clock::now();
        return elapsed_ms(start, end);
    };

    const double baseline_ms = run_concurrent_logins(kClientArgon2idParams);   // 64 MiB, t=3, p=1
    const double splitkey_ms = run_concurrent_logins(kServerArgon2idParams);   // 16 MiB, t=2, p=1

    const double base_rps = (kConcurrentUsers * 1000.0) / baseline_ms;
    const double opt_rps = (kConcurrentUsers * 1000.0) / splitkey_ms;
    const double throughput_gain = opt_rps / base_rps;

    md << "## 2. Dang nhap dong thoi " << kConcurrentUsers << " user: Server-only Argon2id vs Split-Key\n\n";
    md << "| Phuong an | Cau hinh Server Argon2id | Tong thoi gian (20 user) | Throughput Server |\n";
    md << "|---|---|---|---|\n";
    md << "| Baseline: Server ganh toan bo Argon2id | 64 MiB, t=3, p=1 | " << baseline_ms << " ms | " << base_rps << " logins/s |\n";
    md << "| Optimized: Split-Key (Client 64 MiB + Server 16 MiB + Pepper) | 16 MiB, t=2, p=1 | " << splitkey_ms << " ms | " << opt_rps << " logins/s |\n\n";
    md << "- Tang throughput Server: **" << throughput_gain << "x** (giam 75% RAM Argon2id moi request tren Server va dat Zero-Knowledge)\n";

    std::cout << md.str();
    if (!out_md.empty()) {
        std::ofstream f(out_md, std::ios::binary | std::ios::trunc);
        f << md.str();
    }
    return 0;
}
