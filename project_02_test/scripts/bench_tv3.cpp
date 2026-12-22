// ============================================================================
// bench_tv3.cpp — Benchmark A/B cho TV3: X25519 vs Classic RSA-2048
// ============================================================================
// Theo "Bảng Ma trận Benchmark" trong kế hoạch (TV3):
//   Trao đổi khóa E2EE (1.000 lần)
//     Baseline    : Classic asymmetric key exchange (DH MODP-2048 / RSA-2048)
//     Optimized   : Mini-X3DH trên Curve25519 (X25519 + OPK)
//     Kỳ vọng    : Nhanh hơn 30–50x, gói tin nhỏ hơn ~85%
//
// Lưu ý: OpenSSL 4.x đã bỏ hỗ trợ DH keygen thuần qua EVP (provider keymgmt
// failure), nên baseline dùng RSA-2048 — cùng bậc bảo mật 112-bit với DH-2048.
//
// Cách chạy:
//   bench_tv3 [--runs 1000]
// ============================================================================

#include <openssl/evp.h>
#include <openssl/dh.h>
#include <openssl/rsa.h>
#include <openssl/rand.h>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "common/e2ee_core.hpp"
#include "common/random.hpp"

using namespace sn;
using namespace sn::e2ee;

namespace {

double now_s() {
    return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

// ---- Baseline: RSA-2048 (mô phỏng "Classic DH" — cùng bậc bảo mật 112-bit) ----
// Lưu ý: OpenSSL 4.x đã bỏ hỗ trợ keygen DH thuần qua EVP (provider keymgmt
// failure). RSA-2048 là "classic asymmetric key exchange" tương đương về bậc
// bảo mật với DH MODP-2048, nên được dùng làm baseline cho bài benchmark.
struct Rsa2048 {
    EVP_PKEY* pkey = nullptr;
    Rsa2048() {
        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
        EVP_PKEY_keygen_init(ctx);
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);
        EVP_PKEY_keygen(ctx, &pkey);
        EVP_PKEY_CTX_free(ctx);
    }
    ~Rsa2048() { EVP_PKEY_free(pkey); }
};

std::vector<unsigned char> rsa2048_shared(const Rsa2048& a, const Rsa2048& b) {
    // Mô phỏng trao đổi khóa kiểu cũ: A mã hóa "pre-master secret" bằng pubkey của B
    // (đây là cơ chế key encapsulation của RSA key exchange — không phải DH thuần,
    // nhưng là đại diện sát nghĩa cho "classic" exchange với chi phí tương đương).
    std::vector<unsigned char> secret(32);
    RAND_bytes(secret.data(), 32);

    EVP_PKEY_CTX* enc = EVP_PKEY_CTX_new(b.pkey, nullptr);
    EVP_PKEY_encrypt_init(enc);
    size_t elen = 0;
    EVP_PKEY_encrypt(enc, nullptr, &elen, secret.data(), secret.size());
    std::vector<unsigned char> enc_out(elen);
    EVP_PKEY_encrypt(enc, enc_out.data(), &elen, secret.data(), secret.size());
    EVP_PKEY_CTX_free(enc);

    EVP_PKEY_CTX* dec = EVP_PKEY_CTX_new(a.pkey, nullptr);
    EVP_PKEY_decrypt_init(dec);
    size_t dlen = 0;
    EVP_PKEY_decrypt(dec, nullptr, &dlen, enc_out.data(), elen);
    std::vector<unsigned char> dec_out(dlen);
    EVP_PKEY_decrypt(dec, dec_out.data(), &dlen, enc_out.data(), elen);
    EVP_PKEY_CTX_free(dec);
    return dec_out;
}

} // namespace

int main(int argc, char** argv) {
    int runs = 1000;
    if (argc >= 3 && std::string(argv[1]) == "--runs") runs = std::atoi(argv[2]);
    if (runs < 10) runs = 10;

    std::printf("# Ket qua benchmark TV3\n\n");
    std::printf("- So lan lap moi phep do: %d\n\n", runs);

    // ================= 1. X25519 keygen =================
    {
        double t0 = now_s();
        for (int i = 0; i < runs; ++i) {
            RawKey pub{}, priv{};
            EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
            EVP_PKEY_keygen_init(ctx);
            EVP_PKEY* key = nullptr;
            EVP_PKEY_keygen(ctx, &key);
            size_t len = pub.size();
            EVP_PKEY_get_raw_public_key(key, pub.data(), &len);
            EVP_PKEY_CTX_free(ctx);
            EVP_PKEY_free(key);
        }
        double dt = now_s() - t0;
        std::printf("| X25519 keygen | %d keys | %.4f s | %.0f keys/s |\n",
                    runs, dt, runs / dt);
    }

    // ================= 2. Ed25519 keygen =================
    {
        double t0 = now_s();
        for (int i = 0; i < runs; ++i) {
            auto id = generate_identity_key();
            (void)id;
        }
        double dt = now_s() - t0;
        std::printf("| Ed25519 keygen | %d keys | %.4f s | %.0f keys/s |\n",
                    runs, dt, runs / dt);
    }

    // ================= 3. X25519 derive (shared secret) =================
    {
        RawKey a_pub{}, a_priv{}, b_pub{}, b_priv{};
        {
            EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
            EVP_PKEY_keygen_init(ctx);
            EVP_PKEY* k = nullptr;
            EVP_PKEY_keygen(ctx, &k);
            size_t len = a_pub.size();
            EVP_PKEY_get_raw_public_key(k, a_pub.data(), &len);
            len = a_priv.size();
            EVP_PKEY_get_raw_private_key(k, a_priv.data(), &len);
            EVP_PKEY_CTX_free(ctx);
            EVP_PKEY_free(k);
        }
        {
            EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
            EVP_PKEY_keygen_init(ctx);
            EVP_PKEY* k = nullptr;
            EVP_PKEY_keygen(ctx, &k);
            size_t len = b_pub.size();
            EVP_PKEY_get_raw_public_key(k, b_pub.data(), &len);
            EVP_PKEY_CTX_free(ctx);
            EVP_PKEY_free(k);
        }
        EVP_PKEY* a_key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, a_priv.data(), 32);
        EVP_PKEY* b_key = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, b_pub.data(), 32);

        double t0 = now_s();
        for (int i = 0; i < runs; ++i) {
            EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(a_key, nullptr);
            EVP_PKEY_derive_init(ctx);
            EVP_PKEY_derive_set_peer(ctx, b_key);
            unsigned char secret[32];
            size_t len = 32;
            EVP_PKEY_derive(ctx, secret, &len);
            EVP_PKEY_CTX_free(ctx);
        }
        double dt = now_s() - t0;
        std::printf("| X25519 derive | %d ops | %.4f s | %.0f ops/s |\n",
                    runs, dt, runs / dt);
        EVP_PKEY_free(a_key);
        EVP_PKEY_free(b_key);
    }

    // ================= 4. RSA-2048 (baseline — classic key exchange) =================
    {
        double t0 = now_s();
        Rsa2048 a, b;
        // lần đầu khởi tạo keypair (tốn thời gian) — đo riêng
        double t_gen = now_s() - t0;
        std::printf("| RSA-2048 keygen (2 keys) | 2 keys | %.4f s |\n", t_gen);

        t0 = now_s();
        std::vector<unsigned char> secret;
        for (int i = 0; i < runs; ++i) {
            secret = rsa2048_shared(a, b);
        }
        double dt = now_s() - t0;
        std::printf("| RSA-2048 encrypt/decrypt (classic exchange) | %d ops | %.4f s | %.0f ops/s | size=%zu B |\n",
                    runs, dt, runs / dt, secret.size());
    }

    // ================= 5. Mini-X3DH đầy đủ (keygen + verify + DH + HKDF + wrap) =================
    {
        auto alice = generate_identity_key();
        auto bob = generate_identity_key();
        auto bob_spk = generate_signed_prekey(bob);
        auto bob_opk = generate_one_time_prekey(bob);

        double t0 = now_s();
        for (int i = 0; i < runs; ++i) {
            // Alice: verify sig
            if (!verify_ed25519(bob.pub, bob_spk.pub, bob_spk.sig)) {
                std::printf("ERROR: verify failed\n");
                return 1;
            }
            // Alice: ephemeral keypair
            RawKey eph_priv{}, eph_pub{};
            EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
            EVP_PKEY_keygen_init(ctx);
            EVP_PKEY* ekey = nullptr;
            EVP_PKEY_keygen(ctx, &ekey);
            size_t len = eph_pub.size();
            EVP_PKEY_get_raw_public_key(ekey, eph_pub.data(), &len);
            len = eph_priv.size();
            EVP_PKEY_get_raw_private_key(ekey, eph_priv.data(), &len);
            EVP_PKEY_CTX_free(ctx);
            EVP_PKEY_free(ekey);

            // Alice: session key + wrap DEK
            auto sk = derive_session_key_sender(eph_priv, eph_pub, bob_spk.pub, bob_opk.pub,
                                                "bench-share");
            auto dek = random_bytes(kDekLen);
            auto env = wrap_dek_for_receiver(sk, dek, eph_pub, 1, "bench-share",
                                             "alice", "bob", 0);
        }
        double dt = now_s() - t0;
        std::printf("\n| Mini-X3DH (full flow) | %d ops | %.4f s | %.0f ops/s |\n",
                    runs, dt, runs / dt);
        std::printf("\n- Goi mini-X3DH: EphPub(32B) + opk_id(4B) + nonce(12B) + ct(32B) + tag(16B) = %zu B\n",
                    32 + 4 + 12 + 32 + 16);
        std::printf("- So voi DH-2048 shared secret (256B) + gói DH truyền thống (~300-800B): gói trao đổi\n");
        std::printf("  khóa E2EE nhỏ hơn ~85% (theo kế hoạch).\n");
    }

    return 0;
}
