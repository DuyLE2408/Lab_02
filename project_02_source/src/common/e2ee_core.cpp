// ============================================================================
// e2ee_core.cpp — Triển khai TV3: Mini-X3DH, X25519, Ed25519, TOFU.
// ============================================================================
#include "common/e2ee_core.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <algorithm>
#include <fstream>
#include <limits>
#include <map>
#include <memory>
#include <nlohmann/json.hpp>
#include <stdexcept>

#include "common/aes_gcm.hpp"   // wrap_key / unwrap_key / AuthError
#include "common/hex.hpp"

namespace sn::e2ee {

namespace {

// ---------------------------------------------------------------------------
// RAII wrapper cho EVP_PKEY / EVP_PKEY_CTX / EVP_MD_CTX
// ---------------------------------------------------------------------------
struct PkeyDel { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
using Pkey = std::unique_ptr<EVP_PKEY, PkeyDel>;
struct PkeyCtxDel { void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); } };
using PkeyCtx = std::unique_ptr<EVP_PKEY_CTX, PkeyCtxDel>;
struct MdCtxDel { void operator()(EVP_MD_CTX* p) const { EVP_MD_CTX_free(p); } };
using MdCtx = std::unique_ptr<EVP_MD_CTX, MdCtxDel>;

// Chuyển raw key ↔ EVP_PKEY (X25519)
Pkey pkey_from_raw(const RawKey& raw, bool is_private) {
    if (is_private)
        return Pkey(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, raw.data(), raw.size()));
    return Pkey(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, raw.data(), raw.size()));
}

// Chuyển Ed25519 public raw → EVP_PKEY (để verify)
Pkey ed_pkey_from_pub(const RawKey& pub) {
    return Pkey(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub.data(), pub.size()));
}

// ---------------------------------------------------------------------------
// Khởi tạo EVP_PKEY_CTX cho keygen + sinh keypair
// ---------------------------------------------------------------------------
Pkey generate_raw_keypair(int nid, RawKey& pub_out, RawKey& priv_out) {
    PkeyCtx ctx(EVP_PKEY_CTX_new_id(nid, nullptr));
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1)
        throw ProtocolError("keygen init failed");

    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &raw) != 1)
        throw ProtocolError("keygen failed");
    Pkey key(raw);

    std::size_t pub_len = pub_out.size(), priv_len = priv_out.size();
    if (EVP_PKEY_get_raw_public_key(key.get(), pub_out.data(), &pub_len) != 1 ||
        EVP_PKEY_get_raw_private_key(key.get(), priv_out.data(), &priv_len) != 1)
        throw ProtocolError("extract raw key failed");
    return key;
}

// ---------------------------------------------------------------------------
// Ed25519 sign: sig = Ed25519(priv_seed, msg)
// ---------------------------------------------------------------------------
Signature ed_sign(const RawKey& priv, std::span<const std::uint8_t> msg) {
    Pkey key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, priv.data(), priv.size()));
    if (!key) throw ProtocolError("create ed25519 priv failed");

    MdCtx md(EVP_MD_CTX_new());
    // OpenSSL 4.x: Ed25519 là "pure" EdDSA — digest phải NULL (không hash trước)
    if (EVP_DigestSignInit_ex(md.get(), nullptr, nullptr, nullptr, nullptr, key.get(), nullptr) != 1)
        throw ProtocolError("ed25519 sign init failed");

    Signature sig{};
    std::size_t len = sig.size();
    if (EVP_DigestSign(md.get(), sig.data(), &len, msg.data(), msg.size()) != 1 || len != kSigLen)
        throw ProtocolError("ed25519 sign failed");
    return sig;
}

} // namespace

// ============================================================================
// [CẤP KHÓA] Identity Key (Ed25519)
// ============================================================================
IdentityKey generate_identity_key() {
    IdentityKey id;
    generate_raw_keypair(EVP_PKEY_ED25519, id.pub, id.priv);
    return id;
}

// ============================================================================
// [CẤP KHÓA] Signed PreKey (SPK) & One-Time PreKey (OPK)
// ============================================================================
SignedPreKey generate_signed_prekey(const IdentityKey& id) {
    SignedPreKey spk;
    generate_raw_keypair(EVP_PKEY_X25519, spk.pub, spk.priv);
    spk.sig = ed_sign(id.priv, spk.pub);
    return spk;
}

OneTimePreKey generate_one_time_prekey(const IdentityKey& id) {
    OneTimePreKey opk;
    generate_raw_keypair(EVP_PKEY_X25519, opk.pub, opk.priv);
    opk.sig = ed_sign(id.priv, opk.pub);
    return opk;
}

std::vector<std::pair<std::uint32_t, OneTimePreKey>> generate_opk_batch(
    const IdentityKey& id, std::size_t count) {
    std::vector<std::pair<std::uint32_t, OneTimePreKey>> batch;
    batch.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        // ID ngẫu nhiên 32-bit — không tuần tự để khó đoán
        std::uint32_t opk_id = 0;
        RAND_bytes(reinterpret_cast<unsigned char*>(&opk_id), sizeof opk_id);
        batch.emplace_back(opk_id, generate_one_time_prekey(id));
    }
    return batch;
}

// ============================================================================
// [VERIFY] Ed25519 — dùng khi nhận bundle từ server
// ============================================================================
bool verify_ed25519(std::span<const std::uint8_t> pub,
                    std::span<const std::uint8_t> msg,
                    std::span<const std::uint8_t, kSigLen> sig) {
    if (pub.size() != kX25519KeyLen) return false;
    RawKey pk{};
    std::copy(pub.begin(), pub.end(), pk.begin());
    Pkey key = ed_pkey_from_pub(pk);
    if (!key) return false;

    MdCtx md(EVP_MD_CTX_new());
    if (EVP_DigestVerifyInit_ex(md.get(), nullptr, nullptr, nullptr, nullptr, key.get(), nullptr) != 1)
        return false;
    return EVP_DigestVerify(md.get(), sig.data(), sig.size(), msg.data(), msg.size()) == 1;
}

Signature sign_ed25519(const RawKey& priv, std::span<const std::uint8_t> msg) {
    return ed_sign(priv, msg);
}

// ============================================================================
// [X25519] Shared secret
// ============================================================================
namespace {

// X25519(priv_a, pub_b) → secret 32B
RawKey x25519_shared(const RawKey& priv_a, const RawKey& pub_b) {
    Pkey a = pkey_from_raw(priv_a, true);
    Pkey b = pkey_from_raw(pub_b, false);
    if (!a || !b) throw ProtocolError("x25519 import failed");

    PkeyCtx ctx(EVP_PKEY_CTX_new(a.get(), nullptr));
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1)
        throw ProtocolError("x25519 derive init failed");
    if (EVP_PKEY_derive_set_peer(ctx.get(), b.get()) != 1)
        throw ProtocolError("x25519 set peer failed");

    RawKey out{};
    std::size_t len = out.size();
    if (EVP_PKEY_derive(ctx.get(), out.data(), &len) != 1 || len != kSharedSecretLen)
        throw ProtocolError("x25519 derive failed");
    return out;
}

} // namespace

// ============================================================================
// [MINI-X3DH] Derive SessionKey
// ============================================================================
// Công thức (theo kế hoạch TV3):
//   DH1 = X25519(Eph_Priv_A, SPK_Pub_B)   == X25519(SPK_Priv_B, Eph_Pub_A)
//   DH2 = X25519(Eph_Priv_A, OPK_Pub_B)   == X25519(OPK_Priv_B, Eph_Pub_A)
//   ikm = DH1 || DH2
//   salt = Eph_Pub_A || OPK_Pub_B
//   SessionKey = HKDF-SHA256(ikm, salt, "e2ee-v1|" + share_id, 32)
//
// Nhờ tính đối xứng của X25519, session key của Alice == Bob.
// ============================================================================

namespace {

SessionKey derive_session_key_impl(
    const RawKey& dh1_priv, const RawKey& dh1_pub,
    const RawKey& dh2_priv, const RawKey& dh2_pub,
    const RawKey& eph_pub_a, const RawKey& opk_pub_b,
    std::string_view share_id) {

    // --- Bước 1: hai phép DH (dùng ephemeral của A) ---
    const RawKey dh1 = x25519_shared(dh1_priv, dh1_pub);
    const RawKey dh2 = x25519_shared(dh2_priv, dh2_pub);

    // ikm = DH1 || DH2
    std::vector<std::uint8_t> ikm;
    ikm.reserve(dh1.size() + dh2.size());
    ikm.insert(ikm.end(), dh1.begin(), dh1.end());
    ikm.insert(ikm.end(), dh2.begin(), dh2.end());

    // salt = Eph_Pub_A || OPK_Pub_B
    std::vector<std::uint8_t> salt;
    salt.reserve(eph_pub_a.size() + opk_pub_b.size());
    salt.insert(salt.end(), eph_pub_a.begin(), eph_pub_a.end());
    salt.insert(salt.end(), opk_pub_b.begin(), opk_pub_b.end());

    // info = "e2ee-v1|" + share_id
    const std::string info = "e2ee-v1|" + std::string(share_id);
    std::span<const std::uint8_t> info_span(
        reinterpret_cast<const std::uint8_t*>(info.data()), info.size());

    auto session = hkdf_sha256(ikm, salt, info_span, kSessionKeyLen);

    // --- Zeroize: xóa mọi trung gian (chúng không nên rò rỉ) ---
    OPENSSL_cleanse(ikm.data(), ikm.size());
    OPENSSL_cleanse(salt.data(), salt.size());
    const_cast<RawKey&>(dh1).fill(0);
    const_cast<RawKey&>(dh2).fill(0);

    return session;
}

} // namespace

SessionKey derive_session_key_sender(
    const RawKey& eph_priv_a, const RawKey& eph_pub_a,
    const RawKey& spk_pub_b, const RawKey& opk_pub_b,
    std::string_view share_id) {
    // DH1 = X25519(Eph_Priv_A, SPK_Pub_B)
    // DH2 = X25519(Eph_Priv_A, OPK_Pub_B)
    return derive_session_key_impl(eph_priv_a, spk_pub_b,
                                    eph_priv_a, opk_pub_b,
                                    eph_pub_a, opk_pub_b, share_id);
}

SessionKey derive_session_key_receiver(
    const RawKey& spk_priv_b, const RawKey& opk_priv_b,
    const RawKey& eph_pub_a, const RawKey& opk_pub_b,
    std::string_view share_id) {
    // DH1 = X25519(SPK_Priv_B, Eph_Pub_A)
    // DH2 = X25519(OPK_Priv_B, Eph_Pub_A)
    return derive_session_key_impl(spk_priv_b, eph_pub_a,
                                    opk_priv_b, eph_pub_a,
                                    eph_pub_a, opk_pub_b, share_id);
}

// ============================================================================
// [WRAP/UNWRAP DEK] AES-256-GCM với AAD chuẩn
// ============================================================================
namespace {

std::string build_aad(std::string_view share_id, std::string_view sender,
                      std::string_view receiver, std::uint64_t expires_at) {
    // AAD = "e2ee-v1" || share_id || sender || receiver || expires_at (8B BE)
    std::string aad = "e2ee-v1";
    aad += std::string(share_id);
    aad += '\0'; aad += std::string(sender);
    aad += '\0'; aad += std::string(receiver);
    aad += '\0';
    for (int i = 7; i >= 0; --i)
        aad.push_back(static_cast<char>((expires_at >> (8 * i)) & 0xFF));
    return aad;
}

} // namespace

EncryptedDekEnvelope wrap_dek_for_receiver(
    const SessionKey& session_key, std::span<const std::uint8_t> dek,
    const RawKey& eph_pub_a, std::uint32_t opk_id,
    std::string_view share_id, std::string_view sender,
    std::string_view receiver, std::uint64_t expires_at) {

    if (dek.size() != kDekLen)
        throw std::invalid_argument("DEK must be 32 bytes");
    if (session_key.size() != kSessionKeyLen)
        throw std::invalid_argument("session key must be 32 bytes");

    EncryptedDekEnvelope env;
    env.eph_pub = eph_pub_a;
    env.opk_id = opk_id;

    // nonce ngẫu nhiên 12B cho mỗi lần bọc
    if (RAND_bytes(env.nonce.data(), static_cast<int>(env.nonce.size())) != 1)
        throw ProtocolError("RAND_bytes failed");

    const std::string aad = build_aad(share_id, sender, receiver, expires_at);
    std::span<const std::uint8_t> aad_span(
        reinterpret_cast<const std::uint8_t*>(aad.data()), aad.size());
    // Dùng ngay hàm wrap_key của TV1 (AES-256-GCM)
    auto wrapped = wrap_key(session_key.span(), aad_span, dek);
    // wrapped = nonce(12) || ct || tag(16) — tách ra
    std::copy_n(wrapped.begin(), env.nonce.size(), env.nonce.begin());
    env.ct.assign(wrapped.begin() + env.nonce.size(), wrapped.end() - 16);
    std::copy_n(wrapped.end() - 16, 16, env.tag.begin());
    return env;
}

std::vector<std::uint8_t> unwrap_dek_from_envelope(
    const SessionKey& session_key, const EncryptedDekEnvelope& env,
    std::string_view share_id, std::string_view sender,
    std::string_view receiver, std::uint64_t expires_at) {

    if (session_key.size() != kSessionKeyLen)
        throw std::invalid_argument("session key must be 32 bytes");

    // Ghép lại đúng định dạng wrap_key: nonce || ct || tag
    std::vector<std::uint8_t> wrapped;
    wrapped.reserve(env.nonce.size() + env.ct.size() + env.tag.size());
    wrapped.insert(wrapped.end(), env.nonce.begin(), env.nonce.end());
    wrapped.insert(wrapped.end(), env.ct.begin(), env.ct.end());
    wrapped.insert(wrapped.end(), env.tag.begin(), env.tag.end());

    const std::string aad = build_aad(share_id, sender, receiver, expires_at);
    std::span<const std::uint8_t> aad_span(
        reinterpret_cast<const std::uint8_t*>(aad.data()), aad.size());
    try {
        return unwrap_key(session_key.span(), aad_span, wrapped);
    } catch (const AuthError&) {
        throw ProtocolError("unwrap DEK failed: authentication error");
    }
}

// ============================================================================
// [TOFU] Safety Number + known_hosts.json
// ============================================================================
std::array<std::uint8_t, kSafetyNumberLen> safety_number(
    const RawKey& id_pub_a, const RawKey& id_pub_b) {
    std::array<std::uint8_t, kSafetyNumberLen> out{};
    // SHA-256(IdPub_A || IdPub_B) rồi lấy 20 byte đầu
    std::vector<std::uint8_t> buf;
    buf.reserve(id_pub_a.size() + id_pub_b.size());
    buf.insert(buf.end(), id_pub_a.begin(), id_pub_a.end());
    buf.insert(buf.end(), id_pub_b.begin(), id_pub_b.end());

    std::array<std::uint8_t, 32> hash{};
    unsigned int len = 0;
    if (EVP_Digest(buf.data(), buf.size(), hash.data(), &len, EVP_sha256(), nullptr) != 1)
        throw ProtocolError("SHA-256 failed");
    std::copy_n(hash.begin(), kSafetyNumberLen, out.begin());
    OPENSSL_cleanse(buf.data(), buf.size());
    return out;
}

std::string safety_number_hex(const RawKey& id_pub_a, const RawKey& id_pub_b) {
    auto sn = safety_number(id_pub_a, id_pub_b);
    std::string hex;
    hex.reserve(sn.size() * 2);
    for (auto b : sn) {
        hex.push_back("0123456789abcdef"[b >> 4]);
        hex.push_back("0123456789abcdef"[b & 15]);
    }
    return hex;
}

// ----------------------------------------------------------------------------
// [TOFU] đọc/ghi known_hosts.json — lưu dạng:
//   { "hosts": { "<username>": {"identity_pub": "...", "first_seen": "..."} } }
// ----------------------------------------------------------------------------
namespace {

using HostsMap = std::map<std::string, TofuEntry>;

nlohmann::json hosts_to_json(const HostsMap& hosts) {
    nlohmann::json j;
    for (const auto& [name, e] : hosts) {
        j["hosts"][name] = {
            {"identity_pub", e.identity_pub_hex},
            {"first_seen", e.first_seen},
        };
    }
    return j;
}

HostsMap hosts_from_json(const nlohmann::json& j) {
    HostsMap hosts;
    if (!j.contains("hosts") || !j["hosts"].is_object()) return hosts;
    for (auto it = j["hosts"].begin(); it != j["hosts"].end(); ++it) {
        TofuEntry e;
        e.username = it.key();
        e.identity_pub_hex = it.value().value("identity_pub", "");
        e.first_seen = it.value().value("first_seen", "");
        if (!e.identity_pub_hex.empty()) hosts[e.username] = std::move(e);
    }
    return hosts;
}

std::string now_string() {
    // simple ISO string (không cần chính xác tuyệt đối)
    return "unknown-time";
}

} // namespace

bool tofu_pin(const std::filesystem::path& hosts_path,
              std::string_view username, std::string_view identity_pub_hex,
              std::string& warning_out) {
    HostsMap hosts;
    if (std::filesystem::exists(hosts_path)) {
        std::ifstream in(hosts_path);
        try {
            auto j = nlohmann::json::parse(in);
            hosts = hosts_from_json(j);
        } catch (const nlohmann::json::exception&) {
            throw ProtocolError("known_hosts.json is corrupt");
        }
    }

    const std::string name(username);
    auto it = hosts.find(name);
    if (it == hosts.end()) {
        // Lần đầu gặp: pin ngay
        TofuEntry e;
        e.username = name;
        e.identity_pub_hex = std::string(identity_pub_hex);
        e.first_seen = now_string();
        hosts[name] = std::move(e);
        std::filesystem::create_directories(hosts_path.parent_path());
        std::ofstream out(hosts_path, std::ios::trunc);
        out << hosts_to_json(hosts).dump(2);
        return true;
    }

    if (it->second.identity_pub_hex != identity_pub_hex) {
        // Khác → cảnh báo MITM
        warning_out = "TOFU mismatch for user '" + name + "'";
        return false;
    }
    return true;
}

std::optional<TofuEntry> tofu_lookup(const std::filesystem::path& hosts_path,
                                     std::string_view username) {
    if (!std::filesystem::exists(hosts_path)) return std::nullopt;
    std::ifstream in(hosts_path);
    try {
        auto j = nlohmann::json::parse(in);
        auto hosts = hosts_from_json(j);
        auto it = hosts.find(std::string(username));
        if (it == hosts.end()) return std::nullopt;
        return it->second;
    } catch (const nlohmann::json::exception&) {
        throw ProtocolError("known_hosts.json is corrupt");
    }
}

// ============================================================================
// [5] E2eeKeyStore — bọc khóa bằng VaultKEK & lưu cục bộ
// ============================================================================
// Định dạng lưu trữ (file keystore.json):
// {
//   "version": 1,
//   "salt": "<hex 32B ngẫu nhiên>",
//   "identity_priv": "<wrapped>",   // wrap(VaultKEK_div, Identity_Priv)
//   "spk_priv": "<wrapped>",        // wrap(VaultKEK_div, SPK_Priv)
//   "spk_pub": "<hex>", "spk_sig": "<hex>",
//   "identity_pub": "<hex>",
//   "opks": [
//     {"id": 123, "priv": "<wrapped>", "pub": "<hex>", "sig": "<hex>"},
//     ...
//   ]
// }
//
// Cách "chia khóa" VaultKEK (domain separation):
//   VaultKEK_div = HKDF-SHA256(ikm = VaultKEK, salt = <salt 32B>,
//                               info = "e2ee-keystore-v1", out_len = 32)
// Nhờ đó, VaultKEK gốc (dùng chung với TV1) không bao giờ dùng trực tiếp
// để bọc khóa E2EE — tránh "key reuse" giữa các mục đích khác nhau.
// ============================================================================
namespace {

constexpr const char* kKeyStoreInfo = "e2ee-keystore-v1";
constexpr int kKeyStoreVersion = 1;
const std::string kKeyStoreFile = "keystore.json";

SecureBytes derive_keystore_kek(std::span<const std::uint8_t> vault_kek,
                                std::span<const std::uint8_t> salt) {
    return hkdf_sha256(vault_kek, salt,
                        std::span<const std::uint8_t>(
                            reinterpret_cast<const std::uint8_t*>(kKeyStoreInfo),
                            std::char_traits<char>::length(kKeyStoreInfo)),
                        kAesKeyLen);
}

std::string wrap_priv(const SecureBytes& kek, const RawKey& priv, const std::string& aad) {
    std::span<const std::uint8_t> aad_span(
        reinterpret_cast<const std::uint8_t*>(aad.data()), aad.size());
    auto w = wrap_key(kek.span(), aad_span, priv);
    return to_hex(w);
}

RawKey unwrap_priv(const SecureBytes& kek, const std::string& wrapped_hex,
                   const std::string& aad) {
    auto w = from_hex(wrapped_hex);
    if (!w) throw ProtocolError("keystore: bad hex in sealed key");
    std::span<const std::uint8_t> aad_span(
        reinterpret_cast<const std::uint8_t*>(aad.data()), aad.size());
    auto raw = unwrap_key(kek.span(), aad_span, *w);
    if (raw.size() != kX25519KeyLen) throw ProtocolError("keystore: wrong key size");
    RawKey out{};
    std::copy(raw.begin(), raw.end(), out.begin());
    OPENSSL_cleanse(raw.data(), raw.size());
    return out;
}

} // namespace

E2eeKeyStore E2eeKeyStore::create(const std::filesystem::path& dir,
                                  std::span<const std::uint8_t> vault_kek) {
    E2eeKeyStore ks;

    // 1. Sinh bộ khóa 3 tầng
    auto id = generate_identity_key();
    auto spk = generate_signed_prekey(id);
    auto opk_batch = generate_opk_batch(id, kDefaultOpkBatch);

    // 2. Giữ private key trong RAM (để dùng trong phiên làm việc)
    ks.identity_priv_ = id.priv;
    ks.spk_priv_ = spk.priv;
    for (auto& [opk_id, opk] : opk_batch) {
        ks.opk_privs_.emplace_back(opk_id, opk.priv);
        ks.opk_pubs_.emplace_back(opk_id, opk.pub, opk.sig);
    }

    // 3. Giữ public key
    ks.identity_pub_ = id.pub;
    ks.spk_pub_ = spk.pub;
    ks.spk_sig_ = spk.sig;

    // 4. Lưu xuống đĩa (bọc bằng VaultKEK)
    ks.save_to_disk(dir, vault_kek);
    return ks;
}

E2eeKeyStore E2eeKeyStore::load(const std::filesystem::path& dir,
                                std::span<const std::uint8_t> vault_kek) {
    const auto path = dir / kKeyStoreFile;
    std::ifstream in(path);
    if (!in) throw ProtocolError("keystore: file not found");

    nlohmann::json j;
    try {
        j = nlohmann::json::parse(in);
    } catch (const nlohmann::json::exception&) {
        throw ProtocolError("keystore: corrupt JSON");
    }
    if (j.value("version", 0) != kKeyStoreVersion)
        throw ProtocolError("keystore: unsupported version");

    auto salt = from_hex(j.at("salt").get<std::string>());
    if (!salt || salt->size() != 32) throw ProtocolError("keystore: bad salt");
    SecureBytes kek = derive_keystore_kek(vault_kek, *salt);

    E2eeKeyStore ks;
    ks.identity_priv_ = unwrap_priv(kek, j.at("identity_priv"), "identity");
    ks.spk_priv_ = unwrap_priv(kek, j.at("spk_priv"), "spk");

    auto ipub = from_hex(j.at("identity_pub").get<std::string>());
    auto spub = from_hex(j.at("spk_pub").get<std::string>());
    auto ssig = from_hex(j.at("spk_sig").get<std::string>());
    if (!ipub || ipub->size() != 32 || !spub || spub->size() != 32 ||
        !ssig || ssig->size() != 64)
        throw ProtocolError("keystore: bad public data");
    std::copy(ipub->begin(), ipub->end(), ks.identity_pub_.begin());
    std::copy(spub->begin(), spub->end(), ks.spk_pub_.begin());
    std::copy(ssig->begin(), ssig->end(), ks.spk_sig_.begin());

    for (const auto& opk : j.at("opks")) {
        std::uint32_t id = opk.at("id").get<std::uint32_t>();
        auto priv = unwrap_priv(kek, opk.at("priv"), "opk");
        auto pub = from_hex(opk.at("pub").get<std::string>());
        auto sig = from_hex(opk.at("sig").get<std::string>());
        if (!pub || pub->size() != 32 || !sig || sig->size() != 64)
            throw ProtocolError("keystore: bad opk");
        RawKey pubk{};
        Signature sigk{};
        std::copy(pub->begin(), pub->end(), pubk.begin());
        std::copy(sig->begin(), sig->end(), sigk.begin());
        ks.opk_privs_.emplace_back(id, priv);
        ks.opk_pubs_.emplace_back(id, pubk, sigk);
    }
    return ks;
}

void E2eeKeyStore::save_to_disk(const std::filesystem::path& dir,
                                std::span<const std::uint8_t> vault_kek) {
    // Sinh salt ngẫu nhiên riêng cho keystore
    auto salt = random_bytes(32);
    SecureBytes kek = derive_keystore_kek(vault_kek, salt);

    nlohmann::json j;
    j["version"] = kKeyStoreVersion;
    j["salt"] = to_hex(salt);
    j["identity_priv"] = wrap_priv(kek, identity_priv_, "identity");
    j["spk_priv"] = wrap_priv(kek, spk_priv_, "spk");
    j["identity_pub"] = to_hex(identity_pub_);
    j["spk_pub"] = to_hex(spk_pub_);
    j["spk_sig"] = to_hex(spk_sig_);

    j["opks"] = nlohmann::json::array();
    for (const auto& [id, priv] : opk_privs_) {
        auto pub_it = std::find_if(opk_pubs_.begin(), opk_pubs_.end(),
                                   [id](const auto& entry) { return std::get<0>(entry) == id; });
        if (pub_it == opk_pubs_.end()) {
            throw ProtocolError("keystore: missing public key for OPK");
        }
        const auto& [pub_id, pub, sig] = *pub_it;
        j["opks"].push_back({
            {"id", pub_id},
            {"priv", wrap_priv(kek, priv, "opk")},
            {"pub", to_hex(pub)},
            {"sig", to_hex(sig)},
        });
    }

    std::filesystem::create_directories(dir);
    const std::string text = j.dump(2);
    const auto path = dir / kKeyStoreFile;
    // Ghi file tạm rồi đổi tên (atomic — không để lại file hỏng khi crash)
    const auto tmp = path.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        out << text;
        out.close();
        if (!out) throw ProtocolError("keystore: cannot write");
    }
    std::error_code ec;
    std::filesystem::remove(path, ec);
    std::filesystem::rename(tmp, path, ec);
    if (ec) throw ProtocolError("keystore: rename failed");
}

RawKey E2eeKeyStore::identity_priv() const { return identity_priv_; }
RawKey E2eeKeyStore::spk_priv() const { return spk_priv_; }

std::optional<RawKey> E2eeKeyStore::take_opk_priv(std::uint32_t opk_id) {
    for (auto it = opk_privs_.begin(); it != opk_privs_.end(); ++it) {
        if (it->first == opk_id) {
            RawKey key = it->second;
            OPENSSL_cleanse(it->second.data(), it->second.size());
            opk_privs_.erase(it);   // xóa khỏi store — dùng một lần
            opk_pubs_.erase(
                std::remove_if(opk_pubs_.begin(), opk_pubs_.end(),
                               [opk_id](const auto& e) { return std::get<0>(e) == opk_id; }),
                opk_pubs_.end());
            return key;
        }
    }
    return std::nullopt;
}

void E2eeKeyStore::save(const std::filesystem::path& dir,
                        std::span<const std::uint8_t> vault_kek) {
    save_to_disk(dir, vault_kek);
}

std::vector<std::uint8_t> E2eeKeyStore::identity_pub() const {
    return {identity_pub_.begin(), identity_pub_.end()};
}
std::vector<std::uint8_t> E2eeKeyStore::spk_pub() const {
    return {spk_pub_.begin(), spk_pub_.end()};
}
std::vector<std::uint8_t> E2eeKeyStore::spk_sig() const {
    return {spk_sig_.begin(), spk_sig_.end()};
}

std::vector<std::tuple<std::uint32_t, RawKey, Signature>>
E2eeKeyStore::opk_pub_batch() const {
    return opk_pubs_;
}

bool E2eeKeyStore::has_opk(std::uint32_t opk_id) const {
    for (const auto& [id, _] : opk_privs_)
        if (id == opk_id) return true;
    return false;
}

std::size_t E2eeKeyStore::opk_count() const { return opk_privs_.size(); }

// ============================================================================
// [6] Flow chia sẻ E2EE cấp cao
// ============================================================================
E2eeShare create_e2ee_share(
    const E2eeKeyStore& alice_keys,
    const PreKeyBundle& bob_bundle,
    std::span<const std::uint8_t> dek,
    const enc::NoteId& note_id,
    std::string_view sender, std::string_view receiver,
    std::string_view share_id, std::uint64_t expires_at) {

    // 1. Verify chữ ký trong bundle (chống server MITM)
    if (!verify_ed25519(bob_bundle.identity_pub, bob_bundle.spk.pub,
                        bob_bundle.spk.sig))
        throw ProtocolError("bundle: SPK signature verification failed");
    if (!verify_ed25519(bob_bundle.identity_pub, bob_bundle.opk.pub,
                        bob_bundle.opk.sig))
        throw ProtocolError("bundle: OPK signature verification failed");

    // 2. Sinh ephemeral keypair (chỉ dùng 1 lần cho share này)
    RawKey eph_priv{}, eph_pub{};
    {
        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
        if (!ctx || EVP_PKEY_keygen_init(ctx) != 1)
            throw ProtocolError("x25519 keygen init failed");
        EVP_PKEY* key = nullptr;
        if (EVP_PKEY_keygen(ctx, &key) != 1)
            throw ProtocolError("x25519 keygen failed");
        std::size_t len = eph_pub.size();
        EVP_PKEY_get_raw_public_key(key, eph_pub.data(), &len);
        len = eph_priv.size();
        EVP_PKEY_get_raw_private_key(key, eph_priv.data(), &len);
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(key);
    }

    // 3. Derive SessionKey (sender)
    auto session = derive_session_key_sender(eph_priv, eph_pub,
                                             bob_bundle.spk.pub,
                                             bob_bundle.opk.pub, share_id);

    // 4. Wrap DEK (chỉ 32 byte)
    E2eeShare share;
    share.share_id = std::string(share_id);
    share.expires_at = expires_at;
    share.sender = std::string(sender);
    share.receiver = std::string(receiver);
    share.note_id = note_id;
    share.envelope = wrap_dek_for_receiver(session, dek, eph_pub,
                                           bob_bundle.opk_id, share_id, sender,
                                           receiver, expires_at);

    // 5. Zeroize: xóa ephemeral private key & session key
    OPENSSL_cleanse(eph_priv.data(), eph_priv.size());

    return share;
}

std::vector<std::uint8_t> open_e2ee_share(
    E2eeKeyStore& bob_keys,
    const PreKeyBundle& bob_bundle,
    const E2eeShare& share) {

    // 1. Tìm OPK_Priv theo opk_id trong envelope (dùng-một-lần)
    auto opk_priv = bob_keys.take_opk_priv(share.envelope.opk_id);
    if (!opk_priv)
        throw ProtocolError("OPK not found or already consumed (replay attack?)");

    // 2. Derive SessionKey (receiver) — dùng spk_priv + opk_priv của Bob
    auto session = derive_session_key_receiver(bob_keys.spk_priv(), *opk_priv,
                                               share.envelope.eph_pub,
                                               bob_bundle.opk.pub,
                                               share.share_id);

    // 3. Mở DEK
    auto dek = unwrap_dek_from_envelope(session, share.envelope,
                                        share.share_id, share.sender,
                                        share.receiver, share.expires_at);
    // 4. Zeroize session key (tự động khi hết scope — SecureBytes)
    return dek;
}

} // namespace sn::e2ee
