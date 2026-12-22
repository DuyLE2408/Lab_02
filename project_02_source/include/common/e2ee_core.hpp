#pragma once
// ============================================================================
// e2ee_core.hpp — TV3 (Security Lead): End-to-End Encryption Core
// ============================================================================
// Module LÕI cho nhiệm vụ của Thành viên 3 trong kế hoạch:
//   E2EE & Diffie-Hellman (Mini-X3DH), PFS, Zeroize, TOFU Pinning.
//
// Nội dung module (tương ứng với "Thuật toán & C++ OpenSSL API" của TV3):
//   [1] Bộ khóa  3 tầng: Identity Key (Ed25519), Signed PreKey (X25519),
//       lô One-Time PreKeys (OPK - X25519). OPK được ký bằng Identity_Priv
//       để chống server giả mạo khóa (MITM).
//   [2] Mini-X3DH:  X25519 ECDH + Ed25519 verify + HKDF-SHA256 → SessionKey,
//       sau đó dùng SessionKey bọc DEK 32B (AES-256-GCM wrap).
//   [3] TOFU Pinning:  known_hosts.json + Safety Number (SHA-256 của
//       IdPub_A || IdPub_B) để chống server MITM.
//   [4] PFS & Zeroize:  mọi khóa tạm (Eph_Priv_A, OPK_Priv_B, SessionKey)
//       bị xóa vĩnh viễn bằng OPENSSL_cleanse sau khi dùng xong.
//
// Các hàm được thiết kế theo phong cách RAII, tương tự các module TV1
// (SecureBytes, aes_gcm, hkdf), để dễ tích hợp và dễ test.
// ============================================================================

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

#include "common/aes_gcm.hpp"   // wrap_key / unwrap_key / AuthError
#include "common/enc_format.hpp" // enc::NoteId
#include "common/hkdf.hpp"
#include "common/random.hpp"
#include "common/secure_bytes.hpp"

namespace sn::e2ee {

// ---------------------------------------------------------------------------
// Kích thước cố định theo chuẩn OpenSSL / RFC
// ---------------------------------------------------------------------------
inline constexpr std::size_t kIdKeyLen = 32;       // Ed25519 private key (seed)
inline constexpr std::size_t kIdPubLen = 32;       // Ed25519 public key
inline constexpr std::size_t kSigLen = 64;         // Ed25519 signature
inline constexpr std::size_t kX25519KeyLen = 32;   // X25519 private/public key
inline constexpr std::size_t kSharedSecretLen = 32;// X25519 shared secret (DH output)
inline constexpr std::size_t kSessionKeyLen = 32;  // HKDF output cho SessionKey
inline constexpr std::size_t kDekLen = 32;         // DEK (Data Encryption Key) 256-bit
inline constexpr std::size_t kSafetyNumberLen = 20;// SHA-256/8 → 20 byte hiển thị

// Mặc định số lượng One-Time PreKeys sinh mỗi lần (kế hoạch: lô 20)
inline constexpr std::size_t kDefaultOpkBatch = 20;

// ---------------------------------------------------------------------------
// Các kiểu dữ liệu cơ bản — tất cả dùng std::array (kích thước cố định)
// ---------------------------------------------------------------------------

using RawKey = std::array<std::uint8_t, kX25519KeyLen>;   // raw key X25519 / Ed25519
using Signature = std::array<std::uint8_t, kSigLen>;
using SessionKey = SecureBytes;                           // 32B, tự xóa khi hết scope

// Lỗi ngữ nghĩa: khóa không hợp lệ, verify chữ ký thất bại, ...
struct ProtocolError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// ---------------------------------------------------------------------------
// [1] Bộ khóa định danh (Identity Key) — Ed25519
// ---------------------------------------------------------------------------
// Identity Key là "danh tính" lâu dài của người dùng:
//   - Identity_Priv (32B): ký các PreKey (SPK/OPK) để server không thể giả mạo.
//   - Identity_Pub  (32B): được công khai, dùng để verify.
// Identity_Priv được lưu cục bộ, bọc bằng VaultKEK (xem vault.hpp).
struct IdentityKey {
    RawKey priv{};   // Ed25519 private key (seed)
    RawKey pub{};    // Ed25519 public key

    static IdentityKey generate();
};

// ---------------------------------------------------------------------------
// [1] Signed PreKey (SPK) — X25519 + chữ ký Ed25519
// ---------------------------------------------------------------------------
// SPK là khóa trung gian bán-lâu-dài (rotated định kỳ). Đóng vai trò DH1
// trong Mini-X3DH. Được ký bằng Identity_Priv → server không thể đổi khóa.
// Lưu ý: `priv` CHỈ giữ cục bộ trên máy người dùng, KHÔNG bao giờ upload
// lên server (server chỉ thấy pub + sig).
struct SignedPreKey {
    RawKey priv{};          // X25519 private key — CHỈ cục bộ
    RawKey pub{};           // X25519 public key (upload)
    Signature sig{};        // Ed25519(Identity_Priv, spk_pub)
};

// ---------------------------------------------------------------------------
// [1] One-Time PreKey (OPK) — X25519 dùng-một-lần
// ---------------------------------------------------------------------------
// OPK là lô khóa dùng một lần, mỗi lần chia sẻ E2EE "đốt" đúng 1 OPK của
// người nhận. Đây là thứ mang lại **Async Forward Secrecy (PFS)**:
//   - Người gửi không cần người nhận online (dùng OPK công khai đã upload).
//   - Sau khi dùng, OPK_Priv bị xóa vĩnh viễn → lộ khóa chính về sau cũng
//     không giải mã được bản share cũ.
// `priv` CHỈ giữ cục bộ (không upload).
struct OneTimePreKey {
    RawKey priv{};          // X25519 private key — CHỈ cục bộ
    RawKey pub{};           // X25519 public key (upload)
    Signature sig{};        // Ed25519(Identity_Priv, opk_pub)
};

// ---------------------------------------------------------------------------
// [1] Gói PreKey Bundle — toàn bộ khóa công khai của một người dùng
// ---------------------------------------------------------------------------
// Server trả bundle này khi người gửi yêu cầu (GET /api/keys/:username/bundle).
// Client phải verify mọi sig trước khi dùng.
struct PreKeyBundle {
    RawKey identity_pub{};     // Ed25519 public key of user
    SignedPreKey spk{};
    OneTimePreKey opk{};       // chỉ 1 OPK (được rút khỏi pool)
    std::uint32_t opk_id = 0; // ID của OPK này (server gán khi cấp)
};

// ---------------------------------------------------------------------------
// [4] Gói chia sẻ E2EE — mã hóa DEK bằng SessionKey
// ---------------------------------------------------------------------------
// Không bao giờ mã hóa lại file! Chỉ bọc đúng 32 byte DEK.
// Kích thước gói ≈ 32 (Eph_Pub_A) + 4 (opk_id) + 12 (nonce) + 32 (ct) + 16 (tag)
//              ≈ 96 byte → gói trao đổi khóa ~128 byte (Trick 3.2).
struct EncryptedDekEnvelope {
    RawKey eph_pub{};                    // Ephemeral public key của người gửi
    std::uint32_t opk_id = 0;            // ID của OPK đã dùng (để Bob tìm key)
    std::array<std::uint8_t, 12> nonce{}; // GCM nonce (mới mỗi lần bọc)
    std::vector<std::uint8_t> ct{};      // AES-GCM(DEK) — luôn 32 byte
    std::array<std::uint8_t, 16> tag{};  // GCM auth tag
};

// ---------------------------------------------------------------------------
// [4] Dữ liệu "key store" cục bộ — lưu dạng đã bọc bằng VaultKEK
// ---------------------------------------------------------------------------
// Kế hoạch: "Bọc bộ khóa bí mật bằng VaultKEK (AES-256-GCM) khi lưu
// local/sync server (hỗ trợ đăng nhập đa thiết bị mà server không đọc được)".
struct SealedKeyBundle {
    std::vector<std::uint8_t> sealed_identity_priv;  // wrap(VaultKEK, Identity_Priv)
    std::vector<std::uint8_t> sealed_spk_priv;       // wrap(VaultKEK, SPK_Priv)
    std::vector<std::uint8_t> sealed_opk_priv;       // wrap(VaultKEK, OPK_Priv) — mỗi phần tử 1 OPK
    std::vector<std::uint32_t> opk_ids;              // song song với sealed_opk_priv
    std::vector<std::uint8_t> salt{};                // salt ngẫu nhiên cho HKDF mở khóa
};

// ---------------------------------------------------------------------------
// [5] Lớp KeyStore — bọc khóa bằng VaultKEK & lưu cục bộ
// ---------------------------------------------------------------------------
// Đây là phần "Bọc bộ khóa bí mật bằng VaultKEK (AES-256-GCM) khi lưu
// local/sync server" trong kế hoạch TV3.
//
// Nguyên tắc Zero-Knowledge:
//   - Identity_Priv, SPK_Priv, OPK_Priv KHÔNG bao giờ được lưu plaintext.
//   - Chúng chỉ tồn tại trong RAM (SecureBytes) và bị xóa sạch khi hết scope.
//   - Trên đĩa chỉ lưu bản đã bọc (wrap) bằng VaultKEK — khóa mà server
//     không bao giờ có.
struct E2eeKeyStore {
    // --- Khởi tạo / Lưu / Nạp ---
    // Tạo key store MỚI: sinh bộ khóa 3 tầng, bọc bằng vault_kek, lưu vào dir.
    // Trả về: IdentityKey (chứa private key đã bọc) + SignedPreKey + OPKs.
    static E2eeKeyStore create(const std::filesystem::path& dir,
                               std::span<const std::uint8_t> vault_kek);

    // Nạp key store đã tồn tại: mở khóa bằng vault_kek (sai khóa → AuthError).
    static E2eeKeyStore load(const std::filesystem::path& dir,
                             std::span<const std::uint8_t> vault_kek);

    // --- Truy cập (chỉ trong RAM, tự xóa khi hết scope) ---
    // Identity private key (Ed25519) để ký PreKey
    RawKey identity_priv() const;
    // Signed PreKey private key (X25519) để derive SessionKey khi nhận share
    RawKey spk_priv() const;
    // Lấy 1 OPK private theo id (dùng một lần — xóa khỏi store trong RAM)
    std::optional<RawKey> take_opk_priv(std::uint32_t opk_id);
    // Lưu lại key store xuống đĩa (ví dụ sau khi đốt OPK để đảm bảo PFS)
    void save(const std::filesystem::path& dir,
              std::span<const std::uint8_t> vault_kek);

    // --- Công khai (upload lên server) ---
    std::vector<std::uint8_t> identity_pub() const;
    std::vector<std::uint8_t> spk_pub() const;
    std::vector<std::uint8_t> spk_sig() const;
    // Danh sách (opk_id, opk_pub, opk_sig) để upload
    std::vector<std::tuple<std::uint32_t, RawKey, Signature>> opk_pub_batch() const;

    // --- Tiện ích ---
    bool has_opk(std::uint32_t opk_id) const;
    std::size_t opk_count() const;

private:
    E2eeKeyStore() = default;

    void save_to_disk(const std::filesystem::path& dir,
                       std::span<const std::uint8_t> vault_kek);

    // Dữ liệu mở khóa (chỉ tồn tại trong thời gian dùng)
    RawKey identity_priv_{};
    RawKey spk_priv_{};
    std::vector<std::pair<std::uint32_t, RawKey>> opk_privs_;  // (id, priv)

    // Dữ liệu công khai
    RawKey identity_pub_{};
    RawKey spk_pub_{};
    Signature spk_sig_{};
    std::vector<std::tuple<std::uint32_t, RawKey, Signature>> opk_pubs_;
};

// ---------------------------------------------------------------------------
// [3] TOFU Pinning — "Trust On First Use"
// ---------------------------------------------------------------------------
// Lưu identity_pub của mọi người dùng từng "gặp" trong known_hosts.json.
// Nếu lần sau server trả identity_pub khác → chặn ngay (nguy cơ MITM).
// Safety Number = 60 chữ số (hex), SHA-256(IdPub_A || IdPub_B).
struct TofuEntry {
    std::string username;
    std::string identity_pub_hex;   // hex thường, dễ so sánh
    std::string first_seen;         // thời điểm lần đầu thấy
};

// ---------------------------------------------------------------------------
// Lõi II: Sinh khóa
// ---------------------------------------------------------------------------
IdentityKey generate_identity_key();                        // Ed25519 keypair
SignedPreKey generate_signed_prekey(const IdentityKey& id); // SPK + sig
OneTimePreKey generate_one_time_prekey(const IdentityKey& id); // OPK + sig
std::vector<std::pair<std::uint32_t, OneTimePreKey>> generate_opk_batch(
    const IdentityKey& id, std::size_t count = kDefaultOpkBatch);

// ---------------------------------------------------------------------------
// Lõi III: X25519 ECDH + HKDF → SessionKey
// ---------------------------------------------------------------------------
// Công thức (kế hoạch TV3):
//   DH1 = X25519(Eph_Priv_A, SPK_Pub_B)   == X25519(SPK_Priv_B, Eph_Pub_A)
//   DH2 = X25519(Eph_Priv_A, OPK_Pub_B)   == X25519(OPK_Priv_B, Eph_Pub_A)
//   ikm = DH1 || DH2
//   salt = Eph_Pub_A || OPK_Pub_B
//   SessionKey = HKDF-SHA256(ikm, salt, "e2ee-v1|" + share_id, 32)
//
// Nhờ tính đối xứng của X25519, hai hàm dưới trả về CÙNG SessionKey:
//   - derive_session_key_sender(): Alice gọi (có eph_priv_A + pub của Bob)
//   - derive_session_key_receiver(): Bob gọi (có spk_priv_B + opk_priv_B
//     + eph_pub_A nhận từ envelope)
// ============================================================================
SessionKey derive_session_key_sender(
    const RawKey& eph_priv_a, const RawKey& eph_pub_a,
    const RawKey& spk_pub_b, const RawKey& opk_pub_b,
    std::string_view share_id);

SessionKey derive_session_key_receiver(
    const RawKey& spk_priv_b, const RawKey& opk_priv_b,
    const RawKey& eph_pub_a, const RawKey& opk_pub_b,
    std::string_view share_id);

// ---------------------------------------------------------------------------
// Lõi IV: Bọc / mở DEK bằng SessionKey (AES-256-GCM wrap)
// ---------------------------------------------------------------------------
// AAD = "e2ee-v1" || share_id || sender || receiver || expires_at
//       (đúng theo kế hoạch: AAD = share_id || sender || receiver || expires_at)
EncryptedDekEnvelope wrap_dek_for_receiver(
    const SessionKey& session_key,
    std::span<const std::uint8_t> dek,
    const RawKey& eph_pub_a, std::uint32_t opk_id,
    std::string_view share_id, std::string_view sender,
    std::string_view receiver, std::uint64_t expires_at);

// Mở DEK (ngược với wrap_dek_for_receiver). Ném ProtocolError nếu sai khóa/giả mạo.
std::vector<std::uint8_t> unwrap_dek_from_envelope(
    const SessionKey& session_key,
    const EncryptedDekEnvelope& env,
    std::string_view share_id, std::string_view sender,
    std::string_view receiver, std::uint64_t expires_at);

// ---------------------------------------------------------------------------
// Lõi V: Verify chữ ký Ed25519
// ---------------------------------------------------------------------------
bool verify_ed25519(std::span<const std::uint8_t> pub,
                    std::span<const std::uint8_t> msg,
                    std::span<const std::uint8_t, kSigLen> sig);

// Ký Ed25519 (dùng trong test/benchmark — trong sản phẩm thường private key
// nằm trong SecureBytes và việc ký được đóng gói)
Signature sign_ed25519(const RawKey& priv, std::span<const std::uint8_t> msg);

// ---------------------------------------------------------------------------
// Lõi VI: Safety Number (hiển thị đối chiếu thủ công)
// ---------------------------------------------------------------------------
std::array<std::uint8_t, kSafetyNumberLen> safety_number(
    const RawKey& id_pub_a, const RawKey& id_pub_b);
std::string safety_number_hex(const RawKey& id_pub_a, const RawKey& id_pub_b);

// ---------------------------------------------------------------------------
// Lõi VII: TOFU Pinning
// ---------------------------------------------------------------------------
// Lưu/nạp known_hosts.json (dùng nlohmann/json). Trả về:
//   - true nếu chưa có entry → pin mới.
//   - true nếu entry khớp → OK.
//   - false nếu entry KHÁC → chặn (MITM).
// Ném ProtocolError nếu file JSON hỏng.
bool tofu_pin(const std::filesystem::path& hosts_path,
              std::string_view username, std::string_view identity_pub_hex,
              std::string& warning_out);
std::optional<TofuEntry> tofu_lookup(const std::filesystem::path& hosts_path,
                                     std::string_view username);

// ---------------------------------------------------------------------------
// [6] Flow chia sẻ E2EE cấp cao — Alice gửi note cho Bob
// ---------------------------------------------------------------------------
// Đây là API được TV4/CLI gọi để demo luồng chia sẻ E2EE hoàn chỉnh.
// Nó kết hợp:
//   - File .enc (TV1): file chỉ mã hóa MỘT lần bằng DEK riêng.
//   - Mini-X3DH (TV3): chỉ bọc DEK 32B bằng SessionKey → gói chia sẻ ~96B.
//
// Vòng đời một share E2EE:
//   ALICE:                                            BOB:
//   1. encrypt_file() → .enc + wrapped_dek            5. verify bundle (chống MITM)
//   2. Lấy PreKeyBundle của Bob từ server              6. derive session (receiver)
//   3. Verify sig trong bundle                         7. unwrap DEK bằng session
//   4. derive session (sender) + wrap_dek_for_receiver 8. decrypt_file() → file gốc
//
// ── Dữ liệu mà Server lưu cho một share E2EE ──
//   - note_id       : ID của note (16B)
//   - share_id      : ID của chia sẻ (sinh ngẫu nhiên)
//   - owner_id      : Alice
//   - target_user_id: Bob
//   - wrapped_dek   : gói EncryptedDekEnvelope (96B)
//   - expires_at    : thời điểm hết hạn (unix seconds)

// --- Dữ liệu "share" trả về cho Alice (để gửi cho server upload) ---
struct E2eeShare {
    std::string share_id;             // ví dụ: hex 16B
    std::uint64_t expires_at = 0;     // unix seconds
    // Gói bọc DEK (sẽ được server lưu trong bảng share_links)
    EncryptedDekEnvelope envelope;
    // Metadata để Bob biết cách giải mã
    std::string sender;               // username Alice
    std::string receiver;             // username Bob
    // note này thuộc file .enc nào
    enc::NoteId note_id{};
};

// Alice tạo share E2EE cho Bob:
//   - alice_keys     : key store của Alice (đã mở khóa)
//   - bob_bundle     : PreKeyBundle của Bob (lấy từ server, đã verify)
//   - dek            : DEK của note (32B)
//   - note_id        : ID của note
//   - share_id       : (đầu vào/ra) nếu rỗng sẽ tự sinh
//   - expires_at     : unix seconds (0 = không hết hạn)
// Trả về: E2eeShare (gói để upload lên server).
E2eeShare create_e2ee_share(
    const E2eeKeyStore& alice_keys,
    const PreKeyBundle& bob_bundle,
    std::span<const std::uint8_t> dek,
    const enc::NoteId& note_id,
    std::string_view sender, std::string_view receiver,
    std::string_view share_id, std::uint64_t expires_at);

// Bob nhận share và giải mã DEK (sau khi verify bundle & derive session):
//   - bob_keys        : key store của Bob (non-const — mở share sẽ "đốt" OPK)
//   - bundle          : PreKeyBundle của CHÍNH Bob (server trả về từ DB)
//   - share           : gói share nhận được
// Trả về: DEK 32B (để dùng giải mã file .enc)
std::vector<std::uint8_t> open_e2ee_share(
    E2eeKeyStore& bob_keys,
    const PreKeyBundle& bob_bundle,
    const E2eeShare& share);

} // namespace sn::e2ee
