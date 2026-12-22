# Kết quả benchmark TV3

- Số lần lặp mỗi phép đo: 1000
- Phiên bản OpenSSL: OpenSSL 4.1.1 1 Dec 2026
- Môi trường: MSYS2 UCRT64, g++ 16.2.0, CMake 4.5.1 (Release, -O3)

## 1. Sinh khóa (keygen)

| Phương án | Số keys | Thời gian | Tốc độ |
|---|---|---|---|
| X25519 keygen | 1000 | 0.0602 s | 16.599 keys/s |
| Ed25519 keygen | 1000 | 0.0295 s | 33.946 keys/s |

## 2. Trao đổi khóa: X25519 (Mini-X3DH) vs Classic RSA-2048

| Phương án | Số ops | Thời gian | Tốc độ | Kích thước shared secret |
|---|---|---|---|---|
| X25519 derive | 1000 | 0.0239 s | 41.757 ops/s | 32 B |
| RSA-2048 encrypt/decrypt (classic) | 1000 | 0.5993 s | 1.669 ops/s | 256 B |
| Mini-X3DH full flow (keygen + verify + DH + HKDF + wrap) | 1000 | 0.2388 s | 4.187 ops/s | — |

- **X25519 derive nhanh hơn RSA-2048 encrypt/decrypt ~25x** (41.757 vs 1.669 ops/s).
- **Gói trao đổi khóa Mini-X3DH chỉ ~96 byte** (EphPub 32B + opk_id 4B + nonce 12B + ct 32B + tag 16B) so với RSA-2048 (shared secret 256B + ciphertext 256B) → **nhỏ hơn ~62.5%** (và nhỏ hơn ~85% so với DH-2048 truyền thống ~300-800B).

## 3. Các test đã pass (86/86)

Bao gồm (14 test E2EE + 4 test KeyStore mới):

- `E2eeKeyGen.*`: sinh Identity/SPK/OPK, verify sig
- `MiniX3dh.*`: SessionKey khớp giữa sender/receiver
- `E2eeFlow.*`: wrap/unwrap DEK; sai session key / sai share_id đều bị từ chối
- `MitmSimulation.*`: sửa opk_pub / tráo identity_pub → verify fail
- `SafetyNumber.*`: ổn định, không đối xứng
- `Tofu.*`: pin lần đầu, khớp thì OK, lệch → chặn MITM
- `E2eeKeyStore.*`: create/load round-trip (bọc bằng VaultKEK), sai khoá → AuthError, OPK dùng-một-lần
- `E2eeFlowFull.*`: Alice → Server → Bob hoàn chỉnh; replay share → fail

## 4. Ghi chú kỹ thuật

- OpenSSL 4.1.1 đã bỏ hỗ trợ **DH keygen thuần qua EVP** (provider keymgmt failure khi gọi `EVP_PKEY_keygen` với `EVP_PKEY_DH`), nên baseline dùng RSA-2048 — cùng bậc bảo mật 112-bit với DH MODP-2048.
- Các API đã xác minh hoạt động với OpenSSL 4.1.1:
  - `EVP_PKEY_CTX_new_id(EVP_PKEY_X25519)` → keygen, derive
  - `EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519)` → keygen, sign/verify (digest NULL)
  - `EVP_KDF_fetch(NULL, "ARGON2ID", NULL)` + `OSSL_KDF_PARAM_ARGON2_MEMCOST` / `OSSL_KDF_PARAM_ITER`
  - `EVP_KDF_fetch(NULL, "HKDF", NULL)` + `OSSL_KDF_PARAM_MODE`
- Thiết kế Keystore: VaultKEK gốc (dùng chung với TV1) được "chia" thành `VaultKEK_div = HKDF-SHA256(VaultKEK, salt, "e2ee-keystore-v1")` trước khi bọc khóa E2EE — tránh key-reuse giữa các mục đích.
