# Ket qua benchmark TV2

- Phien ban OpenSSL: OpenSSL 4.1.1 1 Dec 2026
- So luong CPU (hardware_concurrency): 20

## 1. Xac thuc 10000 JWT: RS256 (RSA-2048) vs Ed25519 (EdDSA)

| Phuong an | Kich thuoc token | Sign 10.000 JWT | Verify 10.000 JWT |
|---|---|---|---|
| Baseline: JWT RS256 (RSA-2048) | 532 B | 12872.64 ms | 428.86 ms |
| Optimized: Stateless Ed25519 JWT + TTL Revocation | 276 B | 438.90 ms | 1046.65 ms |

- Giam kich thuoc token: **48.12%**
- Toc do Sign nhanh hon: **29.33x**
- Toc do Verify (kem kiem tra RevocationCache tren RAM): **0.41x** so voi RS256

## 2. Dang nhap dong thoi 20 user: Server-only Argon2id vs Split-Key

| Phuong an | Cau hinh Server Argon2id | Tong thoi gian (20 user) | Throughput Server |
|---|---|---|---|
| Baseline: Server ganh toan bo Argon2id | 64 MiB, t=3, p=1 | 706.25 ms | 28.32 logins/s |
| Optimized: Split-Key (Client 64 MiB + Server 16 MiB + Pepper) | 16 MiB, t=2, p=1 | 127.01 ms | 157.47 logins/s |

- Tang throughput Server: **5.56x** (giam 75% RAM Argon2id moi request tren Server va dat Zero-Knowledge)
