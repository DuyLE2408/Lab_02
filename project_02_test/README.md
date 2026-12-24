# SecNote — Bộ Kiểm thử & Benchmark (`project_02_test`)

Thư mục kiểm thử tích hợp của hệ thống SecNote, bao gồm 10 bộ kiểm thử đơn vị/bảo mật GoogleTest (114 test cases), bộ tệp mẫu đa định dạng, kịch bản E2E CLI qua HTTPS TLS 1.3 và 4 chương trình đo hiệu năng đối chứng A/B.

## 1. Cấu trúc thư mục

```text
project_02_test/
├── unit_tests/
│   ├── test_crypto.cpp          # TV1: CSPRNG, SecureBytes, HKDF-SHA256, AES-256-GCM, KeyWrap
│   ├── test_file_crypto.cpp     # TV1: Chunked .enc round-trip, tamper/truncation/swap/replay
│   ├── test_zstd.cpp            # TV1: Adaptive Zstd Gate, decompression bomb protection
│   ├── test_storage.cpp         # TV1: Server BlobStorage (concurrency, path traversal) & LocalVault
│   ├── test_auth.cpp            # TV2: Split-Key Argon2id, Pepper, Dummy Salt, Password Policy, RateLimiter
│   ├── test_jwt.cpp             # TV2: Ed25519 JWT, alg:none/HS256 confusion, TTL RevocationCache
│   ├── test_server_auth.cpp     # TV2: HTTPS TLS 1.3 E2E Auth, SQLite WAL, Notes CRUD & Ownership
│   ├── test_e2ee.cpp            # TV3: Ed25519/X25519 Keygen, Mini-X3DH, MITM, TOFU, E2eeKeyStore
│   ├── test_e2ee_server.cpp     # TV3: E2EE HTTPS E2E (OPK batch, PreKey Bundle, Share, Replay)
│   └── test_access_control.cpp  # TV4: Stateless HMAC Pre-Filter, #key URL, 50-thread Race Test, Min-Heap Reaper
├── sample_files/
│   ├── sample_note.txt          # Văn bản UTF-8 dễ nén (kiểm chứng Adaptive Zstd)
│   ├── sample_doc.pdf           # Tài liệu PDF 1.4 hợp lệ
│   ├── sample_doc.docx          # Tài liệu OOXML ZIP hợp lệ (magic PK\x03\x04)
│   └── generate_samples.ps1     # Script sinh lại mẫu & tạo sample_50mb.bin (-Include50MB)
├── scripts/
│   ├── bench_tv1.cpp            # A/B Benchmark TV1 (Envelope, 200MB Streaming, Adaptive Zstd)
│   ├── bench_tv2.cpp            # A/B Benchmark TV2 (Ed25519 vs RS256, Split-Key Argon2id)
│   ├── bench_tv3.cpp            # A/B Benchmark TV3 (X25519 Mini-X3DH vs RSA-2048)
│   ├── bench_tv4.cpp            # A/B Benchmark TV4 (Stateless HMAC Pre-Filter, Min-Heap Reaper, Race Test)
│   ├── test_e2e_cli.ps1         # Kịch bản kiểm thử E2E toàn bộ lệnh CLI `secnote` qua HTTPS TLS 1.3
│   └── pack_submission.ps1      # Kiểm duyệt quy cách, đóng gói .zip và kiểm tra clean build
└── bench_results_tv{1,2,3,4}.md # Kết quả đo thực tế của cả 4 thành viên
```

## 2. Chạy toàn bộ kiểm thử tự động (`ctest`)

```bash
cmake -S project_02_source -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

## 3. Chạy kịch bản E2E toàn hệ thống CLI (`secnote` + `server`)

```powershell
powershell -ExecutionPolicy Bypass -File project_02_test\scripts\test_e2e_cli.ps1
```

## 4. Chạy Benchmark A/B TV4

```powershell
.\build\bench_tv4.exe
```

## 5. Đóng gói và kiểm thử Clean Build từ file `.zip`

```powershell
powershell -ExecutionPolicy Bypass -File project_02_test\scripts\pack_submission.ps1 -ArchiveName "MSSV1-MSSV2-MSSV3-MSSV4" -VerifyCleanBuild
```
