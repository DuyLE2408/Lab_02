# SecNote — Ứng dụng Chia sẻ Ghi chú Bảo mật (Zero-Knowledge & E2EE)

**SecNote** là ứng dụng chia sẻ ghi chú và tập tin bảo mật viết bằng **C++20** trên nền **OpenSSL EVP API**, vận hành theo mô hình **Zero-Knowledge Client-Server** qua **HTTPS TLS 1.3**. Mọi dữ liệu bản rõ, khóa giải mã ghi chú (`DEK`), khóa tổng (`VaultKEK`), khóa riêng E2EE và khóa đường link tạm thời (`#url_key`) đều chỉ được xử lý phía Client.

### Tính năng chính
- **Mã hóa phía Client cho mọi định dạng tệp** (`.txt`, `.pdf`, `.docx`, nhị phân dung lượng lớn): AES-256-GCM streaming theo khối 64 KB, Counter Nonce + AAD chống cắt đuôi/đảo khối, Envelope Encryption (không mã hóa lại khi chia sẻ), cổng nén thích ứng Zstd và khóa bộ nhớ RAII `SecureBytes` (`VirtualLock` + `OPENSSL_cleanse`).
- **Xác thực Zero-Knowledge & Phiên không trạng thái**: Split-Key Argon2id (Client 64 MiB / Server 16 MiB + Salt + Server Pepper tách ngoài CSDL), chống dò tài khoản (Dummy Salt + Dummy Argon2id), Ed25519 JWT kèm TTL Revocation Cache trên RAM, Refresh Token Rotation và Token-Bucket Rate Limiter.
- **Chia sẻ mã hóa đầu-cuối (E2EE Mini-X3DH)**: Trao đổi khóa bất đồng bộ bằng X25519 + chữ ký Ed25519 + lô 20 One-Time PreKeys (đốt OPK sau khi mở — Async PFS), ghim khóa TOFU và đối chiếu Safety Number 60 chữ số chống Server MITM.
- **URL tạm thời & Kiểm soát truy cập theo thời gian**: Zero-Knowledge Fragment URL (`#url_key`), bộ lọc chữ ký HMAC-SHA256 không trạng thái `O(1)` trên RAM, giới hạn lượt xem nguyên tử (`UPDATE ... RETURNING`, hỗ trợ *Burn-after-reading*), tùy chọn yêu cầu đăng nhập (`--require-auth`), thu hồi tức thì (`revoke`) và tiến trình nền Min-Heap Reaper tự Crypto-Shredding & dọn tệp `.enc` mồ côi.

### Nhóm thực hiện — Nhóm 13 (HCMUS)
| MSSV | Họ và tên | Phụ trách chính |
| :--- | :--- | :--- |
| `24127124` | Lê Quí Thịnh | Mật mã lõi (`libcrypto_core`), định dạng `.enc`, Zstd, Vault & Blob Storage |
| `24127380` | Nguyễn Xuân Hoàng | Server HTTPS TLS 1.3, Split-Key Argon2id, Ed25519 JWT & SQLite3 WAL |
| `24127350` | Lê Trần Khánh Duy | E2EE Mini-X3DH, quản lý khóa 3 tầng, TOFU Pinning & Safety Number |
| `24127349` | Nguyễn Quốc Dương | Temporary URL Engine, Atomic Access Control, Min-Heap Reaper, CLI & QA |

---

## 0. Chạy nhanh 1 cú nhấp (Khuyên dùng trên Windows)

Để không phải thiết lập `PATH`, `NOTE_SERVER_PEPPER`, chứng chỉ TLS hay gõ lại các lệnh dài, chỉ cần **nhấp đúp [run.bat](run.bat)** (hoặc chạy `.\run.ps1` trong PowerShell):

- Tự động nạp MSYS2 UCRT64 vào `PATH`, sinh chứng chỉ `certs/` nếu chưa có, biên dịch nếu thiếu `build/` và tự lưu `NOTE_SERVER_PEPPER` vào tệp `.env` cục bộ.
- Mở **menu chọn bằng phím số** cho toàn bộ tính năng: bật/tắt Server nền, đăng ký/đăng nhập/chuyển nhanh tài khoản (không cần gõ `--data-dir`), tải tệp mẫu hoặc tệp bất kỳ, chọn ghi chú/chia sẻ theo STT (không cần copy `note_id` 32 ký tự), tạo & tự copy Temporary URL vào Clipboard, chia sẻ/mở E2EE, chạy toàn bộ kiểm thử và benchmark.

Các lệnh tắt 1 dòng hỗ trợ sẵn:
```powershell
.\run.bat               # Mở menu điều khiển tương tác
.\run.bat -Mode demo    # Chạy tự động 11 kịch bản CLI E2E qua HTTPS TLS 1.3
.\run.bat -Mode test    # Chạy toàn bộ 114 kiểm thử GoogleTest (CTest)
.\run.bat -Mode server  # Chạy thẳng SecNote Server (tự lo certs, build và Pepper)
.\run.bat -Mode bench   # Chạy cả 4 chương trình Benchmark A/B
.\run.bat -Mode build   # Biên dịch lại mã nguồn (Release)
```

---

## 1. Cấu trúc thư mục

```text
Lab_02/
├── README.md                   # Hướng dẫn cài đặt, biên dịch và sử dụng SecNote
├── run.bat / run.ps1           # Trình điều khiển nhanh 1 cú nhấp trên Windows
├── project_02_source/          # Mã nguồn C++20, CMakeLists.txt và script sinh chứng chỉ TLS
│   ├── CMakeLists.txt
│   ├── include/                # Header dùng chung (common/) và máy chủ (server/)
│   ├── src/                    # Cài đặt common/, server/ và client/ (CLI secnote)
│   ├── third_party/httplib.h   # cpp-httplib v0.18.7 (hỗ trợ OpenSSL TLS 1.3)
│   └── scripts/                # gen_certs.ps1 (Windows), gen_certs.sh (Linux/MSYS2)
├── project_02_test/            # Bộ kiểm thử GoogleTest, kịch bản E2E, tệp mẫu và benchmark
│   ├── unit_tests/             # 10 tệp test (114 test cases)
│   ├── sample_files/           # sample_note.txt, sample_doc.pdf, sample_doc.docx, generate_samples.ps1
│   ├── scripts/                # bench_tv1..4.cpp, test_e2e_cli.ps1, pack_submission.ps1
│   └── bench_results_tv1..4.md # Số liệu đo đối chứng thực nghiệm
└── project_02_report/          # Báo cáo học thuật PDF (Lab02_Report.pdf)
```

---

## 2. Yêu cầu môi trường & Cài đặt phụ thuộc

Hệ thống yêu cầu trình biên dịch hỗ trợ **C++20** (`GCC 14+` / `16+`), **CMake 3.22+**, **Ninja**, **OpenSSL 3.4+** (đã kiểm chứng trên OpenSSL 4.1.1), **SQLite3**, **libzstd**, **nlohmann/json** và **GoogleTest**.

### Trên Windows (MSYS2 UCRT64 — khuyến nghị)
Mở terminal **MSYS2 UCRT64** và cài đặt trọn bộ thư viện:

```bash
pacman -S --needed \
  mingw-w64-ucrt-x86_64-gcc \
  mingw-w64-ucrt-x86_64-cmake \
  mingw-w64-ucrt-x86_64-ninja \
  mingw-w64-ucrt-x86_64-openssl \
  mingw-w64-ucrt-x86_64-sqlite3 \
  mingw-w64-ucrt-x86_64-zstd \
  mingw-w64-ucrt-x86_64-nlohmann-json \
  mingw-w64-ucrt-x86_64-gtest
```

Nếu chạy từ PowerShell, đảm bảo đường dẫn `ucrt64\bin` (ví dụ `C:\msys64\ucrt64\bin` hoặc `D:\msys2\ucrt64\bin`) đã có trong biến `PATH`.

### Trên Linux (Ubuntu / Debian)
```bash
sudo apt update
sudo apt install -y g++ cmake ninja-build libssl-dev libsqlite3-dev \
  libzstd-dev nlohmann-json3-dev libgtest-dev openssl
```

---

## 3. Biên dịch từ mã nguồn

Từ thư mục gốc `Lab_02/`, chạy:

```bash
cmake -S project_02_source -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

Sau khi biên dịch xong, thư mục `build/` chứa các chương trình chính:
- `server.exe` (hoặc `./build/server` trên Linux): Máy chủ HTTPS TLS 1.3.
- `secnote.exe` (hoặc `./build/secnote` trên Linux): Ứng dụng dòng lệnh (Client CLI).
- `tests_crypto`, `tests_auth_and_server`, `tests_tv4`: 3 bộ kiểm thử tự động GoogleTest.
- `bench_tv1` .. `bench_tv4`: 4 chương trình đo hiệu năng đối chứng A/B.

---

## 4. Khởi chạy SecNote Server (HTTPS TLS 1.3)

### Bước 1: Sinh chứng chỉ Root CA và chứng chỉ Server nội bộ

**Windows (PowerShell):**
```powershell
powershell -ExecutionPolicy Bypass -File project_02_source/scripts/gen_certs.ps1
```

**Linux / MSYS2 Bash:**
```bash
bash project_02_source/scripts/gen_certs.sh
```

Lệnh trên tạo thư mục `certs/` gồm `ca.crt` (Root CA để Client xác thực), `server.crt` và `server.key` (mặc định có SAN `DNS:localhost,IP:127.0.0.1`).  
Nếu triển khai trong mạng LAN (ví dụ máy chủ ở IP `192.168.1.10`), truyền thêm SAN:
```powershell
powershell -ExecutionPolicy Bypass -File project_02_source/scripts/gen_certs.ps1 -ExtraSan "IP:192.168.1.10"
```

### Bước 2: Thiết lập khóa bí mật Pepper và chạy Server

Server bắt buộc nhận khóa `NOTE_SERVER_PEPPER` dài **32 byte (64 ký tự hex)** qua biến môi trường (tách khỏi tệp CSDL SQLite). Có thể truyền thêm `NOTE_JWT_SEED` (64 ký tự hex) nếu muốn giữ nguyên khóa ký Ed25519 JWT giữa các lần khởi động lại.

**Windows (PowerShell):**
```powershell
$env:NOTE_SERVER_PEPPER = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
.\build\server.exe --host 127.0.0.1 --port 8443 --cert certs/server.crt --key certs/server.key
```

**Linux / MSYS2 Bash:**
```bash
export NOTE_SERVER_PEPPER="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
./build/server --host 127.0.0.1 --port 8443 --cert certs/server.crt --key certs/server.key
```

**Các tham số tùy chọn của `server`:**
| Tham số | Mặc định | Mô tả |
| :--- | :--- | :--- |
| `--host <ip>` | `127.0.0.1` | Địa chỉ lắng nghe (dùng `0.0.0.0` nếu mở cho LAN) |
| `--port <port>` | `8443` | Cổng HTTPS TLS 1.3 |
| `--cert <path>` | `certs/server.crt` | Đường dẫn chứng chỉ TLS của Server |
| `--key <path>` | `certs/server.key` | Đường dẫn khóa riêng TLS của Server |
| `--db <path>` | `data/secnote.db` | Đường dẫn tệp cơ sở dữ liệu SQLite3 |
| `--blobs <dir>` | `data/blobs` | Thư mục lưu các tệp mã hóa `.enc` |

---

## 5. Hướng dẫn sử dụng Client CLI (`secnote`)

Mở một cửa sổ terminal mới (giữ Server đang chạy). Mặc định `secnote` kết nối tới `https://localhost:8443`, xác thực TLS bằng `certs/ca.crt` và lưu phiên/kho cục bộ trong thư mục `.secnote/`.

> **Mẹo thử nghiệm nhiều tài khoản trên cùng một máy:** Truyền `--data-dir <thư_mục>` riêng cho từng người dùng (ví dụ `--data-dir .alice` cho Alice và `--data-dir .bob` cho Bob) để tách biệt phiên đăng nhập, `LocalVault`, `E2eeKeyStore` và `known_hosts.json`.

### Kịch bản 1: Đăng ký, tải lên, tải xuống và xóa ghi chú

```powershell
# 1. Đăng ký tài khoản (tự tạo khóa E2EE 3 tầng + nạp 20 One-Time PreKeys)
#    Mật khẩu sẽ được hỏi ẩn trên terminal (yêu cầu >= 10 ký tự gồm chữ hoa, thường, số, ký tự đặc biệt)
.\build\secnote.exe register alice --data-dir .alice

# 2. Đăng nhập (tách khóa Split-Key Argon2id, lưu cặp Ed25519 JWT vào .alice/session.json)
.\build\secnote.exe login alice --data-dir .alice

# 3. Mã hóa phía Client (AES-256-GCM + Adaptive Zstd) và tải lên Server với thời hạn 24 giờ
.\build\secnote.exe upload project_02_test/sample_files/sample_note.txt --ttl 24h --data-dir .alice
# -> Ghi nhận <note_id> (32 ký tự hex) in ra trên màn hình

# 4. Liệt kê các ghi chú của mình trên Server
.\build\secnote.exe list --data-dir .alice

# 5. Tải xuống và giải mã xác thực từng khối về tệp gốc
.\build\secnote.exe download <note_id> -o recovered_note.txt --data-dir .alice

# 6. Xóa ghi chú (Crypto-Shredding khóa DEK + thu hồi mọi share + xóa tệp .enc)
.\build\secnote.exe delete <note_id> --data-dir .alice

# 7. Đăng xuất (thu hồi tức thì JWT trên RAM Server và xóa session cục bộ)
.\build\secnote.exe logout --data-dir .alice
```

### Kịch bản 2: Chia sẻ qua Temporary URL (`#url_key`)

```powershell
# A. Tạo liên kết công khai tự hủy sau 1 lượt xem (Burn-after-reading), hết hạn sau 10 phút:
.\build\secnote.exe share-url <note_id> --ttl 10m --max-views 1 --data-dir .alice
# -> Trả về URL dạng: https://localhost:8443/s/<share_id>.<exp>.<flags>.<hmac>#<url_key>
#    Lưu ý: Phần #<url_key> không bao giờ được gửi lên Server.

# B. Bất kỳ ai có đường link đều có thể mở (không cần đăng nhập):
.\build\secnote.exe open "https://localhost:8443/s/...#<url_key>" -o opened_public.txt
# -> Mở lại lần thứ 2 sẽ bị từ chối (410 Gone) vì khóa đã bị Crypto-Shredded.

# C. Tạo liên kết yêu cầu người nhận phải đăng nhập mới mở được:
.\build\secnote.exe share-url <note_id> --ttl 1h --max-views 3 --require-auth --data-dir .alice

# Người nhận (Bob đã đăng nhập) mở liên kết có xác thực:
.\build\secnote.exe open "https://localhost:8443/s/...#<url_key>" -o opened_auth.txt --data-dir .bob

# D. Quản lý và thu hồi liên kết trước hạn:
.\build\secnote.exe shares-list --data-dir .alice
.\build\secnote.exe revoke <share_id> --data-dir .alice
```

*Định dạng hỗ trợ của `--ttl`: giây (`30s` hoặc `30`), phút (`10m`), giờ (`24h`), ngày (`7d`). Đặt `--max-views 0` nếu không giới hạn số lượt xem trong thời gian còn hạn.*

### Kịch bản 3: Chia sẻ mã hóa đầu-cuối (E2EE Mini-X3DH giữa Alice và Bob)

```powershell
# 1. Bob đăng ký & đăng nhập (để nạp PreKey Bundle và 20 OPK lên Server)
.\build\secnote.exe register bob --data-dir .bob
.\build\secnote.exe login bob --data-dir .bob

# 2. Alice xác minh danh tính Bob (hiển thị Safety Number 60 chữ số và ghim khóa TOFU, không đốt OPK)
.\build\secnote.exe verify-key bob --pin --data-dir .alice

# 3. Alice chia sẻ ghi chú trực tiếp cho Bob (kể cả khi Bob đang offline)
.\build\secnote.exe share-user <note_id> --to bob --ttl 1h --data-dir .alice

# 4. Bob kiểm tra danh sách ghi chú E2EE nhận được và mở giải mã
.\build\secnote.exe open --list --data-dir .bob
.\build\secnote.exe open --share-id <share_id> -o decrypted_from_alice.txt --data-dir .bob
# -> Sau khi giải mã thành công, One-Time PreKey tương ứng bị xóa vĩnh viễn khỏi keystore của Bob (PFS).
```

### Kịch bản 4: Quản lý kho lưu trữ mã hóa cục bộ (`LocalVault`)

```powershell
.\build\secnote.exe vault add project_02_test/sample_files/sample_doc.pdf --data-dir .alice
.\build\secnote.exe vault list --data-dir .alice
.\build\secnote.exe vault extract <note_id> -o extracted.pdf --data-dir .alice
.\build\secnote.exe vault upload <note_id> --data-dir .alice
.\build\secnote.exe vault remove <note_id> --data-dir .alice
```

### Các tùy chọn toàn cục hay dùng của `secnote`
| Tùy chọn | Mặc định | Ý nghĩa |
| :--- | :--- | :--- |
| `--host <host>` | `localhost` | Địa chỉ Server (khuyến nghị giữ `localhost` trên Windows MinGW) |
| `--port <port>` | `8443` | Cổng HTTPS của Server |
| `--ca-cert <path>` | `certs/ca.crt` | Chứng chỉ Root CA để xác thực TLS Server |
| `--data-dir <dir>` | `.secnote` | Thư mục lưu `session.json`, `vault/`, `keystore/`, `known_hosts.json` |
| `--password <pw>` | *(hỏi ẩn)* | Truyền mật khẩu trực tiếp (chỉ nên dùng cho script tự động) |
| `--fast-kdf` | *(tắt)* | Giảm tham số Argon2id phía Client khi chạy test nhanh |

---

## 6. Kiểm thử tự động, Benchmark và Đóng gói

### Chạy toàn bộ 114 kiểm thử GoogleTest (CTest)
```bash
ctest --test-dir build --output-on-failure
```
Gồm 3 bộ: `crypto` (86 tests — TV1 & TV3), `auth_and_server` (19 tests — TV2 & TV3), `access_control` (9 tests — TV4, bao gồm Race Test 50 luồng và Min-Heap Reaper).

### Chạy kiểm thử End-to-End thực tế qua HTTPS TLS 1.3 (11 kịch bản CLI)
```powershell
powershell -ExecutionPolicy Bypass -File project_02_test/scripts/test_e2e_cli.ps1
```
Script tự sinh chứng chỉ tạm, khởi chạy `server.exe`, chạy tuần tự 11 kịch bản giữa Alice, Bob và khách ẩn danh, kiểm tra khớp mã băm SHA-256 rồi tự dọn dẹp tiến trình.

### Chạy các chương trình đo hiệu năng (Benchmark A/B)
```powershell
.\build\bench_tv1.exe   # Envelope Encryption, 200MB Streaming AES-GCM, Adaptive Zstd
.\build\bench_tv2.exe   # Ed25519 vs RS256 (10k JWT), 20 Concurrent Split-Key Logins
.\build\bench_tv3.exe   # X25519 Mini-X3DH vs RSA-2048 (1k Key Exchanges)
.\build\bench_tv4.exe   # Stateless HMAC Pre-Filter, Min-Heap Reaper, 50-Thread Race Test
```

### Sinh lại tệp mẫu (kèm tệp 50 MB) & Đóng gói kiểm thử Clean Build
```powershell
# Tùy chọn tạo thêm sample_50mb.bin để thử nghiệm streaming dung lượng lớn:
powershell -ExecutionPolicy Bypass -File project_02_test/sample_files/generate_samples.ps1 -Include50MB

# Đóng gói bài nộp sạch (.zip), tự động giải nén sang thư mục tạm, build lại và chạy CTest:
powershell -ExecutionPolicy Bypass -File project_02_test/scripts/pack_submission.ps1 `
  -ArchiveName "24127124-24127349-24127350-24127380" -VerifyCleanBuild
```

---

## 7. Xử lý sự cố thường gặp

- **Hỏi `Password (to unlock vault):` khi `upload` / `download` / `share-url` và không hiện ký tự lúc gõ**: Đây là cơ chế Zero-Knowledge — `session.json` không lưu mật khẩu hay `VaultKEK` trên đĩa nên Client cần nhập lại mật khẩu tài khoản để mở khóa kho cục bộ trên RAM, đồng thời ẩn hoàn toàn ký tự nhập (không hiện `*`) để tránh lộ độ dài mật khẩu. Hãy gõ đúng mật khẩu tài khoản rồi nhấn **Enter**.
- **`Missing required environment variable: NOTE_SERVER_PEPPER`**: Chưa thiết lập khóa Pepper trước khi chạy `server.exe`. Cần gán chuỗi đúng 64 ký tự hex (32 byte) cho `NOTE_SERVER_PEPPER`.
- **Lỗi xác thực TLS khi truyền `--host 127.0.0.1` trên Windows MinGW**: Phiên bản `cpp-httplib` trên MinGW không bật nhánh kiểm tra IP-SAN cho địa chỉ IP thuần; hãy giữ mặc định `--host localhost` (đã có trong SAN `DNS:localhost` của `certs/server.crt`).
- **Lỗi thiếu DLL (`libcrypto-*.dll`, `libsqlite3-0.dll`, `libzstd.dll`) khi chạy từ PowerShell**: Thêm thư mục `ucrt64\bin` của MSYS2 vào `PATH` hiện tại:
  ```powershell
  $env:PATH = "D:\msys2\ucrt64\bin;$env:PATH"
  ```
- **Lỗi `429 Too Many Requests` khi thử nhập sai mật khẩu nhiều lần**: Token-Bucket Rate Limiter đang kích hoạt chống brute-force; chờ theo thời gian `Retry-After` rồi thử lại.
