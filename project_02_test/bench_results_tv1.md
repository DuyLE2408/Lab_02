# Ket qua benchmark TV1

- Thu muc tam: `D:/projects/bench_tmp\sn_bench_31795cd2`  |  so lan chay moi phep do (lay trung vi): 5
- Phien ban OpenSSL: OpenSSL 4.1.1 1 Dec 2026

## 1. Chia se file 50 MB cho 10 nguoi

| Phuong an | Dung luong luu tru | Tong thoi gian cho 10 luot chia se | Chi phi them cho moi nguoi nhan |
|---|---|---|---|
| Baseline: ma hoa lai, luu 10 ban ciphertext | 500.2 MB | 0.49 s | 0.05 s |
| Envelope: 1 ban ciphertext + 10 DEK da boc | 50.0 MB | 0.04 s | 0.95 us |

- Giam dung luong: **90.0%**
- Tong thoi gian 10 luot chia se nhanh hon: **11.36x**
- Moi nguoi nhan them chi ton 60 byte va khoang 0.95 us (nhanh hon ma hoa lai **52040.13x**).

## 2. Ma hoa tep 200 MB: RAM dinh va toc do

| Phuong an | RAM dinh | Thoi gian | Thong luong |
|---|---|---|---|
| Baseline: doc ca tep vao RAM + AES-256-CBC + HMAC-SHA256 | 409.3 MB | 0.83 s | 240.31 MB/s |
| Streaming 64 KB chunk + AES-256-GCM | 9.4 MB | 0.34 s | 584.05 MB/s |

- Giam RAM dinh: **97.7%**
- Toc do: **2.43x** so voi baseline

## 3. Nen Zstd: khong nen vs nen mu vs Adaptive Gate

- Tep van ban: `C:/Users/DELL/Documents/ten-file.txt`, tep PDF: `C:/Users/DELL/Documents/ten-file.pdf`

| Tep | Phuong an | Kich thuoc goc | Sau ma hoa | Giam | Thoi gian | Nen? |
|---|---|---|---|---|---|---|
| van ban | Khong nen | 15.0 MB | 15.0 MB | -0.0% | 0.02 s | khong |
| van ban | Nen mu (moi tep) | 15.0 MB | 1.6 MB | 89.2% | 0.03 s | co |
| van ban | Adaptive Gate | 15.0 MB | 1.6 MB | 89.2% | 0.04 s | co |
| | _Adaptive nhanh hon nen mu_ | | | | **0.96x** | |
| pdf | Khong nen | 15.0 MB | 15.0 MB | -0.0% | 0.02 s | khong |
| pdf | Nen mu (moi tep) | 15.0 MB | 12.2 MB | 18.9% | 0.04 s | co |
| pdf | Adaptive Gate | 15.0 MB | 12.2 MB | 18.9% | 0.03 s | co |
| | _Adaptive nhanh hon nen mu_ | | | | **1.12x** | |
| da nen san (.docx) | Khong nen | 15.0 MB | 15.0 MB | -0.0% | 0.02 s | khong |
| da nen san (.docx) | Nen mu (moi tep) | 15.0 MB | 15.0 MB | 0.2% | 0.03 s | co |
| da nen san (.docx) | Adaptive Gate | 15.0 MB | 15.0 MB | -0.0% | 0.02 s | khong |
| | _Adaptive nhanh hon nen mu_ | | | | **1.68x** | |

## 4. Anh huong kich thuoc chunk (ma hoa 128 MB, AES-256-GCM)

| Chunk | Thoi gian | Thong luong | Overhead dung luong |
|---|---|---|---|
| 4 KB | 0.34 s | 378.17 MB/s | 0.5% |
| 16 KB | 0.18 s | 727.72 MB/s | 0.1% |
| 64 KB | 0.13 s | 972.00 MB/s | 0.0% |
| 256 KB | 0.12 s | 1080.62 MB/s | 0.0% |
| 1024 KB | 0.20 s | 642.81 MB/s | 0.0% |

