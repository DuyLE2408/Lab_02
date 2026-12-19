# Ket qua benchmark TV1

- Thu muc tam: `D:/projects/bench_tmp\sn_bench_65c385be`  |  so lan chay moi phep do (lay trung vi): 5
- Phien ban OpenSSL: OpenSSL 4.1.1 1 Dec 2026

## 1. Chia se file 50 MB cho 10 nguoi

| Phuong an | Dung luong luu tru | Tong thoi gian cho 10 luot chia se | Chi phi them cho moi nguoi nhan |
|---|---|---|---|
| Baseline: ma hoa lai, luu 10 ban ciphertext | 500.2 MB | 0.52 s | 0.05 s |
| Envelope: 1 ban ciphertext + 10 DEK da boc | 50.0 MB | 0.04 s | 0.87 us |

- Giam dung luong: **90.0%**
- Tong thoi gian 10 luot chia se nhanh hon: **11.79x**
- Moi nguoi nhan them chi ton 60 byte va khoang 0.87 us (nhanh hon ma hoa lai **59209.52x**).

## 2. Ma hoa tep 200 MB: RAM dinh va toc do

| Phuong an | RAM dinh | Thoi gian | Thong luong |
|---|---|---|---|
| Baseline: doc ca tep vao RAM + AES-256-CBC + HMAC-SHA256 | 409.2 MB | 0.90 s | 222.62 MB/s |
| Streaming 64 KB chunk + AES-256-GCM | 9.4 MB | 0.33 s | 611.40 MB/s |

- Giam RAM dinh: **97.7%**
- Toc do: **2.75x** so voi baseline

## 3. Nen Zstd: khong nen vs nen mu vs Adaptive Gate

- Tep van ban: `C:/Users/DELL/Documents/ten-file.txt`, tep PDF: `C:/Users/DELL/Documents/ten-file.pdf`

| Tep | Phuong an | Kich thuoc goc | Sau ma hoa | Giam | Thoi gian | Nen? |
|---|---|---|---|---|---|---|
| van ban | Khong nen | 15.0 MB | 15.0 MB | -0.0% | 0.04 s | khong |
| van ban | Nen mu (moi tep) | 15.0 MB | 1.6 MB | 89.2% | 0.09 s | co |
| van ban | Adaptive Gate | 15.0 MB | 1.6 MB | 89.2% | 0.10 s | co |
| | _Adaptive nhanh hon nen mu_ | | | | **0.86x** | |
| pdf | Khong nen | 15.0 MB | 15.0 MB | -0.0% | 0.06 s | khong |
| pdf | Nen mu (moi tep) | 15.0 MB | 12.2 MB | 18.9% | 0.15 s | co |
| pdf | Adaptive Gate | 15.0 MB | 15.0 MB | -0.0% | 0.07 s | khong |
| | _Adaptive nhanh hon nen mu_ | | | | **2.29x** | |

## 4. Anh huong kich thuoc chunk (ma hoa 128 MB, AES-256-GCM)

| Chunk | Thoi gian | Thong luong | Overhead dung luong |
|---|---|---|---|
| 4 KB | 1.32 s | 96.64 MB/s | 0.5% |
| 16 KB | 0.60 s | 214.85 MB/s | 0.1% |
| 64 KB | 0.36 s | 353.38 MB/s | 0.0% |
| 256 KB | 0.34 s | 378.67 MB/s | 0.0% |
| 1024 KB | 0.48 s | 266.22 MB/s | 0.0% |

