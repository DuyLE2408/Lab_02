# Ket qua benchmark TV1

- Thu muc tam: `D:/projects/bench_tmp\sn_bench_784f4d40`  |  so lan chay moi phep do (lay trung vi): 5
- Phien ban OpenSSL: OpenSSL 4.1.1 1 Dec 2026

## 1. Chia se file 50 MB cho 10 nguoi

| Phuong an | Dung luong luu tru | Tong thoi gian cho 10 luot chia se | Chi phi them cho moi nguoi nhan |
|---|---|---|---|
| Baseline: ma hoa lai, luu 10 ban ciphertext | 500.2 MB | 0.51 s | 0.05 s |
| Envelope: 1 ban ciphertext + 10 DEK da boc | 50.0 MB | 0.04 s | 0.90 us |

- Giam dung luong: **90.0%**
- Tong thoi gian 10 luot chia se nhanh hon: **11.65x**
- Moi nguoi nhan them chi ton 60 byte va khoang 0.90 us (nhanh hon ma hoa lai **57019.34x**).

## 2. Ma hoa tep 200 MB: RAM dinh va toc do

| Phuong an | RAM dinh | Thoi gian | Thong luong |
|---|---|---|---|
| Baseline: doc ca tep vao RAM + AES-256-CBC + HMAC-SHA256 | 409.3 MB | 0.75 s | 266.37 MB/s |
| Streaming 64 KB chunk + AES-256-GCM | 9.4 MB | 0.24 s | 841.95 MB/s |

- Giam RAM dinh: **97.7%**
- Toc do: **3.16x** so voi baseline

## 3. Nen Zstd: khong nen vs nen mu vs Adaptive Gate

- Tep van ban: `C:/Users/DELL/Documents/ten-file.txt`, tep PDF: `C:/Users/DELL/Documents/ten-file.pdf`

| Tep | Phuong an | Kich thuoc goc | Sau ma hoa | Giam | Thoi gian | Nen? |
|---|---|---|---|---|---|---|
| van ban | Khong nen | 15.0 MB | 15.0 MB | -0.0% | 0.01 s | khong |
| van ban | Nen mu (moi tep) | 15.0 MB | 1.6 MB | 89.2% | 0.03 s | co |
| van ban | Adaptive Gate | 15.0 MB | 1.6 MB | 89.2% | 0.03 s | co |
| | _Adaptive nhanh hon nen mu_ | | | | **1.00x** | |
| pdf | Khong nen | 15.0 MB | 15.0 MB | -0.0% | 0.01 s | khong |
| pdf | Nen mu (moi tep) | 15.0 MB | 12.2 MB | 18.9% | 0.03 s | co |
| pdf | Adaptive Gate | 15.0 MB | 12.2 MB | 18.9% | 0.03 s | co |
| | _Adaptive nhanh hon nen mu_ | | | | **1.09x** | |

## 4. Anh huong kich thuoc chunk (ma hoa 128 MB, AES-256-GCM)

| Chunk | Thoi gian | Thong luong | Overhead dung luong |
|---|---|---|---|
| 4 KB | 0.29 s | 437.39 MB/s | 0.5% |
| 16 KB | 0.18 s | 709.05 MB/s | 0.1% |
| 64 KB | 0.13 s | 959.98 MB/s | 0.0% |
| 256 KB | 0.13 s | 976.62 MB/s | 0.0% |
| 1024 KB | 0.19 s | 678.44 MB/s | 0.0% |

