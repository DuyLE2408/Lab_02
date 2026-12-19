#pragma once
// Nen Zstd theo luong + "Adaptive Compression Gate" (TV1).
// Nen LUON dien ra TRUOC ma hoa (ma hoa xong du lieu khong nen duoc nua).
#include <zstd.h>
#include <cstdint>
#include <istream>
#include <ostream>
#include <span>
#include <streambuf>
#include <vector>

namespace sn {

// ---------------- Adaptive Gate ----------------
struct GateResult {
    bool compress = false;
    const char* reason = "";
    double sample_ratio = 1.0;   // compressed/original cua mau dau (neu da nen thu)
};
// `head` = toi da ~4 KB dau tep. Bo qua nen neu:
//   (1) magic bytes cua dinh dang da nen san (PDF, ZIP/DOCX/XLSX, PNG, JPEG, gzip, ...), hoac
//   (2) nen thu mau khong giam du `min_gain` (mac dinh 10%).
GateResult adaptive_gate(std::span<const std::uint8_t> head, double min_gain = 0.10, int level = 3);

// Ban doc theo tep: chi quyet dinh "da nen san" bang magic voi cac dinh dang CHAC CHAN da nen
// (ZIP/DOCX, PNG, JPEG, gzip, MP4...). Voi cac tep con lai (ke ca PDF) nen thu mau o 4 vi tri
// (1/8, 3/8, 5/8, 7/8 cua tep) vi noi dung co the tron lan phan co cau truc de nen va phan da nen.
// Tra ve vi tri doc ve 0.
GateResult adaptive_gate_stream(std::istream& in, std::uint64_t size, double min_gain = 0.10, int level = 3);

inline constexpr std::size_t kGateSampleBytes = 4096;
inline constexpr std::uint64_t kDefaultMaxDecompressed = 4ull << 30;   // tran 4 GiB: chong decompression bomb

// ---------------- Streambuf nen (doc tu istream nguon) ----------------
// Dung: ZstdCompressBuf cb(src); std::istream cin(&cb); roi doc tu `cin`.
class ZstdCompressBuf : public std::streambuf {
public:
    explicit ZstdCompressBuf(std::istream& src, int level = 3);
    ~ZstdCompressBuf() override;
    ZstdCompressBuf(const ZstdCompressBuf&) = delete;
    ZstdCompressBuf& operator=(const ZstdCompressBuf&) = delete;
    std::uint64_t bytes_in() const noexcept { return bytes_in_; }

protected:
    int_type underflow() override;

private:
    std::istream& src_;
    ZSTD_CCtx* cctx_;
    std::vector<char> in_, out_;
    ZSTD_inBuffer ib_{nullptr, 0, 0};
    bool src_done_ = false, finished_ = false;
    std::uint64_t bytes_in_ = 0;
};

// ---------------- Streambuf giai nen (ghi vao ostream dich) ----------------
// Dung: ZstdDecompressBuf db(dst, max); std::ostream o(&db); o.exceptions(std::ios::badbit);
//       ... ghi vao `o` ...; db.finish();  // finish() xac nhan khung nen day du
class ZstdDecompressBuf : public std::streambuf {
public:
    explicit ZstdDecompressBuf(std::ostream& dst, std::uint64_t max_output = kDefaultMaxDecompressed);
    ~ZstdDecompressBuf() override;
    ZstdDecompressBuf(const ZstdDecompressBuf&) = delete;
    ZstdDecompressBuf& operator=(const ZstdDecompressBuf&) = delete;
    void finish();   // nem enc::FormatError neu luong nen bi cat / chua ket thuc
    std::uint64_t bytes_out() const noexcept { return total_; }

protected:
    std::streamsize xsputn(const char* s, std::streamsize n) override;
    int_type overflow(int_type c) override;
    int sync() override;

private:
    void feed(const char* p, std::size_t n);
    std::ostream& dst_;
    ZSTD_DCtx* dctx_;
    std::vector<char> out_;
    std::uint64_t max_, total_ = 0;
    bool frame_done_ = false, got_any_ = false;
};

} // namespace sn
