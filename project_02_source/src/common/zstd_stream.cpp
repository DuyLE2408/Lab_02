#include "common/zstd_stream.hpp"
#include <algorithm>
#include <cstring>
#include <stdexcept>
#include "common/enc_format.hpp"

namespace sn {

namespace {
bool starts_with(std::span<const std::uint8_t> d, std::initializer_list<std::uint8_t> m,
                 std::size_t off = 0) {
    if (d.size() < off + m.size()) return false;
    return std::equal(m.begin(), m.end(), d.begin() + static_cast<std::ptrdiff_t>(off));
}
[[noreturn]] void zerr(const char* what, std::size_t code) {
    throw std::runtime_error(std::string(what) + ": " + ZSTD_getErrorName(code));
}
}

namespace {

struct Magic { std::initializer_list<std::uint8_t> m; std::size_t off; const char* name; bool definite; };
// definite = true  : dinh dang luon da nen -> bo qua ngay.
// definite = false : chi la goi y (PDF co the co nhieu phan van ban) -> van phai nen thu mau.
const Magic kMagics[] = {
    {{'%', 'P', 'D', 'F'}, 0, "PDF", false},
    {{'P', 'K', 0x03, 0x04}, 0, "ZIP/DOCX/XLSX/PPTX", true},
    {{0x89, 'P', 'N', 'G'}, 0, "PNG", true},
    {{0xFF, 0xD8, 0xFF}, 0, "JPEG", true},
    {{0x1F, 0x8B}, 0, "gzip", true},
    {{0x28, 0xB5, 0x2F, 0xFD}, 0, "zstd", true},
    {{'B', 'Z', 'h'}, 0, "bzip2", true},
    {{0xFD, '7', 'z', 'X', 'Z', 0x00}, 0, "xz", true},
    {{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}, 0, "7z", true},
    {{'R', 'a', 'r', '!'}, 0, "rar", true},
    {{'f', 't', 'y', 'p'}, 4, "MP4/MOV", true},
    {{'O', 'g', 'g', 'S'}, 0, "Ogg", true},
    {{'I', 'D', '3'}, 0, "MP3", true},
};

const Magic* match_magic(std::span<const std::uint8_t> head) {
    for (const auto& k : kMagics)
        if (starts_with(head, k.m, k.off)) return &k;
    return nullptr;
}

// Nen thu cac mau, tra ve (tong goc, tong sau nen).
bool sample_ratio(const std::vector<std::vector<std::uint8_t>>& samples, int level, double& ratio) {
    std::size_t orig = 0, comp = 0;
    for (const auto& s : samples) {
        if (s.empty()) continue;
        std::vector<std::uint8_t> buf(ZSTD_compressBound(s.size()));
        const std::size_t c = ZSTD_compress(buf.data(), buf.size(), s.data(), s.size(), level);
        if (ZSTD_isError(c)) return false;
        orig += s.size();
        comp += c;
    }
    if (orig == 0) return false;
    ratio = static_cast<double>(comp) / static_cast<double>(orig);
    return true;
}

GateResult decide(std::span<const std::uint8_t> head, const std::vector<std::vector<std::uint8_t>>& samples,
                  double min_gain, int level) {
    GateResult r;
    if (head.empty()) { r.reason = "empty file"; return r; }
    if (const Magic* k = match_magic(head); k && k->definite) { r.reason = k->name; return r; }
    double ratio = 1.0;
    if (!sample_ratio(samples, level, ratio)) { r.reason = "sample compression failed"; return r; }
    r.sample_ratio = ratio;
    if (ratio <= 1.0 - min_gain) { r.compress = true; r.reason = "sample compresses well"; }
    else r.reason = "sample does not compress";
    return r;
}

} // namespace

GateResult adaptive_gate(std::span<const std::uint8_t> head, double min_gain, int level) {
    std::vector<std::vector<std::uint8_t>> samples(1, std::vector<std::uint8_t>(head.begin(), head.end()));
    return decide(head, samples, min_gain, level);
}

GateResult adaptive_gate_stream(std::istream& in, std::uint64_t size, double min_gain, int level) {
    auto read_at = [&](std::uint64_t off, std::size_t n) {
        std::vector<std::uint8_t> v(n);
        in.clear();
        in.seekg(static_cast<std::streamoff>(off));
        in.read(reinterpret_cast<char*>(v.data()), static_cast<std::streamsize>(n));
        v.resize(static_cast<std::size_t>(in.gcount()));
        return v;
    };
    // Dau tep chi dung de xem magic. Viec uoc luong ty le nen dung 4 mau rai deu toan tep
    // (o 1/8, 3/8, 5/8, 7/8) de khong thien lech ve phia phan dau tep.
    const std::vector<std::uint8_t> head = read_at(0, kGateSampleBytes);
    std::vector<std::vector<std::uint8_t>> samples;
    constexpr std::uint64_t kPoints = 4;
    if (size <= kPoints * kGateSampleBytes) {
        samples.push_back(head.size() >= size ? head : read_at(0, static_cast<std::size_t>(size)));
    } else {
        for (std::uint64_t i = 0; i < kPoints; ++i) {
            std::uint64_t off = size / (2 * kPoints) * (2 * i + 1);
            if (off + kGateSampleBytes > size) off = size - kGateSampleBytes;
            samples.push_back(read_at(off, kGateSampleBytes));
        }
    }
    in.clear();
    in.seekg(0);
    return decide(head, samples, min_gain, level);
}

// ---------------- ZstdCompressBuf ----------------
ZstdCompressBuf::ZstdCompressBuf(std::istream& src, int level)
    : src_(src), cctx_(ZSTD_createCCtx()), in_(1 << 16), out_(ZSTD_CStreamOutSize()) {
    if (!cctx_) throw std::runtime_error("ZSTD_createCCtx failed");
    ZSTD_CCtx_setParameter(cctx_, ZSTD_c_compressionLevel, level);
    ZSTD_CCtx_setParameter(cctx_, ZSTD_c_checksumFlag, 1);
}
ZstdCompressBuf::~ZstdCompressBuf() { ZSTD_freeCCtx(cctx_); }

ZstdCompressBuf::int_type ZstdCompressBuf::underflow() {
    if (gptr() < egptr()) return traits_type::to_int_type(*gptr());
    while (!finished_) {
        if (ib_.pos == ib_.size && !src_done_) {
            src_.read(in_.data(), static_cast<std::streamsize>(in_.size()));
            if (src_.bad()) throw std::runtime_error("read failed");
            const auto n = static_cast<std::size_t>(src_.gcount());
            bytes_in_ += n;
            ib_ = {in_.data(), n, 0};
            if (n < in_.size()) src_done_ = true;
        }
        ZSTD_outBuffer ob{out_.data(), out_.size(), 0};
        const auto mode = src_done_ ? ZSTD_e_end : ZSTD_e_continue;
        const std::size_t rem = ZSTD_compressStream2(cctx_, &ob, &ib_, mode);
        if (ZSTD_isError(rem)) zerr("zstd compress", rem);
        if (src_done_ && rem == 0 && ib_.pos == ib_.size) finished_ = true;
        if (ob.pos > 0) {
            setg(out_.data(), out_.data(), out_.data() + ob.pos);
            return traits_type::to_int_type(*gptr());
        }
    }
    return traits_type::eof();
}

// ---------------- ZstdDecompressBuf ----------------
ZstdDecompressBuf::ZstdDecompressBuf(std::ostream& dst, std::uint64_t max_output)
    : dst_(dst), dctx_(ZSTD_createDCtx()), out_(ZSTD_DStreamOutSize()), max_(max_output) {
    if (!dctx_) throw std::runtime_error("ZSTD_createDCtx failed");
}
ZstdDecompressBuf::~ZstdDecompressBuf() { ZSTD_freeDCtx(dctx_); }

void ZstdDecompressBuf::feed(const char* p, std::size_t n) {
    if (n == 0) return;
    if (frame_done_) throw enc::FormatError("trailing data after compressed frame");
    got_any_ = true;
    ZSTD_inBuffer ib{p, n, 0};
    for (;;) {
        ZSTD_outBuffer ob{out_.data(), out_.size(), 0};
        const std::size_t r = ZSTD_decompressStream(dctx_, &ob, &ib);
        if (ZSTD_isError(r)) throw enc::FormatError(std::string("corrupt compressed data: ") + ZSTD_getErrorName(r));
        total_ += ob.pos;
        if (total_ > max_) throw enc::FormatError("decompressed size exceeds limit (possible decompression bomb)");
        if (ob.pos) {
            dst_.write(out_.data(), static_cast<std::streamsize>(ob.pos));
            if (!dst_) throw std::runtime_error("write failed");
        }
        if (r == 0) {
            frame_done_ = true;
            if (ib.pos < ib.size) throw enc::FormatError("trailing data after compressed frame");
            return;
        }
        if (ib.pos == ib.size && ob.pos < ob.size) return;
    }
}

std::streamsize ZstdDecompressBuf::xsputn(const char* s, std::streamsize n) {
    feed(s, static_cast<std::size_t>(n));
    return n;
}
ZstdDecompressBuf::int_type ZstdDecompressBuf::overflow(int_type c) {
    if (!traits_type::eq_int_type(c, traits_type::eof())) {
        const char ch = traits_type::to_char_type(c);
        feed(&ch, 1);
    }
    return traits_type::not_eof(c);
}
int ZstdDecompressBuf::sync() { dst_.flush(); return dst_ ? 0 : -1; }

void ZstdDecompressBuf::finish() {
    if (!frame_done_) {
        // Tep goc rong van duoc nen thanh 1 khung hop le, nen khong co khung = loi.
        (void)got_any_;
        throw enc::FormatError("truncated compressed stream");
    }
    dst_.flush();
}

} // namespace sn
