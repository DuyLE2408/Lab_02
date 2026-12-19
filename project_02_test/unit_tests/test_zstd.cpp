#include <gtest/gtest.h>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include "common/crypto_core.hpp"

using namespace sn;
namespace fs = std::filesystem;

namespace {

std::string random_string(std::size_t n) {
    auto b = random_bytes(n);
    return {b.begin(), b.end()};
}
std::string text_string(std::size_t n) {
    static const std::string unit = "The quick brown fox jumps over the lazy dog. Secure notes sharing 0123456789.\n";
    std::string s;
    while (s.size() < n) s += unit;
    s.resize(n);
    return s;
}
std::span<const std::uint8_t> sp(const std::string& s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

std::string compress_str(const std::string& in) {
    std::istringstream src(in);
    ZstdCompressBuf cb(src);
    std::istream cin(&cb);
    return {std::istreambuf_iterator<char>(cin), {}};
}
std::string decompress_str(const std::string& z, std::uint64_t max = kDefaultMaxDecompressed) {
    std::ostringstream dst;
    ZstdDecompressBuf db(dst, max);
    std::ostream o(&db);
    o.exceptions(std::ios::badbit);
    o.write(z.data(), static_cast<std::streamsize>(z.size()));
    db.finish();
    return dst.str();
}

} // namespace

// ---------------- Adaptive Gate ----------------
TEST(Gate, CompressesText) {
    auto t = text_string(4096);
    auto g = adaptive_gate(sp(t));
    EXPECT_TRUE(g.compress);
    EXPECT_LT(g.sample_ratio, 0.5);
}
TEST(Gate, SkipsRandomData) {
    auto r = random_string(4096);
    EXPECT_FALSE(adaptive_gate(sp(r)).compress);
}
TEST(Gate, PdfMagicAloneIsNotDecisive) {
    // PDF co the chua nhieu phan van ban (cau truc object) -> van phai nen thu mau.
    auto text_pdf = std::string("%PDF-1.7\n") + text_string(4000);
    EXPECT_TRUE(adaptive_gate(sp(text_pdf)).compress);
    auto packed_pdf = std::string("%PDF-1.7\n") + random_string(4000);
    EXPECT_FALSE(adaptive_gate(sp(packed_pdf)).compress);
}
TEST(Gate, SkipsEmpty) { EXPECT_FALSE(adaptive_gate({}).compress); }

TEST(Gate, SkipsAlreadyCompressedFormatsByMagic) {
    // Phan noi dung van la text rat de nen, nhung magic bytes phai thang.
    const std::string body = text_string(2000);
    for (const std::string& magic : {std::string("PK\x03\x04", 4),
                                    std::string("\x89PNG\r\n\x1a\n", 8), std::string("\xFF\xD8\xFF\xE0", 4),
                                    std::string("\x1F\x8B\x08", 3)}) {
        auto data = magic + body;
        auto g = adaptive_gate(sp(data));
        EXPECT_FALSE(g.compress) << g.reason;
    }
    std::string mp4 = std::string("\0\0\0\x18", 4) + "ftypmp42" + body;
    EXPECT_FALSE(adaptive_gate(sp(mp4)).compress);
}

// ---------------- Streambuf ----------------
TEST(ZstdStream, RoundTripVariousSizes) {
    for (std::size_t n : {0u, 1u, 100u, 65535u, 65536u, 65537u, 500000u}) {
        auto t = text_string(n);
        EXPECT_EQ(decompress_str(compress_str(t)), t) << "text " << n;
        auto r = random_string(n);
        EXPECT_EQ(decompress_str(compress_str(r)), r) << "random " << n;
    }
}
TEST(ZstdStream, TextShrinks) {
    auto t = text_string(1 << 20);
    EXPECT_LT(compress_str(t).size(), t.size() / 10);
}
TEST(ZstdStream, RoundTripInSmallPieces) {
    auto t = text_string(300000);
    auto z = compress_str(t);
    std::ostringstream dst;
    ZstdDecompressBuf db(dst);
    std::ostream o(&db);
    o.exceptions(std::ios::badbit);
    for (std::size_t i = 0; i < z.size(); i += 7)
        o.write(z.data() + i, static_cast<std::streamsize>(std::min<std::size_t>(7, z.size() - i)));
    db.finish();
    EXPECT_EQ(dst.str(), t);
}
TEST(ZstdStream, TruncatedStreamRejected) {
    auto z = compress_str(text_string(100000));
    EXPECT_THROW(decompress_str(z.substr(0, z.size() / 2)), enc::FormatError);
    EXPECT_THROW(decompress_str(z.substr(0, z.size() - 1)), enc::FormatError);
    EXPECT_THROW(decompress_str(""), enc::FormatError);
}
TEST(ZstdStream, GarbageAndTrailingDataRejected) {
    EXPECT_THROW(decompress_str(random_string(1000)), enc::FormatError);
    auto z = compress_str(text_string(1000));
    EXPECT_THROW(decompress_str(z + "junk"), enc::FormatError);
}
TEST(ZstdStream, DecompressionBombRejected) {
    // 64 MiB so 0 -> chi vai chuc KB sau nen; tran giai nen 1 MiB phai chan.
    std::string zeros(64u << 20, '\0');
    auto z = compress_str(zeros);
    EXPECT_LT(z.size(), 100000u);
    EXPECT_THROW(decompress_str(z, 1u << 20), enc::FormatError);
    EXPECT_NO_THROW(decompress_str(z, 64u << 20));
}

// ---------------- Tich hop: ma hoa + nen o muc tep ----------------
class ZstdFile : public ::testing::Test {
protected:
    fs::path dir;
    SecureBytes kek = random_secure(32);
    enc::NoteId id{};
    void SetUp() override {
        dir = fs::temp_directory_path() / ("sn_zstd_" + std::to_string(reinterpret_cast<std::uintptr_t>(this)));
        fs::create_directories(dir);
        auto r = random_bytes(16);
        std::copy(r.begin(), r.end(), id.begin());
    }
    void TearDown() override { std::error_code ec; fs::remove_all(dir, ec); }
    void write(const fs::path& p, const std::string& s) { std::ofstream(p, std::ios::binary) << s; }
    std::string read(const fs::path& p) {
        std::ifstream in(p, std::ios::binary);
        return {std::istreambuf_iterator<char>(in), {}};
    }
    // Kiem tra khoi phuc dung; tra ve ket qua ma hoa.
    EncryptedFile roundtrip(const std::string& content, const EncryptOptions& opt = {}) {
        write(dir / "in", content);
        auto ef = encrypt_file(dir / "in", dir / "n.enc", kek.span(), id, "in", opt);
        auto res = decrypt_file(dir / "n.enc", dir / "out", kek.span(), ef.wrapped_dek, id);
        EXPECT_EQ(read(dir / "out"), content);
        EXPECT_EQ(res.metadata, "in");
        return ef;
    }
};

TEST_F(ZstdFile, TextIsCompressedAndSmaller) {
    auto text = text_string(2 << 20);
    auto ef = roundtrip(text);
    EXPECT_TRUE(ef.compressed);
    EXPECT_LT(fs::file_size(dir / "n.enc"), text.size() / 10);
    // Co nen nam trong header => nam trong AAD
    EXPECT_EQ(static_cast<std::uint8_t>(read(dir / "n.enc")[5]) & enc::kFlagZstd, enc::kFlagZstd);
}
TEST_F(ZstdFile, RandomDataIsNotCompressed) {
    auto r = random_string(500000);
    auto ef = roundtrip(r);
    EXPECT_FALSE(ef.compressed);
    // Khong nen: chi ton overhead ma hoa (rat nho), khong phinh to.
    EXPECT_LT(fs::file_size(dir / "n.enc"), r.size() + r.size() / 100 + 200);
}
TEST_F(ZstdFile, PdfDecidedBySamplingNotByMagic) {
    // PDF "da nen": noi dung ngau nhien -> bo qua nen.
    EXPECT_FALSE(roundtrip(std::string("%PDF-1.7\n") + random_string(200000)).compressed);
    // PDF co nhieu van ban (nhu PDF thuc: cau truc + stream da nen xen ke) -> van nen duoc.
    std::string mixed = "%PDF-1.7\n";
    for (int i = 0; i < 20; ++i) mixed += text_string(20000) + random_string(10000);
    auto ef = roundtrip(mixed);
    EXPECT_TRUE(ef.compressed);
    EXPECT_LT(fs::file_size(dir / "n.enc"), mixed.size());
}
TEST_F(ZstdFile, ZipDocxMagicAlwaysSkipsCompression) {
    auto docx = std::string("PK\x03\x04", 4) + text_string(100000);   // magic chac chan da nen
    EXPECT_FALSE(roundtrip(docx).compressed);
}
TEST_F(ZstdFile, MultiPointSamplingBeatsHeadOnly) {
    // 4 KB dau de nen nhung phan con lai ngau nhien: chi nhin dau se nen sai (ton CPU, khong loi).
    auto head_text_rest_random = text_string(4096) + random_string(400000);
    auto a = roundtrip(head_text_rest_random);
    EXPECT_FALSE(a.compressed) << a.gate_reason;
    // Nguoc lai: 4 KB dau ngau nhien nhung phan lon la van ban: chi nhin dau se bo lo.
    auto head_random_rest_text = random_string(4096) + text_string(400000);
    auto b = roundtrip(head_random_rest_text);
    EXPECT_TRUE(b.compressed) << b.gate_reason;
}
TEST_F(ZstdFile, EmptyAndTinyFiles) {
    EXPECT_FALSE(roundtrip("").compressed);
    roundtrip("a");
    roundtrip("hello hello hello hello hello hello hello hello");
}
TEST_F(ZstdFile, BaselineOptions) {
    auto text = text_string(300000);
    EncryptOptions no; no.adaptive_compression = false;
    EXPECT_FALSE(roundtrip(text, no).compressed);
    EncryptOptions forced; forced.force_compression = true;
    EXPECT_TRUE(roundtrip(random_string(100000), forced).compressed);   // nen mu: ep ca du lieu ngau nhien
}
TEST_F(ZstdFile, TamperedCompressedFileRejectedNoOutput) {
    auto ef = roundtrip(text_string(300000));
    auto data = read(dir / "n.enc");
    data[data.size() / 2] ^= 1;
    write(dir / "n.enc", data);
    fs::remove(dir / "out");
    EXPECT_THROW(decrypt_file(dir / "n.enc", dir / "out", kek.span(), ef.wrapped_dek, id), AuthError);
    EXPECT_FALSE(fs::exists(dir / "out"));
    EXPECT_FALSE(fs::exists(dir / "out.part"));
}
TEST_F(ZstdFile, FlippingCompressionFlagIsDetected) {
    auto ef = roundtrip(text_string(100000));
    auto data = read(dir / "n.enc");
    data[5] ^= enc::kFlagZstd;                    // goi nen -> khong nen: header nam trong AAD
    write(dir / "n.enc", data);
    EXPECT_THROW(decrypt_file(dir / "n.enc", dir / "out2", kek.span(), ef.wrapped_dek, id), AuthError);
}
TEST_F(ZstdFile, DecompressionBombInsideEncryptedFileRejected) {
    // Ke tan cong co khoa hop le van khong the lam tran RAM/o dia: tran giai nen duoc ap dung.
    std::string zeros(32u << 20, '\0');
    EncryptOptions forced; forced.force_compression = true;
    write(dir / "in", zeros);
    auto ef = encrypt_file(dir / "in", dir / "n.enc", kek.span(), id, "z", forced);
    EXPECT_LT(fs::file_size(dir / "n.enc"), 100000u);
    EXPECT_THROW(decrypt_file(dir / "n.enc", dir / "out", kek.span(), ef.wrapped_dek, id, 1u << 20),
                 enc::FormatError);
    EXPECT_FALSE(fs::exists(dir / "out"));
    EXPECT_FALSE(fs::exists(dir / "out.part"));
    EXPECT_NO_THROW(decrypt_file(dir / "n.enc", dir / "out", kek.span(), ef.wrapped_dek, id));
}
