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

constexpr std::uint32_t kChunk = 1024;         // chunk nho de test de dang
const std::string kMeta = "note.txt";          // 8 byte
// Bo cuc: header 18 | metalen 2 | meta ct 8 | tag 16 | chunk0 ...
constexpr std::size_t kChunk0 = 18 + 2 + 8 + 16;

struct Fixture {
    SecureBytes dek = random_secure(32);
    enc::NoteId id{};
    Fixture() { auto r = random_bytes(16); std::copy(r.begin(), r.end(), id.begin()); }
};

std::string encrypt(const Fixture& f, const std::string& plain, std::uint32_t chunk = kChunk) {
    std::istringstream in(plain);
    std::ostringstream out;
    encrypt_stream(in, out, f.dek.span(), f.id, kMeta, 0, chunk);
    return out.str();
}

// Tra ve noi dung giai ma; nem loi neu sai.
std::string decrypt(const Fixture& f, const std::string& enc_data, DecryptResult* r = nullptr) {
    std::istringstream in(enc_data);
    std::ostringstream out;
    auto res = decrypt_stream(in, out, f.dek.span(), f.id);
    if (r) *r = res;
    return out.str();
}

std::string random_string(std::size_t n) {
    auto b = random_bytes(n);
    return {b.begin(), b.end()};
}

} // namespace

TEST(FileCrypto, RoundTripVariousSizes) {
    Fixture f;
    for (std::size_t n : {0u, 1u, 1023u, 1024u, 1025u, 2048u, 5000u}) {
        auto plain = random_string(n);
        DecryptResult r;
        EXPECT_EQ(decrypt(f, encrypt(f, plain), &r), plain) << "size " << n;
        EXPECT_EQ(r.metadata, kMeta);
        EXPECT_EQ(r.plaintext_bytes, n);
    }
}

TEST(FileCrypto, RoundTripDefaultChunkSize) {
    Fixture f;
    auto plain = random_string(200000);   // 4 chunk 64 KB
    std::istringstream in(plain);
    std::ostringstream out;
    auto st = encrypt_stream(in, out, f.dek.span(), f.id, "big.bin");
    EXPECT_EQ(st.chunks, 4u);
    EXPECT_EQ(decrypt(f, out.str()), plain);
}

TEST(FileCrypto, OverheadIsSmall) {
    Fixture f;
    auto plain = random_string(10 * kChunk);
    // Tep chia het cho chunk: chunk day cuoi cung chinh la chunk cuoi (khong them chunk rong).
    // Moi chunk chi ton them 4 (do dai) + 16 (tag) byte.
    auto enc_data = encrypt(f, plain);
    EXPECT_EQ(enc_data.size(), kChunk0 + 10 * (4 + kChunk + 16));
}

TEST(FileCrypto, SameFileTwiceGivesDifferentCiphertext) {
    Fixture f;
    auto plain = random_string(3000);
    EXPECT_NE(encrypt(f, plain), encrypt(f, plain));    // base_nonce moi moi lan
}

TEST(FileCrypto, WrongKeyOrNoteIdRejected) {
    Fixture f;
    auto data = encrypt(f, random_string(3000));
    Fixture other;
    EXPECT_THROW(decrypt(other, data), AuthError);                 // sai khoa
    Fixture f2 = Fixture();
    f2.dek = SecureBytes(f.dek.span());
    EXPECT_THROW(decrypt(f2, data), AuthError);                    // dung khoa, sai note_id
}

// ---- Tamper tests: moi bien the deu BAT BUOC bi tu choi ----
TEST(FileCryptoTamper, FlipEveryRegion) {
    Fixture f;
    auto plain = random_string(3 * kChunk);
    auto data = encrypt(f, plain);
    const std::size_t positions[] = {
        0,                       // magic
        4,                       // version
        5,                       // flags
        8,                       // chunk size
        12,                      // base nonce
        18,                      // metadata length
        20,                      // metadata ciphertext
        20 + 8,                  // metadata tag
        kChunk0,                 // chunk 0 length
        kChunk0 + 4,             // chunk 0 ciphertext (byte dau)
        kChunk0 + 4 + kChunk - 1,// chunk 0 ciphertext (byte cuoi)
        kChunk0 + 4 + kChunk,    // chunk 0 tag
        kChunk0 + (4 + kChunk + 16) + 10,   // chunk 1
        data.size() - 1,         // tag cua chunk cuoi
    };
    for (auto pos : positions) {
        auto bad = data;
        bad[pos] ^= 0x01;
        EXPECT_THROW(decrypt(f, bad), std::runtime_error) << "flip at " << pos;
    }
}

TEST(FileCryptoTamper, TruncationRejected) {
    Fixture f;
    // 3 chunk day + 1 chunk cuoi 100 byte = 4 chunk.
    auto data = encrypt(f, random_string(3 * kChunk + 100));
    const std::size_t full = 4 + kChunk + 16;
    // Cat nguyen chunk cuoi: chunk 2 bi doc nhu "chunk cuoi" nhung duoc ma hoa la "khong cuoi".
    EXPECT_THROW(decrypt(f, data.substr(0, kChunk0 + 3 * full)), AuthError);
    // Cat them mot chunk day nua.
    EXPECT_THROW(decrypt(f, data.substr(0, kChunk0 + 2 * full)), AuthError);
    // Cat giua chunk.
    EXPECT_THROW(decrypt(f, data.substr(0, kChunk0 + full + 100)), enc::FormatError);
    EXPECT_THROW(decrypt(f, data.substr(0, data.size() - 1)), enc::FormatError);
    // Chi con header + metadata / khong con chunk nao.
    EXPECT_THROW(decrypt(f, data.substr(0, kChunk0)), enc::FormatError);
    EXPECT_THROW(decrypt(f, data.substr(0, 10)), enc::FormatError);
    EXPECT_THROW(decrypt(f, ""), enc::FormatError);
}

TEST(FileCryptoTamper, AppendedDataRejected) {
    Fixture f;
    auto data = encrypt(f, random_string(2500));
    EXPECT_THROW(decrypt(f, data + std::string(5, 'x')), std::runtime_error);
    EXPECT_THROW(decrypt(f, data + data.substr(kChunk0)), std::runtime_error);   // noi them chunk hop le
}

TEST(FileCryptoTamper, SwapChunksRejected) {
    Fixture f;
    auto data = encrypt(f, random_string(3 * kChunk));
    const std::size_t len = 4 + kChunk + 16;
    auto bad = data;
    bad.replace(kChunk0, len, data.substr(kChunk0 + len, len));
    bad.replace(kChunk0 + len, len, data.substr(kChunk0, len));
    EXPECT_THROW(decrypt(f, bad), AuthError);
}

TEST(FileCryptoTamper, ReplayChunkFromAnotherFileRejected) {
    Fixture f;
    auto a = encrypt(f, random_string(3 * kChunk));
    auto b = encrypt(f, random_string(3 * kChunk));
    const std::size_t len = 4 + kChunk + 16;
    auto bad = a;
    bad.replace(kChunk0 + len, len, b.substr(kChunk0 + len, len));   // chunk 1 cua tep khac
    EXPECT_THROW(decrypt(f, bad), AuthError);
}

TEST(FileCryptoTamper, DeclaredChunkSizeLieRejected) {
    Fixture f;
    auto data = encrypt(f, random_string(2000));
    data[6] = 0x7F;   // chunk_size khong hop le (> toi da)
    EXPECT_THROW(decrypt(f, data), enc::FormatError);
}

// ---- Muc tep: envelope encryption ----
class FileLevel : public ::testing::Test {
protected:
    fs::path dir;
    void SetUp() override {
        dir = fs::temp_directory_path() / ("sn_test_" + std::to_string(::testing::UnitTest::GetInstance()->random_seed()) +
                                           "_" + std::to_string(reinterpret_cast<std::uintptr_t>(this)));
        fs::create_directories(dir);
    }
    void TearDown() override { std::error_code ec; fs::remove_all(dir, ec); }
    void write(const fs::path& p, const std::string& s) { std::ofstream(p, std::ios::binary) << s; }
    std::string read(const fs::path& p) {
        std::ifstream in(p, std::ios::binary);
        return {std::istreambuf_iterator<char>(in), {}};
    }
};

TEST_F(FileLevel, EncryptDecryptFile) {
    Fixture f;
    auto kek = random_secure(32);
    for (std::size_t n : {0u, 1u, 100000u, 300000u}) {
        auto plain = random_string(n);
        write(dir / "in.bin", plain);
        auto ef = encrypt_file(dir / "in.bin", dir / "note.enc", kek.span(), f.id, "in.bin");
        EXPECT_EQ(ef.wrapped_dek.size(), 12u + 32u + 16u);
        auto res = decrypt_file(dir / "note.enc", dir / "out.bin", kek.span(), ef.wrapped_dek, f.id);
        EXPECT_EQ(res.metadata, "in.bin");
        EXPECT_EQ(read(dir / "out.bin"), plain) << "size " << n;
        EXPECT_FALSE(fs::exists(dir / "out.bin.part"));
    }
}

TEST_F(FileLevel, EachNoteGetsItsOwnDek) {
    Fixture f;
    auto kek = random_secure(32);
    write(dir / "in.bin", "same content");
    auto a = encrypt_file(dir / "in.bin", dir / "a.enc", kek.span(), f.id, "x");
    auto b = encrypt_file(dir / "in.bin", dir / "b.enc", kek.span(), f.id, "x");
    EXPECT_NE(a.wrapped_dek, b.wrapped_dek);
    EXPECT_NE(read(dir / "a.enc"), read(dir / "b.enc"));
}

TEST_F(FileLevel, WrongVaultKekLeavesNoOutput) {
    Fixture f;
    auto kek = random_secure(32), other = random_secure(32);
    write(dir / "in.bin", random_string(5000));
    auto ef = encrypt_file(dir / "in.bin", dir / "n.enc", kek.span(), f.id, "in.bin");
    EXPECT_THROW(decrypt_file(dir / "n.enc", dir / "out.bin", other.span(), ef.wrapped_dek, f.id),
                 AuthError);
    EXPECT_FALSE(fs::exists(dir / "out.bin"));
    EXPECT_FALSE(fs::exists(dir / "out.bin.part"));
}

TEST_F(FileLevel, TamperedFileLeavesNoPartialOutput) {
    Fixture f;
    auto kek = random_secure(32);
    write(dir / "in.bin", random_string(300000));
    auto ef = encrypt_file(dir / "in.bin", dir / "n.enc", kek.span(), f.id, "in.bin");
    auto data = read(dir / "n.enc");
    data[data.size() - 5] ^= 1;                    // lat bit o chunk cuoi
    write(dir / "n.enc", data);
    EXPECT_THROW(decrypt_file(dir / "n.enc", dir / "out.bin", kek.span(), ef.wrapped_dek, f.id),
                 AuthError);
    EXPECT_FALSE(fs::exists(dir / "out.bin"));     // khong de lai ban giai ma chua xac thuc
    EXPECT_FALSE(fs::exists(dir / "out.bin.part"));
}
