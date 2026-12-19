#include <gtest/gtest.h>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include "common/blob_storage.hpp"
#include "common/crypto_core.hpp"
#include "common/hex.hpp"
#include "common/vault.hpp"

using namespace sn;
namespace fs = std::filesystem;

namespace {

std::string random_string(std::size_t n) {
    auto b = random_bytes(n);
    return {b.begin(), b.end()};
}
std::string text_string(std::size_t n) {
    std::string s, unit = "Notes about secure sharing, line by line.\n";
    while (s.size() < n) s += unit;
    s.resize(n);
    return s;
}
enc::NoteId new_id() {
    enc::NoteId id{};
    auto r = random_bytes(16);
    std::copy(r.begin(), r.end(), id.begin());
    return id;
}

class TmpDir : public ::testing::Test {
protected:
    fs::path dir;
    void SetUp() override {
        dir = fs::temp_directory_path() / ("sn_store_" + to_hex(random_bytes(6)));
        fs::create_directories(dir);
    }
    void TearDown() override { std::error_code ec; fs::remove_all(dir, ec); }
    void write(const fs::path& p, const std::string& s) { std::ofstream(p, std::ios::binary) << s; }
    std::string read(const fs::path& p) {
        std::ifstream in(p, std::ios::binary);
        return {std::istreambuf_iterator<char>(in), {}};
    }
    // Tao mot tep .enc hop le (ma hoa that) dang chuoi byte.
    std::string make_enc(const std::string& plain, const enc::NoteId& id) {
        auto dek = random_secure(32);
        std::istringstream in(plain);
        std::ostringstream out;
        encrypt_stream(in, out, dek.span(), id, "f.txt");
        return out.str();
    }
};

} // namespace

// ================= BlobStorage =================
using BlobTest = TmpDir;

TEST_F(BlobTest, ParseNoteIdAcceptsOnly32HexChars) {
    enc::NoteId id{};
    EXPECT_TRUE(BlobStorage::parse_note_id(std::string(32, 'a'), id));
    EXPECT_TRUE(BlobStorage::parse_note_id("0123456789ABCDEF0123456789abcdef", id));
    EXPECT_FALSE(BlobStorage::parse_note_id("", id));
    EXPECT_FALSE(BlobStorage::parse_note_id(std::string(31, 'a'), id));
    EXPECT_FALSE(BlobStorage::parse_note_id(std::string(33, 'a'), id));
    EXPECT_FALSE(BlobStorage::parse_note_id("../../../../etc/passwd-0000000000000", id));
    EXPECT_FALSE(BlobStorage::parse_note_id(std::string(30, 'a') + "..", id));
    EXPECT_FALSE(BlobStorage::parse_note_id(std::string(31, 'a') + "/", id));
    EXPECT_FALSE(BlobStorage::parse_note_id(std::string(31, 'a') + "g", id));
}

TEST_F(BlobTest, PathStaysInsideRoot) {
    BlobStorage bs(dir / "blobs");
    auto p = bs.path_for(new_id());
    auto rel = fs::relative(p, fs::absolute(dir / "blobs"));
    EXPECT_FALSE(rel.empty());
    EXPECT_EQ(*rel.begin() == "..", false);
    EXPECT_EQ(p.extension(), ".enc");
}

TEST_F(BlobTest, PutOpenRoundTripAndMetadata) {
    BlobStorage bs(dir / "blobs");
    auto id = new_id();
    auto data = make_enc(random_string(200000), id);
    std::istringstream in(data);
    EXPECT_EQ(bs.put(id, in, 1 << 30), data.size());
    EXPECT_TRUE(bs.exists(id));
    EXPECT_EQ(bs.size(id), data.size());
    auto f = bs.open(id);
    std::string back((std::istreambuf_iterator<char>(f)), {});
    EXPECT_EQ(back, data);
}

TEST_F(BlobTest, StoredBlobDecryptsToOriginal) {
    BlobStorage bs(dir / "blobs");
    auto id = new_id();
    auto dek = random_secure(32);
    std::string plain = text_string(100000);
    std::istringstream in(plain);
    std::ostringstream enc_out;
    encrypt_stream(in, enc_out, dek.span(), id, "x.txt");
    std::istringstream blob_in(enc_out.str());
    bs.put(id, blob_in, 1 << 30);
    auto f = bs.open(id);
    std::ostringstream dec;
    decrypt_stream(f, dec, dek.span(), id);
    EXPECT_EQ(dec.str(), plain);
}

TEST_F(BlobTest, RejectsDuplicateNoteId) {
    BlobStorage bs(dir / "blobs");
    auto id = new_id();
    auto data = make_enc("hello", id);
    std::istringstream a(data), b(data);
    bs.put(id, a, 1 << 20);
    EXPECT_THROW(bs.put(id, b, 1 << 20), BlobExists);
}

TEST_F(BlobTest, RejectsNonEncAndLeavesNothingBehind) {
    BlobStorage bs(dir / "blobs");
    auto id = new_id();
    std::istringstream junk(random_string(5000));
    EXPECT_THROW(bs.put(id, junk, 1 << 20), enc::FormatError);
    std::istringstream tiny("SNOT");
    EXPECT_THROW(bs.put(id, tiny, 1 << 20), enc::FormatError);
    std::istringstream empty("");
    EXPECT_THROW(bs.put(id, empty, 1 << 20), enc::FormatError);
    EXPECT_FALSE(bs.exists(id));
    for (const auto& e : fs::recursive_directory_iterator(dir / "blobs"))
        EXPECT_TRUE(e.is_directory()) << "leftover file: " << e.path();
}

TEST_F(BlobTest, RejectsOversizedBlob) {
    BlobStorage bs(dir / "blobs");
    auto id = new_id();
    auto data = make_enc(random_string(100000), id);
    std::istringstream in(data);
    EXPECT_THROW(bs.put(id, in, 1000), BlobTooLarge);
    EXPECT_FALSE(bs.exists(id));
    for (const auto& e : fs::recursive_directory_iterator(dir / "blobs"))
        EXPECT_TRUE(e.is_directory());
}

TEST_F(BlobTest, OpenSizeRemoveMissing) {
    BlobStorage bs(dir / "blobs");
    auto id = new_id();
    EXPECT_FALSE(bs.exists(id));
    EXPECT_THROW(bs.open(id), BlobNotFound);
    EXPECT_THROW(bs.size(id), BlobNotFound);
    EXPECT_FALSE(bs.remove(id));
    auto data = make_enc("x", id);
    std::istringstream in(data);
    bs.put(id, in, 1 << 20);
    EXPECT_TRUE(bs.remove(id));
    EXPECT_FALSE(bs.exists(id));
}

TEST_F(BlobTest, ConcurrentPutSameIdExactlyOneWins) {
    BlobStorage bs(dir / "blobs");
    auto id = new_id();
    auto data = make_enc(random_string(300000), id);
    std::atomic<int> ok{0}, exists{0}, other{0};
    std::vector<std::thread> th;
    for (int i = 0; i < 8; ++i)
        th.emplace_back([&] {
            std::istringstream in(data);
            try { bs.put(id, in, 1 << 30); ++ok; }
            catch (const BlobExists&) { ++exists; }
            catch (...) { ++other; }
        });
    for (auto& t : th) t.join();
    EXPECT_EQ(ok, 1);
    EXPECT_EQ(exists, 7);
    EXPECT_EQ(other, 0);
    auto f = bs.open(id);
    std::string back((std::istreambuf_iterator<char>(f)), {});
    EXPECT_EQ(back, data);
}

// ================= LocalVault =================
using VaultTest = TmpDir;

TEST_F(VaultTest, AddListExtractRoundTrip) {
    auto kek = random_secure(32);
    LocalVault v(dir / "vault", kek.span());
    EXPECT_TRUE(v.list().empty());

    auto content = text_string(300000);
    write(dir / "report.txt", content);
    auto e = v.add_file(dir / "report.txt");
    EXPECT_EQ(e.filename, "report.txt");
    EXPECT_EQ(e.original_bytes, content.size());
    EXPECT_TRUE(e.compressed);
    EXPECT_LT(e.stored_bytes, content.size());
    ASSERT_EQ(v.list().size(), 1u);

    auto res = v.extract(e.note_id, dir / "restored.txt");
    EXPECT_EQ(res.metadata, "report.txt");
    EXPECT_EQ(read(dir / "restored.txt"), content);
}

TEST_F(VaultTest, ReopenWithSameKeyKeepsEntries) {
    auto kek = random_secure(32);
    enc::NoteId id;
    {
        LocalVault v(dir / "vault", kek.span());
        write(dir / "a.bin", random_string(5000));
        id = v.add_file(dir / "a.bin", "custom-name.bin").note_id;
        write(dir / "b.bin", random_string(7000));
        v.add_file(dir / "b.bin");
    }
    LocalVault again(dir / "vault", kek.span());
    ASSERT_EQ(again.list().size(), 2u);
    auto e = again.find(id);
    ASSERT_TRUE(e.has_value());
    EXPECT_EQ(e->filename, "custom-name.bin");
    again.extract(id, dir / "out.bin");
    EXPECT_EQ(read(dir / "out.bin"), read(dir / "a.bin"));
}

TEST_F(VaultTest, WrongKeyCannotOpenVault) {
    auto kek = random_secure(32), other = random_secure(32);
    {
        LocalVault v(dir / "vault", kek.span());
        write(dir / "a.bin", "secret");
        v.add_file(dir / "a.bin");
    }
    EXPECT_THROW(LocalVault(dir / "vault", other.span()), AuthError);
}

TEST_F(VaultTest, TamperedIndexRejected) {
    auto kek = random_secure(32);
    {
        LocalVault v(dir / "vault", kek.span());
        write(dir / "a.bin", "secret");
        v.add_file(dir / "a.bin");
    }
    auto idx = read(dir / "vault" / "index.sv");
    idx[idx.size() / 2] ^= 1;
    write(dir / "vault" / "index.sv", idx);
    EXPECT_THROW(LocalVault(dir / "vault", kek.span()), AuthError);
}

TEST_F(VaultTest, IndexAndBlobDoNotLeakFilenameOrContent) {
    auto kek = random_secure(32);
    LocalVault v(dir / "vault", kek.span());
    const std::string name = "super-secret-plans-2026.txt";
    const std::string content = "TOP-SECRET-CONTENT-" + text_string(2000);
    write(dir / name, content);
    auto e = v.add_file(dir / name);
    EXPECT_EQ(read(dir / "vault" / "index.sv").find(name), std::string::npos);
    auto blob = read(v.blob_path(e.note_id));
    EXPECT_EQ(blob.find(name), std::string::npos);
    EXPECT_EQ(blob.find("TOP-SECRET-CONTENT"), std::string::npos);
    EXPECT_EQ(fs::path(v.blob_path(e.note_id)).filename().string().find("secret"), std::string::npos);
}

TEST_F(VaultTest, RemoveDeletesBlobAndEntry) {
    auto kek = random_secure(32);
    LocalVault v(dir / "vault", kek.span());
    write(dir / "a.bin", random_string(1000));
    auto e = v.add_file(dir / "a.bin");
    EXPECT_TRUE(fs::exists(v.blob_path(e.note_id)));
    EXPECT_TRUE(v.remove(e.note_id));
    EXPECT_FALSE(fs::exists(v.blob_path(e.note_id)));
    EXPECT_TRUE(v.list().empty());
    EXPECT_FALSE(v.remove(e.note_id));
    EXPECT_THROW(v.extract(e.note_id, dir / "x"), std::runtime_error);
    LocalVault again(dir / "vault", kek.span());           // index da luu lai
    EXPECT_TRUE(again.list().empty());
}

TEST_F(VaultTest, EveryNoteHasDistinctIdAndDek) {
    auto kek = random_secure(32);
    LocalVault v(dir / "vault", kek.span());
    write(dir / "a.bin", "same");
    auto a = v.add_file(dir / "a.bin");
    auto b = v.add_file(dir / "a.bin");
    EXPECT_NE(a.note_id, b.note_id);
    EXPECT_NE(a.wrapped_dek, b.wrapped_dek);
}

TEST_F(VaultTest, MissingSourceFileLeavesVaultUnchanged) {
    auto kek = random_secure(32);
    LocalVault v(dir / "vault", kek.span());
    EXPECT_THROW(v.add_file(dir / "does-not-exist.txt"), std::runtime_error);
    EXPECT_TRUE(v.list().empty());
}

TEST_F(VaultTest, VaultBlobCanBeUploadedToBlobStorage) {
    // Tich hop client -> server: tep trong vault day thang vao BlobStorage va giai ma duoc.
    auto kek = random_secure(32);
    LocalVault v(dir / "vault", kek.span());
    auto content = text_string(150000);
    write(dir / "n.txt", content);
    auto e = v.add_file(dir / "n.txt");

    BlobStorage server(dir / "server");
    std::ifstream up(v.blob_path(e.note_id), std::ios::binary);
    server.put(e.note_id, up, 1 << 30);

    // "Tai ve" va giai ma bang khoa cua chu so huu
    std::ifstream down = server.open(e.note_id);
    write(dir / "downloaded.enc", std::string((std::istreambuf_iterator<char>(down)), {}));
    decrypt_file(dir / "downloaded.enc", dir / "back.txt", kek.span(), e.wrapped_dek, e.note_id);
    EXPECT_EQ(read(dir / "back.txt"), content);
}
