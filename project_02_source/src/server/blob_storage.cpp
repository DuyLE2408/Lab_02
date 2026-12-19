#include "common/blob_storage.hpp"
#include <openssl/crypto.h>
#include <algorithm>
#include <array>
#include <vector>
#include "common/hex.hpp"
#include "common/random.hpp"

namespace sn {

namespace fs = std::filesystem;

namespace {
// Toi thieu: header(18) + len meta(2) + tag meta(16) + 1 chunk (4 + tag 16)
constexpr std::uint64_t kMinBlobSize = enc::kHeaderLen + 2 + 16 + 4 + 16;
}

BlobStorage::BlobStorage(fs::path root) : root_(fs::absolute(std::move(root))) {
    fs::create_directories(root_);
}

std::string BlobStorage::note_id_to_hex(const enc::NoteId& id) { return to_hex(id); }

bool BlobStorage::parse_note_id(std::string_view hex, enc::NoteId& out) {
    if (hex.size() != enc::kNoteIdLen * 2) return false;
    auto v = from_hex(hex);
    if (!v) return false;
    std::copy(v->begin(), v->end(), out.begin());
    return true;
}

fs::path BlobStorage::path_for(const enc::NoteId& id) const {
    const auto h = note_id_to_hex(id);
    return root_ / h.substr(0, 2) / (h + ".enc");
}

std::uint64_t BlobStorage::put(const enc::NoteId& id, std::istream& in, std::uint64_t max_bytes) {
    const fs::path dest = path_for(id);
    if (fs::exists(dest)) throw BlobExists("note already stored");
    fs::create_directories(dest.parent_path());

    const auto suffix = to_hex(random_bytes(6));
    fs::path tmp = dest;
    tmp += ".tmp." + suffix;

    std::uint64_t total = 0;
    try {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) throw std::runtime_error("cannot create blob temp file");

        std::vector<char> buf(1 << 16);
        std::array<std::uint8_t, enc::kHeaderLen> head{};
        while (true) {
            in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
            const auto n = static_cast<std::size_t>(in.gcount());
            if (n == 0) break;
            if (total + n > max_bytes) throw BlobTooLarge("blob exceeds size limit");
            if (total < enc::kHeaderLen) {                       // thu du 18 byte dau roi kiem tra ngay
                const auto take = std::min<std::size_t>(n, enc::kHeaderLen - static_cast<std::size_t>(total));
                std::copy_n(reinterpret_cast<const std::uint8_t*>(buf.data()), take,
                            head.begin() + static_cast<std::ptrdiff_t>(total));
                if (total + take == enc::kHeaderLen) (void)enc::parse_header(head);
            }
            out.write(buf.data(), static_cast<std::streamsize>(n));
            if (!out) throw std::runtime_error("blob write failed");
            total += n;
        }
        if (in.bad()) throw std::runtime_error("blob read failed");
        if (total < kMinBlobSize) throw enc::FormatError("not a valid .enc file (too short)");
        out.close();
        if (!out) throw std::runtime_error("blob write failed");

        // Tao dich "neu chua ton tai" mot cach nguyen tu (hard link that bai neu dich da co).
        std::error_code ec;
        fs::create_hard_link(tmp, dest, ec);
        if (ec) {
            if (fs::exists(dest)) throw BlobExists("note already stored");
            // He thong tep khong ho tro hard link: dung rename (van nguyen tu).
            std::error_code ec2;
            fs::rename(tmp, dest, ec2);
            if (ec2) throw std::runtime_error("cannot finalize blob: " + ec2.message());
        }
    } catch (...) {
        std::error_code ec;
        fs::remove(tmp, ec);
        throw;
    }
    std::error_code ec;
    fs::remove(tmp, ec);
    return total;
}

bool BlobStorage::exists(const enc::NoteId& id) const {
    std::error_code ec;
    return fs::is_regular_file(path_for(id), ec);
}

std::uint64_t BlobStorage::size(const enc::NoteId& id) const {
    std::error_code ec;
    const auto s = fs::file_size(path_for(id), ec);
    if (ec) throw BlobNotFound("note not found");
    return s;
}

std::ifstream BlobStorage::open(const enc::NoteId& id) const {
    std::ifstream f(path_for(id), std::ios::binary);
    if (!f) throw BlobNotFound("note not found");
    return f;
}

bool BlobStorage::remove(const enc::NoteId& id) {
    std::error_code ec;
    return fs::remove(path_for(id), ec) && !ec;
}

} // namespace sn
