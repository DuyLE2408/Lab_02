#pragma once
// Encrypted Blob Storage (SERVER). Chi luu ban ma .enc, KHONG bao gio giai ma.
// TV2/TV4 goi tu cac handler HTTP: put (stream request body), open (stream response), remove.
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <istream>
#include <stdexcept>
#include <string>
#include <string_view>
#include "common/enc_format.hpp"

namespace sn {

struct BlobExists : std::runtime_error { using std::runtime_error::runtime_error; };
struct BlobNotFound : std::runtime_error { using std::runtime_error::runtime_error; };
struct BlobTooLarge : std::runtime_error { using std::runtime_error::runtime_error; };

class BlobStorage {
public:
    explicit BlobStorage(std::filesystem::path root);

    // note_id <-> 32 ky tu hex. parse_note_id CHI nhan dung 32 ky tu hex => khong the
    // chua "../" hay ky tu duong dan (chong path traversal tu URL/JSON do client gui).
    static std::string note_id_to_hex(const enc::NoteId& id);
    static bool parse_note_id(std::string_view hex, enc::NoteId& out);

    std::filesystem::path path_for(const enc::NoteId& id) const;   // root/ab/ab12...ef.enc

    // Ghi theo luong (RAM co dinh ~64 KB), nguyen tu: ghi file tam roi tao link dich,
    // khong bao gio de lai tep dang ghi do. Kiem tra header .enc va gioi han dung luong.
    //   BlobExists   : note_id da co (note la bat bien)
    //   BlobTooLarge : vuot max_bytes
    //   enc::FormatError : khong phai tep .enc hop le
    std::uint64_t put(const enc::NoteId& id, std::istream& in, std::uint64_t max_bytes);

    bool exists(const enc::NoteId& id) const;
    std::uint64_t size(const enc::NoteId& id) const;               // BlobNotFound neu khong co
    std::ifstream open(const enc::NoteId& id) const;               // BlobNotFound neu khong co
    bool remove(const enc::NoteId& id);                            // true neu da xoa

private:
    std::filesystem::path root_;
};

} // namespace sn
