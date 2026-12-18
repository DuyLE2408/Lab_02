#include "common/file_crypto.hpp"
#include <openssl/crypto.h>
#include <array>
#include <fstream>
#include <limits>
#include <stdexcept>
#include "common/aes_gcm.hpp"
#include "common/random.hpp"
#include "common/secure_bytes.hpp"

namespace sn {

namespace fs = std::filesystem;
using namespace enc;

namespace {

void write_all(std::ostream& out, const std::uint8_t* p, std::size_t n) {
    out.write(reinterpret_cast<const char*>(p), static_cast<std::streamsize>(n));
    if (!out) throw std::runtime_error("write failed");
}
void write_all(std::ostream& out, const std::vector<std::uint8_t>& v) {
    write_all(out, v.data(), v.size());
}
bool read_exact(std::istream& in, std::uint8_t* p, std::size_t n) {
    in.read(reinterpret_cast<char*>(p), static_cast<std::streamsize>(n));
    return static_cast<std::size_t>(in.gcount()) == n;
}
bool at_eof(std::istream& in) { return in.peek() == std::char_traits<char>::eof(); }

} // namespace

EncryptStats encrypt_stream(std::istream& in, std::ostream& out,
                            std::span<const std::uint8_t> dek, const NoteId& note_id,
                            std::string_view metadata, std::uint8_t flags,
                            std::uint32_t chunk_size) {
    if (chunk_size == 0 || chunk_size > kMaxChunk) throw std::invalid_argument("bad chunk size");
    if (metadata.size() > 0xFFFF) throw std::invalid_argument("metadata too long");

    Header h;
    h.flags = flags;
    h.chunk_size = chunk_size;
    auto nonce_seed = random_bytes(kBaseNonceLen);       // base_nonce MOI cho moi tep
    std::copy(nonce_seed.begin(), nonce_seed.end(), h.base_nonce.begin());
    const HeaderBytes raw = serialize_header(h);
    write_all(out, raw.data(), raw.size());

    // Metadata
    {
        std::array<std::uint8_t, kGcmTagLen> tag{};
        std::span<const std::uint8_t> m(reinterpret_cast<const std::uint8_t*>(metadata.data()),
                                        metadata.size());
        auto ct = aes256gcm_encrypt(dek, chunk_nonce(h, kMetaIndex, kFinalMeta),
                                    chunk_aad(raw, note_id, kMetaIndex, kFinalMeta), m, tag);
        std::vector<std::uint8_t> rec;
        put_u16(rec, static_cast<std::uint16_t>(ct.size()));
        rec.insert(rec.end(), ct.begin(), ct.end());
        rec.insert(rec.end(), tag.begin(), tag.end());
        write_all(out, rec);
    }

    EncryptStats st;
    std::vector<std::uint8_t> buf(chunk_size);
    for (std::uint32_t idx = 0;; ++idx) {
        if (idx >= kMaxChunks) throw std::runtime_error("file too large");
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(chunk_size));
        if (in.bad()) throw std::runtime_error("read failed");
        const auto n = static_cast<std::size_t>(in.gcount());
        const bool final = at_eof(in);
        const std::uint8_t fl = final ? kFinalYes : kFinalNo;

        std::array<std::uint8_t, kGcmTagLen> tag{};
        auto ct = aes256gcm_encrypt(dek, chunk_nonce(h, idx, fl), chunk_aad(raw, note_id, idx, fl),
                                    std::span<const std::uint8_t>(buf.data(), n), tag);
        std::vector<std::uint8_t> rec;
        rec.reserve(4 + ct.size() + tag.size());
        put_u32(rec, static_cast<std::uint32_t>(ct.size()));
        rec.insert(rec.end(), ct.begin(), ct.end());
        rec.insert(rec.end(), tag.begin(), tag.end());
        write_all(out, rec);

        st.plaintext_bytes += n;
        st.chunks++;
        if (final) break;
    }
    OPENSSL_cleanse(buf.data(), buf.size());
    out.flush();
    if (!out) throw std::runtime_error("write failed");
    return st;
}

DecryptResult decrypt_stream(std::istream& in, std::ostream& out,
                             std::span<const std::uint8_t> dek, const NoteId& note_id) {
    HeaderBytes raw{};
    if (!read_exact(in, raw.data(), raw.size())) throw FormatError("truncated header");
    const Header h = parse_header(raw);

    DecryptResult res;
    res.flags = h.flags;

    // Metadata
    {
        std::uint8_t lenb[2];
        if (!read_exact(in, lenb, 2)) throw FormatError("truncated metadata");
        const std::size_t len = get_u16(lenb);
        std::vector<std::uint8_t> ct(len);
        std::array<std::uint8_t, kGcmTagLen> tag{};
        if ((len && !read_exact(in, ct.data(), len)) || !read_exact(in, tag.data(), tag.size()))
            throw FormatError("truncated metadata");
        auto m = aes256gcm_decrypt(dek, chunk_nonce(h, kMetaIndex, kFinalMeta),
                                   chunk_aad(raw, note_id, kMetaIndex, kFinalMeta), ct, tag);
        res.metadata.assign(m.begin(), m.end());
    }

    std::vector<std::uint8_t> ct;
    for (std::uint32_t idx = 0;; ++idx) {
        if (idx >= kMaxChunks) throw FormatError("too many chunks");
        std::uint8_t lenb[4];
        if (!read_exact(in, lenb, 4)) throw FormatError("truncated file (missing chunk)");
        const std::uint32_t len = get_u32(lenb);
        if (len > h.chunk_size) throw FormatError("chunk longer than declared chunk size");
        ct.resize(len);
        std::array<std::uint8_t, kGcmTagLen> tag{};
        if ((len && !read_exact(in, ct.data(), len)) || !read_exact(in, tag.data(), tag.size()))
            throw FormatError("truncated chunk");

        const bool final = at_eof(in);      // chunk cuoi <=> het du lieu
        const std::uint8_t fl = final ? kFinalYes : kFinalNo;
        auto pt = aes256gcm_decrypt(dek, chunk_nonce(h, idx, fl), chunk_aad(raw, note_id, idx, fl),
                                    ct, tag);
        write_all(out, pt.data(), pt.size());
        res.plaintext_bytes += pt.size();
        if (!pt.empty()) OPENSSL_cleanse(pt.data(), pt.size());
        if (final) break;
    }
    out.flush();
    if (!out) throw std::runtime_error("write failed");
    return res;
}

EncryptedFile encrypt_file(const fs::path& in_path, const fs::path& out_path,
                           std::span<const std::uint8_t> vault_kek, const NoteId& note_id,
                           std::string_view filename) {
    std::ifstream in(in_path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open input file");
    SecureBytes dek = random_secure(kAesKeyLen);        // DEK rieng cho tung note

    EncryptedFile result;
    try {
        std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
        if (!out) throw std::runtime_error("cannot create output file");
        result.stats = encrypt_stream(in, out, dek.span(), note_id, filename);
        out.close();
        if (!out) throw std::runtime_error("write failed");
    } catch (...) {
        std::error_code ec;
        fs::remove(out_path, ec);
        throw;
    }
    result.wrapped_dek = wrap_key(vault_kek, note_id, dek.span());
    return result;
}

DecryptResult decrypt_file(const fs::path& in_path, const fs::path& out_path,
                           std::span<const std::uint8_t> vault_kek,
                           std::span<const std::uint8_t> wrapped_dek, const NoteId& note_id) {
    auto dek_raw = unwrap_key(vault_kek, note_id, wrapped_dek);
    SecureBytes dek{std::span<const std::uint8_t>(dek_raw)};
    if (!dek_raw.empty()) OPENSSL_cleanse(dek_raw.data(), dek_raw.size());

    std::ifstream in(in_path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open encrypted file");

    fs::path part = out_path;
    part += ".part";
    DecryptResult res;
    try {
        std::ofstream out(part, std::ios::binary | std::ios::trunc);
        if (!out) throw std::runtime_error("cannot create output file");
        res = decrypt_stream(in, out, dek.span(), note_id);
        out.close();
        if (!out) throw std::runtime_error("write failed");
    } catch (...) {
        std::error_code ec;
        fs::remove(part, ec);                 // khong de lai du lieu chua xac thuc
        throw;
    }
    std::error_code ec;
    fs::remove(out_path, ec);                 // Windows: rename khong ghi de
    fs::rename(part, out_path);
    return res;
}

} // namespace sn
