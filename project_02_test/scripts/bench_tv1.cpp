// Benchmark A/B cho TV1. Chay:  bench_tv1 all [--mem-mb 200] [--share-mb 50] [--comp-mb 20]
//                                              [--text file.txt] [--pdf file.pdf] [--packed file.docx|zip|jpg] [--runs 3] [--tmp D:/thu_muc_tam]
// Tra ve bang Markdown de dan vao bao cao. RAM dinh duoc do trong tien trinh con rieng cho tung phuong an.
#ifdef _WIN32
#  define NOMINMAX
#  include <windows.h>
#  include <psapi.h>
#else
#  include <sys/resource.h>
#endif
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <string>
#include <vector>
#include "common/crypto_core.hpp"
#include "common/hex.hpp"

using namespace sn;
namespace fs = std::filesystem;

namespace {

double now_s() {
    return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}
std::uint64_t peak_rss_bytes() {
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS pmc{};
    GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc);
    return pmc.PeakWorkingSetSize;
#else
    rusage u{};
    getrusage(RUSAGE_SELF, &u);
    return static_cast<std::uint64_t>(u.ru_maxrss) * 1024;
#endif
}
template <class F> double median_time(int runs, F&& f) {
    std::vector<double> t;
    for (int i = 0; i < runs; ++i) { const double s = now_s(); f(); t.push_back(now_s() - s); }
    std::sort(t.begin(), t.end());
    return t[t.size() / 2];
}
std::string mb(double bytes) { std::ostringstream o; o << std::fixed << std::setprecision(1) << bytes / 1048576.0; return o.str(); }
std::string f2(double x) { std::ostringstream o; o << std::fixed << std::setprecision(2) << x; return o.str(); }
std::string pct(double x) { std::ostringstream o; o << std::fixed << std::setprecision(1) << x << "%"; return o.str(); }

enc::NoteId new_id() {
    enc::NoteId id{};
    auto r = random_bytes(16);
    std::copy(r.begin(), r.end(), id.begin());
    return id;
}

void make_random_file(const fs::path& p, std::uint64_t bytes) {
    std::ofstream o(p, std::ios::binary | std::ios::trunc);
    std::vector<std::uint8_t> buf(1 << 20);
    for (std::uint64_t done = 0; done < bytes;) {
        const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(buf.size(), bytes - done));
        auto r = random_bytes(n);
        o.write(reinterpret_cast<const char*>(r.data()), static_cast<std::streamsize>(n));
        done += n;
    }
}
// Van ban gia lap (tu vung gioi han, ty le nen tuong tu van ban/log thuc)
void make_text_file(const fs::path& p, std::uint64_t bytes) {
    static const char* words[] = {"secure", "note", "share", "link", "expire", "user", "token", "encrypt",
        "server", "client", "key", "access", "view", "time", "the", "and", "of", "to", "in", "is", "with",
        "report", "meeting", "project", "deadline", "update", "status", "review", "data", "file", "system"};
    std::mt19937_64 g(42);
    std::ofstream o(p, std::ios::binary | std::ios::trunc);
    std::string line;
    for (std::uint64_t done = 0; done < bytes;) {
        line.clear();
        const int n = 8 + static_cast<int>(g() % 12);
        for (int i = 0; i < n; ++i) { line += words[g() % (sizeof(words) / sizeof(*words))]; line += ' '; }
        line += std::to_string(g() % 100000) + "\n";
        o << line;
        done += line.size();
    }
}
// Gia lap PDF: header %PDF + noi dung da nen (ngau nhien)
void make_pdfish_file(const fs::path& p, std::uint64_t bytes) {
    make_random_file(p, bytes);
    std::fstream f(p, std::ios::in | std::ios::out | std::ios::binary);
    f.write("%PDF-1.7\n", 9);
}

// ---------- Baseline: doc ca tep vao RAM + AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC) ----------
void encrypt_whole_cbc_hmac(const fs::path& in_path, const fs::path& out_path) {
    std::ifstream in(in_path, std::ios::binary);
    std::vector<std::uint8_t> pt((std::istreambuf_iterator<char>(in)), {});
    auto key_enc = random_bytes(32), key_mac = random_bytes(32), iv = random_bytes(16);

    std::vector<std::uint8_t> out(16 + pt.size() + 16 + 32);
    std::copy(iv.begin(), iv.end(), out.begin());
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    int len = 0, total = 0;
    EVP_EncryptInit_ex(c, EVP_aes_256_cbc(), nullptr, key_enc.data(), iv.data());
    EVP_EncryptUpdate(c, out.data() + 16, &len, pt.data(), static_cast<int>(pt.size()));
    total = len;
    EVP_EncryptFinal_ex(c, out.data() + 16 + total, &len);
    total += len;
    EVP_CIPHER_CTX_free(c);
    out.resize(16 + static_cast<std::size_t>(total));
    unsigned int mlen = 0;
    std::uint8_t mac[32];
    HMAC(EVP_sha256(), key_mac.data(), 32, out.data(), out.size(), mac, &mlen);
    out.insert(out.end(), mac, mac + mlen);
    std::ofstream o(out_path, std::ios::binary | std::ios::trunc);
    o.write(reinterpret_cast<const char*>(out.data()), static_cast<std::streamsize>(out.size()));
}

EncryptOptions no_compress() { EncryptOptions o; o.adaptive_compression = false; return o; }

// ---------- Che do tien trinh con: do RAM dinh cua mot phuong an ----------
int child_mode(const std::string& mode, const fs::path& in_path) {
    const fs::path out = in_path.string() + "." + mode + ".out";
    const double s = now_s();
    if (mode == "mem-baseline") {
        encrypt_whole_cbc_hmac(in_path, out);
    } else {
        auto kek = random_secure(32);
        encrypt_file(in_path, out, kek.span(), new_id(), "bench.bin", no_compress());
    }
    const double t = now_s() - s;
    std::error_code ec;
    const auto size = fs::file_size(out, ec);
    fs::remove(out, ec);
    std::cout << "RESULT " << peak_rss_bytes() << " " << t << " " << size << "\n";
    return 0;
}

struct ChildResult { double peak = 0, secs = 0, outsize = 0; bool ok = false; };
ChildResult run_child(const fs::path& exe, const std::string& mode, const fs::path& file) {
    std::string cmd = "\"" + exe.string() + "\" " + mode + " \"" + file.string() + "\"";
#ifdef _WIN32
    cmd = "\"" + cmd + "\"";
    FILE* pipe = _popen(cmd.c_str(), "r");
#else
    FILE* pipe = popen(cmd.c_str(), "r");
#endif
    ChildResult r;
    if (!pipe) return r;
    char line[256];
    while (std::fgets(line, sizeof line, pipe)) {
        double a, b, c;
        if (std::sscanf(line, "RESULT %lf %lf %lf", &a, &b, &c) == 3) { r.peak = a; r.secs = b; r.outsize = c; r.ok = true; }
    }
#ifdef _WIN32
    _pclose(pipe);
#else
    pclose(pipe);
#endif
    return r;
}

} // namespace

int main(int argc, char** argv) {
    if (argc >= 3 && (std::string(argv[1]) == "mem-baseline" || std::string(argv[1]) == "mem-stream"))
        return child_mode(argv[1], argv[2]);

    int mem_mb = 200, share_mb = 50, comp_mb = 20, runs = 3;
    fs::path text_file, pdf_file, packed_file, tmp_root = fs::temp_directory_path();
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> std::string { return i + 1 < argc ? argv[++i] : ""; };
        if (a == "--mem-mb") mem_mb = std::atoi(next().c_str());
        else if (a == "--share-mb") share_mb = std::atoi(next().c_str());
        else if (a == "--comp-mb") comp_mb = std::atoi(next().c_str());
        else if (a == "--runs") runs = std::max(1, std::atoi(next().c_str()));
        else if (a == "--text") text_file = next();
        else if (a == "--pdf") pdf_file = next();
        else if (a == "--packed") packed_file = next();
        else if (a == "--tmp") tmp_root = next();
    }
    if (argc < 2 || std::string(argv[1]) != "all") {
        std::cerr << "Usage: bench_tv1 all [--mem-mb N] [--share-mb N] [--comp-mb N] [--runs N] [--text f] [--pdf f] [--packed f] [--tmp dir]\n";
        return 1;
    }

    fs::create_directories(tmp_root);
    const fs::path tmp = tmp_root / ("sn_bench_" + to_hex(random_bytes(4)));
    fs::create_directories(tmp);
    auto kek = random_secure(32);
    const auto exe = fs::absolute(argv[0]);

    std::cout << "# Ket qua benchmark TV1\n\n"
              << "- Thu muc tam: `" << tmp.string() << "`  |  so lan chay moi phep do (lay trung vi): " << runs << "\n"
              << "- Phien ban OpenSSL: " << OpenSSL_version(OPENSSL_VERSION) << "\n\n";

    // ===== 1. Chia se file cho 10 nguoi: ma hoa lai vs Envelope (wrap DEK) =====
    {
        const fs::path src = tmp / "share.bin";
        make_random_file(src, static_cast<std::uint64_t>(share_mb) << 20);
        const int N = 10;
        std::uint64_t base_bytes = 0, opt_bytes = 0;

        const double t_base = median_time(runs, [&] {
            base_bytes = 0;
            for (int i = 0; i < N; ++i) {
                const fs::path o = tmp / ("share_base_" + std::to_string(i) + ".enc");
                encrypt_file(src, o, kek.span(), new_id(), "f.bin", no_compress());
                base_bytes += fs::file_size(o);
                fs::remove(o);
            }
        });
        double t_enc_once = 0;
        {
            std::vector<double> ts;
            for (int r = 0; r < runs; ++r) {
                const fs::path o = tmp / "share_opt.enc";
                const double t0 = now_s();
                encrypt_file(src, o, kek.span(), new_id(), "f.bin", no_compress());
                ts.push_back(now_s() - t0);
                opt_bytes = fs::file_size(o);
                fs::remove(o);
            }
            std::sort(ts.begin(), ts.end());
            t_enc_once = ts[ts.size() / 2];
        }
        // Buoc chia se rieng: unwrap DEK 1 lan + wrap cho 10 nguoi nhan
        const auto id = new_id();
        const fs::path o = tmp / "share_opt2.enc";
        auto ef = encrypt_file(src, o, kek.span(), id, "f.bin", no_compress());
        std::vector<SecureBytes> session;
        for (int i = 0; i < N; ++i) session.push_back(random_secure(32));
        std::uint64_t wrapped_bytes = 0;
        const double t_share = median_time(runs, [&] {
            wrapped_bytes = 0;
            auto dek_raw = unwrap_key(kek.span(), id, ef.wrapped_dek);
            for (int i = 0; i < N; ++i) wrapped_bytes += wrap_key(session[i].span(), id, dek_raw).size();
        });
        fs::remove(o);
        const double total_opt_bytes = static_cast<double>(opt_bytes + wrapped_bytes);

        const double t_opt_total = t_enc_once + t_share;
        std::cout << "## 1. Chia se file " << share_mb << " MB cho " << N << " nguoi\n\n"
                  << "| Phuong an | Dung luong luu tru | Tong thoi gian cho " << N << " luot chia se | Chi phi them cho moi nguoi nhan |\n|---|---|---|---|\n"
                  << "| Baseline: ma hoa lai, luu " << N << " ban ciphertext | " << mb(static_cast<double>(base_bytes)) << " MB | " << f2(t_base) << " s | " << f2(t_base / N) << " s |\n"
                  << "| Envelope: 1 ban ciphertext + " << N << " DEK da boc | " << mb(total_opt_bytes) << " MB | " << f2(t_opt_total) << " s | " << f2(t_share / N * 1e6) << " us |\n\n"
                  << "- Giam dung luong: **" << pct((1 - total_opt_bytes / static_cast<double>(base_bytes)) * 100) << "**\n"
                  << "- Tong thoi gian " << N << " luot chia se nhanh hon: **" << f2(t_base / t_opt_total) << "x**\n"
                  << "- Moi nguoi nhan them chi ton " << wrapped_bytes / N << " byte va khoang " << f2(t_share / N * 1e6) << " us (nhanh hon ma hoa lai **" << f2((t_base / N) / (t_share / N)) << "x**).\n\n";
        fs::remove(src);
    }

    // ===== 2. Ma hoa tep lon: RAM dinh va toc do =====
    {
        const fs::path src = tmp / "big.bin";
        make_random_file(src, static_cast<std::uint64_t>(mem_mb) << 20);
        auto base = run_child(exe, "mem-baseline", src);
        auto strm = run_child(exe, "mem-stream", src);
        std::cout << "## 2. Ma hoa tep " << mem_mb << " MB: RAM dinh va toc do\n\n";
        if (base.ok && strm.ok) {
            std::cout << "| Phuong an | RAM dinh | Thoi gian | Thong luong |\n|---|---|---|---|\n"
                      << "| Baseline: doc ca tep vao RAM + AES-256-CBC + HMAC-SHA256 | " << mb(base.peak) << " MB | " << f2(base.secs) << " s | " << f2(mem_mb / base.secs) << " MB/s |\n"
                      << "| Streaming 64 KB chunk + AES-256-GCM | " << mb(strm.peak) << " MB | " << f2(strm.secs) << " s | " << f2(mem_mb / strm.secs) << " MB/s |\n\n"
                      << "- Giam RAM dinh: **" << pct((1 - strm.peak / base.peak) * 100) << "**\n"
                      << "- Toc do: **" << f2(base.secs / strm.secs) << "x** so voi baseline\n\n";
        } else {
            std::cout << "(Khong chay duoc tien trinh con do RAM. Chay thu cong: `bench_tv1 mem-baseline <file>` va `bench_tv1 mem-stream <file>`.)\n\n";
        }
        fs::remove(src);
    }

    // ===== 3. Nen Zstd: khong nen / nen mu / adaptive =====
    {
        const bool real_text = !text_file.empty(), real_pdf = !pdf_file.empty();
        fs::path tf = text_file, pf = pdf_file;
        if (!real_text) { tf = tmp / "sample.txt"; make_text_file(tf, static_cast<std::uint64_t>(comp_mb) << 20); }
        if (!real_pdf) { pf = tmp / "sample.pdf"; make_pdfish_file(pf, static_cast<std::uint64_t>(comp_mb) << 20); }

        std::cout << "## 3. Nen Zstd: khong nen vs nen mu vs Adaptive Gate\n\n"
                  << "- Tep van ban: `" << (real_text ? tf.string() : std::string("(du lieu gia lap)")) << "`, tep PDF: `"
                  << (real_pdf ? pf.string() : std::string("(du lieu gia lap, header %PDF + noi dung da nen)")) << "`\n";
        if (!real_text || !real_pdf)
            std::cout << "- **Luu y:** dang dung du lieu gia lap. De co so lieu cho bao cao, chay lai voi `--text <file.txt> --pdf <file.pdf>`.\n";
        std::cout << "\n| Tep | Phuong an | Kich thuoc goc | Sau ma hoa | Giam | Thoi gian | Nen? |\n|---|---|---|---|---|---|---|\n";

        auto row = [&](const std::string& label, const fs::path& f) {
            const double orig = static_cast<double>(fs::file_size(f));
            struct V { const char* name; EncryptOptions o; } vs[3];
            vs[0] = {"Khong nen", no_compress()};
            vs[1] = {"Nen mu (moi tep)", [] { EncryptOptions o; o.force_compression = true; return o; }()};
            vs[2] = {"Adaptive Gate", EncryptOptions{}};
            double t_blind = 0;
            for (auto& v : vs) {
                const fs::path out = tmp / "c.enc";
                bool compressed = false;
                const double t = median_time(runs, [&] {
                    auto ef = encrypt_file(f, out, kek.span(), new_id(), "f", v.o);
                    compressed = ef.compressed;
                });
                const double sz = static_cast<double>(fs::file_size(out));
                fs::remove(out);
                if (std::string(v.name) == "Nen mu (moi tep)") t_blind = t;
                std::cout << "| " << label << " | " << v.name << " | " << mb(orig) << " MB | " << mb(sz) << " MB | "
                          << pct((1 - sz / orig) * 100) << " | " << f2(t) << " s | " << (compressed ? "co" : "khong") << " |\n";
                if (std::string(v.name) == "Adaptive Gate" && t_blind > 0)
                    std::cout << "| | _Adaptive nhanh hon nen mu_ | | | | **" << f2(t_blind / t) << "x** | |\n";
            }
        };
        row("van ban", tf);
        row("pdf", pf);
        if (!packed_file.empty()) {
            row("da nen san (" + packed_file.extension().string() + ")", packed_file);
        } else {
            std::cout << "\n- Chua co tep da nen san: them `--packed <file.docx|zip|jpg>` de do truong hop Gate co loi nhat.\n";
        }
        std::cout << "\n";
    }

    // ===== 4. Kich thuoc chunk =====
    {
        const fs::path src = tmp / "chunk.bin";
        const int sz = std::min(mem_mb, 128);
        make_random_file(src, static_cast<std::uint64_t>(sz) << 20);
        std::cout << "## 4. Anh huong kich thuoc chunk (ma hoa " << sz << " MB, AES-256-GCM)\n\n"
                  << "| Chunk | Thoi gian | Thong luong | Overhead dung luong |\n|---|---|---|---|\n";
        for (std::uint32_t c : {4096u, 16384u, 65536u, 262144u, 1048576u}) {
            EncryptOptions o = no_compress();
            o.chunk_size = c;
            const fs::path out = tmp / "chunk.enc";
            const double t = median_time(runs, [&] { encrypt_file(src, out, kek.span(), new_id(), "f", o); });
            const double osz = static_cast<double>(fs::file_size(out));
            fs::remove(out);
            std::cout << "| " << c / 1024 << " KB | " << f2(t) << " s | " << f2(sz / t) << " MB/s | "
                      << pct((osz / (static_cast<double>(sz) * 1048576.0) - 1) * 100) << " |\n";
        }
        std::cout << "\n";
        fs::remove(src);
    }

    std::error_code ec;
    fs::remove_all(tmp, ec);
    return 0;
}
