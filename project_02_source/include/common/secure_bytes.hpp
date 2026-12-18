#pragma once
// SecureBytes: vung nho chua khoa. Chi cho move, khoa trang nho (chong swap)
// va xoa bang OPENSSL_cleanse khi huy (chong dead-store elimination).
#include <openssl/crypto.h>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>
#ifdef _WIN32
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#else
#  include <sys/mman.h>
#endif

namespace sn {

class SecureBytes {
public:
    SecureBytes() = default;
    explicit SecureBytes(std::size_t n) : data_(n) { lock(); }
    SecureBytes(std::span<const std::uint8_t> src) : data_(src.begin(), src.end()) { lock(); }

    SecureBytes(const SecureBytes&) = delete;
    SecureBytes& operator=(const SecureBytes&) = delete;

    SecureBytes(SecureBytes&& o) noexcept : data_(std::move(o.data_)), locked_(o.locked_) {
        o.data_.clear();
        o.locked_ = false;
    }
    SecureBytes& operator=(SecureBytes&& o) noexcept {
        if (this != &o) {
            wipe();
            data_ = std::move(o.data_);
            locked_ = o.locked_;
            o.data_.clear();
            o.locked_ = false;
        }
        return *this;
    }
    ~SecureBytes() { wipe(); }

    std::uint8_t* data() noexcept { return data_.data(); }
    const std::uint8_t* data() const noexcept { return data_.data(); }
    std::size_t size() const noexcept { return data_.size(); }
    bool empty() const noexcept { return data_.empty(); }
    std::span<std::uint8_t> span() noexcept { return {data_.data(), data_.size()}; }
    std::span<const std::uint8_t> span() const noexcept { return {data_.data(), data_.size()}; }

    // Xoa noi dung ngay (khong cho giai phong bo nho).
    void zeroize() noexcept {
        if (!data_.empty()) OPENSSL_cleanse(data_.data(), data_.size());
    }

private:
    void lock() noexcept {
        if (data_.empty()) return;
#ifdef _WIN32
        locked_ = VirtualLock(data_.data(), data_.size()) != 0;
#else
        locked_ = mlock(data_.data(), data_.size()) == 0;
#endif
        // Khoa that bai (het quota...) khong phai loi nghiem trong: van xoa khi huy.
    }
    void wipe() noexcept {
        if (data_.empty()) return;
        OPENSSL_cleanse(data_.data(), data_.size());
#ifdef _WIN32
        if (locked_) VirtualUnlock(data_.data(), data_.size());
#else
        if (locked_) munlock(data_.data(), data_.size());
#endif
        data_.clear();
        locked_ = false;
    }

    std::vector<std::uint8_t> data_;
    bool locked_ = false;
};

} // namespace sn
