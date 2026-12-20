#include "server/rate_limiter.hpp"
#include <algorithm>
#include <cmath>
#include <stdexcept>

namespace sn {

namespace {
constexpr std::size_t kCleanupThreshold = 4096;
}

RateLimiter::RateLimiter(double capacity, double refill_per_sec)
    : capacity_(capacity), refill_per_sec_(refill_per_sec) {
    if (capacity_ < 1.0 || refill_per_sec_ <= 0.0)
        throw std::invalid_argument("RateLimiter: capacity >= 1 and refill_per_sec > 0 required");
}

RateLimitResult RateLimiter::allow(const std::string& key) {
    const auto now = std::chrono::steady_clock::now();
    std::lock_guard lock(mtx_);

    if (buckets_.size() >= kCleanupThreshold) {
        // Don cac bucket da day hoan toan de tranh ro ri RAM khi nhieu IP tan cong
        const double full_sec = capacity_ / refill_per_sec_;
        for (auto it = buckets_.begin(); it != buckets_.end();) {
            const double elapsed =
                std::chrono::duration<double>(now - it->second.last_refill).count();
            if (it->second.tokens + elapsed * refill_per_sec_ >= capacity_ && elapsed > full_sec) {
                it = buckets_.erase(it);
            } else {
                ++it;
            }
        }
    }

    auto [it, inserted] = buckets_.try_emplace(key, Bucket{capacity_, now});
    Bucket& b = it->second;
    if (!inserted) {
        const double elapsed = std::chrono::duration<double>(now - b.last_refill).count();
        if (elapsed > 0.0) {
            b.tokens = std::min(capacity_, b.tokens + elapsed * refill_per_sec_);
            b.last_refill = now;
        }
    }

    if (b.tokens >= 1.0) {
        b.tokens -= 1.0;
        return {true, 0};
    }

    const double needed = 1.0 - b.tokens;
    const int retry_after = std::max(1, static_cast<int>(std::ceil(needed / refill_per_sec_)));
    return {false, retry_after};
}

void RateLimiter::reset(const std::string& key) {
    std::lock_guard lock(mtx_);
    buckets_.erase(key);
}

void RateLimiter::clear() {
    std::lock_guard lock(mtx_);
    buckets_.clear();
}

} // namespace sn
