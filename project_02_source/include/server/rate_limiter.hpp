#pragma once
// Token-Bucket Rate Limiter chong brute-force dang nhap (TV2).
// Thread-safe, dung steady_clock (khong bi anh huong khi chinh dong ho he thong).
#include <chrono>
#include <mutex>
#include <string>
#include <unordered_map>

namespace sn {

struct RateLimitResult {
    bool allowed = true;
    int retry_after_seconds = 0;
};

class RateLimiter {
public:
    // capacity: so request toi da trong 1 burst (vd 5)
    // refill_per_sec: toc do hoi phuc token moi giay (vd 5.0 / 60.0 = 5 lan/phut)
    RateLimiter(double capacity, double refill_per_sec);

    RateLimitResult allow(const std::string& key);
    void reset(const std::string& key);
    void clear();

private:
    struct Bucket {
        double tokens = 0.0;
        std::chrono::steady_clock::time_point last_refill{};
    };

    double capacity_;
    double refill_per_sec_;
    std::mutex mtx_;
    std::unordered_map<std::string, Bucket> buckets_;
};

} // namespace sn
