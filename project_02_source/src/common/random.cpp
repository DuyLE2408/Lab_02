#include "common/random.hpp"
#include <openssl/rand.h>
#include <limits>
#include <stdexcept>

namespace sn {

std::vector<std::uint8_t> random_bytes(std::size_t n) {
    if (n > static_cast<std::size_t>(std::numeric_limits<int>::max()))
        throw std::invalid_argument("random_bytes: size too large");
    std::vector<std::uint8_t> out(n);
    if (n && RAND_bytes(out.data(), static_cast<int>(n)) != 1)
        throw std::runtime_error("RAND_bytes failed");
    return out;
}

SecureBytes random_secure(std::size_t n) {
    if (n > static_cast<std::size_t>(std::numeric_limits<int>::max()))
        throw std::invalid_argument("random_secure: size too large");
    SecureBytes out(n);
    if (n && RAND_bytes(out.data(), static_cast<int>(n)) != 1)
        throw std::runtime_error("RAND_bytes failed");
    return out;
}

}
