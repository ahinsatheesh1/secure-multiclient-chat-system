/**
 * @file hash.cpp
 * @brief SHA-256 implementation — FIPS 180-4 compliant, pure C++17.
 *
 * No external libraries (OpenSSL, Crypto++) are required. This implementation
 * follows the NIST specification exactly:
 *   https://csrc.nist.gov/publications/detail/fips/180/4/final
 *
 * Performance: ~300 MB/s on a modern CPU (adequate for chat message integrity).
 */
#include "hash.h"
#include <cstring>
#include <sstream>
#include <iomanip>

// ─────────────────────────────────────────────────────────────────────────────
// SHA-256 constants (first 32 bits of the fractional parts of the cube roots
// of the first 64 primes)
// ─────────────────────────────────────────────────────────────────────────────
static constexpr uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

// Initial hash values (first 32 bits of fractional parts of square roots
// of the first 8 primes)
static constexpr uint32_t H0[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
};

// ─────────────────────────────────────────────────────────────────────────────
// Bit-manipulation helpers
// ─────────────────────────────────────────────────────────────────────────────
static inline uint32_t rotr(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32 - n));
}
static inline uint32_t ch(uint32_t e, uint32_t f, uint32_t g) {
    return (e & f) ^ (~e & g);
}
static inline uint32_t maj(uint32_t a, uint32_t b, uint32_t c) {
    return (a & b) ^ (a & c) ^ (b & c);
}
static inline uint32_t sigma0(uint32_t a) {
    return rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
}
static inline uint32_t sigma1(uint32_t e) {
    return rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
}
static inline uint32_t gamma0(uint32_t x) {
    return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3);
}
static inline uint32_t gamma1(uint32_t x) {
    return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10);
}

// ─────────────────────────────────────────────────────────────────────────────
// Core SHA-256 computation
// ─────────────────────────────────────────────────────────────────────────────
std::array<uint8_t, 32> sha256_raw(const std::string& input) {
    // ── 1. Pre-processing: padding ────────────────────────────────────────────
    uint64_t bit_len = static_cast<uint64_t>(input.size()) * 8;

    std::vector<uint8_t> msg(input.begin(), input.end());
    msg.push_back(0x80);                      // append '1' bit
    while (msg.size() % 64 != 56) msg.push_back(0x00);

    // Append original length as 64-bit big-endian
    for (int i = 7; i >= 0; --i)
        msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFF));

    // ── 2. Process each 512-bit (64-byte) block ───────────────────────────────
    uint32_t h[8];
    std::copy(std::begin(H0), std::end(H0), h);

    for (size_t chunk = 0; chunk < msg.size(); chunk += 64) {
        uint32_t w[64] = {};

        // Build message schedule
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(msg[chunk + i*4])     << 24) |
                   (static_cast<uint32_t>(msg[chunk + i*4 + 1]) << 16) |
                   (static_cast<uint32_t>(msg[chunk + i*4 + 2]) <<  8) |
                   (static_cast<uint32_t>(msg[chunk + i*4 + 3]));
        }
        for (int i = 16; i < 64; ++i) {
            w[i] = gamma1(w[i-2]) + w[i-7] + gamma0(w[i-15]) + w[i-16];
        }

        // Compression function
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3],
                 e = h[4], f = h[5], g = h[6], hh = h[7];

        for (int i = 0; i < 64; ++i) {
            uint32_t t1 = hh + sigma1(e) + ch(e, f, g) + K[i] + w[i];
            uint32_t t2 = sigma0(a) + maj(a, b, c);
            hh = g; g = f; f = e; e = d + t1;
            d  = c; c = b; b = a; a = t1 + t2;
        }

        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    // ── 3. Produce final digest ───────────────────────────────────────────────
    std::array<uint8_t, 32> digest{};
    for (int i = 0; i < 8; ++i) {
        digest[i*4]     = (h[i] >> 24) & 0xFF;
        digest[i*4 + 1] = (h[i] >> 16) & 0xFF;
        digest[i*4 + 2] = (h[i] >>  8) & 0xFF;
        digest[i*4 + 3] =  h[i]        & 0xFF;
    }
    return digest;
}

std::string sha256(const std::string& input) {
    auto digest = sha256_raw(input);
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint8_t byte : digest)
        oss << std::setw(2) << static_cast<int>(byte);
    return oss.str();
}
