/**
 * @file hamming.cpp
 * @brief Hamming(7,4) encode / decode implementation.
 *
 * Standard Hamming bit positions (1-indexed, bit-1 = LSB of the 7-bit word):
 *
 *   Position:  1    2    3    4    5    6    7
 *   Role:      p1   p2   d1   p3   d2   d3   d4
 *
 * Parity checks:
 *   p1 (pos 1)  covers positions {1, 3, 5, 7}  → p1 XOR d1 XOR d2 XOR d4 = 0
 *   p2 (pos 2)  covers positions {2, 3, 6, 7}  → p2 XOR d1 XOR d3 XOR d4 = 0
 *   p3 (pos 4)  covers positions {4, 5, 6, 7}  → p3 XOR d2 XOR d3 XOR d4 = 0
 *
 * Syndrome bits s1 s2 s3 (=p1 p2 p3 recalculated from received bits) give
 * the binary position of the erroneous bit, or 0 if no error.
 */
#include "hamming.h"
#include <stdexcept>

// ─────────────────────────────────────────────────────────────────────────────
// Single-nibble primitives
// ─────────────────────────────────────────────────────────────────────────────

uint8_t hamming_encode(uint8_t nibble) {
    // Extract 4 data bits (d4 = MSB, d1 = LSB)
    uint8_t d1 = (nibble >> 0) & 1;
    uint8_t d2 = (nibble >> 1) & 1;
    uint8_t d3 = (nibble >> 2) & 1;
    uint8_t d4 = (nibble >> 3) & 1;

    // Compute parity bits
    uint8_t p1 = d1 ^ d2 ^ d4;          // positions 1,3,5,7
    uint8_t p2 = d1 ^ d3 ^ d4;          // positions 2,3,6,7
    uint8_t p3 = d2 ^ d3 ^ d4;          // positions 4,5,6,7

    // Pack into 7-bit codeword: bit-1 = LSB
    //   pos:  7    6    5    4    3    2    1
    //         d4   d3   d2   p3   d1   p2   p1
    uint8_t cw = (d4 << 6) | (d3 << 5) | (d2 << 4) |
                 (p3 << 3) | (d1 << 2) | (p2 << 1) | p1;
    return cw;
}

uint8_t hamming_decode(uint8_t code, bool& corrected) {
    corrected = false;

    // Extract received bits (1-indexed)
    uint8_t r1 = (code >> 0) & 1;  // p1
    uint8_t r2 = (code >> 1) & 1;  // p2
    uint8_t r3 = (code >> 2) & 1;  // d1
    uint8_t r4 = (code >> 3) & 1;  // p3
    uint8_t r5 = (code >> 4) & 1;  // d2
    uint8_t r6 = (code >> 5) & 1;  // d3
    uint8_t r7 = (code >> 6) & 1;  // d4

    // Compute syndrome
    uint8_t s1 = r1 ^ r3 ^ r5 ^ r7;
    uint8_t s2 = r2 ^ r3 ^ r6 ^ r7;
    uint8_t s3 = r4 ^ r5 ^ r6 ^ r7;

    uint8_t syndrome = (s3 << 2) | (s2 << 1) | s1;

    if (syndrome != 0) {
        // Flip the erroneous bit (syndrome gives 1-based position)
        code ^= static_cast<uint8_t>(1u << (syndrome - 1));
        corrected = true;
        // Re-extract corrected bits
        r3 = (code >> 2) & 1;
        r5 = (code >> 4) & 1;
        r6 = (code >> 5) & 1;
        r7 = (code >> 6) & 1;
    }

    // Recover nibble: d1=r3, d2=r5, d3=r6, d4=r7
    return static_cast<uint8_t>((r7 << 3) | (r6 << 2) | (r5 << 1) | r3);
}

// ─────────────────────────────────────────────────────────────────────────────
// Byte-string helpers
// ─────────────────────────────────────────────────────────────────────────────

std::vector<uint8_t> hamming_encode_bytes(const std::string& data) {
    std::vector<uint8_t> out;
    out.reserve(data.size() * 2);
    for (unsigned char ch : data) {
        out.push_back(hamming_encode(ch & 0x0F));          // low nibble
        out.push_back(hamming_encode((ch >> 4) & 0x0F));  // high nibble
    }
    return out;
}

std::string hamming_decode_bytes(const std::vector<uint8_t>& encoded,
                                 int& corrected_bits) {
    corrected_bits = 0;
    if (encoded.size() % 2 != 0) {
        throw std::runtime_error("hamming_decode_bytes: odd encoded length");
    }
    std::string out;
    out.reserve(encoded.size() / 2);
    for (size_t i = 0; i < encoded.size(); i += 2) {
        bool c1 = false, c2 = false;
        uint8_t lo = hamming_decode(encoded[i],     c1);
        uint8_t hi = hamming_decode(encoded[i + 1], c2);
        if (c1) ++corrected_bits;
        if (c2) ++corrected_bits;
        out.push_back(static_cast<char>(lo | (hi << 4)));
    }
    return out;
}
