/**
 * @file crc.cpp
 * @brief CRC-32 implementation using a 256-entry lookup table.
 *
 * The polynomial used is 0xEDB88320 (bit-reversed representation of
 * the standard CRC-32 polynomial 0x04C11DB7), matching Ethernet, ZIP,
 * PNG, and most network protocol standards.
 *
 * Algorithm:
 *   1. Initialise the accumulator to 0xFFFFFFFF.
 *   2. For each byte B: crc = (crc >> 8) XOR table[(crc XOR B) & 0xFF]
 *   3. Return crc XOR 0xFFFFFFFF.
 *
 * Time complexity:  O(n)
 * Space complexity: O(1) (256 × 4 = 1 KB static table)
 */
#include "crc.h"
#include <array>

// ─────────────────────────────────────────────────────────────────────────────
// Pre-computed lookup table (generated once at program start via static init)
// ─────────────────────────────────────────────────────────────────────────────
static const std::array<uint32_t, 256> build_table() {
    std::array<uint32_t, 256> t{};
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t crc = i;
        for (int bit = 0; bit < 8; ++bit) {
            if (crc & 1u)
                crc = (crc >> 1) ^ 0xEDB88320u;
            else
                crc >>= 1;
        }
        t[i] = crc;
    }
    return t;
}

static const auto CRC_TABLE = build_table();

// ─────────────────────────────────────────────────────────────────────────────
// Public API
// ─────────────────────────────────────────────────────────────────────────────
uint32_t crc32(const uint8_t* data, size_t length) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < length; ++i) {
        crc = (crc >> 8) ^ CRC_TABLE[(crc ^ data[i]) & 0xFFu];
    }
    return crc ^ 0xFFFFFFFFu;
}
