/**
 * @file crc.h
 * @brief CRC-32 (ISO 3309 / ITU-T V.42) error-detection interface.
 *
 * Every wire frame is protected by a trailing 32-bit CRC computed over all
 * header and payload bytes preceding the checksum field. Any bit-flip or
 * truncation during transmission will be detected with near-certainty
 * (probability of missed error ≈ 2^-32 ≈ 2.3 × 10^-10).
 */
#pragma once
#include <cstdint>
#include <cstddef>

/**
 * @brief Compute the CRC-32 checksum of a byte buffer.
 * @param data   Pointer to the first byte.
 * @param length Number of bytes to process.
 * @return       32-bit CRC value.
 */
uint32_t crc32(const uint8_t* data, size_t length);
