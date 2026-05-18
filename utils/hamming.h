/**
 * @file hamming.h
 * @brief Hamming(7,4) single-error-correcting code interface.
 *
 * The Hamming(7,4) code encodes 4 data bits into 7 bits by adding 3
 * parity bits, enabling detection and correction of any single-bit error.
 *
 * Bit layout of the 7-bit codeword (1-indexed, MSB first):
 *   Pos:  7   6   5   4   3   2   1
 *   Bit:  p3  p2  d4  p1  d3  d2  d1
 *
 * Parity equations:
 *   p1 (pos 4) covers positions {4,3,1}  → d3 XOR d2 XOR d1 ... wait
 *   Actually using standard Hamming bit positions (1-indexed):
 *   p1 = bit1, p2 = bit2, p3 = bit4
 *   d1 = bit3, d2 = bit5, d3 = bit6, d4 = bit7
 */
#pragma once
#include <cstdint>
#include <string>
#include <vector>

/**
 * @brief Encode a 4-bit nibble into a 7-bit Hamming codeword.
 * @param nibble  Lower 4 bits are the data bits (d4 d3 d2 d1).
 * @return        7-bit codeword (stored in the lower 7 bits of a uint8_t).
 */
uint8_t hamming_encode(uint8_t nibble);

/**
 * @brief Decode a 7-bit Hamming codeword, correcting up to 1 bit error.
 * @param code       Received 7-bit codeword (lower 7 bits used).
 * @param corrected  Set to true if a single-bit error was detected and fixed.
 * @return           Recovered 4-bit nibble.
 */
uint8_t hamming_decode(uint8_t code, bool& corrected);

/**
 * @brief Encode every byte of @p data through Hamming(7,4).
 *        Each byte produces 2 codewords (one per nibble).
 */
std::vector<uint8_t> hamming_encode_bytes(const std::string& data);

/**
 * @brief Decode a Hamming-encoded byte sequence back to the original string.
 * @param corrected_bits  Set to the total number of corrected bit-errors.
 */
std::string hamming_decode_bytes(const std::vector<uint8_t>& encoded,
                                 int& corrected_bits);
