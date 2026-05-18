/**
 * @file hash.h
 * @brief SHA-256 hashing interface — pure C++17, zero external dependencies.
 *
 * Used for:
 *   • Password storage: server stores sha256(password) rather than plaintext.
 *   • Message integrity: 32-byte digest appended to every wire frame,
 *     allowing recipients to verify payload has not been tampered with.
 */
#pragma once
#include <string>
#include <array>
#include <cstdint>

/**
 * @brief Compute the SHA-256 digest of @p input.
 * @return 64-character lowercase hex string (e.g. "a7f3...").
 */
std::string sha256(const std::string& input);

/**
 * @brief Return the raw 32-byte SHA-256 digest as a binary array.
 */
std::array<uint8_t, 32> sha256_raw(const std::string& input);
