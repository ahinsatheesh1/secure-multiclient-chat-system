/**
 * @file crypto.h
 * @brief Classical cipher suite: Caesar, Rail Fence, and Playfair.
 *
 * All three ciphers are symmetric (same key used for encrypt/decrypt).
 * They are applied at the application layer, BEFORE the message is framed
 * and BEFORE the CRC/SHA-256 are computed, so integrity checks still pass.
 *
 * Usage in the chat client:
 *   /encrypt none          — disable encryption
 *   /encrypt caesar <N>    — ROT-N Caesar cipher (default N=13)
 *   /encrypt rail   <N>    — Rail Fence with N rails (default N=3)
 *   /encrypt playfair <KW> — Playfair with keyword KW
 */
#pragma once
#include <string>
#include "protocol.h"   // EncryptMode

// ─────────────────────────────────────────────────────────────────────────────
// High-level dispatch
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief Encrypt @p plaintext using the specified mode and key.
 * @param plaintext Text to encrypt.
 * @param mode      One of CAESAR / RAIL / PLAYFAIR. NONE returns plaintext.
 * @param key       For CAESAR: shift count string (e.g. "13").
 *                  For RAIL: number of rails string (e.g. "3").
 *                  For PLAYFAIR: keyword string.
 */
std::string encrypt(const std::string& plaintext, EncryptMode mode,
                    const std::string& key = "");

/**
 * @brief Decrypt @p ciphertext using the specified mode and key.
 */
std::string decrypt(const std::string& ciphertext, EncryptMode mode,
                    const std::string& key = "");

// ─────────────────────────────────────────────────────────────────────────────
// Individual cipher implementations (exposed for unit-testing)
// ─────────────────────────────────────────────────────────────────────────────

// Caesar (ROT-N, letters only, preserves case)
std::string caesar_encrypt(const std::string& text, int shift);
std::string caesar_decrypt(const std::string& text, int shift);

// Rail Fence (columnar transposition)
std::string rail_fence_encrypt(const std::string& text, int rails);
std::string rail_fence_decrypt(const std::string& text, int rails);

// Playfair cipher
std::string playfair_encrypt(const std::string& text, const std::string& key);
std::string playfair_decrypt(const std::string& text, const std::string& key);
