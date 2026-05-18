/**
 * @file protocol.h
 * @brief Wire protocol definition for the Secure Multi-Client Chat System.
 *
 * Every message exchanged between server and client is framed as:
 *
 *   [4B frame_len][2B magic][1B type][1B flags][1B enc_mode]
 *   [1B sender_len][sender_len B sender]
 *   [1B target_len][target_len B target]
 *   [4B payload_len][payload_len B payload]
 *   [4B crc32]        — over all preceding frame bytes
 *   [32B sha256]      — raw SHA-256 of the plaintext payload
 *
 * The 4-byte frame_len prefix is NOT included in the CRC/SHA calculation.
 */
#pragma once
#include <cstdint>
#include <string>
#include <vector>

// ─────────────────────────────────────────────────────────────────────────────
// Message types
// ─────────────────────────────────────────────────────────────────────────────
enum class MsgType : uint8_t {
    AUTH_REQUEST   = 0x01,  ///< C→S  username in payload
    AUTH_RESPONSE  = 0x02,  ///< S→C  MsgFlag::OK / failure
    REGISTER_REQ   = 0x03,  ///< C→S  "user\nsha256_pass" in payload
    REGISTER_RESP  = 0x04,  ///< S→C  MsgFlag::OK / failure
    BROADCAST      = 0x05,  ///< C→S or S→C (broadcast to all)
    PRIVATE_MSG    = 0x06,  ///< C→S  target = recipient username
    SERVER_MSG     = 0x07,  ///< S→C  informational text
    DISCONNECT     = 0x08,  ///< either direction — initiates graceful close
    LIST_REQ       = 0x09,  ///< C→S  request online user list
    LIST_RESP      = 0x0A,  ///< S→C  newline-delimited usernames
    HISTORY_REQ    = 0x0B,  ///< C→S  request last N chat lines
    HISTORY_RESP   = 0x0C,  ///< S→C  chat history payload
    ENCRYPT_SET    = 0x0D,  ///< C→S  change encryption mode
    ACK            = 0x0E,  ///< generic acknowledgement
    ERROR_MSG      = 0x0F,  ///< error description in payload
};

// ─────────────────────────────────────────────────────────────────────────────
// Encryption modes (negotiated per-client)
// ─────────────────────────────────────────────────────────────────────────────
enum class EncryptMode : uint8_t {
    NONE     = 0x00,
    CAESAR   = 0x01,
    RAIL     = 0x02,
    PLAYFAIR = 0x03,
};

// ─────────────────────────────────────────────────────────────────────────────
// Bit-field flags carried in every message header
// ─────────────────────────────────────────────────────────────────────────────
namespace MsgFlag {
    constexpr uint8_t NONE      = 0x00;
    constexpr uint8_t OK        = 0x01;  ///< success indicator in responses
    constexpr uint8_t ENCRYPTED = 0x02;  ///< payload is ciphertext
    constexpr uint8_t HAMMING   = 0x04;  ///< username was Hamming-encoded (demo)
} // namespace MsgFlag

// ─────────────────────────────────────────────────────────────────────────────
// Application-level message (pre- and post-serialisation)
// ─────────────────────────────────────────────────────────────────────────────
struct Message {
    MsgType     type     = MsgType::SERVER_MSG;
    uint8_t     flags    = MsgFlag::NONE;
    EncryptMode enc_mode = EncryptMode::NONE;
    std::string sender;
    std::string target;   ///< empty → broadcast
    std::string payload;
};

// ─────────────────────────────────────────────────────────────────────────────
// Serialisation / network I/O  (implemented in protocol.cpp)
// ─────────────────────────────────────────────────────────────────────────────
std::vector<uint8_t> serialize_message(const Message& msg);
bool                 deserialize_message(const std::vector<uint8_t>& frame, Message& out);

bool send_message(int sock, const Message& msg);
bool recv_message(int sock, Message& out);
