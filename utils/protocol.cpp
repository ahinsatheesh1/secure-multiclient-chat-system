/**
 * @file protocol.cpp
 * @brief Wire-protocol serialisation, deserialisation, and socket I/O.
 *
 * Frame layout (inner, after the 4-byte length prefix is stripped):
 *
 *   Offset  Size   Field
 *   ──────  ────   ─────────────────────────────────────────────────────
 *   0       2      Magic bytes: 0x43 0x53 ('C','S')
 *   2       1      MsgType (uint8)
 *   3       1      Flags   (uint8)
 *   4       1      EncryptMode (uint8)
 *   5       1      sender_len (uint8)
 *   6       N      sender (N bytes)
 *   6+N     1      target_len (uint8)
 *   7+N     M      target (M bytes)
 *   7+N+M   4      payload_len (uint32, big-endian)
 *   11+N+M  P      payload (P bytes)
 *   11+N+M+P 4     CRC-32 (uint32, big-endian) — over all preceding bytes
 *   15+N+M+P 32    SHA-256 of payload (raw bytes)
 *
 * The 4-byte length prefix (big-endian uint32) contains the byte count
 * of the inner frame (i.e. everything from the Magic bytes to SHA-256).
 */
#include "protocol.h"
#include "crc.h"
#include "hash.h"
#include "config.h"

#include <cstring>
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/socket.h>
#include <iostream>
#include <vector>

// ─────────────────────────────────────────────────────────────────────────────
// Internal helpers
// ─────────────────────────────────────────────────────────────────────────────

static bool recv_exact(int sock, uint8_t* buf, size_t n) {
    size_t done = 0;
    while (done < n) {
        ssize_t r = ::recv(sock, buf + done, n - done, 0);
        if (r <= 0) return false;   // connection closed or error
        done += static_cast<size_t>(r);
    }
    return true;
}

static bool send_exact(int sock, const uint8_t* buf, size_t n) {
    size_t done = 0;
    while (done < n) {
        ssize_t s = ::send(sock, buf + done, n - done, MSG_NOSIGNAL);
        if (s <= 0) return false;
        done += static_cast<size_t>(s);
    }
    return true;
}

static void push_u32be(std::vector<uint8_t>& v, uint32_t val) {
    v.push_back((val >> 24) & 0xFF);
    v.push_back((val >> 16) & 0xFF);
    v.push_back((val >>  8) & 0xFF);
    v.push_back( val        & 0xFF);
}

static uint32_t read_u32be(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) <<  8) |
            static_cast<uint32_t>(p[3]);
}

// ─────────────────────────────────────────────────────────────────────────────
// Serialisation
// ─────────────────────────────────────────────────────────────────────────────

std::vector<uint8_t> serialize_message(const Message& msg) {
    std::vector<uint8_t> inner;
    inner.reserve(64 + msg.payload.size());

    // Magic
    inner.push_back(Config::MAGIC_0);
    inner.push_back(Config::MAGIC_1);

    // Header
    inner.push_back(static_cast<uint8_t>(msg.type));
    inner.push_back(msg.flags);
    inner.push_back(static_cast<uint8_t>(msg.enc_mode));

    // Sender
    uint8_t slen = static_cast<uint8_t>(
        std::min(msg.sender.size(), Config::MAX_USERNAME_LEN));
    inner.push_back(slen);
    inner.insert(inner.end(), msg.sender.begin(), msg.sender.begin() + slen);

    // Target
    uint8_t tlen = static_cast<uint8_t>(
        std::min(msg.target.size(), Config::MAX_TARGET_LEN));
    inner.push_back(tlen);
    inner.insert(inner.end(), msg.target.begin(), msg.target.begin() + tlen);

    // Payload
    uint32_t plen = static_cast<uint32_t>(
        std::min(msg.payload.size(), Config::MAX_PAYLOAD_LEN));
    push_u32be(inner, plen);
    inner.insert(inner.end(), msg.payload.begin(), msg.payload.begin() + plen);

    // CRC-32 over everything so far
    uint32_t crc = crc32(inner.data(), inner.size());
    push_u32be(inner, crc);

    // SHA-256 of payload (raw 32 bytes)
    std::string payload_slice(msg.payload.begin(), msg.payload.begin() + plen);
    auto digest = sha256_raw(payload_slice);
    inner.insert(inner.end(), digest.begin(), digest.end());

    // Prepend 4-byte frame length
    std::vector<uint8_t> out(4);
    uint32_t frame_len = static_cast<uint32_t>(inner.size());
    out[0] = (frame_len >> 24) & 0xFF;
    out[1] = (frame_len >> 16) & 0xFF;
    out[2] = (frame_len >>  8) & 0xFF;
    out[3] =  frame_len        & 0xFF;
    out.insert(out.end(), inner.begin(), inner.end());
    return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// Deserialisation (operates on the inner frame, length prefix already removed)
// ─────────────────────────────────────────────────────────────────────────────

bool deserialize_message(const std::vector<uint8_t>& raw, Message& out) {
    if (raw.size() < 47) return false;  // min possible frame size
    size_t pos = 0;

    // Magic
    if (raw[pos] != Config::MAGIC_0 || raw[pos+1] != Config::MAGIC_1) return false;
    pos += 2;

    // Header
    out.type     = static_cast<MsgType>(raw[pos++]);
    out.flags    = raw[pos++];
    out.enc_mode = static_cast<EncryptMode>(raw[pos++]);

    // Sender
    uint8_t slen = raw[pos++];
    if (pos + slen > raw.size()) return false;
    out.sender = std::string(raw.begin() + pos, raw.begin() + pos + slen);
    pos += slen;

    // Target
    if (pos >= raw.size()) return false;
    uint8_t tlen = raw[pos++];
    if (pos + tlen > raw.size()) return false;
    out.target = std::string(raw.begin() + pos, raw.begin() + pos + tlen);
    pos += tlen;

    // Payload length
    if (pos + 4 > raw.size()) return false;
    uint32_t plen = read_u32be(raw.data() + pos);
    pos += 4;

    // Payload
    if (pos + plen > raw.size()) return false;
    out.payload = std::string(raw.begin() + pos, raw.begin() + pos + plen);
    pos += plen;

    // CRC-32 check — covers raw[0..pos-1] (everything before CRC field)
    if (pos + 4 > raw.size()) return false;
    uint32_t recv_crc = read_u32be(raw.data() + pos);
    uint32_t calc_crc = crc32(raw.data(), pos);
    pos += 4;
    if (recv_crc != calc_crc) return false;   // frame corrupted

    // SHA-256 integrity check on payload
    if (pos + 32 > raw.size()) return false;
    auto expected = sha256_raw(out.payload);
    for (int i = 0; i < 32; ++i) {
        if (raw[pos + i] != expected[i]) return false;  // payload tampered
    }

    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// Socket I/O
// ─────────────────────────────────────────────────────────────────────────────

bool send_message(int sock, const Message& msg) {
    auto data = serialize_message(msg);
    return send_exact(sock, data.data(), data.size());
}

bool recv_message(int sock, Message& out) {
    // Read 4-byte length prefix
    uint8_t len_buf[4];
    if (!recv_exact(sock, len_buf, 4)) return false;
    uint32_t frame_len = read_u32be(len_buf);

    if (frame_len == 0 || frame_len > Config::MAX_PAYLOAD_LEN + 512)
        return false;   // sanity check

    // Read inner frame
    std::vector<uint8_t> frame(frame_len);
    if (!recv_exact(sock, frame.data(), frame_len)) return false;

    return deserialize_message(frame, out);
}
