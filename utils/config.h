/**
 * @file config.h
 * @brief Compile-time configuration constants for the chat system.
 *
 * Centralising all tuneable parameters here makes it trivial to adjust
 * port numbers, buffer sizes, and file paths without hunting through source.
 */
#pragma once
#include <cstdint>

namespace Config {

    // ── Network ──────────────────────────────────────────────────────────────
    constexpr const char*  DEFAULT_HOST        = "0.0.0.0";
    constexpr uint16_t     DEFAULT_PORT        = 9090;
    constexpr int          MAX_CLIENTS         = 64;
    constexpr int          LISTEN_BACKLOG      = 16;
    constexpr int          RECV_BUFFER_SIZE    = 8192;
    constexpr int          AUTH_TIMEOUT_SEC    = 60;

    // ── Protocol framing ─────────────────────────────────────────────────────
    constexpr uint8_t  MAGIC_0           = 0x43;   // 'C'
    constexpr uint8_t  MAGIC_1           = 0x53;   // 'S'
    constexpr size_t   MAX_USERNAME_LEN  = 32;
    constexpr size_t   MAX_TARGET_LEN    = 32;
    constexpr size_t   MAX_PAYLOAD_LEN   = 4096;

    // ── Persistence ───────────────────────────────────────────────────────────
    constexpr const char*  LOG_DIR          = "logs";
    constexpr const char*  SERVER_LOG_FILE  = "logs/server.log";
    constexpr const char*  CHAT_LOG_FILE    = "logs/chat_history.log";
    constexpr const char*  USERS_DB_FILE    = "logs/users.db";

    // ── Server monitor ────────────────────────────────────────────────────────
    constexpr int MONITOR_INTERVAL_SEC = 30;

} // namespace Config
