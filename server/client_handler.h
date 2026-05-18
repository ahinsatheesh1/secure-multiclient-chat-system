/**
 * @file client_handler.h
 * @brief Per-client thread — authentication, message parsing, and routing.
 *
 * One ClientHandler instance is created per accepted TCP connection and
 * runs entirely in its own std::thread. It communicates with the Server
 * only through its thread-safe public API.
 */
#pragma once
#include <string>
#include <atomic>
#include "protocol.h"

// Forward declaration
class Server;

class ClientHandler {
public:
    /**
     * @param fd      Accepted socket file descriptor.
     * @param ip      Remote IP address (for logging).
     * @param port    Remote port (for logging).
     * @param server  Owning server (non-owning pointer, server outlives handler).
     */
    ClientHandler(int fd, const std::string& ip, uint16_t port, Server* server);

    /** @brief Entry point — called from the thread spawned by Server. */
    void run();

    /** @brief Signal this handler to disconnect gracefully. */
    void kick(const std::string& reason = "Kicked by admin");

    int         fd()       const { return m_fd; }
    std::string username() const { return m_username; }

private:
    // ── Authentication flow ────────────────────────────────────────────────────
    bool authenticate();

    // ── Main message loop ──────────────────────────────────────────────────────
    void message_loop();

    // ── Command handlers ───────────────────────────────────────────────────────
    void handle_broadcast(const Message& msg);
    void handle_private  (const Message& msg);
    void handle_list     (const Message& msg);
    void handle_history  (const Message& msg);
    void handle_encrypt  (const Message& msg);
    void handle_disconnect(const Message& msg);

    // ── Helpers ────────────────────────────────────────────────────────────────
    void send_server_msg(const std::string& text, uint8_t flags = 0);
    void cleanup();

    int         m_fd;
    std::string m_ip;
    uint16_t    m_port;
    Server*     m_server;
    std::string m_username;
    EncryptMode m_enc_mode = EncryptMode::NONE;
    std::string m_enc_key;
    std::atomic<bool> m_running{true};
};
