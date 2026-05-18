/**
 * @file client.h
 * @brief TCP chat client — connection, authentication, dual-thread I/O, UI.
 *
 * Threading model:
 *   • Main thread  : reads stdin and sends messages (send loop)
 *   • Recv thread  : blocks on recv_message() and prints incoming messages
 *
 * Two threads sharing one socket is safe because:
 *   - Only the recv thread calls recv()
 *   - Only the send thread calls send()
 *   - TCP sockets are full-duplex — simultaneous read/write is defined behaviour
 */
#pragma once
#include <string>
#include <atomic>
#include <thread>
#include "protocol.h"

class ChatClient {
public:
    ChatClient();
    ~ChatClient();

    /**
     * @brief Connect to server, authenticate, then enter the chat loop.
     * @return 0 on clean exit, non-zero on error.
     */
    int run(const std::string& host, uint16_t port);

private:
    // ── Connection ─────────────────────────────────────────────────────────────
    bool connect_to_server(const std::string& host, uint16_t port);
    void disconnect();

    // ── Authentication ─────────────────────────────────────────────────────────
    bool authenticate();

    // ── I/O threads ────────────────────────────────────────────────────────────
    void send_loop();
    void recv_loop();

    // ── Message construction ────────────────────────────────────────────────────
    void send_broadcast(const std::string& text);
    void send_private  (const std::string& target, const std::string& text);
    void send_list_req ();
    void send_history_req();
    void send_encrypt_req(const std::string& mode, const std::string& key);
    void send_quit();

    // ── UI helpers ─────────────────────────────────────────────────────────────
    void print_incoming(const Message& msg) const;
    void print_help()   const;
    void reprint_prompt() const;

    // ── State ──────────────────────────────────────────────────────────────────
    int         m_sock = -1;
    std::string m_username;
    EncryptMode m_enc_mode = EncryptMode::NONE;
    std::string m_enc_key;
    std::atomic<bool> m_running{false};
    std::thread m_recv_thread;
};
