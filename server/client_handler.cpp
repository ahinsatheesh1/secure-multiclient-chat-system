/**
 * @file client_handler.cpp
 * @brief Per-client thread — authentication handshake, message routing,
 *        encryption negotiation, and graceful disconnect.
 *
 * Authentication flow:
 *   1. Server sends SERVER_MSG "Enter username:"
 *   2. Client sends AUTH_REQUEST with username as payload
 *   3a. If username unknown → server sends SERVER_MSG "New user. Set password:"
 *       Client sends REGISTER_REQ with sha256(password) payload
 *       Server stores credentials, sends REGISTER_RESP (OK)
 *   3b. If username known → server sends SERVER_MSG "Enter password:"
 *       Client sends AUTH_REQUEST with sha256(password)
 *       Server verifies → sends AUTH_RESPONSE (OK / FAIL)
 *   4. On success → client enters main message loop
 *
 * Supported client commands (sent as BROADCAST with leading '/'):
 *   /pm <user> <msg>          — private message
 *   /list                     — list online users
 *   /history                  — last 50 chat lines
 *   /encrypt none|caesar <N>|rail <N>|playfair <KW> — set encryption
 *   /quit                     — graceful disconnect
 */
#include "client_handler.h"
#include "server.h"
#include "../utils/logger.h"
#include "../utils/protocol.h"
#include "../utils/crypto.h"
#include "../utils/hash.h"

#include <unistd.h>
#include <sys/socket.h>
#include <sstream>
#include <iostream>
#include <chrono>
#include <ctime>

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────
static std::string iso_now() {
    auto t = std::chrono::system_clock::to_time_t(
                 std::chrono::system_clock::now());
    std::tm tm{};
#ifdef _WIN32
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
    return buf;
}

// ─────────────────────────────────────────────────────────────────────────────
// Constructor
// ─────────────────────────────────────────────────────────────────────────────
ClientHandler::ClientHandler(int fd, const std::string& ip,
                             uint16_t port, Server* server)
    : m_fd(fd), m_ip(ip), m_port(port), m_server(server) {}

// ─────────────────────────────────────────────────────────────────────────────
// run() — thread entry point
// ─────────────────────────────────────────────────────────────────────────────
void ClientHandler::run() {
    if (!authenticate()) {
        cleanup();
        return;
    }

    // Register with server
    ClientInfo info;
    info.fd           = m_fd;
    info.username     = m_username;
    info.remote_ip    = m_ip;
    info.remote_port  = m_port;
    info.connected_at = iso_now();
    m_server->register_client(m_fd, info);

    // Announce join
    std::string join_msg = "★ " + m_username + " has joined the chat.";
    Logger::info(join_msg);
    m_server->append_chat("[" + iso_now() + "] " + join_msg);
    m_server->broadcast(m_fd, "SERVER", join_msg);

    // Welcome
    send_server_msg("Welcome, " + m_username + "! Type /help for commands.");

    message_loop();

    // Announce leave
    std::string leave_msg = "✦ " + m_username + " has left the chat.";
    Logger::info(leave_msg);
    m_server->append_chat("[" + iso_now() + "] " + leave_msg);
    m_server->broadcast(m_fd, "SERVER", leave_msg);

    m_server->unregister_client(m_fd);
    cleanup();
}

// ─────────────────────────────────────────────────────────────────────────────
// authenticate() — register-on-first-connect flow
// ─────────────────────────────────────────────────────────────────────────────
bool ClientHandler::authenticate() {
    // Step 1: ask for username
    send_server_msg("╔══ Secure Chat Server ══╗\n"
                    "║  Enter your username:  ║\n"
                    "╚════════════════════════╝");

    Message msg;
    if (!recv_message(m_fd, msg)) return false;
    if (msg.type != MsgType::AUTH_REQUEST) return false;

    std::string username = msg.payload;
    // Validate username
    if (username.empty() || username.size() > Config::MAX_USERNAME_LEN) {
        send_server_msg("Invalid username. Disconnecting.");
        return false;
    }
    for (char c : username) {
        if (!std::isalnum(c) && c != '_') {
            send_server_msg("Username must be alphanumeric. Disconnecting.");
            return false;
        }
    }

    bool is_new = !m_server->user_exists(username);

    if (is_new) {
        // Registration flow
        send_server_msg("New user detected. Choose a password:");
        Message preg;
        if (!recv_message(m_fd, preg)) return false;
        if (preg.type != MsgType::REGISTER_REQ) return false;

        std::string pass_hash = preg.payload;
        m_server->add_user(username, pass_hash);

        Message resp;
        resp.type    = MsgType::REGISTER_RESP;
        resp.flags   = MsgFlag::OK;
        resp.payload = "Registration successful!";
        send_message(m_fd, resp);

    } else {
        // Login flow
        send_server_msg("Welcome back, " + username + "! Enter password:");
        Message pauth;
        if (!recv_message(m_fd, pauth)) return false;
        if (pauth.type != MsgType::AUTH_REQUEST) return false;

        bool ok = m_server->check_password(username, pauth.payload);
        Message resp;
        resp.type  = MsgType::AUTH_RESPONSE;
        resp.flags = ok ? MsgFlag::OK : MsgFlag::NONE;
        resp.payload = ok ? "Authentication successful!" : "Wrong password!";
        send_message(m_fd, resp);

        if (!ok) {
            Logger::warn("Failed login attempt for user: " + username +
                         " from " + m_ip);
            return false;
        }
    }

    m_username = username;
    Logger::info("Authenticated: " + m_username + " (" + m_ip + ":" +
                 std::to_string(m_port) + ")");
    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// message_loop() — receive and dispatch messages
// ─────────────────────────────────────────────────────────────────────────────
void ClientHandler::message_loop() {
    while (m_running) {
        Message msg;
        if (!recv_message(m_fd, msg)) {
            Logger::info("Connection lost: " + m_username);
            break;
        }

        switch (msg.type) {
            case MsgType::BROADCAST:    handle_broadcast(msg); break;
            case MsgType::PRIVATE_MSG:  handle_private(msg);   break;
            case MsgType::LIST_REQ:     handle_list(msg);      break;
            case MsgType::HISTORY_REQ:  handle_history(msg);   break;
            case MsgType::ENCRYPT_SET:  handle_encrypt(msg);   break;
            case MsgType::DISCONNECT:   handle_disconnect(msg); return;
            default:
                Logger::warn("Unknown msg type from " + m_username);
                break;
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Command handlers
// ─────────────────────────────────────────────────────────────────────────────
void ClientHandler::handle_broadcast(const Message& msg) {
    // Decrypt if needed
    std::string text = msg.payload;
    if (msg.flags & MsgFlag::ENCRYPTED) {
        text = decrypt(text, msg.enc_mode, m_enc_key);
    }

    // Log and route
    std::string entry = "[" + iso_now() + "] <" + m_username + "> " + text;
    Logger::info("<" + m_username + "> " + text);
    m_server->append_chat(entry);

    // Build forwarded message
    Message fwd;
    fwd.type     = MsgType::BROADCAST;
    fwd.sender   = m_username;
    fwd.payload  = "<" + m_username + "> " + text;
    m_server->broadcast(m_fd, m_username, fwd.payload);
}

void ClientHandler::handle_private(const Message& msg) {
    std::string target = msg.target;
    std::string text   = msg.payload;
    if (msg.flags & MsgFlag::ENCRYPTED)
        text = decrypt(text, msg.enc_mode, m_enc_key);

    if (target.empty()) {
        send_server_msg("Usage: /pm <username> <message>");
        return;
    }
    if (target == m_username) {
        send_server_msg("You cannot PM yourself.");
        return;
    }
    bool ok = m_server->send_private(target, m_username, text);
    if (!ok) {
        send_server_msg("User '" + target + "' is not online.");
    } else {
        // Echo confirmation back to sender
        send_server_msg("[PM → " + target + "] " + text);
        std::string entry = "[" + iso_now() + "] [PM] " +
                            m_username + " → " + target + ": " + text;
        m_server->append_chat(entry);
        Logger::info("[PM] " + m_username + " → " + target);
    }
}

void ClientHandler::handle_list(const Message& /*msg*/) {
    Message resp;
    resp.type    = MsgType::LIST_RESP;
    resp.payload = m_server->list_users();
    send_message(m_fd, resp);
}

void ClientHandler::handle_history(const Message& /*msg*/) {
    Message resp;
    resp.type    = MsgType::HISTORY_RESP;
    resp.payload = m_server->get_history(50);
    send_message(m_fd, resp);
}

void ClientHandler::handle_encrypt(const Message& msg) {
    // Payload format: "mode [key]"
    std::istringstream iss(msg.payload);
    std::string mode_str, key;
    iss >> mode_str;
    std::getline(iss >> std::ws, key);

    if (mode_str == "none")     m_enc_mode = EncryptMode::NONE;
    else if (mode_str == "caesar")   m_enc_mode = EncryptMode::CAESAR;
    else if (mode_str == "rail")     m_enc_mode = EncryptMode::RAIL;
    else if (mode_str == "playfair") m_enc_mode = EncryptMode::PLAYFAIR;
    else {
        send_server_msg("Unknown mode. Use: none | caesar | rail | playfair");
        return;
    }
    m_enc_key = key;
    send_server_msg("Encryption set to: " + mode_str +
                    (key.empty() ? "" : " (key: " + key + ")"));
    Logger::info(m_username + " set encryption: " + mode_str);
}

void ClientHandler::handle_disconnect(const Message& /*msg*/) {
    m_running = false;
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────
void ClientHandler::send_server_msg(const std::string& text, uint8_t flags) {
    Message msg;
    msg.type    = MsgType::SERVER_MSG;
    msg.sender  = "SERVER";
    msg.flags   = flags;
    msg.payload = text;
    send_message(m_fd, msg);
}

void ClientHandler::kick(const std::string& reason) {
    send_server_msg("You have been kicked: " + reason);
    m_running = false;
    ::shutdown(m_fd, SHUT_RDWR);
}

void ClientHandler::cleanup() {
    ::close(m_fd);
    Logger::info("Connection closed: fd=" + std::to_string(m_fd));
}
