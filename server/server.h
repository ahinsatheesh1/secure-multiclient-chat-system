/**
 * @file server.h
 * @brief TCP chat server — accepts connections, manages client registry,
 *        routes messages, and runs the server-admin monitor loop.
 */
#pragma once
#include <string>
#include <cstdint>
#include <unordered_map>
#include <mutex>
#include <atomic>
#include <thread>
#include <vector>

// ─────────────────────────────────────────────────────────────────────────────
// Per-client metadata stored on the server side
// ─────────────────────────────────────────────────────────────────────────────
struct ClientInfo {
    int         fd;                    ///< socket file descriptor
    std::string username;
    std::string remote_ip;
    uint16_t    remote_port;
    std::string connected_at;         ///< ISO-8601 timestamp
    uint64_t    bytes_sent     = 0;
    uint64_t    bytes_received = 0;
    uint64_t    msg_count      = 0;
};

// ─────────────────────────────────────────────────────────────────────────────
// Server class
// ─────────────────────────────────────────────────────────────────────────────
class Server {
public:
    explicit Server(const std::string& host, uint16_t port);
    ~Server();

    /** @brief Start accepting connections (blocks until stop() is called). */
    void run();

    /** @brief Gracefully shut down the server and all client threads. */
    void stop();

    // ── Routing API (called from client_handler threads) ──────────────────────

    /** @brief Broadcast @p msg to every authenticated client except @p skip_fd. */
    void broadcast(int skip_fd, const std::string& sender,
                   const std::string& text);

    /** @brief Send a private message to @p target_username. */
    bool send_private(const std::string& target_username,
                      const std::string& sender,
                      const std::string& text);

    /** @brief Return a newline-delimited list of online usernames. */
    std::string list_users() const;

    /** @brief Return the last @p n lines of chat history. */
    std::string get_history(int n = 50) const;

    // ── Client registration (called from client_handler) ──────────────────────
    void register_client(int fd, const ClientInfo& info);
    void unregister_client(int fd);

    // ── Credential store (register-on-first-connect) ──────────────────────────
    bool user_exists(const std::string& username) const;
    bool check_password(const std::string& username,
                        const std::string& sha256_pass) const;
    void add_user(const std::string& username, const std::string& sha256_pass);

    // ── Chat history log ──────────────────────────────────────────────────────
    void append_chat(const std::string& line);

private:
    void accept_loop();
    void monitor_loop();
    void admin_loop();
    void load_users();
    void save_users() const;
    void print_monitor() const;

    std::string  m_host;
    uint16_t     m_port;
    int          m_listen_fd = -1;
    std::atomic<bool> m_running{false};

    mutable std::mutex                          m_clients_mtx;
    std::unordered_map<int, ClientInfo>         m_clients;   ///< fd → info

    mutable std::mutex                          m_users_mtx;
    std::unordered_map<std::string, std::string> m_users;    ///< user → sha256

    mutable std::mutex    m_history_mtx;
    std::vector<std::string> m_history;                      ///< in-memory ring

    std::thread m_monitor_thread;
    std::thread m_admin_thread;
};
