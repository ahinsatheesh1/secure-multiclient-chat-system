/**
 * @file server.cpp
 * @brief TCP server implementation — socket lifecycle, client registry,
 *        message routing, credential store, and admin monitor.
 *
 * Architecture:
 *   • Main thread  : accept() loop — spawns a detached std::thread per client
 *   • Monitor thread: periodic console table of connected clients
 *   • Admin thread : reads server operator commands from stdin
 *   • N client threads: one per connected client (in client_handler.cpp)
 *
 * All shared state (m_clients, m_users, m_history) is protected by
 * dedicated std::mutex objects. No global variables are used.
 */
#include "server.h"
#include "client_handler.h"
#include "../utils/logger.h"
#include "../utils/protocol.h"
#include "../utils/config.h"
#include "../utils/hash.h"

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <csignal>

#include <fstream>
#include <sstream>
#include <iostream>
#include <iomanip>
#include <algorithm>
#include <chrono>
#include <ctime>
#include <stdexcept>

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────
static std::string now_iso8601() {
    auto t    = std::chrono::system_clock::to_time_t(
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
// Constructor / Destructor
// ─────────────────────────────────────────────────────────────────────────────
Server::Server(const std::string& host, uint16_t port)
    : m_host(host), m_port(port) {

    // Create listening socket
    m_listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (m_listen_fd < 0)
        throw std::runtime_error("socket() failed");

    // Allow address reuse (avoids TIME_WAIT on restart)
    int opt = 1;
    ::setsockopt(m_listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(m_port);
    ::inet_pton(AF_INET, m_host.c_str(), &addr.sin_addr);

    if (::bind(m_listen_fd,
               reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0)
        throw std::runtime_error("bind() failed — is port " +
                                 std::to_string(m_port) + " in use?");

    if (::listen(m_listen_fd, Config::LISTEN_BACKLOG) < 0)
        throw std::runtime_error("listen() failed");

    load_users();
    Logger::info("Server bound to " + m_host + ":" + std::to_string(m_port));
}

Server::~Server() {
    stop();
}

// ─────────────────────────────────────────────────────────────────────────────
// run() — blocks until stop() is called
// ─────────────────────────────────────────────────────────────────────────────
void Server::run() {
    m_running = true;

    m_monitor_thread = std::thread(&Server::monitor_loop, this);
    m_admin_thread   = std::thread(&Server::admin_loop,   this);

    Logger::info("Server ready. Waiting for connections…");
    Logger::info("Admin commands: /list  /kick <user>  /shutdown");

    accept_loop();   // blocks here
}

void Server::stop() {
    m_running = false;
    if (m_listen_fd >= 0) {
        ::shutdown(m_listen_fd, SHUT_RDWR);
        ::close(m_listen_fd);
        m_listen_fd = -1;
    }
    if (m_monitor_thread.joinable()) m_monitor_thread.detach();
    if (m_admin_thread.joinable())   m_admin_thread.detach();

    // Close all client sockets
    std::lock_guard<std::mutex> lk(m_clients_mtx);
    for (auto& [fd, info] : m_clients) {
        ::shutdown(fd, SHUT_RDWR);
        ::close(fd);
    }
    m_clients.clear();
    save_users();
    Logger::info("Server stopped.");
}

// ─────────────────────────────────────────────────────────────────────────────
// accept_loop — one new thread per client
// ─────────────────────────────────────────────────────────────────────────────
void Server::accept_loop() {
    while (m_running) {
        sockaddr_in cli_addr{};
        socklen_t   cli_len = sizeof(cli_addr);

        int client_fd = ::accept(m_listen_fd,
                                 reinterpret_cast<sockaddr*>(&cli_addr),
                                 &cli_len);
        if (client_fd < 0) {
            if (m_running) Logger::warn("accept() failed — continuing");
            continue;
        }

        char ip_buf[INET_ADDRSTRLEN];
        ::inet_ntop(AF_INET, &cli_addr.sin_addr, ip_buf, sizeof(ip_buf));
        std::string remote_ip   = ip_buf;
        uint16_t    remote_port = ntohs(cli_addr.sin_port);

        Logger::info("New connection from " + remote_ip + ":" +
                     std::to_string(remote_port) + " (fd=" +
                     std::to_string(client_fd) + ")");

        // Enforce max-client limit
        {
            std::lock_guard<std::mutex> lk(m_clients_mtx);
            if (static_cast<int>(m_clients.size()) >= Config::MAX_CLIENTS) {
                Logger::warn("Max clients reached — rejecting " + remote_ip);
                ::close(client_fd);
                continue;
            }
        }

        // Detach a new thread for this client (handler manages its own lifetime)
        auto* handler = new ClientHandler(client_fd, remote_ip, remote_port, this);
        std::thread([handler]() {
            handler->run();
            delete handler;
        }).detach();
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// monitor_loop — periodic console status table
// ─────────────────────────────────────────────────────────────────────────────
void Server::monitor_loop() {
    while (m_running) {
        std::this_thread::sleep_for(
            std::chrono::seconds(Config::MONITOR_INTERVAL_SEC));
        if (m_running) print_monitor();
    }
}

void Server::print_monitor() const {
    std::lock_guard<std::mutex> lk(m_clients_mtx);
    std::cout << "\n\033[36m╔══════ Active Clients (" << m_clients.size()
              << ") ══════╗\033[0m\n";
    std::cout << std::left
              << std::setw(16) << "Username"
              << std::setw(20) << "Remote"
              << std::setw(10) << "Messages"
              << "Connected Since\n";
    std::cout << std::string(66, '-') << "\n";
    for (auto& [fd, c] : m_clients) {
        std::cout << std::setw(16) << c.username
                  << std::setw(20) << (c.remote_ip + ":" + std::to_string(c.remote_port))
                  << std::setw(10) << c.msg_count
                  << c.connected_at << "\n";
    }
    std::cout << "\033[36m╚" << std::string(64, '═') << "╝\033[0m\n\n";
}

// ─────────────────────────────────────────────────────────────────────────────
// admin_loop — server operator commands from stdin
// ─────────────────────────────────────────────────────────────────────────────
void Server::admin_loop() {
    std::string line;
    while (m_running && std::getline(std::cin, line)) {
        if (line == "/list") {
            print_monitor();
        } else if (line.substr(0, 5) == "/kick") {
            std::string target = line.size() > 6 ? line.substr(6) : "";
            if (target.empty()) { std::cout << "Usage: /kick <username>\n"; continue; }
            bool found = false;
            std::lock_guard<std::mutex> lk(m_clients_mtx);
            for (auto& [fd, c] : m_clients) {
                if (c.username == target) {
                    ::shutdown(fd, SHUT_RDWR);
                    Logger::info("Admin kicked: " + target);
                    found = true; break;
                }
            }
            if (!found) std::cout << "User not found: " << target << "\n";
        } else if (line == "/shutdown") {
            Logger::info("Admin requested shutdown.");
            stop();
            break;
        } else {
            std::cout << "Unknown command. Available: /list  /kick <user>  /shutdown\n";
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Routing API
// ─────────────────────────────────────────────────────────────────────────────
void Server::broadcast(int skip_fd, const std::string& sender,
                       const std::string& text) {
    Message msg;
    msg.type    = MsgType::BROADCAST;
    msg.sender  = sender;
    msg.payload = text;

    std::lock_guard<std::mutex> lk(m_clients_mtx);
    for (auto& [fd, info] : m_clients) {
        if (fd != skip_fd) {
            if (!send_message(fd, msg))
                Logger::warn("broadcast: send failed to fd=" + std::to_string(fd));
            else
                info.bytes_sent += text.size();
        }
    }
}

bool Server::send_private(const std::string& target_username,
                           const std::string& sender,
                           const std::string& text) {
    Message msg;
    msg.type    = MsgType::PRIVATE_MSG;
    msg.sender  = sender;
    msg.target  = target_username;
    msg.payload = "[PM] " + text;

    std::lock_guard<std::mutex> lk(m_clients_mtx);
    for (auto& [fd, info] : m_clients) {
        if (info.username == target_username) {
            bool ok = send_message(fd, msg);
            if (ok) info.bytes_sent += text.size();
            return ok;
        }
    }
    return false;  // user not online
}

std::string Server::list_users() const {
    std::lock_guard<std::mutex> lk(m_clients_mtx);
    std::string result;
    for (auto& [fd, c] : m_clients)
        result += c.username + "\n";
    return result.empty() ? "(no users online)\n" : result;
}

std::string Server::get_history(int n) const {
    std::lock_guard<std::mutex> lk(m_history_mtx);
    int start = std::max(0, static_cast<int>(m_history.size()) - n);
    std::string out;
    for (int i = start; i < static_cast<int>(m_history.size()); ++i)
        out += m_history[i] + "\n";
    return out.empty() ? "(no history)\n" : out;
}

// ─────────────────────────────────────────────────────────────────────────────
// Client registration
// ─────────────────────────────────────────────────────────────────────────────
void Server::register_client(int fd, const ClientInfo& info) {
    std::lock_guard<std::mutex> lk(m_clients_mtx);
    m_clients[fd] = info;
}

void Server::unregister_client(int fd) {
    std::lock_guard<std::mutex> lk(m_clients_mtx);
    m_clients.erase(fd);
}

// ─────────────────────────────────────────────────────────────────────────────
// Credential store
// ─────────────────────────────────────────────────────────────────────────────
void Server::load_users() {
    std::ifstream f(Config::USERS_DB_FILE);
    if (!f.is_open()) return;
    std::string line;
    std::lock_guard<std::mutex> lk(m_users_mtx);
    while (std::getline(f, line)) {
        auto sep = line.find(':');
        if (sep != std::string::npos)
            m_users[line.substr(0, sep)] = line.substr(sep + 1);
    }
    Logger::info("Loaded " + std::to_string(m_users.size()) + " user(s) from DB.");
}

void Server::save_users() const {
    std::ofstream f(Config::USERS_DB_FILE);
    if (!f.is_open()) return;
    std::lock_guard<std::mutex> lk(m_users_mtx);
    for (auto& [u, h] : m_users)
        f << u << ":" << h << "\n";
}

bool Server::user_exists(const std::string& username) const {
    std::lock_guard<std::mutex> lk(m_users_mtx);
    return m_users.count(username) > 0;
}

bool Server::check_password(const std::string& username,
                             const std::string& sha256_pass) const {
    std::lock_guard<std::mutex> lk(m_users_mtx);
    auto it = m_users.find(username);
    return it != m_users.end() && it->second == sha256_pass;
}

void Server::add_user(const std::string& username,
                      const std::string& sha256_pass) {
    {
        std::lock_guard<std::mutex> lk(m_users_mtx);
        m_users[username] = sha256_pass;
    }
    save_users();
    Logger::info("Registered new user: " + username);
}

// ─────────────────────────────────────────────────────────────────────────────
// Chat history
// ─────────────────────────────────────────────────────────────────────────────
void Server::append_chat(const std::string& line) {
    {
        std::lock_guard<std::mutex> lk(m_history_mtx);
        m_history.push_back(line);
        if (m_history.size() > 1000) m_history.erase(m_history.begin());
    }
    // Also write to file
    std::ofstream f(Config::CHAT_LOG_FILE, std::ios::app);
    if (f.is_open()) f << line << "\n";
}

// ─────────────────────────────────────────────────────────────────────────────
// main()
// ─────────────────────────────────────────────────────────────────────────────
int main(int argc, char* argv[]) {
    std::string host = Config::DEFAULT_HOST;
    uint16_t    port = Config::DEFAULT_PORT;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if ((arg == "--port" || arg == "-p") && i + 1 < argc)
            port = static_cast<uint16_t>(std::stoi(argv[++i]));
        else if ((arg == "--host" || arg == "-h") && i + 1 < argc)
            host = argv[++i];
    }

    // Ignore SIGPIPE — we handle broken pipes through send() return values
    ::signal(SIGPIPE, SIG_IGN);

    // Ensure log directory exists
    ::system("mkdir -p logs");

    Logger::init(Config::SERVER_LOG_FILE);
    Logger::info("═══════════════════════════════════════════");
    Logger::info("  Secure Multi-Client Chat Server  v1.0   ");
    Logger::info("═══════════════════════════════════════════");

    try {
        Server server(host, port);
        server.run();
    } catch (const std::exception& ex) {
        Logger::error(std::string("Fatal: ") + ex.what());
        return 1;
    }

    Logger::shutdown();
    return 0;
}
