/**
 * @file client.cpp
 * @brief Secure chat client — connects to server, authenticates, and provides
 *        a clean terminal interface with colour-coded messages.
 *
 * Available commands (typed at the prompt):
 *   /pm <user> <message>        — send a private message
 *   /list                       — show online users
 *   /history                    — fetch last 50 chat lines from server
 *   /encrypt none               — disable encryption
 *   /encrypt caesar [shift]     — enable Caesar cipher (default shift=13)
 *   /encrypt rail [rails]       — enable Rail Fence (default rails=3)
 *   /encrypt playfair [keyword] — enable Playfair cipher
 *   /help                       — show this command list
 *   /quit                       — disconnect and exit
 *
 * All other input is treated as a broadcast message.
 */
#include "client.h"
#include "../utils/protocol.h"
#include "../utils/crypto.h"
#include "../utils/hash.h"
#include "../utils/config.h"

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <csignal>
#include <termios.h>

#include <iostream>
#include <sstream>
#include <string>
#include <algorithm>

// ─────────────────────────────────────────────────────────────────────────────
// ANSI colour macros
// ─────────────────────────────────────────────────────────────────────────────
#define RESET    "\033[0m"
#define BOLD     "\033[1m"
#define CYAN     "\033[36m"
#define GREEN    "\033[32m"
#define YELLOW   "\033[33m"
#define MAGENTA  "\033[35m"
#define RED      "\033[31m"
#define GREY     "\033[90m"
#define BLUE     "\033[34m"

// ─────────────────────────────────────────────────────────────────────────────
// Global client pointer for SIGINT handler
// ─────────────────────────────────────────────────────────────────────────────
static ChatClient* g_client = nullptr;

static void sigint_handler(int) {
    std::cout << "\n" << YELLOW << "[!] Interrupt received. Disconnecting…" << RESET << "\n";
    if (g_client) g_client->~ChatClient();
    std::exit(0);
}

// ─────────────────────────────────────────────────────────────────────────────
// Password helper — read without echo
// ─────────────────────────────────────────────────────────────────────────────
static std::string read_password(const std::string& prompt) {
    std::cout << prompt << std::flush;
    struct termios oldt, newt;
    tcgetattr(STDIN_FILENO, &oldt);
    newt = oldt;
    newt.c_lflag &= ~static_cast<unsigned>(ECHO);
    tcsetattr(STDIN_FILENO, TCSANOW, &newt);

    std::string pass;
    std::getline(std::cin, pass);

    tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    std::cout << "\n";
    return pass;
}

// ─────────────────────────────────────────────────────────────────────────────
// Constructor / Destructor
// ─────────────────────────────────────────────────────────────────────────────
ChatClient::ChatClient() { g_client = this; }

ChatClient::~ChatClient() {
    m_running = false;
    disconnect();
    if (m_recv_thread.joinable()) m_recv_thread.join();
}

// ─────────────────────────────────────────────────────────────────────────────
// run()
// ─────────────────────────────────────────────────────────────────────────────
int ChatClient::run(const std::string& host, uint16_t port) {
    ::signal(SIGPIPE, SIG_IGN);
    ::signal(SIGINT,  sigint_handler);

    std::cout << CYAN << BOLD
              << "╔═══════════════════════════════════════╗\n"
              << "║   Secure Multi-Client Chat  v1.0      ║\n"
              << "║   TCP/IP + CRC32 + SHA-256 + Ciphers  ║\n"
              << "╚═══════════════════════════════════════╝\n"
              << RESET;

    if (!connect_to_server(host, port)) return 1;
    if (!authenticate())                return 1;

    m_running = true;
    m_recv_thread = std::thread(&ChatClient::recv_loop, this);

    send_loop();   // blocks until /quit or connection lost

    m_running = false;
    if (m_recv_thread.joinable()) m_recv_thread.join();
    return 0;
}

// ─────────────────────────────────────────────────────────────────────────────
// Connection
// ─────────────────────────────────────────────────────────────────────────────
bool ChatClient::connect_to_server(const std::string& host, uint16_t port) {
    m_sock = ::socket(AF_INET, SOCK_STREAM, 0);
    if (m_sock < 0) {
        std::cerr << RED << "[ERROR] socket() failed\n" << RESET;
        return false;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);
    if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) <= 0) {
        std::cerr << RED << "[ERROR] Invalid host address: " << host << "\n" << RESET;
        return false;
    }

    if (::connect(m_sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        std::cerr << RED << "[ERROR] Cannot connect to " << host << ":" << port
                  << " — is the server running?\n" << RESET;
        return false;
    }

    std::cout << GREEN << "[✔] Connected to " << host << ":" << port << "\n" << RESET;
    return true;
}

void ChatClient::disconnect() {
    if (m_sock >= 0) {
        ::shutdown(m_sock, SHUT_RDWR);
        ::close(m_sock);
        m_sock = -1;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// authenticate()
// ─────────────────────────────────────────────────────────────────────────────
bool ChatClient::authenticate() {
    // Receive the welcome/username prompt from server
    Message prompt;
    if (!recv_message(m_sock, prompt)) return false;
    std::cout << CYAN << "[SERVER] " << prompt.payload << "\n" << RESET;

    // Send username
    std::cout << BOLD << "Username: " << RESET;
    std::getline(std::cin, m_username);

    Message auth_req;
    auth_req.type    = MsgType::AUTH_REQUEST;
    auth_req.payload = m_username;
    if (!send_message(m_sock, auth_req)) return false;

    // Server decides: new user (register) or returning (login)
    Message srv_resp;
    if (!recv_message(m_sock, srv_resp)) return false;
    std::cout << CYAN << "[SERVER] " << srv_resp.payload << "\n" << RESET;

    // Read password (no echo)
    std::string password = read_password("Password: ");
    std::string hash     = sha256(password);

    if (srv_resp.payload.find("New user") != std::string::npos ||
        srv_resp.payload.find("New User") != std::string::npos ||
        srv_resp.payload.find("Choose") != std::string::npos) {
        // Registration
        Message reg;
        reg.type    = MsgType::REGISTER_REQ;
        reg.payload = hash;
        if (!send_message(m_sock, reg)) return false;
    } else {
        // Login
        Message login;
        login.type    = MsgType::AUTH_REQUEST;
        login.payload = hash;
        if (!send_message(m_sock, login)) return false;
    }

    // Receive result
    Message result;
    if (!recv_message(m_sock, result)) return false;
    std::cout << CYAN << "[SERVER] " << result.payload << "\n" << RESET;

    bool ok = (result.flags & MsgFlag::OK) != 0;
    if (!ok) {
        std::cerr << RED << "[✘] Authentication failed.\n" << RESET;
    }
    return ok;
}

// ─────────────────────────────────────────────────────────────────────────────
// recv_loop() — runs on separate thread, prints incoming messages
// ─────────────────────────────────────────────────────────────────────────────
void ChatClient::recv_loop() {
    while (m_running) {
        Message msg;
        if (!recv_message(m_sock, msg)) {
            if (m_running) {
                std::cout << "\n" << RED
                          << "[✘] Disconnected from server.\n" << RESET;
                m_running = false;
            }
            break;
        }
        print_incoming(msg);
    }
}

void ChatClient::print_incoming(const Message& msg) const {
    // Clear current input line, print message, reprint prompt
    std::cout << "\r\033[2K";   // clear line

    switch (msg.type) {
        case MsgType::SERVER_MSG:
            std::cout << CYAN << BOLD << "[SERVER] "
                      << RESET << msg.payload << "\n";
            break;
        case MsgType::BROADCAST:
            if (msg.sender == m_username) break;  // skip own echo
            std::cout << GREEN << BOLD << msg.payload << RESET << "\n";
            break;
        case MsgType::PRIVATE_MSG:
            std::cout << MAGENTA << BOLD << msg.payload << RESET << "\n";
            break;
        case MsgType::LIST_RESP:
            std::cout << YELLOW << "── Online users ──\n"
                      << RESET  << msg.payload
                      << YELLOW << "──────────────────\n" << RESET;
            break;
        case MsgType::HISTORY_RESP:
            std::cout << GREY << "── Chat History ──\n"
                      << msg.payload
                      << "──────────────────\n" << RESET;
            break;
        default:
            std::cout << GREY << "[" << static_cast<int>(msg.type) << "] "
                      << msg.payload << RESET << "\n";
            break;
    }

    reprint_prompt();
}

// ─────────────────────────────────────────────────────────────────────────────
// send_loop() — main thread reads stdin and dispatches commands
// ─────────────────────────────────────────────────────────────────────────────
void ChatClient::send_loop() {
    print_help();
    std::string line;

    while (m_running) {
        reprint_prompt();
        if (!std::getline(std::cin, line)) {
            // EOF (Ctrl-D)
            send_quit();
            break;
        }
        if (line.empty()) continue;

        if (line == "/quit" || line == "/exit") {
            send_quit();
            break;
        } else if (line == "/help") {
            print_help();
        } else if (line == "/list") {
            send_list_req();
        } else if (line == "/history") {
            send_history_req();
        } else if (line.rfind("/pm ", 0) == 0) {
            // /pm <user> <message>
            std::istringstream iss(line.substr(4));
            std::string target;
            iss >> target;
            std::string text;
            std::getline(iss >> std::ws, text);
            if (target.empty() || text.empty()) {
                std::cout << YELLOW << "Usage: /pm <username> <message>\n" << RESET;
            } else {
                send_private(target, text);
            }
        } else if (line.rfind("/encrypt", 0) == 0) {
            std::istringstream iss(line.substr(8));
            std::string mode, key;
            iss >> mode;
            std::getline(iss >> std::ws, key);
            send_encrypt_req(mode, key);
        } else {
            send_broadcast(line);
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Message construction
// ─────────────────────────────────────────────────────────────────────────────
void ChatClient::send_broadcast(const std::string& text) {
    std::string payload = text;
    uint8_t flags = MsgFlag::NONE;

    if (m_enc_mode != EncryptMode::NONE) {
        payload = encrypt(text, m_enc_mode, m_enc_key);
        flags  |= MsgFlag::ENCRYPTED;
    }

    Message msg;
    msg.type     = MsgType::BROADCAST;
    msg.sender   = m_username;
    msg.flags    = flags;
    msg.enc_mode = m_enc_mode;
    msg.payload  = payload;
    send_message(m_sock, msg);

    // Echo own message locally
    std::cout << "\r\033[2K" << BLUE << BOLD
              << "<" << m_username << "> " << RESET << text << "\n";
}

void ChatClient::send_private(const std::string& target, const std::string& text) {
    std::string payload = text;
    uint8_t flags = MsgFlag::NONE;
    if (m_enc_mode != EncryptMode::NONE) {
        payload = encrypt(text, m_enc_mode, m_enc_key);
        flags  |= MsgFlag::ENCRYPTED;
    }

    Message msg;
    msg.type     = MsgType::PRIVATE_MSG;
    msg.sender   = m_username;
    msg.target   = target;
    msg.flags    = flags;
    msg.enc_mode = m_enc_mode;
    msg.payload  = payload;
    send_message(m_sock, msg);
}

void ChatClient::send_list_req() {
    Message msg;
    msg.type   = MsgType::LIST_REQ;
    msg.sender = m_username;
    send_message(m_sock, msg);
}

void ChatClient::send_history_req() {
    Message msg;
    msg.type   = MsgType::HISTORY_REQ;
    msg.sender = m_username;
    send_message(m_sock, msg);
}

void ChatClient::send_encrypt_req(const std::string& mode, const std::string& key) {
    // Update local state
    if (mode == "none")          m_enc_mode = EncryptMode::NONE;
    else if (mode == "caesar")   m_enc_mode = EncryptMode::CAESAR;
    else if (mode == "rail")     m_enc_mode = EncryptMode::RAIL;
    else if (mode == "playfair") m_enc_mode = EncryptMode::PLAYFAIR;
    else {
        std::cout << YELLOW
                  << "Unknown mode. Use: none | caesar [shift] | rail [rails] | playfair [keyword]\n"
                  << RESET;
        return;
    }
    m_enc_key = key;

    // Notify server
    Message msg;
    msg.type    = MsgType::ENCRYPT_SET;
    msg.sender  = m_username;
    msg.payload = mode + (key.empty() ? "" : " " + key);
    send_message(m_sock, msg);

    std::cout << GREEN << "[✔] Encryption: " << mode
              << (key.empty() ? "" : " (" + key + ")") << "\n" << RESET;
}

void ChatClient::send_quit() {
    Message msg;
    msg.type    = MsgType::DISCONNECT;
    msg.sender  = m_username;
    msg.payload = "Goodbye!";
    send_message(m_sock, msg);
    m_running = false;
    std::cout << CYAN << "[✔] Disconnected cleanly.\n" << RESET;
}

// ─────────────────────────────────────────────────────────────────────────────
// UI helpers
// ─────────────────────────────────────────────────────────────────────────────
void ChatClient::reprint_prompt() const {
    std::string enc_indicator;
    if (m_enc_mode == EncryptMode::CAESAR)   enc_indicator = " [Caesar]";
    if (m_enc_mode == EncryptMode::RAIL)     enc_indicator = " [Rail]";
    if (m_enc_mode == EncryptMode::PLAYFAIR) enc_indicator = " [Playfair]";

    std::cout << BLUE << BOLD
              << "[" << m_username << "]" << enc_indicator << " > "
              << RESET << std::flush;
}

void ChatClient::print_help() const {
    std::cout << CYAN
        << "┌─────────────────────────────────────────────────┐\n"
        << "│              Available Commands                  │\n"
        << "├─────────────────────────────────────────────────┤\n"
        << "│  /pm <user> <msg>    — private message           │\n"
        << "│  /list               — show online users         │\n"
        << "│  /history            — last 50 chat messages     │\n"
        << "│  /encrypt none       — disable encryption        │\n"
        << "│  /encrypt caesar [N] — Caesar cipher (ROT-N)     │\n"
        << "│  /encrypt rail [N]   — Rail Fence (N rails)      │\n"
        << "│  /encrypt playfair [KW] — Playfair cipher        │\n"
        << "│  /help               — show this help            │\n"
        << "│  /quit               — disconnect and exit       │\n"
        << "│  <message>           — broadcast to everyone     │\n"
        << "└─────────────────────────────────────────────────┘\n"
        << RESET;
}

// ─────────────────────────────────────────────────────────────────────────────
// main()
// ─────────────────────────────────────────────────────────────────────────────
int main(int argc, char* argv[]) {
    std::string host = "127.0.0.1";
    uint16_t    port = Config::DEFAULT_PORT;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if ((arg == "--host" || arg == "-h") && i + 1 < argc)
            host = argv[++i];
        else if ((arg == "--port" || arg == "-p") && i + 1 < argc)
            port = static_cast<uint16_t>(std::stoi(argv[++i]));
    }

    ChatClient client;
    return client.run(host, port);
}
