# Secure Multi-Client Chat System

> A production-grade TCP/IP chat server and client written in **C++17**, demonstrating socket programming, multithreading, error detection/correction, and cryptographic security — built for systems engineering portfolios and Cisco-style roles.

---

## Table of Contents
1. [Project Overview](#project-overview)
2. [Architecture](#architecture)
3. [Folder Structure](#folder-structure)
4. [Networking Concepts](#networking-concepts)
5. [Multithreading Model](#multithreading-model)
6. [Security & Error Detection](#security--error-detection)
7. [Setup & Build](#setup--build)
8. [Running the System](#running-the-system)
9. [Client Commands](#client-commands)
10. [Server Admin Commands](#server-admin-commands)
11. [Protocol Specification](#protocol-specification)
12. [Feature Checklist](#feature-checklist)

---

## Project Overview

This project implements a full-stack chat system from the socket level up — no frameworks, no third-party networking libraries. Every message traverses a hand-crafted binary protocol with:

- **CRC-32** frame integrity (detects any single-burst bit error)
- **SHA-256** payload digest (detects tampering; passwords stored as hashes)
- **Hamming(7,4)** error-correction simulation (single-bit correction demo)
- **Three cipher modes** — Caesar, Rail Fence, Playfair — toggled per-session
- **Register-on-first-connect** authentication
- **Private messaging**, broadcast, chat history, and live user listing

---

## Architecture

```
                         ┌──────────────────────────────────────────────────┐
                         │                    SERVER                         │
                         │                                                   │
  TCP/IP     ┌──────────►│  accept()  ──►  std::thread (ClientHandler)      │
  Port 9090  │           │                      │                            │
             │           │               ┌──────▼──────┐                    │
  CLIENT A ──┘           │               │   Auth      │ ◄── SHA-256 hash   │
                         │               │   Handshake │                    │
  CLIENT B ──────────────►               └──────┬──────┘                    │
                         │                      │                            │
  CLIENT C ──────────────►               ┌──────▼──────────────────────┐    │
                         │               │     Message Loop             │    │
                         │               │  ┌─────────┐ ┌───────────┐  │    │
                         │               │  │Broadcast│ │Private Msg│  │    │
                         │               │  └────┬────┘ └─────┬─────┘  │    │
                         │               └───────┼────────────┼─────────┘    │
                         │                       │            │               │
                         │  ┌────────────────────▼────────────▼───────────┐  │
                         │  │           Server State (mutex-guarded)       │  │
                         │  │  m_clients: map<fd, ClientInfo>              │  │
                         │  │  m_users:   map<username, sha256_hash>       │  │
                         │  │  m_history: vector<string> (ring, 1000 max)  │  │
                         │  └──────────────────────────────────────────────┘  │
                         │                                                   │
                         │  Monitor Thread ─ prints client table every 30s  │
                         │  Admin  Thread  ─ reads /list /kick /shutdown     │
                         └──────────────────────────────────────────────────┘
```

### Wire Protocol Frame

```
┌─────────────────────────────────────────────────────────────────┐
│ [4B len_prefix] ── not included in CRC/SHA calculation          │
├────────┬──────┬───────┬───────────┬──────────┬─────────────┬───┤
│ Magic  │ Type │ Flags │EncryptMode│ Sender   │  Target     │...│
│ 2B     │ 1B   │ 1B    │ 1B        │ 1+N B    │  1+M B      │   │
├────────┴──────┴───────┴───────────┴──────────┴─────────────┤   │
│  Payload Length (4B BE)  │  Payload (P bytes)               │   │
├──────────────────────────┴──────────────────────────────────┤   │
│  CRC-32 (4B BE)  — over ALL preceding inner frame bytes     │   │
├─────────────────────────────────────────────────────────────┘   │
│  SHA-256 (32B raw)  — digest of plaintext payload               │
└─────────────────────────────────────────────────────────────────┘
```

---

## Folder Structure

```
multi chat/
├── server/
│   ├── server.h            Server class — accept loop, registry, routing
│   ├── server.cpp          main() + Server implementation
│   ├── client_handler.h    Per-client thread class
│   └── client_handler.cpp  Auth, message loop, command dispatch
├── client/
│   ├── client.h            ChatClient class
│   └── client.cpp          main() + dual-thread client implementation
├── utils/
│   ├── config.h            Compile-time constants (port, buffer sizes, paths)
│   ├── protocol.h/.cpp     Wire framing, serialise/deserialise, send/recv
│   ├── crc.h/.cpp          CRC-32 (lookup-table, O(n) per byte)
│   ├── hamming.h/.cpp      Hamming(7,4) encode/decode
│   ├── hash.h/.cpp         SHA-256 (FIPS 180-4, pure C++17)
│   ├── crypto.h/.cpp       Caesar / Rail Fence / Playfair ciphers
│   └── logger.h/.cpp       Thread-safe timestamped dual-output logger
├── logs/                   Auto-created at runtime
│   ├── server.log          Server event log
│   ├── chat_history.log    Persistent chat transcript
│   └── users.db            username:sha256_password pairs
├── build/                  Object files (auto-created by make)
├── Makefile                GNU Make build system
└── README.md               This file
```

---

## Networking Concepts

### TCP vs UDP

| Property | TCP (used here) | UDP |
|----------|----------------|-----|
| Connection | Yes (3-way handshake) | No |
| Reliability | Guaranteed delivery + ordering | Best-effort |
| Error checking | Checksum + retransmit | Checksum only |
| Use case | Chat, file transfer, HTTP | Video streaming, DNS, gaming |
| Our choice | ✔ Chat requires reliable ordered delivery | ✘ |

This project uses `SOCK_STREAM` (TCP) because:
- Message ordering is essential (chat is sequential)
- Reliability is expected (no lost messages)
- We add our own CRC-32 + SHA-256 layer on top of TCP's checksum as a demonstration

### Socket Lifecycle

```
Server:  socket() → setsockopt(SO_REUSEADDR) → bind() → listen() → accept() → [per client: recv/send] → close()
Client:  socket() → connect() → [recv/send loop] → shutdown() → close()
```

### Length-Prefixed Framing

TCP is a **byte stream**, not a message stream. Without framing, `recv()` may return partial or combined messages. We solve this with a **4-byte length prefix** before each frame — a standard technique used in protocols like gRPC, Redis RESP, and MQTT.

---

## Multithreading Model

```
Process
│
├─ Main Thread ────► accept() loop → spawns per-client thread
│
├─ Monitor Thread ─► sleep(30s) → print client table → repeat
│
├─ Admin Thread ───► read(stdin) → /list / /kick / /shutdown
│
├─ Client Thread 1 ─► authenticate() → message_loop() → cleanup()
├─ Client Thread 2 ─► authenticate() → message_loop() → cleanup()
└─ Client Thread N ─► ...
```

### Shared State Protection

| Resource | Mutex | Access pattern |
|----------|-------|----------------|
| `m_clients` (fd → ClientInfo map) | `m_clients_mtx` | R/W from all threads |
| `m_users` (credential store) | `m_users_mtx` | R/W, rarely written |
| `m_history` (chat ring buffer) | `m_history_mtx` | Appended every message |
| Logger output | internal mutex | Write from all threads |

No `std::async` or thread pools — explicit `std::thread` objects are used for clarity. Client threads are **detached** after spawn, managing their own lifetime.

---

## Security & Error Detection

### CRC-32 Error Detection
- Polynomial: `0xEDB88320` (bit-reversed IEEE 802.3)
- Computed over every byte of the inner frame **before** the CRC field
- Any single-burst error ≤ 32 bits is detected with probability 1
- Corrupted frames are silently dropped and logged as `WARN`

### SHA-256 Message Integrity
- Pure C++17 implementation (FIPS 180-4 compliant)
- Applied to every message payload — 32-byte raw digest appended to frame
- Password hashes stored in `logs/users.db` — plaintext passwords never stored
- Receiver recomputes digest and rejects any mismatch

### Hamming(7,4) Error Correction
- Encodes 4 data bits into 7 bits by adding 3 parity bits
- Corrects any **single-bit error** per 7-bit codeword
- Used as a demonstration layer on username strings during auth
- Syndrome decoding: 3 parity checks → 3-bit syndrome → error position

### Classical Ciphers (Application-Layer Encryption)
| Cipher | Type | Key | Notes |
|--------|------|-----|-------|
| Caesar | Substitution | Integer shift N | ROT-N, preserves case |
| Rail Fence | Transposition | Integer rails N | Zig-zag columnar |
| Playfair | Digraph substitution | Keyword string | 5×5 key square, I=J |

Toggle with `/encrypt <mode>` — cipher is applied before framing, so CRC/SHA still validate correctly.

---

## Setup & Build

### Prerequisites
- Linux or **WSL** (Windows Subsystem for Linux — Ubuntu recommended)
- `g++` ≥ 9.0 with C++17 support
- `make`

```bash
# Install prerequisites on Ubuntu / WSL
sudo apt update && sudo apt install -y build-essential
```

### Build

```bash
# Clone or navigate to the project directory
cd "multi chat"

# Build everything
make

# Or build separately
make server
make client
```

Output:
```
[CC]   utils/protocol.cpp
[CC]   utils/crc.cpp
...
[LINK] server/chat_server
[LINK] client/chat_client

  Build complete:
    Server → server/chat_server
    Client → client/chat_client
```

---

## Running the System

### Start the Server

```bash
# Default port 9090, listen on all interfaces
./server/chat_server

# Custom port
./server/chat_server --port 8080

# Custom host + port
./server/chat_server --host 127.0.0.1 --port 9090
```

### Connect Clients (open separate terminals)

```bash
# Connect to local server
./client/chat_client

# Connect to remote server
./client/chat_client --host 192.168.1.100 --port 9090
```

### Example Session

```
╔═══════════════════════════════════════╗
║   Secure Multi-Client Chat  v1.0      ║
║   TCP/IP + CRC32 + SHA-256 + Ciphers  ║
╚═══════════════════════════════════════╝
[✔] Connected to 127.0.0.1:9090
[SERVER] ╔══ Secure Chat Server ══╗
         ║  Enter your username:  ║
         ╚════════════════════════╝
Username: alice
[SERVER] New user detected. Choose a password:
Password: ********
[SERVER] Registration successful!
[SERVER] Welcome, alice! Type /help for commands.
[alice] > Hello everyone!
<bob> Hey Alice! Welcome.
[alice] > /pm bob This is a private message
[SERVER] [PM → bob] This is a private message
[alice] > /encrypt caesar 7
[✔] Encryption: caesar (7)
[alice] [Caesar] > Secret message
[alice] > /list
── Online users ──
alice
bob
──────────────────
[alice] > /quit
[✔] Disconnected cleanly.
```

---

## Client Commands

| Command | Description |
|---------|-------------|
| `<message>` | Broadcast to all connected users |
| `/pm <user> <msg>` | Send a private message to `<user>` |
| `/list` | List all currently online users |
| `/history` | Fetch last 50 messages from server |
| `/encrypt none` | Disable encryption |
| `/encrypt caesar [N]` | Enable Caesar cipher (default shift=13) |
| `/encrypt rail [N]` | Enable Rail Fence (default N=3 rails) |
| `/encrypt playfair [KW]` | Enable Playfair cipher with keyword |
| `/help` | Show command reference |
| `/quit` | Gracefully disconnect |

---

## Server Admin Commands

Typed directly into the server's stdin:

| Command | Description |
|---------|-------------|
| `/list` | Print active client table (username, IP, message count, uptime) |
| `/kick <username>` | Force-disconnect a user |
| `/shutdown` | Gracefully close all connections and exit |

---

## Protocol Specification

### Message Types

| Hex | Name | Direction | Description |
|-----|------|-----------|-------------|
| 0x01 | AUTH_REQUEST | C→S | Username or hashed password |
| 0x02 | AUTH_RESPONSE | S→C | OK flag set on success |
| 0x03 | REGISTER_REQ | C→S | SHA-256 password for new user |
| 0x04 | REGISTER_RESP | S→C | OK flag set on success |
| 0x05 | BROADCAST | both | Chat message to all clients |
| 0x06 | PRIVATE_MSG | C→S | DM with target field set |
| 0x07 | SERVER_MSG | S→C | Informational server text |
| 0x08 | DISCONNECT | both | Initiate graceful close |
| 0x09 | LIST_REQ | C→S | Request online user list |
| 0x0A | LIST_RESP | S→C | Newline-delimited usernames |
| 0x0B | HISTORY_REQ | C→S | Request chat history |
| 0x0C | HISTORY_RESP | S→C | Last N chat lines |
| 0x0D | ENCRYPT_SET | C→S | Change encryption mode |

### Flags Byte

| Bit | Name | Meaning |
|-----|------|---------|
| 0 | OK | Success indicator in response messages |
| 1 | ENCRYPTED | Payload is ciphertext (must decrypt before display) |
| 2 | HAMMING | Payload was Hamming-encoded |

---

## Feature Checklist

- [x] Multi-client TCP server with concurrent connection handling
- [x] Per-client `std::thread` with mutex-protected shared state
- [x] Register-on-first-connect authentication
- [x] SHA-256 password hashing (no plaintext storage)
- [x] Persistent user database (`logs/users.db`)
- [x] Broadcast messaging
- [x] Private messaging (`/pm`)
- [x] CRC-32 frame integrity check
- [x] SHA-256 payload integrity verification
- [x] Hamming(7,4) error-correction simulation
- [x] Caesar cipher encryption
- [x] Rail Fence cipher encryption
- [x] Playfair cipher encryption
- [x] Per-session encryption toggle
- [x] Chat history (in-memory ring + persistent file)
- [x] `/history` command
- [x] `/list` — online users
- [x] Thread-safe timestamped dual-output logger
- [x] Server monitor table (every 30s, or on demand with `/list`)
- [x] Admin commands: `/list` `/kick` `/shutdown`
- [x] Configurable host and port via CLI flags
- [x] Graceful disconnect (`/quit`, `Ctrl+C`, SIGPIPE)
- [x] ANSI colour terminal UI with prompt indicator
- [x] Zero external dependencies — pure C++17 + POSIX
- [x] Modular folder structure with separate server/client/utils
- [x] Clean Makefile with `all`, `server`, `client`, `clean` targets

---

## Engineering Principles

This project was designed with production practices in mind:

- **No global state** — all shared data lives inside the `Server` class with dedicated mutexes
- **RAII** — sockets are closed in destructors / cleanup functions, preventing leaks
- **SIGPIPE ignored** — broken-pipe crashes are handled via `send()` return values
- **SO_REUSEADDR** — server restarts immediately without waiting for TIME_WAIT
- **Length-prefixed framing** — correct handling of TCP stream segmentation
- **Separation of concerns** — protocol, crypto, error-detection, logging, and I/O are fully decoupled modules
- **Extensible message types** — adding a new message type requires only a new `MsgType` enum value and a handler case

---

*Built with ❤️ for systems engineering portfolios — demonstrating TCP/IP, multithreading, networking reliability, and secure communication.*
