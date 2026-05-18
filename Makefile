# =============================================================================
# Makefile — Secure Multi-Client Chat System
# Requires: g++ with C++17 support, POSIX-compliant OS (Linux / WSL)
#
# Usage:
#   make          — build both server and client
#   make server   — build server only
#   make client   — build client only
#   make clean    — remove all build artefacts
# =============================================================================

CXX      := g++
CXXFLAGS := -std=c++17 -Wall -Wextra -Wpedantic -O2 -pthread
LDFLAGS  := -pthread

# ── Directories ────────────────────────────────────────────────────────────────
SERVER_DIR := server
CLIENT_DIR := client
UTILS_DIR  := utils
BUILD_DIR  := build

# ── Utility sources (shared by both binaries) ──────────────────────────────────
UTIL_SRCS := $(UTILS_DIR)/protocol.cpp \
             $(UTILS_DIR)/crc.cpp      \
             $(UTILS_DIR)/hamming.cpp  \
             $(UTILS_DIR)/hash.cpp     \
             $(UTILS_DIR)/crypto.cpp   \
             $(UTILS_DIR)/logger.cpp

UTIL_OBJS := $(patsubst $(UTILS_DIR)/%.cpp,$(BUILD_DIR)/utils/%.o,$(UTIL_SRCS))

# ── Server sources ─────────────────────────────────────────────────────────────
SERVER_SRCS := $(SERVER_DIR)/server.cpp          \
               $(SERVER_DIR)/client_handler.cpp
SERVER_OBJS := $(patsubst $(SERVER_DIR)/%.cpp,$(BUILD_DIR)/server/%.o,$(SERVER_SRCS))
SERVER_BIN  := $(SERVER_DIR)/chat_server

# ── Client sources ─────────────────────────────────────────────────────────────
CLIENT_SRCS := $(CLIENT_DIR)/client.cpp
CLIENT_OBJS := $(patsubst $(CLIENT_DIR)/%.cpp,$(BUILD_DIR)/client/%.o,$(CLIENT_SRCS))
CLIENT_BIN  := $(CLIENT_DIR)/chat_client

# ── Phony targets ──────────────────────────────────────────────────────────────
.PHONY: all server client clean help

all: server client
	@echo ""
	@echo "  Build complete:"
	@echo "    Server → $(SERVER_BIN)"
	@echo "    Client → $(CLIENT_BIN)"
	@echo ""
	@echo "  Quick start:"
	@echo "    Terminal 1:  ./$(SERVER_BIN) --port 9090"
	@echo "    Terminal 2:  ./$(CLIENT_BIN) --host 127.0.0.1 --port 9090"
	@echo ""

server: $(SERVER_BIN)
client: $(CLIENT_BIN)

# ── Link ───────────────────────────────────────────────────────────────────────
$(SERVER_BIN): $(UTIL_OBJS) $(SERVER_OBJS) | logs
	$(CXX) $(LDFLAGS) $^ -o $@
	@echo "[LINK] $@"

$(CLIENT_BIN): $(UTIL_OBJS) $(CLIENT_OBJS) | logs
	$(CXX) $(LDFLAGS) $^ -o $@
	@echo "[LINK] $@"

# ── Compile utils ──────────────────────────────────────────────────────────────
$(BUILD_DIR)/utils/%.o: $(UTILS_DIR)/%.cpp | $(BUILD_DIR)/utils
	$(CXX) $(CXXFLAGS) -c $< -o $@
	@echo "[CC]   $<"

# ── Compile server ─────────────────────────────────────────────────────────────
$(BUILD_DIR)/server/%.o: $(SERVER_DIR)/%.cpp | $(BUILD_DIR)/server
	$(CXX) $(CXXFLAGS) -I. -c $< -o $@
	@echo "[CC]   $<"

# ── Compile client ─────────────────────────────────────────────────────────────
$(BUILD_DIR)/client/%.o: $(CLIENT_DIR)/%.cpp | $(BUILD_DIR)/client
	$(CXX) $(CXXFLAGS) -I. -c $< -o $@
	@echo "[CC]   $<"

# ── Directory creation ─────────────────────────────────────────────────────────
$(BUILD_DIR)/utils $(BUILD_DIR)/server $(BUILD_DIR)/client logs:
	mkdir -p $@

# ── Clean ──────────────────────────────────────────────────────────────────────
clean:
	rm -rf $(BUILD_DIR) $(SERVER_BIN) $(CLIENT_BIN)
	@echo "Cleaned build artefacts."

help:
	@echo "Targets: all  server  client  clean  help"
