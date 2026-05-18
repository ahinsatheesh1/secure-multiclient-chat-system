/**
 * @file logger.cpp
 * @brief Thread-safe dual-output logger implementation.
 */
#include "logger.h"
#include <iostream>
#include <iomanip>
#include <sstream>
#include <chrono>
#include <ctime>

// ANSI colour codes (console only)
#define COL_RESET  "\033[0m"
#define COL_CYAN   "\033[36m"
#define COL_GREEN  "\033[32m"
#define COL_YELLOW "\033[33m"
#define COL_RED    "\033[31m"
#define COL_GREY   "\033[90m"

namespace Logger {

static std::mutex  g_mutex;
static std::ofstream g_file;
static Level       g_min_level = Level::INFO;

static std::string timestamp() {
    auto now  = std::chrono::system_clock::now();
    auto time = std::chrono::system_clock::to_time_t(now);
    std::tm tm_buf{};
#ifdef _WIN32
    localtime_s(&tm_buf, &time);
#else
    localtime_r(&time, &tm_buf);
#endif
    std::ostringstream oss;
    oss << std::put_time(&tm_buf, "%Y-%m-%d %H:%M:%S");
    return oss.str();
}

static const char* level_str(Level l) {
    switch (l) {
        case Level::DEBUG: return "DEBUG";
        case Level::INFO:  return "INFO ";
        case Level::WARN:  return "WARN ";
        case Level::ERROR: return "ERROR";
    }
    return "?????";
}

static const char* level_color(Level l) {
    switch (l) {
        case Level::DEBUG: return COL_GREY;
        case Level::INFO:  return COL_GREEN;
        case Level::WARN:  return COL_YELLOW;
        case Level::ERROR: return COL_RED;
    }
    return COL_RESET;
}

void init(const std::string& log_file, Level min_level) {
    std::lock_guard<std::mutex> lk(g_mutex);
    g_min_level = min_level;
    g_file.open(log_file, std::ios::app);
    if (!g_file.is_open()) {
        std::cerr << "[Logger] WARNING: cannot open log file: " << log_file << "\n";
    }
}

void log(Level level, const std::string& message) {
    if (level < g_min_level) return;

    std::lock_guard<std::mutex> lk(g_mutex);
    std::string ts  = timestamp();
    std::string lvl = level_str(level);

    // Console output — coloured
    std::cout << level_color(level)
              << "[" << ts << "] [" << lvl << "] "
              << COL_RESET
              << message << "\n";

    // File output — plain text
    if (g_file.is_open()) {
        g_file << "[" << ts << "] [" << lvl << "] " << message << "\n";
        g_file.flush();
    }
}

void shutdown() {
    std::lock_guard<std::mutex> lk(g_mutex);
    if (g_file.is_open()) g_file.close();
}

} // namespace Logger
