/**
 * @file logger.h
 * @brief Thread-safe, dual-output (console + file) logger with timestamps.
 *
 * All log calls are protected by a single mutex, making them safe to call
 * from any number of concurrent client-handler threads.
 *
 * Log levels:
 *   INFO  — routine operational messages (connections, messages)
 *   WARN  — recoverable anomalies (bad CRC, unknown command)
 *   ERROR — non-fatal failures (socket errors, auth failures)
 *   DEBUG — verbose internal state (disabled in release builds)
 */
#pragma once
#include <string>
#include <fstream>
#include <mutex>

namespace Logger {

enum class Level { DEBUG, INFO, WARN, ERROR };

/**
 * @brief Initialise the logger. Must be called once before any log() calls.
 * @param log_file  Path to the log file (created / appended to).
 * @param min_level Minimum level to emit. Messages below this are discarded.
 */
void init(const std::string& log_file, Level min_level = Level::INFO);

/** @brief Emit a log entry at the given level. Thread-safe. */
void log(Level level, const std::string& message);

// Convenience wrappers
inline void info (const std::string& m) { log(Level::INFO,  m); }
inline void warn (const std::string& m) { log(Level::WARN,  m); }
inline void error(const std::string& m) { log(Level::ERROR, m); }
inline void debug(const std::string& m) { log(Level::DEBUG, m); }

/** @brief Close the log file cleanly. */
void shutdown();

} // namespace Logger
