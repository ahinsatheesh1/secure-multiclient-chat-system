/**
 * @file crypto.cpp
 * @brief Caesar, Rail Fence, and Playfair cipher implementations.
 */
#include "crypto.h"
#include <algorithm>
#include <cctype>
#include <stdexcept>
#include <vector>
#include <array>
#include <set>

// ═════════════════════════════════════════════════════════════════════════════
// Caesar Cipher  — ROT-N, alpha chars only, preserves case & non-alpha
// ═════════════════════════════════════════════════════════════════════════════
std::string caesar_encrypt(const std::string& text, int shift) {
    shift = ((shift % 26) + 26) % 26;
    std::string out = text;
    for (char& c : out) {
        if (std::isupper(c)) c = static_cast<char>('A' + (c - 'A' + shift) % 26);
        else if (std::islower(c)) c = static_cast<char>('a' + (c - 'a' + shift) % 26);
    }
    return out;
}

std::string caesar_decrypt(const std::string& text, int shift) {
    return caesar_encrypt(text, 26 - ((shift % 26 + 26) % 26));
}

// ═════════════════════════════════════════════════════════════════════════════
// Rail Fence Cipher  — zig-zag transposition
// ═════════════════════════════════════════════════════════════════════════════
std::string rail_fence_encrypt(const std::string& text, int rails) {
    if (rails <= 1 || text.empty()) return text;
    std::vector<std::string> fence(rails);
    int rail = 0, dir = 1;
    for (char c : text) {
        fence[rail] += c;
        if (rail == 0) dir = 1;
        else if (rail == rails - 1) dir = -1;
        rail += dir;
    }
    std::string out;
    for (auto& row : fence) out += row;
    return out;
}

std::string rail_fence_decrypt(const std::string& text, int rails) {
    if (rails <= 1 || text.empty()) return text;
    int n = static_cast<int>(text.size());

    // Determine which rail each position belongs to
    std::vector<int> rail_map(n);
    {
        int rail = 0, dir = 1;
        for (int i = 0; i < n; ++i) {
            rail_map[i] = rail;
            if (rail == 0) dir = 1;
            else if (rail == rails - 1) dir = -1;
            rail += dir;
        }
    }

    // Count chars per rail and assign text slices
    std::vector<int> counts(rails, 0);
    for (int r : rail_map) ++counts[r];

    std::vector<std::string> fence(rails);
    int pos = 0;
    for (int r = 0; r < rails; ++r) {
        fence[r] = text.substr(pos, counts[r]);
        pos += counts[r];
    }

    // Reconstruct original order
    std::vector<int> idx(rails, 0);
    std::string out(n, ' ');
    for (int i = 0; i < n; ++i) {
        int r = rail_map[i];
        out[i] = fence[r][idx[r]++];
    }
    return out;
}

// ═════════════════════════════════════════════════════════════════════════════
// Playfair Cipher  — digraph substitution with 5×5 key square (I=J)
// ═════════════════════════════════════════════════════════════════════════════

static std::array<std::array<char, 5>, 5> build_square(const std::string& key) {
    std::array<std::array<char, 5>, 5> sq{};
    std::string alphabet = key;
    // Normalise key: uppercase, I→J
    for (char& c : alphabet) c = static_cast<char>(std::toupper(c));
    alphabet.erase(std::remove_if(alphabet.begin(), alphabet.end(),
        [](char c){ return !std::isalpha(c); }), alphabet.end());
    // Replace all J with I
    std::replace(alphabet.begin(), alphabet.end(), 'J', 'I');

    // Append remaining letters
    for (char c = 'A'; c <= 'Z'; ++c) {
        if (c == 'J') continue;
        if (alphabet.find(c) == std::string::npos) alphabet += c;
    }

    // Remove duplicates preserving order
    std::set<char> seen;
    std::string uniq;
    for (char c : alphabet) {
        if (seen.insert(c).second) uniq += c;
    }

    for (int i = 0; i < 25; ++i) sq[i/5][i%5] = uniq[i];
    return sq;
}

static std::pair<int,int> find_pos(const std::array<std::array<char,5>,5>& sq, char c) {
    if (c == 'J') c = 'I';
    for (int r = 0; r < 5; ++r)
        for (int col = 0; col < 5; ++col)
            if (sq[r][col] == c) return {r, col};
    return {-1,-1};
}

static std::string playfair_prepare(const std::string& text) {
    std::string s;
    for (char c : text) {
        if (std::isalpha(c)) {
            char u = static_cast<char>(std::toupper(c));
            if (u == 'J') u = 'I';
            s += u;
        }
    }
    // Insert 'X' between repeated pairs
    std::string padded;
    for (size_t i = 0; i < s.size(); ) {
        padded += s[i];
        if (i + 1 < s.size()) {
            if (s[i] == s[i+1]) { padded += 'X'; ++i; }
            else { padded += s[i+1]; i += 2; }
        } else { ++i; }
    }
    if (padded.size() % 2 != 0) padded += 'X';
    return padded;
}

std::string playfair_encrypt(const std::string& text, const std::string& key) {
    auto sq = build_square(key.empty() ? "KEYWORD" : key);
    std::string prep = playfair_prepare(text);
    std::string out;
    for (size_t i = 0; i < prep.size(); i += 2) {
        auto [r1,c1] = find_pos(sq, prep[i]);
        auto [r2,c2] = find_pos(sq, prep[i+1]);
        if (r1 == r2) {
            out += sq[r1][(c1+1)%5];
            out += sq[r2][(c2+1)%5];
        } else if (c1 == c2) {
            out += sq[(r1+1)%5][c1];
            out += sq[(r2+1)%5][c2];
        } else {
            out += sq[r1][c2];
            out += sq[r2][c1];
        }
    }
    return out;
}

std::string playfair_decrypt(const std::string& text, const std::string& key) {
    auto sq = build_square(key.empty() ? "KEYWORD" : key);
    // text should already be padded/prepared (all uppercase, even length)
    std::string out;
    for (size_t i = 0; i + 1 < text.size(); i += 2) {
        auto [r1,c1] = find_pos(sq, text[i]);
        auto [r2,c2] = find_pos(sq, text[i+1]);
        if (r1 == r2) {
            out += sq[r1][(c1+4)%5];
            out += sq[r2][(c2+4)%5];
        } else if (c1 == c2) {
            out += sq[(r1+4)%5][c1];
            out += sq[(r2+4)%5][c2];
        } else {
            out += sq[r1][c2];
            out += sq[r2][c1];
        }
    }
    return out;
}

// ═════════════════════════════════════════════════════════════════════════════
// Dispatch
// ═════════════════════════════════════════════════════════════════════════════
std::string encrypt(const std::string& plaintext, EncryptMode mode,
                    const std::string& key) {
    switch (mode) {
        case EncryptMode::CAESAR:
            return caesar_encrypt(plaintext, key.empty() ? 13 : std::stoi(key));
        case EncryptMode::RAIL:
            return rail_fence_encrypt(plaintext, key.empty() ? 3 : std::stoi(key));
        case EncryptMode::PLAYFAIR:
            return playfair_encrypt(plaintext, key);
        default:
            return plaintext;
    }
}

std::string decrypt(const std::string& ciphertext, EncryptMode mode,
                    const std::string& key) {
    switch (mode) {
        case EncryptMode::CAESAR:
            return caesar_decrypt(ciphertext, key.empty() ? 13 : std::stoi(key));
        case EncryptMode::RAIL:
            return rail_fence_decrypt(ciphertext, key.empty() ? 3 : std::stoi(key));
        case EncryptMode::PLAYFAIR:
            return playfair_decrypt(ciphertext, key);
        default:
            return ciphertext;
    }
}
