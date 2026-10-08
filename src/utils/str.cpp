#include "str.h"
#include <windows.h>
#include <cstdio>
#include <algorithm>

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(n - 1, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, s.data(), n, nullptr, nullptr);
    return s;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(n - 1, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
    return w;
}

std::string JsonEscape(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '\"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            case '\b': o += "\\b"; break;
            case '\f': o += "\\f"; break;
            default:
                if (c < 0x20) {
                    char b[7];
                    snprintf(b, sizeof(b), "\\u%04x", c);
                    o += b;
                } else o += (char)c;
        }
    }
    return o;
}


std::string TruncUtf8(const std::string& s, size_t maxBytes, const char* suffix) {
    if (s.size() <= maxBytes) return s;
    size_t n = maxBytes;
    while (n > 0 && (s[n] & 0xC0) == 0x80) n--;
    return s.substr(0, n) + suffix;
}

std::vector<std::string> Chunk(const std::string& s, size_t mx) {
    std::vector<std::string> o;
    if (s.size() <= mx) { o.push_back(s); return o; }
    size_t i = 0;
    while (i < s.size()) {
        size_t n = (std::min)(mx, s.size() - i);
        size_t e = i + n;
        while (e < s.size() && (s[e] & 0xC0) == 0x80) e++;
        o.push_back(s.substr(i, e - i));
        i = e;
    }
    return o;
}
