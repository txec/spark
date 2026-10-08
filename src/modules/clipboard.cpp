#include "clipboard.h"
#include "../utils/str.h"
#include <windows.h>
#include <sstream>

std::string GetClipboard() {
    std::string out = "[clipboard unavailable]";
    if (!OpenClipboard(nullptr)) return out;
    out = "[empty clipboard]";
    if (IsClipboardFormatAvailable(CF_UNICODETEXT)) {
        HANDLE h = GetClipboardData(CF_UNICODETEXT);
        if (h) {
            LPCWSTR p = (LPCWSTR)GlobalLock(h);
            if (p) {
                std::string u = WideToUtf8(p);
                GlobalUnlock(h);
                size_t a = u.find_first_not_of(" \t\r\n");
                size_t b = u.find_last_not_of(" \t\r\n");
                if (a != std::string::npos && b != std::string::npos && b >= a)
                    out = u.substr(a, b - a + 1);
            }
        }
    }
    CloseClipboard();
    return out;
}

bool IsEmptyClip(const std::string& s) {
    return s.rfind("[empty", 0) == 0 || s.rfind("[clipboard", 0) == 0;
}

int ClipItems(const std::string& s) {
    if (IsEmptyClip(s)) return 0;
    int n = 0;
    std::istringstream iss(s);
    std::string l;
    while (std::getline(iss, l)) {
        if (l.find_first_not_of(" \t\r") != std::string::npos) n++;
    }
    return n == 0 ? 1 : n;
}
