#pragma once
#include <string>


struct ParsedUrl {
    std::wstring host;
    int port = 80;
    std::wstring path = L"/";
    bool https = false;
};

bool ParseUrl(const std::wstring& url, ParsedUrl& out);
