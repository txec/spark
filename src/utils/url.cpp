#include "url.h"

bool ParseUrl(const std::wstring& url, ParsedUrl& out) {
    out.https = false;
    out.port = 80;
    out.path = L"/";
    size_t p = url.find(L"://");
    std::wstring rest;
    if (p != std::wstring::npos) {
        if (url.substr(0, p) == L"https") {
            out.https = true;
            out.port = 443;
        }
        rest = url.substr(p + 3);
    } else {
        rest = url;
    }
    size_t slash = rest.find(L'/');
    std::wstring hostport = (slash == std::wstring::npos) ? rest : rest.substr(0, slash);
    out.path = (slash == std::wstring::npos) ? L"/" : rest.substr(slash);
    size_t colon = hostport.rfind(L':');
    if (colon != std::wstring::npos) {
        out.host = hostport.substr(0, colon);
        out.port = _wtoi(hostport.substr(colon + 1).c_str());
    } else {
        out.host = hostport;
    }
    return !out.host.empty();
}
