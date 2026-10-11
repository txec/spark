#include "http.h"
#include "../utils/url.h"
#include "../utils/str.h"
#include <windows.h>
#include <winhttp.h>

#pragma comment(lib, "winhttp.lib")

static bool HttpRequest(const std::wstring& url, const wchar_t* method,
                        const std::wstring& header, const uint8_t* body, DWORD bodyLen,
                        std::string& resp);
static bool HttpRequestEx(const std::wstring& url, const wchar_t* method,
                          const std::wstring& header, const uint8_t* body, DWORD bodyLen,
                          std::string& resp, int* statusOut, DWORD sendMs) {
    resp.clear();
    if (statusOut) *statusOut = 0;
    ParsedUrl pu;
    if (!ParseUrl(url, pu)) return false;

    HINTERNET hSess = WinHttpOpen(L"Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                                  WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                  WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSess) return false;
    WinHttpSetTimeouts(hSess, 10000, 10000, sendMs, sendMs);

    bool ok = false;
    HINTERNET hConn = WinHttpConnect(hSess, pu.host.c_str(), (INTERNET_PORT)pu.port, 0);
    if (hConn) {
        DWORD flags = pu.https ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET hReq = WinHttpOpenRequest(hConn, method, pu.path.c_str(), nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
        if (hReq) {
            if (pu.https) {
                DWORD sec = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID
                          | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
                WinHttpSetOption(hReq, WINHTTP_OPTION_SECURITY_FLAGS, &sec, sizeof(sec));
            }
            LPCWSTR hdr = header.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : header.c_str();
            DWORD hdrLen = header.empty() ? 0 : (DWORD)-1;
            if (WinHttpSendRequest(hReq, hdr, hdrLen, (LPVOID)body, bodyLen, bodyLen, 0)) {
                if (WinHttpReceiveResponse(hReq, nullptr)) {
                    std::string buf;
                    DWORD avail = 0, read = 0;
                    do {
                        avail = 0;
                        if (!WinHttpQueryDataAvailable(hReq, &avail)) break;
                        if (avail == 0) break;
                        std::vector<char> tmp(avail);
                        read = 0;
                        if (!WinHttpReadData(hReq, tmp.data(), avail, &read)) break;
                        buf.append(tmp.data(), read);
                    } while (avail > 0);
                    resp = std::move(buf);
                    DWORD status = 0; DWORD sl = sizeof(status);
                    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &sl, WINHTTP_NO_HEADER_INDEX);
                    if (statusOut) *statusOut = (int)status;
                    ok = (status >= 200 && status < 300);
                }
            }
            WinHttpCloseHandle(hReq);
        }
        WinHttpCloseHandle(hConn);
    }
    WinHttpCloseHandle(hSess);
    return ok;
}

bool HttpGet(const std::wstring& url, std::string& out) {
    return HttpRequest(url, L"GET", L"", nullptr, 0, out);
}

bool HttpGetAuth(const std::wstring& url, const std::string& token, std::string& out) {
    return HttpRequest(url, L"GET", Utf8ToWide("Authorization: " + token + "\r\n"),
                       nullptr, 0, out);
}

bool HttpPostJson(const std::wstring& url, const std::string& json, std::string& out) {
    return HttpRequest(url, L"POST", L"Content-Type: application/json\r\n",
                       (const uint8_t*)json.data(), (DWORD)json.size(), out);
}

bool HttpPostJsonAuth(const std::wstring& url, const std::string& token,
                      const std::string& json, std::string& out) {
    return HttpRequest(url, L"POST",
                       Utf8ToWide("Authorization: " + token + "\r\nContent-Type: application/json\r\n"),
                       (const uint8_t*)json.data(), (DWORD)json.size(), out);
}

static bool HttpRequest(const std::wstring& url, const wchar_t* method,
                        const std::wstring& header, const uint8_t* body, DWORD bodyLen,
                        std::string& resp) {
    return HttpRequestEx(url, method, header, body, bodyLen, resp, nullptr, 25000);
}

bool HttpPostMultipart(const std::wstring& url, const std::vector<uint8_t>& body,
                       const std::string& boundary, std::string& out) {
    return HttpPostMultipartEx(url, body, boundary, out, nullptr, 25000);
}

bool HttpPostMultipartEx(const std::wstring& url, const std::vector<uint8_t>& body,
                         const std::string& boundary, std::string& out,
                         int* statusOut, uint32_t sendMs) {
    std::string ct = "Content-Type: multipart/form-data; boundary=" + boundary + "\r\n";
    int wlen = MultiByteToWideChar(CP_UTF8, 0, ct.c_str(), -1, nullptr, 0);
    std::wstring wct(wlen - 1, 0);
    MultiByteToWideChar(CP_UTF8, 0, ct.c_str(), -1, wct.data(), wlen);
    return HttpRequestEx(url, L"POST", wct,
                         body.empty() ? nullptr : body.data(), (DWORD)body.size(), out,
                         statusOut, sendMs);
}
