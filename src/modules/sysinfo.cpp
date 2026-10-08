#include "sysinfo.h"
#include "../utils/str.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <cstdio>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "advapi32.lib")

static std::string GetUsername() {
    wchar_t buf[256]; DWORD n = 256;
    if (GetUserNameW(buf, &n)) return WideToUtf8(buf);
    return "unknown";
}

static std::string GetHostname() {
    wchar_t buf[256]; DWORD n = 256;
    if (GetComputerNameW(buf, &n)) return WideToUtf8(buf);
    return "n/a";
}

static std::string GetArch() {
    SYSTEM_INFO si; GetNativeSystemInfo(&si);
    switch (si.wProcessorArchitecture) {
        case PROCESSOR_ARCHITECTURE_AMD64: return "x86_64";
        case PROCESSOR_ARCHITECTURE_ARM64: return "ARM64";
        case PROCESSOR_ARCHITECTURE_INTEL: return "x86";
        default: return "unknown";
    }
}

static std::string RegStr(HKEY root, const wchar_t* sub, const wchar_t* val) {
    HKEY h; std::string out;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ, &h) == ERROR_SUCCESS) {
        wchar_t b[512]; DWORD cb = sizeof(b), t = 0;
        if (RegQueryValueExW(h, val, nullptr, &t, (LPBYTE)b, &cb) == ERROR_SUCCESS
            && (t == REG_SZ || t == REG_EXPAND_SZ)) {
            b[(cb / 2) < 511 ? (cb / 2) : 511] = 0;
            out = WideToUtf8(b);
        }
        RegCloseKey(h);
    }
    return out;
}

static std::string GetOS() {
    std::string prod = RegStr(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductName");
    std::string disp = RegStr(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"DisplayVersion");
    std::string build = RegStr(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"CurrentBuild");
    if (prod.empty()) prod = "Windows";
    std::string s = prod;
    if (!disp.empty()) s += " " + disp;
    s += " (" + (build.empty() ? "?" : build) + ") [" + GetArch() + "]";
    return s;
}

static std::string GetCPU(int& count, float& usage) {
    count = 0; usage = 0;
    std::string brand = RegStr(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", L"ProcessorNameString");
    if (brand.empty()) brand = "n/a";
    SYSTEM_INFO si; GetSystemInfo(&si);
    count = si.dwNumberOfProcessors;
    FILETIME i1, k1, u1, i2, k2, u2;
    auto ft = [](FILETIME f) -> unsigned long long {
        ULARGE_INTEGER u; u.LowPart = f.dwLowDateTime; u.HighPart = f.dwHighDateTime; return u.QuadPart;
    };
    if (GetSystemTimes(&i1, &k1, &u1)) {
        Sleep(250);
        if (GetSystemTimes(&i2, &k2, &u2)) {
            auto idle = ft(i2) - ft(i1);
            auto kern = ft(k2) - ft(k1);
            auto user = ft(u2) - ft(u1);
            auto total = kern + user;
            if (total) usage = (float)((total - idle) * 100.0 / total);
        }
    }
    char b[32]; snprintf(b, sizeof(b), "x%d (%.1f%% usage)", count, usage);
    return brand + " " + b;
}

static std::string GetRAM() {
    MEMORYSTATUSEX m; m.dwLength = sizeof(m);
    if (!GlobalMemoryStatusEx(&m)) return "n/a";
    double t = m.ullTotalPhys / 1024.0 / 1024.0 / 1024.0;
    double u = (m.ullTotalPhys - m.ullAvailPhys) / 1024.0 / 1024.0 / 1024.0;
    char b[64]; snprintf(b, sizeof(b), "%.2f/%.2f GB", u, t);
    return b;
}

static std::string GetUptime() {
    unsigned long long s = GetTickCount64() / 1000;
    unsigned long long d = s / 86400, h = (s % 86400) / 3600, m = (s % 3600) / 60, ss = s % 60;
    char b[64];
    if (d) snprintf(b, sizeof(b), "%llud %lluh %llum %llus", d, h, m, ss);
    else if (h) snprintf(b, sizeof(b), "%lluh %llum %llus", h, m, ss);
    else if (m) snprintf(b, sizeof(b), "%llum %llus", m, ss);
    else snprintf(b, sizeof(b), "%llus", ss);
    return b;
}

static std::string GetLocalIP() {
    WSADATA w; std::string out = "n/a";
    if (WSAStartup(MAKEWORD(2, 2), &w) != 0) return out;
    char hn[256] = {0};
    if (gethostname(hn, sizeof(hn)) == 0) {
        addrinfo hints{}; hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
        addrinfo* r = nullptr;
        if (getaddrinfo(hn, nullptr, &hints, &r) == 0) {
            std::string fallback;
            for (auto p = r; p; p = p->ai_next) {
                auto* a = (sockaddr_in*)p->ai_addr;
                char ip[64] = {0};
                inet_ntop(AF_INET, &a->sin_addr, ip, sizeof(ip));
                std::string s = ip;
                if (s == "127.0.0.1" || s.empty()) continue;
                if (fallback.empty()) fallback = s;

                if (s.rfind("192.168.", 0) == 0) { out = s; break; }
                if (s.rfind("10.", 0) == 0 && out.rfind("192.168.", 0) != 0) out = s;
                if (out == "n/a") out = fallback;
            }
            if (out == "n/a" && !fallback.empty()) out = fallback;
            freeaddrinfo(r);
        }
    }
    WSACleanup();
    return out;
}

SysData CollectSysData() {
    SysData s;
    s.user = GetUsername();
    s.host = GetHostname();
    s.os = GetOS();
    int cc = 0; float cu = 0;
    s.cpu = GetCPU(cc, cu);
    s.ram = GetRAM();
    s.uptime = GetUptime();
    s.lip = GetLocalIP();
    return s;
}
