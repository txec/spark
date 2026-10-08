#include "fhandle.h"
#include "../utils/str.h"
#include <windows.h>
#include <tlhelp32.h>
#include <restartmanager.h>
#include <cstring>
#include <vector>

#pragma comment(lib, "rstrtmgr.lib")

typedef LONG NTSTATUS;
#define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#define STATUS_BUFFER_OVERFLOW ((NTSTATUS)0x80000005L)

struct HTAB_ENTRY {
    ULONG ProcessId;
    BYTE ObjectTypeIndex;
    BYTE HandleFlags;
    USHORT HandleValue;
    PVOID Object;
    ACCESS_MASK GrantedAccess;
};

struct HTAB {
    ULONG NumberOfHandles;
    HTAB_ENTRY Handles[1];
};

struct USTR {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct ONAMEINFO {
    USTR Name;
};

typedef NTSTATUS(WINAPI* NtQSI_t)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(WINAPI* NtQO_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static NtQSI_t pQSI() {
    static NtQSI_t f = nullptr;
    static bool d = false;
    if (!d) {
        d = true;
        HMODULE m = GetModuleHandleW(L"ntdll.dll");
        if (m) f = (NtQSI_t)GetProcAddress(m, "NtQuerySystemInformation");
    }
    return f;
}

static NtQO_t pQO() {
    static NtQO_t f = nullptr;
    static bool d = false;
    if (!d) {
        d = true;
        HMODULE m = GetModuleHandleW(L"ntdll.dll");
        if (m) f = (NtQO_t)GetProcAddress(m, "NtQueryObject");
    }
    return f;
}

static std::string LowerA(std::string s) {
    for (auto& c : s) {
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    }
    return s;
}

static std::wstring LowerW(std::wstring s) {
    for (auto& c : s) {
        if (c >= L'A' && c <= L'Z') c = (wchar_t)(c + 32);
    }
    return s;
}

std::string DirToken(const std::string& dir) {
    std::string p = dir;
    while (!p.empty() && (p.back() == '\\' || p.back() == '/')) p.pop_back();
    size_t s = p.find_last_of("\\/");
    std::string base = (s == std::string::npos) ? p : p.substr(s + 1);
    if (LowerA(base) == "user data") {
        p = (s == std::string::npos) ? p : p.substr(0, s);
        while (!p.empty() && (p.back() == '\\' || p.back() == '/')) p.pop_back();
        s = p.find_last_of("\\/");
        base = (s == std::string::npos) ? p : p.substr(s + 1);
    }
    return LowerA(base);
}

void TokenPids(const std::string& token, std::vector<DWORD>& out) {
    out.clear();
    std::string needle = "\\" + LowerA(token) + "\\";
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (s == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(s, &pe)) {
        do {
            HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                    pe.th32ProcessID);
            if (!hp) continue;
            wchar_t path[MAX_PATH * 2];
            DWORD n = MAX_PATH * 2;
            if (QueryFullProcessImageNameW(hp, 0, path, &n)) {
                std::string img = LowerA(WideToUtf8(std::wstring(path, n)));
                for (auto& c : img) {
                    if (c == '/') c = '\\';
                }
                if (img.find(needle) != std::string::npos) out.push_back(pe.th32ProcessID);
            }
            CloseHandle(hp);
            if (out.size() >= 16) break;
        } while (Process32NextW(s, &pe));
    }
    CloseHandle(s);
}

static std::wstring DosToNt(const std::wstring& dos) {
    if (dos.size() < 3 || dos[1] != L':') return L"";
    wchar_t drive[4] = {dos[0], L':', 0, 0};
    wchar_t dev[512];
    if (!QueryDosDeviceW(drive, dev, 512)) return L"";
    return std::wstring(dev) + dos.substr(2);
}

static BYTE FileTypeIndex() {
    static int done = 0;
    static BYTE idx = 0;
    if (done) return idx;
    done = 1;
    wchar_t tp[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tp)) return 0;
    std::wstring f = std::wstring(tp) + L"sft.tmp";
    HANDLE hf = CreateFileW(f.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    NtQSI_t q = pQSI();
    if (q) {
        ULONG len = 1 << 20;
        NTSTATUS st = STATUS_INFO_LENGTH_MISMATCH;
        std::vector<uint8_t> buf;
        while (st == STATUS_INFO_LENGTH_MISMATCH && len <= (1 << 26)) {
            buf.resize(len);
            ULONG rl = 0;
            st = q(16, buf.data(), len, &rl);
            if (st == STATUS_INFO_LENGTH_MISMATCH) len = rl + 1024;
        }
        if (NT_SUCCESS(st)) {
            HTAB* hi = (HTAB*)buf.data();
            DWORD me = GetCurrentProcessId();
            for (ULONG i = 0; i < hi->NumberOfHandles; i++) {
                HTAB_ENTRY& e = hi->Handles[i];
                if (e.ProcessId == me && e.HandleValue == (USHORT)(uintptr_t)hf) {
                    idx = e.ObjectTypeIndex;
                    break;
                }
            }
        }
    }
    CloseHandle(hf);
    DeleteFileW(f.c_str());
    return idx;
}

static DWORD Now() {
    return GetTickCount();
}

static bool LockerPids(const std::string& dos, std::vector<DWORD>& out) {
    out.clear();
    std::wstring w = Utf8ToWide(dos);
    LPCWSTR arr[1] = {w.c_str()};
    DWORD sess = 0;
    wchar_t key[CCH_RM_SESSION_KEY + 1];
    if (RmStartSession(&sess, 0, key) != ERROR_SUCCESS) return false;
    bool ok = false;
    if (RmRegisterResources(sess, 1, arr, 0, nullptr, 0, nullptr) == ERROR_SUCCESS) {
        UINT nProc = 8;
        UINT needed = 0;
        DWORD reboot = 0;
        std::vector<RM_PROCESS_INFO> info(nProc);
        DWORD rc = RmGetList(sess, &nProc, &needed, info.data(), &reboot);
        if (rc == ERROR_MORE_DATA && needed > 0) {
            info.resize(needed);
            nProc = needed;
            rc = RmGetList(sess, &nProc, &needed, info.data(), &reboot);
        }
        if (rc == ERROR_SUCCESS) {
            for (UINT i = 0; i < nProc && i < info.size(); i++) {
                if (info[i].Process.dwProcessId) out.push_back(info[i].Process.dwProcessId);
            }
            ok = !out.empty();
        }
    }
    RmEndSession(sess);
    return ok;
}

struct NQ {
    HANDLE h;
    std::wstring* out;
    bool done;
};

static bool NameOf(HANDLE dup, std::wstring& name);

static DWORD WINAPI NameThread(LPVOID p) {
    NQ* q = (NQ*)p;
    std::wstring nm;
    q->done = NameOf(q->h, nm);
    if (q->done) *q->out = nm;
    return 0;
}

static bool NameOfTimeout(HANDLE dup, std::wstring& name) {
    NQ q;
    q.h = dup;
    q.out = &name;
    q.done = false;
    HANDLE th = CreateThread(nullptr, 0, NameThread, &q, 0, nullptr);
    if (!th) return false;
    bool ok = WaitForSingleObject(th, 1000) == WAIT_OBJECT_0 && q.done;
    if (!ok) TerminateThread(th, 0);
    CloseHandle(th);
    return ok;
}

static bool NameOf(HANDLE dup, std::wstring& name) {
    NtQO_t q = pQO();
    if (!q) return false;
    ULONG len = 512;
    std::vector<uint8_t> buf(len);
    ULONG rl = 0;
    NTSTATUS st = q(dup, 1, buf.data(), len, &rl);
    if (st == STATUS_INFO_LENGTH_MISMATCH || st == STATUS_BUFFER_OVERFLOW) {
        len = rl + 16;
        if (len > (1 << 20)) return false;
        buf.resize(len);
        st = q(dup, 1, buf.data(), len, &rl);
    }
    if (!NT_SUCCESS(st)) return false;
    ONAMEINFO* ni = (ONAMEINFO*)buf.data();
    if (!ni->Name.Buffer || !ni->Name.Length) return false;
    name.assign(ni->Name.Buffer, ni->Name.Length / 2);
    return true;
}

static bool ReadAll(HANDLE h, uint64_t size, std::vector<uint8_t>& out) {
    out.resize((size_t)size);
    size_t off = 0;
    while (off < out.size()) {
        size_t want = out.size() - off;
        if (want > (size_t)1 << 20) want = (size_t)1 << 20;
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.Offset = (DWORD)(off & 0xFFFFFFFFu);
        ov.OffsetHigh = (DWORD)(off >> 32);
        DWORD r = 0;
        if (!ReadFile(h, out.data() + off, (DWORD)want, &r, &ov)) {
            if (GetLastError() != ERROR_IO_PENDING) return false;
            r = 0;
            if (!GetOverlappedResult(h, &ov, &r, TRUE) || !r) return false;
        } else if (!r) {
            return false;
        }
        off += r;
    }
    return true;
}

bool ReadLockedFile(const std::vector<DWORD>& pids, const std::string& dosPath,
                    std::vector<uint8_t>& out) {
    out.clear();
    if (pids.empty()) return false;
    std::vector<DWORD> scope = pids;
    std::wstring nt = LowerW(DosToNt(Utf8ToWide(dosPath)));
    if (nt.empty()) return false;
    BYTE fti = FileTypeIndex();
    if (!fti) return false;
    std::vector<DWORD> lockers;
    if (LockerPids(dosPath, lockers)) {
        std::vector<DWORD> inter;
        for (DWORD p : scope) {
            for (DWORD q : lockers) {
                if (p == q) {
                    inter.push_back(p);
                    break;
                }
            }
        }
        if (!inter.empty()) scope = inter;
        else scope = lockers;
    }
    NtQSI_t q = pQSI();
    if (!q) return false;
    ULONG len = 1 << 22;
    std::vector<uint8_t> buf(len);
    ULONG rl = 0;
    NTSTATUS st = q(16, buf.data(), len, &rl);
    if (st == STATUS_INFO_LENGTH_MISMATCH) {
        len = rl + 1024;
        buf.resize(len);
        st = q(16, buf.data(), len, &rl);
    }
    if (!NT_SUCCESS(st)) return false;
    HTAB* hi = (HTAB*)buf.data();
    ULONG queried = 0;
    DWORD tStart = Now();
    for (ULONG i = 0; i < hi->NumberOfHandles; i++) {
        if ((i % 200) == 0 && Now() - tStart > 45000) break;
        HTAB_ENTRY& e = hi->Handles[i];
        if (e.ObjectTypeIndex != fti) continue;
        bool mine = false;
        for (DWORD p : scope) {
            if (e.ProcessId == p) {
                mine = true;
                break;
            }
        }
        if (!mine) continue;
        HANDLE hp = OpenProcess(PROCESS_DUP_HANDLE, FALSE, e.ProcessId);
        if (!hp) continue;
        HANDLE dup = nullptr;
        if (DuplicateHandle(hp, (HANDLE)(uintptr_t)e.HandleValue, GetCurrentProcess(), &dup,
                            0, FALSE, DUPLICATE_SAME_ACCESS)) {
                if (++queried > 600) {
                    CloseHandle(dup);
                    CloseHandle(hp);
                    break;
                }
                std::wstring nm;
                if (NameOfTimeout(dup, nm) && LowerW(nm) == nt) {
                    LARGE_INTEGER sz;
                    if (GetFileSizeEx(dup, &sz) && sz.QuadPart > 0
                        && sz.QuadPart < (LONGLONG)256 * 1024 * 1024) {
                        if (ReadAll(dup, (uint64_t)sz.QuadPart, out)) {
                            CloseHandle(dup);
                            CloseHandle(hp);
                            return true;
                        }
                        out.clear();
                    }
                }
                CloseHandle(dup);
        }
        CloseHandle(hp);
    }
    out.clear();
    return false;
}
