#include "screenshot.h"
#include <windows.h>
#include <gdiplus.h>
#include <objidl.h>

#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "ole32.lib")

struct MonInfo {
    RECT rc{};
    std::string name;
};

static BOOL CALLBACK MonEnum(HMONITOR hm, HDC, LPRECT r, LPARAM lp) {
    auto* v = (std::vector<MonInfo>*)lp;
    MONITORINFOEXA mi{};
    mi.cbSize = sizeof(mi);
    MonInfo m;
    m.rc = *r;
    m.name = "monitor-" + std::to_string(v->size());
    if (GetMonitorInfoA(hm, (LPMONITORINFO)&mi) && mi.szDevice[0]) m.name = mi.szDevice;
    v->push_back(m);
    return TRUE;
}

static int GetEncoderClsid(const WCHAR* mime, CLSID* c) {
    UINT n = 0, s = 0;
    Gdiplus::GetImageEncodersSize(&n, &s);
    if (!n) return -1;
    std::vector<uint8_t> buf(s);
    Gdiplus::GetImageEncoders(n, s, (Gdiplus::ImageCodecInfo*)buf.data());
    for (UINT i = 0; i < n; i++) {
        auto* info = (Gdiplus::ImageCodecInfo*)buf.data() + i;
        if (wcscmp(info->MimeType, mime) == 0) { *c = info->Clsid; return (int)i; }
    }
    return -1;
}

std::vector<Shot> CaptureScreens() {
    std::vector<Shot> out;
    std::vector<MonInfo> mons;
    EnumDisplayMonitors(nullptr, nullptr, MonEnum, (LPARAM)&mons);

    HDC hs = GetDC(nullptr);
    if (!hs) return out;

    int idx = 0;
    for (auto& m : mons) {
        int w = m.rc.right - m.rc.left, h = m.rc.bottom - m.rc.top;
        if (w <= 0 || h <= 0) { idx++; continue; }
        HDC hm = CreateCompatibleDC(hs);
        HBITMAP hb = CreateCompatibleBitmap(hs, w, h);
        std::vector<uint8_t> png;
        if (hm && hb) {
            HGDIOBJ old = SelectObject(hm, hb);
            BitBlt(hm, 0, 0, w, h, hs, m.rc.left, m.rc.top, SRCCOPY | CAPTUREBLT);
            SelectObject(hm, old);
            Gdiplus::Bitmap bmp(hb, nullptr);
            IStream* st = nullptr;
            if (CreateStreamOnHGlobal(nullptr, TRUE, &st) == S_OK) {
                CLSID cl;
                if (GetEncoderClsid(L"image/png", &cl) >= 0
                    && bmp.Save(st, &cl, nullptr) == Gdiplus::Ok) {
                    HGLOBAL hg = nullptr;
                    if (GetHGlobalFromStream(st, &hg) == S_OK) {
                        SIZE_T sz = GlobalSize(hg);
                        void* p = GlobalLock(hg);
                        if (p && sz) {
                            uint8_t* q = (uint8_t*)p;
                            png.assign(q, q + sz);
                        }
                        if (p) GlobalUnlock(hg);
                    }
                }
                st->Release();
            }
        }
        if (hb) DeleteObject(hb);
        if (hm) DeleteDC(hm);
        if (!png.empty()) out.push_back({idx, m.name, w, h, std::move(png)});
        idx++;
    }
    ReleaseDC(nullptr, hs);
    return out;
}
