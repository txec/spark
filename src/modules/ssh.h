#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct SshFile {
    std::string rel;
    std::vector<uint8_t> data;
};

struct SshOut {
    bool found = false;
    int nfiles = 0;
    int nkeys = 0;
    int nhosts = 0;
    std::vector<std::string> hosts;
    std::vector<SshFile> files;
    std::string summary;
};

SshOut StealSSH();
