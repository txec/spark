#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct MailFile {
    std::string rel;
    std::vector<uint8_t> data;
};

struct MailOut {
    bool found = false;
    long nfiles = 0;
    long naccounts = 0;
    std::vector<std::string> accounts;
    std::vector<MailFile> files;
    std::string summary;
};

MailOut StealMail();
std::string BuildMailMsg(const MailOut& m);
