#pragma once
#include <string>
#include <vector>
#include <cstdint>

std::vector<uint8_t> B64Decode(const std::string& s);
bool AesGcmDecrypt(const std::vector<uint8_t>& key, const std::vector<uint8_t>& blob,
                   std::string& out);
bool DpapiDecryptBlob(const uint8_t* d, size_t n, std::string& out);
bool DpapiDecryptBlob(const std::vector<uint8_t>& b, std::string& out);
bool DpapiMasterKey(const std::string& appDir, std::vector<uint8_t>& key);
