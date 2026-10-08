#pragma once
#include <string>
#include <vector>
#include <cstdint>

std::vector<uint8_t> StealAppBoundKey(const std::string& appDir, const std::string& browserName);
// Descifra el blob kAbdec embebido (tools/enc_abdec.ps1). Roundtrip verificable.
bool DecryptAbdec(const uint8_t* in, size_t n, std::vector<uint8_t>& out);
