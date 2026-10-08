#pragma once
#include <string>
#include <vector>
#include <cstdint>

bool HasAppBoundKey(const std::string& appDir);
std::vector<uint8_t> TryAppBoundKey(const std::string& appDir, bool braveFirst);
