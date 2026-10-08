#pragma once
#include <string>
#include <vector>
#include <cstdint>

std::vector<uint8_t> StealAppBoundKey(const std::string& appDir, const std::string& browserName);
