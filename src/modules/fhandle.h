#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <windows.h>

std::string DirToken(const std::string& dir);
void TokenPids(const std::string& token, std::vector<DWORD>& out);
bool ReadLockedFile(const std::vector<DWORD>& pids, const std::string& dosPath,
                    std::vector<uint8_t>& out);
