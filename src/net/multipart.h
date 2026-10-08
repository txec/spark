#pragma once
#include <string>
#include <vector>
#include <cstdint>


void MpAddText(std::vector<uint8_t>& b, const std::string& boundary,
               const std::string& name, const std::string& value);
void MpAddJson(std::vector<uint8_t>& b, const std::string& boundary, const std::string& json);
void MpAddFile(std::vector<uint8_t>& b, const std::string& boundary,
               const std::string& field, const std::string& filename, const std::string& ctype,
               const uint8_t* data, size_t len);
void MpEnd(std::vector<uint8_t>& b, const std::string& boundary);
