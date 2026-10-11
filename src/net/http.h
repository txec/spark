#pragma once
#include <string>
#include <vector>
#include <cstdint>


bool HttpGet(const std::wstring& url, std::string& out);
bool HttpGetAuth(const std::wstring& url, const std::string& token, std::string& out);
bool HttpPostJsonAuth(const std::wstring& url, const std::string& token,
                     const std::string& json, std::string& out);
bool HttpPostJson(const std::wstring& url, const std::string& json, std::string& out);
bool HttpPostMultipart(const std::wstring& url, const std::vector<uint8_t>& body,
                       const std::string& boundary, std::string& out);
// Variante con codigo HTTP y timeout de envio configurables (para ZIPs grandes)
bool HttpPostMultipartEx(const std::wstring& url, const std::vector<uint8_t>& body,
                         const std::string& boundary, std::string& out,
                         int* statusOut, uint32_t sendMs);
