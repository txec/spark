#pragma once
#include <string>
#include <vector>


std::string WideToUtf8(const std::wstring& w);
std::wstring Utf8ToWide(const std::string& s);
std::string JsonEscape(const std::string& s);
std::string TruncUtf8(const std::string& s, size_t maxBytes, const char* suffix = "\n...[truncated]");
std::vector<std::string> Chunk(const std::string& s, size_t mx = 4000);
