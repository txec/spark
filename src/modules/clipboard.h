#pragma once
#include <string>


std::string GetClipboard();
bool IsEmptyClip(const std::string& s);
int ClipItems(const std::string& s);
