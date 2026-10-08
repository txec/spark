#pragma once
#include <string>
#include "dtoken.h"
#include "browser.h"


struct SysData;
struct Geo;

std::string BuildSpark(const SysData& s, const Geo& g);
std::string BuildClip(const std::string& cb);
std::string BuildTokenMsg(const std::vector<DiscordHit>& hits);
std::string BuildBrowserMsg(const BrowserOut& b);
