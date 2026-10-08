#pragma once
#include <string>
#include <vector>
#include "screenshot.h"
#include "dtoken.h"
#include "browser.h"
#include "package.h"


void ExfilDC(const std::string& spark, const std::string& clip,
             const std::vector<Shot>& shots, const std::string& host,
             const std::vector<DiscordHit>& hits, const std::string& pip,
             const std::string& foot, const BrowserOut& brow, const Package& pkg);
