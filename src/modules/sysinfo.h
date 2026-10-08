#pragma once
#include <string>


struct SysData {
    std::string user;
    std::string host;
    std::string os;
    std::string cpu;
    std::string ram;
    std::string uptime;
    std::string lip;
};

SysData CollectSysData();
