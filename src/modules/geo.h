#pragma once
#include <string>


struct Geo {
    std::string query;
    std::string country;
    std::string region;
    std::string city;
    std::string zip;
    std::string tz;
};

Geo FetchGeo();
