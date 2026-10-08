#pragma once
#include <string>
#include <vector>
#include <cstdint>


struct Shot {
    int idx = 0;
    std::string name;
    int w = 0;
    int h = 0;
    std::vector<uint8_t> png;
};

std::vector<Shot> CaptureScreens();
