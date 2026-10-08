#pragma once
#include <string>
#include <vector>
#include <utility>

struct J {
    int t = 0;
    bool b = false;
    double n = 0;
    std::string s;
    std::vector<J> a;
    std::vector<std::pair<std::string, J>> o;
};

bool JParse(const std::string& s, J& out);
const J* JGet(const J& o, const std::string& key);
