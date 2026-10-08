#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct Cell {
    int k = 0;
    long long i = 0;
    double f = 0;
    std::string t;
    std::vector<uint8_t> b;
};

class MiniDb {
    std::vector<uint8_t> img;
    uint32_t ps = 0;
    uint8_t rv = 0;
    int enc = 1;

    static uint16_t U16(const uint8_t* p);
    static uint32_t U32(const uint8_t* p);
    static uint64_t Var(const uint8_t* p, size_t n, int& len);
    static long long BeI(const uint8_t* p, int z);
    static std::string ToUtf8(const uint8_t* p, size_t n, int enc);
    bool cellPayload(uint32_t pgno, size_t coff, std::vector<uint8_t>& full);
    bool decodeRec(const uint8_t* p, size_t n, std::vector<Cell>& row);
    bool walk(uint32_t pgno, std::vector<std::vector<uint8_t>>& payloads);

public:
    bool open(const std::string& path);
    bool openMem(const std::vector<uint8_t>& data);
    bool tableRoot(const std::string& name, uint32_t& root);
    bool columns(const std::string& table, std::vector<std::string>& out);
    bool select(const std::string& table, const std::vector<std::string>& cols,
                std::vector<std::vector<Cell>>& rows);
};
