#include "minidb.h"
#include "../utils/str.h"
#include <windows.h>
#include <fstream>
#include <algorithm>
#include <cstring>
#include <cstdio>

#ifdef MINIDB_DEBUG
#define DLOG(...) fprintf(stderr, __VA_ARGS__)
#else
#define DLOG(...) (void)0
#endif

uint16_t MiniDb::U16(const uint8_t* p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}

uint32_t MiniDb::U32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

uint64_t MiniDb::Var(const uint8_t* p, size_t n, int& len) {
    uint64_t v = 0;
    len = 0;
    for (int i = 0; i < 8 && (size_t)i < n; i++) {
        v = (v << 7) | (p[i] & 0x7F);
        len++;
        if (!(p[i] & 0x80)) return v;
    }
    if ((size_t)len < n) {
        v = (v << 8) | p[len];
        len++;
    }
    return v;
}

long long MiniDb::BeI(const uint8_t* p, int z) {
    long long v = 0;
    if (z > 0 && (p[0] & 0x80)) v = -1;
    for (int i = 0; i < z; i++) v = (v << 8) | p[i];
    return v;
}

std::string MiniDb::ToUtf8(const uint8_t* p, size_t n, int e) {
    if (e == 1) return std::string((const char*)p, n);
    std::string o;
    for (size_t i = 0; i + 1 < n; i += 2) {
        unsigned ch = (e == 2) ? (p[i] | ((unsigned)p[i + 1] << 8))
                               : (((unsigned)p[i] << 8) | p[i + 1]);
        if (ch < 0x80) o += (char)ch;
        else if (ch < 0x800) {
            o += (char)(0xC0 | (ch >> 6));
            o += (char)(0x80 | (ch & 0x3F));
        } else {
            o += (char)(0xE0 | (ch >> 12));
            o += (char)(0x80 | ((ch >> 6) & 0x3F));
            o += (char)(0x80 | (ch & 0x3F));
        }
    }
    return o;
}

bool MiniDb::open(const std::string& path) {
    img.clear();
    wchar_t tp[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tp)) return false;
    std::wstring dst = std::wstring(tp) + L"sdb" + std::to_wstring(GetTickCount64())
                     + std::to_wstring((unsigned)rand()) + L".tmp";
    std::wstring wsrc = Utf8ToWide(path);
    if (!CopyFileW(wsrc.c_str(), dst.c_str(), FALSE)) return false;
    std::ifstream f(dst.c_str(), std::ios::binary);
    if (!f) {
        DeleteFileW(dst.c_str());
        return false;
    }
    img.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    f.close();
    DeleteFileW(dst.c_str());
    return openMem(img);
}

bool MiniDb::openMem(const std::vector<uint8_t>& data) {
    img = data;
    if (img.size() < 100) return false;
    if (memcmp(img.data(), "SQLite format 3", 15) != 0) return false;
    ps = U16(img.data() + 16);
    if (ps == 1) ps = 65536;
    if (ps < 512) return false;
    rv = img[20];
    enc = (int)U32(img.data() + 56);
    if (enc < 1 || enc > 3) enc = 1;
    DLOG("open: size=%zu ps=%u rv=%u enc=%d\n", img.size(), ps, rv, enc);
    return true;
}

bool MiniDb::cellPayload(uint32_t pgno, size_t coff, std::vector<uint8_t>& full) {
    full.clear();
    size_t base = (size_t)(pgno - 1) * ps;
    if (base + ps > img.size() || coff < base || coff + 2 > base + ps) {
        DLOG("cell pg=%u oob coff=%zu\n", pgno, coff);
        return false;
    }
    const uint8_t* pg = img.data() + base;
    size_t pos = coff - base;
    size_t prem = ps - pos;
    int l1 = 0, l2 = 0;
    uint64_t P = Var(pg + pos, prem, l1);
    if (!l1) {
        DLOG("cell pg=%u varint1\n", pgno);
        return false;
    }
    pos += l1;
    prem = ps - pos;
    Var(pg + pos, prem, l2);
    if (!l2) {
        DLOG("cell pg=%u varint2\n", pgno);
        return false;
    }
    pos += l2;
    uint32_t U = (uint32_t)ps - rv;
    size_t local = 0;
    uint32_t ovfl = 0;
    if (P <= (uint64_t)(U - 35)) {
        local = (size_t)P;
    } else {
        uint32_t M = ((U - 12) * 32 / 255) - 23;
        uint32_t X = U - 35;
        uint64_t K = M + ((P - M) % (U - 4));
        local = (K <= X) ? (size_t)K : M;
        if (pos + local + 4 > ps) {
            DLOG("cell pg=%u ovptr P=%llu local=%zu\n", pgno, (unsigned long long)P, local);
            return false;
        }
        ovfl = U32(pg + pos + local);
    }
    if (pos + local > ps) {
        DLOG("cell pg=%u local P=%llu local=%zu\n", pgno, (unsigned long long)P, local);
        return false;
    }
    full.insert(full.end(), pg + pos, pg + pos + local);
    int guard = 0;
    while (ovfl) {
        if (++guard > 100000) {
            DLOG("cell pg=%u guard\n", pgno);
            return false;
        }
        if (ovfl < 2) {
            DLOG("cell pg=%u badovfl=%u\n", pgno, ovfl);
            return false;
        }
        size_t ob = (size_t)(ovfl - 1) * ps;
        if (ob + ps > img.size()) {
            DLOG("cell pg=%u ovfloob=%u P=%llu local=%zu pos=%zu\n", pgno, ovfl,
                 (unsigned long long)P, local, pos);
            return false;
        }
        const uint8_t* op = img.data() + ob;
        full.insert(full.end(), op, op + (U - 4));
        ovfl = U32(op + (U - 4));
    }
    if (full.size() < (size_t)P) return false;
    full.resize((size_t)P);
    return true;
}

bool MiniDb::decodeRec(const uint8_t* p, size_t n, std::vector<Cell>& row) {
    row.clear();
    int l = 0;
    uint64_t H = Var(p, n, l);
    if (!l || H > n || H < (uint64_t)l) return false;
    std::vector<uint64_t> serials;
    size_t hp = l;
    while (hp < H) {
        uint64_t s = Var(p + hp, n - hp, l);
        if (!l) return false;
        hp += l;
        serials.push_back(s);
    }
    size_t bp = (size_t)H;
    for (uint64_t s : serials) {
        Cell c;
        if (s == 0) {
            c.k = 0;
        } else if (s >= 1 && s <= 6) {
            static const int sz[] = {0, 1, 2, 3, 4, 6, 8};
            int z = sz[s];
            if (bp + z > n) return false;
            c.k = 1;
            c.i = BeI(p + bp, z);
            bp += z;
        } else if (s == 7) {
            if (bp + 8 > n) return false;
            uint64_t u = 0;
            for (int i = 0; i < 8; i++) u = (u << 8) | p[bp + i];
            c.k = 2;
            memcpy(&c.f, &u, 8);
            bp += 8;
        } else if (s == 8) {
            c.k = 1;
            c.i = 0;
        } else if (s == 9) {
            c.k = 1;
            c.i = 1;
        } else if (s >= 12 && (s % 2 == 0)) {
            size_t z = (size_t)((s - 12) / 2);
            if (bp + z > n) return false;
            c.k = 4;
            c.b.assign(p + bp, p + bp + z);
            bp += z;
        } else {
            size_t z = (size_t)((s - 13) / 2);
            if (bp + z > n) return false;
            c.k = 3;
            c.t = ToUtf8(p + bp, z, enc);
            bp += z;
        }
        row.push_back(std::move(c));
    }
    return true;
}

bool MiniDb::walk(uint32_t pgno, std::vector<std::vector<uint8_t>>& payloads) {
    size_t base = (size_t)(pgno - 1) * ps;
    if (base + 12 > img.size()) return false;
    const uint8_t* pg = img.data() + base + (pgno == 1 ? 100 : 0);
    uint8_t type = pg[0];
    uint16_t ncell = U16(pg + 3);
    DLOG("walk pg=%u type=%02x ncell=%u\n", pgno, type, ncell);
    if (type != 0x0D && type != 0x05) {
        DLOG("walk pg=%u BADTYPE\n", pgno);
        return false;
    }
    if (type == 0x0D) {
        for (uint16_t i = 0; i < ncell; i++) {
            size_t coff = base + U16(pg + 8 + 2 * i);
            std::vector<uint8_t> full;
            if (!cellPayload(pgno, coff, full)) {
                DLOG("walk pg=%u skip cell %u\n", pgno, i);
                continue;
            }
            payloads.push_back(std::move(full));
        }
        return true;
    }
    if (type == 0x05) {
        for (uint16_t i = 0; i < ncell; i++) {
            size_t coff = base + U16(pg + 12 + 2 * i);
            if (coff + 4 > base + ps) {
                DLOG("walk pg=%u skip child %u\n", pgno, i);
                continue;
            }
            std::vector<std::vector<uint8_t>> sub;
            if (!walk(U32(img.data() + coff), sub)) {
                DLOG("walk pg=%u skip subtree %u\n", pgno, i);
                continue;
            }
            for (auto& pl : sub) payloads.push_back(std::move(pl));
        }
        return walk(U32(pg + 8), payloads);
    }
    return false;
}

bool MiniDb::tableRoot(const std::string& name, uint32_t& root) {
    std::vector<std::vector<uint8_t>> payloads;
    if (!walk(1, payloads)) return false;
    for (auto& pl : payloads) {
        std::vector<Cell> row;
        if (!decodeRec(pl.data(), pl.size(), row) || row.size() < 5) continue;
        if (row[0].k == 3 && row[0].t == "table" && row[1].k == 3 && row[1].t == name
            && row[3].k == 1) {
            root = (uint32_t)row[3].i;
            return root >= 2;
        }
    }
    return false;
}

bool MiniDb::columns(const std::string& table, std::vector<std::string>& out) {
    out.clear();
    std::vector<std::vector<uint8_t>> payloads;
    if (!walk(1, payloads)) return false;
    std::string sql;
    for (auto& pl : payloads) {
        std::vector<Cell> row;
        if (!decodeRec(pl.data(), pl.size(), row) || row.size() < 5) continue;
        if (row[0].k == 3 && row[0].t == "table" && row[1].k == 3 && row[1].t == table
            && row[4].k == 3) {
            sql = row[4].t;
            break;
        }
    }
    if (sql.empty()) return false;
    size_t a = sql.find('(');
    size_t b = sql.rfind(')');
    if (a == std::string::npos || b == std::string::npos || b <= a) return false;
    std::string inner = sql.substr(a + 1, b - a - 1);
    size_t i = 0;
    int depth = 0;
    size_t s = 0;
    auto flush = [&](size_t e) {
        std::string part = inner.substr(s, e - s);
        size_t f = part.find_first_not_of(" \t\r\n");
        if (f == std::string::npos) return;
        size_t g = part.find_first_of(" \t\r\n(", f);
        std::string word = part.substr(f, g == std::string::npos ? g : g - f);
        std::string up = word;
        for (auto& ch : up) ch = (char)toupper((unsigned char)ch);
        if (up == "CONSTRAINT" || up == "PRIMARY" || up == "FOREIGN" || up == "UNIQUE"
            || up == "CHECK" || up.empty())
            return;
        if ((word.front() == '"' && word.back() == '"') || (word.front() == '[' && word.back() == ']')
            || (word.front() == '`' && word.back() == '`'))
            word = word.substr(1, word.size() - 2);
        out.push_back(word);
    };
    while (i < inner.size()) {
        char c = inner[i];
        if (c == '\'') {
            i++;
            while (i < inner.size()) {
                if (inner[i] == '\'' && i + 1 < inner.size() && inner[i + 1] == '\'') i += 2;
                else if (inner[i] == '\'') {
                    i++;
                    break;
                } else i++;
            }
            continue;
        }
        if (c == '"') {
            i++;
            while (i < inner.size() && inner[i] != '"') {
                if (inner[i] == '\\') i++;
                i++;
            }
            i++;
            continue;
        }
        if (c == '(') depth++;
        else if (c == ')') depth--;
        else if (c == ',' && depth == 0) {
            flush(i);
            s = i + 1;
        }
        i++;
    }
    flush(inner.size());
    return !out.empty();
}

bool MiniDb::select(const std::string& table, const std::vector<std::string>& cols,
                    std::vector<std::vector<Cell>>& rows) {
    rows.clear();
    uint32_t root = 0;
    if (!tableRoot(table, root)) return false;
    std::vector<std::string> all;
    if (!columns(table, all)) return false;
    std::vector<int> idx;
    for (auto& c : cols) {
        int f = -1;
        for (size_t i = 0; i < all.size(); i++) {
            if (all[i].size() == c.size()
                && std::equal(all[i].begin(), all[i].end(), c.begin(),
                              [](char x, char y) {
                                  return tolower((unsigned char)x) == tolower((unsigned char)y);
                              })) {
                f = (int)i;
                break;
            }
        }
        idx.push_back(f);
    }
    std::vector<std::vector<uint8_t>> payloads;
    if (!walk(root, payloads)) return false;
    for (auto& pl : payloads) {
        std::vector<Cell> row;
        if (!decodeRec(pl.data(), pl.size(), row)) continue;
        std::vector<Cell> o;
        for (int f : idx) {
            if (f >= 0 && (size_t)f < row.size()) o.push_back(row[f]);
            else o.push_back(Cell());
        }
        rows.push_back(std::move(o));
    }
    return true;
}
