#include "minijson.h"
#include <cstdlib>

struct P {
    const char* s;
    size_t n;
    size_t i;
    bool ws() {
        while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
        return i < n;
    }
};

static bool JStr(P& p, std::string& o) {
    o.clear();
    if (!p.ws() || p.s[p.i] != '"') return false;
    p.i++;
    while (p.i < p.n) {
        char c = p.s[p.i++];
        if (c == '"') return true;
        if (c != '\\') {
            o += c;
            continue;
        }
        if (p.i >= p.n) return false;
        char e = p.s[p.i++];
        if (e == 'u') {
            if (p.i + 4 > p.n) return false;
            char tmp[5];
            for (int k = 0; k < 4; k++) tmp[k] = p.s[p.i + k];
            tmp[4] = 0;
            unsigned cp = (unsigned)strtoul(tmp, nullptr, 16);
            p.i += 4;
            if (cp >= 0xD800 && cp <= 0xDBFF && p.i + 6 <= p.n && p.s[p.i] == '\\'
                && p.s[p.i + 1] == 'u') {
                for (int k = 0; k < 4; k++) tmp[k] = p.s[p.i + 2 + k];
                unsigned lo = (unsigned)strtoul(tmp, nullptr, 16);
                if (lo >= 0xDC00 && lo <= 0xDFFF) {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    p.i += 6;
                }
            }
            if (cp < 0x80) o += (char)cp;
            else if (cp < 0x800) {
                o += (char)(0xC0 | (cp >> 6));
                o += (char)(0x80 | (cp & 0x3F));
            } else if (cp < 0x10000) {
                o += (char)(0xE0 | (cp >> 12));
                o += (char)(0x80 | ((cp >> 6) & 0x3F));
                o += (char)(0x80 | (cp & 0x3F));
            } else {
                o += (char)(0xF0 | (cp >> 18));
                o += (char)(0x80 | ((cp >> 12) & 0x3F));
                o += (char)(0x80 | ((cp >> 6) & 0x3F));
                o += (char)(0x80 | (cp & 0x3F));
            }
        } else if (e == '"') o += '"';
        else if (e == '\\') o += '\\';
        else if (e == '/') o += '/';
        else if (e == 'b') o += '\b';
        else if (e == 'f') o += '\f';
        else if (e == 'n') o += '\n';
        else if (e == 'r') o += '\r';
        else if (e == 't') o += '\t';
        else return false;
    }
    return false;
}

static bool JVal(P& p, J& o);

static bool JArr(P& p, J& o) {
    o.t = 5;
    p.i++;
    if (!p.ws()) return false;
    if (p.s[p.i] == ']') {
        p.i++;
        return true;
    }
    while (true) {
        J v;
        if (!JVal(p, v)) return false;
        o.a.push_back(std::move(v));
        if (!p.ws()) return false;
        if (p.s[p.i] == ',') {
            p.i++;
            continue;
        }
        if (p.s[p.i] == ']') {
            p.i++;
            return true;
        }
        return false;
    }
}

static bool JObj(P& p, J& o) {
    o.t = 6;
    p.i++;
    if (!p.ws()) return false;
    if (p.s[p.i] == '}') {
        p.i++;
        return true;
    }
    while (true) {
        std::string k;
        if (!JStr(p, k)) return false;
        if (!p.ws() || p.s[p.i] != ':') return false;
        p.i++;
        J v;
        if (!JVal(p, v)) return false;
        o.o.emplace_back(std::move(k), std::move(v));
        if (!p.ws()) return false;
        if (p.s[p.i] == ',') {
            p.i++;
            continue;
        }
        if (p.s[p.i] == '}') {
            p.i++;
            return true;
        }
        return false;
    }
}

static bool JVal(P& p, J& o) {
    if (!p.ws()) return false;
    char c = p.s[p.i];
    if (c == '{') return JObj(p, o);
    if (c == '[') return JArr(p, o);
    if (c == '"') {
        o.t = 4;
        return JStr(p, o.s);
    }
    if (c == 't' && p.i + 4 <= p.n && p.s[p.i + 1] == 'r' && p.s[p.i + 2] == 'u'
        && p.s[p.i + 3] == 'e') {
        o.t = 2;
        o.b = true;
        p.i += 4;
        return true;
    }
    if (c == 'f' && p.i + 5 <= p.n && p.s[p.i + 1] == 'a' && p.s[p.i + 2] == 'l'
        && p.s[p.i + 3] == 's' && p.s[p.i + 4] == 'e') {
        o.t = 2;
        o.b = false;
        p.i += 5;
        return true;
    }
    if (c == 'n' && p.i + 4 <= p.n && p.s[p.i + 1] == 'u' && p.s[p.i + 2] == 'l'
        && p.s[p.i + 3] == 'l') {
        o.t = 1;
        p.i += 4;
        return true;
    }
    const char* st = p.s + p.i;
    char* en = nullptr;
    double v = strtod(st, &en);
    if (en == st) return false;
    o.t = 3;
    o.n = v;
    p.i += (en - st);
    return true;
}

bool JParse(const std::string& s, J& out) {
    P p{s.c_str(), s.size(), 0};
    if (!JVal(p, out)) return false;
    p.ws();
    return p.i == p.n;
}

const J* JGet(const J& o, const std::string& key) {
    if (o.t != 6) return nullptr;
    for (auto& kv : o.o) {
        if (kv.first == key) return &kv.second;
    }
    return nullptr;
}
