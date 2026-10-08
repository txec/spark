#include "geo.h"
#include "../net/http.h"

static std::string JVal(const std::string& body, const std::string& key) {
    std::string k = "\"" + key + "\"";
    size_t p = body.find(k);
    if (p == std::string::npos) return {};
    p = body.find(':', p + k.size());
    if (p == std::string::npos) return {};
    p++;
    while (p < body.size() && (body[p] == ' ' || body[p] == '\t')) p++;
    if (p < body.size() && body[p] == '"') {
        p++;
        std::string o;
        while (p < body.size() && body[p] != '"') {
            if (body[p] == '\\' && p + 1 < body.size()) { o += body[p + 1]; p += 2; }
            else o += body[p++];
        }
        return o;
    }
    size_t e = p;
    while (e < body.size() && body[e] != ',' && body[e] != '}') e++;
    return body.substr(p, e - p);
}

Geo FetchGeo() {
    Geo g;
    std::string body;
    if (HttpGet(L"http://ip-api.com/json/?fields=status,country,regionName,city,zip,timezone,query", body)) {
        g.query = JVal(body, "query");
        g.country = JVal(body, "country");
        g.region = JVal(body, "regionName");
        g.city = JVal(body, "city");
        g.zip = JVal(body, "zip");
        g.tz = JVal(body, "timezone");
    }
    return g;
}
