#include "multipart.h"

void MpAddText(std::vector<uint8_t>& b, const std::string& boundary,
               const std::string& name, const std::string& value) {
    std::string h = "--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + name
                  + "\"\r\n\r\n" + value + "\r\n";
    b.insert(b.end(), h.begin(), h.end());
}

void MpAddJson(std::vector<uint8_t>& b, const std::string& boundary, const std::string& json) {
    std::string h = "--" + boundary + "\r\nContent-Disposition: form-data; name=\"payload_json\""
                      "\r\nContent-Type: application/json\r\n\r\n" + json + "\r\n";
    b.insert(b.end(), h.begin(), h.end());
}

void MpAddFile(std::vector<uint8_t>& b, const std::string& boundary,
               const std::string& field, const std::string& filename, const std::string& ctype,
               const uint8_t* data, size_t len) {
    std::string h = "--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + field
                  + "\"; filename=\"" + filename + "\"\r\nContent-Type: " + ctype + "\r\n\r\n";
    b.insert(b.end(), h.begin(), h.end());
    if (data && len) b.insert(b.end(), data, data + len);
    b.push_back('\r');
    b.push_back('\n');
}

void MpEnd(std::vector<uint8_t>& b, const std::string& boundary) {
    std::string e = "--" + boundary + "--\r\n";
    b.insert(b.end(), e.begin(), e.end());
}
