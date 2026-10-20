#include "../src/modules/minidb.h"
#include <windows.h>
#include <cstdio>

int main(int argc, char** argv) {
    if (argc < 2) { printf("uso: dbcheck <file> <table>\n"); return 1; }
    MiniDb d;
    if (!d.open(argv[1])) { printf("open FAIL\n"); return 1; }
    std::vector<std::string> cols;
    if (!d.columns(argv[2], cols)) { printf("columns FAIL\n"); return 1; }
    std::vector<std::vector<Cell>> rows;
    if (!d.select(argv[2], {"username_value", "password_value"}, rows)
        && !d.select(argv[2], cols, rows)) {
        printf("select FAIL\n");
        return 1;
    }
    printf("rows=%zu cols=%zu\n", rows.size(), cols.size());
    int nonzero = 0;
    for (auto& r : rows) {
        if (!r.empty() && (r.back().k == 4 ? !r.back().b.empty() : !r.back().t.empty()))
            nonzero++;
    }
    printf("encrypted_password_blobs_no_vacios=%d\n", nonzero);
    for (size_t i = 0; i < rows.size() && i < 5; i++) {
        for (size_t j = 0; j < rows[i].size() && j < 2; j++) {
            const Cell& c = rows[i][j];
            printf("  r%zu c%zu k=%d ", i, j, c.k);
            if (c.k == 4) printf("b=%zu pref='%c%c%c'\n", c.b.size(),
                                c.b.size() > 2 ? c.b[0] : 0,
                                c.b.size() > 2 ? c.b[1] : 0,
                                c.b.size() > 2 ? c.b[2] : 0);
            else printf("t=%s\n", c.t.substr(0, 40).c_str());
        }
    }
    return 0;
}
