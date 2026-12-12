// language: C++, file: afl_harness.cpp
// AFL++ / honggfuzz style harness (reads one file per run).
#include <cstdint>
#include <cstdio>
#include <vector>
#include "parser.h"

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    FILE *f = std::fopen(argv[1], "rb");
    if (!f) return 1;
    std::fseek(f, 0, SEEK_END);
    long n = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    if (n < 0) { std::fclose(f); return 1; }
    std::vector<uint8_t> buf((size_t)n);
    if (n > 0 && std::fread(buf.data(), 1, (size_t)n, f) != (size_t)n) {
        std::fclose(f);
        return 1;
    }
    std::fclose(f);
    fg_parse(buf.data(), buf.size());
    return 0;
}
