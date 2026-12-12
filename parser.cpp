// language: C++, file: parser.cpp, target: any x64 (MSVC / clang / g++)
// Deliberately vulnerable parser used as the FuzzGate demo target.
#include "parser.h"
#include <cstring>

int fg_parse(const uint8_t *data, size_t size) {
    if (size < 6) return -1;
    if (std::memcmp(data, "FGF1", 4) != 0) return -1;

    uint16_t len = (uint16_t)(data[4] | (data[5] << 8));
    if (size < 6 + (size_t)len) return -1;

    char buf[64];
    std::memcpy(buf, data + 6, len);   // BUG: len is unbounded relative to buf
    volatile char sink = buf[0];
    (void)sink;
    return 0;
}
