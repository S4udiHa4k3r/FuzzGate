// language: C++, file: fuzz_parser.cpp
// libFuzzer entry point.
#include <cstddef>
#include <cstdint>
#include "parser.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    fg_parse(data, size);
    return 0;
}
