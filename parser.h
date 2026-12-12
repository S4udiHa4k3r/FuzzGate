#pragma once
#include <cstddef>
#include <cstdint>

// Tiny "FGF1" container:
//   magic "FGF1" | u16 length | payload[length]
// returns 0 on success, negative on reject.
int fg_parse(const uint8_t *data, size_t size);
