/* What the package's C files share: a Goose slice, as an extern fn gets it. */
#ifndef GOOSE_ACME_H
#define GOOSE_ACME_H
#include <stdbool.h>
#include <stdint.h>

#pragma pack(push, 1)
typedef struct { const uint8_t *data; int64_t len; } ga_bytes;
typedef struct { uint8_t *data; int64_t len; } ga_buffer;
#pragma pack(pop)
_Static_assert(sizeof(ga_bytes) == sizeof(void *) + 8, "a Goose slice is { data, len }, packed");

#endif
