// THROWAWAY SPIKE - checks that memory is readable before the spike touches it, so a bad pointer
// produces a log line instead of crashing the game.
#pragma once

#include <stdint.h>
#include <stddef.h>

namespace safemem {

// Android arm64 puts a tag in the top byte of heap pointers (0xb4). The hardware ignores it, but we
// strip it before comparing addresses with /proc/self/maps.
uintptr_t StripTag(uintptr_t p);

// How many bytes starting at addr (up to `want`) lie inside ONE readable mapping listed in /proc/self/maps.
// Returns 0 when the address is null, unmapped or not readable.
size_t ReadableBytes(uintptr_t addr, size_t want);

} // namespace safemem
