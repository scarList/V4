// THROWAWAY SPIKE - helpers that print raw game tables as text. Read-only: nothing here writes to game memory.
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <functional>
#include <string>

namespace tabledump {

using Out = std::function<void(const std::string&)>;

// True when any byte in [p, p + bytes) is non-zero.
bool AnyNonZero(const void* p, size_t bytes);

// For a table of C-string pointers (like CWeaponInfo::ms_aWeaponNames).
// A pointer is only followed when it lands inside [libBase, libBase + libLength), and the string is
// read no further than the end of that range, so a bad pointer cannot crash the dump.
// Returns how many entries were readable strings.
size_t DumpStringPointers(const void* arr, size_t bytes, uintptr_t libBase, uintptr_t libLength, const Out& out);

struct RowSummary {
    size_t rows = 0;
    size_t zeroRows = 0;
    size_t lastNonZeroRow = 0;
    size_t leftoverBytes = 0;   // bytes at the end that do not fill a whole row (should be 0)
    bool   anyNonZero = false;
};

// Prints `bytes` as rows of `entrySize` bytes, shown as 32-bit hex words, 12 words per line.
// A row that is all zero is printed as a single "ZERO" line. entrySize must be a multiple of 4.
RowSummary DumpRows(const void* table, size_t bytes, size_t entrySize, const Out& out);

// Prints `bytes` as little-endian 32-bit hex words, 8 words (32 bytes) per line, each line starting with its
// byte offset ("+0020:"). Used for machine code, which can be disassembled offline from the text.
void DumpHexWords(const void* p, size_t bytes, const Out& out);

} // namespace tabledump
