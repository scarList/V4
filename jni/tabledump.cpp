// THROWAWAY SPIKE - see tabledump.h
#include "tabledump.h"

#include <stdio.h>
#include <string.h>

namespace tabledump {

bool AnyNonZero(const void* p, size_t bytes)
{
    const uint8_t* b = (const uint8_t*)p;
    for (size_t i = 0; i < bytes; ++i)
        if (b[i]) return true;
    return false;
}

size_t DumpStringPointers(const void* arr, size_t bytes, uintptr_t libBase, uintptr_t libLength, const Out& out)
{
    const size_t kMaxChars = 48;
    const size_t count = bytes / sizeof(uintptr_t);
    const uintptr_t libEnd = libBase + libLength;
    size_t readable = 0;

    for (size_t i = 0; i < count; ++i)
    {
        uintptr_t p;
        memcpy(&p, (const uint8_t*)arr + i * sizeof(uintptr_t), sizeof(p));

        char line[192];
        if (p == 0)
        {
            snprintf(line, sizeof(line), "[%zu] (null)", i);
        }
        else if (p >= libBase && p < libEnd)
        {
            std::string s;
            bool terminated = false;
            for (size_t j = 0; j < kMaxChars && p + j < libEnd; ++j)
            {
                char c = *(const char*)(p + j);
                if (c == 0) { terminated = true; break; }
                s.push_back((c >= 0x20 && c < 0x7f) ? c : '?');
            }
            snprintf(line, sizeof(line), "[%zu] \"%s\"%s", i, s.c_str(), terminated ? "" : " (cut off)");
            ++readable;
        }
        else
        {
            snprintf(line, sizeof(line), "[%zu] pointer 0x%llx is outside the library, not followed", i, (unsigned long long)p);
        }
        out(line);
    }
    return readable;
}

RowSummary DumpRows(const void* table, size_t bytes, size_t entrySize, const Out& out)
{
    RowSummary r;
    if (entrySize == 0 || entrySize % 4 != 0) return r;

    r.rows = bytes / entrySize;
    r.leftoverBytes = bytes % entrySize;
    const uint8_t* base = (const uint8_t*)table;
    const size_t words = entrySize / 4;

    for (size_t i = 0; i < r.rows; ++i)
    {
        const uint8_t* row = base + i * entrySize;
        if (!AnyNonZero(row, entrySize))
        {
            ++r.zeroRows;
            char line[32];
            snprintf(line, sizeof(line), "[%zu] ZERO", i);
            out(line);
            continue;
        }
        r.anyNonZero = true;
        r.lastNonZeroRow = i;

        for (size_t w = 0; w < words; w += 12)
        {
            char tmp[64];
            snprintf(tmp, sizeof(tmp), "[%zu.%zu]", i, w / 12);
            std::string line = tmp;
            for (size_t k = w; k < words && k < w + 12; ++k)
            {
                uint32_t v;
                memcpy(&v, row + k * 4, 4);
                snprintf(tmp, sizeof(tmp), " %08x", v);
                line += tmp;
            }
            out(line);
        }
    }
    return r;
}

void DumpHexWords(const void* p, size_t bytes, const Out& out)
{
    const uint8_t* b = (const uint8_t*)p;
    for (size_t off = 0; off < bytes; off += 32)
    {
        char tmp[32];
        snprintf(tmp, sizeof(tmp), "+%04zx:", off);
        std::string line = tmp;
        for (size_t k = off; k < bytes && k < off + 32; k += 4)
        {
            uint32_t v = 0;
            size_t n = bytes - k < 4 ? bytes - k : 4;
            memcpy(&v, b + k, n);
            snprintf(tmp, sizeof(tmp), " %08x", v);
            line += tmp;
        }
        out(line);
    }
}

} // namespace tabledump
