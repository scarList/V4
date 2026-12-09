// THROWAWAY SPIKE - see safemem.h
#include "safemem.h"

#include <stdio.h>

namespace safemem {

uintptr_t StripTag(uintptr_t p)
{
    return p & (uintptr_t)0x00FFFFFFFFFFFFFFULL;
}

size_t ReadableBytes(uintptr_t addr, size_t want)
{
    const uintptr_t a = StripTag(addr);
    if (a == 0 || want == 0) return 0;

    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return 0;

    char line[4096];
    size_t result = 0;
    while (fgets(line, sizeof(line), f))
    {
        unsigned long long start = 0, end = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &start, &end, perms) != 3) continue;
        if (a >= start && a < end)
        {
            if (perms[0] == 'r')
            {
                unsigned long long avail = end - a;
                result = avail < want ? (size_t)avail : want;
            }
            break;
        }
    }
    fclose(f);
    return result;
}

} // namespace safemem
