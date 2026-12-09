// Host-side check for safemem and DumpHexWords. Not part of the Android build.
#include "../jni/safemem.h"
#include "../jni/tabledump.h"

#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <string>
#include <vector>

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); ++g_fail; } } while (0)

int main()
{
    const size_t page = 4096;
    uint8_t* m = (uint8_t*)mmap(nullptr, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(m != MAP_FAILED);
    CHECK(mprotect(m + page, page, PROT_NONE) == 0);
    uintptr_t a = (uintptr_t)m;

    CHECK(safemem::ReadableBytes(a, 100) == 100);
    CHECK(safemem::ReadableBytes(a + page - 100, 500) == 100);           // cut at the end of the readable mapping
    CHECK(safemem::ReadableBytes(a + page, 10) == 0);                    // next page is PROT_NONE
    CHECK(safemem::ReadableBytes(a | ((uintptr_t)0xb4 << 56), 100) == 100);   // heap-style tagged pointer
    CHECK(safemem::StripTag(a | ((uintptr_t)0xb4 << 56)) == a);
    CHECK(safemem::ReadableBytes(0, 10) == 0);
    CHECK(safemem::ReadableBytes(0x1000, 10) == 0);                      // unmapped
    CHECK(safemem::ReadableBytes(a, 0) == 0);
    int local = 5;
    CHECK(safemem::ReadableBytes((uintptr_t)&local, sizeof(local)) == sizeof(local));

    // DumpHexWords: 40 bytes -> a full line of 8 words, then a line of 2 words
    uint8_t buf[40];
    for (int i = 0; i < 40; ++i) buf[i] = (uint8_t)i;
    std::vector<std::string> lines;
    tabledump::DumpHexWords(buf, sizeof(buf), [&](const std::string& s) { lines.push_back(s); });
    for (auto& l : lines) printf("%s\n", l.c_str());
    CHECK(lines.size() == 2);
    CHECK(lines[0] == "+0000: 03020100 07060504 0b0a0908 0f0e0d0c 13121110 17161514 1b1a1918 1f1e1d1c");
    CHECK(lines[1] == "+0020: 23222120 27262524");
    lines.clear();
    tabledump::DumpHexWords(buf, 6, [&](const std::string& s) { lines.push_back(s); });   // odd tail: 4 + 2 bytes
    CHECK(lines.size() == 1 && lines[0] == "+0000: 03020100 00000504");

    munmap(m, 2 * page);
    printf(g_fail ? "\n%d CHECK(S) FAILED\n" : "\nALL CHECKS PASSED\n", g_fail);
    return g_fail ? 1 : 0;
}
