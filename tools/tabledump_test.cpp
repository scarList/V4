// Host-side check for the dump helpers, using fake memory. Not part of the Android build.
#include "../jni/tabledump.h"

#include <stdio.h>
#include <string.h>
#include <vector>
#include <string>

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); ++g_fail; } } while (0)

int main()
{
    // ---- fake "library": strings inside, an unterminated one at the very end
    std::vector<char> lib(4096, 0);
    auto put = [&](size_t off, const char* s) { memcpy(&lib[off], s, strlen(s) + 1); return (uintptr_t)&lib[off]; };
    uintptr_t aK  = put(100, "AK-47");
    uintptr_t odd = put(200, "A\x01" "B");
    std::string longStr(80, 'x');
    uintptr_t lng = put(300, longStr.c_str());
    uintptr_t tail = (uintptr_t)&lib[lib.size() - 3];
    memcpy(&lib[lib.size() - 3], "end", 3);              // no terminator before the end of the library
    int outside = 5;

    uintptr_t names[6] = { aK, 0, (uintptr_t)&outside, odd, lng, tail };
    std::vector<std::string> lines;
    size_t ok = tabledump::DumpStringPointers(names, sizeof(names), (uintptr_t)lib.data(), lib.size(),
                                              [&](const std::string& s) { lines.push_back(s); });
    for (auto& l : lines) printf("%s\n", l.c_str());
    CHECK(lines.size() == 6);
    CHECK(ok == 4);
    CHECK(lines[0] == "[0] \"AK-47\"");
    CHECK(lines[1] == "[1] (null)");
    CHECK(lines[2].find("outside the library") != std::string::npos);
    CHECK(lines[3] == "[3] \"A?B\"");
    CHECK(lines[4].find("(cut off)") != std::string::npos && lines[4].size() < 90);
    CHECK(lines[5] == "[5] \"end\" (cut off)");

    // ---- fake weapon table: 80 rows of 112 bytes
    std::vector<uint32_t> tab(80 * 28, 0);
    for (int w = 0; w < 28; ++w) tab[1 * 28 + w] = 0x1000 + w;   // row 1 full
    tab[3 * 28 + 5] = 0xdeadbeef;                                   // row 3 one word
    tab[79 * 28 + 27] = 7;                                          // row 79 last word
    lines.clear();
    tabledump::RowSummary r = tabledump::DumpRows(tab.data(), tab.size() * 4, 112, [&](const std::string& s) { lines.push_back(s); });
    printf("--- rows: %zu zero: %zu last: %zu leftover: %zu, lines printed: %zu\n", r.rows, r.zeroRows, r.lastNonZeroRow, r.leftoverBytes, lines.size());
    printf("%s\n%s\n%s\n", lines[0].c_str(), lines[1].c_str(), lines[2].c_str());
    CHECK(r.rows == 80 && r.zeroRows == 77 && r.lastNonZeroRow == 79 && r.anyNonZero && r.leftoverBytes == 0);
    CHECK(lines[0] == "[0] ZERO");
    CHECK(lines[1] == "[1.0] 00001000 00001001 00001002 00001003 00001004 00001005 00001006 00001007 00001008 00001009 0000100a 0000100b");
    CHECK(lines[3].rfind("[1.2]", 0) == 0);                         // 28 words -> chunks of 12, 12, 4
    CHECK(lines[3] == "[1.2] 00001018 00001019 0000101a 0000101b");
    bool sawBeef = false; for (auto& l : lines) if (l.find("[3.0]") == 0 && l.find("deadbeef") != std::string::npos) sawBeef = true;
    CHECK(sawBeef);

    // ---- all-zero table, bad entry sizes, odd leftovers
    std::vector<uint32_t> zero(28, 0);
    CHECK(!tabledump::AnyNonZero(zero.data(), zero.size() * 4));
    CHECK(tabledump::AnyNonZero(tab.data(), tab.size() * 4));
    lines.clear();
    r = tabledump::DumpRows(zero.data(), 112 + 8, 112, [&](const std::string& s) { lines.push_back(s); });
    CHECK(r.rows == 1 && r.zeroRows == 1 && !r.anyNonZero && r.leftoverBytes == 8);
    r = tabledump::DumpRows(zero.data(), 112, 0, [&](const std::string&) {});
    CHECK(r.rows == 0);
    r = tabledump::DumpRows(zero.data(), 112, 10, [&](const std::string&) {});
    CHECK(r.rows == 0);

    printf(g_fail ? "\n%d CHECK(S) FAILED\n" : "\nALL CHECKS PASSED\n", g_fail);
    return g_fail ? 1 : 0;
}
