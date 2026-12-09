// THROWAWAY SPIKE v0.4 - not the real mod. It only READS; it hooks and patches nothing.
// (The one thing it calls is CWeaponInfo::GetWeaponInfo, a plain lookup that returns a pointer.)
//
// v0.3 showed that GetWeaponInfo returns heap addresses (112 bytes apart per weapon type), not the address of
// the aWeaponInfo symbol. v0.4 therefore:
//   - reads the REAL weapon table through the pointer GetWeaponInfo(0) returns (checked against /proc/self/maps first),
//   - hex-dumps the machine code of the weapon functions so they can be disassembled offline,
//   - lists the non-system libraries loaded in the game (other mods that may also touch weapons).
//
// Output: /sdcard/Documents/AMLModLogs/net.weaponspike.diag/weapon_table.txt
//         (and script_symbols.txt, same as before)

#include <mod/amlmod.h>
#include <mod/logger.h>
#include <mod/flogger.h>

#include "elfscan.h"
#include "safemem.h"
#include "tabledump.h"

#include <stdio.h>
#include <string.h>
#include <chrono>
#include <set>
#include <string>
#include <thread>
#include <vector>

MYMOD(net.weaponspike.diag, Weapon Spike, 0.4, spike)

static FLogger g_syms("script_symbols.txt");
static FLogger g_tab("weapon_table.txt");

struct Table { uintptr_t addr = 0; size_t size = 0; };

static uintptr_t g_base = 0, g_len = 0;
static Table g_names, g_mainSize;

typedef void* (*GetWeaponInfoFn)(int, signed char);   // CWeaponInfo::GetWeaponInfo(eWeaponType, signed char)

// Confirmed by v0.3: entries are 112 bytes apart.
static const size_t kEntrySize = 112;
static const size_t kRowsToRead = 100;

struct CodeTarget { const char* label; const char* symbol; Table t; };
static CodeTarget g_code[] = {
    { "CWeaponInfo::GetWeaponInfo",  "_ZN11CWeaponInfo13GetWeaponInfoE11eWeaponTypea", {} },
    { "CWeaponInfo::Initialise",     "_ZN11CWeaponInfo10InitialiseEv",                 {} },
    { "CWeaponInfo::LoadWeaponData", "_ZN11CWeaponInfo14LoadWeaponDataEv",             {} },
    { "CWeaponInfo::FindWeaponType", "_ZN11CWeaponInfo14FindWeaponTypeEPKc",           {} },
    { "CPed::GetWeaponSlot",         "_ZN4CPed13GetWeaponSlotE11eWeaponType",          {} },
    { "CPed::GiveWeapon",            "_ZN4CPed10GiveWeaponE11eWeaponTypejb",           {} },
    { "CModelInfo::AddWeaponModel",  "_ZN10CModelInfo14AddWeaponModelEi",              {} },
};
static const size_t kMaxCodeBytes = 2048;

static const char* TypeName(int t) { return t == 2 ? "FUNC" : (t == 1 ? "DATA" : "????"); }
static void Pause(int seconds) { std::this_thread::sleep_for(std::chrono::seconds(seconds)); }
static tabledump::Out Out() { return [](const std::string& s) { g_tab.Write("%s", s.c_str()); }; }

static GetWeaponInfoFn GetFn() { return (GetWeaponInfoFn)g_code[0].t.addr; }

// The table is "ready" when the first 46 rows can be read and are not all zero.
static bool TableReady(uintptr_t* outBase)
{
    if (!GetFn()) return false;
    uintptr_t p0 = (uintptr_t)GetFn()(0, 1);
    const size_t need = 46 * kEntrySize;
    if (safemem::ReadableBytes(p0, need) < need) return false;
    if (!tabledump::AnyNonZero((const void*)safemem::StripTag(p0), need)) return false;
    *outBase = p0;
    return true;
}

// Distinct .so files mapped into the game that are not part of the system. Other mods show up here.
static void ListLibraries()
{
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) { g_tab.Write("could not read /proc/self/maps"); return; }
    std::set<std::string> libs;
    char line[4096];
    while (fgets(line, sizeof(line), f))
    {
        size_t len = strlen(line);
        while (len && (line[len - 1] == '\n' || line[len - 1] == '\r' || line[len - 1] == ' ')) line[--len] = 0;
        const char* slash = strchr(line, '/');
        if (!slash || len < 3 || strcmp(line + len - 3, ".so") != 0) continue;
        std::string p = slash;
        static const char* sys[] = { "/system/", "/apex/", "/vendor/", "/product/", "/system_ext/", "/odm/", "/data/dalvik-cache/" };
        bool isSys = false;
        for (const char* s : sys) if (p.compare(0, strlen(s), s) == 0) { isSys = true; break; }
        if (!isSys) libs.insert(p);
    }
    fclose(f);
    g_tab.Write("--- non-system libraries loaded in the game (%zu) ---", libs.size());
    for (const std::string& p : libs) g_tab.Write("%s", p.c_str());
}

static void Report(const char* label)
{
    g_tab.Write("=== %s ===", label);

    unsigned mainSize = g_mainSize.addr ? *(const uint32_t*)g_mainSize.addr : 0;
    g_tab.Write("MainScriptSize: %u", mainSize);
    ListLibraries();

    if (g_names.addr)
    {
        g_tab.Write("--- weapon names: ms_aWeaponNames (%zu pointers) ---", g_names.size / sizeof(uintptr_t));
        size_t ok = tabledump::DumpStringPointers((const void*)g_names.addr, g_names.size, g_base, g_len, Out());
        g_tab.Write("readable names: %zu", ok);
    }

    // The real weapon table, through the pointer the game itself hands out.
    if (GetFn())
    {
        uintptr_t p0 = (uintptr_t)GetFn()(0, 1);
        size_t got = safemem::ReadableBytes(p0, kRowsToRead * kEntrySize);
        g_tab.Write("--- weapon table: GetWeaponInfo(0) = 0x%llx, readable bytes %zu of %zu asked ---",
                    (unsigned long long)p0, got, kRowsToRead * kEntrySize);
        size_t usable = got - got % kEntrySize;
        if (usable)
        {
            tabledump::RowSummary r = tabledump::DumpRows((const void*)safemem::StripTag(p0), usable, kEntrySize, Out());
            g_tab.Write("rows: %zu   all-zero rows: %zu   last non-zero row: %zu", r.rows, r.zeroRows, r.lastNonZeroRow);
        }
        else
        {
            g_tab.Write("the table pointer is not readable, so no rows were dumped");
        }
    }
    else
    {
        g_tab.Write("GetWeaponInfo symbol not found");
    }

    // Machine code of the weapon functions (read from the library's own mapping).
    for (const CodeTarget& c : g_code)
    {
        if (!c.t.addr) { g_tab.Write("--- code: %s: symbol not found ---", c.label); continue; }
        size_t want = c.t.size < kMaxCodeBytes ? c.t.size : kMaxCodeBytes;
        size_t got = safemem::ReadableBytes(c.t.addr, want);
        g_tab.Write("--- code: %s @ 0x%llx (+0x%llx), %zu bytes%s ---", c.label, (unsigned long long)c.t.addr,
                    (unsigned long long)(c.t.addr - g_base), got, got < c.t.size ? " (cut)" : "");
        tabledump::DumpHexWords((const void*)c.t.addr, got, Out());
    }
    g_tab.Write("=== end of %s ===", label);
}

static void Worker()
{
    const int kMaxWaitSec = 600;
    for (int t = 0; t < kMaxWaitSec; ++t)
    {
        uintptr_t base = 0;
        if (TableReady(&base))
        {
            g_tab.Write("weapon table readable and filled after about %d seconds; waiting 5 more so loading can finish", t);
            Pause(5);
            Report("FULL DUMP");
            g_tab.Write("=== done ===");
            return;
        }
        if (t == 150)
        {
            Report("SNAPSHOT at 150 seconds (weapon table not ready)");
            g_tab.Write("=== snapshot done; still watching (up to 10 minutes in total) ===");
        }
        Pause(1);
    }
    g_tab.Error("weapon table never became readable and filled within %d seconds", kMaxWaitSec);
    g_tab.Write("=== done ===");
}

ON_MOD_LOAD()
{
    logger->SetTag("WeaponSpike");
    g_tab.Write("=== Weapon Spike v0.4 (throwaway diagnostic, read-only) ===");

    g_base = aml->GetLib("libGTASA.so");
    g_len  = aml->GetLibLength("libGTASA.so");
    if (!g_base) { g_tab.Error("libGTASA.so is not loaded"); return; }
    g_tab.Write("libGTASA.so base 0x%llx length 0x%llx", (unsigned long long)g_base, (unsigned long long)g_len);

    std::string path, mapsLine;
    if (!elfscan::FindMappedPath("libGTASA.so", path, mapsLine))
    {
        g_tab.Error("could not find libGTASA.so in /proc/self/maps");
        return;
    }

    // Lowercase substrings.
    const std::vector<std::string> keywords = {
        "ms_aweaponnames", "_zn11cweaponinfo", "_zn4cped13getweaponslot", "_zn4cped10giveweapon",
        "_zn11cmenusystem", "_zn14crunningscript", "_zn11cthescripts", "_zn5ctext", "_zn10cmodelinfo",
    };
    elfscan::Report rep = elfscan::ScanFile(path.c_str(), keywords);
    if (!rep.ok) { g_tab.Error("symbol scan failed: %s", rep.error.c_str()); return; }

    auto find = [&](const char* exact, Table& t) {
        for (const elfscan::Hit& h : rep.hits)
            if (h.name == exact && h.size) { t.addr = g_base + (uintptr_t)h.value; t.size = (size_t)h.size; return true; }
        return false;
    };
    find("_ZN11CWeaponInfo15ms_aWeaponNamesE", g_names);
    find("_ZN11CTheScripts14MainScriptSizeE", g_mainSize);
    int found = 0;
    for (CodeTarget& c : g_code) if (find(c.symbol, c.t)) ++found;
    g_tab.Write("function symbols found: %d of %zu; names table %s", found, sizeof(g_code) / sizeof(g_code[0]),
                g_names.addr ? "found" : "NOT FOUND");

    g_syms.Write("=== Weapon Spike v0.4: script / menu / text / model-info symbols (%zu matches) ===", rep.totalHits);
    g_syms.Write("--- format: [table TYPE] runtimeAddress +offset size mangledName ---");
    for (const elfscan::Hit& h : rep.hits)
        g_syms.Write("[%s %s] 0x%llx +0x%llx %llu %s", h.table, TypeName(h.type),
                     (unsigned long long)(g_base + h.value), (unsigned long long)h.value,
                     (unsigned long long)h.size, h.name.c_str());
    g_syms.Write("=== done ===");

    if (GetFn())
    {
        g_tab.Write("watching for the weapon table (up to 10 minutes). A snapshot is written after 2.5 minutes either way.");
        std::thread(Worker).detach();
    }
}
