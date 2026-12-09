// Host-side check for the spike's ELF scanner (not part of the Android build).
// Usage: elfscan_test (--lib libc.so.6 | --file /path/to/lib.so) [--nosections] keyword [keyword...]
#include "../jni/elfscan.h"

#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>

int main(int argc, char** argv)
{
    std::string file, lib;
    bool noSections = false;
    std::vector<std::string> kws;
    for (int i = 1; i < argc; ++i)
    {
        if (!strcmp(argv[i], "--lib") && i + 1 < argc) lib = argv[++i];
        else if (!strcmp(argv[i], "--file") && i + 1 < argc) file = argv[++i];
        else if (!strcmp(argv[i], "--nosections")) noSections = true;
        else kws.push_back(argv[i]);
    }
    if (!lib.empty())
    {
        std::string line;
        if (!elfscan::FindMappedPath(lib.c_str(), file, line)) { fprintf(stderr, "FindMappedPath failed for %s\n", lib.c_str()); return 2; }
        fprintf(stderr, "mapped path: %s\n", file.c_str());
    }
    if (file.empty() || kws.empty()) { fprintf(stderr, "usage: see top of file\n"); return 2; }

    elfscan::Report r = elfscan::ScanFile(file.c_str(), kws, !noSections);
    fprintf(stderr, "ok=%d error='%s' class=%d machine=%d sections=%d dynamicFallback=%d dynsym=%zu symtab=%zu hits=%zu\n",
            r.ok, r.error.c_str(), r.elfClass, r.machine, r.hasSections, r.usedDynamicFallback, r.dynsymCount, r.symtabCount, r.totalHits);
    for (const elfscan::Hit& h : r.hits) printf("%s\n", h.name.c_str());
    return r.ok ? 0 : 1;
}
