// THROWAWAY SPIKE - reads the symbol tables of an ELF64 library and reports the ones
// whose names contain any of the given keywords. Read-only: it never patches or hooks anything.
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string>
#include <vector>

namespace elfscan {

struct Hit {
    std::string name;   // mangled name, exactly as stored in the library
    uint64_t    value;  // offset inside the library (add the load base for the runtime address)
    uint64_t    size;
    int         type;   // ELF symbol type: 1 = data object, 2 = function
    const char* table;  // "dynsym" or "symtab"
};

struct Report {
    bool        ok = false;
    std::string error;
    int         elfClass = 0;             // 2 = 64-bit
    int         machine = 0;              // 183 = AArch64
    int         elfType = 0;
    bool        hasSections = false;
    bool        usedDynamicFallback = false;
    size_t      dynsymCount = 0;          // total entries seen in the dynamic symbol table
    size_t      symtabCount = 0;          // total entries in .symtab (0 means the library is stripped)
    size_t      totalHits = 0;            // may be larger than hits.size() if the cap was reached
    std::vector<Hit> hits;
};

// Finds the file a loaded library was mapped from by reading /proc/self/maps.
// outPath is the file path; outMapsLine is the raw maps line, useful for diagnostics.
bool FindMappedPath(const char* libName, std::string& outPath, std::string& outMapsLine);

// keywordsLower must already be lowercase. Matching is a case-insensitive substring test.
// Undefined (imported) symbols are skipped.
Report ScanFile(const char* path, const std::vector<std::string>& keywordsLower,
                bool allowSectionHeaders = true, size_t maxHits = 100000);

} // namespace elfscan
