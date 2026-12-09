// THROWAWAY SPIKE - see elfscan.h
#include "elfscan.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace elfscan {

namespace {

struct Mapped {
    const uint8_t* data = nullptr;
    size_t size = 0;
    ~Mapped() { if (data) munmap((void*)data, size); }
};

bool MapFile(const char* path, Mapped& m, std::string& err)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { err = std::string("cannot open ") + path + ": " + strerror(errno); return false; }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) { close(fd); err = "cannot stat file, or file is empty"; return false; }
    void* p = mmap(nullptr, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (p == MAP_FAILED) { err = "mmap failed"; return false; }
    m.data = (const uint8_t*)p;
    m.size = (size_t)st.st_size;
    return true;
}

bool InRange(size_t total, uint64_t off, uint64_t len)
{
    return off <= total && len <= total - off;
}

bool MatchesAny(const char* name, size_t len, const std::vector<std::string>& kws, std::string& scratch)
{
    scratch.assign(name, len);
    for (char& c : scratch) c = (char)tolower((unsigned char)c);
    for (const std::string& k : kws)
        if (!k.empty() && scratch.find(k) != std::string::npos) return true;
    return false;
}

void ScanSymbols(const Mapped& m, uint64_t symOff, uint64_t symCount,
                 uint64_t strOff, uint64_t strSize, const char* table,
                 const std::vector<std::string>& kws, Report& r, size_t maxHits)
{
    const char* strBase = (const char*)(m.data + strOff);
    std::string scratch;
    for (uint64_t i = 0; i < symCount; ++i)
    {
        Elf64_Sym s;
        memcpy(&s, m.data + symOff + i * sizeof(Elf64_Sym), sizeof(s));
        if (s.st_name == 0 || s.st_shndx == SHN_UNDEF) continue;
        if (s.st_name >= strSize) continue;
        const char* nm = strBase + s.st_name;
        const void* nul = memchr(nm, 0, (size_t)(strSize - s.st_name));
        if (!nul) continue;
        size_t len = (size_t)((const char*)nul - nm);
        if (!MatchesAny(nm, len, kws, scratch)) continue;
        ++r.totalHits;
        if (r.hits.size() < maxHits)
            r.hits.push_back(Hit{ std::string(nm, len), s.st_value, s.st_size, (int)ELF64_ST_TYPE(s.st_info), table });
    }
}

// Normal route: use the section header table.
bool ScanViaSections(const Mapped& m, const Elf64_Ehdr& eh,
                     const std::vector<std::string>& kws, Report& r, size_t maxHits)
{
    if (eh.e_shoff == 0 || eh.e_shnum == 0 || eh.e_shentsize != sizeof(Elf64_Shdr)) return false;
    if (!InRange(m.size, eh.e_shoff, (uint64_t)eh.e_shnum * sizeof(Elf64_Shdr))) return false;
    std::vector<Elf64_Shdr> sh(eh.e_shnum);
    memcpy(sh.data(), m.data + eh.e_shoff, sh.size() * sizeof(Elf64_Shdr));

    bool any = false;
    for (const Elf64_Shdr& s : sh)
    {
        if (s.sh_type != SHT_SYMTAB && s.sh_type != SHT_DYNSYM) continue;
        if (s.sh_link >= sh.size()) continue;
        const Elf64_Shdr& str = sh[s.sh_link];
        if (!InRange(m.size, s.sh_offset, s.sh_size) || !InRange(m.size, str.sh_offset, str.sh_size)) continue;
        uint64_t count = s.sh_size / sizeof(Elf64_Sym);
        const bool isDyn = (s.sh_type == SHT_DYNSYM);
        (isDyn ? r.dynsymCount : r.symtabCount) += (size_t)count;
        ScanSymbols(m, s.sh_offset, count, str.sh_offset, str.sh_size, isDyn ? "dynsym" : "symtab", kws, r, maxHits);
        any = true;
    }
    return any;
}

// Fallback for libraries whose section headers were stripped: walk the dynamic segment.
bool ScanViaDynamic(const Mapped& m, const Elf64_Ehdr& eh,
                    const std::vector<std::string>& kws, Report& r, size_t maxHits)
{
    if (eh.e_phoff == 0 || eh.e_phnum == 0 || eh.e_phentsize != sizeof(Elf64_Phdr)) return false;
    if (!InRange(m.size, eh.e_phoff, (uint64_t)eh.e_phnum * sizeof(Elf64_Phdr))) return false;
    std::vector<Elf64_Phdr> ph(eh.e_phnum);
    memcpy(ph.data(), m.data + eh.e_phoff, ph.size() * sizeof(Elf64_Phdr));

    auto vaddrToOff = [&](uint64_t v, uint64_t& off) -> bool {
        for (const Elf64_Phdr& p : ph)
            if (p.p_type == PT_LOAD && v >= p.p_vaddr && v < p.p_vaddr + p.p_filesz) { off = p.p_offset + (v - p.p_vaddr); return true; }
        return false;
    };
    auto readU32 = [&](uint64_t off, uint32_t& out) -> bool {
        if (!InRange(m.size, off, 4)) return false;
        memcpy(&out, m.data + off, 4);
        return true;
    };

    const Elf64_Phdr* dyn = nullptr;
    for (const Elf64_Phdr& p : ph) if (p.p_type == PT_DYNAMIC) { dyn = &p; break; }
    if (!dyn || !InRange(m.size, dyn->p_offset, dyn->p_filesz)) return false;

    uint64_t symtab = 0, strtab = 0, strsz = 0, hash = 0, gnuhash = 0;
    for (uint64_t o = 0; o + sizeof(Elf64_Dyn) <= dyn->p_filesz; o += sizeof(Elf64_Dyn))
    {
        Elf64_Dyn d;
        memcpy(&d, m.data + dyn->p_offset + o, sizeof(d));
        if (d.d_tag == DT_NULL) break;
        switch (d.d_tag) {
            case DT_SYMTAB: symtab = d.d_un.d_ptr; break;
            case DT_STRTAB: strtab = d.d_un.d_ptr; break;
            case DT_STRSZ:  strsz = d.d_un.d_val; break;
            case DT_HASH:   hash = d.d_un.d_ptr; break;
            case 0x6ffffef5 /* DT_GNU_HASH */: gnuhash = d.d_un.d_ptr; break;
        }
    }
    uint64_t symOff = 0, strOff = 0;
    if (!symtab || !strtab || !strsz || !vaddrToOff(symtab, symOff) || !vaddrToOff(strtab, strOff)) return false;
    if (!InRange(m.size, strOff, strsz)) return false;

    uint64_t count = 0;
    uint64_t hOff = 0;
    if (hash && vaddrToOff(hash, hOff)) {
        uint32_t nchain = 0;
        if (readU32(hOff + 4, nchain)) count = nchain;
    } else if (gnuhash && vaddrToOff(gnuhash, hOff)) {
        uint32_t nbuckets = 0, symoffset = 0, bloomSize = 0;
        if (!readU32(hOff, nbuckets) || !readU32(hOff + 4, symoffset) || !readU32(hOff + 8, bloomSize)) return false;
        const uint64_t bucketsOff = hOff + 16 + (uint64_t)bloomSize * 8;
        const uint64_t chainOff = bucketsOff + (uint64_t)nbuckets * 4;
        uint32_t maxIdx = 0;
        for (uint32_t i = 0; i < nbuckets; ++i) {
            uint32_t b = 0;
            if (!readU32(bucketsOff + (uint64_t)i * 4, b)) return false;
            if (b > maxIdx) maxIdx = b;
        }
        if (maxIdx < symoffset) count = symoffset;
        else {
            uint32_t idx = maxIdx;
            for (;;) {
                uint32_t c = 0;
                if (!readU32(chainOff + (uint64_t)(idx - symoffset) * 4, c)) return false;
                if (c & 1) break;
                ++idx;
            }
            count = (uint64_t)idx + 1;
        }
    }
    if (!count || !InRange(m.size, symOff, count * sizeof(Elf64_Sym))) return false;

    r.dynsymCount += (size_t)count;
    ScanSymbols(m, symOff, count, strOff, strsz, "dynsym", kws, r, maxHits);
    return true;
}

} // namespace

bool FindMappedPath(const char* libName, std::string& outPath, std::string& outMapsLine)
{
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;
    char line[4096];
    const size_t nameLen = strlen(libName);
    bool found = false;
    while (fgets(line, sizeof(line), f))
    {
        size_t len = strlen(line);
        while (len && (line[len - 1] == '\n' || line[len - 1] == '\r' || line[len - 1] == ' ')) line[--len] = 0;
        if (len < nameLen || strcmp(line + len - nameLen, libName) != 0) continue;
        const char* slash = strchr(line, '/');   // the path is the first field that contains a '/'
        if (!slash) continue;
        outPath = slash;
        outMapsLine = line;
        found = true;
        break;
    }
    fclose(f);
    return found;
}

Report ScanFile(const char* path, const std::vector<std::string>& keywordsLower, bool allowSectionHeaders, size_t maxHits)
{
    Report r;
    Mapped m;
    if (!MapFile(path, m, r.error)) return r;
    if (m.size < sizeof(Elf64_Ehdr) || memcmp(m.data, ELFMAG, SELFMAG) != 0) { r.error = "not an ELF file"; return r; }
    if (m.data[EI_CLASS] != ELFCLASS64) { r.error = "not a 64-bit ELF (this spike only reads 64-bit libraries)"; return r; }

    Elf64_Ehdr eh;
    memcpy(&eh, m.data, sizeof(eh));
    r.elfClass = 2;
    r.machine = eh.e_machine;
    r.elfType = eh.e_type;
    r.hasSections = (eh.e_shnum != 0);

    bool ok = false;
    if (allowSectionHeaders) ok = ScanViaSections(m, eh, keywordsLower, r, maxHits);
    if (!ok) { r.usedDynamicFallback = true; ok = ScanViaDynamic(m, eh, keywordsLower, r, maxHits); }
    r.ok = ok;
    if (!ok) r.error = "no readable symbol table found";
    return r;
}

} // namespace elfscan
