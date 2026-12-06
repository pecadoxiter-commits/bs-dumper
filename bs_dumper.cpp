#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <string>
#include <vector>
#include <fcntl.h>
#include <unistd.h>
#include <sys/uio.h>
#include <elf.h>
#include <sys/stat.h>

struct MemRange {
    uint64_t start;
    uint64_t end;
};

static void generate_sdk_headers(const std::vector<uint8_t>& img, uint64_t base_va, const std::string& out_dir) {
    auto* eh = reinterpret_cast<const Elf64_Ehdr*>(img.data());
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0) return;

    FILE* hpp = fopen((out_dir + "/sdk_offsets.hpp").c_str(), "w");
    FILE* cs  = fopen((out_dir + "/dump.cs").c_str(), "w");

    fprintf(hpp, "#pragma once\n#include <cstdint>\n\nnamespace SDK {\n");
    fprintf(cs,  "// Blood Strike Dump generated from memory\n\n");

    // Try Section Headers first
    if (eh->e_shoff != 0 && eh->e_shnum != 0) {
        auto* shdrs = reinterpret_cast<const Elf64_Shdr*>(img.data() + eh->e_shoff);
        for (int i = 0; i < eh->e_shnum; i++) {
            const Elf64_Shdr& sh = shdrs[i];
            if (sh.sh_type == SHT_DYNSYM || sh.sh_type == SHT_SYMTAB) {
                const Elf64_Sym* syms = (const Elf64_Sym*)(img.data() + sh.sh_offset);
                size_t count = sh.sh_size / sizeof(Elf64_Sym);
                const char* strtab = (const char*)(img.data() + shdrs[sh.sh_link].sh_offset);
                for (size_t j = 0; j < count; j++) {
                    const Elf64_Sym& sym = syms[j];
                    if (sym.st_name == 0 || sym.st_value == 0) continue;
                    const char* sym_name = strtab + sym.st_name;
                    if (sym_name[0] == '_' || sym_name[0] == '\0') continue;
                    fprintf(hpp, "    constexpr uintptr_t %s = 0x%lx;\n", sym_name, sym.st_value);
                    fprintf(cs,  "// RVA: 0x%lx Offset: 0x%lx\nvoid %s();\n\n", sym.st_value, sym.st_value, sym_name);
                }
            }
        }
    } 
    // Fallback: Parse PT_DYNAMIC if section headers are stripped (Common in NetEase games)
    else {
        auto* phdrs = reinterpret_cast<const Elf64_Phdr*>(img.data() + eh->e_phoff);
        for (int i = 0; i < eh->e_phnum; i++) {
            if (phdrs[i].p_type == PT_DYNAMIC) {
                auto* dyn = reinterpret_cast<const Elf64_Dyn*>(img.data() + phdrs[i].p_offset);
                uint64_t symtab = 0, strtab = 0, hash = 0;
                for (int j = 0; dyn[j].d_tag != DT_NULL; j++) {
                    if (dyn[j].d_tag == DT_SYMTAB) symtab = dyn[j].d_un.d_ptr;
                    if (dyn[j].d_tag == DT_STRTAB) strtab = dyn[j].d_un.d_ptr;
                    if (dyn[j].d_tag == DT_HASH) hash = dyn[j].d_un.d_ptr;
                }
                if (symtab && strtab && hash) {
                    uint64_t sym_off = symtab - base_va;
                    uint64_t str_off = strtab - base_va;
                    uint64_t hash_off = hash - base_va;
                    if (sym_off < img.size() && str_off < img.size() && hash_off < img.size()) {
                        uint32_t nchain = *(uint32_t*)(img.data() + hash_off + 4);
                        Elf64_Sym* syms = (Elf64_Sym*)(img.data() + sym_off);
                        const char* strs = (const char*)(img.data() + str_off);
                        for (uint32_t k = 0; k < nchain; k++) {
                            if (syms[k].st_name == 0 || syms[k].st_value == 0) continue;
                            const char* name = strs + syms[k].st_name;
                            if (!name || !*name || name[0] == '_') continue;
                            fprintf(hpp, "    constexpr uintptr_t %s = 0x%lx;\n", name, syms[k].st_value);
                            fprintf(cs,  "// RVA: 0x%lx Offset: 0x%lx\nvoid %s();\n\n", syms[k].st_value, syms[k].st_value, name);
                        }
                    }
                }
                break;
            }
        }
    }
    fprintf(hpp, "}\n");
    fclose(hpp);
    fclose(cs);
}

static void fix_elf(std::vector<uint8_t>& img) {
    if (img.size() < sizeof(Elf64_Ehdr)) return;
    auto* eh = reinterpret_cast<Elf64_Ehdr*>(img.data());
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0) return;
    auto* phdrs = reinterpret_cast<Elf64_Phdr*>(img.data() + eh->e_phoff);
    for (int i = 0; i < eh->e_phnum; i++) {
        if (phdrs[i].p_type != PT_LOAD) continue;
        phdrs[i].p_offset = phdrs[i].p_vaddr;
        if (phdrs[i].p_filesz < phdrs[i].p_memsz) phdrs[i].p_filesz = phdrs[i].p_memsz;
    }
    // Do not zero out section headers if they exist, so IDA can read them
    if (eh->e_shoff == 0) eh->e_shnum = 0;
}

int main(int argc, char** argv) {
    if (argc < 2) return 1;
    pid_t pid = atoi(argv[1]);
    std::string out_dir = "/sdcard/Download/bloodstrike_dump";
    
    mkdir(out_dir.c_str(), 0777);
    chmod(out_dir.c_str(), 0777);

    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE* f = fopen(path, "r");
    if (!f) return 1;
    
    std::vector<MemRange> ranges;
    uint64_t min_addr = ~0ULL, max_addr = 0;
    char line[512];
    
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "libGame.so")) {
            uint64_t s, e;
            sscanf(line, "%lx-%lx", &s, &e);
            ranges.push_back({s, e});
            if (s < min_addr) min_addr = s;
            if (e > max_addr) max_addr = e;
        }
    }
    fclose(f);

    if (ranges.empty()) {
        printf("[-] Error: libGame.so not found.\n");
        return 1;
    }

    uint64_t total_size = max_addr - min_addr;
    printf("[*] Dumping %lu bytes across %zu segments...\n", total_size, ranges.size());
    
    std::vector<uint8_t> img(total_size, 0);
    
    char mem_path[64];
    snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", pid);
    int mem_fd = open(mem_path, O_RDONLY);
    if (mem_fd < 0) {
        printf("[-] Error: Cannot open /proc/pid/mem\n");
        return 1;
    }

    size_t total_read = 0;
    for (const auto& r : ranges) {
        uint64_t size = r.end - r.start;
        uint64_t offset = r.start - min_addr;
        uint64_t read_bytes = 0;
        
        while (read_bytes < size) {
            ssize_t n = pread64(mem_fd, img.data() + offset + read_bytes, size - read_bytes, r.start + read_bytes);
            if (n <= 0) break;
            read_bytes += n;
        }
        total_read += read_bytes;
    }
    close(mem_fd);

    printf("[+] Read %lu / %lu bytes.\n", total_read, total_size);
    
    generate_sdk_headers(img, min_addr, out_dir);
    fix_elf(img);

    FILE* out_so = fopen((out_dir + "/libGame_dump.so").c_str(), "wb");
    if (out_so) { 
        fwrite(img.data(), 1, img.size(), out_so); 
        fclose(out_so); 
        printf("[+] Success! Saved to %s\n", out_dir.c_str());
    }

    return 0;
}
