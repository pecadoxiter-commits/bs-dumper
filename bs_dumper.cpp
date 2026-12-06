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

static bool read_mem(pid_t pid, uint64_t addr, uint64_t size, std::vector<uint8_t>& buf) {
    buf.resize(size);
    struct iovec local  = { buf.data(), size };
    struct iovec remote = { reinterpret_cast<void*>(addr), size };
    if (process_vm_readv(pid, &local, 1, &remote, 1, 0) == (ssize_t)size) return true;

    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    uint64_t total = 0;
    while (total < size) {
        ssize_t n = pread64(fd, buf.data() + total, size - total, addr + total);
        if (n <= 0) { memset(buf.data() + total, 0, size - total); break; }
        total += n;
    }
    close(fd);
    return true;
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
    eh->e_shoff = 0;
    eh->e_shnum = 0;
}

static void generate_sdk_headers(const std::vector<uint8_t>& img, const std::string& out_dir) {
    auto* eh = reinterpret_cast<const Elf64_Ehdr*>(img.data());
    if (eh->e_shoff == 0 || eh->e_shnum == 0) return;

    auto* shdrs = reinterpret_cast<const Elf64_Shdr*>(img.data() + eh->e_shoff);
    FILE* hpp = fopen((out_dir + "/sdk_offsets.hpp").c_str(), "w");
    FILE* cs  = fopen((out_dir + "/dump.cs").c_str(), "w");

    fprintf(hpp, "#pragma once\n#include <cstdint>\n\nnamespace SDK {\n");
    fprintf(cs,  "// Blood Strike Dump generated from memory\n\n");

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
    fprintf(hpp, "}\n");
    fclose(hpp);
    fclose(cs);
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("[-] Usage: %s <pid>\n", argv[0]);
        return 1;
    }
    
    pid_t pid = atoi(argv[1]);
    printf("[*] Attaching to PID: %d\n", pid);

    char proc_path[64];
    snprintf(proc_path, sizeof(proc_path), "/proc/%d", pid);
    if (access(proc_path, F_OK) == -1) {
        printf("[-] Error: Process %d does not exist. Game closed?\n", pid);
        return 1;
    }

    std::string out_dir = "/sdcard/Download/bloodstrike_dump";
    mkdir(out_dir.c_str(), 0777);
    chmod(out_dir.c_str(), 0777);

    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE* f = fopen(path, "r");
    if (!f) {
        printf("[-] Error: Cannot open maps file.\n");
        return 1;
    }
    
    uint64_t base = 0, top = 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "libGame.so")) {
            uint64_t s, e;
            sscanf(line, "%lx-%lx", &s, &e);
            if (!base || s < base) base = s;
            if (e > top) top = e;
        }
    }
    fclose(f);

    if (!base) {
        printf("[-] Error: libGame.so not found. Game fully loaded?\n");
        return 1;
    }

    printf("[+] Found libGame.so at 0x%lx. Size: 0x%lx\n", base, top - base);
    printf("[*] Dumping...\n");

    std::vector<uint8_t> img;
    if (!read_mem(pid, base, top - base, img)) {
        printf("[-] Error: Failed to read memory.\n");
        return 1;
    }

    generate_sdk_headers(img, out_dir);
    fix_elf(img);

    FILE* out_so = fopen((out_dir + "/libGame_dump.so").c_str(), "wb");
    if (out_so) { 
        fwrite(img.data(), 1, img.size(), out_so); 
        fclose(out_so); 
        printf("[+] Success! Saved to %s\n", out_dir.c_str());
    } else {
        printf("[-] Error: Cannot write to SD card.\n");
    }

    return 0;
}
