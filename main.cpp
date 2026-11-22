#include "pe_defs.h"
#include "jit_loader.h"

#include <cstdio>
#include <cstdlib>
#include <vector>

static std::vector<uint8_t> read_file(const char* path) {
    FILE* f = fopen(path, "rb");
    if (!f) return {};

    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);

    std::vector<uint8_t> buf(static_cast<size_t>(size));
    fread(buf.data(), 1, buf.size(), f);
    fclose(f);
    return buf;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printf("Usage: %s <path-to-dll>\n", argv[0]);
        printf("\nBuilds a PE loader at runtime using AsmJit and\n");
        printf("uses it to reflectively load the given DLL.\n");
        return 1;
    }

    // ── Read the PE file ───────────────────────────────────
    auto pe_data = read_file(argv[1]);
    if (pe_data.empty()) {
        printf("[!] Failed to read: %s\n", argv[1]);
        return 1;
    }
    printf("[*] Read %zu bytes from %s\n", pe_data.size(), argv[1]);

    // ── Parse PE headers ───────────────────────────────────
    pe::PeInfo info = pe::parse_pe(pe_data.data(), pe_data.size());
    if (!info.is_valid) {
        printf("[!] Not a valid PE64 file\n");
        return 1;
    }

    printf("[*] PE info:\n");
    printf("    ImageBase:       0x%llX\n", (unsigned long long)info.image_base);
    printf("    SizeOfImage:     0x%X (%u KB)\n",
           info.image_size, info.image_size / 1024);
    printf("    SizeOfHeaders:   0x%X\n", info.headers_size);
    printf("    EntryPoint RVA:  0x%X\n", info.entry_point_rva);
    printf("    Sections:        %u\n", info.num_sections);
    printf("    Is DLL:          %s\n", info.is_dll   ? "yes" : "no");
    printf("    Has relocations: %s\n", info.has_relocations ? "yes" : "no");
    printf("    Has imports:     %s\n", info.has_imports     ? "yes" : "no");

    // ── Build the JIT loader ───────────────────────────────
    printf("\n[*] Building JIT loader...\n");

    JitLoaderBuilder builder;
    JitLoaderFn loader = builder.build(info);
    if (!loader) {
        printf("[!] JIT code generation failed\n");
        return 1;
    }

    printf("[+] JIT loader ready — %zu bytes of machine code\n",
           builder.code_size());

    // ── Execute ────────────────────────────────────────────
    printf("[*] Loading PE...\n");
    void* base = loader(pe_data.data());

    if (base) {
        printf("[+] PE loaded at 0x%p\n", base);
    } else {
        printf("[-] Loading failed\n");
        return 1;
    }

    // The DLL is loaded and DllMain(DLL_PROCESS_ATTACH) has run.
    // For a production loader you'd also:
    //   • Apply per-section memory protections (VirtualProtect)
    //   • Process TLS callbacks
    //   • Handle delay-load imports
    //   • Call DllMain(DLL_PROCESS_DETACH) on unload
    //   • VirtualFree the mapped image

    printf("\n[*] Done.  Press Enter to exit...\n");
    getchar();
    return 0;
}
