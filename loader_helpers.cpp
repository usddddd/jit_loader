#include "loader_helpers.h"
#include "pe_defs.h"

#include <cstring>
#include <cstdio>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

using namespace pe;

// ── Internal helpers ───────────────────────────────────────────

static const NtHeaders64* get_nt_headers(const uint8_t* raw_pe) {
    auto* dos = reinterpret_cast<const DosHeader*>(raw_pe);
    return reinterpret_cast<const NtHeaders64*>(raw_pe + dos->e_lfanew);
}

static const SectionHeader* get_first_section(const uint8_t* raw_pe) {
    auto* nt = get_nt_headers(raw_pe);
    // Section headers start immediately after the optional header
    return reinterpret_cast<const SectionHeader*>(
        reinterpret_cast<const uint8_t*>(&nt->OptionalHeader) +
        nt->FileHeader.SizeOfOptionalHeader
    );
}

// ── copy_pe_sections ───────────────────────────────────────────
// For each section, copy SizeOfRawData bytes from the file offset
// (PointerToRawData) to the virtual address (VirtualAddress) in
// the mapped image.

void copy_pe_sections(void* image_base, const uint8_t* raw_pe) {
    auto*    nt       = get_nt_headers(raw_pe);
    auto*    sections = get_first_section(raw_pe);
    uint16_t count    = nt->FileHeader.NumberOfSections;
    auto*    base     = static_cast<uint8_t*>(image_base);

    for (uint16_t i = 0; i < count; i++) {
        const auto& sec = sections[i];
        if (sec.SizeOfRawData == 0)
            continue;

        memcpy(base + sec.VirtualAddress,
               raw_pe + sec.PointerToRawData,
               sec.SizeOfRawData);
    }
}

// ── apply_relocations ──────────────────────────────────────────
// The relocation directory is a sequence of blocks. Each block
// covers one 4 KB page and contains a list of (type, offset) pairs
// packed into uint16_t entries: upper 4 bits = type, lower 12 = offset.

void apply_relocations(void* image_base, const uint8_t* raw_pe, int64_t delta) {
    if (delta == 0)
        return;

    auto* nt = get_nt_headers(raw_pe);
    auto& dir = nt->OptionalHeader.DataDirectory[DIR_ENTRY_BASERELOC];
    if (dir.VirtualAddress == 0 || dir.Size == 0)
        return;

    auto* base  = static_cast<uint8_t*>(image_base);
    auto* block = reinterpret_cast<BaseRelocation*>(base + dir.VirtualAddress);
    auto* end   = reinterpret_cast<BaseRelocation*>(
        reinterpret_cast<uint8_t*>(block) + dir.Size
    );

    while (block < end && block->SizeOfBlock > 0) {
        uint32_t entry_count =
            (block->SizeOfBlock - sizeof(BaseRelocation)) / sizeof(uint16_t);
        auto* entries = reinterpret_cast<uint16_t*>(block + 1);

        for (uint32_t i = 0; i < entry_count; i++) {
            uint16_t type   = entries[i] >> 12;
            uint16_t offset = entries[i] & 0x0FFF;
            uint8_t* target = base + block->VirtualAddress + offset;

            switch (type) {
            case REL_BASED_ABSOLUTE:
                break;  // Padding entry — skip
            case REL_BASED_DIR64:
                *reinterpret_cast<int64_t*>(target) += delta;
                break;
            case REL_BASED_HIGHLOW:
                *reinterpret_cast<int32_t*>(target) += static_cast<int32_t>(delta);
                break;
            default:
                printf("[reloc] unsupported type %u\n", type);
                break;
            }
        }

        // Advance to next block
        block = reinterpret_cast<BaseRelocation*>(
            reinterpret_cast<uint8_t*>(block) + block->SizeOfBlock
        );
    }
}

// ── resolve_imports ────────────────────────────────────────────
// Walk the import directory (a null-terminated array of descriptors).
// For each DLL: load it, then walk INT/IAT in parallel, resolving
// each thunk by name or ordinal.

int resolve_imports(void* image_base, const uint8_t* raw_pe) {
    auto* nt = get_nt_headers(raw_pe);
    auto& dir = nt->OptionalHeader.DataDirectory[DIR_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0)
        return 1;  // No imports — that's fine

    auto* base = static_cast<uint8_t*>(image_base);
    auto* desc = reinterpret_cast<ImportDescriptor*>(base + dir.VirtualAddress);

    while (desc->Name != 0) {
        const char* dll_name = reinterpret_cast<const char*>(base + desc->Name);

        HMODULE hmod = LoadLibraryA(dll_name);
        if (!hmod) {
            printf("[import] failed to load: %s\n", dll_name);
            return 0;
        }

        // INT gives the lookup hints; IAT is where we write the addresses.
        // If OriginalFirstThunk is 0, fall back to FirstThunk (bound import edge case).
        auto* int_entry = reinterpret_cast<uint64_t*>(
            base + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk
                                             : desc->FirstThunk));
        auto* iat_entry = reinterpret_cast<uint64_t*>(base + desc->FirstThunk);

        for (; *int_entry; int_entry++, iat_entry++) {
            FARPROC addr;

            if (*int_entry & 0x8000000000000000ULL) {
                // Import by ordinal (bit 63 set)
                uint16_t ordinal = static_cast<uint16_t>(*int_entry & 0xFFFF);
                addr = GetProcAddress(hmod, MAKEINTRESOURCEA(ordinal));
            } else {
                // Import by name
                auto* hint_name = reinterpret_cast<ImportByName*>(
                    base + static_cast<uint32_t>(*int_entry));
                addr = GetProcAddress(hmod, hint_name->Name);
            }

            if (!addr) {
                printf("[import] unresolved function in %s\n", dll_name);
                return 0;
            }

            *iat_entry = reinterpret_cast<uint64_t>(addr);
        }

        desc++;
    }

    return 1;
}
