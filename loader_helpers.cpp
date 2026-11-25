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

// ── characteristics_to_protect ─────────────────────────────────
// Map PE section characteristic flags to Windows page protection
// constants.  The PE format stores permissions as a bitmask
// (IMAGE_SCN_MEM_READ | _WRITE | _EXECUTE), while VirtualProtect
// uses enumerated constants (PAGE_READONLY, PAGE_READWRITE, etc.).
//
// This mapping table covers all 8 combinations:
//
//   E R W → PAGE_EXECUTE_READWRITE    (0x40)
//   E R   → PAGE_EXECUTE_READ         (0x20)
//   E   W → PAGE_EXECUTE_READWRITE    (0x40) *
//   E     → PAGE_EXECUTE              (0x10)
//     R W → PAGE_READWRITE            (0x04)
//     R   → PAGE_READONLY             (0x02)
//       W → PAGE_READWRITE            (0x04) *
//         → PAGE_NOACCESS             (0x01)
//
//   * Windows has PAGE_EXECUTE_WRITECOPY / PAGE_WRITECOPY but
//     those require a file mapping; we use RW/ERW as the fallback.

static DWORD characteristics_to_protect(uint32_t chars) {
    bool exec  = (chars & SCN_MEM_EXECUTE) != 0;
    bool read  = (chars & SCN_MEM_READ)    != 0;
    bool write = (chars & SCN_MEM_WRITE)   != 0;

    if (exec && write) return PAGE_EXECUTE_READWRITE;  // E+W (±R)
    if (exec && read)  return PAGE_EXECUTE_READ;        // E+R
    if (exec)          return PAGE_EXECUTE;              // E only
    if (write)         return PAGE_READWRITE;            // W (±R)
    if (read)          return PAGE_READONLY;             // R only
    return PAGE_NOACCESS;                                // nothing
}

// ── apply_section_protections ─────────────────────────────────
// After all modifications to the mapped image are complete, walk
// the section table and call VirtualProtect on each section to
// set its final page protection.  This is the last step before
// calling the entry point — once applied, read-only sections
// (like .rdata) lose write access and import tables become
// non-writable.
//
// The headers page gets PAGE_READONLY since nothing should modify
// it after loading.

int apply_section_protections(void* image_base, const uint8_t* raw_pe) {
    auto*    nt       = get_nt_headers(raw_pe);
    auto*    sections = get_first_section(raw_pe);
    uint16_t count    = nt->FileHeader.NumberOfSections;
    auto*    base     = static_cast<uint8_t*>(image_base);
    DWORD    old_prot = 0;

    // Protect the PE headers (DOS header through section table)
    if (!VirtualProtect(base, nt->OptionalHeader.SizeOfHeaders,
                        PAGE_READONLY, &old_prot)) {
        printf("[protect] failed to protect headers (err=%lu)\n",
               GetLastError());
        return 0;
    }

    // Protect each section according to its characteristics
    for (uint16_t i = 0; i < count; i++) {
        const auto& sec = sections[i];

        // VirtualSize tells us the actual mapped extent; use it
        // rather than SizeOfRawData which may be smaller (padding)
        // or larger (file alignment).
        uint32_t size = sec.VirtualSize;
        if (size == 0)
            continue;

        DWORD prot = characteristics_to_protect(sec.Characteristics);

        if (!VirtualProtect(base + sec.VirtualAddress, size,
                            prot, &old_prot)) {
            char name[9] = {};
            memcpy(name, sec.Name, 8);
            printf("[protect] VirtualProtect failed on section '%s' "
                   "(prot=0x%lX, err=%lu)\n",
                   name, prot, GetLastError());
            return 0;
        }
    }

    return 1;
}

// ── call_tls_callbacks ────────────────────────────────────────
// The TLS directory (DataDirectory[9]) contains an
// AddressOfCallBacks field — a VA pointing to a null-terminated
// array of function pointers.  Each callback has the same
// signature as DllMain:
//
//   void NTAPI TlsCallback(PVOID DllHandle, DWORD Reason, PVOID Reserved)
//
// Callbacks must be invoked AFTER relocations (the VAs in the
// TLS directory get patched by the relocation pass) and AFTER
// imports are resolved (callbacks may call imported functions).
// They run BEFORE the entry point, matching the Windows loader's
// order: TLS callbacks → DllMain/WinMain.

// Typedef matching the TLS callback signature
using TlsCallbackFn = void (__stdcall *)(void* dll_handle,
                                          uint32_t reason,
                                          void* reserved);

void call_tls_callbacks(void* image_base, const uint8_t* raw_pe) {
    auto* nt = get_nt_headers(raw_pe);

    if (nt->OptionalHeader.NumberOfRvaAndSizes <= DIR_ENTRY_TLS)
        return;

    auto& dir = nt->OptionalHeader.DataDirectory[DIR_ENTRY_TLS];
    if (dir.VirtualAddress == 0 || dir.Size == 0)
        return;

    auto* base = static_cast<uint8_t*>(image_base);
    auto* tls  = reinterpret_cast<TlsDirectory64*>(
        base + dir.VirtualAddress);

    // AddressOfCallBacks is a VA (not RVA).  After relocations
    // have been applied, this VA points to the correct location
    // within the mapped image.
    if (tls->AddressOfCallBacks == 0)
        return;

    // The callback array is a null-terminated list of function VAs
    auto** callbacks = reinterpret_cast<TlsCallbackFn*>(
        tls->AddressOfCallBacks);

    for (int i = 0; callbacks[i] != nullptr; i++) {
        printf("[tls] invoking callback %d at %p\n",
               i, reinterpret_cast<void*>(callbacks[i]));
        callbacks[i](image_base,
                     1,         // DLL_PROCESS_ATTACH
                     nullptr);  // Reserved = NULL (dynamic load)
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
