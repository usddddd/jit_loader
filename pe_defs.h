#pragma once
// pe_defs.h — Minimal PE64 structure definitions for parsing.
// Self-contained: no windows.h dependency for the structures themselves.

#include <cstdint>
#include <cstddef>

namespace pe {

// ── Magic numbers ──────────────────────────────────────────────
constexpr uint16_t DOS_MAGIC           = 0x5A4D;       // 'MZ'
constexpr uint32_t NT_SIGNATURE        = 0x00004550;    // 'PE\0\0'
constexpr uint16_t MACHINE_AMD64       = 0x8664;
constexpr uint16_t OPTIONAL_HDR64_MAGIC = 0x020B;

// ── Section characteristics ────────────────────────────────────
constexpr uint32_t SCN_MEM_EXECUTE = 0x20000000;
constexpr uint32_t SCN_MEM_READ    = 0x40000000;
constexpr uint32_t SCN_MEM_WRITE   = 0x80000000;

// ── Base relocation types ──────────────────────────────────────
constexpr uint16_t REL_BASED_ABSOLUTE = 0;   // Padding — skip
constexpr uint16_t REL_BASED_HIGHLOW  = 3;   // 32-bit patch (rare in x64)
constexpr uint16_t REL_BASED_DIR64    = 10;  // 64-bit patch (the common one)

// ── Data directory indices ─────────────────────────────────────
constexpr uint32_t DIR_ENTRY_IMPORT    = 1;
constexpr uint32_t DIR_ENTRY_BASERELOC = 5;
constexpr uint32_t DIR_ENTRY_TLS       = 9;

// ── File header characteristic ─────────────────────────────────
constexpr uint16_t IMAGE_FILE_DLL = 0x2000;

// ── Structures ─────────────────────────────────────────────────
#pragma pack(push, 1)

struct DosHeader {
    uint16_t e_magic;
    uint8_t  _pad[58];      // We only need e_magic and e_lfanew
    int32_t  e_lfanew;      // Offset 0x3C: file offset to NT headers
};

struct FileHeader {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
};

struct DataDirectory {
    uint32_t VirtualAddress;
    uint32_t Size;
};

struct OptionalHeader64 {
    uint16_t Magic;
    uint8_t  MajorLinkerVersion;
    uint8_t  MinorLinkerVersion;
    uint32_t SizeOfCode;
    uint32_t SizeOfInitializedData;
    uint32_t SizeOfUninitializedData;
    uint32_t AddressOfEntryPoint;
    uint32_t BaseOfCode;
    uint64_t ImageBase;
    uint32_t SectionAlignment;
    uint32_t FileAlignment;
    uint16_t MajorOperatingSystemVersion;
    uint16_t MinorOperatingSystemVersion;
    uint16_t MajorImageVersion;
    uint16_t MinorImageVersion;
    uint16_t MajorSubsystemVersion;
    uint16_t MinorSubsystemVersion;
    uint32_t Win32VersionValue;
    uint32_t SizeOfImage;
    uint32_t SizeOfHeaders;
    uint32_t CheckSum;
    uint16_t Subsystem;
    uint16_t DllCharacteristics;
    uint64_t SizeOfStackReserve;
    uint64_t SizeOfStackCommit;
    uint64_t SizeOfHeapReserve;
    uint64_t SizeOfHeapCommit;
    uint32_t LoaderFlags;
    uint32_t NumberOfRvaAndSizes;
    DataDirectory DataDirectory[16];
};

struct NtHeaders64 {
    uint32_t        Signature;
    FileHeader      FileHeader;
    OptionalHeader64 OptionalHeader;
};

struct SectionHeader {
    char     Name[8];
    uint32_t VirtualSize;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
};

struct ImportDescriptor {
    uint32_t OriginalFirstThunk;  // RVA to INT (Import Name Table)
    uint32_t TimeDateStamp;
    uint32_t ForwarderChain;
    uint32_t Name;                // RVA to DLL name string
    uint32_t FirstThunk;          // RVA to IAT (Import Address Table)
};

struct ImportByName {
    uint16_t Hint;
    char     Name[1];  // Variable-length null-terminated string
};

struct BaseRelocation {
    uint32_t VirtualAddress;  // Page RVA
    uint32_t SizeOfBlock;     // Size of this block including header
    // Followed by uint16_t entries: (type << 12) | offset_within_page
};

// ── TLS directory (Thread Local Storage) ──────────────────────
// Located via DataDirectory[9].  The AddressOfCallBacks field is
// a VA (not RVA!) pointing to a null-terminated array of callback
// function pointers.  Relocations fix up these VAs if the image
// is loaded at a different base.
struct TlsDirectory64 {
    uint64_t StartAddressOfRawData;
    uint64_t EndAddressOfRawData;
    uint64_t AddressOfIndex;
    uint64_t AddressOfCallBacks;   // VA → null-terminated PIMAGE_TLS_CALLBACK[]
    uint32_t SizeOfZeroFill;
    uint32_t Characteristics;      // Alignment flags (upper 4 bits of 0x00F00000)
};

#pragma pack(pop)

// ── Parsed PE info ─────────────────────────────────────────────
// Everything the JIT loader builder needs, extracted from headers.
struct PeInfo {
    uint64_t image_base;        // Preferred load address
    uint32_t image_size;        // SizeOfImage — total virtual size
    uint32_t headers_size;      // SizeOfHeaders — headers + section table
    uint32_t entry_point_rva;   // AddressOfEntryPoint
    uint16_t num_sections;
    bool     has_relocations;
    bool     has_imports;
    bool     has_tls;           // TLS directory present (callbacks to invoke)
    bool     is_dll;
    bool     is_valid;          // Set to true if parsing succeeded
};

// ── Parse PE headers ───────────────────────────────────────────
inline PeInfo parse_pe(const uint8_t* data, size_t size) {
    PeInfo info{};

    if (size < sizeof(DosHeader))
        return info;

    auto* dos = reinterpret_cast<const DosHeader*>(data);
    if (dos->e_magic != DOS_MAGIC)
        return info;

    auto lfanew = static_cast<size_t>(dos->e_lfanew);
    if (lfanew + sizeof(NtHeaders64) > size)
        return info;

    auto* nt = reinterpret_cast<const NtHeaders64*>(data + lfanew);
    if (nt->Signature != NT_SIGNATURE)
        return info;
    if (nt->FileHeader.Machine != MACHINE_AMD64)
        return info;
    if (nt->OptionalHeader.Magic != OPTIONAL_HDR64_MAGIC)
        return info;

    info.image_base     = nt->OptionalHeader.ImageBase;
    info.image_size     = nt->OptionalHeader.SizeOfImage;
    info.headers_size   = nt->OptionalHeader.SizeOfHeaders;
    info.entry_point_rva = nt->OptionalHeader.AddressOfEntryPoint;
    info.num_sections   = nt->FileHeader.NumberOfSections;
    info.is_dll         = (nt->FileHeader.Characteristics & IMAGE_FILE_DLL) != 0;

    if (nt->OptionalHeader.NumberOfRvaAndSizes > DIR_ENTRY_BASERELOC) {
        auto& dir = nt->OptionalHeader.DataDirectory[DIR_ENTRY_BASERELOC];
        info.has_relocations = dir.VirtualAddress != 0 && dir.Size != 0;
    }
    if (nt->OptionalHeader.NumberOfRvaAndSizes > DIR_ENTRY_IMPORT) {
        auto& dir = nt->OptionalHeader.DataDirectory[DIR_ENTRY_IMPORT];
        info.has_imports = dir.VirtualAddress != 0 && dir.Size != 0;
    }
    if (nt->OptionalHeader.NumberOfRvaAndSizes > DIR_ENTRY_TLS) {
        auto& dir = nt->OptionalHeader.DataDirectory[DIR_ENTRY_TLS];
        info.has_tls = dir.VirtualAddress != 0 && dir.Size != 0;
    }

    info.is_valid = true;
    return info;
}

} // namespace pe
