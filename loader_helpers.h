#pragma once
// loader_helpers.h — C++ functions called from JIT-generated code.
//
// These handle the complex PE operations so the generated assembly
// can focus on orchestration. All use the Microsoft x64 calling
// convention (the only one on Windows x64), making them directly
// callable from AsmJit-generated code.

#include <cstdint>

// Copy every section's raw data to its virtual address within the
// mapped image. Does NOT copy headers (the JIT code handles that).
void copy_pe_sections(void* image_base, const uint8_t* raw_pe);

// Walk the .reloc directory and patch absolute addresses.
// delta = actual_load_address - preferred_image_base
void apply_relocations(void* image_base, const uint8_t* raw_pe, int64_t delta);

// Walk the import directory, load each DLL with LoadLibraryA,
// and fill the IAT with resolved addresses via GetProcAddress.
// Returns 1 on success, 0 on failure.
int resolve_imports(void* image_base, const uint8_t* raw_pe);

// Walk the TLS callback array and invoke each one with
// DLL_PROCESS_ATTACH.  Must be called AFTER relocations so the
// VA-based AddressOfCallBacks field has been patched.
void call_tls_callbacks(void* image_base, const uint8_t* raw_pe);

// Set each section's page protection to match its Characteristics
// flags (R/W/X).  Must be called AFTER all modifications to the
// mapped image are complete (sections copied, relocations applied,
// imports resolved), since VirtualProtect will remove write access
// from read-only sections.
// Returns 1 on success, 0 if any VirtualProtect call fails.
int apply_section_protections(void* image_base, const uint8_t* raw_pe);
