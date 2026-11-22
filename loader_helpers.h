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
