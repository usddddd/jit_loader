#pragma once
// jit_loader.h — Builds a PE loader function at runtime using AsmJit.
//
// The generated function takes a pointer to raw PE data and returns
// the base address of the loaded image (or nullptr on failure).
// PE layout details (image base, size, entry point RVA) are baked
// into the generated code as immediates at build time.

#include "pe_defs.h"
#include <asmjit/core.h>
#include <asmjit/x86.h>
#include <cstdint>

// Signature of the JIT-generated loader function
using JitLoaderFn = void* (*)(const uint8_t* raw_pe);

class JitLoaderBuilder {
public:
    JitLoaderBuilder();
    ~JitLoaderBuilder();

    // Generate a loader function specialized for the given PE.
    // Returns nullptr if code generation fails.
    JitLoaderFn build(const pe::PeInfo& info);

    // Size of the last generated code blob (bytes).
    size_t code_size() const { return code_size_; }

private:
    asmjit::JitRuntime runtime_;
    size_t code_size_ = 0;
};
