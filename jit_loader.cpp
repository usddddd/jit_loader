// jit_loader.cpp — AsmJit-based PE loader code generator.
//
// This is the core of the project.  It demonstrates how to use
// AsmJit's x86::Assembler to emit a complete function at runtime,
// including:
//   • stack frame setup (Windows x64 calling convention)
//   • embedding 64-bit immediates (addresses, constants)
//   • calling external functions through embedded pointers
//   • loops with labels for inline data copying
//   • conditional code generation (compile-time if)
//   • jumps, labels, and error-handling flow
//
// The generated function:
//   void* jit_loader(const uint8_t* raw_pe)
//
// It allocates memory, copies headers + sections, applies
// relocations, resolves imports, calls the entry point, and
// returns the base address of the loaded image.

#include "jit_loader.h"
#include "loader_helpers.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdio>
#include <cstring>

using namespace asmjit;
using namespace asmjit::x86;

// ── Utility ────────────────────────────────────────────────────
// Convert a function pointer to a uint64_t address we can embed
// as a 64-bit immediate in the generated code.
//
// On Windows x64, function pointers are 64-bit addresses.  The
// value we get is the actual function address (resolved through
// the IAT at load time), so it's valid for the entire process
// lifetime regardless of ASLR.

template <typename T>
static uint64_t fn_addr(T fn) {
    uint64_t addr = 0;
    static_assert(sizeof(fn) == sizeof(addr), "pointer size mismatch");
    memcpy(&addr, &fn, sizeof(addr));
    return addr;
}

// ── Constructor / destructor ───────────────────────────────────

JitLoaderBuilder::JitLoaderBuilder()  = default;
JitLoaderBuilder::~JitLoaderBuilder() = default;

// ── build() ────────────────────────────────────────────────────

JitLoaderFn JitLoaderBuilder::build(const pe::PeInfo& info) {

    // ┌──────────────────────────────────────────────────────┐
    // │  ASMJIT CONCEPT: CodeHolder + Assembler              │
    // │                                                      │
    // │  CodeHolder owns the buffer that receives generated   │
    // │  machine code.  It is initialized with the runtime's │
    // │  environment (architecture, OS ABI) and CPU features. │
    // │                                                      │
    // │  Assembler is the low-level emitter: every call maps  │
    // │  1:1 to an x86 instruction.  (AsmJit also offers a   │
    // │  higher-level Compiler that handles register alloc —  │
    // │  Assembler gives full control and is more educational)│
    // └──────────────────────────────────────────────────────┘

    CodeHolder code;
    Error err = code.init(Environment::host());
    if (err != Error::kOk) {
        printf("[jit] CodeHolder::init failed: %s\n",
               stringify_error(err));
        return nullptr;
    }

    Assembler a(&code);

    // Enable the built-in logger for inspecting the generated code.
    // Uncomment the next two lines to dump the assembly to stdout:
    //
    //   FileLogger logger(stdout);
    //   code.setLogger(&logger);

    // ┌──────────────────────────────────────────────────────┐
    // │  ASMJIT CONCEPT: Labels                              │
    // │                                                      │
    // │  Labels are symbolic names for code positions.  You   │
    // │  create them with newLabel() and place them at the    │
    // │  current position with bind().  Jumps to labels that  │
    // │  haven't been bound yet are automatically patched     │
    // │  when the label is eventually bound ("forward refs"). │
    // └──────────────────────────────────────────────────────┘

    Label lbl_alloc_ok     = a.new_label();
    Label lbl_skip_reloc   = a.new_label();
    Label lbl_fail         = a.new_label();
    Label lbl_epilog       = a.new_label();

    // ┌──────────────────────────────────────────────────────┐
    // │  FUNCTION PROLOGUE — Windows x64 calling convention   │
    // │                                                      │
    // │  At function entry the return address has been pushed │
    // │  by CALL, so RSP = 16n + 8 (misaligned by 8).       │
    // │                                                      │
    // │  We save callee-saved registers we'll use (RBX, RSI, │
    // │  RDI) and allocate shadow space for our callees:     │
    // │                                                      │
    // │   push rbp   → RSP = 16n      (aligned)             │
    // │   push rbx   → RSP = 16n − 8  (misaligned)          │
    // │   push rsi   → RSP = 16n − 16 (aligned)             │
    // │   push rdi   → RSP = 16n − 24 (misaligned)          │
    // │   sub rsp,40 → RSP = 16n − 64 = 16(n−4) ✓ aligned  │
    // │                                                      │
    // │  The 40 bytes = 32 (shadow space) + 8 (alignment).   │
    // │                                                      │
    // │  Register plan:                                      │
    // │   RBX = raw_pe pointer (input, preserved everywhere) │
    // │   RDI = allocated image base (set after VirtualAlloc)│
    // └──────────────────────────────────────────────────────┘

    a.push(rbp);
    a.mov(rbp, rsp);
    a.push(rbx);
    a.push(rsi);
    a.push(rdi);
    a.sub(rsp, 0x28);       // 32 shadow + 8 alignment = 40

    // Save the raw PE pointer (arrives in RCX, the first arg register)
    // into RBX, which is callee-saved and survives all calls.
    a.mov(rbx, rcx);

    // ┌──────────────────────────────────────────────────────┐
    // │  STEP 1 — Allocate memory with VirtualAlloc          │
    // │                                                      │
    // │  VirtualAlloc(lpAddress, dwSize, flAllocType, flProt)│
    // │    RCX = lpAddress    (preferred image base)         │
    // │    RDX = dwSize       (SizeOfImage)                  │
    // │    R8  = flAllocType  (MEM_COMMIT|MEM_RESERVE)       │
    // │    R9  = flProtect    (PAGE_EXECUTE_READWRITE)       │
    // │                                                      │
    // │  ASMJIT CONCEPT: Embedding immediates                │
    // │  PE info values are known at JIT-compile time, so we │
    // │  bake them straight into the generated code.  For    │
    // │  64-bit values AsmJit emits the 10-byte              │
    // │  `mov r64, imm64` encoding (REX.W + B8+rd).         │
    // │                                                      │
    // │  ASMJIT CONCEPT: Calling external functions          │
    // │  Load the function's runtime address into RAX, then  │
    // │  CALL RAX.  The address is a 64-bit immediate whose  │
    // │  value we know at JIT-compile time (it's the IAT-    │
    // │  resolved address of VirtualAlloc in this process).  │
    // └──────────────────────────────────────────────────────┘

    // Try allocating at the preferred base first
    a.mov(rcx, imm(info.image_base));   // lpAddress
    a.mov(edx, info.image_size);        // dwSize (32-bit, zero-extended)
    a.mov(r8d, 0x3000);                 // MEM_COMMIT | MEM_RESERVE
    a.mov(r9d, 0x40);                   // PAGE_EXECUTE_READWRITE

    a.mov(rax, fn_addr(&VirtualAlloc));
    a.call(rax);

    // Check result — VirtualAlloc returns NULL on failure
    a.test(rax, rax);
    a.jnz(lbl_alloc_ok);

    // Preferred base was taken — fall back to any address
    a.xor_(ecx, ecx);                  // lpAddress = NULL
    a.mov(edx, info.image_size);
    a.mov(r8d, 0x3000);
    a.mov(r9d, 0x40);
    a.mov(rax, fn_addr(&VirtualAlloc));
    a.call(rax);

    a.test(rax, rax);
    a.jz(lbl_fail);                     // Both attempts failed

    // ┌──────────────────────────────────────────────────────┐
    // │  ASMJIT CONCEPT: bind() places a label               │
    // │                                                      │
    // │  Forward jumps (jnz to a not-yet-bound label) are    │
    // │  automatically backpatched when the label is bound.  │
    // └──────────────────────────────────────────────────────┘

    a.bind(lbl_alloc_ok);
    a.mov(rdi, rax);                    // RDI = image base

    // ┌──────────────────────────────────────────────────────┐
    // │  STEP 2 — Copy PE headers (inline loop)              │
    // │                                                      │
    // │  This demonstrates loops with AsmJit: a label at the │
    // │  top, dec + jnz to loop back.  We copy headers byte- │
    // │  by-byte here for educational value; a production    │
    // │  loader would use REP MOVSB or memcpy.               │
    // │                                                      │
    // │  ASMJIT CONCEPT: Memory operands                     │
    // │  ptr(reg) → [reg]      (dereference)                 │
    // │  ptr(reg, off) → [reg + offset]                      │
    // └──────────────────────────────────────────────────────┘

    {
        Label lbl_copy_hdr = a.new_label();

        a.mov(rsi, rbx);                // RSI = source  (raw_pe)
        a.mov(r10, rdi);                // R10 = dest    (image base)
        a.mov(r11d, info.headers_size); // R11 = counter (bytes)

        a.bind(lbl_copy_hdr);
        a.mov(al, ptr(rsi));            // Load byte from [RSI]
        a.mov(ptr(r10), al);            // Store byte to  [R10]
        a.inc(rsi);
        a.inc(r10);
        a.dec(r11d);
        a.jnz(lbl_copy_hdr);           // Loop until counter hits 0
    }
    // After the loop:
    //   RBX = raw_pe  (unchanged — callee-saved)
    //   RDI = base    (unchanged — callee-saved)
    //   RSI, R10, R11 = modified (don't care)

    // ┌──────────────────────────────────────────────────────┐
    // │  STEP 3 — Copy sections (call C++ helper)            │
    // │                                                      │
    // │  The helper reads section headers from raw_pe and    │
    // │  memcpy's each section's raw data to its virtual     │
    // │  address in the mapped image.                        │
    // │                                                      │
    // │  After this call, all volatile registers (RAX, RCX,  │
    // │  RDX, R8–R11) may be clobbered.  Our values in RBX  │
    // │  and RDI are safe — they're callee-saved.            │
    // └──────────────────────────────────────────────────────┘

    a.mov(rcx, rdi);                        // arg1 = image_base
    a.mov(rdx, rbx);                        // arg2 = raw_pe
    a.mov(rax, fn_addr(&copy_pe_sections));
    a.call(rax);

    // ┌──────────────────────────────────────────────────────┐
    // │  STEP 4 — Apply base relocations                     │
    // │                                                      │
    // │  ASMJIT CONCEPT: Conditional code generation          │
    // │  Since has_relocations is known at JIT-compile time, │
    // │  we can skip emitting relocation code entirely when  │
    // │  the PE has no .reloc directory.  This is a key JIT  │
    // │  advantage: the generated code is specialized for    │
    // │  each PE, with no dead paths.                        │
    // │                                                      │
    // │  At runtime the generated code also checks whether   │
    // │  the image was actually rebased (delta == 0 → skip). │
    // └──────────────────────────────────────────────────────┘

    if (info.has_relocations) {
        // delta = actual_base (RDI) − preferred_base (immediate)
        a.mov(rsi, rdi);
        a.mov(rax, imm(info.image_base));
        a.sub(rsi, rax);                    // RSI = delta
        a.jz(lbl_skip_reloc);              // No rebasing needed

        // apply_relocations(image_base, raw_pe, delta)
        a.mov(rcx, rdi);                   // arg1
        a.mov(rdx, rbx);                   // arg2
        a.mov(r8, rsi);                    // arg3 = delta
        a.mov(rax, fn_addr(&apply_relocations));
        a.call(rax);

        a.bind(lbl_skip_reloc);
    }

    // ┌──────────────────────────────────────────────────────┐
    // │  STEP 5 — Resolve imports                            │
    // └──────────────────────────────────────────────────────┘

    if (info.has_imports) {
        a.mov(rcx, rdi);                   // arg1 = image_base
        a.mov(rdx, rbx);                   // arg2 = raw_pe
        a.mov(rax, fn_addr(&resolve_imports));
        a.call(rax);

        // resolve_imports returns 1 on success, 0 on failure
        a.test(eax, eax);
        a.jz(lbl_fail);
    }

    // ┌──────────────────────────────────────────────────────┐
    // │  STEP 6 — Call TLS callbacks                         │
    // │                                                      │
    // │  The Windows loader invokes TLS callbacks BEFORE the │
    // │  entry point.  The TLS directory (DataDirectory[9])  │
    // │  contains AddressOfCallBacks — a VA pointing to a    │
    // │  null-terminated array of callback function pointers.│
    // │                                                      │
    // │  Each callback has the same signature as DllMain:    │
    // │    void NTAPI cb(PVOID hDll, DWORD reason, PVOID r)  │
    // │                                                      │
    // │  TLS callbacks are commonly used by protectors and   │
    // │  anti-debug checks.  They must run AFTER relocations │
    // │  (the VA fields in the TLS directory need patching)  │
    // │  and AFTER imports (callbacks may call imported APIs).│
    // │                                                      │
    // │  Like the relocation check, this entire block is     │
    // │  conditionally emitted at JIT-compile time — if the  │
    // │  PE has no TLS directory, zero bytes of code are     │
    // │  generated for this step.                            │
    // └──────────────────────────────────────────────────────┘

    if (info.has_tls) {
        a.mov(rcx, rdi);                       // arg1 = image_base
        a.mov(rdx, rbx);                       // arg2 = raw_pe
        a.mov(rax, fn_addr(&call_tls_callbacks));
        a.call(rax);
    }

    // ┌──────────────────────────────────────────────────────┐
    // │  STEP 7 — Apply per-section memory protections       │
    // │                                                      │
    // │  Up until now the entire image is PAGE_EXECUTE_      │
    // │  READWRITE — we needed write access to copy sections,│
    // │  apply relocations, and fill the IAT.                │
    // │                                                      │
    // │  Now we walk each section's Characteristics flags    │
    // │  and call VirtualProtect to set the final protection:│
    // │                                                      │
    // │   .text  → E+R    (PAGE_EXECUTE_READ)               │
    // │   .rdata → R      (PAGE_READONLY)                   │
    // │   .data  → R+W    (PAGE_READWRITE)                  │
    // │   .reloc → R      (PAGE_READONLY)                   │
    // │   headers → R     (PAGE_READONLY)                   │
    // │                                                      │
    // │  This matches what the real Windows loader does, and │
    // │  prevents accidental writes to code or read-only     │
    // │  data.  It's also required for DEP compliance.       │
    // │                                                      │
    // │  This MUST happen after TLS callbacks (they may need │
    // │  to write to sections that will become read-only)    │
    // │  and before the entry point.                         │
    // └──────────────────────────────────────────────────────┘

    a.mov(rcx, rdi);                           // arg1 = image_base
    a.mov(rdx, rbx);                           // arg2 = raw_pe
    a.mov(rax, fn_addr(&apply_section_protections));
    a.call(rax);

    // apply_section_protections returns 1 on success, 0 on failure
    a.test(eax, eax);
    a.jz(lbl_fail);

    // ┌──────────────────────────────────────────────────────┐
    // │  STEP 8 — Call the entry point                       │
    // │                                                      │
    // │  For DLLs:  DllMain(hinstDLL, DLL_PROCESS_ATTACH, 0)│
    // │  For EXEs:  the entry point receives no arguments    │
    // │             (the real CRT startup is more complex)   │
    // │                                                      │
    // │  Since is_dll is known at JIT-compile time, we emit  │
    // │  the right signature without a runtime branch.       │
    // │                                                      │
    // │  ASMJIT CONCEPT: Computed indirect calls             │
    // │  We compute the entry address at runtime by adding   │
    // │  the RVA (embedded immediate) to the actual base.    │
    // └──────────────────────────────────────────────────────┘

    if (info.entry_point_rva != 0) {
        if (info.is_dll) {
            a.mov(rcx, rdi);              // hinstDLL = base
            a.mov(edx, 1);                // fdwReason = DLL_PROCESS_ATTACH
            a.xor_(r8d, r8d);             // lpvReserved = NULL
        }
        // entry_point = base + entry_point_rva
        a.mov(eax, info.entry_point_rva);
        a.add(rax, rdi);
        a.call(rax);
    }

    // ── Success path ───────────────────────────────────────
    a.mov(rax, rdi);                       // return image base
    a.jmp(lbl_epilog);

    // ── Failure path ───────────────────────────────────────
    a.bind(lbl_fail);
    a.xor_(eax, eax);                      // return NULL

    // ── Epilogue ───────────────────────────────────────────
    a.bind(lbl_epilog);
    a.add(rsp, 0x28);
    a.pop(rdi);
    a.pop(rsi);
    a.pop(rbx);
    a.pop(rbp);
    a.ret();

    // ┌──────────────────────────────────────────────────────┐
    // │  ASMJIT CONCEPT: JitRuntime::add                     │
    // │                                                      │
    // │  Copies the generated code from CodeHolder into      │
    // │  executable memory managed by the JitRuntime.  The   │
    // │  returned pointer is a callable function.  The       │
    // │  runtime keeps the allocation alive until release()  │
    // │  is called or the runtime is destroyed.              │
    // └──────────────────────────────────────────────────────┘

    JitLoaderFn fn = nullptr;
    err = runtime_.add(&fn, &code);
    if (err != Error::kOk) {
        printf("[jit] runtime::add failed: %s\n",
               stringify_error(err));
        return nullptr;
    }

    code_size_ = code.code_size();
    return fn;
}
