## jit_loader

How it works

The loader is split into two layers:

JIT layer (jit_loader.cpp) — AsmJit generates a function at runtime that orchestrates the loading. PE layout values (image base, size, entry point RVA) are baked in as 64-bit immediates, so the generated code is specialized for each PE. This is a core JIT advantage: no runtime lookups for data you already know at codegen time.

Helper layer (loader_helpers.cpp) — Complex operations (section copying, relocation patching, import resolution) are written in C++ and called from the generated code via embedded function pointers. This keeps the assembly manageable while still producing a JIT-generated loader.

bash
# Configure and build (on Windows with MSVC)
Remove-Item -Path .\build\ -Recurse -Force
cmake -B build -A x64
cmake --build build --config Release

# Or with Ninja
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build

# Run it against the test DLL
build\Release\pe_jit_loader.exe build\Release\test_dll.dll

The test DLL shows a MessageBox when loaded, so you'll see a dialog pop up if loading succeeds.

What the MVP skips (next steps)

The comments in main.cpp list these, but the main things to add for a more complete loader would be per-section memory protection via VirtualProtect, TLS callback processing, delay-load imports, export directory walking (so you can call exported functions from the loaded PE), and proper cleanup with DllMain(DLL_PROCESS_DETACH) + VirtualFree. You could also move more logic into the generated assembly — the section copy loop or even relocation patching — once you're comfortable with the AsmJit patterns.

To inspect the generated code, uncomment the FileLogger lines in jit_loader.cpp — AsmJit will dump the assembly to stdout.
