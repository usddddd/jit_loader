## jit_loader

How it works

The loader is split into two layers:

JIT layer (jit_loader.cpp) — AsmJit generates a function at runtime that orchestrates the loading. PE layout values (image base, size, entry point RVA) are baked in as 64-bit immediates, so the generated code is specialized for each PE. 

Helper layer (loader_helpers.cpp) — Complex operations (section copying, relocation patching, import resolution) are written in C++ and called from the generated code via embedded function pointers. 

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
