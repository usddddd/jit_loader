// test_dll.cpp — Minimal DLL for testing the JIT PE loader.
//
// Build with the CMake project (the test_dll target), or manually:
//
//   With CRT (simple, larger):
//     cl /LD test_dll.cpp user32.lib /Fe:test_dll.dll
//
//   Without CRT (tiny, ideal for reflective loading):
//     cl /LD /GS- test_dll.cpp user32.lib kernel32.lib ^
//        /link /nodefaultlib /entry:DllMain
//
// When loaded by the JIT loader, DllMain fires and shows a MessageBox.

#include <windows.h>

// Exported function — you can resolve this after loading with
// your own GetProcAddress-style lookup on the export directory.
extern "C" __declspec(dllexport)
int add_numbers(int a, int b) {
    return a + b;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID lpReserved) {
    switch (reason) {
    case DLL_PROCESS_ATTACH:
        MessageBoxA(NULL,
                    "Hello from a JIT-loaded DLL!",
                    "PE JIT Loader — test_dll",
                    MB_OK | MB_ICONINFORMATION);
        break;
    case DLL_PROCESS_DETACH:
        break;
    }
    return TRUE;
}
