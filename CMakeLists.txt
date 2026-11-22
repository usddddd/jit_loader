cmake_minimum_required(VERSION 3.20)
project(pe_jit_loader LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Build AsmJit as a static library (avoids DLL import/export complexity)
set(ASMJIT_STATIC ON CACHE BOOL "Build AsmJit as a static library" FORCE)

# Fetch AsmJit from GitHub
include(FetchContent)
FetchContent_Declare(
    asmjit
    GIT_REPOSITORY https://github.com/asmjit/asmjit.git
    GIT_TAG master
)
FetchContent_MakeAvailable(asmjit)

# AsmJit's headers live at <repo_root>/asmjit/.
# The include path is the repo root so #include <asmjit/core.h> resolves.
include_directories("${asmjit_SOURCE_DIR}")

# Main loader executable
add_executable(pe_jit_loader
    main.cpp
    loader_helpers.cpp
    jit_loader.cpp
)

# ASMJIT_STATIC tells the headers to skip __declspec(dllimport)
target_compile_definitions(pe_jit_loader PRIVATE ASMJIT_STATIC)

# Link the static library
target_link_libraries(pe_jit_loader PRIVATE asmjit::asmjit)

# Test DLL target (Windows only)
if(WIN32)
    add_library(test_dll SHARED test_dll.cpp)
    target_link_libraries(test_dll PRIVATE user32)
endif()
