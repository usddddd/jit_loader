cmake_minimum_required(VERSION 3.20)
project(pe_jit_loader LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Fetch AsmJit from GitHub
include(FetchContent)
FetchContent_Declare(
    asmjit
    GIT_REPOSITORY https://github.com/asmjit/asmjit.git
    GIT_TAG master
)
FetchContent_MakeAvailable(asmjit)

# Main loader executable
add_executable(pe_jit_loader
    main.cpp
    loader_helpers.cpp
    jit_loader.cpp
)
target_link_libraries(pe_jit_loader PRIVATE asmjit::asmjit)

# Test DLL target (Windows only)
if(WIN32)
    add_library(test_dll SHARED test_dll.cpp)
    target_link_libraries(test_dll PRIVATE user32)
endif()
