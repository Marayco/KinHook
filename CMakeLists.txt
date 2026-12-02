cmake_minimum_required(VERSION 3.24)
project(xhook LANGUAGES C CXX)

add_library(xhook STATIC
    src/core/memory.cpp
    src/core/provenance.cpp
    src/core/target.cpp
    src/hooks/hook_engine.cpp
    src/hooks/hook_group.cpp
    src/hooks/iat_hook.cpp
    src/hooks/mid_hook.cpp
    src/hooks/receipt.cpp
    src/hooks/vtable_hook.cpp
    src/intervention/cursor_lease.cpp
    src/intervention/input_lease.cpp
    src/lifecycle/rundown.cpp
    third_party/zydis/amalgamated-dist/Zydis.c)
add_library(xhook::xhook ALIAS xhook)
target_compile_features(xhook PUBLIC cxx_std_17)
target_include_directories(xhook PUBLIC include PRIVATE third_party/zydis/amalgamated-dist)
target_compile_definitions(xhook PRIVATE ZYDIS_STATIC_BUILD ZYCORE_STATIC_BUILD)
target_link_libraries(xhook PRIVATE psapi user32)
set_property(TARGET xhook PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
