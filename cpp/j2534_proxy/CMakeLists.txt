# meru J2534 MitM shim DLL.
#
# Drop-in replacement for an OEM J2534 driver (e.g. vxdiag.dll). It exports the
# 14 SAE J2534 entry points, forwards each call to a renamed copy of the real
# driver (vxdiag_original.dll by default) and streams a structured trace of
# every PassThru message to the Rust `meru-analyzer` backend via a Windows
# Named Pipe.

if(WIN32)
    set(J2534_PROXY_NAME "j2534_proxy")
    add_library(${J2534_PROXY_NAME} SHARED
        src/dllmain.cpp
        src/forwarder.cpp
        src/wire.cpp
        src/file_tracer.cpp
        src/ioctl_dissect.cpp
        src/exports.cpp
    )
    target_include_directories(${J2534_PROXY_NAME} PUBLIC include)
    target_compile_definitions(${J2534_PROXY_NAME} PRIVATE
        # 0x0602 (Windows 8) so GetSystemTimePreciseAsFileTime is declared under MSVC.
        _WIN32_WINNT=0x0602
        NOMINMAX
        WIN32_LEAN_AND_MEAN
        _CRT_SECURE_NO_WARNINGS
    )
    set_target_properties(${J2534_PROXY_NAME} PROPERTIES
        PREFIX ""              # output name is exactly j2534_proxy.dll
        WINDOWS_EXPORT_ALL_SYMBOLS OFF
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
    )
    # Multi-config generators (Visual Studio, Ninja Multi-Config) append a
    # per-config subdir (e.g. Release/) to the output path unless each config's
    # output directory is pinned explicitly. Pin every config to the same flat
    # directory so the DLL always lands at <build>/j2534_proxy/j2534_proxy.dll
    # regardless of generator, matching scripts/build.ps1 and CI.
    foreach(cfg IN LISTS CMAKE_CONFIGURATION_TYPES)
        string(TOUPPER "${cfg}" cfg_upper)
        set_target_properties(${J2534_PROXY_NAME} PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY_${cfg_upper} "${CMAKE_CURRENT_BINARY_DIR}")
    endforeach()
    # GetProcAddress returns FARPROC; casting to a typed function pointer is
    # legitimate. The warning is harmless and avoiding it requires a layer of
    # void* gymnastics that obscures intent.
    if(NOT MSVC)
        target_compile_options(${J2534_PROXY_NAME} PRIVATE -Wno-cast-function-type)
    endif()
    target_sources(${J2534_PROXY_NAME} PRIVATE src/j2534_proxy.def)
    target_link_libraries(${J2534_PROXY_NAME} PRIVATE)
else()
    message(STATUS "cpp/j2534_proxy: skipping non-Windows build")
endif()
