# NetPulse native library (C++20)
#
# This file can be used directly (`cmake -S native/cpp -B build/native`) or as
# part of the workspace build (`cmake -S . -B build`). The Rust build script in
# crates/netpulse-native/build.rs drives the same project, so there is exactly
# one description of how the native code is compiled.

cmake_minimum_required(VERSION 3.20)
project(netpulse_native VERSION 2.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(netpulse_native STATIC
    src/interfaces.cpp
    src/system_info.cpp
    src/native_api.cpp
)
add_library(NetPulse::native ALIAS netpulse_native)

target_include_directories(netpulse_native
    PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_compile_definitions(netpulse_native PRIVATE
    NETPULSE_NATIVE_VERSION="${PROJECT_VERSION}"
)
set_target_properties(netpulse_native PROPERTIES
    OUTPUT_NAME netpulse_native
    CXX_VISIBILITY_PRESET hidden
    POSITION_INDEPENDENT_CODE ON
    LINKER_LANGUAGE CXX
)

if(MSVC)
    target_compile_options(netpulse_native PRIVATE /W4 /permissive- /utf-8 /EHs-c- /GR-)
    set_property(TARGET netpulse_native PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreadedDLL")
else()
    # Exceptions and RTTI are disabled so no throwing operation can cross the C
    # ABI boundary. The library also avoids C++ runtime allocations entirely:
    # output goes into caller-provided buffers.
    target_compile_options(netpulse_native PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-unused-parameter
        -fno-exceptions -fno-rtti
    )
endif()

if(WIN32)
    target_link_libraries(netpulse_native PUBLIC iphlpapi ws2_32)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # getifaddrs, ioctl and the /proc readers come from libc.
    target_link_libraries(netpulse_native PUBLIC m)
endif()

option(NETPULSE_BUILD_NATIVE_TESTS "Build the native library smoke tests" OFF)
if(NETPULSE_BUILD_NATIVE_TESTS)
    add_executable(netpulse_native_tests tests/native_tests.cpp)
    target_link_libraries(netpulse_native_tests PRIVATE netpulse_native)
    if(MSVC)
        target_compile_options(netpulse_native_tests PRIVATE /W4)
    else()
        target_compile_options(netpulse_native_tests PRIVATE -Wall -Wextra)
    endif()
    add_test(NAME native_tests COMMAND netpulse_native_tests)
endif()
