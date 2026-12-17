# Workspace level CMake entry point.
#
# The Rust build script compiles the native library through
# native/cpp/CMakeLists.txt. This top-level file exists so that the C++ part can
# also be built and tested on its own:
#
#   cmake -S . -B build/native -G Ninja -DNETPULSE_BUILD_NATIVE_TESTS=ON
#   cmake --build build/native
#   ctest --test-dir build/native --output-on-failure

cmake_minimum_required(VERSION 3.20)
project(NetPulse VERSION 2.0.0 LANGUAGES CXX)

# Must be called in the top-level file so that `ctest --test-dir build/native`
# finds the tests registered by native/cpp/CMakeLists.txt.
enable_testing()

add_subdirectory(native/cpp)
