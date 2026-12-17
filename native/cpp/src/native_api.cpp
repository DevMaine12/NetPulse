/*
 * NetPulse native library entry points that do not touch platform network
 * state: ABI identification, version string, status text and the Windows
 * UTF-16 to UTF-8 conversion used by the other translation units.
 */

#include "netpulse_native.h"
#include "internal.hpp"

#ifndef NETPULSE_NATIVE_VERSION
#define NETPULSE_NATIVE_VERSION "2.0.0"
#endif

#if defined(_WIN32)
#include <windows.h>
#endif

namespace np {

#if defined(_WIN32)

void copy_wide_text(char* destination, size_t capacity, const wchar_t* source) {
    if (destination == nullptr || capacity == 0) {
        return;
    }
    destination[0] = '\0';
    if (source == nullptr) {
        return;
    }
    const int written = WideCharToMultiByte(CP_UTF8, 0, source, -1, destination, static_cast<int>(capacity), nullptr,
                                            nullptr);
    if (written <= 0) {
        destination[capacity - 1] = '\0';
    }
}

#else

void copy_wide_text(char* destination, size_t capacity, const wchar_t* source) {
    (void)source;
    if (destination != nullptr && capacity > 0) {
        destination[0] = '\0';
    }
}

#endif

namespace {

const char* status_text(int32_t status) {
    switch (status) {
    case NP_OK:
        return "success";
    case NP_ERR_ARGUMENT:
        return "invalid argument passed to the native library";
    case NP_ERR_BUFFER_TOO_SMALL:
        return "output buffer is too small";
    case NP_ERR_UNAVAILABLE:
        return "the requested information is not available from this operating system";
    case NP_ERR_PERMISSION:
        return "the operating system denied access to the requested information";
    case NP_ERR_OS_CALL:
        return "an operating system call failed";
    case NP_ERR_ABI_MISMATCH:
        return "the native library ABI does not match the caller";
    case NP_ERR_INTERNAL:
        return "internal error in the native library";
    default:
        return "unknown native library status";
    }
}

} // namespace

} // namespace np

extern "C" uint32_t np_abi_version(void) { return NP_ABI_VERSION; }

extern "C" const char* np_version_string(void) { return NETPULSE_NATIVE_VERSION; }

extern "C" int32_t np_status_message(int32_t status, char* buffer, size_t capacity) {
    const char* message = np::status_text(status);
    size_t length = 0;
    while (message[length] != '\0') {
        ++length;
    }
    if (buffer == nullptr || capacity == 0) {
        return static_cast<int32_t>(length);
    }
    np::copy_text(buffer, capacity, message);
    return static_cast<int32_t>(length < capacity ? length : capacity - 1);
}
