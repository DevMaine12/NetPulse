/*
 * Internal helpers shared by the NetPulse native translation units.
 * Nothing in this header is part of the public ABI.
 */

#ifndef NETPULSE_NATIVE_INTERNAL_HPP
#define NETPULSE_NATIVE_INTERNAL_HPP

#include "netpulse_native.h"

#include <cstring>

namespace np {

inline void clear_bytes(void* destination, size_t size) { std::memset(destination, 0, size); }

template <typename T>
inline void clear(T& value) {
    std::memset(&value, 0, sizeof(T));
}

/* Copies a NUL terminated text into a fixed-size buffer and always terminates
 * the result. Longer text is truncated, never left unterminated. */
inline void copy_text(char* destination, size_t capacity, const char* source) {
    if (destination == nullptr || capacity == 0) {
        return;
    }
    size_t written = 0;
    if (source != nullptr) {
        while (source[written] != '\0' && written + 1 < capacity) {
            destination[written] = source[written];
            ++written;
        }
    }
    destination[written] = '\0';
}

/* Converts a UTF-16 string to UTF-8 into a fixed-size buffer. Defined on
 * Windows in native_api.cpp; the non-Windows definition is a no-op. */
void copy_wide_text(char* destination, size_t capacity, const wchar_t* source);

inline uint8_t to_u8(size_t value) { return static_cast<uint8_t>(value > 255u ? 255u : value); }

/* Appends an unsigned decimal number to a bounded buffer without using the C
 * runtime printf family, so the library does not depend on CRT formatting. */
inline void append_unsigned(char* buffer, size_t capacity, size_t& cursor, uint64_t value) {
    char digits[24];
    size_t count = 0;
    do {
        digits[count++] = static_cast<char>('0' + static_cast<char>(value % 10u));
        value /= 10u;
    } while (value != 0u && count < sizeof(digits));
    while (count > 0 && cursor + 1 < capacity) {
        buffer[cursor++] = digits[--count];
    }
    if (capacity > 0) {
        buffer[cursor < capacity ? cursor : capacity - 1] = '\0';
    }
}

/* Tri-state conversion from a boolean with a known answer. */
inline uint8_t tri(bool value) { return value ? 1u : 0u; }

} // namespace np

#endif /* NETPULSE_NATIVE_INTERNAL_HPP */
