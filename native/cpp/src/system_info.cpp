/*
 * System identification, route table and DNS server inspection for the
 * NetPulse native library.
 *
 * Windows: IP Helper API (GetIpForwardTable2, GetAdaptersAddresses),
 *          RtlGetVersion, GetComputerNameExW and GetNativeSystemInfo.
 * Linux:   /proc/net/route, /proc/net/ipv6_route, /etc/resolv.conf,
 *          /etc/os-release and uname(2).
 *
 * Route tables are staged in a fixed-size array and written to the caller's
 * buffer with default routes first, so that a large table can never hide the
 * default gateway from NetPulse.
 */

#include "netpulse_native.h"
#include "internal.hpp"

#if defined(_WIN32)

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>

#else

#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <sys/utsname.h>
#include <unistd.h>

#endif

namespace np {

namespace {

#if defined(_WIN32)

/* --- Windows ------------------------------------------------------------- */

void fill_address_from_sockaddr(const SOCKADDR_INET& source, np_address& target) {
    clear(target);
    if (source.si_family == AF_INET) {
        target.family = NP_AF_INET;
        std::memcpy(target.raw, &source.Ipv4.sin_addr, 4);
        return;
    }
    if (source.si_family == AF_INET6) {
        target.family = NP_AF_INET6;
        target.scope_id = static_cast<uint32_t>(source.Ipv6.sin6_scope_id);
        std::memcpy(target.raw, &source.Ipv6.sin6_addr, 16);
        return;
    }
    target.family = NP_AF_UNSPEC;
}

void write_routes(const np_route* staged, uint32_t staged_count, uint32_t total, np_route_list* out) {
    uint32_t written = 0;
    for (int pass = 0; pass < 2; ++pass) {
        const bool want_default = pass == 0;
        for (uint32_t i = 0; i < staged_count && written < out->capacity; ++i) {
            if ((staged[i].prefix_len == 0) != want_default) {
                continue;
            }
            out->items[written] = staged[i];
            ++written;
        }
    }
    out->count = written;
    out->total = total;
}

int32_t routes_windows(np_route_list* out) {
    MIB_IPFORWARD_TABLE2* table = nullptr;
    const NETIO_STATUS status = GetIpForwardTable2(AF_UNSPEC, &table);
    if (status == ERROR_NOT_FOUND) {
        out->count = 0;
        out->total = 0;
        return NP_OK;
    }
    if (status != NO_ERROR || table == nullptr) {
        return NP_ERR_OS_CALL;
    }

    np_route staged[NP_MAX_ROUTES];
    clear_bytes(staged, sizeof(staged));
    uint32_t staged_count = 0;
    uint32_t total = 0;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const MIB_IPFORWARD_ROW2& row = table->Table[i];
        ++total;
        if (staged_count >= NP_MAX_ROUTES) {
            continue;
        }
        np_route& entry = staged[staged_count];
        clear(entry);
        entry.metric = row.Metric;
        entry.interface_index = static_cast<uint32_t>(row.InterfaceIndex);
        entry.prefix_len = row.DestinationPrefix.PrefixLength;
        fill_address_from_sockaddr(row.DestinationPrefix.Prefix, entry.destination);
        entry.destination.prefix_len = row.DestinationPrefix.PrefixLength;
        fill_address_from_sockaddr(row.NextHop, entry.gateway);
        entry.family = entry.destination.family;
        ++staged_count;
    }
    FreeMibTable(table);
    write_routes(staged, staged_count, total, out);
    return NP_OK;
}

int32_t dns_windows(np_dns_list* out) {
    constexpr ULONG flags = GAA_FLAG_INCLUDE_ALL_INTERFACES | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    ULONG size = 16u * 1024u;
    IP_ADAPTER_ADDRESSES* table = nullptr;
    for (int attempt = 0; attempt < 4; ++attempt) {
        void* raw = HeapAlloc(GetProcessHeap(), 0, size);
        if (raw == nullptr) {
            return NP_ERR_INTERNAL;
        }
        ULONG actual = size;
        const DWORD rc =
            GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, static_cast<IP_ADAPTER_ADDRESSES*>(raw), &actual);
        if (rc == NO_ERROR) {
            table = static_cast<IP_ADAPTER_ADDRESSES*>(raw);
            break;
        }
        HeapFree(GetProcessHeap(), 0, raw);
        if (rc == ERROR_NO_DATA) {
            out->count = 0;
            out->total = 0;
            return NP_OK;
        }
        if (rc == ERROR_BUFFER_OVERFLOW && actual > size) {
            size = actual;
            continue;
        }
        return NP_ERR_OS_CALL;
    }
    if (table == nullptr) {
        return NP_ERR_OS_CALL;
    }

    uint32_t written = 0;
    uint32_t total = 0;
    for (const IP_ADAPTER_ADDRESSES* adapter = table; adapter != nullptr; adapter = adapter->Next) {
        /* A DNS server on an interface that is down is not reachable. */
        if (adapter->OperStatus != IfOperStatusUp) {
            continue;
        }
        for (const IP_ADAPTER_DNS_SERVER_ADDRESS* server = adapter->FirstDnsServerAddress; server != nullptr;
             server = server->Next) {
            if (server->Address.lpSockaddr == nullptr) {
                continue;
            }
            np_address candidate;
            clear(candidate);
            if (server->Address.lpSockaddr->sa_family == AF_INET) {
                const auto* v4 = reinterpret_cast<const sockaddr_in*>(server->Address.lpSockaddr);
                candidate.family = NP_AF_INET;
                std::memcpy(candidate.raw, &v4->sin_addr, 4);
            } else if (server->Address.lpSockaddr->sa_family == AF_INET6) {
                const auto* v6 = reinterpret_cast<const sockaddr_in6*>(server->Address.lpSockaddr);
                candidate.family = NP_AF_INET6;
                std::memcpy(candidate.raw, &v6->sin6_addr, 16);
            } else {
                continue;
            }
            ++total;
            bool duplicate = false;
            for (uint32_t i = 0; i < written; ++i) {
                if (out->servers[i].family == candidate.family &&
                    std::memcmp(out->servers[i].raw, candidate.raw, 16) == 0) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate || written >= out->capacity || written >= NP_MAX_DNS_SERVERS) {
                continue;
            }
            out->servers[written] = candidate;
            ++written;
        }
    }
    HeapFree(GetProcessHeap(), 0, table);
    out->count = written;
    out->total = total;
    return NP_OK;
}

int32_t system_info_windows(np_system_info* out) {
    clear(*out);

    wchar_t hostname[NP_HOSTNAME_CAP];
    clear_bytes(hostname, sizeof(hostname));
    DWORD hostname_len = static_cast<DWORD>(NP_HOSTNAME_CAP);
    if (GetComputerNameExW(ComputerNameDnsHostname, hostname, &hostname_len)) {
        copy_wide_text(out->hostname, sizeof(out->hostname), hostname);
    }

    /* GetVersionExW lies to applications without a manifest, so use the
     * documented RtlGetVersion entry point that reports the real build. */
    using rtl_get_version_fn = LONG(WINAPI*)(OSVERSIONINFOEXW*);
    OSVERSIONINFOEXW version;
    clear(version);
    version.dwOSVersionInfoSize = sizeof(version);
    bool have_version = false;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll != nullptr) {
        const auto get_version = reinterpret_cast<rtl_get_version_fn>(
            reinterpret_cast<void*>(GetProcAddress(ntdll, "RtlGetVersion")));
        if (get_version != nullptr) {
            /* RtlGetVersion fills an OSVERSIONINFOW layout; OSVERSIONINFOEXW
             * starts with that layout and reports the real build number. */
            have_version = get_version(&version) == 0;
        }
    }

    if (have_version) {
        const char* name = "Windows";
        if (version.dwMajorVersion == 10 && version.dwBuildNumber >= 22000) {
            name = "Windows 11";
        } else if (version.dwMajorVersion == 10) {
            name = "Windows 10";
        } else if (version.dwMajorVersion == 6 && version.dwMinorVersion == 3) {
            name = "Windows 8.1";
        } else if (version.dwMajorVersion == 6 && version.dwMinorVersion == 2) {
            name = "Windows 8";
        } else if (version.dwMajorVersion == 6 && version.dwMinorVersion == 1) {
            name = "Windows 7";
        }
        copy_text(out->os_name, sizeof(out->os_name), name);

        char buffer[NP_OSVERSION_CAP];
        size_t cursor = 0;
        buffer[0] = '\0';
        append_unsigned(buffer, sizeof(buffer), cursor, version.dwMajorVersion);
        if (cursor + 1 < sizeof(buffer)) {
            buffer[cursor++] = '.';
            buffer[cursor] = '\0';
        }
        append_unsigned(buffer, sizeof(buffer), cursor, version.dwMinorVersion);
        if (cursor + 1 < sizeof(buffer)) {
            buffer[cursor++] = '.';
            buffer[cursor] = '\0';
        }
        append_unsigned(buffer, sizeof(buffer), cursor, version.dwBuildNumber);
        copy_text(out->os_version, sizeof(out->os_version), buffer);
    } else {
        copy_text(out->os_name, sizeof(out->os_name), "Windows");
        copy_text(out->os_version, sizeof(out->os_version), "unknown");
    }

    SYSTEM_INFO info;
    clear(info);
    GetNativeSystemInfo(&info);
    const char* arch = "unknown";
    switch (info.wProcessorArchitecture) {
    case PROCESSOR_ARCHITECTURE_AMD64:
        arch = "x86_64";
        break;
    case PROCESSOR_ARCHITECTURE_ARM64:
        arch = "aarch64";
        break;
    case PROCESSOR_ARCHITECTURE_INTEL:
        arch = "x86";
        break;
    case PROCESSOR_ARCHITECTURE_ARM:
        arch = "arm";
        break;
    default:
        break;
    }
    copy_text(out->arch, sizeof(out->arch), arch);
    return NP_OK;
}

#else /* POSIX */

/* --- Linux --------------------------------------------------------------- */

constexpr size_t kFileCapacity = 16384;

/* Reads a whole (small) text file into `buffer`. Returns the length or -1. */
long read_text_file(const char* path, char* buffer, size_t capacity) {
    const int fd = ::open(path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    size_t used = 0;
    while (used + 1 < capacity) {
        const ssize_t got = ::read(fd, buffer + used, capacity - 1 - used);
        if (got < 0) {
            ::close(fd);
            return -1;
        }
        if (got == 0) {
            break;
        }
        used += static_cast<size_t>(got);
    }
    ::close(fd);
    buffer[used] = '\0';
    return static_cast<long>(used);
}

/* Iterates one whitespace separated field inside [*cursor, end). */
bool next_field(const char** cursor, const char* end, char* field, size_t capacity) {
    const char* position = *cursor;
    while (position < end && (*position == ' ' || *position == '\t')) {
        ++position;
    }
    if (position >= end) {
        *cursor = position;
        return false;
    }
    size_t written = 0;
    while (position < end && *position != ' ' && *position != '\t' && *position != '\n') {
        if (written + 1 < capacity) {
            field[written++] = *position;
        }
        ++position;
    }
    field[written] = '\0';
    *cursor = position;
    return true;
}

uint32_t parse_hex(const char* text, size_t length, bool* ok) {
    uint32_t value = 0;
    *ok = length > 0;
    for (size_t i = 0; i < length; ++i) {
        const char c = text[i];
        uint32_t digit = 0;
        if (c >= '0' && c <= '9') {
            digit = static_cast<uint32_t>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            digit = static_cast<uint32_t>(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            digit = static_cast<uint32_t>(c - 'A' + 10);
        } else {
            *ok = false;
            return 0;
        }
        value = (value << 4) | digit;
    }
    return value;
}

bool parse_ipv6_text(const char* text, np_address& target) {
    struct in6_addr value;
    clear(value);
    if (::inet_pton(AF_INET6, text, &value) != 1) {
        return false;
    }
    clear(target);
    target.family = NP_AF_INET6;
    std::memcpy(target.raw, &value, 16);
    return true;
}

void write_routes(const np_route* staged, uint32_t staged_count, uint32_t total, np_route_list* out) {
    uint32_t written = 0;
    for (int pass = 0; pass < 2; ++pass) {
        const bool want_default = pass == 0;
        for (uint32_t i = 0; i < staged_count && written < out->capacity; ++i) {
            if ((staged[i].prefix_len == 0) != want_default) {
                continue;
            }
            out->items[written] = staged[i];
            ++written;
        }
    }
    out->count = written;
    out->total = total;
}

int32_t routes_posix(np_route_list* out) {
    np_route staged[NP_MAX_ROUTES];
    clear_bytes(staged, sizeof(staged));
    uint32_t staged_count = 0;
    uint32_t total = 0;

    char buffer[kFileCapacity];
    const long length = read_text_file("/proc/net/route", buffer, sizeof(buffer));
    if (length > 0) {
        const char* cursor = buffer;
        const char* end = buffer + length;
        /* Skip the header line. */
        while (cursor < end && *cursor != '\n') {
            ++cursor;
        }
        while (cursor < end) {
            char iface[64];
            char destination[16];
            char gateway[16];
            char flags[16];
            char refcnt[16];
            char use[16];
            char metric[16];
            char mask[16];
            if (!next_field(&cursor, end, iface, sizeof(iface))) {
                break;
            }
            if (!next_field(&cursor, end, destination, sizeof(destination)) ||
                !next_field(&cursor, end, gateway, sizeof(gateway)) ||
                !next_field(&cursor, end, flags, sizeof(flags)) ||
                !next_field(&cursor, end, refcnt, sizeof(refcnt)) || !next_field(&cursor, end, use, sizeof(use)) ||
                !next_field(&cursor, end, metric, sizeof(metric)) || !next_field(&cursor, end, mask, sizeof(mask))) {
                break;
            }
            /* Advance to the next line. */
            while (cursor < end && *cursor != '\n') {
                ++cursor;
            }
            if (cursor < end) {
                ++cursor;
            }

            bool ok = false;
            const uint32_t dest_value = parse_hex(destination, std::strlen(destination), &ok);
            if (!ok) {
                continue;
            }
            bool mask_ok = false;
            const uint32_t mask_value = parse_hex(mask, std::strlen(mask), &mask_ok);
            if (!mask_ok) {
                continue;
            }
            bool gateway_ok = false;
            const uint32_t gateway_value = parse_hex(gateway, std::strlen(gateway), &gateway_ok);
            if (!gateway_ok) {
                continue;
            }
            bool metric_ok = false;
            const uint32_t metric_value = parse_hex(metric, std::strlen(metric), &metric_ok);

            ++total;
            if (staged_count >= NP_MAX_ROUTES) {
                continue;
            }
            np_route& entry = staged[staged_count];
            clear(entry);
            entry.family = NP_AF_INET;
            entry.metric = metric_ok ? metric_value : 0u;
            entry.interface_index = ::if_nametoindex(iface);
            copy_text(entry.interface_name, sizeof(entry.interface_name), iface);

            entry.destination.family = NP_AF_INET;
            /* /proc/net/route prints the address as hexadecimal in host order
             * where the most significant byte is the first octet. */
            entry.destination.raw[0] = static_cast<uint8_t>((dest_value >> 24) & 0xFFu);
            entry.destination.raw[1] = static_cast<uint8_t>((dest_value >> 16) & 0xFFu);
            entry.destination.raw[2] = static_cast<uint8_t>((dest_value >> 8) & 0xFFu);
            entry.destination.raw[3] = static_cast<uint8_t>(dest_value & 0xFFu);

            uint8_t prefix = 0;
            uint32_t bits = mask_value;
            while ((bits & 0x80000000u) != 0u) {
                ++prefix;
                bits <<= 1;
            }
            entry.destination.prefix_len = prefix;

            entry.gateway.family = NP_AF_INET;
            entry.gateway.raw[0] = static_cast<uint8_t>((gateway_value >> 24) & 0xFFu);
            entry.gateway.raw[1] = static_cast<uint8_t>((gateway_value >> 16) & 0xFFu);
            entry.gateway.raw[2] = static_cast<uint8_t>((gateway_value >> 8) & 0xFFu);
            entry.gateway.raw[3] = static_cast<uint8_t>(gateway_value & 0xFFu);
            ++staged_count;
        }
    }

    const long v6_length = read_text_file("/proc/net/ipv6_route", buffer, sizeof(buffer));
    if (v6_length > 0) {
        const char* cursor = buffer;
        const char* end = buffer + v6_length;
        while (cursor < end) {
            char tokens[10][40];
            bool complete = true;
            for (int i = 0; i < 10; ++i) {
                if (!next_field(&cursor, end, tokens[i], sizeof(tokens[i]))) {
                    complete = false;
                    break;
                }
            }
            while (cursor < end && *cursor != '\n') {
                ++cursor;
            }
            if (cursor < end) {
                ++cursor;
            }
            if (!complete) {
                break;
            }
            bool prefix_ok = false;
            const uint32_t prefix_value = parse_hex(tokens[1], std::strlen(tokens[1]), &prefix_ok);
            if (!prefix_ok || prefix_value > 128u) {
                continue;
            }
            if (std::strlen(tokens[0]) < 32 || std::strlen(tokens[4]) < 32) {
                continue;
            }
            ++total;
            if (staged_count >= NP_MAX_ROUTES) {
                continue;
            }
            np_route& entry = staged[staged_count];
            clear(entry);
            entry.family = NP_AF_INET6;
            entry.destination.family = NP_AF_INET6;
            entry.destination.prefix_len = static_cast<uint8_t>(prefix_value);
            for (size_t byte = 0; byte < 16; ++byte) {
                bool byte_ok = false;
                const uint32_t value = parse_hex(tokens[0] + byte * 2, 2, &byte_ok);
                entry.destination.raw[byte] = byte_ok ? static_cast<uint8_t>(value) : 0u;
            }
            entry.gateway.family = NP_AF_INET6;
            for (size_t byte = 0; byte < 16; ++byte) {
                bool byte_ok = false;
                const uint32_t value = parse_hex(tokens[4] + byte * 2, 2, &byte_ok);
                entry.gateway.raw[byte] = byte_ok ? static_cast<uint8_t>(value) : 0u;
            }
            bool metric_ok = false;
            entry.metric = parse_hex(tokens[5], std::strlen(tokens[5]), &metric_ok);
            copy_text(entry.interface_name, sizeof(entry.interface_name), tokens[9]);
            entry.interface_index = ::if_nametoindex(tokens[9]);
            ++staged_count;
        }
    }

    write_routes(staged, staged_count, total, out);
    return NP_OK;
}

int32_t dns_posix(np_dns_list* out) {
    char buffer[kFileCapacity];
    const long length = read_text_file("/etc/resolv.conf", buffer, sizeof(buffer));
    if (length <= 0) {
        return NP_ERR_UNAVAILABLE;
    }
    uint32_t written = 0;
    uint32_t total = 0;
    const char* cursor = buffer;
    const char* end = buffer + length;
    while (cursor < end) {
        const char* line_end = cursor;
        while (line_end < end && *line_end != '\n') {
            ++line_end;
        }
        /* trim leading whitespace */
        const char* position = cursor;
        while (position < line_end && (*position == ' ' || *position == '\t')) {
            ++position;
        }
        constexpr char kKeyword[] = "nameserver";
        constexpr size_t kKeywordLength = sizeof(kKeyword) - 1;
        if (static_cast<size_t>(line_end - position) > kKeywordLength &&
            std::memcmp(position, kKeyword, kKeywordLength) == 0) {
            position += kKeywordLength;
            while (position < line_end && (*position == ' ' || *position == '\t')) {
                ++position;
            }
            char text[64];
            size_t used = 0;
            while (position < line_end && *position != ' ' && *position != '\t' && *position != '#' &&
                   used + 1 < sizeof(text)) {
                text[used++] = *position++;
            }
            text[used] = '\0';
            np_address candidate;
            clear(candidate);
            if (parse_ipv6_text(text, candidate)) {
                ++total;
                bool duplicate = false;
                for (uint32_t i = 0; i < written; ++i) {
                    if (out->servers[i].family == candidate.family &&
                        std::memcmp(out->servers[i].raw, candidate.raw, 16) == 0) {
                        duplicate = true;
                        break;
                    }
                }
                if (!duplicate && written < out->capacity && written < NP_MAX_DNS_SERVERS) {
                    out->servers[written] = candidate;
                    ++written;
                }
            }
        }
        cursor = line_end < end ? line_end + 1 : end;
    }
    out->count = written;
    out->total = total;
    return NP_OK;
}

void read_os_release(char* destination, size_t capacity) {
    char buffer[kFileCapacity];
    if (read_text_file("/etc/os-release", buffer, sizeof(buffer)) <= 0) {
        return;
    }
    constexpr char kKey[] = "PRETTY_NAME=";
    constexpr size_t kKeyLength = sizeof(kKey) - 1;
    const char* cursor = buffer;
    const char* end = buffer + std::strlen(buffer);
    while (cursor < end) {
        const char* line_end = cursor;
        while (line_end < end && *line_end != '\n') {
            ++line_end;
        }
        if (static_cast<size_t>(line_end - cursor) > kKeyLength &&
            std::memcmp(cursor, kKey, kKeyLength) == 0) {
            const char* value = cursor + kKeyLength;
            const char* value_end = line_end;
            if (value < value_end && (*value == '"' || *value == '\'')) {
                const char quote = *value;
                ++value;
                if (value_end > value && *(value_end - 1) == quote) {
                    --value_end;
                }
            }
            const size_t length = static_cast<size_t>(value_end - value);
            const size_t copy_length = length + 1 < capacity ? length : capacity - 1;
            std::memcpy(destination, value, copy_length);
            destination[copy_length] = '\0';
            return;
        }
        cursor = line_end < end ? line_end + 1 : end;
    }
}

int32_t system_info_posix(np_system_info* out) {
    clear(*out);
    struct utsname info;
    clear(info);
    if (::uname(&info) == 0) {
        copy_text(out->os_version, sizeof(out->os_version), info.release);
        copy_text(out->arch, sizeof(out->arch), info.machine);
    }
    read_os_release(out->os_name, sizeof(out->os_name));
    if (out->os_name[0] == '\0') {
        copy_text(out->os_name, sizeof(out->os_name), "Linux");
    }
    char hostname[NP_HOSTNAME_CAP];
    clear_bytes(hostname, sizeof(hostname));
    if (::gethostname(hostname, sizeof(hostname) - 1) == 0) {
        copy_text(out->hostname, sizeof(out->hostname), hostname);
    }
    return NP_OK;
}

#endif /* _WIN32 */

} // namespace

} // namespace np

extern "C" int32_t np_system_info_query(np_system_info* out) {
    if (out == nullptr) {
        return NP_ERR_ARGUMENT;
    }
#if defined(_WIN32)
    return np::system_info_windows(out);
#else
    return np::system_info_posix(out);
#endif
}

extern "C" int32_t np_routes_query(np_route_list* out) {
    if (out == nullptr) {
        return NP_ERR_ARGUMENT;
    }
    if (out->capacity > NP_MAX_ROUTES) {
        out->capacity = NP_MAX_ROUTES;
    }
    if (out->capacity == 0) {
        return NP_ERR_BUFFER_TOO_SMALL;
    }
    np::clear_bytes(out->items, sizeof(out->items));
    out->count = 0;
    out->total = 0;
#if defined(_WIN32)
    return np::routes_windows(out);
#else
    return np::routes_posix(out);
#endif
}

extern "C" int32_t np_dns_servers_query(np_dns_list* out) {
    if (out == nullptr) {
        return NP_ERR_ARGUMENT;
    }
    if (out->capacity > NP_MAX_DNS_SERVERS) {
        out->capacity = NP_MAX_DNS_SERVERS;
    }
    if (out->capacity == 0) {
        return NP_ERR_BUFFER_TOO_SMALL;
    }
    np::clear_bytes(out->servers, sizeof(out->servers));
    out->count = 0;
    out->total = 0;
#if defined(_WIN32)
    return np::dns_windows(out);
#else
    return np::dns_posix(out);
#endif
}
