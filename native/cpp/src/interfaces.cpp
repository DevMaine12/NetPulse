/*
 * Network interface enumeration for the NetPulse native library.
 *
 * Windows: IP Helper API (GetAdaptersAddresses + GetIfEntry2).
 * Linux:   getifaddrs(3) plus /sys/class/net and the standard socket ioctls.
 *
 * Only values reported by the operating system are returned. A field that the
 * platform cannot report is left at its documented "unknown" marker.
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
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>

#endif

namespace np {

namespace {

#if defined(_WIN32)

constexpr ULONG kAdapterFlags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;

/* Windows reports IF_OPER_STATUS; the numeric values differ from ours. */
uint8_t map_oper_status(IF_OPER_STATUS status) {
    switch (status) {
    case IfOperStatusUp:
        return NP_LINK_UP;
    case IfOperStatusDown:
        return NP_LINK_DOWN;
    case IfOperStatusTesting:
        return NP_LINK_TESTING;
    case IfOperStatusDormant:
        return NP_LINK_DORMANT;
    case IfOperStatusNotPresent:
        return NP_LINK_NOT_PRESENT;
    case IfOperStatusLowerLayerDown:
        return NP_LINK_LOWER_LAYER_DOWN;
    default:
        return NP_LINK_UNKNOWN;
    }
}

void fill_address(const SOCKET_ADDRESS& source, uint8_t prefix_len, np_address& target) {
    clear(target);
    target.prefix_len = prefix_len;
    if (source.lpSockaddr == nullptr) {
        target.family = NP_AF_UNSPEC;
        return;
    }
    if (source.lpSockaddr->sa_family == AF_INET) {
        const auto* v4 = reinterpret_cast<const sockaddr_in*>(source.lpSockaddr);
        target.family = NP_AF_INET;
        std::memcpy(target.raw, &v4->sin_addr, 4);
        return;
    }
    if (source.lpSockaddr->sa_family == AF_INET6) {
        const auto* v6 = reinterpret_cast<const sockaddr_in6*>(source.lpSockaddr);
        target.family = NP_AF_INET6;
        target.scope_id = static_cast<uint32_t>(v6->sin6_scope_id);
        std::memcpy(target.raw, &v6->sin6_addr, 16);
        return;
    }
    target.family = NP_AF_UNSPEC;
}

/* Fetches the adapter table. Caller must HeapFree() the result. */
int32_t fetch_adapters(IP_ADAPTER_ADDRESSES** table, ULONG flags) {
    ULONG size = 16u * 1024u;
    constexpr int kAttempts = 4;
    for (int attempt = 0; attempt < kAttempts; ++attempt) {
        void* raw = HeapAlloc(GetProcessHeap(), 0, size);
        if (raw == nullptr) {
            return NP_ERR_INTERNAL;
        }
        ULONG actual = size;
        const DWORD rc = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                                              static_cast<IP_ADAPTER_ADDRESSES*>(raw), &actual);
        if (rc == NO_ERROR) {
            *table = static_cast<IP_ADAPTER_ADDRESSES*>(raw);
            return NP_OK;
        }
        HeapFree(GetProcessHeap(), 0, raw);
        if (rc == ERROR_NO_DATA) {
            *table = nullptr;
            return NP_OK;
        }
        if (rc == ERROR_BUFFER_OVERFLOW && actual > size) {
            size = actual;
            continue;
        }
        return NP_ERR_OS_CALL;
    }
    return NP_ERR_OS_CALL;
}

int32_t enumerate_windows(np_interface_list* out) {
    IP_ADAPTER_ADDRESSES* table = nullptr;
    const int32_t status = fetch_adapters(&table, kAdapterFlags);
    if (status != NP_OK) {
        return status;
    }

    uint32_t written = 0;
    uint32_t total = 0;
    for (const IP_ADAPTER_ADDRESSES* adapter = table; adapter != nullptr; adapter = adapter->Next) {
        ++total;
        if (written >= out->capacity) {
            continue;
        }
        np_interface& entry = out->items[written];
        clear(entry);
        entry.index = adapter->IfIndex != 0 ? adapter->IfIndex : adapter->Ipv6IfIndex;
        entry.if_type = adapter->IfType;
        entry.is_loopback = adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK ? 1u : 0u;
        entry.link_state = map_oper_status(adapter->OperStatus);
        entry.mtu = adapter->Mtu;
        copy_text(entry.name, sizeof(entry.name), adapter->AdapterName);
        copy_wide_text(entry.description, sizeof(entry.description), adapter->FriendlyName);

        const auto mac_len = static_cast<size_t>(adapter->PhysicalAddressLength);
        const size_t copy_len = mac_len > sizeof(entry.mac) ? sizeof(entry.mac) : mac_len;
        if (copy_len > 0) {
            std::memcpy(entry.mac, adapter->PhysicalAddress, copy_len);
            entry.mac_len = to_u8(copy_len);
        }

        /* Admin status, carrier state and link speed need the MIB row. */
        MIB_IF_ROW2 row;
        clear(row);
        row.InterfaceLuid = adapter->Luid;
        row.InterfaceIndex = adapter->IfIndex;
        if (GetIfEntry2(&row) == NO_ERROR) {
            entry.admin_up = row.AdminStatus == NET_IF_ADMIN_STATUS_UP ? 1u : 0u;
            entry.has_carrier = row.MediaConnectState == MediaConnectStateConnected ? 1u : 0u;
            entry.speed_bps = row.TransmitLinkSpeed;
            if (entry.mtu == 0) {
                entry.mtu = row.Mtu;
            }
        } else {
            entry.admin_up = NP_TRI_UNKNOWN;
            entry.has_carrier = NP_TRI_UNKNOWN;
        }

        uint32_t address_total = 0;
        uint32_t address_written = 0;
        for (const IP_ADAPTER_UNICAST_ADDRESS* address = adapter->FirstUnicastAddress; address != nullptr;
             address = address->Next) {
            ++address_total;
            if (address_written >= NP_MAX_ADDRESSES_PER_INTERFACE) {
                continue;
            }
            fill_address(address->Address, address->OnLinkPrefixLength, entry.addresses[address_written]);
            if (entry.addresses[address_written].family != NP_AF_UNSPEC) {
                ++address_written;
            }
        }
        entry.address_count = address_written;
        entry.address_total = address_total;
        ++written;
    }

    if (table != nullptr) {
        HeapFree(GetProcessHeap(), 0, table);
    }
    out->count = written;
    out->total = total;
    return NP_OK;
}

#else /* POSIX */

constexpr size_t kPathCapacity = 128;

void read_sys_value(const char* interface_name, const char* attribute, char* buffer, size_t capacity) {
    buffer[0] = '\0';
    char path[kPathCapacity];
    const int path_len = std::snprintf(path, sizeof(path), "/sys/class/net/%s/%s", interface_name, attribute);
    if (path_len <= 0 || static_cast<size_t>(path_len) >= sizeof(path)) {
        return;
    }
    const int fd = ::open(path, O_RDONLY);
    if (fd < 0) {
        return;
    }
    const ssize_t got = ::read(fd, buffer, capacity - 1);
    ::close(fd);
    if (got <= 0) {
        buffer[0] = '\0';
        return;
    }
    size_t length = static_cast<size_t>(got);
    while (length > 0 && (buffer[length - 1] == '\n' || buffer[length - 1] == '\r')) {
        --length;
    }
    buffer[length] = '\0';
}

uint8_t prefix_from_netmask(const struct sockaddr* mask) {
    if (mask == nullptr) {
        return NP_PREFIX_UNKNOWN;
    }
    if (mask->sa_family == AF_INET) {
        uint32_t bits = ntohl(reinterpret_cast<const sockaddr_in*>(mask)->sin_addr.s_addr);
        uint8_t prefix = 0;
        while ((bits & 0x80000000u) != 0u) {
            ++prefix;
            bits <<= 1;
        }
        return prefix;
    }
    if (mask->sa_family == AF_INET6) {
        const auto* v6 = reinterpret_cast<const sockaddr_in6*>(mask);
        uint8_t prefix = 0;
        bool zero_seen = false;
        for (int byte = 0; byte < 16; ++byte) {
            for (int bit = 7; bit >= 0; --bit) {
                const bool set = (v6->sin6_addr.s6_addr[byte] & (1u << bit)) != 0u;
                if (zero_seen && set) {
                    return NP_PREFIX_UNKNOWN; /* non-contiguous mask: not a prefix */
                }
                if (set) {
                    ++prefix;
                } else {
                    zero_seen = true;
                }
            }
        }
        return prefix;
    }
    return NP_PREFIX_UNKNOWN;
}

void fill_address(const struct sockaddr* source, uint8_t prefix_len, np_address& target) {
    clear(target);
    target.prefix_len = prefix_len;
    if (source == nullptr) {
        target.family = NP_AF_UNSPEC;
        return;
    }
    if (source->sa_family == AF_INET) {
        const auto* v4 = reinterpret_cast<const sockaddr_in*>(source);
        target.family = NP_AF_INET;
        std::memcpy(target.raw, &v4->sin_addr, 4);
        return;
    }
    if (source->sa_family == AF_INET6) {
        const auto* v6 = reinterpret_cast<const sockaddr_in6*>(source);
        target.family = NP_AF_INET6;
        target.scope_id = static_cast<uint32_t>(v6->sin6_scope_id);
        std::memcpy(target.raw, &v6->sin6_addr, 16);
        return;
    }
    target.family = NP_AF_UNSPEC;
}

struct interface_slot {
    char name[NP_IFNAME_CAP];
    unsigned int flags;
};

int32_t enumerate_posix(np_interface_list* out) {
    struct ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0) {
        return NP_ERR_OS_CALL;
    }

    interface_slot slots[NP_MAX_INTERFACES];
    uint32_t slot_count = 0;
    uint32_t total = 0;

    /* Pass 1: discover interface names in the order the OS reports them. */
    for (const struct ifaddrs* item = list; item != nullptr; item = item->ifa_next) {
        if (item->ifa_name == nullptr) {
            continue;
        }
        bool known = false;
        for (uint32_t i = 0; i < slot_count; ++i) {
            if (std::strcmp(slots[i].name, item->ifa_name) == 0) {
                slots[i].flags |= item->ifa_flags;
                known = true;
                break;
            }
        }
        if (known) {
            continue;
        }
        ++total;
        if (slot_count >= NP_MAX_INTERFACES) {
            continue;
        }
        clear_bytes(&slots[slot_count], sizeof(interface_slot));
        copy_text(slots[slot_count].name, sizeof(slots[slot_count].name), item->ifa_name);
        slots[slot_count].flags = item->ifa_flags;
        ++slot_count;
    }

    const int control_socket = ::socket(AF_INET, SOCK_DGRAM, 0);
    uint32_t written = slot_count < out->capacity ? slot_count : out->capacity;

    /* Pass 2: fill the interface attributes from ioctls and sysfs. */
    for (uint32_t i = 0; i < written; ++i) {
        np_interface& entry = out->items[i];
        clear(entry);
        copy_text(entry.name, sizeof(entry.name), slots[i].name);
        entry.index = ::if_nametoindex(slots[i].name);
        entry.is_loopback = (slots[i].flags & IFF_LOOPBACK) != 0u ? 1u : 0u;
        entry.admin_up = (slots[i].flags & IFF_UP) != 0u ? 1u : 0u;
        entry.has_carrier = (slots[i].flags & IFF_RUNNING) != 0u ? 1u : 0u;

        char text[64];
        read_sys_value(slots[i].name, "operstate", text, sizeof(text));
        if (std::strcmp(text, "up") == 0) {
            entry.link_state = NP_LINK_UP;
        } else if (std::strcmp(text, "down") == 0) {
            entry.link_state = NP_LINK_DOWN;
        } else if (std::strcmp(text, "dormant") == 0) {
            entry.link_state = NP_LINK_DORMANT;
        } else if (std::strcmp(text, "lowerlayerdown") == 0) {
            entry.link_state = NP_LINK_LOWER_LAYER_DOWN;
        } else if (std::strcmp(text, "notpresent") == 0) {
            entry.link_state = NP_LINK_NOT_PRESENT;
        } else if (std::strcmp(text, "testing") == 0) {
            entry.link_state = NP_LINK_TESTING;
        } else if ((slots[i].flags & IFF_UP) != 0u) {
            /* sysfs is not always mounted in containers; the flags remain valid. */
            entry.link_state = (slots[i].flags & IFF_RUNNING) != 0u ? NP_LINK_UP : NP_LINK_DOWN;
        } else {
            entry.link_state = NP_LINK_DOWN;
        }

        read_sys_value(slots[i].name, "speed", text, sizeof(text));
        if (text[0] != '\0' && text[0] != '-') {
            uint64_t mbps = 0;
            bool ok = true;
            for (size_t c = 0; text[c] != '\0' && c < 18; ++c) {
                if (text[c] < '0' || text[c] > '9') {
                    ok = false;
                    break;
                }
                mbps = mbps * 10u + static_cast<uint64_t>(text[c] - '0');
            }
            if (ok) {
                entry.speed_bps = mbps * 1000000ull;
            }
        }

        if (control_socket >= 0) {
            struct ifreq request;
            clear(request);
            copy_text(request.ifr_name, sizeof(request.ifr_name), slots[i].name);
            if (::ioctl(control_socket, SIOCGIFMTU, &request) == 0) {
                entry.mtu = request.ifr_mtu > 0 ? static_cast<uint32_t>(request.ifr_mtu) : 0u;
            }
            clear(request);
            copy_text(request.ifr_name, sizeof(request.ifr_name), slots[i].name);
            if (::ioctl(control_socket, SIOCGIFHWADDR, &request) == 0) {
                entry.if_type = static_cast<uint32_t>(request.ifr_hwaddr.sa_family);
                if (request.ifr_hwaddr.sa_family == ARPHRD_ETHER) {
                    std::memcpy(entry.mac, request.ifr_hwaddr.sa_data, 6);
                    entry.mac_len = 6;
                }
            }
        }
    }

    /* Pass 3: attach the addresses to their interface. */
    uint32_t address_totals[NP_MAX_INTERFACES];
    clear_bytes(address_totals, sizeof(address_totals));
    for (const struct ifaddrs* item = list; item != nullptr; item = item->ifa_next) {
        if (item->ifa_name == nullptr || item->ifa_addr == nullptr) {
            continue;
        }
        const sa_family_t family = item->ifa_addr->sa_family;
        if (family != AF_INET && family != AF_INET6) {
            continue;
        }
        for (uint32_t i = 0; i < written; ++i) {
            if (std::strcmp(out->items[i].name, item->ifa_name) != 0) {
                continue;
            }
            ++address_totals[i];
            if (out->items[i].address_count >= NP_MAX_ADDRESSES_PER_INTERFACE) {
                break;
            }
            np_address& target = out->items[i].addresses[out->items[i].address_count];
            fill_address(item->ifa_addr, prefix_from_netmask(item->ifa_netmask), target);
            if (target.family != NP_AF_UNSPEC) {
                ++out->items[i].address_count;
            }
            break;
        }
    }
    for (uint32_t i = 0; i < written; ++i) {
        out->items[i].address_total = address_totals[i];
    }

    if (control_socket >= 0) {
        ::close(control_socket);
    }
    ::freeifaddrs(list);
    out->count = written;
    out->total = total;
    return NP_OK;
}

#endif /* _WIN32 */

} // namespace

} // namespace np

extern "C" int32_t np_interfaces_query(np_interface_list* out) {
    if (out == nullptr) {
        return NP_ERR_ARGUMENT;
    }
    if (out->capacity > NP_MAX_INTERFACES) {
        out->capacity = NP_MAX_INTERFACES;
    }
    if (out->capacity == 0) {
        return NP_ERR_BUFFER_TOO_SMALL;
    }
    np::clear_bytes(out->items, sizeof(out->items));
    out->count = 0;
    out->total = 0;
#if defined(_WIN32)
    return np::enumerate_windows(out);
#else
    return np::enumerate_posix(out);
#endif
}
