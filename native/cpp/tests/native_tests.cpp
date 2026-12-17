/*
 * Smoke tests for the NetPulse native library.
 *
 * These tests exercise the real operating system calls. They assert on
 * invariants that must hold on every supported platform plus the documented
 * error behaviour of the C ABI. They do not assert on specific interface names
 * or addresses, because those differ per machine.
 */

#include "netpulse_native.h"

#include <cstdio>
#include <cstring>

namespace {

int g_failures = 0;
int g_checks = 0;

void check(bool condition, const char* what) {
    ++g_checks;
    if (!condition) {
        ++g_failures;
        std::printf("FAIL: %s\n", what);
    }
}

void print_status(const char* label, int32_t status) {
    char message[192];
    np_status_message(status, message, sizeof(message));
    std::printf("  %s: %d (%s)\n", label, status, message);
}

} // namespace

int main() {
    std::printf("NetPulse native library %s (ABI %u)\n", np_version_string(), np_abi_version());

    check(np_abi_version() == NP_ABI_VERSION, "ABI version matches the header");

    const char* version = np_version_string();
    check(version != nullptr && version[0] != '\0', "version string is not empty");

    /* --- status messages ------------------------------------------------- */
    {
        char message[192];
        const int32_t length = np_status_message(NP_OK, message, sizeof(message));
        check(length > 0, "status message reports a length");
        check(std::strcmp(message, "success") == 0, "NP_OK maps to a stable message");
        check(np_status_message(NP_OK, nullptr, 0) == length, "length query matches written length");

        char tiny[4];
        np_status_message(NP_ERR_OS_CALL, tiny, sizeof(tiny));
        check(std::strlen(tiny) == sizeof(tiny) - 1, "status message truncates at the buffer end");
        check(np_status_message(-999, message, sizeof(message)) > 0, "unknown status still has a message");
    }

    /* --- argument validation --------------------------------------------- */
    check(np_interfaces_query(nullptr) == NP_ERR_ARGUMENT, "null interface list is rejected");
    check(np_routes_query(nullptr) == NP_ERR_ARGUMENT, "null route list is rejected");
    check(np_dns_servers_query(nullptr) == NP_ERR_ARGUMENT, "null DNS list is rejected");
    check(np_system_info_query(nullptr) == NP_ERR_ARGUMENT, "null system info is rejected");

    /* --- system information ---------------------------------------------- */
    {
        np_system_info info;
        const int32_t status = np_system_info_query(&info);
        print_status("system info", status);
        check(status == NP_OK, "system information query succeeds");
        if (status == NP_OK) {
            check(std::strlen(info.hostname) < sizeof(info.hostname), "hostname is NUL terminated");
            check(info.os_name[0] != '\0', "OS name is reported");
            check(info.arch[0] != '\0', "architecture is reported");
            std::printf("  host=%s os=%s %s arch=%s\n", info.hostname, info.os_name, info.os_version, info.arch);
        }
    }

    /* --- interfaces ------------------------------------------------------ */
    {
        static np_interface_list list;
        std::memset(&list, 0, sizeof(list));
        list.capacity = NP_MAX_INTERFACES;
        const int32_t status = np_interfaces_query(&list);
        print_status("interfaces", status);
        check(status == NP_OK, "interface enumeration succeeds");
        check(list.count >= 1, "at least the loopback interface is reported");
        check(list.total >= list.count, "total is never smaller than the written count");

        bool loopback_seen = false;
        for (uint32_t i = 0; i < list.count; ++i) {
            const np_interface& entry = list.items[i];
            check(entry.name[0] != '\0', "every interface has a name");
            check(std::memchr(entry.name, '\0', sizeof(entry.name)) != nullptr, "interface name is terminated");
            check(entry.address_count <= NP_MAX_ADDRESSES_PER_INTERFACE, "address count stays inside the array");
            check(entry.address_total >= entry.address_count, "address total covers the written addresses");
            check(entry.link_state <= NP_LINK_TESTING, "link state is a documented value");
            for (uint32_t a = 0; a < entry.address_count; ++a) {
                check(entry.addresses[a].family == NP_AF_INET || entry.addresses[a].family == NP_AF_INET6,
                      "address family is IPv4 or IPv6");
            }
            if (entry.is_loopback == 1) {
                loopback_seen = true;
            }
            std::printf("  [%u] %s mtu=%u state=%u addrs=%u mac_len=%u speed=%llu\n", entry.index, entry.name,
                        entry.mtu, static_cast<unsigned>(entry.link_state), entry.address_count,
                        static_cast<unsigned>(entry.mac_len),
                        static_cast<unsigned long long>(entry.speed_bps));
        }
        check(loopback_seen, "the loopback interface is present");

        /* Two calls must agree: the library keeps no mutable state. */
        static np_interface_list again;
        std::memset(&again, 0, sizeof(again));
        again.capacity = NP_MAX_INTERFACES;
        check(np_interfaces_query(&again) == NP_OK, "second enumeration succeeds");
        check(again.count == list.count, "enumeration is repeatable");

        /* A one-slot buffer must truncate instead of overflowing. */
        static np_interface_list single;
        std::memset(&single, 0, sizeof(single));
        single.capacity = 1;
        check(np_interfaces_query(&single) == NP_OK, "truncated enumeration still succeeds");
        check(single.count <= 1, "truncated enumeration writes at most one entry");
        check(single.total >= single.count, "truncated enumeration reports the real total");

        static np_interface_list none;
        std::memset(&none, 0, sizeof(none));
        check(np_interfaces_query(&none) == NP_ERR_BUFFER_TOO_SMALL, "zero capacity is rejected");
    }

    /* --- routes ---------------------------------------------------------- */
    {
        static np_route_list routes;
        std::memset(&routes, 0, sizeof(routes));
        routes.capacity = NP_MAX_ROUTES;
        const int32_t status = np_routes_query(&routes);
        print_status("routes", status);
        check(status == NP_OK || status == NP_ERR_UNAVAILABLE, "route query returns OK or NOT AVAILABLE");
        if (status == NP_OK) {
            check(routes.count <= NP_MAX_ROUTES, "route count respects the capacity");
            for (uint32_t i = 0; i < routes.count; ++i) {
                const np_route& entry = routes.items[i];
                check(entry.family == NP_AF_INET || entry.family == NP_AF_INET6, "route family is valid");
                check(entry.prefix_len <= 128, "route prefix length is valid");
            }
            std::printf("  routes=%u\n", routes.count);
        }
    }

    /* --- DNS -------------------------------------------------------------- */
    {
        static np_dns_list dns;
        std::memset(&dns, 0, sizeof(dns));
        dns.capacity = NP_MAX_DNS_SERVERS;
        const int32_t status = np_dns_servers_query(&dns);
        print_status("dns", status);
        check(status == NP_OK || status == NP_ERR_UNAVAILABLE, "DNS query returns OK or NOT AVAILABLE");
        if (status == NP_OK) {
            check(dns.count <= NP_MAX_DNS_SERVERS, "DNS count respects the capacity");
            for (uint32_t i = 0; i < dns.count; ++i) {
                check(dns.servers[i].family == NP_AF_INET || dns.servers[i].family == NP_AF_INET6,
                      "DNS server family is valid");
            }
            std::printf("  dns_servers=%u\n", dns.count);
        }
    }

    std::printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
