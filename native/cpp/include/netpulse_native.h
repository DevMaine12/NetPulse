/*
 * NetPulse native interface library -- stable C ABI, version 1.
 *
 * Purpose
 * -------
 * This library owns the operating-system specific network inspection work that
 * is cheaper and clearer to express with native APIs than with Rust shims:
 *   - network interface enumeration and link information
 *   - interface hardware information (MAC address, MTU, link speed)
 *   - default route / gateway inspection
 *   - configured DNS server inspection
 *   - operating-system identification
 *
 * The library reports only values obtained from the operating system. When a
 * value is not available it sets the documented "unknown" marker instead of
 * inventing a value.
 *
 * ABI contract
 * ------------
 *  - Every function is `extern "C"` with a fixed-width return code.
 *  - No C++ exception may cross this boundary. The implementation is compiled
 *    with exceptions disabled (see CMakeLists.txt) and contains no throwing
 *    operations.
 *  - The caller owns all memory. The library never allocates memory that the
 *    caller must free, never retains pointers, and never returns a pointer to
 *    interior memory except the constant strings returned by
 *    np_version_string().
 *  - All output structures are caller-allocated and fully overwritten on
 *    success. Every list uses "capacity in, count out" semantics.
 *  - Truncation is reported, never silent: `total` holds the number of entries
 *    the operating system actually reported.
 *  - The functions are re-entrant and thread-safe: they keep no mutable global
 *    state. On Windows each thread may call them concurrently.
 *  - Structures use fixed-width integers and fixed-size character arrays so
 *    that layout does not depend on the C++ standard library or allocator.
 *    Every character buffer is NUL terminated on success.
 *
 * Error handling
 * --------------
 * Functions return 0 (NP_OK) or a negative NP_ERR_* code. A negative code
 * always means that the output structure holds no usable data. Use
 * np_status_message() to obtain a human readable explanation.
 */

#ifndef NETPULSE_NATIVE_H_INCLUDED
#define NETPULSE_NATIVE_H_INCLUDED

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* Version and capacity limits                                               */
/* ------------------------------------------------------------------------- */

#define NP_ABI_VERSION 1u

#define NP_MAX_INTERFACES 48u
#define NP_MAX_ADDRESSES_PER_INTERFACE 12u
#define NP_MAX_ROUTES 32u
#define NP_MAX_DNS_SERVERS 12u

#define NP_IFNAME_CAP 64u
#define NP_IFDESC_CAP 160u
#define NP_HOSTNAME_CAP 256u
#define NP_OSNAME_CAP 64u
#define NP_OSVERSION_CAP 128u
#define NP_ARCH_CAP 32u

/* Prefix length marker used when the operating system does not report one. */
#define NP_PREFIX_UNKNOWN 255u

/* Return codes. */
#define NP_OK 0
#define NP_ERR_ARGUMENT (-1)
#define NP_ERR_BUFFER_TOO_SMALL (-2)
#define NP_ERR_UNAVAILABLE (-3)
#define NP_ERR_PERMISSION (-4)
#define NP_ERR_OS_CALL (-5)
#define NP_ERR_ABI_MISMATCH (-6)
#define NP_ERR_INTERNAL (-7)

/* Address families. */
#define NP_AF_UNSPEC 0u
#define NP_AF_INET 1u
#define NP_AF_INET6 2u

/* Operational link states. */
#define NP_LINK_UNKNOWN 0u
#define NP_LINK_UP 1u
#define NP_LINK_DOWN 2u
#define NP_LINK_DORMANT 3u
#define NP_LINK_NOT_PRESENT 4u
#define NP_LINK_LOWER_LAYER_DOWN 5u
#define NP_LINK_TESTING 6u

/* Tri-state boolean used for values the OS may not report. */
#define NP_TRI_UNKNOWN 2u

/* ------------------------------------------------------------------------- */
/* Data structures                                                           */
/* ------------------------------------------------------------------------- */

/* One IP address in binary form. `raw` holds 4 bytes for IPv4 (the rest is
 * zero) or 16 bytes for IPv6. Text formatting is left to the caller so that
 * the canonical text form is produced by one implementation only. */
typedef struct np_address {
    uint8_t family;     /* NP_AF_* */
    uint8_t prefix_len; /* 0..32 for IPv4, 0..128 for IPv6, or NP_PREFIX_UNKNOWN */
    uint32_t scope_id;  /* IPv6 scope identifier, 0 when not applicable */
    uint8_t raw[16];
} np_address;

/* One network interface with its addresses. */
typedef struct np_interface {
    uint32_t index;      /* OS interface index (ifIndex / if_nametoindex) */
    uint32_t mtu;        /* maximum transmission unit, 0 when unknown */
    uint64_t speed_bps;  /* transmit link speed in bits per second, 0 unknown */
    uint32_t if_type;    /* raw OS interface type (IANA ifType / ARPHRD_*) */
    uint32_t address_count;
    uint32_t address_total; /* addresses the OS reported, may exceed count */
    uint8_t link_state;     /* NP_LINK_* */
    uint8_t admin_up;       /* 1 up, 0 down, NP_TRI_UNKNOWN */
    uint8_t has_carrier;    /* 1 carrier, 0 none, NP_TRI_UNKNOWN */
    uint8_t is_loopback;    /* 0 or 1 */
    uint8_t mac_len;        /* 0 when the interface has no MAC address */
    uint8_t reserved0[3];
    uint8_t mac[8];
    char name[NP_IFNAME_CAP];        /* OS interface name / adapter GUID name */
    char description[NP_IFDESC_CAP]; /* friendly description, empty if none */
    np_address addresses[NP_MAX_ADDRESSES_PER_INTERFACE];
} np_interface;

typedef struct np_interface_list {
    uint32_t capacity; /* set by caller to NP_MAX_INTERFACES */
    uint32_t count;    /* written by the library */
    uint32_t total;    /* reported by the OS */
    uint32_t reserved;
    np_interface items[NP_MAX_INTERFACES];
} np_interface_list;

/* One route entry. NetPulse uses the prefix length 0 entries as the default
 * routes; the other entries are kept because some systems expose several. */
typedef struct np_route {
    uint32_t metric;
    uint32_t interface_index;
    uint8_t family;
    uint8_t prefix_len;
    uint8_t reserved0[2];
    uint32_t reserved1;
    np_address destination; /* all-zero raw with prefix_len 0 for a default route */
    np_address gateway;
    char interface_name[NP_IFNAME_CAP];
} np_route;

typedef struct np_route_list {
    uint32_t capacity;
    uint32_t count;
    uint32_t total;
    uint32_t reserved;
    np_route items[NP_MAX_ROUTES];
} np_route_list;

typedef struct np_dns_list {
    uint32_t capacity;
    uint32_t count;
    uint32_t total;
    uint32_t reserved;
    np_address servers[NP_MAX_DNS_SERVERS];
} np_dns_list;

typedef struct np_system_info {
    char hostname[NP_HOSTNAME_CAP];
    char os_name[NP_OSNAME_CAP];
    char os_version[NP_OSVERSION_CAP];
    char arch[NP_ARCH_CAP];
} np_system_info;

/* ------------------------------------------------------------------------- */
/* Functions                                                                 */
/* ------------------------------------------------------------------------- */

/* Returns NP_ABI_VERSION. A caller must reject structures built against a
 * different value. */
uint32_t np_abi_version(void);

/* Returns a static, NUL terminated library version string such as "2.0.0".
 * The pointer stays valid for the lifetime of the process. */
const char* np_version_string(void);

/* Writes the explanation for `status` into `buffer` as a NUL terminated string
 * and returns the number of characters written, excluding the NUL byte. When
 * `capacity` is too small the message is truncated and the full length is
 * returned. Passing a null buffer or zero capacity returns the required
 * length. */
int32_t np_status_message(int32_t status, char* buffer, size_t capacity);

/* Fills `out` with host and operating-system identification. */
int32_t np_system_info_query(np_system_info* out);

/* Enumerates all interfaces, including those that are down. The caller sets
 * out->capacity. On success out->count entries are valid and out->total holds
 * the number of interfaces the OS reported. */
int32_t np_interfaces_query(np_interface_list* out);

/* Enumerates the route table entries the platforms expose. Default routes are
 * the entries whose destination prefix length is 0. */
int32_t np_routes_query(np_route_list* out);

/* Lists the DNS servers configured on interfaces that are operationally up. */
int32_t np_dns_servers_query(np_dns_list* out);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* NETPULSE_NATIVE_H_INCLUDED */
