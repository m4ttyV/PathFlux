#ifndef PATHFLUX_REDIRECT_CONTEXT_H
#define PATHFLUX_REDIRECT_CONTEXT_H
#include <stdint.h>
#include <stddef.h>

/* Proposed ABI only. Not a driver or authorization token implementation.
 * All integer fields are explicit byte arrays to avoid platform packing.
 * GUID arrays use Windows GUID / .NET Guid.ToByteArray byte order.
 * Original IP/port use network byte order. No pointers or credentials.
 */
#define PATHFLUX_REDIRECT_CONTEXT_V1_SIZE 80
typedef struct PATHFLUX_REDIRECT_CONTEXT_V1 {
    uint8_t magic[4];         /* ASCII PFX1 */
    uint8_t version_le[2];    /* 1 */
    uint8_t size_le[2];       /* 80 */
    uint8_t epoch[16];
    uint8_t rule_id[16];
    uint8_t flow_token[16];   /* one-use claim; must be checked via driver */
    uint8_t process_id_le[4];
    uint8_t family;           /* 4 or 6, NOT AF_INET constants */
    uint8_t protocol;         /* IPPROTO_TCP (6) */
    uint8_t port_be[2];
    uint8_t address[16];      /* IPv4 occupies first 4; remainder zero */
} PATHFLUX_REDIRECT_CONTEXT_V1;

#if defined(__cplusplus)
static_assert(sizeof(PATHFLUX_REDIRECT_CONTEXT_V1) == 80, "ABI size");
static_assert(offsetof(PATHFLUX_REDIRECT_CONTEXT_V1, process_id_le) == 56, "PID offset");
static_assert(offsetof(PATHFLUX_REDIRECT_CONTEXT_V1, address) == 64, "address offset");
#else
typedef char pathflux_abi_size[(sizeof(PATHFLUX_REDIRECT_CONTEXT_V1) == 80) ? 1 : -1];
typedef char pathflux_abi_pid[(offsetof(PATHFLUX_REDIRECT_CONTEXT_V1, process_id_le) == 56) ? 1 : -1];
typedef char pathflux_abi_address[(offsetof(PATHFLUX_REDIRECT_CONTEXT_V1, address) == 64) ? 1 : -1];
#endif
#endif
