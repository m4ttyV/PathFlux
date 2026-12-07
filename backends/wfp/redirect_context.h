#ifndef PATHFLUX_REDIRECT_CONTEXT_H
#define PATHFLUX_REDIRECT_CONTEXT_H
/* Kernel builds must not pull the user-mode VC runtime headers. */
#if defined(PATHFLUX_WDK)
#define PATHFLUX_ABI_OFFSET(type, member) FIELD_OFFSET(type, member)
#else
#include <stddef.h>
#define PATHFLUX_ABI_OFFSET(type, member) offsetof(type, member)
#endif

/* Proposed ABI only. Not a driver or authorization token implementation.
 * All integer fields are explicit byte arrays to avoid platform packing.
 * GUID arrays use Windows GUID / .NET Guid.ToByteArray byte order.
 * Original IP/port use network byte order. No pointers or credentials.
 */
#define PATHFLUX_REDIRECT_CONTEXT_V1_SIZE 80
typedef struct PATHFLUX_REDIRECT_CONTEXT_V1 {
    unsigned char magic[4];         /* ASCII PFX1 */
    unsigned char version_le[2];    /* 1 */
    unsigned char size_le[2];       /* 80 */
    unsigned char epoch[16];
    unsigned char rule_id[16];
    unsigned char flow_token[16];   /* one-use claim; must be checked via driver */
    unsigned char process_id_le[4];
    unsigned char family;           /* 4 or 6, NOT AF_INET constants */
    unsigned char protocol;         /* IPPROTO_TCP (6) */
    unsigned char port_be[2];
    unsigned char address[16];      /* IPv4 occupies first 4; remainder zero */
} PATHFLUX_REDIRECT_CONTEXT_V1;

#if defined(PATHFLUX_WDK)
C_ASSERT(sizeof(PATHFLUX_REDIRECT_CONTEXT_V1) == 80);
C_ASSERT(PATHFLUX_ABI_OFFSET(PATHFLUX_REDIRECT_CONTEXT_V1, process_id_le) == 56);
C_ASSERT(PATHFLUX_ABI_OFFSET(PATHFLUX_REDIRECT_CONTEXT_V1, address) == 64);
#elif defined(__cplusplus)
static_assert(sizeof(PATHFLUX_REDIRECT_CONTEXT_V1) == 80, "ABI size");
static_assert(PATHFLUX_ABI_OFFSET(PATHFLUX_REDIRECT_CONTEXT_V1, process_id_le) == 56, "PID offset");
static_assert(PATHFLUX_ABI_OFFSET(PATHFLUX_REDIRECT_CONTEXT_V1, address) == 64, "address offset");
#else
typedef char pathflux_abi_size[(sizeof(PATHFLUX_REDIRECT_CONTEXT_V1) == 80) ? 1 : -1];
typedef char pathflux_abi_pid[(PATHFLUX_ABI_OFFSET(PATHFLUX_REDIRECT_CONTEXT_V1, process_id_le) == 56) ? 1 : -1];
typedef char pathflux_abi_address[(PATHFLUX_ABI_OFFSET(PATHFLUX_REDIRECT_CONTEXT_V1, address) == 64) ? 1 : -1];
#endif
#undef PATHFLUX_ABI_OFFSET
#endif
