#ifndef PATHFLUX_CONTROL_PROTOCOL_H
#define PATHFLUX_CONTROL_PROTOCOL_H
#include <stdint.h>
/* Version 1: strictly read-only capability discovery. No policy or claim IOCTL. */
#define PATHFLUX_IOCTL_QUERY_INFO CTL_CODE(FILE_DEVICE_NETWORK, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)
#define PATHFLUX_CONTROL_INFO_V1_SIZE 16
#define PATHFLUX_CAP_QUERY_ONLY 1
typedef struct PATHFLUX_CONTROL_INFO_V1 {
    uint8_t magic[4]; /* PFC1 */
    uint8_t version_le[2];
    uint8_t size_le[2];
    uint8_t capabilities_le[4];
    uint8_t reserved[4];
} PATHFLUX_CONTROL_INFO_V1;
typedef char pathflux_control_size[(sizeof(PATHFLUX_CONTROL_INFO_V1) == 16) ? 1 : -1];
#endif
