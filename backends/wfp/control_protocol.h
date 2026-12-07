#ifndef PATHFLUX_CONTROL_PROTOCOL_H
#define PATHFLUX_CONTROL_PROTOCOL_H
/* Version 1: strictly read-only capability discovery. No policy or claim IOCTL. */
#define PATHFLUX_IOCTL_QUERY_INFO CTL_CODE(FILE_DEVICE_NETWORK, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)
#define PATHFLUX_CONTROL_INFO_V1_SIZE 16
#define PATHFLUX_CAP_QUERY_ONLY 1
typedef struct PATHFLUX_CONTROL_INFO_V1 {
    unsigned char magic[4]; /* PFC1 */
    unsigned char version_le[2];
    unsigned char size_le[2];
    unsigned char capabilities_le[4];
    unsigned char reserved[4];
} PATHFLUX_CONTROL_INFO_V1;
typedef char pathflux_control_size[(sizeof(PATHFLUX_CONTROL_INFO_V1) == 16) ? 1 : -1];
#endif
