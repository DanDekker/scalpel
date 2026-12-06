#ifndef APP_SHELL_CHECKSUM_H
#define APP_SHELL_CHECKSUM_H
#include <stddef.h>
#include <stdint.h>
uint32_t checksum_crc32(const void *bytes, size_t length);
/* Feed the previously returned finalized CRC, starting with zero. */
uint32_t checksum_crc32_update(uint32_t previous, const void *bytes, size_t length);
#endif
