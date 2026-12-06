#include "checksum.h"
uint32_t checksum_crc32_update(uint32_t previous,const void *bytes,size_t length)
{
    /* First-party reflected CRC-32, two nibble lookups per byte; stack-local
     * table avoids allocator traffic and shared initialization races. */
    uint32_t table[16];
    uint32_t value;
    const unsigned char *p=bytes;
    size_t i;
    if (!p && length) return previous; /* invalid input: fail closed, no deref */
    for (unsigned i2=0;i2<16;++i2) { uint32_t v=i2; for (unsigned bit=0;bit<4;++bit) v=(v>>1)^((v&1)?UINT32_C(0xedb88320):0); table[i2]=v; }
    value=~previous;
    for (i=0;i<length;++i) { value^=p[i]; value=(value>>4)^table[value&15]; value=(value>>4)^table[value&15]; }
    return ~value;
}
uint32_t checksum_crc32(const void *bytes,size_t length) { return checksum_crc32_update(0,bytes,length); }
