/* sha256.h - SHA-256 (FIPS 180-4), written for this program */
#ifndef SHA256_H
#define SHA256_H
#include <stdint.h>
struct sha256 { uint32_t h[8], blocks, used; unsigned char part[64]; };     /* up to 256 GB */
void sha256_start(struct sha256 *);
void sha256_add(struct sha256 *, const void *, uint32_t);
void sha256_hex(struct sha256 *, char hex[65]);                             /* ends it; small letters and a 0 */
#endif
