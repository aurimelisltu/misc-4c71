/* inflate.h - unpacks one zlib stream (RFC 1950, 1951) piece by piece. Written for this program from the two RFCs; no other code in it.
 * It takes and refuses the same streams as zlib's uncompress(): tests/fuzz_inflate.c compares the two. */
#ifndef INFLATE_H
#define INFLATE_H
#include <stdint.h>
#define INFLATE_WINDOW 32768u
enum { INFLATE_GOOD, INFLATE_DAMAGED, INFLATE_CUT, INFLATE_TOO_LONG, INFLATE_SUM };
struct inflate_code { uint16_t fast[512], count[16], symbol[288]; };
struct inflate {
	/* set by the caller */
	const unsigned char *(*more)(void *, uint32_t *n);              /* the next piece of the stream, or 0: there is no more */
	void (*out)(void *, const unsigned char *, uint32_t n);         /* takes the next unpacked bytes, at most INFLATE_WINDOW */
	void *user;
	uint32_t limit;                                                 /* more unpacked bytes than this: INFLATE_TOO_LONG; at most 1 GB */
	/* its own */
	uint32_t total;                                                 /* the unpacked bytes so far that out() was given; the whole size at the end */
	const unsigned char *in; uint32_t in_n, bits, nbits, at, a, b; int over;
	struct inflate_code lit, dist;
	unsigned char window[INFLATE_WINDOW];
};
int inflate_zlib(struct inflate *);     /* what stands behind the stream's end is not looked at */
#endif
