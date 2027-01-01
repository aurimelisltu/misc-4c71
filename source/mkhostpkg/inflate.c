/* inflate.c - see inflate.h */
#include "sys.h"
#include "inflate.h"
#define FAST 9

/* At least n bits are waiting, n <= 16. After the end of the input zeros are given and `over` is set: every loop below looks at it. */
static void need(struct inflate *z, uint32_t n)
{
	if (z->nbits >= n) return;
	if (z->in_n >= 4) {
		uint32_t w = (uint32_t)z->in[0] | (uint32_t)z->in[1] << 8 | (uint32_t)z->in[2] << 16 | (uint32_t)z->in[3] << 24, k = (31 - z->nbits) >> 3;
		z->bits |= w << z->nbits; z->in += k; z->in_n -= k; z->nbits += 8 * k;
		z->bits &= ((uint32_t)1 << z->nbits) - 1;                /* never more than 31 */
		return;
	}
	while (z->nbits < n) {
		if (!z->in_n && !z->over) { z->in = z->more(z->user, &z->in_n); if (!z->in || !z->in_n) { z->over = 1; z->in_n = 0; } }
		if (z->in_n) { z->bits |= (uint32_t)*z->in++ << z->nbits; z->in_n--; }
		z->nbits += 8;
	}
}
static void drop(struct inflate *z, uint32_t n) { z->bits >>= n; z->nbits -= n; }
static uint32_t take(struct inflate *z, uint32_t n)       /* n <= 16 */
{
	uint32_t v;
	need(z, n); v = z->bits & (((uint32_t)1 << n) - 1); drop(z, n);
	return v;
}

/* The unpacked bytes in the window go out. 0: more than the limit */
static int flush(struct inflate *z)
{
	const unsigned char *p = z->window; uint32_t left = z->at, a = z->a, b = z->b;
	if (z->at > z->limit - z->total) return 0;
	z->out(z->user, z->window, z->at);
	while (left) {
		uint32_t n = left > 5552 ? 5552 : left;              /* so many fit before the sums overflow */
		left -= n;
		while (n--) { a += *p++; b += a; }
		a %= 65521; b %= 65521;
	}
	z->a = a; z->b = b; z->total += z->at; z->at = 0;
	return 1;
}

/* -> 0: a complete code; > 0: some codes are not used; < 0: impossible */
static int build(struct inflate_code *c, const unsigned char *len, int n)
{
	uint16_t next[16], from[16]; int left = 1, i, k;
	memset(c, 0, sizeof *c);
	for (i = 0; i < n; i++) c->count[len[i]]++;
	c->count[0] = 0;
	for (i = 1; i < 16; i++) { left = left * 2 - c->count[i]; if (left < 0) return -1; }
	next[1] = from[1] = 0;
	for (i = 1; i < 15; i++) { from[i + 1] = (uint16_t)(from[i] + c->count[i]); next[i + 1] = (uint16_t)((next[i] + c->count[i]) << 1); }
	for (i = 0; i < n; i++) if ((k = len[i]) != 0) {
		uint32_t code = next[k]++, r = 0; int j;
		c->symbol[from[k]++] = (uint16_t)i;
		if (k > FAST) continue;
		for (j = 0; j < k; j++) r |= (code >> j & 1) << (k - 1 - j);
		for (; r < 1u << FAST; r += 1u << k) c->fast[r] = (uint16_t)(i << 4 | k);
	}
	return left;
}
static int symbol(struct inflate *z, const struct inflate_code *c)      /* -1: no such code */
{
	uint32_t e, first = 0, code = 0, index = 0; int k;
	need(z, 15);
	if ((e = c->fast[z->bits & ((1u << FAST) - 1)]) != 0) { drop(z, e & 15); return (int)(e >> 4); }
	for (k = 1; k < 16; k++) {
		code |= z->bits >> (k - 1) & 1;
		if (code < first + c->count[k]) { drop(z, (uint32_t)k); return c->symbol[index + code - first]; }
		index += c->count[k]; first = (first + c->count[k]) << 1; code <<= 1;
	}
	return -1;
}

static int stored(struct inflate *z)
{
	uint32_t n, m;
	drop(z, z->nbits & 7); n = take(z, 16); m = take(z, 16);
	if (z->over) return INFLATE_CUT;
	if (n != (m ^ 0xffff)) return INFLATE_DAMAGED;
	while (n) {
		if (z->nbits || !z->in_n) { z->window[z->at++] = (unsigned char)take(z, 8); n--; if (z->over) return INFLATE_CUT; }
		else {
			m = n < z->in_n ? n : z->in_n; if (m > INFLATE_WINDOW - z->at) m = INFLATE_WINDOW - z->at;
			memcpy(z->window + z->at, z->in, m); z->in += m; z->in_n -= m; z->at += m; n -= m;
		}
		if (z->at == INFLATE_WINDOW && !flush(z)) return INFLATE_TOO_LONG;
	}
	return INFLATE_GOOD;
}

static int tables(struct inflate *z)                                   /* a block with its own codes */
{
	static const unsigned char order[19] = { 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 };
	unsigned char len[286 + 30]; int nlit = (int)take(z, 5) + 257, ndist = (int)take(z, 5) + 1, n = (int)take(z, 4) + 4, i, left;
	if (nlit > 286 || ndist > 30) return INFLATE_DAMAGED;
	memset(len, 0, 19);
	for (i = 0; i < n; i++) len[order[i]] = (unsigned char)take(z, 3);
	if (build(&z->lit, len, 19) != 0) return INFLATE_DAMAGED;
	for (i = 0; i < nlit + ndist;) {
		int s = symbol(z, &z->lit), v = 0, times;
		if (z->over) return INFLATE_CUT;
		if (s < 0) return INFLATE_DAMAGED;
		if (s < 16) { len[i++] = (unsigned char)s; continue; }
		if (s == 16) { if (!i) return INFLATE_DAMAGED; v = len[i - 1]; times = 3 + (int)take(z, 2); }
		else if (s == 17) times = 3 + (int)take(z, 3);
		else times = 11 + (int)take(z, 7);
		if (i + times > nlit + ndist) return INFLATE_DAMAGED;
		while (times--) len[i++] = (unsigned char)v;
	}
	if (!len[256]) return INFLATE_DAMAGED;                          /* the block could not end */
	/* not all codes used: only allowed where there is one code, of one bit (or, for distances, none) */
	left = build(&z->lit, len, nlit);
	if (left < 0 || (left > 0 && !(z->lit.count[1] == 1 && left == 1 << 14))) return INFLATE_DAMAGED;
	left = build(&z->dist, len + nlit, ndist);
	if (left < 0 || (left > 0 && left != 1 << 15 && !(z->dist.count[1] == 1 && left == 1 << 14))) return INFLATE_DAMAGED;
	return INFLATE_GOOD;
}
static void fixed(struct inflate *z)
{
	unsigned char len[288];
	memset(len, 8, 144); memset(len + 144, 9, 112); memset(len + 256, 7, 24); memset(len + 280, 8, 8); build(&z->lit, len, 288);
	memset(len, 5, 32); build(&z->dist, len, 32);
}
static int codes(struct inflate *z)
{
	static const uint16_t base[29] = { 3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258 };
	static const unsigned char more[29] = { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0 };
	static const uint16_t dbase[30] = { 1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577 };
	for (;;) {
		int s = symbol(z, &z->lit); uint32_t n, far, from;
		if (z->over) return INFLATE_CUT;
		if (s < 0) return INFLATE_DAMAGED;
		if (s < 256) { z->window[z->at++] = (unsigned char)s; if (z->at == INFLATE_WINDOW && !flush(z)) return INFLATE_TOO_LONG; continue; }
		if (s == 256) return INFLATE_GOOD;
		if ((s -= 257) >= 29) return INFLATE_DAMAGED;
		n = base[s] + take(z, more[s]); s = symbol(z, &z->dist);
		if (s < 0 || s >= 30) return z->over ? INFLATE_CUT : INFLATE_DAMAGED;
		far = dbase[s] + take(z, s < 4 ? 0 : (uint32_t)s / 2 - 1);
		if (z->over) return INFLATE_CUT;
		if (far > z->total + z->at) return INFLATE_DAMAGED;     /* before the beginning; far is never more than the window */
		from = (z->at - far) & (INFLATE_WINDOW - 1);
		while (n) {
			uint32_t k = n, m = z->at > from ? z->at : from; unsigned char *to = z->window + z->at; const unsigned char *of = z->window + from;
			if (k > INFLATE_WINDOW - m) k = INFLATE_WINDOW - m;
			z->at += k; from = (from + k) & (INFLATE_WINDOW - 1); n -= k;
			while (k--) *to++ = *of++;
			if (z->at == INFLATE_WINDOW && !flush(z)) return INFLATE_TOO_LONG;
		}
	}
}

int inflate_zlib(struct inflate *z)
{
	uint32_t head, last, type, sum; int r;
	z->total = z->in_n = z->bits = z->nbits = z->at = z->b = 0; z->a = 1; z->over = 0; z->in = 0;
	head = take(z, 8) << 8; head |= take(z, 8);
	if (z->over) return INFLATE_CUT;
	if (head % 31 || (head >> 8 & 15) != 8 || head >> 12 > 7 || (head & 32)) return INFLATE_DAMAGED;
	do {
		last = take(z, 1); type = take(z, 2);
		if (type == 0) r = stored(z);
		else if (type == 3) r = INFLATE_DAMAGED;
		else { r = INFLATE_GOOD; if (type == 1) fixed(z); else r = tables(z); if (r == INFLATE_GOOD) r = codes(z); }
		if (z->over) r = INFLATE_CUT;
		if (r != INFLATE_GOOD) return r;
	} while (!last);
	if (!flush(z)) return INFLATE_TOO_LONG;
	drop(z, z->nbits & 7);
	sum = take(z, 8) << 24; sum |= take(z, 8) << 16; sum |= take(z, 8) << 8; sum |= take(z, 8);
	return z->over ? INFLATE_CUT : sum == (z->b << 16 | z->a) ? INFLATE_GOOD : INFLATE_SUM;
}
