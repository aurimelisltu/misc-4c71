/* sha256.c - SHA-256 (FIPS 180-4), written for this program */
#include "sys.h"
#include "sha256.h"
static const uint32_t K[64] = {
	0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
	0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
	0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
	0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };
#define R(x, n) ((x) >> (n) | (x) << (32 - (n)))
#define STEP(a, b, c, d, e, f, g, h, i) do { \
	uint32_t t = h + (R(e, 6) ^ R(e, 11) ^ R(e, 25)) + (g ^ (e & (f ^ g))) + K[i] + w[i]; \
	d += t; h = t + (R(a, 2) ^ R(a, 13) ^ R(a, 22)) + ((a & b) | (c & (a | b))); } while (0)

static void block(uint32_t *s, const unsigned char *p)
{
	uint32_t w[64], a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
	int i;
	for (i = 0; i < 16; i++, p += 4) w[i] = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
	for (; i < 64; i++) w[i] = w[i - 16] + w[i - 7] + (R(w[i - 15], 7) ^ R(w[i - 15], 18) ^ w[i - 15] >> 3) + (R(w[i - 2], 17) ^ R(w[i - 2], 19) ^ w[i - 2] >> 10);
	for (i = 0; i < 64; i += 8) {
		STEP(a, b, c, d, e, f, g, h, i);     STEP(h, a, b, c, d, e, f, g, i + 1); STEP(g, h, a, b, c, d, e, f, i + 2); STEP(f, g, h, a, b, c, d, e, i + 3);
		STEP(e, f, g, h, a, b, c, d, i + 4); STEP(d, e, f, g, h, a, b, c, i + 5); STEP(c, d, e, f, g, h, a, b, i + 6); STEP(b, c, d, e, f, g, h, a, i + 7);
	}
	s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

void sha256_start(struct sha256 *s)
{
	static const uint32_t first[8] = { 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 };
	memcpy(s->h, first, sizeof first); s->blocks = s->used = 0;
}

void sha256_add(struct sha256 *s, const void *data, uint32_t n)
{
	const unsigned char *p = data;
	if (s->used) {
		uint32_t k = 64 - s->used;
		if (k > n) k = n;
		memcpy(s->part + s->used, p, k); s->used += k; p += k; n -= k;
		if (s->used < 64) return;
		block(s->h, s->part); s->blocks++; s->used = 0;
	}
	for (; n >= 64; n -= 64, p += 64) { block(s->h, p); s->blocks++; }
	if (n) memcpy(s->part, p, n);
	s->used = n;
}

void sha256_hex(struct sha256 *s, char hex[65])
{
	uint32_t high = s->blocks >> 23, low = s->blocks << 9 | s->used << 3;
	int i;
	s->part[s->used++] = 0x80;
	if (s->used > 56) { memset(s->part + s->used, 0, 64 - s->used); block(s->h, s->part); s->used = 0; }
	memset(s->part + s->used, 0, 56 - s->used);
	for (i = 0; i < 4; i++) { s->part[56 + i] = (unsigned char)(high >> (24 - 8 * i)); s->part[60 + i] = (unsigned char)(low >> (24 - 8 * i)); }
	block(s->h, s->part);
	for (i = 0; i < 64; i++) hex[i] = "0123456789abcdef"[s->h[i / 8] >> (28 - 4 * (i % 8)) & 15];
	hex[64] = 0;
}
