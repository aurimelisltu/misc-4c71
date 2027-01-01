/* mkhostpkg <installer .zip or .exe> <package>
 *
 * Makes the host program's update package (NBTUPDATE2) from its installer, on the head unit itself: byte for byte what
 * ../make_host_package.py makes. The installer is the zip for Python or for Windows (all there is since 2026.12.29.203), or the one
 * Windows program of the releases before. The formats and where each rule comes from: ../HOST-UPDATE.md.
 *
 * The installer is never whole in memory: its list of contents is read twice in pieces, its manifest once, then each file is read
 * in pieces that go into the package as they are and are unpacked beside it only for their size and SHA-256. No memory is asked for:
 * everything is in the fixed buffers below. The package is written beside its final name, flushed to the disk and renamed;
 * whatever goes wrong before that, the unfinished file is deleted and an older package of that name stays.
 *
 * Says on standard output:  good <SHA-256 of the package> <its size> <number of files> <version, to the end of the line>
 * or on standard error:     mkhostpkg: <one line why not>       with one of these exit codes: */
#ifndef HEAD_UNIT
#define _POSIX_C_SOURCE 200809L
#endif
#include "sys.h"
#include "inflate.h"
#include "sha256.h"
enum {
	GOOD = 0,
	E_USAGE = 2,
	E_NOT_INSTALLER = 11,           /* some other file */
	E_CUT = 12,                     /* the beginning of an installer: its end is missing */
	E_DAMAGED = 13,                 /* the installer's lists or its manifest make no sense */
	E_SUM = 14,                     /* a file in it does not unpack to the size and SHA-256 that the manifest names */
	E_REFUSED = 15,                 /* a whole installer, but not one that this program or the car takes */
	E_READ = 20,                    /* the installer cannot be read */
	E_WRITE = 21,                   /* the package cannot be written */
	E_SPACE = 22,                   /* the disk is full */
	E_STOPPED = 23                  /* by a signal */
};
/* the car's limits (the host's src/remote/update.hpp), then our own */
enum { MAX_PACKAGE = 48 << 20, MAX_FILE = 32 << 20, MAX_FILES = 200, MAX_VERSION = 80, MAX_TARGET = 599,
	MAX_TABLE = 4 << 20, MAX_MANIFEST = 256 << 10, MAX_NAME = 600, MAX_DEPTH = 16, COOKIE = 88, ZIP_END = 22, ZIP_ENTRY = 46, ZIP_HEAD = 30, BLOCK = 65535 };
/* how a file lies in the installer: not packed in an .exe; a zlib stream; in a zip: a bare deflate stream, as it is, some other way */
enum { PLAIN_IN_EXE, ZLIB, DEFLATED, STORED, OTHER };
#define RT "/var/opt/hmi/data/rw/NbtAndroidAutoRT/"
#define PLUGIN "/var/opt/hmi/data/rw/Plugins/NbtAndroidAuto/"
#define SRM "/var/opt/sys/"
#define TMP ".mkhostpkg-tmp"
typedef unsigned char u8;

struct file { const char *source, *target, *mode, *sum; uint32_t size; int has_size; uint32_t at, packed, plain, crc; int found, how; };
static struct file files[MAX_FILES];
static int nfiles;
static const char *version, *layout;
static char manifest[MAX_MANIFEST + 1];
static uint32_t manifest_n;
static u8 buf[65536];                   /* the piece of the installer that was read last */
static uint32_t buf_at, buf_n, in_size;
static int in = -1, out = -1;
static uint32_t out_n, out_all;
static struct sha256 out_sum, file_sum;
static struct inflate z;
static volatile sig_atomic_t stopped;
static char why[300];
static int bad;                         /* the first thing that went wrong */

/* ---- what went wrong */
#define fail(code, ...) (bad ? bad : (snprintf(why, sizeof why, __VA_ARGS__), bad = (code)))
static const char *shown(const char *s)         /* a name out of the installer, fit for one line */
{
	static char b[100]; size_t i;
	for (i = 0; s[i] && i < sizeof b - 1; i++) b[i] = s[i] < ' ' || s[i] > '~' ? '?' : s[i];
	b[i] = 0;
	return b;
}
static void on_signal(int n) { (void)n; stopped = 1; }
static int going(void) { return !bad && !(stopped && fail(E_STOPPED, "stopped by a signal")); }

/* ---- reading the installer */
static int load(uint32_t at, uint32_t n)        /* exactly these bytes into buf; the caller has checked that the file has them */
{
	buf_at = at; buf_n = 0;
	if (!going()) return 0;
	if (lseek(in, (long)at, SEEK_SET) < 0) return fail(E_READ, "the installer cannot be read (error %d)", errno), 0;
	while (buf_n < n) {
		long k = read(in, buf + buf_n, n - buf_n);
		if (!going()) return 0;
		if (k < 0 && errno == EINTR) continue;
		if (k <= 0) return fail(E_READ, "the installer cannot be read (error %d at byte %u)", k ? errno : 0, (unsigned)(at + buf_n)), 0;
		buf_n += (uint32_t)k;
	}
	return 1;
}
static const u8 *peek(uint32_t at, uint32_t n)   /* a few bytes, with those behind them read in advance; 0: the file has not so many, or an error */
{
	if (at > in_size || n > in_size - at) return 0;
	if (at < buf_at || at - buf_at > buf_n || n > buf_n - (at - buf_at))
		if (!load(at, in_size - at < sizeof buf ? in_size - at : (uint32_t)sizeof buf)) return 0;
	return buf + (at - buf_at);
}
static uint32_t big(const u8 *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint32_t small(const u8 *p, int n) { uint32_t v = 0; while (n--) v = v << 8 | p[n]; return v; }

/* No cookie: a PyInstaller program that lost its end, or something else? */
static int other_file(void)
{
	static const char mark[] = "PYINSTALLER_"; uint32_t at, pe, i, n; const u8 *p = peek(0, 2);
	if (bad) return bad;
	if (!in_size) return fail(E_NOT_INSTALLER, "not an installer: the file is empty");
	if (!p || p[0] != 'M' || p[1] != 'Z') return fail(E_NOT_INSTALLER, "not an installer: neither a zip nor a Windows program");
	/* a Windows program names the size of its parts */
	if (!(p = peek(0, 64))) goto cut;
	pe = small(p + 60, 4);
	if (pe > 1 << 20) return fail(E_NOT_INSTALLER, "not an installer: not a Windows program");
	if (!(p = peek(pe, 24))) goto cut;
	if (memcmp(p, "PE\0\0", 4)) return fail(E_NOT_INSTALLER, "not an installer: not a Windows program");
	n = small(p + 6, 2); at = pe + 24 + small(p + 20, 2);
	for (i = 0; i < n && i < 96; i++) {
		if (!(p = peek(at + 40 * i, 40))) goto cut;
		if ((uint64_t)small(p + 16, 4) + small(p + 20, 4) > in_size) goto cut;
	}
	/* all of the Windows program is there, so its archive is missing or never was */
	for (at = 0; at < 2u << 20; at += sizeof buf - 16) {
		n = in_size - at < sizeof buf ? in_size - at : (uint32_t)sizeof buf;
		if (!(p = peek(at, n))) return bad;
		for (i = 0; i + sizeof mark - 1 <= n; i++) if (p[i] == 'P' && !memcmp(p + i, mark, sizeof mark - 1)) goto cut;
		if (n < sizeof buf) break;
	}
	return fail(E_NOT_INSTALLER, "not an installer: another Windows program");
cut:
	return bad ? bad : fail(E_CUT, "the installer is cut off: its end is missing (%u bytes are there)", (unsigned)in_size);
}

/* ---- the list of contents. With no manifest yet: looks for the manifest; then for the manifest's files. The last one of a name counts. */
static uint32_t start, table, table_n;
static int zip;
static struct file man;
/* A zip ends with where its list is. Nothing may stand before the zip or between its list and its end: then every place in it is as it says. */
static int find_zip(void)
{
	uint32_t from = in_size > sizeof buf ? in_size - (uint32_t)sizeof buf : 0, i; const u8 *p;
	zip = 1;
	if (in_size < ZIP_END) goto cut;
	if (!(p = peek(from, in_size - from))) return bad;
	for (i = in_size - from - ZIP_END;; i--) { if (!memcmp(p + i, "PK\5\6", 4) && small(p + i + 20, 2) == in_size - from - i - ZIP_END) break; if (!i) goto cut; }
	table_n = small(p + i + 12, 4); table = small(p + i + 16, 4);
	if (table_n > MAX_TABLE || table > from + i || table_n != from + i - table) return fail(E_DAMAGED, "the installer is damaged: its end makes no sense");
	return 0;
cut:
	return bad ? bad : fail(E_CUT, "the installer is cut off: its end is missing (%u bytes are there)", (unsigned)in_size);
}
static int find_table(void)
{
	static const u8 magic[8] = { 'M','E','I',12,11,10,11,14 };
	uint32_t from = in_size > 65536 ? in_size - 65536 : 0, i, all; const u8 *p = peek(0, 4);
	if (p && !memcmp(p, "PK\3\4", 4)) return find_zip();
	if (in_size < COOKIE) return other_file();
	if (!(p = peek(from, in_size - from))) return bad;
	for (i = in_size - from - COOKIE;; i--) { if (!memcmp(p + i, magic, 8)) break; if (!i) return other_file(); }
	all = big(p + i + 8); table = big(p + i + 12); table_n = big(p + i + 16);
	if (all > from + i + COOKIE || table_n > MAX_TABLE || table > all || table_n > all - table) return fail(E_DAMAGED, "the installer is damaged: its end makes no sense");
	start = from + i + COOKIE - all; table += start;
	return 0;
}
static int same_name(const u8 *p, uint32_t n, const char *name)         /* the list's name: a \ is a /, ends at a 0 or after n */
{
	uint32_t i;
	if (n < 8 || memcmp(p, "payload", 7) || (p[7] != '/' && p[7] != '\\')) return 0;
	for (p += 8, n -= 8, i = 0; i < n && p[i]; i++) if (!name[i] || (p[i] == '\\' ? '/' : p[i]) != (u8)name[i]) return 0;
	return !name[i];
}
static int read_zip(void)                        /* its names: <one folder>/payload/<source>, or without that folder */
{
	uint32_t i = 0, n, k, all; int f;
	while (i < table_n) {
		const u8 *p = table_n - i < ZIP_ENTRY ? 0 : peek(table + i, ZIP_ENTRY);
		if (bad) return bad;
		if (!p || memcmp(p, "PK\1\2", 4)) return fail(E_DAMAGED, "the installer is damaged: its list of contents");
		n = small(p + 28, 2); all = ZIP_ENTRY + n + small(p + 30, 2) + small(p + 32, 2);
		if (all > table_n - i) return fail(E_DAMAGED, "the installer is damaged: its list of contents");
		if (n <= 2 * MAX_NAME) {
			if (!(p = peek(table + i, ZIP_ENTRY + n))) return bad;
			for (k = 0; k < n && p[ZIP_ENTRY + k] != '/'; k++) { }
			k = k == 7 && !memcmp(p + ZIP_ENTRY, "payload", 7) ? 0 : k + 1;
			for (f = 0; k < n && f < (version ? nfiles : 1); f++) {
				struct file *x = version ? files + f : &man;
				if (!same_name(p + ZIP_ENTRY + k, n - k, x->source)) continue;
				x->crc = small(p + 16, 4); x->packed = small(p + 20, 4); x->plain = small(p + 24, 4); x->at = small(p + 42, 4); x->found = 1;
				x->how = p[8] & 1 ? OTHER : small(p + 10, 2) == 8 ? DEFLATED : small(p + 10, 2) == 0 ? STORED : OTHER;
			}
		}
		i += all;
	}
	return bad;
}
static int read_table(void)
{
	uint32_t i = 0, n, k; int f;
	if (zip) return read_zip();
	while (i + 18 <= table_n) {
		const u8 *p = peek(table + i, 18);
		if (!p) return bad;
		n = big(p);
		if (n < 18 || n > table_n - i) return fail(E_DAMAGED, "the installer is damaged: its list of contents");
		k = n - 18 < MAX_NAME + 9 ? n - 18 : MAX_NAME + 9;     /* one more than "payload/" and the longest name we look for */
		if (!(p = peek(table + i, 18 + k))) return bad;
		for (f = 0; f < (version ? nfiles : 1); f++) {
			struct file *x = version ? files + f : &man;
			if (same_name(p + 18, k, x->source)) { x->at = big(p + 4); x->packed = big(p + 8); x->plain = big(p + 12); x->how = p[16] ? ZLIB : PLAIN_IN_EXE; x->found = 1; }
		}
		i += n;
	}
	return bad;
}
static int placed(struct file *x)                /* is it there, and inside the installer? its place becomes one in the file */
{
	if (!x->found) return fail(E_DAMAGED, "not in the installer: %s", shown(x->source));
	if (x->how == PLAIN_IN_EXE) return fail(E_REFUSED, "not packed in the installer: %s", shown(x->source));
	if (x->how == OTHER) return fail(E_REFUSED, "packed in a way that is not known here: %s", shown(x->source));
	if (zip) {                               /* a head of its own stands before the file */
		const u8 *p = x->at < table && table - x->at >= ZIP_HEAD ? peek(x->at, ZIP_HEAD) : 0; uint32_t n;
		if (bad) return bad;
		if (p && !memcmp(p, "PK\3\4", 4)) {
			n = ZIP_HEAD + small(p + 26, 2) + small(p + 28, 2);
			if (n <= table - x->at && x->packed <= table - x->at - n && (x->how == DEFLATED || x->packed == x->plain)) { x->at += n; return 0; }
		}
		return fail(E_DAMAGED, "the installer is damaged: the place of %s", shown(x->source));
	}
	if (x->at > in_size - start || x->packed > in_size - start - x->at) return fail(E_DAMAGED, "the installer is damaged: the place of %s", shown(x->source));
	x->at += start;
	return 0;
}

/* ---- writing the package */
static int put(const void *data, uint32_t n)
{
	const u8 *p = data;
	sha256_add(&out_sum, p, n); out_n += n;
	while (n) {
		long k;
		if (!going()) return 0;
		errno = 0; k = write(out, p, n);
		if (k < 0 && errno == EINTR) continue;
		if (k == 0 || (k < 0 && errno == ENOSPC)) return fail(E_SPACE, "no space on the disk: the package needs %u bytes", (unsigned)out_all), 0;
		if (k < 0) return fail(E_WRITE, "the package cannot be written (error %d)", errno), 0;
		p += k; n -= (uint32_t)k;
	}
	return 1;
}

/* ---- one packed file: read in pieces, into the package too if it is one of the manifest's. The package holds zlib streams. What a zip has
 * is the same without the two bytes before and the sum behind: those are given to the unpacker here (it finds the sum wrong, and has the
 * right one then), and to the package in fill(). */
struct job { uint32_t at, left; int copy, bare; };      /* bare: 0 a zlib stream; 1 the two bytes come next, 2 the file, 3 all was given */
static const u8 before[2] = { 0x78, 0x9c }, behind[4];
static const u8 *job_more(void *user, uint32_t *n)
{
	struct job *j = user; uint32_t k = j->left < sizeof buf ? j->left : (uint32_t)sizeof buf;
	if (j->bare == 1) { j->bare = 2; *n = 2; return before; }
	if (j->bare == 2 && !k) { j->bare = 3; *n = 4; return behind; }
	if (!k || !load(j->at, k) || (j->copy && !put(buf, k))) return 0;
	j->at += k; j->left -= k; *n = k;
	return buf;
}
static void job_sum(void *user, const u8 *p, uint32_t n) { (void)user; sha256_add(&file_sum, p, n); }
static void job_keep(void *user, const u8 *p, uint32_t n) { (void)user; memcpy(manifest + manifest_n, p, n); manifest_n += n; }
static int store(struct job *j)                  /* a file that a zip has as it is: a zlib stream of plain blocks */
{
	uint32_t a = 1, b = 0, i, k; u8 h[7]; int first = 2;
	z.total = 0;
	do {
		k = j->left < BLOCK ? j->left : BLOCK;
		if (k > z.limit - z.total) return INFLATE_TOO_LONG;
		h[0] = 0x78; h[1] = 0x01; h[2] = k == j->left; h[3] = (u8)k; h[4] = (u8)(k >> 8); h[5] = (u8)~k; h[6] = (u8)(~k >> 8);
		if (!load(j->at, k) || (j->copy && (!put(h + 2 - first, 5 + (uint32_t)first) || !put(buf, k)))) return INFLATE_CUT;
		for (i = 0; i < k; i++) { a += buf[i]; if (a >= 65521) a -= 65521; b += a; if (b >= 65521) b -= 65521; }
		z.out(j, buf, k); z.total += k; j->at += k; j->left -= k; first = 0;
	} while (j->left);
	z.a = a; z.b = b;
	return INFLATE_GOOD;
}
static int unpack(const struct file *f, int copy, uint32_t limit, void (*to)(void *, const u8 *, uint32_t))
{
	struct job j; u8 sum[4]; int r;
	j.at = f->at; j.left = f->packed; j.copy = copy; j.bare = f->how == DEFLATED;
	z.more = job_more; z.out = to; z.user = &j; z.limit = limit;
	if (f->how == ZLIB) {
		r = inflate_zlib(&z);
		while (copy && r == INFLATE_GOOD && j.left) { uint32_t n; if (!job_more(&j, &n)) break; }      /* bytes behind the stream belong to the package too */
		return r;
	}
	if (f->how == STORED) r = store(&j);
	else {
		if (copy && !put(before, 2)) return INFLATE_CUT;
		r = inflate_zlib(&z);
		if (r == INFLATE_GOOD || r == INFLATE_SUM) r = j.bare == 3 && !z.in_n && !z.nbits ? INFLATE_GOOD : INFLATE_DAMAGED;     /* it ended where the zip says */
	}
	sum[0] = (u8)(z.b >> 8); sum[1] = (u8)z.b; sum[2] = (u8)(z.a >> 8); sum[3] = (u8)z.a;
	return r == INFLATE_GOOD && copy && !put(sum, 4) ? INFLATE_CUT : r;
}
static uint32_t in_package(const struct file *f)  /* its bytes there */
{
	return f->how == DEFLATED ? f->packed + 6 : f->how == STORED ? f->packed + 6 + 5 * (f->packed ? (f->packed - 1) / BLOCK + 1 : 1) : f->packed;
}
static uint32_t crc32(const char *p, uint32_t n)
{
	uint32_t c = 0xffffffff; int i;
	while (n--) for (c ^= (u8)*p++, i = 0; i < 8; i++) c = c >> 1 ^ (c & 1 ? 0xedb88320 : 0);
	return ~c;
}

/* ---- the manifest: JSON, read in place. Strings end with a 0 where they stand. */
static char *js, *js_end;
static int json_bad(void) { return fail(E_DAMAGED, "the installer is damaged: its manifest, at byte %u", (unsigned)(js - manifest)); }
static int next(void) { while (js < js_end && (*js == ' ' || *js == '\n' || *js == '\r' || *js == '\t')) js++; return js < js_end ? *js : -1; }
static int eat(int c) { if (next() != c) return 0; js++; return 1; }
static int utf8(void)                            /* is the text UTF-8? */
{
	const u8 *p = (const u8 *)manifest, *e = p + manifest_n;
	while (p < e) {
		int c = *p++, n = c < 0x80 ? 0 : c >= 0xc2 && c < 0xe0 ? 1 : c >= 0xe0 && c < 0xf0 ? 2 : c >= 0xf0 && c < 0xf5 ? 3 : -1;
		if (n < 0 || n > e - p) return 0;
		if ((c == 0xe0 && *p < 0xa0) || (c == 0xf0 && *p < 0x90) || (c == 0xf4 && *p > 0x8f)) return 0;
		while (n--) if ((*p++ & 0xc0) != 0x80) return 0;
	}
	return 1;
}
static int hex4(uint32_t *v)
{
	int i;
	if (js_end - js < 4) return 0;
	for (*v = 0, i = 0; i < 4; i++) {
		int c = *js++, d = c >= '0' && c <= '9' ? c - '0' : (c | 32) >= 'a' && (c | 32) <= 'f' ? (c | 32) - 'a' + 10 : -1;
		if (d < 0) return 0;
		*v = *v << 4 | (uint32_t)d;
	}
	return 1;
}
static const char *json_string(void)             /* 0: wrong. A character 0 in it is refused too. */
{
	char *s, *w;
	if (!eat('"')) return json_bad(), (const char *)0;
	for (s = w = js; js < js_end && *js != '"';) {
		int c = (u8)*js++; uint32_t v, l; const char *e;
		if (c < 32) goto wrong;
		if (c != '\\') { *w++ = (char)c; continue; }
		if (js == js_end) goto wrong;
		c = *js++;
		if (c != 'u') { static const char from[] = "\"\\/bfnrt", to[] = "\"\\/\b\f\n\r\t"; if (!c || !(e = strchr(from, c))) goto wrong; *w++ = to[e - from]; continue; }
		if (!hex4(&v) || !v) goto wrong;
		if (v >> 10 == 0x36 && js_end - js >= 6 && js[0] == '\\' && js[1] == 'u') {      /* two halves of one character */
			char *back = js; js += 2;
			if (!hex4(&l)) goto wrong;
			if (l >> 10 == 0x37) v = 0x10000 + ((v & 0x3ff) << 10) + (l & 0x3ff); else js = back;
		}
		if (v < 0x80) *w++ = (char)v;
		else {
			if (v < 0x800) *w++ = (char)(0xc0 | v >> 6);
			else { if (v < 0x10000) *w++ = (char)(0xe0 | v >> 12); else { *w++ = (char)(0xf0 | v >> 18); *w++ = (char)(0x80 | (v >> 12 & 63)); } *w++ = (char)(0x80 | (v >> 6 & 63)); }
			*w++ = (char)(0x80 | (v & 63));
		}
	}
	if (js < js_end) { js++; *w = 0; return s; }
wrong:
	return json_bad(), (const char *)0;
}
static int digits(void) { int n = 0; while (js < js_end && *js >= '0' && *js <= '9') js++, n++; return n; }
static int json_number(uint32_t *v)              /* 2: a whole number that fits, in *v; 1: another number; 0: wrong */
{
	char *s; int plain = 1, n;
	next(); s = js;
	if (js < js_end && *js == '-') js++, plain = 0;
	if (js < js_end && *js == '0') js++, n = 1; else n = digits();
	if (!n) return json_bad(), 0;
	if (js < js_end && *js == '.') { js++; plain = 0; if (!digits()) return json_bad(), 0; }
	if (js < js_end && (*js | 32) == 'e') { js++; plain = 0; if (js < js_end && (*js == '+' || *js == '-')) js++; if (!digits()) return json_bad(), 0; }
	if (!plain || n > 9) return 1;
	for (*v = 0; s < js; s++) *v = *v * 10 + (uint32_t)(*s - '0');
	return 2;
}
static int json_skip(int depth)                  /* any value; 0: wrong */
{
	int c = next(); uint32_t v; static const char *const word[3] = { "true", "false", "null" }; int i;
	if (depth > MAX_DEPTH) return json_bad(), 0;
	if (c == '"') return json_string() != 0;
	if (c == '{' || c == '[') {
		js++;
		if (eat(c == '{' ? '}' : ']')) return 1;
		do { if (c == '{' && (next() != '"' || !json_string() || !eat(':'))) return json_bad(), 0; if (!json_skip(depth + 1)) return 0; } while (eat(','));
		return eat(c == '{' ? '}' : ']') ? 1 : (json_bad(), 0);
	}
	for (i = 0; i < 3; i++) { size_t n = strlen(word[i]); if ((size_t)(js_end - js) >= n && !memcmp(js, word[i], n)) { js += n; return 1; } }
	return json_number(&v);
}
static int text(const char **to) { if (next() != '"') { *to = 0; return json_skip(1); } return (*to = json_string()) != 0; }     /* another value than a string: as if it were not there */
static int json_file(void)
{
	struct file *f = files + nfiles; const char *k;
	if (next() != '{') return json_bad();
	if (nfiles == MAX_FILES) return fail(E_REFUSED, "the installer has more files than the car takes (%d)", MAX_FILES);
	memset(f, 0, sizeof *f); js++; nfiles++;
	if (eat('}')) return 0;
	do {
		if (!(k = json_string()) || !eat(':')) return json_bad();
		if (!(!strcmp(k, "source") ? text(&f->source) : !strcmp(k, "target") ? text(&f->target) : !strcmp(k, "mode") ? text(&f->mode) : !strcmp(k, "sha256") ? text(&f->sum) :
			!strcmp(k, "size") ? (f->has_size = 0, next() == '-' || (js < js_end && *js >= '0' && *js <= '9') ? (f->has_size = json_number(&f->size)) : json_skip(1)) : json_skip(1))) return json_bad();
	} while (eat(','));
	return eat('}') ? 0 : json_bad();
}
static int read_manifest(void)
{
	const char *k; int listed = 0;
	js = manifest; js_end = manifest + manifest_n;
	if (!utf8() || !eat('{')) return json_bad();
	if (!eat('}')) {
		do {
			if (!(k = json_string()) || !eat(':')) return json_bad();
			if (!strcmp(k, "version")) { if (!text(&version)) return bad; }
			else if (!strcmp(k, "layout")) { if (!text(&layout)) return bad; }
			else if (!strcmp(k, "files")) {
				nfiles = 0; listed = 1;
				if (!eat('[')) return json_bad();
				if (eat(']')) continue;
				do if (json_file()) return bad; while (eat(','));
				if (!eat(']')) return json_bad();
			} else if (!json_skip(1)) return bad;
		} while (eat(','));
		if (!eat('}')) return json_bad();
	}
	if (next() != -1) return json_bad();
	if (!layout || strcmp(layout, "slots")) return fail(E_REFUSED, "an installer without slots (from before 2026-12-07)");
	if (!version || !listed) return fail(E_DAMAGED, "the installer is damaged: no version or no files in its manifest");
	return 0;
}

/* ---- what the car would refuse (update.hpp) */
static int plain_name(const char *s, int folders)
{
	size_t n = 0;
	for (;; s++) {
		if (*s && *s != '/') { if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9') || strchr("._-+", *s))) return 0; n++; continue; }
		if (!n || (n == 1 && s[-1] == '.') || (n == 2 && s[-1] == '.' && s[-2] == '.')) return 0;
		if (!*s) return 1;
		if (!folders) return 0;
		n = 0;
	}
}
static int good_target(const char *t)
{
	if (strlen(t) > MAX_TARGET) return 0;
	if (!strncmp(t, "{slot}/", 7)) return plain_name(t + 7, 0);
	if (!strncmp(t, RT, sizeof RT - 1)) { t += sizeof RT - 1; return plain_name(t, 1) && strncmp(t, "slot-", 5) && strcmp(t, "slot"); }
	if (!strncmp(t, PLUGIN, sizeof PLUGIN - 1)) return plain_name(t + sizeof PLUGIN - 1, 0);
	return !strcmp(t, SRM "libnbt_aa_guard.so") || !strcmp(t, SRM "srm.cfg");
}
static int check_manifest(void)
{
	int i, boot = 0, plugin = 0; size_t n = strlen(version); const char *p; unsigned mode;
	for (p = version; *p >= ' ' && *p <= '~'; p++) { }
	if (!n || n > MAX_VERSION || *p) return fail(E_REFUSED, "the car refuses this version text");
	for (i = 0; i < nfiles; i++) {
		struct file *f = files + i;
		if (!f->source || !f->target || !f->mode || !f->sum || !f->has_size) return fail(E_DAMAGED, "the installer is damaged: file %d of its manifest", i + 1);
		if (f->has_size != 2 || f->size > MAX_FILE || strlen(f->source) > MAX_NAME) return fail(E_REFUSED, "the car would refuse %s: its size", shown(f->target));
		for (mode = 0, p = f->mode; *p >= '0' && *p <= '7' && p - f->mode < 7; p++) mode = mode * 8 + (unsigned)(*p - '0');
		if (*p || p == f->mode || (mode & ~0755u) || !(mode & 0400)) return fail(E_REFUSED, "the car would refuse %s: its mode", shown(f->target));
		for (p = f->sum; (*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'); p++) { }
		if (*p || p - f->sum != 64) return fail(E_SUM, "the SHA-256 of %s is not one", shown(f->source));
		if (!good_target(f->target)) return fail(E_REFUSED, "the car would refuse the target %s", shown(f->target));
		boot |= !strcmp(f->target, "{slot}/boot.sh"); plugin |= !strcmp(f->target, "{slot}/libNbtAndroidAutoMain.so");
	}
	return boot && plugin ? 0 : fail(E_REFUSED, "boot.sh or the plugin is not in the installer");
}

/* ---- the package's head: counted first, then written */
static int head(int write_it)
{
	static char line[MAX_TARGET + 120]; uint32_t all = 0; int i, n;
	for (i = -1; i <= nfiles; i++) {
		const struct file *f = i < 0 ? 0 : files + i;
		if (!f) n = snprintf(line, sizeof line, "NBTUPDATE2\nversion %s\n", version);
		else if (i == nfiles) n = snprintf(line, sizeof line, "\n");
		else n = snprintf(line, sizeof line, "%s %u %s %u %s\n", f->mode, (unsigned)f->plain, f->sum, (unsigned)in_package(f), f->target);
		if (n < 0 || n >= (int)sizeof line) return fail(E_REFUSED, "a line of the package would be too long"), 0;     /* cannot be: all its parts are checked */
		all += (uint32_t)n;
		if (write_it && !put(line, (uint32_t)n)) return 0;
	}
	return (int)all;
}

static int make(void)
{
	int i, r;
	if (find_table()) return bad;
	man.source = "manifest.json";
	if (read_table()) return bad;
	if (zip && !man.found) return fail(E_NOT_INSTALLER, "not an installer: another zip");
	if (placed(&man)) return bad;
	r = unpack(&man, 0, MAX_MANIFEST, job_keep);
	if (bad) return bad;
	if (r == INFLATE_TOO_LONG) return fail(E_REFUSED, "the installer's manifest is bigger than %d KB", MAX_MANIFEST >> 10);
	if (r != INFLATE_GOOD || (zip && (manifest_n != man.plain || crc32(manifest, manifest_n) != man.crc))) return fail(E_DAMAGED, "the installer is damaged: its manifest does not unpack");
	if (read_manifest() || check_manifest() || read_table()) return bad;
	for (i = 0; i < nfiles; i++) {
		struct file *f = files + i;
		if (placed(f)) return bad;
		if (f->plain != f->size) return fail(E_SUM, "the size of %s is not the manifest's", shown(f->source));
		if (f->packed > MAX_FILE || in_package(f) > MAX_FILE) return fail(E_REFUSED, "the car would refuse %s: its size", shown(f->target));
		out_all += in_package(f);                                   /* no overflow: 48 MB + 32 MB at the most */
		if (out_all > MAX_PACKAGE) break;
	}
	if (out_all > MAX_PACKAGE || (out_all += (uint32_t)head(0)) > MAX_PACKAGE) return fail(E_REFUSED, "the package would be bigger than the car takes (48 MB)");
	return 0;
}
static int fill(void)
{
	int i, r; char hex[65]; long k;
	sha256_start(&out_sum);
	if (!head(1)) return bad;
	for (i = 0; i < nfiles; i++) {
		struct file *f = files + i;
		sha256_start(&file_sum);
		r = unpack(f, 1, f->size, job_sum);
		if (bad) return bad;
		if (r == INFLATE_TOO_LONG || (r == INFLATE_GOOD && z.total != f->size)) return fail(E_SUM, "the size of %s is not the manifest's", shown(f->source));
		if (r != INFLATE_GOOD) return fail(E_SUM, "%s does not unpack", shown(f->source));
		sha256_hex(&file_sum, hex);
		if (strcmp(hex, f->sum)) return fail(E_SUM, "the SHA-256 of %s is not the manifest's", shown(f->source));
	}
	/* a RAM disk may not know fsync; a real error of the disk is one */
	while ((k = fsync(out)) != 0 && errno == EINTR && going()) { }
	if (k && errno == ENOSPC) return fail(E_SPACE, "no space on the disk: the package needs %u bytes", (unsigned)out_all);
	if (k && errno != EINVAL && errno != ENOSYS && errno != ENOTSUP) return fail(E_WRITE, "the package cannot be written (error %d)", errno);
	if (out_n != out_all || (uint32_t)lseek(out, 0, SEEK_END) != out_all) return fail(E_WRITE, "the package was not written whole");
	return going() ? 0 : bad;
}

static int open_high(const char *name, int how)  /* never 0, 1 or 2: a message must not land in one of our files */
{
	int fd;
	do fd = open(name, how, 0644); while ((fd >= 0 && fd < 3) || (fd < 0 && errno == EINTR && !stopped));
	return fd;
}
static void say(int fd, const char *s) { size_t n = strlen(s); while (n) { long k = write(fd, s, n); if (k <= 0) return; s += k; n -= (size_t)k; } }

int main(int argc, char **argv)
{
	static char tmp[1100], line[400]; char hex[65]; long n;
	if (argc != 3 || !argv[1][0] || !argv[2][0] || strlen(argv[2]) > 1000 || !strcmp(argv[1], argv[2])) { say(2, "usage: mkhostpkg <installer .zip or .exe> <package>\n"); return E_USAGE; }
	snprintf(tmp, sizeof tmp, "%s" TMP, argv[2]);
	signal(SIGHUP, on_signal); signal(SIGINT, on_signal); signal(SIGTERM, on_signal); signal(SIGPIPE, SIG_IGN);
	unlink(tmp);                                    /* of a run that was killed */
	if ((in = open_high(argv[1], O_RDONLY)) < 0) fail(E_READ, "the installer cannot be opened (error %d)", errno);
	else if ((n = lseek(in, 0, SEEK_END)) < 0) fail(E_READ, "the installer cannot be read (error %d)", errno);
	else if (n > 0x7ffffffe) fail(E_NOT_INSTALLER, "not an installer: bigger than 2 GB");
	else { in_size = (uint32_t)n; make(); }
	if (!bad) {
		if ((out = open_high(tmp, O_WRONLY | O_CREAT | O_TRUNC)) < 0) fail(errno == ENOSPC ? E_SPACE : E_WRITE, "the package cannot be made (error %d)", errno);
		else {
			fill();
			if (close(out) && !bad) fail(errno == ENOSPC ? E_SPACE : E_WRITE, "the package cannot be written (error %d)", errno);
			if (!bad && rename(tmp, argv[2])) fail(E_WRITE, "the package cannot get its name (error %d)", errno);
			if (bad) unlink(tmp);
		}
	}
	if (in >= 0) close(in);
	if (bad) { snprintf(line, sizeof line, "mkhostpkg: %s\n", why); say(2, line); return bad; }
	sha256_hex(&out_sum, hex);
	snprintf(line, sizeof line, "good %s %u %d %s\n", hex, (unsigned)out_all, nfiles, version); say(1, line);
	return GOOD;
}
