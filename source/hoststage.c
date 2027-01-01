/* hoststage - hands the host program's update package (NBTUPDATE2, made by ../../../backend/mkhostpkg) to the host's boot service.
 *
 *   hoststage check   <package>             reads and checks all of it, writes nothing:  good <bytes when unpacked> <files> <version>
 *   hoststage stage   <package> <root>      the same check first; then the files into the staging folder:  "file <n> <of>" lines, then
 *                                           staged <files> loader=<same or new> <version>
 *   hoststage words   <root>                the red text of the host's two-minute check, in what is staged, says the updater's words:  words 3, or
 *                                           words none when this version has other ones; then nothing is touched
 *   hoststage hints   <root> <staged|slots|back>   the page that waits for a phone names "Hold OPTION for Updates." (hints.c): in what is staged, or
 *                                           in both slots, but not in one that has to prove itself; back: the host's own words again, before
 *                                           the updater is removed. A line for each:  hints <staged|a|b> <languages changed|same|none>
 *   hoststage request <root> <auto|a|b>     from here on the next start of the head unit installs what is staged:  requested
 *
 * <root>: "" on the head unit, a make-believe unit's folder on the Mac.
 *
 * It does what update::install() of the host's src/remote/update.hpp does for its web page (not "with SRM"), with the same limits, names,
 * order and folders; its installer (SSH) and its USB update fill the same folder. The reader is src/srm/aa_service.h. ../README.md has the
 * lines of the host's source that this relies on. Different from the host:
 *   - nothing is held in memory: the package is read twice, and what was written is read back from the disk and summed again;
 *   - the loader's folder (Plugins/NbtAndroidAuto) is only swapped when a file in it differs;
 *   - the request is a call of its own, so that the history can be written before it.
 * The caller deletes the staging folder, the request in it first, and rt/stage-plugin.new and .old before "stage"; it also looks whether there
 * is enough space. Signals are ignored: it takes seconds, and the swap must not be cut.
 *
 * On standard error, when it fails: hoststage: <why>. Exit codes: 2 wrong use, 11 not such a package, 12 cut off or damaged, 15 it names a file
 * that is not installed this way, 20 cannot be read, 21 cannot be written, 22 the disk is full. */
#ifndef HEAD_UNIT
#define _POSIX_C_SOURCE 200809L
#include <sys/stat.h>
#endif
#include "sys.h"
#include "inflate.h"
#include "sha256.h"
#include "hints.h"
#ifdef HEAD_UNIT
int mkdir(const char *, unsigned); int chmod(const char *, unsigned); void sync(void); void *memchr(const void *, int, size_t);
typedef unsigned mode_t;
enum { EEXIST = 17, O_RDWR = 2 };
#else
void sync(void);
#endif
enum { GOOD = 0, E_USAGE = 2, E_OTHER = 11, E_DAMAGED = 12, E_REFUSED = 15, E_READ = 20, E_WRITE = 21, E_SPACE = 22 };
enum { MAX_FILE = 32 << 20, MAX_FILES = 200, MAX_HEAD = 64 << 10, MAX_LINE = 1024, MAX_TARGET = 599, PATHS = 900 };
#define RW "/var/opt/hmi/data/rw/"
#define RT RW "NbtAndroidAutoRT/"
#define PLUGIN RW "Plugins/NbtAndroidAuto"
#define UPDATE RW "NbtAndroidAutoUpdate/"
#define SRM "/var/opt/sys/"
#define FRESH RT "stage-plugin.new"
#define BEFORE RT "stage-plugin.old"
typedef unsigned char u8;

struct file { const char *target, *sum; unsigned mode; uint32_t size, packed; };
static struct file files[MAX_FILES];
static int nfiles;
static char head[MAX_HEAD + 1], *version;
static uint32_t body;                           /* where the packed files begin */
static u8 buf[65536];
static uint32_t have, at;                       /* what is in buf, and how much of it was taken */
static int in = -1, out = -1;
static struct inflate z;
static struct sha256 sum;
#define ASKED "NbtAndroidAutoUpdate"                 /* the folder that a loader from build 150 on looks into when the head unit starts */
static int seen;                                /* how much of that word has just been read; all of it: it is there */
static uint32_t left;                           /* packed bytes of this file that were not read yet */
static char why[1100];
static int bad;
#define fail(code, ...) (bad ? bad : (snprintf(why, sizeof why, __VA_ARGS__), bad = (code)))

static int number(const char **p, uint32_t *v)  /* plain digits, then a blank */
{
	uint32_t n = 0; const char *s = *p;
	if (*s < '0' || *s > '9') return 0;
	for (; *s >= '0' && *s <= '9'; s++) { if (n > 100000000u) return 0; n = n * 10 + (uint32_t)(*s - '0'); }
	if (*s != ' ') return 0;
	*p = s + 1; *v = n; return 1;
}
static int good_name(const char *s, int folders)        /* update.hpp, goodName */
{
	const char *from = s;
	if (!*s) return 0;
	for (;; s++) {
		if (*s == '/' || !*s) {
			long n = s - from;
			if (!n || (n == 1 && from[0] == '.') || (n == 2 && from[0] == '.' && from[1] == '.')) return 0;
			if (!*s) return 1;
			if (!folders) return 0;
			from = s + 1;
		} else if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9') || strchr("._-+", *s))) return 0;
	}
}
static const char *after(const char *s, const char *with) { size_t n = strlen(with); return strncmp(s, with, n) ? 0 : s + n; }
static int good_target(const char *t)                   /* update.hpp, goodTarget */
{
	const char *r;
	if ((r = after(t, "{slot}/"))) return good_name(r, 0);
	if ((r = after(t, RT))) return good_name(r, 1) && strncmp(r, "slot-", 5) && strcmp(r, "slot");
	if ((r = after(t, PLUGIN "/"))) return good_name(r, 0);
	return !strcmp(t, SRM "libnbt_aa_guard.so") || !strcmp(t, SRM "srm.cfg");
}
static int is_srm(const struct file *f) { return after(f->target, SRM) != 0; }

/* ---- reading */
static int fill(void)
{
	long k;
	do k = read(in, buf, sizeof buf); while (k < 0 && errno == EINTR);
	if (k < 0) { fail(E_READ, "the package cannot be read (error %d)", errno); k = 0; }
	at = 0; have = (uint32_t)k; return have > 0;
}
static int go(uint32_t where) { have = at = 0; return lseek(in, (long)where, SEEK_SET) >= 0 || (fail(E_READ, "the package cannot be read (error %d)", errno), 0); }
static int read_head(void)
{
	uint32_t n = 0; char *line = head, *s; int k = 0;
	if (!go(0)) return 0;
	for (;; k++, line = head + n) {                 /* one line after the other, until the empty one */
		const char *p = line; struct file *f = &files[nfiles]; char *e; int i;
		for (;;) {
			if (at == have && !fill()) return fail(k ? E_DAMAGED : E_OTHER, k ? "the package is cut off" : "this is not an update package"), 0;
			if (n == MAX_HEAD || head + n - line > MAX_LINE) return fail(k ? E_REFUSED : E_OTHER, "this is not an update package"), 0;
			head[n] = (char)buf[at++]; body++;
			if (head[n++] == '\n') break;
		}
		head[n - 1] = 0;
		if (memchr(line, 0, (size_t)(head + n - 1 - line))) return fail(E_OTHER, "this is not an update package"), 0;
		if (k == 0) { if (strcmp(line, "NBTUPDATE2")) return fail(E_OTHER, "this is not an update package"), 0; continue; }
		if (k == 1) {
			if (!after(line, "version ") || !line[8] || strlen(line + 8) > 80) return fail(E_OTHER, "the package has no version"), 0;
			version = line + 8; for (s = version; *s; s++) if (*s < ' ' || *s > '~') return fail(E_OTHER, "the package has no version"), 0;
			continue;
		}
		if (!*line) break;
		if (nfiles == MAX_FILES) return fail(E_REFUSED, "the package has too many files"), 0;
		for (f->mode = 0, i = 0; *p >= '0' && *p <= '7' && i < 7; p++, i++) f->mode = f->mode * 8 + (unsigned)(*p - '0');
		if (!i || *p++ != ' ' || !number(&p, &f->size)) return fail(E_OTHER, "a wrong line in the package"), 0;
		f->sum = p; if (strlen(p) < 66 || p[64] != ' ') return fail(E_OTHER, "a wrong line in the package"), 0;
		e = line + (p - line); e[64] = 0; p += 65;
		if (!number(&p, &f->packed)) return fail(E_OTHER, "a wrong line in the package"), 0;
		f->target = p;
		if ((f->mode & ~0755u) || !(f->mode & 0400) || f->size > MAX_FILE || f->packed > MAX_FILE || strlen(p) > MAX_TARGET || !good_target(p))
			return fail(E_REFUSED, "the package names a file that is not installed this way: %.200s", p), 0;
		nfiles++;
	}
	return 1;
}
static const unsigned char *more(void *user, uint32_t *n)
{
	const unsigned char *p; (void)user;
	if (!left || (at == have && !fill())) return 0;
	*n = have - at < left ? have - at : left; p = buf + at; at += *n; left -= *n;
	return p;
}
static void put_all(const void *data, uint32_t n)
{
	const u8 *p = data;
	while (n && !bad) {
		long k = write(out, p, n);
		if (k < 0 && errno == EINTR) continue;
		if (k <= 0) { fail(k < 0 && errno != ENOSPC ? E_WRITE : E_SPACE, k < 0 && errno != ENOSPC ? "it cannot be written (error %d)" : "the disk is full", errno); return; }
		p += k; n -= (uint32_t)k;
	}
}
static void unpacked(void *user, const unsigned char *p, uint32_t n)
{
	uint32_t i; (void)user; sha256_add(&sum, p, n);
	for (i = 0; i < n && seen < (int)sizeof ASKED - 1; i++) seen = p[i] == ASKED[seen] ? seen + 1 : p[i] == ASKED[0];       /* its first letter comes only once in it */
	if (out >= 0) put_all(p, n);
}
/* file i, whose packed bytes come next, is unpacked: only looked at, or written to `out` */
static int unpack(int i)
{
	struct file *f = &files[i]; char hex[65]; int r;
	left = f->packed; seen = 0; sha256_start(&sum); z.more = more; z.out = unpacked; z.user = 0; z.limit = f->size;
	r = inflate_zlib(&z); sha256_hex(&sum, hex);
	if (bad) return 0;
	if (r == INFLATE_CUT && left) return fail(E_DAMAGED, "the package is cut off in %.200s", f->target), 0;
	if (r != INFLATE_GOOD || z.total != f->size || strcmp(hex, f->sum)) return fail(E_DAMAGED, "damaged in the package: %.200s", f->target), 0;
	while (left) { uint32_t n; if (!more(0, &n)) return fail(E_DAMAGED, "the package is cut off in %.200s", f->target), 0; }
	return 1;
}
static uint32_t whole;
static int check(void)
{
	int i, plugin = 0, boot = 0, installs = 1;
	if (!read_head()) return 0;
	for (i = 0; i < nfiles; i++) {
		if (!unpack(i)) return 0;
		if (!is_srm(&files[i])) whole += files[i].size;
		if (!strcmp(files[i].target, "{slot}/boot.sh")) boot = 1;
		if (!strcmp(files[i].target, "{slot}/libNbtAndroidAutoMain.so")) plugin = 1;
		if (!strcmp(files[i].target, PLUGIN "/libNbtAndroidAuto.so")) installs = seen == (int)sizeof ASKED - 1;
	}
	if (at < have || fill()) return fail(E_DAMAGED, "there is something behind the end of the package"), 0;
	if (!bad && (!boot || !plugin)) fail(E_OTHER, "the package has no plugin");
	/* before build 150 the loader took no requests: it would replace the one that does, and nothing could be installed without a cable any more */
	if (!bad && !installs) fail(E_REFUSED, "version %.80s is older than build 150: only by cable", version);
	return !bad;
}

/* ---- writing */
static const char *root;
static int path(char *to, const char *a, const char *b, const char *c)
{
	int n = snprintf(to, PATHS, "%s%s%s%s", root, a, b, c);
	return (n > 0 && n < PATHS) || (fail(E_WRITE, "a path is too long"), 0);
}
static int folders(char *p, size_t from)        /* every folder above p's last name; those up to `from` are there */
{
	char *s;
	for (s = p + from; (s = strchr(s + 1, '/')); ) {
		int r; *s = 0; r = mkdir(p, 0755);
		if (r && errno != EEXIST) return fail(errno == ENOSPC ? E_SPACE : E_WRITE, "the folder %.300s cannot be made (error %d)", p, errno), 0;
		*s = '/';
	}
	return 1;
}
static int same(const char *p, const char *hex, uint32_t size)          /* is this file there with this sum? */
{
	static u8 b[32768]; struct sha256 h; char is[65]; long k; uint32_t n = 0; int fd = open(p, O_RDONLY);
	if (fd < 0) return 0;
	sha256_start(&h);
	while ((k = read(fd, b, sizeof b)) > 0 || (k < 0 && errno == EINTR)) if (k > 0) { sha256_add(&h, b, (uint32_t)k); n += (uint32_t)k; }
	close(fd); sha256_hex(&h, is);
	return !k && n == size && !strcmp(is, hex);
}
/* `to` with what fill_it writes: beside it, flushed, read back, renamed (update.hpp, put) */
static int place(const char *to, unsigned mode, int i, const void *text, uint32_t size)
{
	char tmp[PATHS + 8], hex[65]; const char *want = hex;
	snprintf(tmp, sizeof tmp, "%s.tmp", to);
	if ((out = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600)) < 0) return fail(errno == ENOSPC ? E_SPACE : E_WRITE, "%.300s cannot be written (error %d)", to, errno), 0;
	if (text) { struct sha256 h; sha256_start(&h); sha256_add(&h, text, size); sha256_hex(&h, hex); put_all(text, size); }
	else { unpack(i); want = files[i].sum; size = files[i].size; }
	if (fsync(out) && errno != EINVAL && errno != ENOTSUP && errno != ENOSYS) fail(errno == ENOSPC ? E_SPACE : E_WRITE, "%.300s cannot be written (error %d)", to, errno);
	if (close(out)) fail(E_WRITE, "%.300s cannot be written (error %d)", to, errno);
	out = -1;
	if (!bad && !same(tmp, want, size)) fail(E_WRITE, "%.300s cannot be read back", to);
	if (!bad && (chmod(tmp, (mode_t)mode) || rename(tmp, to))) fail(E_WRITE, "%.300s cannot be put in place (error %d)", to, errno);
	if (bad) unlink(tmp);
	return !bad;
}
static void say(const char *s) { size_t n = strlen(s); while (n) { long k = write(1, s, n); if (k <= 0) break; s += k; n -= (size_t)k; } }
static int stage(void)
{
	char p[PATHS], q[PATHS], o[PATHS], line[200]; int i, n = 0, all = 0, new_loader = 0, loader = 0; const char *r;
	for (i = 0; i < nfiles; i++) all += !is_srm(&files[i]);
	if (!go(body)) return 0;
	for (i = 0; i < nfiles; i++) {
		struct file *f = &files[i];
		if (is_srm(f)) { if (!unpack(i)) return 0; continue; }
		if ((r = after(f->target, "{slot}/"))) path(p, UPDATE, "slot/", r);
		else if ((r = after(f->target, RT))) path(p, UPDATE, "rt/", r);
		else { r = after(f->target, PLUGIN "/"); path(p, UPDATE, "plugin/", r); path(q, PLUGIN, "/", r); loader = 1; if (!bad && !same(q, f->sum, f->size)) new_loader = 1; }
		if (bad || !folders(p, strlen(root) + strlen(RW)) || !place(p, f->mode, i, 0, 0)) return 0;
		snprintf(line, sizeof line, "file %d %d\n", ++n, all); say(line);
	}
	if (!loader) return fail(E_OTHER, "the package has no loader"), 0;
	snprintf(line, sizeof line, "%.80s\n", version);
	if (!path(p, UPDATE, "slot/version", "") || !place(p, 0644, 0, line, (uint32_t)strlen(line))) return 0;
	if (new_loader) {                       /* the loader has to know the boot service before the next start: update.hpp, writeBootstrap */
		if (!go(body)) return 0;
		for (i = 0; i < nfiles; i++) {
			if (!(r = after(files[i].target, PLUGIN "/"))) { if (!unpack(i)) return 0; continue; }
			if (!path(p, FRESH, "/", r) || !folders(p, strlen(root) + strlen(RW)) || !place(p, files[i].mode, i, 0, 0)) return 0;
		}
		path(p, FRESH, "", ""); path(q, PLUGIN, "", ""); path(o, BEFORE, "", "");
		if (bad || !folders(q, strlen(root) + strlen(RW))) return 0;
		i = rename(q, o) == 0;
		if (rename(p, q)) { fail(E_WRITE, "the loader cannot be replaced (error %d)", errno); if (i) rename(o, q); return 0; }
		sync();
	}
	snprintf(line, sizeof line, "staged %d loader=%s %.80s\n", n, new_loader ? "new" : "same", version); say(line);
	return 1;
}
/* ---- the red text. nbt_decoder draws three lines; each new one is shorter and goes into the place of the old one, filled up with zeros, so
 * the program keeps its size and its code. The first keeps its two numbers, the minutes and seconds left. */
static const struct { const char *is, *becomes; } words[] = {
	{ "Checking new version for stability (%d:%02d)...", "Finishing your update (%d:%02d)" },
	{ "Please do not turn off or reboot the system, lock the", "Keep the ignition on" },
	{ "vehicle, or turn off the engine, if running!", "until it is done." } };
enum { WORDS = 3, WORD_MAX = 64 };
static int say_words(void)
{
	static u8 b[65536]; char p[PATHS], line[WORD_MAX]; long where[WORDS], base = 0; int found[WORDS] = { 0 }, w, fd, end = 0; uint32_t n = 0, i;
	if (!path(p, UPDATE, "slot/nbt_decoder", "")) return 0;
	if ((fd = open(p, O_RDWR)) < 0) { say("words none\n"); return 1; }
	while (!end) {
		long k = read(fd, b + n, sizeof b - n);
		if (k < 0 && errno == EINTR) continue;
		if (k < 0) { close(fd); return fail(E_READ, "%.300s cannot be read (error %d)", p, errno), 0; }
		if (!k) end = 1;
		n += (uint32_t)k;
		for (i = 0; end ? i < n : i + WORD_MAX + 1 <= n; i++) if (!b[i]) for (w = 0; w < WORDS; w++) {        /* a whole text: a zero before it and one behind */
			uint32_t l = (uint32_t)strlen(words[w].is) + 1;
			if (i + 1 + l <= n && !memcmp(b + i + 1, words[w].is, l)) { found[w]++; where[w] = base + (long)i + 1; }
		}
		if (!end) { uint32_t j; for (j = i; j < n; j++) b[j - i] = b[j]; base += (long)i; n -= i; }
	}
	if (found[0] != 1 || found[1] != 1 || found[2] != 1) { close(fd); say("words none\n"); return 1; }
	for (w = 0; w < WORDS && !bad; w++) {
		uint32_t l = (uint32_t)strlen(words[w].is); long k;
		memset(line, 0, sizeof line); memcpy(line, words[w].becomes, strlen(words[w].becomes));
		if (lseek(fd, where[w], SEEK_SET) < 0 || (k = write(fd, line, l)) != (long)l) { fail(E_WRITE, "%.300s cannot be written (error %d)", p, errno); break; }
		if (lseek(fd, where[w], SEEK_SET) < 0 || read(fd, b, l) != (long)l || memcmp(b, line, l)) fail(E_WRITE, "%.300s cannot be read back", p);
	}
	if (fsync(fd) && errno != EINVAL && errno != ENOTSUP && errno != ENOSYS) fail(E_WRITE, "%.300s cannot be written (error %d)", p, errno);
	if (close(fd)) fail(E_WRITE, "%.300s cannot be written (error %d)", p, errno);
	if (!bad) say("words 3\n");
	return !bad;
}
/* ---- the hints on the page that waits for a phone. iDrive reads them when it starts, so in a slot that runs they are seen after the next start */
static void say_hints(const char *which)
{
	static u8 is[HINTS_MAX + 1], becomes[HINTS_MAX]; static const char *const folder[3] = { UPDATE "slot/", RT "slot-a/", RT "slot-b/" }, *const name[3] = { "staged", "a", "b" };
	const int back = !strcmp(which, "back"), staged = !strcmp(which, "staged"); int i;
	for (i = staged ? 0 : 1; i < (staged ? 1 : 3) && !bad; i++) {
		char p[PATHS], line[60]; uint32_t n = 0, size = 0; long k = 0; int fd, r = HINTS_NONE;
		if (!staged && !back && path(p, folder[i], "unproven", "") && (fd = open(p, O_RDONLY)) >= 0) { close(fd); snprintf(line, sizeof line, "hints %s unproven\n", name[i]); say(line); continue; }
		if (!path(p, folder[i], "NbtAndroidAuto_ALL_Texts.zip", "")) return;
		if ((fd = open(p, O_RDONLY)) >= 0) {
			while (n < sizeof is && ((k = read(fd, is + n, sizeof is - n)) > 0 || (k < 0 && errno == EINTR))) if (k > 0) n += (uint32_t)k;
			if (k < 0) fail(E_READ, "%.300s cannot be read (error %d)", p, errno);
			close(fd); if (bad) return;
			if ((r = hints_change(is, n, back, becomes, &size)) > 0) { if (!place(p, 0644, 0, becomes, size)) return; sync(); }
		}
		if (r > 0) snprintf(line, sizeof line, "hints %s %d\n", name[i], r); else snprintf(line, sizeof line, "hints %s %s\n", name[i], r == HINTS_SAME ? "same" : "none");
		say(line);
	}
}
int main(int argc, char **argv)
{
	int asked = 0; char p[PATHS], line[40];
	signal(SIGTERM, SIG_IGN); signal(SIGINT, SIG_IGN); signal(SIGHUP, SIG_IGN); signal(SIGPIPE, SIG_IGN);
	if (argc == 3 && !strcmp(argv[1], "check")) asked = 1;
	if (argc == 4 && !strcmp(argv[1], "stage")) { asked = 2; root = argv[3]; }
	if (argc == 4 && !strcmp(argv[1], "request") && (!strcmp(argv[3], "auto") || !strcmp(argv[3], "a") || !strcmp(argv[3], "b"))) { asked = 3; root = argv[2]; }
	if (argc == 3 && !strcmp(argv[1], "words")) { asked = 4; root = argv[2]; }
	if (argc == 4 && !strcmp(argv[1], "hints") && (!strcmp(argv[3], "staged") || !strcmp(argv[3], "slots") || !strcmp(argv[3], "back"))) { asked = 5; root = argv[2]; }
	if (!asked) { static const char u[] = "hoststage check <package> | stage <package> <root> | words <root> | hints <root> <staged|slots|back> | request <root> <auto|a|b>\n"; if (write(2, u, sizeof u - 1) < 0) return E_USAGE; return E_USAGE; }
	if (asked == 4) say_words();
	else if (asked == 5) say_hints(argv[3]);
	else if (asked == 3) {
		snprintf(line, sizeof line, "install %s\n", argv[3]);
		if (path(p, UPDATE, "slot/libNbtAndroidAutoMain.so", "") && (in = open(p, O_RDONLY)) < 0) fail(E_READ, "nothing is staged");
		if (!bad && path(p, UPDATE, "request", "") && place(p, 0644, 0, line, (uint32_t)strlen(line))) { sync(); say("requested\n"); }
	} else if ((in = open(argv[2], O_RDONLY)) < 0) fail(E_READ, "the package cannot be read (error %d)", errno);
	else if (check()) {
		if (asked == 1) { snprintf(why, sizeof why, "good %u %d %s\n", (unsigned)whole, nfiles, version); say(why); }
		else stage();
	}
	if (in >= 0) close(in);
	if (bad) { char l[1200], *c; for (c = why; *c; c++) if (*c < ' ' || *c > '~') *c = '?'; snprintf(l, sizeof l, "hoststage: %s\n", why); if (write(2, l, strlen(l)) < 0) return bad; }
	return bad;
}
