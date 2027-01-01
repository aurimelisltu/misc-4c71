/* sys.h - the system calls used here: from the system's headers on a computer, declared by hand for the head unit (QNX 6.5 x86, as ../../net/qnx/include). */
#ifndef SYS_H
#define SYS_H
#ifndef HEAD_UNIT
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#else
#include <stddef.h>
int open(const char *, int, ...); int close(int); int read(int, void *, size_t); int write(int, const void *, size_t); long lseek(int, long, int);
int fsync(int); int rename(const char *, const char *); int unlink(const char *); void (*signal(int, void (*)(int)))(int);
int snprintf(char *, size_t, const char *, ...); size_t strlen(const char *); int strcmp(const char *, const char *); int strncmp(const char *, const char *, size_t); char *strchr(const char *, int);
void *memcpy(void *, const void *, size_t); void *memset(void *, int, size_t); int memcmp(const void *, const void *, size_t);
int *__get_errno_ptr(void);
#define errno (*__get_errno_ptr())
typedef int sig_atomic_t;
#define SIG_IGN ((void (*)(int))1)
enum { O_RDONLY = 0, O_WRONLY = 1, O_CREAT = 0x100, O_TRUNC = 0x200, SEEK_SET = 0, SEEK_END = 2, EINTR = 4, EINVAL = 22, ENOSPC = 28, ENOTSUP = 48, ENOSYS = 89,
	SIGHUP = 1, SIGINT = 2, SIGPIPE = 13, SIGTERM = 15 };
#endif
#endif
