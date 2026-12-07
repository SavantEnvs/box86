// box86 replaces malloc/calloc/realloc/free for the whole process (src/mallochook.c) and serves them
// from glibc's __libc_malloc family. AddressSanitizer's own versions of the libc functions that
// allocate (strdup, strndup, getline, getdelim) return memory from ASan's heap instead, so when box86
// later free()s such a buffer it reaches glibc's free with a foreign pointer and glibc aborts
// ("free(): invalid pointer", e.g. rcfile.c DeleteParams on every rc file that sets a parameter). That
// abort is a sanitizer/allocator mismatch, not a box86 bug, and a plain build never sees it.
//
// Linked into the fuzz binary only, these definitions take the place of the sanitizer's for box86's
// calls, and allocate with malloc/realloc, i.e. box86's own allocator, as glibc's versions do.
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

char *strdup(const char *s) {
    size_t n = strlen(s) + 1;
    char *d = malloc(n);
    if (d) memcpy(d, s, n);
    return d;
}

char *strndup(const char *s, size_t max) {
    size_t n = strnlen(s, max);
    char *d = malloc(n + 1);
    if (d) { memcpy(d, s, n); d[n] = 0; }
    return d;
}

ssize_t getdelim(char **lineptr, size_t *n, int delim, FILE *f) {
    if (!lineptr || !n || !f) { errno = EINVAL; return -1; }
    size_t len = 0;
    int c;
    flockfile(f);
    while ((c = getc_unlocked(f)) != EOF) {
        if (!*lineptr || len + 2 > *n) {
            size_t nn = *n ? *n * 2 : 128;
            while (nn < len + 2) nn *= 2;
            char *p = realloc(*lineptr, nn);
            if (!p) { funlockfile(f); errno = ENOMEM; return -1; }
            *lineptr = p;
            *n = nn;
        }
        (*lineptr)[len++] = (char)c;
        if (c == delim) break;
    }
    funlockfile(f);
    if (len == 0) return -1;
    (*lineptr)[len] = 0;
    return (ssize_t)len;
}

ssize_t getline(char **lineptr, size_t *n, FILE *f) { return getdelim(lineptr, n, '\n', f); }
