// mayhem/box86_fuzz_main.c — file-input front end for the box86 CLI.
//
// box86's own main() is compiled as `box86_upstream_main` (build.sh passes -Dmain=box86_upstream_main
// to the project build, and links this object as the program's main). This wrapper only stages the
// fuzz input where the CLI reads it, then hands over to box86's unmodified main():
//
//   box86_fuzz elf  <file>   the file is the x86 program:  `box86 <file>`
//   box86_fuzz dump <file>   same, with BOX86_DUMP=1 (the ELF table dumpers)
//   box86_fuzz code <file>   the file is raw x86 code, wrapped in a minimal i386 ELF (one RWX PT_LOAD,
//                            entry at the code, followed by exit(0) via int 0x80): `box86 <that elf>`
//   box86_fuzz rc   <file>   the file is the rc config:     `BOX86_RCFILE=<file> box86 tests/test01`
//   box86_fuzz lib  <file>   the file is an x86 shared lib: `BOX86_LD_PRELOAD=<file> box86 tests/test01`
//   box86_fuzz <anything else...>  plain `box86 ...`
//
// Why staging: box86 refuses a program file without the exec bit ("is not an executable file"), and
// a fuzzer's input file has none, so the input is copied to a 0700 file (./box86-fuzz-input, else a
// temp file under $TMPDIR) which is removed at exit. Nothing else is kept between runs: each run is its own process.
#define _GNU_SOURCE
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern char **environ;
int box86_upstream_main(int argc, const char **argv, char **env);

static char staged[PATH_MAX];

static void unstage(void) {
    if (staged[0]) unlink(staged);
}

static unsigned char *read_all(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(1); }
    size_t cap = 4096, n = 0;
    unsigned char *buf = malloc(cap);
    size_t r;
    while (buf && (r = fread(buf + n, 1, cap - n, f)) > 0) {
        n += r;
        if (n == cap) buf = realloc(buf, cap *= 2);
    }
    fclose(f);
    if (!buf) { perror("malloc"); exit(1); }
    *len = n;
    return buf;
}

// Write the bytes to a fresh 0700 temp file with the given suffix; returns its path.
static const char *stage(const unsigned char *data, size_t len, const char *suffix) {
    // A fixed name in the (writable) working directory, overwritten by each run, so a run that dies
    // before its atexit cleanup leaves no pile of files; else a unique file under $TMPDIR (or /tmp).
    char cwd[PATH_MAX];
    int fd = -1;
    if (getcwd(cwd, sizeof(cwd))) {
        snprintf(staged, sizeof(staged), "%s/box86-fuzz-input%s", cwd, suffix);
        fd = open(staged, O_WRONLY | O_CREAT | O_TRUNC, 0700);
    }
    if (fd < 0) {
        const char *tmp = getenv("TMPDIR");
        if (!tmp || !*tmp) tmp = "/tmp";
        snprintf(staged, sizeof(staged), "%s/box86-fuzz-XXXXXX%s", tmp, suffix);
        fd = mkstemps(staged, (int)strlen(suffix));
        if (fd < 0) { perror("mkstemps"); exit(1); }
    }
    atexit(unstage);
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w <= 0) { perror("write"); exit(1); }
        off += (size_t)w;
    }
    fchmod(fd, 0700);
    close(fd);
    return staged;
}

static void put16(unsigned char *p, uint16_t v) { memcpy(p, &v, 2); }
static void put32(unsigned char *p, uint32_t v) { memcpy(p, &v, 4); }

// A minimal static i386 ET_EXEC: ELF header + one PT_LOAD (RWX) mapping the whole file at 0x08048000;
// the entry point is the first code byte, and an exit(0) syscall follows the code.
static unsigned char *wrap_code(const unsigned char *code, size_t len, size_t *out_len) {
    static const unsigned char tail[] = {0xb8, 0x01, 0, 0, 0, 0x31, 0xdb, 0xcd, 0x80}; // mov eax,1; xor ebx,ebx; int 0x80
    const uint32_t base = 0x08048000, hdr = 52 + 32;
    size_t total = hdr + len + sizeof(tail);
    unsigned char *e = calloc(1, total);
    if (!e) { perror("calloc"); exit(1); }
    memcpy(e, "\x7f" "ELF", 4);
    e[4] = 1; e[5] = 1; e[6] = 1;          // ELFCLASS32, little endian, EV_CURRENT
    put16(e + 16, 2);                      // e_type = ET_EXEC
    put16(e + 18, 3);                      // e_machine = EM_386
    put32(e + 20, 1);                      // e_version
    put32(e + 24, base + hdr);             // e_entry
    put32(e + 28, 52);                     // e_phoff
    put16(e + 40, 52);                     // e_ehsize
    put16(e + 42, 32);                     // e_phentsize
    put16(e + 44, 1);                      // e_phnum
    put16(e + 46, 40);                     // e_shentsize
    unsigned char *ph = e + 52;
    put32(ph + 0, 1);                      // PT_LOAD
    put32(ph + 4, 0);                      // p_offset
    put32(ph + 8, base);                   // p_vaddr
    put32(ph + 12, base);                  // p_paddr
    put32(ph + 16, (uint32_t)total);       // p_filesz
    put32(ph + 20, (uint32_t)total);       // p_memsz
    put32(ph + 24, 7);                     // p_flags = RWX
    put32(ph + 28, 0x1000);                // p_align
    memcpy(e + hdr, code, len);
    memcpy(e + hdr + len, tail, sizeof(tail));
    *out_len = total;
    return e;
}

// The fixed guest program for the rc/lib modes: upstream's own tests/test01 (prints "Hello World").
static const char *host_program(void) {
    const char *p = getenv("BOX86_FUZZ_PROGRAM");
    if (p && *p) return p;
    static char path[PATH_MAX];
    const char *src = getenv("SRC");
    snprintf(path, sizeof(path), "%s/tests/test01", (src && *src) ? src : "/mayhem");
    return path;
}

int main(int argc, char **argv) {
    if (argc != 3 || (strcmp(argv[1], "elf") && strcmp(argv[1], "dump") && strcmp(argv[1], "code") &&
                      strcmp(argv[1], "rc") && strcmp(argv[1], "lib")))
        return box86_upstream_main(argc, (const char **)argv, environ);

    const char *mode = argv[1], *input = argv[2];
    setenv("BOX86_NOBANNER", "1", 1);
    const char *nargv[3] = {argv[0], NULL, NULL};
    size_t len;
    unsigned char *data;

    if (!strcmp(mode, "elf") || !strcmp(mode, "dump")) {
        if (!strcmp(mode, "dump")) setenv("BOX86_DUMP", "1", 1);
        data = read_all(input, &len);
        nargv[1] = stage(data, len, "");
    } else if (!strcmp(mode, "code")) {
        size_t elen;
        data = read_all(input, &len);
        unsigned char *elf = wrap_code(data, len, &elen);
        nargv[1] = stage(elf, elen, "");
        free(elf);
    } else if (!strcmp(mode, "rc")) {
        char *abs = realpath(input, NULL);
        setenv("BOX86_RCFILE", abs ? abs : input, 1);
        nargv[1] = host_program();
        data = NULL;
    } else { // lib
        data = read_all(input, &len);
        setenv("BOX86_LD_PRELOAD", stage(data, len, ".so"), 1);
        nargv[1] = host_program();
    }
    free(data);
    // box86 rewrites its argv strings in place (main.c moves argv[1..] over argv[0]) and so relies on
    // the kernel's layout: all argument strings back to back in one block. Rebuild that layout.
    size_t l0 = strlen(nargv[0]) + 1, l1 = strlen(nargv[1]) + 1;
    char *block = malloc(l0 + l1);
    if (!block) { perror("malloc"); exit(1); }
    memcpy(block, nargv[0], l0);
    memcpy(block + l0, nargv[1], l1);
    const char *kargv[3] = {block, block + l0, NULL};
    return box86_upstream_main(2, kargv, environ);
}
