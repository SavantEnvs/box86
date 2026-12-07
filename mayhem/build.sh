#!/usr/bin/env bash
#
# mayhem/build.sh — build box86 for fuzzing, and its own test suite.
#
# box86 is a userspace x86 (i386) Linux emulator; it only builds as a 32-bit program, so both builds use
# -m32 with upstream's documented x86 options (-DLD80BITS=1 -DNOALIGN=1). Two independent trees:
#   build-fuzz/  the CLI with $SANITIZER_FLAGS + SanCov + DWARF 3; its main() is renamed
#                box86_upstream_main and mayhem/box86_fuzz_main.c supplies the file-input front end
#                -> /mayhem/box86_fuzz (the Mayhem targets)
#   build-test/  the stock CLI with upstream's normal flags; mayhem/test.sh runs its ctest suite.
# Both directories are covered by upstream's .gitignore (build*/).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export CC CXX

cd "$SRC"
FUZZ_DIR="$SRC/build-fuzz"
mkdir -p "$FUZZ_DIR"

# box86 casts between function-pointer types by design (its native-library wrappers), which UBSan's
# -fsanitize=function rejects on the first call, and its x86 build (NOALIGN, upstream's documented
# option for x86 hosts) reads and writes guest memory unaligned on purpose, which -fsanitize=alignment
# rejects on the first emulated instruction. -fsanitize=pointer-overflow and nonnull-attribute are relaxed too:
# box86context.c AddTLSPartition does `memmove(NULL + 0, NULL, 0)` (a still-empty TLS block) for almost
# every library it loads, which would stop the library target at the same line on nearly every input.
# Those four checks are relaxed; ASan and the rest of UBSan
# stay halting.
FUZZ_CFLAGS="-m32 $SANITIZER_FLAGS -fno-sanitize=function,alignment,pointer-overflow,nonnull-attribute -fsanitize=fuzzer-no-link $DEBUG_FLAGS"

# 1) The fuzz front end, the LSan hook and the allocator-consistency shim (mayhem/libc_alloc.c), as objects linked into every executable of the fuzz tree (also
#    CMake's own try-compile programs, whose main() the rename turns into box86_upstream_main too).
"$CC" $FUZZ_CFLAGS -c "$SRC/mayhem/box86_fuzz_main.c" -o "$FUZZ_DIR/box86_fuzz_main.o"
"$CC" $FUZZ_CFLAGS -c "$SRC/mayhem/lsan_off.c" -o "$FUZZ_DIR/lsan_off.o"
"$CC" $FUZZ_CFLAGS -c "$SRC/mayhem/libc_alloc.c" -o "$FUZZ_DIR/libc_alloc.o"

# 2) The sanitized box86 CLI.
cmake -S "$SRC" -B "$FUZZ_DIR" -DLD80BITS=1 -DNOALIGN=1 -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_FLAGS="$FUZZ_CFLAGS -Dmain=box86_upstream_main" \
  -DCMAKE_ASM_FLAGS="-m32" \
  -DCMAKE_EXE_LINKER_FLAGS="-m32 $SANITIZER_FLAGS $DEBUG_FLAGS $FUZZ_DIR/box86_fuzz_main.o $FUZZ_DIR/lsan_off.o $FUZZ_DIR/libc_alloc.o"
# The front-end objects ride in the linker flags, which CMake does not track: always relink.
rm -f "$FUZZ_DIR/box86"
cmake --build "$FUZZ_DIR" -j"$MAYHEM_JOBS" --target box86
cp -f "$FUZZ_DIR/box86" "$SRC/box86_fuzz"

# 3) The test build: upstream's normal flags (only -m32 and the documented options), run by test.sh.
cmake -S "$SRC" -B "$SRC/build-test" -DLD80BITS=1 -DNOALIGN=1 -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_FLAGS="-m32 $COVERAGE_FLAGS" -DCMAKE_ASM_FLAGS="-m32" \
  -DCMAKE_EXE_LINKER_FLAGS="-m32 $COVERAGE_FLAGS"
cmake --build "$SRC/build-test" -j"$MAYHEM_JOBS" --target box86
