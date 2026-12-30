#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# 1) Upstream (autotools). The git checkout ships no configure: generate it (idempotent, offline), then
#    build out of tree. mayhem/build-fuzz (sanitized, DWARF 3) and mayhem/build-test (normal flags) are
#    gitignored via mayhem/.gitignore, so `git clean -ffdX` removes them and this script recreates them.
libtoolize -ci
autoreconf -fi

CONF_OPTS="--disable-shared --enable-static --without-pyldns --without-p5-dns-ldns --disable-gost --disable-rpath"

# normal-flags build first, for the functional oracle (test.sh only RUNS ldns_selftest)
rm -rf "$SRC/mayhem/build-test" && mkdir -p "$SRC/mayhem/build-test" && cd "$SRC/mayhem/build-test"
(env -u CFLAGS -u LDFLAGS "$SRC/configure" CC="$CC" CFLAGS="-O2 $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS" $CONF_OPTS)
mkdir -p compat
make -j"$MAYHEM_JOBS" lib
$CC -O2 $COVERAGE_FLAGS -I"$SRC/mayhem/build-test" -I"$SRC" "$SRC/mayhem/selftest.c" \
    "$SRC/mayhem/build-test/.libs/libldns.a" -lssl -lcrypto -o /mayhem/ldns_selftest
# upstream's own tests: the example programs the offline tpkg tests drive, and the C unit tests
# (test/12,13,15,16-unit-tests-*.tpkg), compiled against the same normal-flags library.
make -j"$MAYHEM_JOBS" examples
mkdir -p /mayhem/upstream-tests
for t in 12-unit-tests-dnssec 13-unit-tests-base 15-unit-tests-rrtypes 16-unit-tests-edns; do
  $CC -O2 $COVERAGE_FLAGS -I"$SRC/mayhem/build-test" -I"$SRC" "$SRC/test/$t.tpkg/$t.c" \
      "$SRC/mayhem/build-test/.libs/libldns.a" -lssl -lcrypto -o "/mayhem/upstream-tests/$t"
done

# sanitized fuzz build. The library is also built with SanCov (fuzzer-no-link) so the fuzzer sees its edges.
# -fno-sanitize=nonnull-attribute is the one UBSan check relaxed: ldns_rdf_new_frm_data() does memcpy(dst, NULL, 0)
# for empty rdata, which is benign but aborts the run on ~every empty rdf text before it can explore.
rm -rf "$SRC/mayhem/build-fuzz" && mkdir -p "$SRC/mayhem/build-fuzz" && cd "$SRC/mayhem/build-fuzz"
(env -u CFLAGS -u LDFLAGS "$SRC/configure" CC="$CC" CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link -fno-sanitize=nonnull-attribute" LDFLAGS="$SANITIZER_FLAGS" $CONF_OPTS)
mkdir -p compat
make -j"$MAYHEM_JOBS" lib
LIB="$SRC/mayhem/build-fuzz/.libs/libldns.a"

# 2) Harnesses: fuzzer + standalone reproducer, both with LSan off and DWARF 3.
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o /tmp/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o /tmp/standalone_main.o
for h in fuzz_wire2pkt fuzz_rr_frm_str fuzz_rdf_frm_str fuzz_zone fuzz_misc_parsers fuzz_config_files fuzz_key_file; do
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE -I"$SRC/mayhem/build-fuzz" -I"$SRC" \
      "$SRC/mayhem/$h.c" /tmp/lsan_off.o "$LIB" -lssl -lcrypto -o "/mayhem/$h"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -I"$SRC/mayhem/build-fuzz" -I"$SRC" \
      "$SRC/mayhem/$h.c" /tmp/standalone_main.o /tmp/lsan_off.o "$LIB" -lssl -lcrypto -o "/mayhem/$h-standalone"
done
