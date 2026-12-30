#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

B="$SRC/mayhem/build-test/examples"
T="$SRC/test"
pass=0; fail=0
ok() { pass=$((pass+1)); echo "PASS $1"; }
bad() { fail=$((fail+1)); echo "FAIL $1" >&2; }

# 1) upstream's C unit tests (test/12, 13, 15, 16 *.tpkg), built by build.sh; each returns non-zero on any
#    failed check and prints its own diagnostics. 12 additionally must not print "Bad"/"failed" lines.
for t in 12-unit-tests-dnssec 13-unit-tests-base 15-unit-tests-rrtypes 16-unit-tests-edns; do
  [ -x "/mayhem/upstream-tests/$t" ] || { echo "missing /mayhem/upstream-tests/$t (build.sh must build it)" >&2; bad "$t (missing)"; continue; }
  if out="$("/mayhem/upstream-tests/$t" 2>&1)"; then ok "$t"; else bad "$t"; printf '%s\n' "$out" | tail -20 >&2; fi
done

# 2) upstream's offline tpkg tests (they need only local files), run against the built example programs.
#    Same commands and assertions as the .test scripts, with paths adjusted to the out-of-tree build.
for x in ldns-read-zone ldns-compare-zones ldns-verify-zone ldns-keygen ldns-signzone; do
  [ -x "$B/$x" ] || { echo "missing $B/$x (build.sh must build it)" >&2; exit 1; }
done
tp() { cd "$T/$1.tpkg" || exit 1; }

# 08-zonereader: golden diff of ldns-read-zone -b
( tp 08-zonereader; "$B/ldns-read-zone" -b 08-zonereader.inputzone | diff - 08-zonereader.outputzone >/dev/null ) && ok 08-zonereader || bad 08-zonereader
# 14-read-zone
( tp 14-read-zone; "$B/ldns-read-zone" 14-read-zone.db >/dev/null ) && ok 14-read-zone || bad 14-read-zone
# 26..29: read-zone output must contain a known string
for pair in 26-loc-centimetre:0.10m 27-tab-between-cstrings:weirdo 28-tab-instead-of-space:customer-service 29-generic-rdata-tab:CLASS32; do
  n="${pair%%:*}"; g="${pair#*:}"
  ( tp "$n"; o="$("$B/ldns-read-zone" "$n.db")" && printf '%s\n' "$o" | grep -q -- "$g" ) && ok "$n" || bad "$n"
done
# 10-ldns-compare-zones: golden diff
( tp 10-ldns-compare-zones; "$B/ldns-compare-zones" -as 10-ldns-compare-zones.zone1 10-ldns-compare-zones.zone2 | diff - 10-ldns-compare-zones.diffs >/dev/null ) && ok 10-ldns-compare-zones || bad 10-ldns-compare-zones
# 25-ZONEMD: the five RFC 8976 appendix zones must verify; the repeated-scheme zone must NOT
(
  tp 25-ZONEMD
  for z in A.1.Simple-EXAMPLE-Zone A.2.Complex-EXAMPLE-Zone A.3.EXAMPLE-Zone-with-multiple-digests A.5.The-ROOT-SERVERS.NET-Zone; do
    "$B/ldns-verify-zone" -ZV 4 "$z" >/dev/null 2>&1 || exit 1
  done
  "$B/ldns-verify-zone" -ZZZV 4 -t 20181021203928 A.4.The-URI.ARPA-Zone >/dev/null 2>&1 || exit 1
  ! "$B/ldns-verify-zone" -ZV 4 repeated-ZONEMD-scheme-and-algorithm >/dev/null 2>&1
) && ok 25-ZONEMD || bad 25-ZONEMD

# 19-keygen: generate keys offline with ldns-keygen, then ldns-read-zone must reproduce each .key line, and the
# key file must carry the requested size. Runs in a scratch copy (keygen writes into the cwd).
(
  W="$(mktemp -d)" && cd "$W" || exit 1
  trap 'rm -rf "$W"' EXIT
  chk() {  # chk <name> <bits> <keygen args...>
    local name="$1" bits="$2"; shift 2
    local k; k="$("$B/ldns-keygen" -r /dev/zero "$@")" || return 1
    [ -s "$k.key" ] || return 1
    "$B/ldns-read-zone" "$k.key" | tail -1 | sed -e "s/3600[	 ]*IN/IN/" | diff - "$k.key" >/dev/null || return 1
    [ -z "$bits" ] || grep -q "${bits}b" "$k.key"
  }
  chk rsa 512 -b 512 -a RSASHA1 rsa.com &&
  chk ecdsa 384 -a ECDSAP384SHA384 ecdsa.com &&
  chk hmac "" -b 512 -a hmac-md5.sig-alg.reg.int hmac.com &&
  chk rsa256 512 -b 512 -a RSASHA256 256.com &&
  chk rsa512 1024 -b 1024 -a RSASHA512 512.com
) && ok 19-keygen || bad 19-keygen
# 20-sign-zone: ldns-signzone signs the shipped zone with the shipped Kjelte keys, ldns-verify-zone must accept it
# and the signed zone must contain RRSIG and NSEC records.
(
  W="$(mktemp -d)" && cp -r "$T/20-sign-zone.tpkg/." "$W" && cd "$W" || exit 1
  trap 'rm -rf "$W"' EXIT
  "$B/ldns-signzone" -b jelte.nlnetlabs.nl Kjelte.nlnetlabs.nl.+005+09693 >/dev/null 2>&1 || exit 1
  "$B/ldns-verify-zone" jelte.nlnetlabs.nl.signed >/dev/null 2>&1 || exit 1
  grep -q RRSIG jelte.nlnetlabs.nl.signed && grep -q NSEC jelte.nlnetlabs.nl.signed
) && ok 20-sign-zone || bad 20-sign-zone

# Not run: 03-run/04-run-normal/17/18/21 (need drill + a local test name server or open sockets; 03 only asserts
# a connection failure), 01/60/999 (compile checks), 05/09/codingstyle/33 (source lint/doc checks), 32 (needs an
# external unbound build), 30/31 (Python bindings, disabled).

# 3) Mayhem's own known-answer probe, kept as an addition: /mayhem/ldns_selftest prints one result line per
#    check (RR text round trips, rdata parsers, wire encode/decode, zone parsing, durations), compared with
#    the golden mayhem/selftest.expected.
[ -x /mayhem/ldns_selftest ] || { echo "missing /mayhem/ldns_selftest (build.sh must build it)" >&2; emit_ctrf "ldns-tests" "$pass" $((fail+1)) 0; exit 1; }
actual="$(/mayhem/ldns_selftest 2>&1)" || true
expected="$(cat "$SRC/mayhem/selftest.expected")"
n=$(printf '%s\n' "$expected" | wc -l)
for i in $(seq 1 "$n"); do
  e="$(printf '%s\n' "$expected" | sed -n "${i}p")"
  a="$(printf '%s\n' "$actual" | sed -n "${i}p")"
  if [ "$e" = "$a" ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "MISMATCH line $i:" >&2; echo "  expected: $e" >&2; echo "  actual:   $a" >&2; fi
done
emit_ctrf "ldns-tpkg-unit+selftest" "$pass" "$fail" 0
