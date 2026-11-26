#!/bin/bash
# Runs the test suites inside emulated Linux containers for several CPU architectures, then every
# architecture opens every other architecture's capsule (xdir/). Usage: tests/xarch.sh <log-dir>
L="$1"; mkdir -p "$L"; cd "$(dirname "$0")/.."
PAIRS="x86_64-unknown-linux-gnu:linux/amd64 i686-unknown-linux-gnu:linux/386 aarch64-unknown-linux-gnu:linux/arm64 armv7-unknown-linux-gnueabihf:linux/arm/v7 s390x-unknown-linux-gnu:linux/s390x riscv64gc-unknown-linux-gnu:linux/riscv64"
run() { docker run --rm --platform "$1" -v "$PWD":/w -w /w -e UNTYL_TMP=/tmp/b debian:trixie-slim bash -c "$2"; }
for pr in $PAIRS; do t=${pr%%:*}; p=${pr#*:}; b=target/$t/release/untyl
  ( run $p "uname -m; $b selftest --quick; for f in crypto arithmetic payload passwords 'files: hostile' 'lock, we can' corruption chaos; do $b brutal \"\$f\" --quick; done; $b xmake xdir linux-${t%%-*}" > "$L/$t.p1.log" 2>&1; echo "exit $?" >> "$L/$t.p1.log" ) &
done; wait
for pr in $PAIRS; do t=${pr%%:*}; p=${pr#*:}; ( run $p "target/$t/release/untyl xopen xdir" > "$L/$t.p2.log" 2>&1 ) & done; wait
for pr in $PAIRS; do t=${pr%%:*}
  echo "== $t: $(head -1 $L/$t.p1.log) | tests: $(grep -cE '^PASS' $L/$t.p1.log) passed, $(grep -cE '^FAIL' $L/$t.p1.log) failed | matrix: $(grep -c '^PASS' $L/$t.p2.log) opened, $(grep -c '^FAIL' $L/$t.p2.log) failed"
  grep -hE "^FAIL|panicked|error:" $L/$t.p1.log $L/$t.p2.log | head -5
done
