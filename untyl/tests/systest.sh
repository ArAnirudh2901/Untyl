#!/bin/bash
# System-level failure tests for the `tlh` CLI: crashes (kill -9) during lock, solve and
# extraction; full disk; exFAT and case-sensitive volumes; read-only targets; concurrent opens;
# passwords; damaged transfers; peak memory and throughput on 1.3 GB.
# Usage: tests/systest.sh <work-dir> <corpus-dir>
set -u
T="$(cd "$(dirname "$0")/.." && pwd)/target/release/untyl"
W="$1/sys"; C="$2"
rm -rf "$W"; mkdir -p "$W"
pass=0; fail=0
ok()  { echo "PASS $*"; pass=$((pass+1)); }
bad() { echo "FAIL $*"; fail=$((fail+1)); }
fast=(--receiver mac-m2-native)
secs() { awk '/^real/{print $2}' "$1"; }
rssmb() { awk '/maximum resident set size/{printf "%.0f", $1/1048576}' "$1"; }
leftovers() { ls -A "$1" | grep -c untyl-partial; }

mkdir -p "$W/in"; head -c 5000000 /dev/urandom > "$W/in/data.bin"; echo "hello" > "$W/in/note.txt"

# 1. kill -9 in the middle of an 8-second solve, then resume
"$T" lock "$W/in" "$W/c8.untyl" --seconds 8 "${fast[@]}" > "$W/lock8.log" 2>&1 || bad "lock 8 s capsule: $(tail -1 "$W/lock8.log")"
"$T" open "$W/c8.untyl" "$W/out1" > "$W/open1.log" 2>&1 & pid=$!
sleep 5; kill -9 $pid 2>/dev/null; wait $pid 2>/dev/null
[ -f "$W/c8.untyl.untyl-ckpt" ] && ok "a checkpoint was on disk when the solver was killed" || bad "no checkpoint after kill -9"
[ ! -e "$W/out1" ] && ok "no output appeared from the killed run" || bad "the killed run left output"
/usr/bin/time -p "$T" open "$W/c8.untyl" "$W/out1" > "$W/open1b.log" 2> "$W/t1.txt"
grep -q resuming "$W/open1b.log" && ok "resumed after kill -9 (second run took $(secs "$W/t1.txt") s of ~8 s)" || bad "did not resume"
cmp -s "$W/in/data.bin" "$W/out1/in/data.bin" && cmp -s "$W/in/note.txt" "$W/out1/in/note.txt" && ok "output byte-exact after crash and resume" || bad "output differs after resume"
[ ! -e "$W/c8.untyl.untyl-ckpt" ] && ok "checkpoint deleted after success" || bad "checkpoint left behind"

# 2. a corrupted checkpoint file must not produce a wrong result
"$T" open "$W/c8.untyl" "$W/out2" > /dev/null 2>&1 & pid=$!
sleep 4; kill -9 $pid 2>/dev/null; wait $pid 2>/dev/null
if [ -f "$W/c8.untyl.untyl-ckpt" ]; then
  python3 -I -c "import sys;p=sys.argv[1];b=bytearray(open(p,'rb').read());b[len(b)//2]^=0x5a;open(p,'wb').write(b)" "$W/c8.untyl.untyl-ckpt"
  "$T" open "$W/c8.untyl" "$W/out2" > "$W/open2.log" 2>&1 && cmp -s "$W/in/data.bin" "$W/out2/in/data.bin" && ok "a corrupted checkpoint is survived (correct output)" || bad "corrupted checkpoint: $(tail -1 "$W/open2.log")"
else bad "no checkpoint to corrupt"; fi

# 3. kill -9 during a 1.3 GB lock, then lock again
# kill while the capsule is half-written (wait for >100 MB in the partial file)
"$T" lock "$C/big" "$W/big.untyl" --seconds 1 "${fast[@]}" > /dev/null 2>&1 & pid=$!
for i in $(seq 1 400); do p=$(ls "$W" | grep -m1 'big.untyl.untyl-partial'); [ -n "$p" ] && [ "$(stat -f%z "$W/$p" 2>/dev/null || echo 0)" -gt 100000000 ] && break; sleep 0.02; done
kill -9 $pid 2>/dev/null; wait $pid 2>/dev/null
[ ! -e "$W/big.untyl" ] && ok "a killed lock never leaves a capsule under the final name ($(leftovers "$W") partial file left)" || bad "killed lock left big.untyl"
/usr/bin/time -l -p "$T" lock "$C/big" "$W/big.untyl" --seconds 1 "${fast[@]}" > "$W/lockbig.log" 2> "$W/tl.txt" && ok "1.3 GB lock after a crash: $(secs "$W/tl.txt") s, peak memory $(rssmb "$W/tl.txt") MB" || bad "lock big: $(tail -1 "$W/lockbig.log")"

# 4. open 1.3 GB: throughput and memory; kill during extraction
/usr/bin/time -l -p "$T" open "$W/big.untyl" "$W/bigout" > "$W/openbig.log" 2> "$W/to.txt" && ok "1.3 GB open: $(secs "$W/to.txt") s, peak memory $(rssmb "$W/to.txt") MB" || bad "open big: $(tail -1 "$W/openbig.log")"
cmp -s "$C/big/random-256MiB.bin" "$W/bigout/big/random-256MiB.bin" && cmp -s "$C/big/sparse-zero-1GiB.bin" "$W/bigout/big/sparse-zero-1GiB.bin" && ok "1.3 GB byte-exact" || bad "1.3 GB differs"
rm -rf "$W/bigout"
# kill while extraction is half-way (wait for >200 MB in the partial folder)
"$T" open "$W/big.untyl" "$W/bigout3" > /dev/null 2>&1 & pid=$!
for i in $(seq 1 600); do p=$(ls "$W" | grep -m1 'bigout3.untyl-partial'); [ -n "$p" ] && [ "$(du -sk "$W/$p" 2>/dev/null | cut -f1)" -gt 200000 ] && break; sleep 0.02; done
kill -9 $pid 2>/dev/null; wait $pid 2>/dev/null
[ ! -e "$W/bigout3" ] && ok "a killed extraction never leaves output under the final name" || bad "killed extraction left bigout3"
"$T" open "$W/big.untyl" "$W/bigout3" > /dev/null 2>&1 && ok "extraction after a crash succeeds" || bad "re-extraction failed"
rm -rf "$W"/bigout3* "$W"/*.untyl-partial-*

# 5. full disk (64 MB volume)
hdiutil create -size 64m -fs APFS -volname TLHFULL "$W/full.dmg" > /dev/null && hdiutil attach "$W/full.dmg" -mountpoint "$W/mnt-full" -nobrowse > /dev/null
"$T" lock "$C/big/random-256MiB.bin" "$W/mnt-full/x.untyl" --seconds 1 "${fast[@]}" > "$W/full1.log" 2>&1 && bad "lock onto a full disk claimed success" || ok "lock onto a full disk fails: $(tail -1 "$W/full1.log")"
"$T" open "$W/big.untyl" "$W/mnt-full/out" > "$W/full2.log" 2>&1 && bad "open onto a full disk claimed success" || ok "open onto a full disk fails: $(tail -1 "$W/full2.log")"
[ -z "$(ls -A "$W/mnt-full" | grep -v '^\.')" ] && ok "full disk: nothing left behind" || bad "full disk left: $(ls -A "$W/mnt-full")"
hdiutil detach "$W/mnt-full" > /dev/null

# 6. exFAT volume (USB sticks)
hdiutil create -size 300m -fs ExFAT -volname TLHEX "$W/ex.dmg" > /dev/null && hdiutil attach "$W/ex.dmg" -mountpoint "$W/mnt-ex" -nobrowse > /dev/null
"$T" lock "$C/sys" "$W/sys.untyl" --seconds 1 "${fast[@]}" > /dev/null 2>&1
"$T" open "$W/sys.untyl" "$W/mnt-ex/sysout" > "$W/ex1.log" 2>&1 && d=$(diff -rq -x '._*' "$C/sys" "$W/mnt-ex/sysout/sys" 2>&1) && [ -z "$d" ] && ok "56 system files extract byte-exact onto exFAT" || bad "exFAT: $(tail -1 "$W/ex1.log") | $(echo "$d" | head -3)"
echo "exFAT extras created by macOS: $(find "$W/mnt-ex/sysout" -name '._*' | wc -l | tr -d ' ')"
"$T" lock "$C/edge/names" "$W/edge.untyl" --seconds 1 "${fast[@]}" > /dev/null 2>&1
# macOS maps characters exFAT cannot store (" * : < > ? | tab newline) to private-use code points and back.
"$T" open "$W/edge.untyl" "$W/mnt-ex/edgeout" > "$W/ex2.log" 2>&1 && d=$(diff -rq -x '._*' "$C/edge/names" "$W/mnt-ex/edgeout/names" 2>&1) && [ -z "$d" ] && ok "odd names (quote, tab, newline, emoji, RTL, 255 bytes) round-trip through exFAT on macOS" || bad "exFAT names: $(tail -1 "$W/ex2.log") | $(echo "$d" | head -3)"
[ "$(leftovers "$W/mnt-ex")" = 0 ] && ok "exFAT: no partial output left" || bad "exFAT left partial output"
hdiutil detach "$W/mnt-ex" > /dev/null

# 7. names differing only by case: packed on a case-sensitive volume, opened on a case-insensitive one
hdiutil create -size 64m -fs "Case-sensitive APFS" -volname TLHCS "$W/cs.dmg" > /dev/null && hdiutil attach "$W/cs.dmg" -mountpoint "$W/mnt-cs" -nobrowse > /dev/null
mkdir -p "$W/mnt-cs/case"; echo upper > "$W/mnt-cs/case/A.txt"; echo lower > "$W/mnt-cs/case/a.txt"
"$T" lock "$W/mnt-cs/case" "$W/case.untyl" --seconds 1 "${fast[@]}" > /dev/null 2>&1
if "$T" open "$W/case.untyl" "$W/caseout" > "$W/cs1.log" 2>&1; then bad "A.txt and a.txt silently merged on a case-insensitive disk"; else ok "case collision refused on a case-insensitive disk (no overwrite): $(tail -1 "$W/cs1.log")"; fi
[ ! -e "$W/caseout" ] && ok "case collision: nothing left behind" || bad "case collision left output"
"$T" open "$W/case.untyl" "$W/mnt-cs/caseout" > /dev/null 2>&1 && [ "$(cat "$W/mnt-cs/caseout/case/A.txt")" = upper ] && [ "$(cat "$W/mnt-cs/caseout/case/a.txt")" = lower ] && ok "both files restored on a case-sensitive disk" || bad "case-sensitive restore failed"
hdiutil detach "$W/mnt-cs" > /dev/null

# 8. read-only destination
"$T" lock "$W/in/note.txt" "$W/n.untyl" --seconds 1 "${fast[@]}" > /dev/null 2>&1
mkdir "$W/ro"; chmod 555 "$W/ro"
"$T" open "$W/n.untyl" "$W/ro/out" > "$W/ro.log" 2>&1 && bad "wrote into a read-only folder" || ok "read-only destination fails cleanly: $(tail -1 "$W/ro.log")"
chmod 755 "$W/ro"

# 9. two opens of the same capsule at the same time
"$T" lock "$W/in" "$W/c3.untyl" --seconds 3 "${fast[@]}" > /dev/null 2>&1
"$T" open "$W/c3.untyl" "$W/p1" > /dev/null 2>&1 & a=$!
"$T" open "$W/c3.untyl" "$W/p2" > /dev/null 2>&1 & b=$!
wait $a; ra=$?; wait $b; rb=$?
[ $ra = 0 ] && [ $rb = 0 ] && cmp -s "$W/p1/in/data.bin" "$W/p2/in/data.bin" && ok "two simultaneous opens both succeed" || bad "concurrent opens: $ra $rb"

# 10. passwords through the environment
export TLH_PW='correct horse battery staple' TLH_BAD='wrong'
"$T" lock "$W/in/note.txt" "$W/pw.untyl" --seconds 1 "${fast[@]}" --password-env TLH_PW > /dev/null 2>&1
"$T" open "$W/pw.untyl" "$W/pw0" > "$W/pw0.log" 2>&1 && bad "opened without the password" || ok "no password: $(tail -1 "$W/pw0.log")"
"$T" open "$W/pw.untyl" "$W/pw1" --password-env TLH_BAD > "$W/pw1.log" 2>&1 && bad "opened with a wrong password" || ok "wrong password: $(tail -1 "$W/pw1.log")"
"$T" open "$W/pw.untyl" "$W/pw2" --password-env TLH_PW > /dev/null 2>&1 && cmp -s "$W/in/note.txt" "$W/pw2/note.txt" && ok "right password opens" || bad "right password failed"

# 11. damaged transfers
head -c $(( $(stat -f%z "$W/n.untyl") / 2 )) "$W/n.untyl" > "$W/half.untyl"
"$T" open "$W/half.untyl" "$W/h" > "$W/half.log" 2>&1 && bad "half a capsule opened" || ok "interrupted download: $(tail -1 "$W/half.log")"
cp "$W/n.untyl" "$W/nl.untyl"; printf '\n' >> "$W/nl.untyl"
"$T" open "$W/nl.untyl" "$W/nl" > "$W/nl.log" 2>&1 && bad "capsule with an added newline opened" || ok "added trailing newline (text-mode transfer): $(tail -1 "$W/nl.log")"
python3 -I -c "import sys;b=open(sys.argv[1],'rb').read().replace(b'\n',b'\r\n');open(sys.argv[2],'wb').write(b)" "$W/n.untyl" "$W/crlf.untyl"
"$T" open "$W/crlf.untyl" "$W/crlf" > "$W/crlf.log" 2>&1 && bad "CRLF-converted capsule opened" || ok "CRLF conversion: $(tail -1 "$W/crlf.log")"

rm -rf "$W"/*.dmg
echo; echo "$pass passed, $fail failed"
[ $fail = 0 ]
