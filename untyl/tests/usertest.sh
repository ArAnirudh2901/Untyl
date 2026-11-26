#!/bin/bash
# User-level test with real files: lock with a short timer, then try to open early and to
# bypass the lock by changing file properties (dates, name, extension, permissions, flags,
# quarantine/Finder tags, copies, zip round trip) or by editing the capsule bytes.
# Usage: tests/usertest.sh <work-dir> <file-or-folder>...
set -u
T="$(cd "$(dirname "$0")/.." && pwd)/target/release/untyl"
W="$1/usertest"; shift
rm -rf "$W" 2>/dev/null || { chflags -R nouchg "$W" 2>/dev/null; rm -rf "$W"; }
mkdir -p "$W"
pass=0; fail=0
ok()  { echo "PASS $*"; pass=$((pass+1)); }
bad() { echo "FAIL $*"; fail=$((fail+1)); }
secs() { awk '/^real/{print $2}' "$1"; }
SEC=6
same() { if [ -d "$1" ]; then diff -rq "$1" "$2" > /dev/null 2>&1; else cmp -s "$1" "$2"; fi; }

i=0
for src in "$@"; do
  i=$((i+1)); name=$(basename "$src"); cap="$W/item$i.untyl"
  "$T" lock "$src" "$cap" --seconds $SEC --receiver mac-m2-native > "$W/lock$i.log" 2>&1 || { bad "lock $name: $(tail -1 "$W/lock$i.log")"; continue; }
  # 1. opening early: stop the solver half-way; nothing may come out
  "$T" open "$cap" "$W/early$i" --no-ckpt > /dev/null 2>&1 & pid=$!
  sleep $((SEC / 2)); kill -9 $pid 2>/dev/null; wait $pid 2>/dev/null
  [ ! -e "$W/early$i" ] && ok "$name: stopped half-way, nothing readable came out" || bad "$name: early output exists"
  # 2. normal open: byte-exact, and the full time is needed
  /usr/bin/time -p "$T" open "$cap" "$W/out$i" > "$W/open$i.log" 2> "$W/t$i.txt"
  same "$src" "$W/out$i/$name" && ok "$name: opened byte-exact after $(secs "$W/t$i.txt") s (timer $SEC s)" || bad "$name: content differs"
done

# 3. property changes on one capsule: none may change the result or the time needed
base="$W/item1.untyl"; orig="$1"; oname=$(basename "$orig")
variant() { # name, then a command run on the copy $V
  local label="$1"; shift
  local d="$W/v-$(echo "$label" | tr -c 'a-z0-9' '-')"; mkdir -p "$d"
  V="$d/capsule.untyl"; cp "$base" "$V"
  eval "$@"
  local start=$(date +%s)
  if "$T" open "$V" "$d/out" > "$d/open.log" 2>&1 && same "$orig" "$d/out/$oname"; then
    ok "$label: still opens byte-exact, still took $(( $(date +%s) - start )) s"
  else bad "$label: $(tail -1 "$d/open.log")"; fi
}
variant "file dates set to the year 2099" 'touch -t 209901010000 "$V"'
variant "file dates set to 1970" 'touch -t 197001020000 "$V"'
variant "renamed to photo.jpg" 'mv "$V" "$(dirname "$V")/photo.jpg"; V="$(dirname "$V")/photo.jpg"'
variant "read-only and locked (chmod 444, chflags uchg)" 'chmod 444 "$V"; chflags uchg "$V"'
variant "quarantine flag and Finder tag added" 'xattr -w com.apple.quarantine "0081;00000000;Safari;" "$V"; xattr -w com.apple.metadata:_kMDItemUserTags "(\"Red\n6\")" "$V"'
variant "copied byte-by-byte into a new file" 'cat "$V" > "$V.new"; mv -f "$V.new" "$V"'
variant "zipped and unzipped (like an email attachment)" 'ditto -c -k "$V" "$V.zip"; rm -f "$V"; ditto -x -k "$V.zip" "$(dirname "$V")"; rm -f "$V.zip"'

# 4. editing what is inside the capsule: always refused
edit() { # label, byte offset expression
  local d="$W/e-$2"; mkdir -p "$d"; cp "$base" "$d/c.untyl"
  python3 -I -c "import sys;p=sys.argv[1];b=bytearray(open(p,'rb').read());i=int(sys.argv[2]);b[i]^=1;open(p,'wb').write(b)" "$d/c.untyl" "$2"
  "$T" open "$d/c.untyl" "$d/out" > "$d/open.log" 2>&1 && bad "$1 still opened" || ok "$1 is refused: $(tail -1 "$d/open.log" | cut -c1-90)"
}
hl=$(python3 -I -c "import sys;b=open(sys.argv[1],'rb').read(8);print(int.from_bytes(b[4:8],'big'))" "$base")
edit "a changed puzzle setting in the header" $((8 + hl / 2))
edit "a changed byte in the encrypted content" $((8 + hl + 200))
edit "a changed last byte" $(( $(stat -f%z "$base") - 1 ))

chflags -R nouchg "$W" 2>/dev/null
echo; echo "$pass passed, $fail failed"
[ $fail = 0 ]
