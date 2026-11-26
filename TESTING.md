# TLH-2 testing — how we try to break it (2026-11-26)

Code: `~/timelock/untyl` (Rust). Every result below is from Apple M2 hardware, running natively and in Google Chrome 158.

## 1. How to run

| Layer | Command | What it is |
|---|---|---|
| Self-tests | `untyl selftest` (native); `/web/index.html` in Chrome | 23 correctness tests. The same code runs natively and as WebAssembly |
| Attack suite | `untyl brutal --corpus DIR` | 23 tests designed to make TLH-2 fail |
| System tests | `tests/systest.sh WORK CORPUS` | 29 checks with real disk images, `kill -9` crashes, full disks, exFAT, case-sensitive volumes, concurrent opens and damaged transfers |
| Fuzzing | `cargo +nightly fuzz run <target>` (targets: `parse`, `header`, `resume`, `unpack`, `plan`) | Coverage-guided libFuzzer with AddressSanitizer. Seeds come from `untyl mkseeds fuzz/seeds` |
| Cross-platform | `untyl mkxplat xplat`, open `/web/index.html?xplat` in Chrome, then `untyl xcheck results.json` | A native capsule opens in Chrome, and a Chrome capsule opens natively |
| Overflow check | `cargo build && target/debug/untyl selftest && target/debug/untyl brutal --quick` | Debug build, where any integer overflow panics |

Browser tests need no extension. The page posts its results to the local test server (`core/serve.py`, bound to 127.0.0.1), which writes them to `untyl/results.json`.

## 2. Final results

### Pass counts

| Layer | Result |
|---|---|
| Self-tests | 23/23 native, 23/23 in Chrome |
| Attack suite | 23/23 |
| System tests | 29/29 |
| Debug build | 23/23 + 22/22 attack tests (everything except the real-file corpus), no overflow |
| Cross-platform | Both directions identical (native capsule with a 64 MiB Argon2id password opens in Chrome; Chrome capsule opens natively) |

### Fuzzing

Two rounds: 10 minutes per target on the old format, then 20 minutes per target on the final code. About 68 million inputs in total. **0 crashes, 0 panics, 0 oracle violations**, peak memory ≤ 413 MB.

The fuzzers check these oracles:

- the header decoder accepts only canonical encodings;
- a resumed solve never produces a wrong key;
- extraction never writes outside its target and never creates links;
- every plan the planner accepts can be locked under real rules.

### What the attack suite throws at it

| Area | Scale | Result |
|---|---|---|
| Chaos | 400 random capsules: 1–24 segments, fixed and hidden windows, k = 2…2048, 2048/3072/4096-bit N, random chunk sizes, payloads and Unicode passwords. Each solved with random work slices, random checkpoint/resume into fresh solvers, and up to 2 injected faults | All byte-exact. Along the way: 385 false tag matches, 52 lane C re-runs, 21 checkpoint restarts, 11 lane R faults, all recovered |
| Corruption | ~2,400 random mutations of 48 capsules, 10 kinds (flips, inserts, deletes, truncation, extension, duplication, inversion, swaps, copies, changes); plus 150 mutations of a folder capsule on disk | None opened, and no partial output was left |
| Header fuzzing | 2,000 headers with random or boundary values (0, 1, caps, cap + 1, 2^64 − 1, wrong lengths) | No panic; none opened |
| Differentials | 100,000 pairs for each of 5 input differences | Every output difference unique after 3 steps |
| Linear bias | 4,096 parity masks over 65,536 samples | Maximum bias 0.0076 after 4 steps (noise limit 0.0098) |
| Cube sums (algebraic degree) | Dimensions 4, 8 and 12 | Low degree after 1–2 steps; indistinguishable from random from step 3 on |
| Avalanche | Each of the 512 input bits | The weakest bit still flips 253 of 512 output bits after 3 steps |
| Cycle census | Reduced-width versions of the step | No short cycles at 32- or 64-bit state |
| Montgomery | 648 edge cases (moduli 2^b − 1, 2^(b−1) + 1, alternating limbs; values 0, 1, N − 1, R, …) | All equal num-bigint |
| Limits | 65,536 segments (the cap, 3.9 MB header); header bombs (claimed 1 TiB strings, 2^40-item arrays and maps, 200,000-deep nesting, 4 MiB of garbage) | Bombs rejected in under 20 ms each |
| Planner | 50,000 hostile inputs (NaN, infinity, negatives, 1e300, unknown names) | No panic; every accepted plan valid and lockable |
| Passwords | NFC vs NFD forms, emoji, NUL, 10,000-character and right-to-left-override passwords | All work; near-miss passwords fail |
| Key commitment | Wrong password on a 5 MiB capsule | Rejected before any chunk is decrypted |
| Streaming | Random write and read sizes around chunk boundaries | Byte-identical to in-memory |
| Real files | 10,083 system and generated files: fonts, audio, HEIC, MOV, PDF, PNG/ICNS, plist, CAR, NIB, SQLite, DOCX, tar.gz, Mach-O binaries, UTF-16, CSV, JSON; odd names, 60-deep folders, 10,000 small files, modes, 1999/2099 timestamps, links; a 1.3 GB folder | Byte-exact with modes and timestamps. Symbolic links are skipped and reported |
| Hostile archives | 31 cases: `../`, absolute paths, symlink escape, hardlink, devices, FIFO, sparse, PAX/GNU long-name escapes, duplicates, NFC/NFD collisions, truncated 1 TiB entry, 300-deep path, setuid | All refused with nothing left behind; setuid/setgid stripped |
| Consistency | Anything lock accepts | Opens again, or is refused at lock time |

### What the system tests cover

- **Crash recovery:**
  - `kill -9` during the solve: resumes from the on-disk checkpoint (the second run took 5.0 s of 8 s);
  - corrupted checkpoint: the output is still correct;
  - `kill -9` during lock or extraction: nothing appears under the final name, and a retry succeeds.
- **Big files:** 1.3 GB in constant memory (≤ 53 MB peak).
- **Hostile environments:**
  - full disk: clean I/O error, nothing left behind;
  - exFAT: system files and odd names round-trip on macOS;
  - case collisions: refused on case-insensitive disks, restored on case-sensitive ones;
  - read-only target: clean failure.
- **Everyday use:**
  - two simultaneous opens both succeed;
  - password present, missing and wrong all behave correctly;
  - interrupted download, an added newline and CRLF conversion are all refused.

## 3. Real problems the testing found, all fixed

| # | Problem | Found by | Fix |
|---|---|---|---|
| 1 | MX-512b fell into short cycles | Reduced-width census | Invertible MXR-512 ring |
| 2 | A 1-bit change spread to only 220 of 512 bits after 2 steps (minimum 24) | Avalanche test | Rotate both inputs: full avalanche in 3 steps, same speed |
| 3 | The whole file had to fit in memory | Big-file design review | STREAM payload, length implied by file size; constant memory |
| 4 | No key commitment: one ciphertext could open under two keys ("invisible salamanders") | Cryptographer review | Commitment tag checked before decryption |
| 5 | "café" typed in NFD would not open an NFC-locked capsule | Unicode review | NFC normalization before Argon2id |
| 6 | A hostile capsule could demand 1 GiB of Argon2id memory (crashes phones) | Resource-exhaustion review | 256 MiB cap |
| 7 | The planner accepted negative or zero margins and budgets, and k > 2^30, producing unlockable plans | Planner fuzzing | Validation; LockJob enforces every receiver rule up front |
| 8 | A sender could claim "opens in 1 hour" for a capsule needing days | Social-engineering review | `audit` recomputes the real work and flags understated notes |
| 9 | A crash during a multi-day solve lost all progress | Crash test | Atomic on-disk checkpoints every 2 s, resumed automatically |
| 10 | Lane R was saved only at milestones (one per 10 minutes), so short capsules lost all lane R work | `kill -9` test (the resume took 14.6 s of 8 s) | Unverified mid-milestone progress saved; milestones every ~60 s; fallback if that progress is bad |
| 11 | Two faults in one segment made the solver give up | Chaos soak | Two retries per segment |
| 12 | A full disk was reported as an unsafe archive | Full-disk test | Read and write errors separated |
| 13 | Names a disk cannot store were reported as collisions | exFAT test | Precise causes |
| 14 | Files with a backslash in the name could be locked but not opened on macOS | Consistency review | Backslash refused only on Windows |
| 15 | Trees more than 256 levels deep could be locked but not opened | Consistency review | Refused at lock time with a clear message |
| 16 | Locking a symbolic link produced an empty capsule | Consistency review | A top-level link is followed |
| 17 | Encryption ran on one core (~220 MB/s) | Throughput measurement | Parallel batched AEAD |
| 18 | Predicted times ignored machine load (each core runs ~25–45 M steps/s when all cores are busy, versus 52 alone) | Core test under load | CLI shows a live time-left estimate from measured progress |

Mistakes in our own tests, fixed and noted so they are not mistaken for passes:

- a stale version number;
- system file flags blocking the corpus copy;
- wrong exFAT expectations (macOS remaps characters exFAT cannot store);
- a missing work folder;
- the 64 KiB `getRandomValues` limit in the browser page.

## 4. Known limits (stated, not hidden)

- **No shortcut proof.** Statistical tests show no weakness, but they cannot prove there is no shortcut. External cryptanalysis of MXR-512 is still a release gate.
- **Changing files.** A file rewritten in place, at the same size, while it is being locked cannot be detected; a size change is detected.
- **Leftover partials.** A crash leaves a `*.untyl-partial-*` file or folder next to the target. It is never mistaken for a result, and it is not auto-deleted.
- **Not preserved:** extended attributes, ACLs, resource forks and file flags. Symbolic links inside folders are skipped and reported. Sparse files are stored at full size (no compression).
- **Untested platforms:** Windows extraction rules are implemented (reserved names, backslash) but untested. Big-endian hosts are untested.
- **Single machine.** Every measurement is from one Apple M2. Other devices still need the calibration page.

## 5. Cross-platform: same results on every OS, CPU and browser

**Goal:** a capsule made anywhere opens anywhere, with byte-identical results.

**What cannot be equal everywhere: the waiting time.** A faster chip finishes the puzzle sooner. The planner sizes capsules for the slowest expected receiver. Only the TimeKey chip gives every device the same calendar date.

**Compile matrix (12 targets, all clean):**

- macOS on x86-64; iOS;
- Windows on x64 and ARM64;
- Linux on x86-64 and 32-bit x86;
- big-endian Linux on IBM s390x and PowerPC64;
- Linux on RISC-V;
- Android on 64-bit and 32-bit ARM;
- WebAssembly.

### Where the suites were run

| Platform | How | Result |
|---|---|---|
| macOS, Apple M2 (ARM64) | native | 23/23 self-tests, 23/23 attack tests (with the 10,083-file corpus), 29/29 system tests |
| macOS, Intel x86-64 | Rosetta 2 | 23/23 self-tests, 23/23 attack tests (with the corpus) |
| Linux x86-64, 32-bit x86, ARM64, 32-bit ARMv7, big-endian s390x, RISC-V | Linux VM (colima) + qemu emulation | 37/37 each: self-tests plus the crypto, arithmetic, payload, password, hostile-archive, consistency, corruption and chaos attack tests |
| Chrome 158 (V8), Safari 27.2 (JavaScriptCore), Firefox 161 (SpiderMonkey) | WebAssembly + WebGPU | 23/23 each; WebGPU chains equal WebAssembly; a GPU-locked capsule opens |

### Capsule exchange

Ten capsules, each locked under production rules with a 64 MiB Argon2id password:

- one from each Linux CPU (6);
- one from each macOS build (2, Apple Silicon and Intel);
- one from Safari and one from Firefox.

**Every native platform opened all ten, byte-identical**, including the big-endian and 32-bit ones. Chrome, Safari and Firefox each opened a native capsule, and the native side opened the capsules each browser made.

- **Run it:** `untyl xmake xdir <name>` on each platform, then `untyl xopen xdir` everywhere.
- **Browser capsules:** `tests/browser_to_xdir.py`.
- **All six Linux CPUs in one go:** `tests/xarch.sh`.

### Problems this found, all fixed

| Problem | Fix |
|---|---|
| Windows would not build: file permissions used a Unix-only API | Portable permission helper; Windows keeps the read-only flag |
| Firefox ran WebAssembly 3.4× slower (15 vs 52 M steps/s; lane R 44,000 vs 120,000 squarings/s). SpiderMonkey only switches a function to optimized code when it is next called, and the hot loop never returned | Hot loops run in short blocks. Firefox now reaches 53.6 M steps/s and 193,000 squarings/s, the fastest engine tested |
| Lane R on native ARM was slower than the same code translated from Intel (120,000 vs 219,000 squarings/s) | 64-bit Montgomery limbs on 64-bit CPUs, 32-bit on 32-bit CPUs and WebAssembly. R = 2^bits either way, so results are bit-identical. Apple M2 native: 594,000/s (4.9×) |

### Measured honest speeds (Apple M2, one core)

| Runtime | Lane C (M steps/s) | Lane R, 2048-bit (squarings/s) |
|---|---|---|
| Native | 50 | 594,000 |
| Firefox 161 | 53.6 | 193,000 |
| Chrome 158 | 50.1 | 118,000 |
| Safari 27.2 | 52.0 | 117,000 |
| Intel build under Rosetta | 36 | 308,000 |

Emulated-CPU speeds are not real-hardware speeds and are not used for calibration.

### Not yet covered

- real Windows, Android and iOS hardware (only compiled for);
- PowerPC64 runs (zig cannot link it; s390x covers big-endian);
- real phone speeds, which still need the shareable calibration page.
