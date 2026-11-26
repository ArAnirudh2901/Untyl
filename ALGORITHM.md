# TLH-2 — Timelock Hybrid algorithm, v0.5 (2026-11-26)

Status: research-backed candidate. It needs benchmarks and external cryptanalysis before any security claim.
Supersedes the time-engine section (§4.3) of DESIGN.md.

**v0.3 (after Gemini review 1, `research/gemini/MERGE-1.md`):** TLH-2 is TLH-1 with these changes:

- a new lane C step, MX-512b (§3.2);
- an explicit lane C lock-cost cap (§3.10);
- revised hardware-gap estimates (§4);
- stricter RSW checks (§3.8);
- the EtherDream period-collapse finding (§0).

Other docs that say "TLH-1" mean this algorithm.

**v0.4 (Phase 0 step 1, Apple M2):** the lane C step is now **MXR-512** (§3.2). MX-512b was rejected because its reduced-width versions fall into short cycles (§3.2a).

**v0.5 (reference implementation):**

- **Code:** TLH-2 is implemented in Rust (`~/timelock/untyl`). The same code runs natively and as WebAssembly, and the WebGPU lock is in `web/gpu.js`.
- **MXR-512 now rotates both inputs**, for full diffusion in 3 steps.
- **Tests:** 23 of 23 self-tests pass natively and in Google Chrome 158.
- **Calibration:** predicted solve times match measured times within 3% (§3.2b).

**v0.6 (attack testing, see TESTING.md):** the capsule format is now version 1.

- **Streaming payload:** the payload length is implied by the file size, so any size streams in constant memory.
- **Key commitment** before decryption.
- **NFC-normalized passwords.**
- **Argon2id memory capped** at 256 MiB.
- **Lane R checkpoints mid-milestone,** with a milestone about every minute.
- **Crash-safe on-disk checkpoints.**
- **Safe file and folder layer** (tar inside; only plain files and folders extracted).
- **Receiver-side audit** of the sender's calibration note.
- **Cross-platform (v0.7):** identical results on every OS, CPU and browser tested (TESTING.md §5). Changes:
  - 64-bit Montgomery limbs on 64-bit CPUs: lane R native runs at 594,000 squarings/s on Apple M2, 4.9× faster, with bit-identical results;
  - hot loops split into short blocks, so Firefox reaches full speed (it had been 3.4× slower);
  - Windows file permissions made portable.
- **Testing:** 18 real problems were found and fixed. The final state is 23/23 self-tests (native and Chrome), 23/23 attack tests, 29/29 system tests, and about 68 million fuzz inputs with 0 crashes.

## 0. Audit of existing implementations (code read on 2026-11-26)

| Project | What the code does | Shortcomings found |
|---|---|---|
| Karma-X-Inc/TimeCapsule (C++, for Bitcoin BIP39 passphrases) | RSW with `MOD_BITS = 128` and a hard-coded `SPEED = 1500000` sq/s. The creator runs the squaring loop itself. AES-256-CBC | **A 128-bit modulus factors in well under a second, so locks open instantly.** The creator pays the full time. Speed is not calibrated. No MAC, so tampering goes undetected |
| fabiospampinato/crypto-puzzle (TS) | RSW with default `primeBits = 100` (~200-bit N) | **Factoring it takes seconds**, so default locks open instantly |
| Blackfalcon307/time-locked-encryptor (Py) | RSW with 256-bit primes (512-bit N), Fernet | **512-bit N factors for about $75 in a few hours (Valenta et al., "Factoring as a Service"), so locks longer than that are pointless.** `calibrate.py` benchmarks a 2048-bit modulus but the puzzle uses 512-bit, so locks open **~10x sooner** than promised. Unlock uses a Python loop while attackers use GMP. Single file loaded into memory |
| umutcamliyurt/TimeLockCrypt (Py) | Argon2id chain run for `time_seconds` on the creator's machine | **Creator pays the full lock time** (1 week to lock = 1 week of work). The user must write down an iteration count and type it back in. Calibrated to the creator's machine |
| EtherDream/timelock (browser) | Linked MUL-XOR chains, WebGPU lock | (1) 64-bit state permutation, so it can be precomputed (§2.3). (2) **Worse, and verified by us:** `mulxor.c` uses only multiply and XOR, so it is a T-function. Every orbit period divides 3·2^31, for any odd constants. Any segment longer than that shortcuts to under 3·2^31 steps: ~36 s at the repo's own 180 M iterations/s, ~18 s stepping backwards (the step is invertible). Census: exhaustive for 4–12-bit words; at 32 bits one orbit was exactly 3·2^29 (`research/tests/etherdream_period.c`) |
| Zlolapoozaa/timelock (Py) | RSW, HKDF, SHAKE+HMAC, resumable | Solid. Secrets only (no files or folders). CLI only. Calibrated to the local machine, not the attacker. Hardware gap ~20x |
| drand/tlock | Threshold BLS identity-based encryption | Needs internet at unlock. Trusts the League of Entropy threshold. Pairings are quantum-vulnerable. If the network stops, ciphertexts stay locked forever |
| TimeSeal (Cloudflare Workers), Locketry (Ethereum contract), File Time Lock (Android) | Server, chain or network-time based | Not offline. Depends on a third party staying honest and alive |
| saiththerobo/timelocked | GitHub API returned no files | Could not verify. Treat the earlier claims about it as unconfirmed |

### Shortcomings and how TLH-1 answers each

| # | Shortcoming (seen in) | TLH-1 answer |
|---|---|---|
| S1 | Factorable modulus: 128, 200 or 512 bits (TimeCapsule, crypto-puzzle, time-locked-encryptor) | Hard floor of 2048-bit N, enforced at lock and at unlock; weak capsules are rejected (§3.8) |
| S2 | Precomputable small state and a short-period T-function (EtherDream) | 512-bit state, rotations (so not a T-function), 256-bit random seed per segment, capsule salt |
| S3 | Calibration bugs: hard-coded speed, mismatched modulus, local machine (TimeCapsule, time-locked-encryptor, all) | Calibrate against an attacker reference table, using the exact puzzle parameters (§3.9) |
| S4 | Creator pays the full lock time (TimeCapsule, TimeLockCrypt) | Lane R locks instantly; lane C locks in parallel on the GPU |
| S5 | No integrity (AES-CBC without MAC) | AEAD everywhere; header bound as associated data; per-segment AEAD; milestones |
| S6 | Bad UX: side-channel numbers to save, no resume, slow Python solvers | Self-describing header, checkpoints, WASM solver at near-native speed |
| S7 | Secrets or single files only, everything in memory | Streaming tar + chunked AEAD, any size, folders |
| S8 | CLI or desktop only | PWA plus native shells, one Rust core |
| S9 | Needs a third party online (tlock, TimeSeal, Locketry, network-time apps) | Fully offline; online drand path is optional and OR-only |
| S10 | ~20x hardware gap with big-integer squaring (all RSW tools) | Lane C uses CPU-native multiply latency as the clock |
| S11 | Quantum-vulnerable (RSW, tlock pairings) | Lane C is hash/permutation-based; the AND composition keeps it binding |
| S12 | Anyone holding the file can open it | Password and recipient AND-gates |
| S13 | Breaks on social platforms | Split volumes, parity, armor, image carrier (DESIGN §5) |
| S14 | Clock-based lockers are bypassable | No clock is used |
| S15 | No progress verification on long runs | Milestones (lane R) and per-segment AEAD (lane C) |
| S16 | Receiver burden: phones must compute for the whole duration | Verifiable delegation: offload to any device, even an untrusted one, without leaking the plaintext (§3.7) |
| S17 | A hostile capsule can waste the solver's compute or memory | Sender signatures, parameter caps, strict parser (§3.8) |

## 1. Research sweep

Sources covered:

- GitHub (40+ repos).
- Web search: surveys, ePrint.
- Reddit: two threads found; the 2026 thread was blocked by Reddit.
- YouTube: talk list only.
- alphaXiv (arXiv): 30+ papers.
- Consensus (peer-reviewed): 40 papers.

### What each line of work offers, and what we take

| Idea | Source | Strength | Weakness | Decision |
|---|---|---|---|---|
| RSA repeated squaring | Rivest–Shamir–Wagner 1996 | Instant lock via trapdoor φ(N). Most studied. Generic speedup is equivalent to factoring (Rotem–Segev 2020/812). Speedup is as hard as factoring in the strong algebraic group model (Katz–Loss–Xu 2020) | Big-integer math gives specialized hardware a large edge: LCS35 ran ~20x faster on FPGA than on CPU (~61–65 ns per 2046-bit squaring on AWS F1). The best public FPGA result is 25.2 ns per 1024-bit squaring (VDF Alliance round 2, 2019). Browser is ~3x slower than GMP. Quantum computers break it | **Take as lane R** (instant safety net) |
| Circuit-depth lower bounds for modular squaring | Wesolowski–Williams 2020/1461 | Proves concrete minimum depth, which caps ASIC speedup | Bounds are loose | Use to bound lane R tiers |
| Parallel linked hash chains | Gwern; EtherDream/timelock (2024) | No trapdoor needed and post-quantum. Simple word operations run at near-native speed in WASM. GPU locking runs 600x–20000x faster than CPU unlocking | Locking costs total work (spread across GPU threads). Output size grows with the number of chains. Custom step functions are unvetted | **Take as lane C** (primary clock), with a stronger step function |
| MUL/XOR step on CPU-native words | EtherDream | CPUs are already optimized multiplier hardware, so FPGAs gain little and ASICs gain modestly | Its 64-bit state permutation can be precomputed (§2.3) | Take the principle; fix the state size |
| Sequential / multi-instance puzzles | Chvojka et al. 2020/739; Abadi et al. FC21 | One continuous computation releases secrets at successive times | — | **Take as staged capsules** |
| Milestones and verifiability | "Check-Before-you-Solve" S&P 2025 (2025/225); Tempora-Fusion 2024 | Solver gains assurance about the puzzle | SNARK-based checks are heavy | Take a light version: progress commitments, per-segment AEAD, sender signature. SNARK version later |
| Delay encryption by cubing (prime modulus) | Maffei–Roscoe 2205.05594 | Fast public encryption without factoring. About 24000x decrypt/encrypt gap per 70k-bit cube | Big-integer math (~20x parallel speedup by their estimate). Single paper | Defer: candidate for a future instant post-quantum lane |
| Isogeny post-quantum TLP | Agrawal–Basso–Patranabis 2026/2306 | Post-quantum. Working proof-of-concept | New conjecture. Generating a 1-hour puzzle takes 2.9 min (only ~20x gap) | Defer; watch |
| Lattice timed crypto | Lai–Malavolta 2024/540; Agrawal–Malavolta–Zhang 2024 | Post-quantum direction | New assumptions, no practical implementation | Defer |
| Physical TLP (PUFs) | Sayadi et al. 2607.17328 (2026) | Delay anchored to silicon latency | Needs a dedicated hardware token | Reject for software; possible future hardware product |
| Memory-hard puzzles | Ameri–Block–Blocki 2021/801 | — | Needs indistinguishability obfuscation. Memory-hardness raises parallel cost, not single-chain latency | Reject |
| Batch / homomorphic TLPs | Dujmovic–Garg–Malavolta 2024; Malavolta–Thyagarajan 2019 | Solve many puzzles for the cost of one | Not needed for one key per capsule | Defer ("inbox" feature) |
| Algebraic VDF step functions (MinRoot etc.) | Biryukov et al. CRYPTO 2024 (2024/873) | — | Found parallel shortcuts | Avoid algebraic (field-polynomial) step functions |
| Random-oracle bound | Mahmoody–Moran–Vadhan 2011 | — | Hash-only locking can't beat the parallelism gap | Explains why lane C locking costs total work |
| drand / tlock | Gailly et al.; NIST 2025 talk | Exact wall-clock opening | Needs network at unlock | Rejected: the app is offline-only |

## 2. Key findings

1. **The honest-versus-attacker hardware gap is the real enemy, not parallelism.** RSW enforces "no parallel speedup", but an FPGA ran it ~20x faster (LCS35). Every honest user must wait about 20x longer than an attacker with an FPGA.
2. **Use the operations CPUs are already best at.** A serial chain of 32-bit multiplies runs at roughly silicon speed on any modern CPU, phone included. Specialized hardware has little room to beat it, and WASM compiles it to native `imul`.
3. **Large state is mandatory.** EtherDream's step function is a permutation on 64-bit state with fixed default constants. A distinguished-point table breaks it:
   - one-time work: ~2^64 steps, fully parallel; about 1,300 GPU-hours on RTX 5090-class cards at their reported rate;
   - storage: ~2^40 entries, ~24 TB;
   - afterwards, every capsule made with the default constants opens in seconds, because each segment needs only ~2×2^24 steps.

   TLH-1 uses a 512-bit state with random 256-bit seeds.

   A second, worse flaw needs no table at all. With only multiply and XOR, the step is a T-function, so its period is at most 3·2^31 (§0). Every step function must include rotations, or another operation that moves high bits down.
4. **Memory-hardness is the wrong tool for delay.** Delay is a critical-path latency problem, and attackers can use fast on-chip SRAM. This rejects the earlier AI Mode suggestion.
5. **AND-composing independent assumptions** gives the best of both lanes, with no extra waiting for honest users. The two lanes solve in parallel on two cores.

## 3. TLH-1 construction

### 3.1 Overview

```
K_time = HKDF(ikm = K_C || K_R, salt = H(header), info = "TLH-1 time")
```

- **Lane C (chain): the primary clock.** Post-quantum, small hardware gap, near-native in browsers. The sender locks in parallel on a GPU.
- **Lane R (RSW): the instant classical safety net.** It still holds if lane C's step function is ever shortcut.
- An attacker must finish both lanes, so attack time = max(attack_C, attack_R).
- The honest solver runs both lanes at once, so honest time = max(honest_C, honest_R).
  - Short locks (within the lane C cap, §3.10): set t_R so that honest_R ≤ honest_C on the reference device.
  - Longer locks: lane R sets the duration, and lane C sets an ASIC-resistant floor of about cap_C / gap_C. The UI shows both.

### 3.2 Lane C — linked sequential chains

**Step function MXR-512 (v0.4 default; chosen by Phase 0 step 1):**

```
state x: 16 × u32 (512 bits)
r[0..15] = 5, 11, 17, 23, 29, 3, 9, 15, 21, 27, 1, 7, 13, 19, 25, 31   # all odd: no rotation vanishes
step(x, ctr):
  x[0] ^= lo32(ctr);  x[1] ^= hi32(ctr)
  c = x[0]
  for i in 0..15:                         # one ring pass = 16 serial multiplies
    k = (i+1) & 15;  l = (i+8) & 15
    Y = rotl(x[k], r[i]) ^ rotl(x[l], (r[i] + 16) mod 32)   # off the critical path (v0.5: x[l] rotated too)
    c = Y * (c | 1)                       # critical path: one OR + one multiply
    x[k] = c
  return x
```

Why this shape:

- **Invertible (a permutation).** Each update multiplies by an odd number and XORs in words that are unchanged at that moment, so every step can be undone. Tested: 100,000 random round trips, 0 failures. A permutation loses no information, so there are no short cycles that the chain can drain into. MX-512b's word update depended on its own old value, which loses information.
- **Not a T-function.** The rotation moves high bits down.
- **Shortest possible critical path.** The chain value c goes straight into the multiplier. Only `c | 1` sits between multiplies: 1 cycle on a CPU, free wiring in an ASIC. The M2 measures ~4.2 cycles per multiply, which is the floor for a 3-cycle multiplier plus one operation.
- **Full diffusion.** The ring closes (the last operation updates x[0] from x[15]), so every word affects every other word within one step.
- **32-bit operations only.** WASM, WebGPU and phones run it natively, and the 16 words fit in ARM64 registers.
- **Fixed points.** The all-zero state would be a fixed point. The counter injection and random 512-bit start states remove it.

### 3.2a Phase 0 step 1 results (Apple M2, native C, one core; `bench/steps.c`)

| Candidate | ns per serial multiply | Invertible | Short cycles in the reduced-width census | Verdict |
|---|---|---|---|---|
| **MXR-512** (ring B) | 1.19 | Yes (0 / 100,000 failures) | None (32- and 64-bit states) | **Chosen** |
| MXR-512 ring A (chain through the XOR) | 1.54 | Yes | None | Slower: the compiler fuses the rotate into the XOR, on the critical path |
| MXR-512 ring C (`Y·(2c+1)`) | 1.47–1.52 | Yes | None | Slower: the compiler did not emit a single fused multiply-add |
| MRX-256 (Gemini) | 1.46–1.58 | Yes | None | Slower: the `+ rc` add is on the critical path. Gemini's listing also set `acc = a` before the first iteration, erasing a's input (fixed in our bench) |
| MX-512b | 0.91–0.94 | No | **Yes.** At a 32-bit state, cycles of 551–10,476 steps (a random mapping gives ~41,000). At a 64-bit state, 1 of 12 starts hit a 574,804-step cycle (random: ~4·10^9) | **Rejected** |
| MX-512 (TLH-1, with ChaCha) | 1.73 | — | — | ChaCha took ~45% of each step |
| EtherDream mulxor | 1.17–1.29 | Yes | Yes: periods divide 3·2^(w−1), as proven | Broken (reference) |

- MX-512b measures faster than one multiply plus one operation should allow. The cause is unknown, and it doesn't matter because its cycle structure rejects it.
- **How the census works:** it runs the counter-free core at 2- and 4-bit word widths (16 words, so 32- and 64-bit states) from random starts, using Brent's cycle finder. Passing is necessary, not sufficient; external cryptanalysis is still required.
- **Still to measure:** an x86 desktop, an Android phone, and the ASIC estimate by synthesis. WASM in Chrome and the WebGPU lock rate are measured in §3.2b.

### 3.2b Reference implementation and results (v0.5)

**Code layout:**

- **Core:** Rust crate `~/timelock/untyl`. One codebase builds the native CLI `tlh` and the WebAssembly package for the PWA (wasm-pack). The WebGPU lock shader is generated in `web/gpu.js` from the same rotation table.
- **Crypto:** RustCrypto SHA-256, HKDF, XChaCha20-Poly1305 and Argon2id; num-bigint for lane R setup; our own Montgomery squaring loop.
- **Header:** canonical CBOR.
- **The C kernel** in `~/timelock/core` is kept only as a test oracle (known answers).
- **Run the tests:**
  - natively: `untyl selftest`;
  - in a browser: serve the crate with `python3 -I core/serve.py 8765 tlh` and open `/web/index.html`.

**Diffusion fix found by the tests.** In the first ring version, a 1-bit change reached only 220 of 512 bits after 2 steps (minimum 24). Rotating x[l] as well gives 250 after 2 steps and the full 256 after 3, at the same speed.

**The 23 self-tests (all pass natively and in Chrome 158):**

- **Known-answer and math checks:**
  - published SHA-256 and HKDF vectors;
  - MXR-512 equal to the C oracle over 1,000,000 steps, including tags and the counter carry;
  - 200,000 random inverse round trips;
  - full avalanche in 3 steps and balanced output bits;
  - the hidden-window search;
  - Montgomery squaring equal to num-bigint at 2048, 3072 and 4096 bits.
- **Round trips:**
  - lane C with 1, 2, 7 and 33 segments;
  - a hidden window;
  - false tag matches rejected by the AEAD check;
  - lane R at 2048 and 3072 bits;
  - payloads from 0 bytes to 1 MiB + 3 bytes;
  - the Argon2id password gate.
- **Robustness:**
  - injected bit-flips in lane C and lane R are caught and re-run;
  - 308 random single-bit corruptions never open;
  - 11 altered header fields never open;
  - 26 hostile or weak parameters are rejected (prime, even, square, small-factor or close-factor N; caps; test-only options in a real capsule);
  - non-canonical CBOR is rejected (unknown field, duplicate key, non-minimal integer, trailing byte, reordered keys);
  - truncated, extended, chunk-swapped and spliced capsules are rejected;
  - checkpoints resume exactly; foreign or garbage checkpoints are refused; a corrupted checkpoint triggers a clean restart.
- **Uniqueness:** two locks never share secrets.
- **Calibration and parallelism:**
  - 432 plans from 1 second to 100 years;
  - predicted solve times match measured;
  - parallel lock equals sequential.
- **Browser only:** WebGPU chains equal WebAssembly exactly, and a capsule locked on WebGPU opens in WebAssembly under production rules.

**Measured speeds (Apple M2, one core unless stated):**

| | Native Rust | WebAssembly, Chrome 158 |
|---|---|---|
| Lane C, MXR-512 | 52.4 M steps/s | 49.6 M steps/s (95% of native) |
| Lane R, 2048-bit squaring | 121,000 /s | 121,000 /s |
| Lane R, 3072 / 4096-bit | — | 46,800 / 23,500 /s (cost grows as bits^2.35) |
| Sender lock, WebGPU (10-core M2 GPU) | — | 6.5 G steps/s with ≥ 8,192 chains; 2.8 M steps/s per chain below saturation |

**Calibration check.** A 3-second lock took:

| | Lane C | Lane R |
|---|---|---|
| Native | 3.00 s (predicted 3.00 s) | 2.91 s (predicted 2.91 s) |
| Chrome | 3.02 s | 2.94 s |

The planner tables (`src/calib.rs`) now carry these measured values. Every other device is still marked as an estimate.

**What the numbers mean:**

- **Lock capacity:** a 10-minute WebGPU lock on the M2 covers ~3.9×10^12 lane C steps, about 1.6 days of a mid-range phone's solving. Longer locks rely on lane R beyond that (§3.10).
- **Lane R gap:** honest WebAssembly runs 121,000 squarings/s, against an estimated 1.8 M/s for GMP-class code (15x) and ~28.6 M/s for a cloud FPGA (~236x). Lane C is the lane that keeps the hardware gap small.

**Still open:**

- measure x86 and Android devices with a shareable calibration page;
- ASIC synthesis;
- external cryptanalysis of MXR-512;
- a faster lane R loop (dedicated squaring, ~1.5x);
- lane C and lane R in two Web Workers inside the app, so the honest wait is max(C, R), not C + R.

**Rejected in v0.4: MX-512b** (kept for the record; see §3.2a):

```
state X: 16 × u32 (512 bits)
step(X, ctr):
  a = X[0] ^ lo32(ctr);  b = X[1] ^ hi32(ctr)
  for i in 0..15:                       # serial scalar MUL-XOR path = latency anchor
    a = (a ^ X[i]) * (b | 1)            # variable × variable multiply
    b = (b ^ rotl(a, 13)) * (X[(i+8) & 15] | 1)
    X[i] ^= a ^ rotl(b, 7)              # feed the hot pair back into the big state
  return X                              # v0.3: ChaCha double round removed from the loop (see rationale)
```

Design rationale:

- **Serial, data-dependent multiplies.** The serial multiplies make the critical path depend on multiplier latency. Using data-dependent operands forces a general multiplier, not a cheap constant-multiply circuit.
- **Odd multipliers.** `| 1` makes every multiplier odd, so each multiply is a bijection on its input word and loses no entropy.
- **Rotations.** `rotl` moves high bits back down, so the step is not a T-function (the EtherDream flaw, §0).
- **Why the ChaCha round was removed (v0.3).**
  - ChaCha uses only add, XOR and rotate. In an ASIC a rotation is free wiring and an XOR is 1–2 gate delays, while a CPU spends a full cycle on each. So the ChaCha part of the critical path had the worst CPU-to-ASIC ratio.
  - Diffusion is still complete: the a/b pair passes through all 16 words every step, and segment start and end states go through ChaCha20/HKDF outside the loop.
- **Each serial multiply must fully resolve its carries.** The next operation is a rotation or an XOR, and neither works on a carry-save (redundant) number. So an ASIC can't chain multiplies without a full carry-propagate add. This is what keeps the ASIC gap small. To be confirmed by synthesis (§5).
- **No hardware shortcut for any platform.** No CPU has a multiply-chain accelerator, which avoids the SHA-NI-style advantage.
- **Trade-off, stated honestly.** Sequentiality now rests on MUL-XOR-ROT analysis alone, with no vetted permutation inside the loop. External cryptanalysis is therefore a release gate. The fallback is ChaCha-only steps: vetted, but with an estimated ~5–6x ASIC gap.
- **GPU-friendly.** It uses only 32-bit operations, which GPU threads run natively. That keeps parallel locking fast.

**Rival candidate MRX-256 (from Gemini review 1): measured, not chosen (§3.2a):**

```
state s: 8 × u32 (256 bits); rc[0..7] = SHA-256(puzzle_salt || chain_id)
per iteration, for each word w_j in order (8 serial sub-steps):
  w_j = rotl((w_j ^ acc) * ((w_{j+1} << 1) | 1) + rc[j], r_j);  acc = w_j
  r = 13, 17, 11, 19, 7, 15, 9, 21
then a ^= lo32(i); e += hi32(i)
```

- **For:** 8 registers, so no spills on any target, including x86-64 and WebGPU.
- **Against:**
  - The `+ rc` costs a CPU a full cycle per sub-step but almost nothing in an ASIC, where it folds into the multiplier's adder tree. So its ASIC ratio may be worse than MX-512b's.
  - Per-puzzle constants add nothing for a 256-bit state, which is already too large to precompute.
  - MX-512b's state reads and writes are off the critical path, so its register spills cost little.
- **Decision rule:** pick the candidate with the lower ratio of ASIC estimate to phone WASM latency, provided neither shows a cryptanalytic weakness.

**Segments:**

```
seeds s_1..s_P ← random 256-bit
start_i = chacha20_block(key = s_i, nonce = capsule_salt || i)     # 512-bit start state
end_i   = step^L_i(start_i)                                       # computed in parallel by the sender
c_i     = AEAD(key = KDF(end_{i-1}), s_i)   for i = 2..P          # 48 B per segment; also detects corruption
K_C     = KDF(end_P)
publish: s_1, c_2..c_P, L_i (or tags, see 3.5)
```

The solver must run segments in order: it computes end_1, decrypts s_2, computes end_2, and so on.

**Sizing.** P is set by sender GPU parallelism and the capsule size budget. For example, P = 4096 adds 192 KB. Small text or QR capsules use small P.

### 3.3 Lane R — RSW with milestones

- Fresh 2048-bit N = pq per capsule. Set x = H2Z(s_R) mod N.
- The sender computes `y = x^(2^t mod φ(N)) mod N` and the milestones `y_j = x^(2^(j·t/m))`, then discards p and q.
- Publish N, s_R, and `h_j = H(y_j)` for j = 1..m. Set `K_R = KDF(y)`.
- The milestones let the solver verify progress and catch hardware bit-flips during long runs.

### 3.4 Staged capsules (progressive release)

- Stage j ends at segment boundary b_j: `K_stage_j = HKDF(end_{b_j} || y_{t_j})`, using lane R milestone y_{t_j}.
- Each stage encrypts its own part of the payload.
- One continuous solve then opens part 1 after 1 h, part 2 after 2 h, and so on.

### 3.5 Hidden random window (the original "random bits" idea, made sound)

- The sender draws each L_i at random (a multiple of k = 1024) from a range set by [T_min, T_max]. Lengths stay hidden.
- Publish `tag_i = trunc64(H("tag" || i || end_i))`.
- Every k steps the solver compares a truncated hash against the tag. On a match it confirms by AEAD-decrypting c_{i+1}.
- Result: the capsule opens "sometime between T_min and T_max". The floor is T_min. Checking costs under 0.1% of solve time.

### 3.6 Solver behaviour

- Two Web Workers, one per lane.
- Checkpoint every ~10 s. Lane C saves segment, step and 64 B of state; lane R saves its counter and 256 B.
- Resumes after a crash or reboot. A checkpoint can be exported to continue on a faster device.
- Optional Ed25519 sender signature over the header. The receiver checks it before spending compute (a practical stand-in for check-before-you-solve).

### 3.7 Verifiable delegation (closes S16)

- The time key does not reveal the content on its own: `K_file = HKDF(K_time || K_password? || K_recipient?)`. So a helper that solves the time lanes learns only K_time, which is useless without the password or recipient key.
- The helper receives only the lane parameters: s_1, c_i, N, x, t. It never receives the payload ciphertext.
- Checking the helper's result:
  - Lane R: compare `H(y)` with milestone commitment h_m, instantly.
  - Lane C: the AEAD check on c_P confirms end_{P-1}; the payload header AEAD confirms K_C.
- Use cases: a phone hands the work to the user's own desktop, a friend's PC or a paid cloud solver. This is also a business-model option.
- A capsule with no gates leaks its content to any helper. The UI warns, and recipient binding is the default when sending to a known person.

### 3.8 Parameter floors and hostile-capsule limits (closes S1, S17)

- **Rejected on both lock and unlock:**
  - N under 2048 bits, or N with a small factor (trial division plus a size check);
  - N that is prime (Miller–Rabin test): a prime N gives everyone φ(N) = N − 1, so the work can be skipped;
  - x of low order (x ∈ {0, ±1}), or gcd(x, N) ≠ 1;
  - seeds under 256 bits;
  - unknown suite IDs.
- **Caps:** t ≤ 2^48, P ≤ 2^16, header ≤ 4 MiB, chunk size ≤ 16 MiB. The parser is a strict, bounded, fuzz-tested CBOR decoder.
- **Optional proof slot:** a check-before-you-solve VTLP proof (Xin–Papadopoulos 2025/225) for high-value capsules.
- **Reserved suite ID:** 0x03 is reserved for the isogeny TLP (2026/2306), for use once it has survived 2–3 years of cryptanalysis.
- **Display:** a signed header shows "from <name>". Unsigned capsules show "unknown sender" before the solver commits compute.

### 3.9 Calibration rule (closes S3)

- `L_total = D × R_ref(suite, tier) × margin`.
  - R_ref comes from the signed reference table shipped with the app, measured for the exact step function or modulus size.
  - It is never taken from the creator's local benchmark.
- The creator's own benchmark is used only to show "your device: ~X".
- Lane R: `t = D_R × R_ref_RSW(2048, tier)`. For short locks, D_R is chosen so that honest_R ≤ honest_C on the reference phone. For long locks, D_R = D (§3.10).

### 3.10 Lane C lock cost and cap (Mahmoody–Moran–Vadhan, made explicit)

The sender must compute every lane C step, spread over GPU threads. Estimated lock time for 30 days of lane C (Gemini review 1, from EtherDream's measured GPU/CPU ratios; to measure in Phase 0):

| Sender device | Speed-up over one CPU chain | Lock time for 30 days |
|---|---|---|
| RTX 5090-class desktop GPU | ~20,000x | ~2 min |
| Apple M-series laptop GPU | ~600x | ~1.2 h |
| Phone GPU | ~150x | ~4.8 h |

Rule:

- **Lane C cap.** Lane C covers `min(D, cap_C(device))`. The default cap is whatever locks in ≤ 10 minutes on the sender's GPU: about 1 day on a phone, about 4 days on a laptop, months on a desktop GPU.
- **Lane R covers the full D**, so the honest wait is always D.
- **The UI states the floor:** "opens in 30 days; even custom hardware needs at least ~X", where X ≈ cap_C / gap_C (§4).
- **For a higher floor:** lock on a desktop GPU, delegate locking to the user's own desktop, or use TimeKey (exact date, no compute).

## 4. Security summary (claims to validate)

| Scenario | Outcome |
|---|---|
| Parallel attacker (GPUs, many cores) | No help: lanes are sequential, and segments are linked |
| Rented FPGA | Lane C: FPGA DSP multipliers are slower than CPU `imul` (multi-stage pipelines), so expect little or no gain. Lane R: ~34x over browser WASM |
| Custom ASIC | Lane C: estimated ~4x over a fast desktop and ~8–10x over a phone (v0.3 estimate; was 1.5–3x). Lane R: ~150x over browser WASM for a 7–12 nm VDF ASIC. All are first-principles estimates until synthesis (§5). Calibrate the Extreme tier on lane C |
| Quantum computer | Breaks lane R only; lane C still holds |
| Shortcut found in the lane C step | Lane R still holds, at about honest time / 34 (FPGA) to / 150 (ASIC) |
| Precomputation tables | Infeasible: 512-bit state and random 256-bit seeds per segment |
| Header tampering | Header hash is the HKDF salt and the AEAD associated data, so tampering fails |
| Clock change | Irrelevant: no clock is used |

**Device spread for lane C (estimate).**

- Phone vs desktop: about 2–2.5x. Multiply latency is 3 cycles on both, but clock speeds differ (~2.5 vs ~5.7 GHz).
- Browser vs native: about 1.0–1.2x.
- For comparison, the same figures for RSW in a browser are about 3–5x.

### 4.1 Limits no algorithm removes (stated in the product)

1. **Offline means "after X of sequential work", never a wall-clock time.** There is no trusted clock.
2. **The total sequential work must happen somewhere.** A 1-year lock costs about 1 year of compute, which can be delegated but not skipped (Mahmoody–Moran–Vadhan; sequentiality). Lane C targets minutes to weeks (§3.10). Longer locks rely on lane R, with its larger hardware gap stated, or on TimeKey for an exact date (HARDWARE.md).
3. **The creator can keep a copy of the plaintext.** Time-lock protects against holders, not against the author.
4. **Hardware progress shortens every lock over time.** LCS35 opened 15 years early. Lane C narrows this, but no software scheme eliminates it (see the motivation of the Physical TLP paper).

## 5. Validation plan (Phase 0, in real Chrome)

1. **Step latency.** Done on Apple M2, both natively and as WASM in Chrome 158 (§3.2b). Still needed: an x86 desktop and an Android phone. This sets the reference steps/s table.
2. **WebGPU throughput** for both candidates. Measures the sender lock ratio for each device class (§3.10).
3. **RSW squaring.** WASM Montgomery vs JS BigInt vs GMP, to set t_R.
4. **Publish a spec and test vectors.** Ask for public cryptanalysis of MX-512 (for example on IACR ePrint or r/crypto). The fallback step function is 2–4 ChaCha double rounds per step: vetted, at the cost of a somewhat larger ASIC gap.
5. **Calibrate tiers** from the measured numbers. Replace the estimates in §4.
6. **ASIC estimate by synthesis.** Synthesize one serial link of each candidate with open-source tools (Yosys + OpenROAD on the ASAP7 predictive 7 nm kit). This replaces the FO4 guesses in §4 and tests the carry-save question (§3.2).
7. **Regression test.** Run the period census (`research/tests/etherdream_period.c`) on reduced-width versions of every candidate. No short cycles may appear.

## 6. Sources

- RSW96: https://people.eecs.berkeley.edu/~daw/papers/timelock.pdf
- Rotem–Segev: https://eprint.iacr.org/2020/812
- Katz–Loss–Xu: https://eprint.iacr.org/2020/730.pdf
- Wesolowski–Williams: https://eprint.iacr.org/2020/1461
- Mahmoody–Moran–Vadhan: https://salil.seas.harvard.edu/publications/time-lock-puzzles-random-oracle-model
- EtherDream timelock: https://github.com/EtherDream/timelock
- Gwern: https://gwern.net/self-decrypting
- Chvojka et al.: https://eprint.iacr.org/2020/739
- Abadi et al. C-TLP: https://discovery.ucl.ac.uk/id/eprint/10132608/1/C-TLP.pdf
- Check-Before-you-Solve: https://eprint.iacr.org/2025/225
- Tempora-Fusion: https://www.alphaxiv.org/abs/2406.15070
- Delay encryption by cubing: https://www.alphaxiv.org/abs/2205.05594
- Isogeny TLP: https://eprint.iacr.org/2026/2306
- Lattice timed crypto: https://eprint.iacr.org/2024/540
- Physical TLP: https://www.alphaxiv.org/abs/2607.17328
- Memory-hard puzzles: https://eprint.iacr.org/2021/801
- Batch solving: https://eprint.iacr.org/2023/1582.pdf
- Cryptanalysis of algebraic VDFs: https://eprint.iacr.org/2024/873
- Challenges in timed crypto: https://eprint.iacr.org/2024/1529
- Supranational FPGA baseline: https://github.com/supranational/vdf-fpga
- LCS35: https://people.csail.mit.edu/rivest/pubs/Riv19f.pdf
- SoK delay-based crypto: https://doi.org/10.1109/csf57540.2023.00028
- Audited repos: https://github.com/Karma-X-Inc/TimeCapsule , https://github.com/fabiospampinato/crypto-puzzle , https://github.com/Blackfalcon307/time-locked-encryptor , https://github.com/umutcamliyurt/TimeLockCrypt , https://github.com/Zlolapoozaa/timelock , https://github.com/drand/tlock
- Factoring 512-bit RSA as a service (Valenta et al., FC 2016): https://eprint.iacr.org/2015/1000
