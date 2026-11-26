# Gemini Deep Research review 1 — merge log (2026-11-26)

- **Source:** `~/Downloads/Offline Timelock and Expiry Architecture.pdf` (72 pages; one report covering prompts 1–9).
- **Text extract:** `research/gemini/report1.txt`.
- **Method:** before any claim changed the design, we checked it against our own docs, the original code, or a primary source. Gemini output counts as leads, not facts.

## 1. Our own checks

| Claim | How we checked | Result |
|---|---|---|
| EtherDream's chain is a T-function with a short period | Fetched `wasm/mulxor.c`: it uses only `*=` and `^=`, with no rotation or shift. Ran a full cycle census on 4–12-bit-word versions with random odd constants, and two full 32-bit orbits (`research/tests/etherdream_period.c`) | **Confirmed, with a correction.** At width k, every orbit period divides 3·2^(k−1). So at 32 bits every period divides 3·2^31 ≈ 6.4·10^9 steps. One 32-bit orbit was exactly 3·2^29; the other was longer than 3·2^30. Gemini's "≤ 8.95 s" holds only for some orbits. The universal bound is ~36 s forward at the repo's 180 M iterations/s, or ~18 s stepping backwards. Changing the constants doesn't help. Segments shorter than ~3·10^9 steps are not shortened by this; the 64-bit precomputation attack still covers them |
| MAX32565 and MAX32570 are Last Time Buy | analog.com blocks scripts; used a web search of the product pages | **Confirmed.** MAX32566 is obsolete |
| MX-512 loses 1 bit per multiply ("entropy collapse") | Our spec (ALGORITHM §3.2) already uses `(b \| 1)` and `(X[..] \| 1)`, so every multiplier is odd | **Rejected for our spec.** Our prompt summary left out the `\| 1`, so Gemini analysed a version we never proposed. The principle is right and stays in the spec |
| The ChaCha double round worsens the ASIC ratio | First principles: in an ASIC a rotation is free wiring and an XOR is 1–2 gate delays; a CPU spends a full cycle on each | **Accepted.** Removed from the step loop |
| Android KeyMint datetime tags are not TEE-enforced | Matches the AOSP tag docs we cited earlier (`KEYSTORE` security level) | **Accepted** as a hard rule: never use them |
| Chrome's WebUSB blocks the smart-card (CCID) class | Matches the WebUSB protected-interface-class list | **Accepted.** TimeKey needs a vendor-specific USB interface for the web |
| `TPM2_EncryptDecrypt` is optional on PC TPMs, and the TPM clock stops when the PC is off | TPM 2.0 spec: symmetric encryption is optional; `Clock` advances only while powered | **Accepted.** PC strict mode removed (see conflicts) |
| OSNMA time-shifted replay (arXiv 2501.09246) | Consistent with our §5a note on SDR replay | **Accepted**, and sharpened into the forward-only floor rule |

## 2. Design changes made

| # | Doc | Change |
|---|---|---|
| 1 | ALGORITHM | TLH-2. The default lane C step is MX-512b (MX-512 without the ChaCha round). Gemini's MRX-256 is the rival. Phase 0 benchmarks and open-source 7 nm synthesis decide between them |
| 2 | ALGORITHM | Lane C lock cost (MMV) made explicit. Lane C is capped per sender device; lane R sets long durations; the UI shows the ASIC floor (§3.10) |
| 3 | ALGORITHM | Hardware-gap estimates revised. Lane C: ~4x over a fast desktop and ~8–10x over a phone (was 1.5–3x). FPGA reference: 25.2 ns per 1024-bit squaring, ~61–65 ns per 2046-bit |
| 4 | ALGORITHM | RSW pre-solve checks: Miller–Rabin compositeness, gcd(x, N) = 1, optional VTLP proof slot. Suite ID 0x03 reserved for the isogeny TLP |
| 5 | ALGORITHM | EtherDream audit row: period-collapse break (verified) |
| 6 | EXPIRY | Named enforcement models: Model A (cooperative hygiene) and Model B (adversarial, TimeKey only) |
| 7 | EXPIRY | PC/TPM downgraded from strict to Model A |
| 8 | EXPIRY | `T_floor` latch. OSNMA may only move time forward, and may never prove "not yet expired" |
| 9 | EXPIRY | Android: ratchet state in Device-Encrypted (Direct Boot) storage, ratchet keys with `USAGE_COUNT_LIMIT = 1`. iOS: ratchet synchronously at launch and before every decryption |
| 10 | HARDWARE | v0.2: STM32H573 + NXP SE050 dual chip; crystal inside the mesh; crystal-vs-RC watchdog; 2-of-2 key split; SE050 objects bound to an MCU-held key; USB composite; NFC through an energy-harvesting bridge; battery, BOM and certification numbers |
| 11 | DESIGN | Transport matrix, image-carrier rules (TLK-IMGv1), forensic watermark stack, legal and market checklist |

## 3. Conflicts with earlier findings

1. **PC TPM strict mode (EXPIRY §5c) was wrong.** We claimed decryption runs inside the TPM. Many PC TPMs lack `TPM2_EncryptDecrypt`, so a real implementation unseals K_file into host RAM, where an admin can copy it. The TPM clock also stops while the PC is off. → PCs get strict capsules only through a TimeKey.
2. **"A rooted phone is irrelevant with TimeKey" (HARDWARE v0.1 §5) overstated it.** A compromised host can still save what it is shown while the file is valid. The chip guarantees the window for every uncompromised viewer, and that no key outlives the window. Reworded.
3. **Gemini proposed using the SE050's own NFC interface.** That path skips the MCU, which holds the clock. Rejected: the SE050 contactless interface stays disabled, and NFC goes through the MCU.
4. **Gemini's TimeKey returns the 32-byte file key to the host.** We keep "the master key never leaves the chip". The chip releases per-chunk keys, and only inside the window.
5. **EtherDream "≤ 8.95 s" bound:** corrected to the universal 3·2^31 bound (§1).
6. **Lane C ASIC estimate:** our 1.5–3x was optimistic. It is now ~4x over a desktop and ~8–10x over a phone, until synthesis says otherwise.
7. **ALGORITHM §4.1 still sent long locks to "the optional drand path"**, which the offline rule removed. Fixed.
8. **Already handled (the critique did not apply):** we already use `CLOCK_BOOTTIME`-class clocks (EXPIRY §5a S5), and §5b already counts on-time only when the RTC goes back.

## 4. Not verified: do not rely on these until checked

- CVE-2026-43613 (AMD fTPM / Winbond RPMC rollback), CVE-2026-25277/25276 (Qualcomm SPU StrongBox), CVE-2025-48651. The design relies only on the older, verified faulTPM (2023) result.
- ePrint 2026/2387 (Ananth–Lin QROM TLP). No design impact.
- The Ledger Donjon vs Tangem cost (~$200–250k lab, ~2 h per card) and the June 2025 power-tearing numbers. Our earlier source confirms the laser attack itself, not these figures.
- All 3 nm ASIC figures, which Gemini itself labels first-principles FO4 estimates.
- STM32H5 battery-domain current, SE050/OPTIGA prices, battery life, BOM and certification costs.
- Platform limits (for example "Discord 20 MB free, doubled Aug 2026"), image-carrier capacities, and TrustMark/VideoSeal latency on phones.
- The patent table (US11005828B1 and others). This needs patent counsel; a first screen is possible with the Patsnap connector.
- Tardos code lengths: the PDF lost the symbols (c, n, ε). Recompute before use.

## 5. Gemini's open questions: our answers so far

1. **Carry-save across serial multiplies.** Each multiply is followed by a rotation or an XOR. A rotation of a redundant (carry-save) number needs an end-around carry, and XOR doesn't distribute over addition. So each serial multiply must resolve its carries, and an ASIC pays one full multiplier plus carry-propagate adder per link. To confirm by synthesis (ALGORITHM §5 step 6).
2. **OSNMA on phones.** Opportunistic only; never required.
3. **Host RAM leak during a valid session.** This is fundamental for any host we don't control. Mitigations: attested Android only (FLAG_SECURE, no root); per-recipient watermarks; a "TimeKey Pro" with its own screen for the top tier.
4. **Offline revocation.** Already in HARDWARE §3 (lists travel inside new capsules and app updates). Now has a header-size cap.
5. **Post-quantum in the SE050.** Keep the SE050 for symmetric and ECC work. ML-DSA firmware-signature checks run on the STM32H5.

## 6. Follow-up research prompts (next Gemini round)

1. Open-source synthesis (Yosys/OpenROAD on ASAP7) of the MX-512b and MRX-256 critical paths.
2. NFC bridge IC selection: energy harvesting plus pass-through to the MCU, working with both iOS Core NFC and Android.
3. SE050 policy features: increase-only counters, binding key objects to an MCU-held authentication key, disabling the contactless interface.
4. Which 2025–2026 flagship phones deliver raw Galileo I/NAV bits.
