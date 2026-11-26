# TimeKey — our own independent timer chip, design v0.2 (2026-11-26)

**v0.2 changes** (after Gemini review 1, `research/gemini/MERGE-1.md`):

- silicon moved off end-of-life parts;
- clock-attack hardening;
- split key custody;
- corrected host interfaces;
- an honest limit for compromised hosts;
- battery, BOM, certification and roadmap.

**Requirement:** the timer must work perfectly for **every copy** of a file, however many people receive it and over whatever platform (Instagram, WhatsApp, Facebook, Reddit, ...). It must be independent of the viewer's OS, processor and jailbreak state, and fully offline.

## 1. Why this needs a chip at the viewer, not in the file

- A file is bytes. It can't contain a clock or a chip. Every copy is identical and runs on whatever device opens it.
- So the timer must sit where the file is opened.
- **Design:** a capsule in "TimeKey mode" can be opened **only** through a TimeKey chip. The chip holds the key and checks its own clock.
- Result: every copy everywhere obeys the same window. A viewer without a chip can't open the file at all.
- This is **Model B** (adversarial expiry) in EXPIRY.md. Software-only capsules are Model A (cooperative).

## 2. Silicon (v0.2)

**The Analog Devices MAX32565 and MAX32570 are Last Time Buy, and the MAX32566 is obsolete** (checked 2026-11-26). A product for 2027 onward can't depend on them.

| Part | Choice | Role |
|---|---|---|
| Time and tamper MCU | ST **STM32H573** (or STM32U5 class), in production | Battery-backed calendar RTC on a 32.768 kHz crystal. Active tamper pins drive the mesh, and a tamper event erases the backup registers and backup SRAM. Cortex-M33 with TrustZone, AES/PKA engines, native USB. Open documentation, no NDA |
| Key vault | NXP **EdgeLock SE050** (CC EAL6+) | Holds the NNL device keys and key share B. Hardened against fault and side-channel attacks. Powered only during a session (0 µA at rest) |
| Clock | 32.768 kHz crystal **inside the tamper mesh and the potting** | The MCU cross-checks it against its internal RC oscillator. A mismatch over 5% (crystal stalled, chilled or overdriven) erases the keys. Factory-calibrated through the RTC's digital calibration; expect a few minutes of drift per year |
| Power | Wide-temperature BR2032 coin cell (~190 mAh), powering only the RTC and tamper circuits | Estimated ~1 µA, so ~17 years (to measure on the dev kit). USB or the NFC field powers all active work, so taps never drain the cell. Cell removal or failure erases the keys (fail-closed) |
| Enclosure | 4-layer flex serpentine mesh around the MCU, SE050, crystal and cell, with silica-filled epoxy potting | Opening, drilling, solvents, or temperature/voltage outside limits erase key share A |
| Links | USB-C composite + NFC (§4) | Independent of OS and processor |

**Alternatives considered:**

- MAX32550: in production, but NDA-gated, with an estimated 2–3-year coin-cell life when driving an active mesh.
- MAX32520: no calendar RTC and no USB.
- Renesas RA8M1: 100+ pins, too large for a dongle.
- Infineon OPTIGA Trust M: a good backup secure element, but only 10 KB of memory.

No existing security key (YubiKey, Nitrokey, OnlyKey) has a battery-backed clock. OnlyKey takes the time from the host.

## 3. Keys

> **Flaw found 2026-11-26 (PERSPECTIVES.md §1): do not build this section as written.** NNL subset-difference is symmetric, so only the holder of the master labels can encrypt. Senders' apps would then need a fleet secret, which repeats the AACS mistake. The proposed replacement is time-tree keys (forward-secure public-key wrapping), which also keep expired capsules dead after a lab attack on a chip.

- **Per-chip device keys** come from a Naor–Naor–Lotspiech subset-difference tree, injected at the factory from an HSM. **Fleet secrets never exist in software.** AACS fell because software players leaked keys (the "09 F9" processing key).
  - For 2^20 chips, each chip stores ~211 seeds (~3.3 KB of the SE050's 50 KB).
  - Revoking r chips adds ~1.25r header entries on average (2r − 1 at worst), 24 B each: ~3 KB for 100 revoked chips. Header size is capped.
- **Capsule contents:** a capsule carries `BroadcastEnc(non-revoked chips, K_chip)` plus a policy `{T_open, T_expire, capsule_id, max_opens?}`. The policy is bound as AEAD associated data and signed by the sender.
- **2-of-2 split custody:**
  - The chip root key = KDF(share A, share B). Share A lives in the MCU's tamper-erased backup SRAM; share B lives in the SE050.
  - Every SE050 key object is bound to an authentication key that only the MCU holds, in share A's tamper domain. A mesh breach therefore erases share A **and** locks every SE050 key.
  - An attacker must beat both the active mesh and an EAL6+ chip.
- **SE050 contactless interface disabled.** Talking to the SE050 directly over NFC would skip the MCU's clock check.
- **The master key never leaves the chip.** The chip releases per-chunk keys `K_i = KDF(K_file, i)`, only inside [T_open, T_expire), over an encrypted session. Small files can instead be decrypted inside the chip.
- **Revocation:** a compromised chip is revoked in every capsule made after that point. Revocation lists travel offline, inside new capsules and app updates, like the AACS Media Key Block.
- **Factory:**
  - an air-gapped HSM line with 2-of-3 split knowledge;
  - keys injected straight into the SE050 over SCP03;
  - a public transparency log of batch roots.

  A sender password (gate) still protects capsules against a compromised factory.

## 4. Host connections (corrected in v0.2)

| Host | Path | Notes |
|---|---|---|
| Chrome/Edge PWA (desktop, Android) | USB vendor-specific interface through WebUSB (Microsoft OS 2.0 descriptors, so no driver) | Chrome's WebUSB blocks the smart-card (CCID) class, so CCID alone would not work on the web |
| Native desktop app | USB CCID (ISO 7816) | Standard smart-card stack on Windows, macOS and Linux |
| Firefox, Safari | Native helper app, or a browser extension with native messaging | Neither browser ships WebUSB |
| iPhone | NFC only: Core NFC with the reader-session entitlement and our application IDs declared | iOS apps can't use arbitrary USB devices |
| Android | NFC (`IsoDep`/`NfcV`) or USB | — |

- **NFC goes through the MCU**, via an energy-harvesting NFC bridge IC, so the clock check is always in the path.
- The bridge type is a Phase 1 decision. Whichever harvests enough power for the MCU and SE050 wins:
  - ISO 14443-4: APDUs on iPhone via `NFCISO7816Tag`;
  - ISO 15693 pass-through: custom commands via `NFCISO15693Tag` and `NfcV`.
- NFC carries keys, not content. A 1–5 KB header plus 32-byte chunk keys complete in about a second, even at the lowest NFC rate.

## 5. Opening flow

```
app → chip  : header (policy, NNL block), TIME piece (if math backup used), chunk indices wanted
chip (MCU)  : verify sender signature + policy
              T_now = max(T_floor, RTC)                # T_floor never decreases; mirrored in an SE050 counter
              check T_open ≤ T_now < T_expire twice    # redundant checks against glitch skips
              outside the window → refuse; past T_expire → record the capsule as dead
chip (SE050): only after the MCU authenticates with its key:
              K_chip = BroadcastDec(device keys)
              K_file = mix(K_chip, TIME piece?)
              K_i = KDF(K_file, i) → app over the session-encrypted link
              (small files: decrypt inside the chip instead)
K_file never leaves the chip
```

- **Exact calendar dates:** "opens 5 pm on 3 Jan, dies 5 pm on 10 Jan". No computation by the viewer; the chip's clock does the work.
- **Optional satellite correction:** a phone can relay a verified Galileo OSNMA frame. It may only advance `T_floor`, never pull it back.
- **Optional math backup:** keep the TLH-2 TIME piece for high-value capsules. If a chip were ever broken, the file still couldn't open early.

## 6. What this fixes

| Earlier gap | With TimeKey |
|---|---|
| Jailbroken or rooted phone | The key can't be stolen, and the window can't be stretched. A compromised host can still save what it is shown while the file is valid, just as a camera can. The per-recipient watermark traces it |
| Clock rollback or power-off pause | The chip's battery-backed RTC can't be set, paused or rolled back. Crystal tampering trips the RC watchdog |
| iPhone and PC have no trusted offline time | The chip is the trusted time |
| Mass sharing across platforms | Every copy needs a chip, and every chip enforces the same window |
| Public posts can't expire | They can now: nobody can view without a chip |
| Heavy unlock computation | Optional; the clock replaces it |

## 7. Remaining risks, stated honestly

1. **Lab-grade chip attacks.** Laser fault injection broke an EAL6+ card (Ledger Donjon vs Tangem).
   - Damage limits: decapping trips the mesh first; the 2-of-2 split; per-chip keys plus revocation; the optional math backup against early opening.
   - Lessons from that case: ship signed, rollback-protected firmware updates (Tangem's cards could not be patched), and decrement retry counters in memory *before* verifying (this blocks power-tearing attacks).
2. **Compromised host during a valid window.** For the top tier: a "TimeKey Pro" with its own small screen, so plaintext never reaches the host.
3. **Camera capture** while a file is valid. Countered by the per-recipient forensic watermark.
4. **Every viewer must own a chip.** This is the adoption cost of a perfect timer. Software-only capsules remain available, labelled Model A.
5. **Battery end of life** (~17 years, estimated). The chip erases itself; still-valid capsules open on any other chip.
6. **Manufacturing trust.** Mitigated by the factory HSM, the transparency log and the gate password.
7. **Certification cost and time** (§9).

## 8. Cost (estimates; NDA prices not public)

| Line item | At 10k units |
|---|---|
| STM32H573 | $2.50–3.20 |
| SE050 | $2.50–3.50 |
| BR2032 cell | $0.75–0.95 |
| Crystal, RF matching, ESD | $0.55–0.70 |
| USB-C, tamper mesh flex, NFC coil | $2.80–4.20 |
| Potting, assembly, key provisioning | $2.90–4.45 |
| **Total** | **~$12–17** (~$8–11 at 100k) |

Retail target: $49–79. Comparables: YubiKey 5C NFC ~$58, Nitrokey 3C ~$65.

## 9. Certification and export (estimates)

- **CE/FCC** RF/EMC testing: ~$15–30k.
- **FIPS 140-3:** FIPS 140-2 certificates moved to the historical list on 21 Sep 2026, so new modules target 140-3. Roughly $150–750k depending on level.
- **EU:** the EUCC scheme (Regulation (EU) 2024/482) replaced the national Common Criteria schemes. A composite evaluation on top of the SE050's certificate avoids re-evaluating the silicon. It takes 12–24 months and often costs more than $500k.
- **US export:** EAR Category 5 Part 2 self-classification (5A002/5A992 hardware, 5D002/5D992 software) under License Exception ENC (15 CFR §740.17), plus the app-store encryption declarations.

## 10. Prototype path

1. **Months 1–4: prototype and protocol.**
   - Hardware: STM32H573I-DK plus an SE050 Arduino shield.
   - Firmware: APDU handler, policy check, SCP03 binding, crystal-vs-RC watchdog, 2-of-2 derivation, NNL decryption, chunk-key release, tamper erase.
   - App drivers: WebUSB, CCID, Core NFC, Android NFC.
   - Measure the battery-domain current. Choose the NFC bridge.
2. **Months 5–10: potted DVT and private red team.**
   - Build the tamper mesh and potting process.
   - Hire an independent fault-injection lab (~$40–80k, estimated) to attack clock injection, power tearing and voltage/EM glitching before any certification spend.
   - Build the HSM provisioning line.
3. **Months 11–18: compliance and pilot.**
   - FCC/CE and export filings.
   - A 5,000-unit pilot at an audited US or EU contract manufacturer.
   - Fund FIPS 140-3 / EUCC from enterprise pre-orders.

## Sources

- MAX32565 (Last Time Buy): https://www.analog.com/en/products/max32565.html
- MAX32570 (Last Time Buy): https://www.analog.com/en/products/max32570.html
- MAX32550: https://www.analog.com/en/products/max32550.html
- STM32H5 / SE050 / OPTIGA data, battery and BOM figures: Gemini review 1 (`research/gemini/report1.txt`, refs 16–18, 172–175). Confirm against the ST and NXP datasheets in Phase 1.
- WebUSB protected interface classes: https://wicg.github.io/webusb/#protected-interface-classes
- PCI PTS terminal design: https://www.analog.com/en/resources/technical-articles/designing-nextgeneration-payment-terminals-that-meet-pci-pts-3x-requirements.html
- AACS spec: https://www.aacsla.com/wp-content/uploads/2019/02/AACS_Spec_Common_Final_0953.pdf
- AACS key leak analysis: https://blog.citp.princeton.edu/2007/02/15/aacs-tale-three-keys/
- Core NFC ISO 7816: https://developer.apple.com/documentation/corenfc/nfciso7816tag/sendcommand(apdu:completionhandler:)
- Laser fault attack on an EAL6+ card: https://donjon.ledger.com/blog/bypassing-tangem-card-security-with-laser-attack/
- Smartcard attack potential (CC/JIL): https://www.commoncriteriaportal.org/files/ccfiles/JIL-Application-of-Attack-Potential-to-Smartcards-v3.2.1.pdf
