# Gemini Deep Research prompts — Timelock project (2026-11-26)

**How to use:** open a new Gemini Deep Research chat per prompt. Paste the **CONTEXT** block first, then one **PROMPT**. Save each report as `~/timelock/research/gemini/<prompt-number>.md` so Claude can merge the findings into the design.

---

## CONTEXT (paste at the top of every prompt)

```
PROJECT CONTEXT (as of 26 Nov 2026)
I am building a fully OFFLINE product (no servers, no internet, no accounts) that locks any file or folder so it:
(1) cannot be opened before a chosen time ("time-lock"), and
(2) becomes permanently unreadable after a chosen number of days ("expiry / self-destruct"),
even when the file is copied and shared with huge numbers of people over Instagram, WhatsApp, Facebook, Reddit, Telegram, email, AirDrop, USB, etc.
Requirements: no compromises; minimal compute and battery; works on Android, iPhone, Windows, macOS, Linux and the web.

Current design (to be challenged, refined or replaced):
- Key = HKDF(TIME piece || GATE piece || EXPIRY piece); all three are required.
- TIME piece = algorithm "TLH-1", two lanes that must BOTH be solved:
  * Lane C: linked sequential chains (Gwern / EtherDream style). The sender computes P chains in parallel on a GPU; the receiver must solve them in order.
    Step function "MX-512" (candidate): 512-bit state; 16 serial 32-bit variable×variable multiply/XOR/rotate operations, then one ChaCha double round per step.
  * Lane R: RSW repeated squaring mod a fresh 2048-bit RSA modulus (instant lock via the trapdoor), with milestone hash commitments.
- GATE = optional password (Argon2id) or recipient key.
- EXPIRY = a key held only by a "forgetter" that deletes it at the deadline:
  * software tiers: Android KeyMint/StrongBox keys with ROLLBACK_RESISTANCE, TPM 2.0 PolicyCounterTimer,
    Apple Secure Enclave one-time prekeys (puncturable-encryption style), WebCrypto non-extractable keys;
  * an elapsed-time engine using only provable time: hardware monotonic clock accumulated across reboots via a key-ratchet vault,
    plus battery-backed RTC advance counted only when it moves forward, optional Galileo OSNMA satellite time;
  * hardware tier "TimeKey": our own NFC + USB-C dongle with a payment-terminal-grade secure MCU (MAX32565-class:
    battery-backed RTC, tamper sensors, fast key erase). Per-chip Naor–Naor–Lotspiech broadcast-encryption keys with revocation.
    The key never leaves the chip; the chip enforces [T_open, T_expire] with its own clock.
- Container: streaming tar + chunked AEAD (XChaCha20-Poly1305), signed CBOR header, split volumes with Reed-Solomon parity,
  text/QR armor, and a JPEG-robust "image carrier" for image-only platforms.
Known hard limits we accept: classical bits can always be copied; content can be photographed while valid; lab-grade chip attacks exist.

Findings so far (verify or refute these): LCS35 was solved ~3.5 years on a CPU vs ~2 months on an FPGA (~20x);
Supranational FPGA baseline 28.6 ns per 1024-bit squaring; Mahmoody–Moran–Vadhan 2011 rules out hash-only puzzles with a bigger gap than parallelism;
EtherDream/timelock uses a 64-bit-state permutation that appears precomputable via distinguished points;
Karma-X TimeCapsule uses a 128-bit modulus, fabiospampinato/crypto-puzzle defaults to ~200-bit, Blackfalcon307/time-locked-encryptor to 512-bit;
Vanish (2009) was broken by DHT Sybil archiving; AACS was broken by keys leaked from software players;
a laser fault attack broke an EAL6+ card (Ledger Donjon vs Tangem).

RESEARCH METHOD I WANT YOU TO FOLLOW
1. Primary sources first: IACR ePrint, arXiv, IEEE/ACM/USENIX/NDSS papers, RFCs, NIST, TCG specs, AOSP/Apple/vendor docs and datasheets.
2. Read actual code on GitHub when a project is cited. Report concrete parameters (key sizes, state sizes, calibration logic, cipher modes) and flaws.
3. Include community and practitioner sources (r/crypto, r/cryptography, Hacker News, conference talks, vendor blogs) and label them as secondary.
4. Cross-check numbers by deriving them yourself (for example squarings/sec from LCS35's t and solve time). Show the arithmetic.
5. For every claim give the URL, date, and confidence (verified / secondary / estimate). Flag conflicting sources and explain which you trust.
6. Map every shortcoming you find to a concrete fix, or to "fundamental limit, cannot be fixed" with a citation or proof sketch.
7. Actively try to break my design (red-team), and propose strictly better alternatives with parameters, not vague advice.
8. End with: (a) what changes in my design, (b) what you could not verify, (c) the 5 most important open questions.
```

---

## PROMPT 1 — The sequential step function (lane C): find the best possible one

```
Goal: choose or design the sequential step function for lane C that minimizes the speed advantage of any attacker hardware (GPU, FPGA, ASIC)
over an ordinary phone or laptop CPU running WebAssembly, while staying cryptographically shortcut-free.

Research and answer:
1. Latency (not throughput) of 32-bit and 64-bit integer multiply on current CPUs (Apple M-series, Snapdragon/Dimensity/Tensor, Intel/AMD 2024–2026)
   vs the best ASIC/FPGA multiplier latencies in 3–7 nm and on Xilinx/AMD FPGAs. Give ns figures with sources.
   Do the same for add, xor, rotate, AES round (AES-NI), SHA-256 round (SHA-NI) and modular squaring (1024–2048 bit).
2. Which operation, or mix of operations, has the smallest ASIC/CPU latency ratio? Is "a CPU multiplier is already near-optimal silicon" true? Quantify.
3. Survey every known sequential/delay function: iterated hashing, Sloth, MinRoot (and its 2024 cryptanalysis), VeeDo, RSW, class groups,
   isogeny walks, lattice hashing (Lai–Malavolta), EtherDream MUL-XOR, memory-hard sequential designs.
   For each give the best known attack, the parallel speedup, and the hardware gap.
4. Analyse my MX-512 candidate (see CONTEXT): algebraic shortcuts? Precomputation? Reduced-depth circuits? Constant-multiplication tricks?
   GPU efficiency for the sender? Propose better parameters (lanes, rounds, ops per step) or a better design. Write pseudocode.
5. Verify or refute that EtherDream/timelock's 64-bit state is precomputable via distinguished points. Estimate the attack cost in GPU-hours and storage.
6. WASM vs native: how close can a single-thread WASM loop get to native for each candidate? (Look for V8/SpiderMonkey/JSC benchmarks and WASM SIMD.)
Output: a ranked table of candidates (hardware gap, security evidence, WASM penalty, GPU lock speed), then a final recommendation with exact parameters.
```

## PROMPT 2 — RSW lane: hardware gap, calibration numbers, and alternatives

```
Goal: produce reliable calibration data and parameters for lane R (RSW repeated squaring), and check whether a better instant-lock primitive exists.
1. Collect every published speed figure for 1024/2048/3072-bit modular squaring: GMP on modern CPUs, WASM/JS BigInt in browsers,
   FPGA (VDF Alliance/Supranational rounds and results, Cryptophage LCS35), ASIC (Ozturk et al., Ethereum/Chia/Filecoin VDF hardware).
   Table: platform, bits, ns/squaring, source, year.
2. Derive the honest-user vs best-attacker ratio for phones, laptops and browsers. Recommend t-calibration tiers (everyday / determined / extreme) with numbers.
3. Status of the circuit-depth lower bounds (Wesolowski–Williams 2020/1461) and what they imply as an absolute cap on ASIC speedup.
4. Security of 2048-bit N for puzzles lasting days to months; risks such as low-order elements and malformed moduli; validation checks a solver must run.
5. Alternatives with an instant lock: delay encryption by cubing (Maffei–Roscoe 2205.05594), class groups, Lucas sequences,
   isogeny TLP (ePrint 2026/2306), lattice TLPs. Compare practicality, post-quantum status and hardware gap.
6. Verifiable / "check-before-you-solve" TLPs (ePrint 2025/225): is there a lightweight way to let a receiver verify a puzzle is well formed?
Output: calibration table, recommended parameters, and whether lane R should be kept, replaced or complemented.
```

## PROMPT 3 — Offline expiry / self-destruct: best achievable without any network

```
Goal: find the strongest possible way to make a file permanently unreadable after N days with ZERO network access,
and refine my design (one-time hardware prekeys, key-ratchet vault, crypto-erase).
1. Formal impossibility results and best-known constructions: self-destructing data (Vanish and successors), Ephemerizer, FADE,
   puncturable encryption (Green–Miers and later), forward-secure encryption, certified deletion (classical and quantum), unclonable encryption.
   Which properties are provably impossible offline, and which are achievable with hardware assumptions?
2. Android: for KeyMint/Keymaster, which tags are hardware-enforced vs keystore2-enforced on real devices
   (ACTIVE_DATETIME, USAGE_EXPIRE_DATETIME, USAGE_COUNT_LIMIT, ROLLBACK_RESISTANCE)?
   What share of devices in 2026 have StrongBox and rollback-resistant storage? Does unlocking the bootloader wipe the keystore on Pixel, Samsung, Xiaomi, OnePlus and others?
   How do you verify key attestation fully offline (root certs, revocation lists)?
3. Apple: any third-party-usable hardware mechanism for key expiry, use counts or anti-replay (Secure Enclave, CryptoKit, App Attest offline behaviour, DeviceCheck)?
   Can Secure Enclave key blobs be restored after deletion via backup or NAND mirroring?
4. TPM 2.0: practical use of PolicyCounterTimer and the TPM clock for expiry; TPM2_EncryptDecrypt availability and speed on common fTPMs/dTPMs;
   behaviour in VMs (vTPM snapshot); offline verification of measured boot.
5. Refine my "provable time" rule (on-time from the monotonic clock + forward-only RTC advance). Find attacks: suspend tricks,
   kernel time manipulation on rooted devices, RTC manipulation before boot, direct-boot ordering on Android, iOS background limits.
6. Propose any better architecture for offline expiry of copies held by many recipients.
Output: per-platform capability matrix (what is hardware-enforced), attack list with mitigations, and concrete changes to my design.
```

## PROMPT 4 — Trusted time with no internet

```
Goal: list every way a phone, PC or small dongle can obtain or prove time with no internet, ranked by trustworthiness.
1. Galileo OSNMA: operational status in 2026; which smartphone chipsets/Android versions expose the raw I/NAV bits; time to first authenticated time;
   known attacks (replay/meaconing, delay attacks, spoofing with SDRs); receiver-side time-synchronisation requirements; open-source verifiers.
2. Other signals: GPS Chimera/CHIMERA, BeiDou or other authenticated signals, eLoran, LF time stations (DCF77, WWVB, MSF), cellular NITZ, broadcast TV/radio.
   For each: is it authenticated, reachable by phones, and spoofable?
3. Hardware clocks: battery-backed RTC behaviour on Android/iPhone/PC (who can set it and when; behaviour during power-off and battery death);
   secure RTCs in TEEs (Android ISecureClock, PlayReady Secure Clock, Widevine L1); TPM clock semantics.
4. Precision attacks on a dongle's RTC: temperature (crystal ppm), voltage glitching, clock injection. How do PCI PTS terminals defend?
Output: ranked table of time sources (offline availability, authentication, spoof cost, platform support) and recommended fusion logic.
```

## PROMPT 5 — TimeKey hardware: parts, cost, security, manufacturing

```
Goal: turn the TimeKey concept into a buildable, secure and affordable product.
1. Compare secure MCUs and secure elements that combine a battery-backed RTC, active tamper detection and fast key erase:
   ADI MAX32565/MAX32550/MAX32590, NXP (LPC55S/SE05x/K32), Infineon (OPTIGA, PSoC 64), ST (STM32 with tamper/backup domain, ST33),
   Microchip (ATECC, PIC32CZ CA), Renesas and others. Table: RTC, tamper pins, crypto engines, certifications, price at 1k/100k units, availability, dev kits.
2. NFC with iPhone (Core NFC ISO 7816) and Android (IsoDep): achievable throughput, power harvesting vs battery, Apple entitlement requirements.
   USB-C (CCID / WebUSB / WebHID) support across Chrome, Safari, Firefox, Windows, macOS, Linux, Android and iPadOS.
3. Tamper mesh and enclosure designs used in PCI PTS POI devices and HSMs; potting; battery-life budgets (RTC + tamper monitoring current).
4. Known attacks on similar devices (hardware wallets, smart cards, DRM dongles, POS terminals) and their cost: laser fault injection, glitching, side channels, decapping.
   What attack potential does EAL5+/EAL6+ / PCI PTS represent in money and time?
5. Key management: per-chip keys from an NNL subset-difference tree (as in AACS), factory key injection with HSMs, revocation distribution offline. AACS lessons.
6. Manufacturing and legal: BOM estimate, contract manufacturers, certification (FCC/CE, Common Criteria, FIPS 140-3), export controls (US EAR 5A002/5D002, Wassenaar) for selling crypto hardware worldwide.
7. Similar existing products (OnlyKey, YubiKey, Ledger, Tangem, Nitrokey, DRM dongles): could any be reused or adapted as TimeKey?
Output: recommended part, block diagram, BOM table, security evaluation target, and a 3-phase prototype→production plan.
```

## PROMPT 6 — Sharing across social media without breaking the file

```
Goal: make a locked file survive being shared on every major platform as of late 2026.
1. For Instagram (feed, stories, DMs), Facebook (posts, Messenger), WhatsApp (photo vs document), Telegram, Signal, Reddit (image, gallery, text, video),
   X, Snapchat, TikTok, LinkedIn, Discord, Gmail/Outlook and iMessage:
   accepted file types, size limits, recompression (JPEG quality, resizing, re-encoding), metadata stripping, and whether arbitrary bytes survive. Official docs first.
2. Robust "image carrier" encodings that survive recompression and resizing (Cryptagram and successors, robust steganography, 2D color barcodes).
   Measured capacity per image on each platform; best error-correcting codes; video carriers.
3. Best strategy per platform (document mode, split volumes plus parity, armored text, QR, image carrier). Do any platform ToS forbid encrypted or obfuscated content?
4. Existing tools that already do encrypted sharing through social platforms, and their lessons.
Output: platform matrix plus recommended encodings with parameters (block size, ECC rate, image dimensions per platform).
```

## PROMPT 7 — Market, competitors, legal and patents

```
Goal: business, legal and patent landscape for an offline time-lock plus self-destruct file product (with an optional hardware key).
1. Competitors and adjacent products: time-lock tools (tlock, timelocked, TimeSeal, Locketry), self-destructing messaging (Snapchat, Signal, Wickr, Confide),
   expiring-document DRM (Virtru, Digify, DocSend, Microsoft Purview, Locklizard), digital-legacy and dead-man's-switch services.
   Features, pricing, offline capability, weaknesses, user reviews.
2. Demand: who needs this (self-control, gifts/time capsules, exam papers, sealed bids, embargoed press, legal, journalists, crypto inheritance)?
   Market size signals and willingness to pay.
3. Legal: FTC (Snapchat 2014) and other regulators on "disappearing" claims; GDPR/erasure; evidence-destruction and legal-hold risks;
   app store policies (Apple/Google) on encryption and self-destruct features; export controls on encryption software and hardware.
4. Patents: search Google Patents and the literature for patents on time-lock puzzles, timed-release encryption, self-destructing data,
   hardware time-limited keys, broadcast-encryption dongles, and anti-rollback secure clocks. List patent numbers, assignees, status and expiry,
   and flag freedom-to-operate risks for my design.
Output: competitor table, positioning recommendation, legal checklist, and patent FTO risk table.
```

## PROMPT 8 — Camera-proof leak tracing (forensic watermarking)

```
Goal: since a valid file can always be photographed, make leaks traceable to the recipient.
1. State of the art in forensic watermarking robust to camera capture, screenshots, recompression, cropping and printing:
   images, PDFs/text documents, video and audio. Include academic work (2020–2026) and commercial systems (e.g. NexGuard, Verimatrix, Digimarc).
2. Methods that can embed a unique recipient ID offline on a phone in under ~100 ms per image page, and open-source libraries.
3. Robustness vs visibility trade-offs, collusion resistance (Tardos codes), and legal admissibility.
Output: recommended method per media type with parameters and expected detection rates.
```

## PROMPT 9 — Full red-team of the architecture

```
Goal: act as a team of expert attackers (cryptographer, hardware hacker, mobile OS exploit developer, forensic examiner, insider at the chip factory)
and try to break every guarantee in the CONTEXT design: opening early, opening after expiry, recovering keys, denial of service, tracking users, supply-chain compromise.
For each attack: preconditions, cost, success likelihood, and the best mitigation. Then propose the 10 highest-impact design changes.
Use real-world precedents with citations (AACS, Vanish, LCS35, hardware wallet breaks, Android/iOS key-extraction CVEs, TPM attacks such as TPM-Fail and faulTPM).
```

---

## After the reports come back

Give the saved reports to Claude with: "Merge the Gemini findings into ALGORITHM.md, EXPIRY.md and HARDWARE.md; list every design change and every conflict with earlier findings."
