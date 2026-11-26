# Timelock — Design v0.2 (2026-11-26)

> v0.2 adds the transport matrix, image-carrier rules, leak tracing and a legal checklist (§5.1–5.4), after Gemini review 1 (`research/gemini/MERGE-1.md`). Related docs:
>
> - Algorithm: ALGORITHM.md (TLH-2).
> - Expiry: EXPIRY.md.
> - Hardware: HARDWARE.md.

Working name. Offline time-locked containers ("capsules") for any file or folder, shareable on any channel.

## 1. Goal

Lock any file or folder so it cannot be opened until a set amount of time has passed. It must:

- work fully offline, with no server, account or internet clock;
- resist bypass by changing the device clock, adding CPU cores or using GPUs;
- handle any file type and whole folders, at any size;
- survive sharing on messaging apps, email, cloud drives and, within limits, image-only social feeds;
- run on any device, with one core codebase.

## 2. Hard limits (proven or physical — no design can remove them)

Saying these up front is part of the product. Competitors hide them; we measure and show them.

1. **Offline means "after X of work", never "at 5 pm".** With no trusted time source, the only offline clock is sequential computation. Device clocks belong to the user.
2. **Faster hardware opens it sooner.** LCS35 (2048-bit RSW, built for 35 years) was solved in about 3.5 years on one CPU core with GMP, and in about 2 months on a Xilinx VU9P FPGA, roughly 20x faster. ASIC estimates are around 2^28 squarings/s, against about 2^24 for FPGAs. A lock is only as long as it lasts on the attacker's best hardware.
3. **Fast locking needs a trapdoor, and a trapdoor is breakable by quantum computers.** Mahmoody, Moran and Vadhan (CRYPTO 2011) proved that hash-only puzzles cannot take longer to solve than the work it takes to create them, except through parallelism. Instant locking therefore needs RSW (factoring trapdoor), which Shor's algorithm breaks. Post-quantum time-lock puzzles (lattice-based, 2024–25; isogeny-based, ePrint 2026/2306) are still research-only.
4. **The receiver pays the full time in compute.** A 1-hour lock keeps one core busy for at least an hour. Locks of months or years are impractical on phones.
5. **Time-lock is not access control.** Anyone holding the file can solve it. Add a password or recipient key for that.
6. **Feeds that only take media re-encode uploads.** Arbitrary bytes survive only on byte-preserving channels. Image-only feeds can carry small payloads only.
7. **No trapdoor-friendly memory-hard time-lock exists in practice.** Ameri–Block–Blocki (ePrint 2021/801) relies on indistinguishability obfuscation. The "sequential memory-hard puzzle" in the earlier AI Mode answer cannot lock instantly.

## 3. Existing solutions and where they fall short

| Solution | Shortfall | Our answer |
|---|---|---|
| Clock-based lockers (e.g. File Time Lock) | Bypassed by changing the clock, or need internet time | Lock enforced by computation (§4.3) |
| saiththerobo/timelocked (RSW, desktop, offline) | Desktop only | PWA plus native shells (§6) |
| Python/CLI RSW repos | Reference code, not products | Production core with test vectors |
| drand / tlock | Needs internet and League of Entropy at unlock | Optional add-on only, never required (§4.3 mode C) |
| Brute-force / random-bit puzzles | GPU parallelizes them | Sequential chains only |
| All of the above | No honest time estimate per device or attacker | Calibrated threat tiers (§4.4) |
| All of the above | Break on size limits and media recompression | Split volumes, parity, armor, image carrier (§5) |

## 4. Architecture

### 4.1 Capsule layers

1. **Payload.** A folder or a set of files is packed as a streaming tar. Filenames and metadata live inside the encryption. Encryption is chunked AEAD (XChaCha20-Poly1305 in STREAM construction, 1 MiB chunks, last-chunk flag). This supports any size without loading the whole thing into memory, catches corruption per chunk, and blocks truncation and reordering.
2. **Key.** `K_file = HKDF(time_secret || password_secret? || recipient_secret?, info = header_hash)`. These are AND gates:
   - time (always on);
   - password (optional; Argon2id);
   - recipient (optional; X25519 to the recipient's public key, so only that person can open the capsule even after the time passes, wherever it is shared).
3. **Header.** Versioned CBOR. It holds the suite ID, time-lock parameters, gate parameters and chunk parameters, and is bound as AEAD associated data. Cleartext holds only what the solver needs. No filenames or sender-claimed dates are trusted.

### 4.2 File format sketch

```
magic "TLCAP" | u16 version | u32 header_len | header (CBOR) | header_tag
header: {
  suite, threat_tier,
  locks: [ {type:"rsw", N, a, t, milestones:[H(x_i)], wrapped_secret}
         | {type:"chain", hash, segments:[enc_seed_i], t_per_segment} ],
  gates: { password?: {argon2id: m,t,p, salt}, recipients?: [{epk, wrapped}] },
  payload: { chunk_size, nonce_prefix },
  volume?: { set_id, index, count, parity_count }
}
payload: chunk_0 ... chunk_n   (AEAD, final flag)
```

### 4.3 Time engines (pluggable, versioned)

> Superseded by `ALGORITHM.md` (TLH-1). The default is now a hybrid: lane C (chain) AND lane R (RSW). The text below is kept for history. **Mode C (drand) is removed: the app is offline-only.**

- **Mode A: instant lock (default), RSW.** N is a 2048-bit RSA modulus; p and q are discarded after locking. The sender computes `2^t mod φ(N)`, so locking takes under 1 s. The receiver must run t modular squarings in sequence. A 2048-bit modulus is enough here, because factoring it takes far longer than any practical lock.
  - **Milestones:** the sender uses the trapdoor to commit `H(x_{i·t/m})` at m points. The solver checks progress and catches hardware bit-flips on long runs early, without restarting from zero. This gives no shortcut.
  - **Random-window option (the original "random bits" idea, made sound):** the sender picks a hidden `t` in `[t_min, t_max]`. The solver checks a commitment every k steps. The capsule opens "sometime between 1 h and 2 h", and the floor stays at `t_min`.
- **Mode B: quantum-safe, parallel hash chains (Gwern-style).** The sender computes n independent chains in parallel, on CPU cores or WebGPU. The receiver must solve them one after another, because each chain's seed is encrypted under the previous chain's end. Locking costs about T × (per-thread slowdown) / n. Exact cost is to be benchmarked.
- **Mode A+B (maximum).** The key needs both outputs. The receiver solves both at once on two cores. A quantum computer alone does not help, and faster RSW hardware alone does not help.
- **Mode C: optional online accelerator (off by default).** An OR path through drand/tlock round R gives exact wall-clock opening when online. The offline puzzle stays the floor and the fallback, so the capsule still opens if drand disappears.

### 4.4 Calibration and honesty

"Lock for 1 h" means at least 1 h on the chosen threat tier's hardware:

| Tier | Reference attacker | Honest-device cost (to benchmark) |
|---|---|---|
| Everyday | Fastest consumer CPU, native GMP | ~1–5x lock time on a phone |
| Determined | Rented cloud FPGA (LCS35-class) | ~20x |
| Extreme | ASIC estimate | ~100x+ |

The UI shows the estimate for this device, for a fast PC and for the tier floor before the user locks. The reference-speed table ships with the app and can be updated with releases.

### 4.5 Solver

- Worker thread running WASM Montgomery squaring. Native GMP in desktop shells.
- Checkpoints every ~N seconds (state is about 300 bytes) to OPFS or IndexedDB, so a solve resumes after a crash, tab close or reboot.
- **Hand-off:** export a checkpoint as a file or QR code and continue on a faster device. The plaintext never leaves the user's devices.
- Mobile: Screen Wake Lock while in the foreground. An Android shell runs as a foreground service. iOS suspends background JavaScript, so iOS shows the expected time and supports hand-off.

## 5. Share anywhere

| Channel | Method |
|---|---|
| No internet at all: AirDrop, Quick Share/Nearby Share, Bluetooth, Wi-Fi Direct, USB, SD card | Built-in offline transfer; exact bytes |
| WhatsApp, Telegram, Signal, Slack, email, Drive (optional, the user's choice) | Custom `.tlcap` extension, so apps send it as a document with exact bytes |
| Size-capped channels (Discord free ~10–20 MB, Gmail 25 MB, Signal ~100 MB) | Split volumes with Reed-Solomon parity parts (PAR2-style): order-independent, and any k of n parts rebuild the capsule |
| Text-only places (comments, bios, SMS, notes) | Armored text (base64 chunks with checksums) for small capsules; QR code for capsules up to ~2.9 KB |
| Image-only feeds (Instagram, X, Facebook) | Image carrier: ciphertext encoded into JPEG-robust blocks with ECC, rendered at the platform's native size so it is not resized (Cryptagram prior art). Multi-image carousels. Small payloads only (text, reduced-quality photos), capacity to measure |
| Video-only platforms | Not supported for payload; stated plainly |

Platform limits come from third-party 2026 roundups and conflict. Verify them in Phase 0 and keep them in a data table, not in code.

### 5.1 Transport matrix (Gemini review 1; verify in Phase 0)

| Platform | Lossless file mode | Limit | Default carrier |
|---|---|---|---|
| WhatsApp | Yes (Document) | 2 GB | Document. Image carrier only if sent as a photo |
| Telegram | Yes (Send as File) | 2 GB (4 GB Premium) | Document |
| Signal | Yes | 100 MB | Document; split volumes of 95 MB |
| Messenger | Yes | ~25–100 MB | Split volumes of 20 MB |
| iMessage / AirDrop | Yes | ~100 MB / none | File; split volumes of 90 MB for iMessage |
| Discord | Yes | 10–20 MB free | Split volumes of 18 MB |
| Gmail / Outlook | Yes | 25 / 20 MB, less ~33% for base64 | Split volumes of 10–14 MB, or armored text |
| Instagram feed/story/DM | No | Re-encoded to ~125–450 KB JPEG | Image carrier, ~3.6 KB per image; carousel |
| X / LinkedIn / Facebook feed | No (LinkedIn allows PDF) | 5–15 MB | Image carrier, ~6–8 KB per image; LinkedIn PDF |
| Reddit | No | 10 MB image | Armored text, or gallery carrier (~18 KB per image) |
| TikTok photo mode / Snapchat | No | ~100 KB per image | Low-rate carrier, ~2 KB per slide (~70 KB per 35-slide post) |

The app picks the carrier from the channel the user chooses. The payload format is the same in every case.

### 5.2 Image carrier rules (TLK-IMGv1)

1. Never use EXIF/APP markers or pixel LSBs; every platform strips or destroys them.
2. Render in sRGB at the platform's exact native size (Instagram 1080×1350 or 1080×1920, X 1600×900). Pre-encode at JPEG ~Q84, so the platform doesn't resample.
3. Put bits only in luminance: quantization index modulation on low-frequency 8×8 DCT coefficients, 1–3 bits per block. Every platform subsamples chroma.
4. Error correction: interleaved RS(255,165) for Instagram/Facebook, RS(255,127) for WhatsApp photos and TikTok, plus corner alignment marks.
5. Frame the data inside a clean "sealed capsule card" that shows the title and unlock date. Full-frame noise risks spam filters, and the card tells recipients what they're looking at.
6. Capacity is small: text, keys, compressed documents. Big files route to document mode or split volumes automatically.

### 5.3 Leak tracing (the camera can't be stopped, so trace it)

- **Offline watermark models** (open, MIT-licensed):
  - Adobe TrustMark for images and rendered pages (~100 bits);
  - Meta VideoSeal for video;
  - Meta AudioSeal for audio. Repeat the payload, since trimming the start weakens it.
- **Per-recipient IDs** use collusion-resistant Tardos codes (Škorić's symmetric version), spread over tiles, pages and frames, so averaging several copies doesn't erase them. Recompute the code lengths before use.
- **Issue-time commitment:** commit `H(recipient_id || watermark_bits || file_hash)` inside the signed header. A recipient then can't claim later that the watermark was forged.
- **For court use** (US FRE 702, 2023 amendment): open-weight extractors, a stated false-positive rate (≤ 10⁻⁶), and chain-of-custody logs.
- **Limit:** a watermark added at display time protects only against viewers who use our viewer. A rooted host that extracts the raw plaintext skips it. Watermarking at per-recipient encryption time covers that case, at the cost of one ciphertext per recipient.

### 5.4 Legal and market checklist

- **Honest claims:** the FTC's 2014 Snapchat order punished "disappears forever" claims. Label every capsule Model A (cooperative) or Model B (TimeKey), and state the camera limit.
- **Evidence spoliation:** auto-deleting tools are risky once litigation is foreseeable. Offer an optional enterprise legal-hold mode, off by default: an escrow key held offline by the organization, never by us.
- **GDPR:** keep recipient names and IDs inside the encrypted part, never in the public header.
- **Export:** a one-time US BIS self-classification under License Exception ENC (15 CFR §740.17) for the app and the TimeKey, plus the App Store and Play encryption declarations.
- **Patents:** RSW and the 2001 NNL patents have expired. Some later broadcast-encryption and anti-tamper patents may still be active, so get a freedom-to-operate review from patent counsel before launch.
- **Market:**
  - No current product combines zero servers, a time-lock and hardware-enforced expiry.
  - Paid comparables: Locklizard (~$500/month), Digify ($130–480/month), DocSend.
  - Wedge candidates: crypto inheritance; exam papers and sealed bids; embargoed press and M&A kits; air-gapped IP distribution; journalism hand-offs; consumer time capsules (a free tier that leads to TimeKey sales).

## 6. Platform and stack

- **Core:** Rust crate covering format, crypto, RSW, chains and parity, using audited RustCrypto/libsodium-class primitives. Compiled to WASM for web and to native for shells, so it is tested once and used everywhere.
- **App:** offline-first PWA (service worker, installable). Saves through `showSaveFilePicker` streaming on Chrome/Edge; Firefox and Safari fall back to OPFS plus a streamed download.
- **Shells (later):** Tauri desktop (native GMP solver); Android (foreground-service solver); iOS (foreground solver plus hand-off).
- **Non-goal for v1:** locking installed apps. That needs OS device-admin or accessibility hooks and cannot be enforced with encryption. Installer files (APK, DMG, EXE) can be locked as files.

## 7. Threat model (v1)

In scope: a curious or impatient holder with any consumer or rented hardware; clock tampering; corrupted or truncated transfers; header tampering; parallel attacks.

Out of scope: a sender who keeps the plaintext; compromised endpoints; nation-state ASICs against the Everyday tier (stated in the UI).

## 8. Plan

0. **Spike (decides product claims):**
   - (a) 2048-bit squaring speed: JS BigInt vs WASM Montgomery vs native GMP, on a phone and a laptop, in real Chrome.
   - (b) Image-carrier capacity after real Instagram, X and WhatsApp-photo recompression.
   - (c) WebGPU hash-chain locking cost.
1. Core format, Mode A, AEAD streaming, password and recipient gates, checkpoints and resume, PWA. Publish the spec and test vectors.
2. Split volumes with parity, text armor, QR.
3. Mode B and A+B.
4. Image carrier.
5. Native shells; Mode C.

Trust: an open format and an open-source core, plus an external crypto review before calling it secure.

## 9. Sources

- LCS35 solve: https://www.csail.mit.edu/news/belgian-programmer-solves-mits-20-year-old-cryptographic-puzzle , https://people.csail.mit.edu/rivest/pubs/Riv19f.pdf , https://www.theregister.co.uk/2019/04/30/cryptography_conundrum_cracked/
- VDF Alliance FPGA competition (best result 25.2 ns per 1024-bit squaring, round 2): https://github.com/supranational/vdf-fpga
- ASIC modular squaring: https://eprint.iacr.org/2020/480.pdf
- Mahmoody–Moran–Vadhan: https://salil.seas.harvard.edu/publications/time-lock-puzzles-random-oracle-model
- Memory-hard puzzles (iO): https://eprint.iacr.org/2021/801
- Post-quantum TLPs: https://eprint.iacr.org/2025/047.pdf , https://eprint.iacr.org/2026/2306
- Gwern, time-lock encryption: https://gwern.net/self-decrypting
- Competitor: https://github.com/saiththerobo/timelocked
- Cryptagram: https://cs.nyu.edu/~lakshmi/Lakshmi/Pubs/Cryptagram-%20Photo%20Privacy%20for%20Online%20Social%20Media.pdf
- File System Access support: https://caniuse.com/mdn-api_window_showsavefilepicker
- Background worker throttling: https://groups.google.com/a/chromium.org/d/topic/blink-dev/8xpEA-iNHwg
- File limits (secondary): https://sizesnap.io/guides/file-size-limits
