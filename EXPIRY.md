# Expiring capsules ("self-destruct after date") — design v0.2 (2026-11-26)

> **v0.2 (after Gemini review 1, `research/gemini/MERGE-1.md`).** There are two enforcement models, and the UI names them:
>
> - **Model A, cooperative hygiene** (software, phone keystores, TPM). It erases keys reliably on devices that follow the rules. It is not a guarantee against a hostile holder.
> - **Model B, adversarial expiry** (TimeKey hardware only). It holds for every copy, against any holder who doesn't break the chip.
>
> Changes in v0.2: PC/TPM is no longer strict (§5c); new `T_floor` latch and OSNMA rule (§5b); Android Direct Boot storage and an iOS launch-time ratchet (§5).

Goal: after the set date, the file becomes permanently unreadable ("corrupted"). It must cost almost nothing in CPU, battery, storage or I/O.

## 0. Offline-only profile (user requirement, 2026-11-26; supersedes all online parts below)

- **The app never uses a network.** Removed: the E3 committee, Roughtime anchors, evidence sources S1/S2, and drand. Users still share capsules over WhatsApp, email and so on; that is their own channel, and the app talks to no server.
- **T0 anchor** = the sender's trusted floor at lock time: wall clock checked against the anti-rollback floor, plus satellite time where available. It is signed with the sender's device key.
- **Elapsed-time sources:**
  - S3: Galileo OSNMA satellite time (Android). This is a GPS radio reception, not internet; it works in airplane mode and can be switched off;
  - S4: TPM clock (PC);
  - S5: monotonic uptime;
  - S7: wall clock, as a hint only;
  - boot count.

### Recipient expiry offline: one-time prekeys (puncturable encryption in practice)

1. **Contact card.** The recipient's app generates M one-time prekey pairs **inside secure hardware**: Secure Enclave P-256 keys, KeyMint EC keys with `ROLLBACK_RESISTANCE`, or non-extractable WebCrypto keys on web. It exports a signed "contact card" of the public halves, ~33 B each.
   - Shared once, **offline**: scan a QR code face-to-face, or use NFC, Bluetooth or USB. (Any chat also works, since the card holds only public keys.)
   - Refreshed automatically: every capsule a person sends back carries fresh prekeys.
2. **Sender.** `K_exp = KDF(ECDH(eph, prekey_j))`. The header names j.
3. **Recipient's first open.** The hardware performs the ECDH and K_exp goes into the vault together with its deadline.
4. **At the deadline.** The device deletes prekey_j's private half (rollback-resistant) and the vault entry. **Every copy of that capsule, on any device, is then permanently dead.** Even a patched app can't redo the ECDH, because the hardware key no longer exists.
5. **Prekeys run out.** Fall back to the identity key with app-enforced expiry, flagged as weaker in the UI.

### Other cases

- **Own-device expiry:** K_exp exists only in the local vault.
- **Public capsules (no recipient):** expiry is **impossible offline**. Anyone holding a copy can solve the time-lock forever, so the UI offers time-lock only.

### Strength by platform, offline

| Platform | Expiry key holder | Offline time proof | Strict mode | Strength |
|---|---|---|---|---|
| Android with StrongBox/TEE and rollback resistance | Hardware prekeys | Uptime + forward RTC. Galileo OSNMA only on handsets that deliver raw navigation bits (many Qualcomm phones don't) | Yes (attested) | Strongest without TimeKey |
| Windows/Linux PC with TPM 2.0 | TPM keys (+ NV counter) | TPM clock (powered time only) + uptime | No: the key is unsealed into host RAM, where an admin can copy it (§5c) | Medium (Model A). Firmware and virtual TPMs are weaker still |
| iPhone / Mac | Secure Enclave prekeys | Uptime only (no offline authenticated time on iOS) | No | Medium: gap if powered off and the clock is set back |
| Web PWA | Non-extractable WebCrypto | Uptime within a session | No | Weak |

## 1. Verdict first (what physics and cryptography allow)

- **A copied file can't be expired offline by any algorithm.** Bits can be copied. A device's state can be snapshotted and restored, and its clock rolled back. Any offline decision `f(file, local state, clock)` can therefore be replayed. Only quantum information is unclonable (the unclonable-encryption line of work, 2026). Classical files never are.
- **History confirms it:**
  - Vanish (USENIX Security 2009) spread key shares over a DHT. Low-cost Sybil crawlers that archived the DHT defeated it (Wolchok et al., NDSS 2010).
  - Signal says disappearing messages are "not for situations where your contact is your adversary".
  - The FTC sanctioned Snapchat in 2014 for claiming snaps vanish.
- **What *is* achievable:** make the file's key impossible to use after the deadline. Destroying the key is the standards-recognized way to destroy data: cryptographic erase is a purge method in NIST SP 800-88r2 (Sept 2025). With the key gone, every copy anywhere (cloud, WhatsApp, Instagram) is random bytes: effectively corrupted. It costs O(1), whatever the file size.
- **Enforcement strength depends on who forgets the key:**
  - a trusted hardware chip on the device;
  - a network committee;
  - or only the app itself.

  The product must say which one applies to each capsule. (The FTC case shows why honest labeling matters.)

## 2. Research → lesson

| Source | Lesson used |
|---|---|
| Ephemerizer (Perlman, Sun Labs 2005) | Keep keys at a dedicated forgetter. "Blind decryption" means it never sees what it helps decrypt |
| FADE (Tang, Lee, Lui, Perlman, SecureComm 2010); policy-based deletion (ePrint 2013/152) | Threshold key managers plus policy-based deletion |
| Vanish / Unvanish | Never trust anonymous storage nodes that can archive. Holders must be accountable and few |
| TEEKAP (Dang & Chang, arXiv 1911.09305) | A committee using TEEs, consensus and Shamir shares enforces expiry even against previously eligible readers. Sub-second latency |
| Android KeyMint `ROLLBACK_RESISTANCE` | A key deleted with `deleteKey()` "is guaranteed to be permanently deleted and unusable", even after storage is restored |
| Android tag security levels | Tags at `SOFTWARE`/`KEYSTORE` level are enforced only by `keystore2`. **The datetime tags (`ACTIVE_DATETIME`, `ORIGINATION_EXPIRE_DATETIME`, `USAGE_EXPIRE_DATETIME`) are never TEE-enforced**, because the TEE has no trusted calendar, and they follow the user-settable wall clock. Never use them for expiry. `USAGE_COUNT_LIMIT = 1` can be hardware-enforced |
| Android secure key import (`WrappedKeyEntry`) | The sender can wrap a key straight into the recipient's TEE. The key never appears in app memory |
| TPM 2.0 clock + `PolicyCounterTimer` | The TPM clock cannot be set backwards (`ClockSet` rejects it), and key use can be bound to TPM clock limits. Limits: <ul><li>It counts powered-on time only and stops while the PC is off.</li><li>`TPM2_EncryptDecrypt` is optional and missing on many PC TPMs, so keys usually end up unsealed into host RAM.</li><li>Firmware TPMs have been rolled back by fault injection (faulTPM, 2023); virtual TPMs roll back with a VM snapshot.</li></ul> |
| PlayReady "anti-rollback clock" | A clock "periodically verified ... to have advanced". This is how offline DRM rentals expire |
| Widevine L1 vs L3 | L1 uses the TEE secure clock. L3 uses `System.currentTimeMillis()` and is "trivial" to bypass by changing the date |
| Roughtime (RFC 10049, Oct 2026) | Signed, cheap (one UDP packet) proof of current time whenever online |
| Apple Secure Enclave | P-256 keys only, non-exportable, `ThisDeviceOnly`. No third-party expiry or anti-replay API |
| Puncturable / forward-secure encryption (Green–Miers, S&P 2015) | Ratcheting and deleting keys gives forward security. Used for the vault ratchet (§5) |
| SoK Secure Data Deletion (Reardon et al., S&P 2013) | Overwriting files on flash is unreliable. Delete keys instead |

## 3. Core idea: expiry means deleting one AND-factor

```
K_file = HKDF( K_time || K_gate || K_exp , salt = H(header) )
```

- **K_time:** from TLH-1 (open-after). Recomputable by anyone, forever.
- **K_gate:** password and/or recipient key (optional).
- **K_exp:** the expiry factor. It lives **only** with a forgetful holder (§4).

After the deadline, the holder destroys K_exp. **Even someone who re-solves the time-lock gets nothing**, because one factor of the AND no longer exists. Time-lock and expiry compose cleanly into **window capsules**: they open after T_open and die at T_expire.

## 3a. Duration: any number of days

- **Input:** any N ≥ 1 day (hours allowed as a finer option), or a calendar date. There is no upper limit.
- **Storage:** an unsigned 64-bit count of UTC seconds, so there is no 2038 problem and no overflow.
- **Two meanings, chosen per capsule:**
  - **Absolute:** `T_expire = trusted_now_sender + N·86400`. Every copy dies at the same instant. This is the only mode on E3.
  - **After first open:** the countdown starts when each recipient device first opens the capsule. The vault records `first_open = trusted_now` (E0–E2 only).
- **The sender's clock is not trusted.** `trusted_now_sender` uses Roughtime when online, otherwise the sender's anti-rollback floor. The UI shows the resulting date before locking.
- **Expiry costs no compute, at any length.** Only the open-after part (TLH-1) costs compute. A capsule can open in 1 hour and expire in 10 years.
- **The offline lease is independent of N.** It limits how long a device may go without a fresh time proof (default 30 days), not how long the capsule lives.
- **Warnings scale with N:** at 10% of the duration remaining, then 24 h and 1 h before expiry.

**Long durations (years) carry extra risk. Each is handled:**

| Risk | Handling |
|---|---|
| The device is replaced before expiry (E1/E2 keys are `ThisDeviceOnly`) | Attested device-to-device migration: the old vault re-wraps K_exp to the new device's hardware key, then deletes its own copy. Without migration the capsule dies early, and the UI says so at lock time |
| E3 operators may not last for years (early death means data loss) | Large n with a threshold k. Proactive secret sharing re-shares x_i to new or rotated operators every period, without changing the secret. Each operator stores only one ~32 B key per day |
| Harvest-now, decrypt-later on E3 ElGamal grows with N | Use the AES-share post-quantum variant by default when N > 365 days |
| Clock drift and leap seconds | Irrelevant at day granularity. The skew tolerance stays at minutes |


| Tier | Holder of K_exp | Works offline? | Resists clock rollback | Resists storage snapshot/restore | Resists root/jailbreak | Covers copies sent to others |
|---|---|---|---|---|---|---|
| **E3 Network** | Threshold ephemerizer committee (k-of-n independent operators, blind decryption, per-period keys deleted) | No; online at open | Yes | Yes | Yes for the key (not for plaintext already shown) | **Yes, every copy, including public posts** |
| **E2 Device hardware** | Android: KeyMint/StrongBox `ROLLBACK_RESISTANCE` key, imported with `WrappedKeyEntry`. Windows/Linux: TPM 2.0 key with `PolicyCounterTimer` plus an NV counter | Yes | Yes (§5 clock, TPM floor) | **Yes** | Key: yes. Plaintext while viewing: no | Only copies opened on that device (recipient-bound capsule) |
| **E1 Device keystore** | Apple Secure Enclave P-256 (`ThisDeviceOnly`); Android TEE without rollback resistance | Yes | Yes (§5) | Mostly (backups excluded; physical NAND mirroring not covered) | Partial | Recipient-bound only |
| **E0 App** | Web/PWA: non-extractable WebCrypto key in IndexedDB, with ratchet | Yes | Yes (§5) | No (profile backup restores it) | No | Recipient-bound only |
| none | — | — | — | — | — | Public offline file: **expiry impossible**, so the UI refuses to promise it |

**E3 committee details:**

- **Holders:** few, accountable operators (no DHT, per the Vanish lesson). Possible models: a "League of Forgetting", self-hosted, or the sender's own device as holder (sender-held mode).
- **Encryption:** the sender encrypts K_exp to the period public key PK_p.
- **Opening:** the recipient sends the blinded `c1^r` to k operators. Each returns `(c1^r)^{x_i}` with a DLEQ proof. The recipient unblinds the result. Operators learn nothing about the file or the key.
- **At period end:** operators delete x_i, so every capsule for period p dies at once.
- **Post-quantum variant:** Shamir shares under per-operator AES-256 period keys. This needs the operators online at creation, but it avoids harvest-now, decrypt-later attacks on the ElGamal version.

## 5. Anti-rollback clock and vault ratchet (E0–E2)

**Vault:** one small blob holding `{HWM, last_wall, last_mono, boot_id, [capsule_id, K_exp, T_expire]...}`. It is wrapped under a hardware epoch key `E_n` (non-exportable; rollback-resistant where available).

```
tick():                                  # on app open, on OS time-change broadcast, and by one daily OS job
  v = unwrap(vault, E_n)
  mono_ok = (boot_id == v.boot_id)
  floor = v.HWM + (mono_ok ? mono_now - v.last_mono : 0)       # elapsed time can't be faked within a boot
  floor = max(floor, tpm_floor(), roughtime_if_online())        # hardware and signed-time evidence
  if wall_now < floor - SKEW: flag_rollback()                   # clock moved back, so ignore it
  trusted_now = max(floor, corroborated(wall_now))              # forward jumps need corroboration (§7)
  for c in v.capsules where c.T_expire <= trusted_now: erase(c) # crypto-erase, see §6
  if offline_for(v) > LEASE: mark_lease_expired()               # optional: capsules locked until a fresh time proof
  v.HWM = trusted_now; v.last_wall = wall_now; v.last_mono = mono_now; v.boot_id = boot_id
  E_{n+1} = new_hw_key(); vault = wrap(v, E_{n+1}); delete_rollback_resistant(E_n)
```

- **Rollback:** trusted time never decreases. A clock set backwards is detected and ignored.
- **Snapshot or restore:** an old vault needs E_n, which no longer exists. So **expired keys can't be resurrected** (this needs the E2 tier).
- **Frozen-offline attack:** someone keeps the device offline with the clock pinned. The offline lease (default 30 days, set per capsule) closes this. After the lease, the capsule needs one Roughtime proof, just as DRM rentals need a renewal.

**Platform rules (v0.2):**

- **Android:**
  - Keep the encrypted vault record in Device-Encrypted storage (`android:directBootAware="true"`), so the boot-time check runs before the first unlock. Credential-Encrypted storage stays locked until then, and writing to it at `LOCKED_BOOT_COMPLETED` throws.
  - Content keys stay in CE storage.
  - Epoch keys use `ROLLBACK_RESISTANCE`, plus `USAGE_COUNT_LIMIT = 1` where the hardware enforces it.
- **iOS:** background timers are not guaranteed. Run `tick()` synchronously at every launch and before every decryption; never rely on a background job.
- **PC:** combine `PolicyCounterTimer` with `PolicyNV` on a hardware NV counter. Warn on firmware or virtual TPMs.

## 5a. Elapsed-time engine (ETE): how long has passed since the expiry was set?

The engine answers with a **proven minimum** (`E_low`) and a **claimed value** (`E_claim`). Decisions use both.

**1. Anchor T0 (the moment expiry was set).**

- When locking, the sender's app runs a Roughtime chain over at least 3 independent servers, with `nonce = H(header)` (Roughtime as a "cryptographic notary"). The signed responses go into the header, about 1–2 KB.
- This proves when the expiry was set. A wrong sender clock can't skew it, and nobody can alter it later, because the header is signed and bound as AEAD associated data.
- Offline sender: T0 = the sender's anti-rollback floor, marked "unanchored". The first online device adds a Roughtime observation.

**2. Evidence sources, ranked:**

| Rank | Source | Works offline | What it proves |
|---|---|---|---|
| S1 | Roughtime (RFC 10049), 3+ servers | No | Signed current time, ± seconds |
| S2 | E3 committee time | No | Current time |
| S3 | Galileo OSNMA-authenticated satellite time. Android defines raw I/NAV access, and assisted-NMA has been implemented on Android. But many handsets don't deliver the bits: Qualcomm omits them, and some Broadcom chips stop after ~300 s. iOS gives no access | **Yes** where available (sky view, a few minutes) | An authenticated **lower bound** on current time. Nobody can forge a future Galileo key, but a $300 SDR can replay old recordings if the receiver's clock is set back (time-shifted replay, arXiv 2501.09246). So it may only move time forward (§5b) |
| S4 | TPM 2.0 clock (PCs) | Yes | Powered-on time elapsed, even across reboots. It can't be set back |
| S5 | OS monotonic clock: Android `elapsedRealtime`, Apple `mach_continuous_time`, Linux `CLOCK_BOOTTIME` | Yes | Exact elapsed time within one boot, including sleep |
| S6 | Unauthenticated GNSS, cellular NITZ | Yes | Corroboration only (spoofable). iOS `CLLocation.timestamp` follows the device clock, so it is unusable |
| S7 | Wall clock | Yes | A claim only: trusted when it moves forward, rejected when it moves back |

**3. Computation (runs only in `tick()`, never in the background):**

```
E_low   = max over strong anchors A in {S1,S2,S3}:
            (t_A - T0) + (boot(A)==boot_now ? mono_now - mono_A : 0)
          also, on PCs: (t_A - T0) + (tpm_now - tpm_A)      # survives reboots
E_claim = wall_now - T0   if wall_now >= floor - SKEW, else ROLLBACK
gap     = restarts since last strong anchor, and E_low-time since that anchor
```

**4. Decision:**

| Condition | State |
|---|---|
| `E_low ≥ D` | **EXPIRED**: crypto-erase now (§6) |
| `E_claim ≥ D` but `E_low < D` | **LOCKED-PENDING**: no access. Erase once proven, or once `E_claim ≥ D + grace` and the wall clock has advanced consistently with the monotonic clock |
| ROLLBACK, or gap over policy | **LOCKED-VERIFY**: needs one S1, S2 or S3 reading |
| otherwise | **OPEN**: show "set 12 d 4 h ago (verified ≥ 11 d 22 h) · expires in 2 d" |

**5. Policy per capsule (the one unavoidable offline trade-off):**

- **Standard:** verify after 3 restarts or 30 days without a strong anchor.
- **Strict:** verify after **every** restart before opening.

Why strict exists: the only time a device can't observe is when it's powered off, and an attacker can then set the clock just above the floor. Strict closes this offline on Android (satellites) and online everywhere.

**6. Residual gaps (stated in the UI):**

- A full VM snapshot restore on desktop also rewinds a virtual TPM. Only E3, or attestation that rejects VMs, covers it.
- SDR satellite replay can pin the time to an already-recorded moment. Other sources bound it, and it needs special equipment.

**Cost:**

- Roughtime: one UDP round trip.
- Satellite check: GNSS on for ~1–3 min, only when a strict capsule needs it offline. User-triggered, so battery cost stays negligible.
- Everything else: arithmetic at `tick()`.

## 5b. Always-provable time, offline (supersedes the lease and LOCKED-VERIFY rules of §5a)

**Principle:** measure only what can always be proven. No device can prove offline that "at most X has passed", because time spent switched off is invisible. Every device can prove that "**at least** X has passed". So the countdown runs on provable time, and the one unprovable quantity is made harmless.

```
proven_elapsed = on_time + off_time_forward
on_time          : hardware monotonic clock while powered (Android elapsedRealtime, Apple mach_continuous_time,
                   Linux/Windows CLOCK_BOOTTIME / QueryUnbiasedInterruptTime; plus the TPM clock on PCs).
                   It is accumulated across reboots by the vault ratchet (§5), so proven time is never lost.
off_time_forward : at boot, (RTC_now - RTC_at_shutdown) if the battery-backed RTC moved forward plausibly, else 0.
                   Forward movement is never in an attacker's favour, so it is accepted. Backward movement counts 0.
expire when proven_elapsed ≥ D
```

**`T_floor` latch (v0.2).** Every device keeps one rollback-protected value, `T_floor`, that never decreases:

```
T_floor = max( T_floor_prev + Δboottime,
               T_floor_prev + max(0, Δrtc),
               T_osnma_verified )          # only if > T_floor; never pulls it back
erase every capsule with T_floor ≥ T_expire
```

- **OSNMA asymmetry.** A verified satellite time can't be from the future. So it may:
  1. advance `T_floor`;
  2. trigger expiry;
  3. prove that `T_open` has passed.

  It must **never** prove "not yet expired": an old recording replayed with a rolled-back clock would pass every check.
- **Calendar stretch, stated plainly.** Someone can force-stop the app, set the clock back and switch the device off. That erases the off-time, so the file's calendar life can be stretched. On-time still counts, so viewing time stays ≤ D. Only TimeKey (Model B) stops the stretch.

**Why the unprovable part is harmless:**

- A device that is switched off can't display the file. On-time always counts. So **the file can never be viewed for longer than D of device-on time**, whatever the clock says.
- Setting the clock back buys zero extra viewing time.
- A device that was off when the deadline passed: on boot, a direct-boot receiver (`LOCKED_BOOT_COMPLETED` on Android; a login item or service on desktop) reads the RTC advance and erases the file **before** any unlock is possible. A locked phone's clock can't be changed from the lock screen.

**Every case has a definite answer. No "unknown time" state exists:**

| Situation | Proven elapsed | Action |
|---|---|---|
| Device on, clock normal | on-time (≈ wall) | Exact countdown |
| Reboot, RTC moved forward | on-time + RTC advance | Exact countdown |
| Reboot, RTC moved back (tampering) | on-time only | Countdown continues on on-time. Flagged. Strict capsules lock |
| Battery died, RTC reset to 1970/2000 | on-time only | Countdown continues on on-time. Clock marked invalid |
| Huge forward jump (possibly a mistake) | counted, but provisional | Lock immediately. Erase after a grace period of on-time if the jump persists (never wipe on one reading) |
| Satellite fix available (optional) | absolute anchor | Countdown corrected to exact calendar time |
| Device powered on/off repeatedly to stretch time | on-time accumulates | Viewing time stays ≤ D |

**Trust in the counters:**

- Android: the contact card carries KeyMint **key attestation** (verifiable offline against a pinned Google root). It shows a locked bootloader and verified boot.
  - Unlocking the bootloader forces a factory reset, which **wipes the keystore**. So the OS can't be modified without destroying the capsules.
  - The sender sees the device's strength before sending.
- PC: TPM-backed keys. The TPM clock can't be set back.
- iPhone: the counters always exist. A jailbroken device could fake them, and Apple offers no offline attestation, so the badge reads "medium".

**Cost:** one extra boot-time check (~1 ms) plus a vault ratchet tick about hourly while powered (~10–50 ms on TEE). Power lost between ticks loses at most one interval of on-time.

## 5c. Hostile devices (jailbroken, rooted, admin): the no-false-promise rule

**Impossibility.** On a device the attacker fully controls, anything the device can use before the deadline can be recorded and replayed after it. That includes the key, the ECDH output and the plaintext. This holds for every system: DRM, Snapchat, Signal, all of them. So **the guarantee can only live in hardware that the attacker does not control, and that hardware must enforce time itself.**

**Rule: strict capsules are released only to devices whose hardware enforces expiry. Everything else is refused, never weakened.**

| Device | How expiry survives a hostile OS | Strict capsules |
|---|---|---|
| Android with attested verified boot (key attestation in the contact card, checked offline against a pinned root) | Rooting requires unlocking the bootloader, which **wipes the keystore**, so capsule keys die first. K_file stays inside KeyMint (AES-GCM in TEE/StrongBox, `WrappedKeyEntry`) and never enters app memory. Calendar stretch is still possible (§5b) | Allowed |
| PC with TPM 2.0 | **Corrected in v0.2.** Many PC TPMs can't decrypt data themselves (`TPM2_EncryptDecrypt` is optional), so K_file must be unsealed into host RAM, where an admin can copy it. The TPM clock also stops while the PC is off. Model A only | **Refused** (unless a TimeKey is used) |
| iPhone / Mac | The Secure Enclave offers only P-256 operations, with no clock or expiry for apps. Jailbreak detection can be bypassed and there is no offline attestation | **Refused** (unless a hardware TimeKey is used; see below) |
| Unattested Android, rooted device, emulator, VM | Not provable | **Refused** |

**Optional for any device, iPhone and PC included: a "TimeKey" hardware token** (spec: HARDWARE.md).

- A small secure element with its own battery-backed secure clock and a tamper-responsive enclosure. Power loss or tampering erases it.
- It holds K_exp and decrypts inside itself. The phone, even jailbroken, never sees the key, and after the deadline the token refuses.
- Bill of materials is roughly a secure element plus an RTC plus a coin cell.

**Remaining physics (not a system weakness):** while a capsule is legitimately open, its content can be photographed or screen-captured. Countered by the per-recipient forensic watermark (§8).

## 6. The "corrupt" step (O(1), independent of file size)

1. Delete K_exp from the vault (and the hardware key, if dedicated). Cost: under 1 ms. A 10 GB file is now permanently unreadable everywhere.
2. Shred the local capsule header: overwrite the first 4 KiB with random bytes, then rename the file to `.expired` (a tombstone). Other apps then see a corrupted file. Cost: one 4 KiB write.
3. Purge derived artifacts: thumbnails, decrypted caches, the app's temporary files.
4. Show "Expired on <date> (enforced by: Device hardware)".

The whole file is **never** rewritten. A rewrite would be slow, wear the SSD, and still be unreliable on flash (Reardon et al.).

## 7. Safety: never destroy data by accident

- **Forward clock jumps** (a wrong year, travel, a bad NTP sync) can't trigger erase on their own. They need Roughtime corroboration, or the monotonic elapsed time must agree within a tolerance. Otherwise the app waits for confirmation.
- **Grace and warnings:** notify before expiry (for example 24 h and 1 h). The owner can extend expiry only while the vault still holds K_exp, and only for capsules they created.
- **Backups:** E1/E2 keys are `ThisDeviceOnly` and excluded from cloud backups. A device restore means expired, by design. Tell the user before locking.
- **Legal hold or compliance mode** for enterprise: an expiry policy can be signed by an admin.

## 8. What cannot be stopped, and the best mitigations

| Leak path | Mitigation |
|---|---|
| A recipient copies the plaintext before expiry | Viewer-only mode: in-app rendering, no export or share. Android `FLAG_SECURE`; iOS capture detection (`UIScreen.isCaptured`) blurs content |
| A camera photographs the screen | **Forensic watermark:** invisible, unique per recipient, embedded when rendering. Leaks become traceable, so deterrence instead of false prevention |
| Rooted device dumps plaintext from memory while viewing | E2 keeps the key inside the TEE (`WrappedKeyEntry`), so only content already viewed can leak, never the key. Optional attestation check refuses rooted devices |

## 9. Performance budget (the "unnoticeable" requirement)

| Operation | When | Cost |
|---|---|---|
| Expiry check | Each open | < 1 µs |
| `tick()` with vault ratchet | Open, time-change event, one daily OS job | TEE ~10–50 ms; StrongBox up to a few hundred ms (to benchmark); TPM ~10–100 ms; WebCrypto < 1 ms |
| Roughtime proof | Opportunistic, when online, at most daily | One UDP round trip (~1 KB) plus an Ed25519 verify (~50 µs) |
| E3 open | Each open | k HTTPS calls, each ~3 scalar multiplications (< 1 ms CPU) |
| Erase | Once, at expiry | < 1 ms plus a 4 KiB write |
| Background | Always | **None.** One OS-scheduled job per day: WorkManager / BGTaskScheduler / launchd / Task Scheduler |
| Storage | Per capsule | ~200 B header block plus ~80 B vault entry |

E2 caveat: TEE decryption throughput is limited. Use the "key inside the TEE" mode for documents and images, and "unwrap per session" for large video. The product says which.

## 10. Header additions

```
expiry: {
  mode: "absolute"|"after_first_open",
  t_expire_utc_s: u64 (absolute) | duration_s: u64 (after_first_open),
  tier: "E3"|"E2"|"E1"|"E0",
  lease_days, warn: [10%, 24h, 1h], migratable: bool,
  e3?: { committee_id, period_id, k, n, c1, c2 },
  e2?: { wrapped_key_entry, attestation_required: bool },
  viewer_only: bool, watermark: bool
}
```

## 11. Perspectives checked

| Lens | Conclusion built into the design |
|---|---|
| Cryptographer | Crypto-erase one AND-factor. Classical copies make true offline expiry impossible, so state it |
| Attacker | Clock rollback, snapshot restore, archiving, frozen-offline, root: each has a counter in §5, §4 or §8, or is declared out of scope |
| OS engineer | Use the strongest primitive each platform exposes; detect its level at runtime via key attestation |
| Performance engineer | O(1) erase, no polling, ms-scale work only at events |
| UX designer | Countdown, warnings, an honest "enforced by" badge, the tombstone shown after expiry |
| Product / entrepreneur | E3 network expiry is a paid tier; viewer-only and watermarking are pro features; window capsules are unique |
| Legal | No "impossible to recover" claims (FTC v. Snapchat). Crypto-erase aligns with NIST 800-88r2. Admin-signed enterprise policies |
| Forensics | Plaintext never on disk (streamed decrypt); keys non-exportable; the vault ratchet defeats imaging |
| Reliability | Forward-jump corroboration and grace periods prevent premature data loss |
| Quantum future | The E3 ElGamal variant is open to harvest-now attacks, so offer the AES-share variant; TLH-1 lane C is already post-quantum |

## 12. Sources

- Vanish: https://vanish.cs.washington.edu/
- Defeating Vanish: https://www.ndss-symposium.org/wp-content/uploads/2017/09/wol.pdf
- Ephemerizer: https://www.filibeto.org/~aduritz/truetrue/smli_tr-2005-140.pdf
- FADE: https://www.cse.cuhk.edu.hk/~pclee/www/pubs/securecomm10.pdf
- Policy-based secure deletion: https://eprint.iacr.org/2013/152.pdf
- TEEKAP: https://www.alphaxiv.org/abs/1911.09305
- Android KeyMint tags: https://source.android.com/docs/security/features/keystore/tags
- ROLLBACK_RESISTANCE: https://android.googlesource.com/platform/hardware/interfaces/+/master/keymaster/4.0/types.hal
- KeyProtection.setKeyValidityEnd: https://developer.android.com/reference/android/security/keystore/KeyProtection.Builder
- TPM clock: https://bschaatsbergen.com/posts/tpm-clock/
- tpm2_policycountertimer: https://tpm2-tools.readthedocs.io/en/stable/man/tpm2_policycountertimer.1/
- PlayReady trusted clocks: https://learn.microsoft.com/en-us/playready/features/trusted-clocks
- Widevine L1/L3 clock: https://www.susatest.com/blog/streaming-app-drm-playback-testing
- Roughtime RFC 10049: https://www.rfc-editor.org/rfc/rfc10049.pdf
- Apple Secure Enclave: https://support.apple.com/guide/security/the-secure-enclave-sec59b0b31ff/web
- NIST SP 800-88r2: https://csrc.nist.gov/pubs/sp/800/88/r2/final
- SoK Secure Data Deletion: https://www.ieee-security.org/TC/SP2013/papers/4977a301.pdf
- Signal disappearing messages: https://support.signal.org/hc/en-us/articles/360007320771-Set-and-manage-disappearing-messages
- FTC v. Snapchat: https://search.ftc.gov/system/files/documents/cases/140508snapchatcmpt.pdf
- Puncturable encryption: https://www.alphaxiv.org/abs/2007.06353
- Unclonable encryption: https://www.alphaxiv.org/abs/2607.21551
- Galileo OSNMA: https://www.gsc-europa.eu/galileo/services/galileo-open-service-navigation-message-authentication-osnma
- OSNMA in smartphones (raw I/NAV on Android): https://www.euspa.europa.eu/sites/default/files/expo/2.4_moises_navarro-gallardo_-_airbus_-_guidelines_os_nma_implementation_in_smartphones.pdf
- Assisted NMA on Android: https://www.ion.org/publications/abstract.cfm?articleID=20753
- Roughtime as a notary: https://blog.merovius.de/posts/2018-10-10-using-roughtime-as-a-cryptographic-notary/
- Roughtime chaining: https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-ecosystem-01
- Android SystemClock: https://developer.android.com/reference/android/os/SystemClock
- iOS CLLocation timestamp follows device time: https://stackoverflow.com/questions/26542650/ios-location-services-cllocations-timestamp-issue
