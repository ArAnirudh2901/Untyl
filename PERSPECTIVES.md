# New perspectives review — v0.1 (2026-11-26)

Goal: look at the design through eyes we had not used before, find what breaks, and fix it. Earlier reviews used cryptographers, chip physicists, fault-injection labs, phone exploit writers, GNSS engineers, coding theorists and lawyers. This review adds:

- the "follow the key" protocol accountant;
- a biologist;
- a bank-vault locksmith;
- a nuclear weapons safety engineer;
- a spy;
- a perception scientist;
- an AI attacker;
- a far-future (quantum) attacker;
- an economist;
- a reliability engineer;
- an archivist;
- a formal-methods engineer;
- a software-supply-chain insider;
- a platform/government adversary;
- a trust-and-safety lead;
- and the honest, confused user.

Status: **parked by the user on 2026-11-26, to be discussed later.** The focus is on the core algorithm first. The §1 NNL flaw still blocks building HARDWARE §3. Everything here is a **proposal**. Items marked ✅ are recommended for the design; each needs the user's OK before it is merged into the other docs.

## 0. What "unbeatable" can honestly mean

Three things no system can beat, ours included:

1. **Seeing is copying.** Anything shown on a screen can be photographed.
2. **Any chip falls to enough money.** A lab with ~$200k+ can extract one chip's secrets.
3. **Offline maths measures work, not dates.** A faster computer finishes a puzzle sooner.

So "unbeatable" means:

- (a) every attack costs more than the content is worth;
- (b) a successful attack exposes as little as possible;
- (c) nothing fails silently;
- (d) the app always tells the truth about which protection a file has.

Everything below serves those four goals.

## 1. The big finding: "follow the key" (who actually runs each step)

**Flaw in our own TimeKey design (HARDWARE §3, v0.1–v0.2).** NNL subset-difference is a *symmetric* broadcast scheme. Only the party holding the tree's master labels can encrypt to "all non-revoked chips". In AACS that party was the licensing authority, never a disc player. In our product, ordinary senders create capsules, so every sender's app would need the master secret. That is exactly the "global key in software" mistake that killed AACS. Neither our earlier work nor the Gemini review caught this.

**Fix ✅: time-tree keys (forward-secure public-key wrapping).** Senders then need only public keys, and expired capsules stay dead even if a chip is later broken in a lab.

```
Each chip holds a seed tree over days (GGM tree, 2^16 leaves ≈ 179 years):
  child_0 = H(node || 0),  child_1 = H(node || 1),  leaf_e = seed for day e
  sk_e = KDF(leaf_e)  →  X25519 key pair for day e   (plus ML-KEM for coarser epochs, below)
Chip keeps only the ≤ 16 tree nodes covering [today, end]; each midnight (its own RTC)
  it replaces them so yesterday's leaf can never be re-derived.
Contact card (signed by the chip's attestation key, chained to our factory CA):
  pk_e for the next ~2 years of days (~23 KB), refreshed whenever the chip is used.
Sender:  wrap = HPKE(pk_{day(T_expire)}, K_chip)        # public operation, no secrets needed
Chip:    if day(T_expire) ≥ today: derive sk_e, unwrap; then check T_open ≤ now < T_expire by clock
```

What this gives:

| Attack | Before (NNL) | After (time-tree) |
|---|---|---|
| Sender's app is hacked | Master secret leaks: total break | Nothing to leak; senders hold public keys only |
| A chip is broken in a lab **after** a capsule expired | Expired capsules readable again | **Still dead**: that day's key no longer exists anywhere |
| A chip is broken **before** expiry | Every broadcast capsule exposed | Only capsules sent to that chip |
| Fake "chip" made in software | Possible if the card isn't checked | Refused: the card must carry the attestation chain |

- **Public capsules (anyone with a chip):**
  - Chips come in batches of ~10,000. Each batch shares one tree, generated in the factory HSM, which then ratchets and deletes old nodes.
  - The app ships the batch public keys (monthly epochs: ~0.8 MB for 100 batches × 20 years). A public capsule holds one wrap per non-revoked batch (~50 B each).
  - A broken chip exposes only *live* public capsules, until its batch is dropped from new capsules. Expired ones stay dead. Revocation is per batch, coarser than NNL; owners in a revoked batch get replacement chips.
- **Quantum-safe ✅:**
  - Wrap with X25519 (daily epochs) **and** ML-KEM-768 (monthly epochs, since its public keys are 1.2 KB each).
  - A future quantum attacker who recorded the file today still needs the ML-KEM key, which the chip deletes at month end.
  - This also applies to the phone prekeys of EXPIRY §0: add an ML-KEM layer so recorded capsules can't be revived later.
- **Stalled-clock attack:** to keep old leaves alive, an attacker must stop the chip's clock. The crystal-vs-RC watchdog erases the keys, and newer signed time evidence (§2, row 2) forces the tree forward.
- **Phase 1 check:** whether the SE050 can hold tree-derived X25519 keys, or whether derivation must live in the STM32 behind the tamper mesh.

## 2. Perspectives, the problem each one sees, and the fix

| # | Perspective | Problem it sees | Fix | Adopt? |
|---|---|---|---|---|
| 1 | **Biologist (immune diversity)** | One chip family = one weak point for the whole fleet | Two secure elements from **different vendors** in one TimeKey (e.g. NXP SE050 + Infineon OPTIGA). K = KDF(share_NXP, share_Infineon), so a lab must break both families. ~+$2 | ✅ for the Pro tier |
| 2 | **Epidemiologist (gossip)** | A phone kept away from satellites can stretch its calendar | **Time gossip**: phones near each other (Bluetooth, no internet) swap chip-signed timestamps. Every received capsule also carries its sender chip's signed creation time. Evidence only pushes time forward. Accept only chip-signed or satellite-verified times; jumps over 7 days need 2 independent chips, and trigger "lock now, wipe after grace", never an instant wipe | ✅ |
| 3 | **Bank-vault locksmith** | Someone forces you to open a vault now | **Duress PIN**: looks like a normal unlock but destroys the expiry keys at once. Time-delay is a feature here: "I can't open it before 3 Jan, even if you hurt me" (crypto inheritance) | ✅ opt-in, with a clear data-loss warning |
| 4 | **Nuclear safety engineer (two-person rule)** | High-stakes files (exams, board papers) shouldn't open for one person | **Together-lock**: needs k of n recipients' phones or chips tapped together. Shamir-split K_gate; the shares meet over NFC/Bluetooth | ✅ enterprise |
| 5 | **Spy (canary trap)** | AI can wash out invisible pixel watermarks (Zhao et al. 2023, "provably removable using generative AI") | Three layers: (a) **per-recipient wording variants** (synonyms, number formats, punctuation) chosen by a Tardos code, which survive retyping and photos; (b) a faint visible name overlay; (c) the invisible watermark | ✅ |
| 6 | **Perception scientist** | Cameras photograph screens | **Anti-camera display mode** (Kaleido, MobiCom 2015): flicker frames too fast for the eye but not for a camera, so a camera captures a scrambled frame. It is friction, not a guarantee (long exposures or matched-frame-rate cameras beat it) | Optional. Must respect photosensitivity limits |
| 7 | **AI attacker** | Future AI-assisted cryptanalysis of our new step function | Lane R stays AND-combined; public spec; a cryptanalysis prize; a ChaCha-only fallback suite ready to ship | ✅ |
| 8 | **Economist** | "Unbeatable" must be priced | The app asks "how valuable is this?" and shows the cheapest known attack per tier: phone calendar stretch $0 (Model A), lane C ASIC millions, chip lab ~$200k per chip. High value means TimeKey only | ✅ |
| 9 | **Alarm engineer (canary capsules)** | We'd never know if someone secretly got faster | Each year, publish **challenge capsules** per tier with known open dates and a prize inside (as LCS35 revealed FPGA speed). An early claim is a public alarm, and the next app update recalibrates | ✅ (legal review for prizes) |
| 10 | **Reliability engineer** | Recipient-bound capsule + lost chip = lost file | The contact card lists two chips (carry one, keep one at home); senders wrap to both. Warn if only one | ✅ |
| 11 | **Notary / legal service** | Sender can't prove the file was opened | Optional **opening receipt**: the chip signs "capsule X opened at T". The recipient can send it back offline. Useful for exams, legal notices, deliveries | ✅ opt-in |
| 12 | **Formal-methods engineer** | "Unbeatable" needs proof, not belief | Model the protocol in Tamarin/ProVerif; use verified crypto (HACL*, libcrux ML-KEM); write firmware in Rust with no heap; fuzz the parser; external audit before launch | ✅ |
| 13 | **Supply-chain insider (our own staff)** | A malicious app update could steal Model A keys before expiry | Reproducible builds; a public release transparency log; 2-of-3 signing for releases; the crypto core changes only through reviewed releases | ✅ |
| 14 | **Platform / government adversary** | An app store pulls the app, or a messenger blocks the file type | Open format and spec; PWA and sideloading; open-source solver; image and text carriers when files are blocked | ✅ |
| 15 | **Archivist (50 years)** | Chips last ~17 years; companies die | Open spec and solver, so capsules open and die as promised even if we vanish. Chip-to-chip migration of live capsules. Lane C/R math backup for long capsules. Paper QR backup | ✅ |
| 16 | **Trust and safety lead** | Self-destructing harassment erases evidence | Unsigned capsules are flagged "unknown sender". The recipient can export a signed **evidence record** (sender signature, header hash, time) without the content. Screenshots stay possible | ✅ |
| 17 | **Honest, confused user** | People misunderstand what they're promised | Two plain labels only: **"Strong: works against anyone (TimeKey)"** and **"Normal: works on honest devices"**. One sentence each on the camera limit | ✅ |
| 18 | **Emerging-market user** | Cheap phones: no GPU, no NFC | Lane R plus delegation (lock on a friend's PC). TimeKey over USB OTG. Small capsules use the image carrier | ✅ |

## 3. Considered and rejected (exotic ideas checked)

| Idea | Why rejected |
|---|---|
| Photo of the sun or night sky as a clock | Anyone can show the camera a screen. Not authenticated |
| SRAM decay timer (TARDIS, USENIX Security 2012) | Measures seconds to hours of power-off, not days |
| Chemical time–temperature indicator labels | Tamper-evident to the eye, but electronics can't read them securely |
| Dissolving ("transient") electronics | Destroys the device, not the copies of the file |
| Location lock via satellites | Galileo OSNMA authenticates the message, not the position, so replay and spoofing remain |
| Quantum unclonable files | Needs quantum networks; not realistic before the mid-2030s |
| An always-online TimeKey | Violates the offline rule |

## 4. Proposed doc changes (pending OK)

1. **HARDWARE §3:** replace NNL with time-tree keys (§1), batch trees for public capsules, a hybrid X25519 + ML-KEM wrap, a two-chip contact card, and an optional dual-vendor secure element.
2. **EXPIRY:**
   - add time gossip and capsule-carried time to the `T_floor` latch;
   - add an ML-KEM layer to prekeys;
   - add the duress PIN, opening receipts and the evidence record.
3. **ALGORITHM:** add challenge capsules, the cryptanalysis prize and the ready-to-ship fallback suite.
4. **DESIGN:**
   - canary-trap wording variants and visible overlay;
   - optional anti-camera mode;
   - two-label honesty UI;
   - value-based tier picker;
   - reproducible builds and the release log;
   - archival guarantees.
