//! Capsules: lock (sender), parse + validate, solve lane C and lane R (receiver), open.
//!
//! Layout: "TLH2" || u32 BE header length || canonical CBOR header || commit (32 B) || chunks.
//! Chunks use XChaCha20-Poly1305 in a STREAM construction. Every chunk but the last holds exactly
//! `chunk` plaintext bytes, and the last is flagged in its associated data, so truncation,
//! extension and reordering all fail. The payload length is implied by the file size, so files
//! of any size stream in one pass with constant memory.
//!
//! Keys:
//!   K_C    = HKDF(end_P)                     K_R = HKDF(y)
//!   K_time = HKDF(K_C || K_R, salt = H(header))
//!   K_file = HKDF(K_time || Argon2id(NFC(password))?, salt = H(header))
//!   commit = HKDF(K_file, "commit")          (key commitment: one capsule, one key)
use crate::bign::{check_modulus, check_x, from_be, from_limbs, gen_prime, to_be, to_limbs};
use crate::header::*;
use crate::mont::Mont;
use crate::mxr::{self, State};
use crate::util::*;
use num_bigint::BigUint;
use num_traits::{One, Zero};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::io::{self, Read, Write};
use unicode_normalization::UnicodeNormalization;

const MAGIC: &[u8; 4] = b"TLH2";
const ZN: [u8; 24] = [0u8; 24];

/// Lock parameters (normally produced by `calib::plan`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Plan {
    pub p: u32,
    pub k: u64,
    #[serde(default)]
    pub win: bool,
    #[serde(default)]
    pub l: Vec<u64>,
    #[serde(default)]
    pub lmin: u64,
    #[serde(default)]
    pub lmax: u64,
    #[serde(default = "tb_default")]
    pub tb: u32,
    pub t: u64,
    pub m: u32,
    #[serde(default = "bits_default")]
    pub bits: u32,
    #[serde(default)]
    pub cal: Option<Cal>,
}
fn tb_default() -> u32 {
    64
}
fn bits_default() -> u32 {
    2048
}

#[derive(Clone, Debug)]
pub struct LockOpts {
    pub chunk: u32,
    pub gate: Gate,
    /// Allow test-only relaxations (small k, cheap password hashing, short tags).
    pub test: bool,
}
impl Default for LockOpts {
    fn default() -> Self {
        LockOpts { chunk: 1 << 20, gate: Gate { kind: GATE_KIND.into(), m_kib: 65536, t: 3, p: 1 }, test: false }
    }
}

pub struct Locked {
    pub capsule: Vec<u8>,
    pub k_time: [u8; 32],
}

fn start_state(seed: &[u8], salt: &[u8], i: u32) -> State {
    let mut b = [0u8; 64];
    hkdf_into(seed, salt, &[b"TLH2 start", &i.to_le_bytes()], &mut b);
    mxr::from_bytes(&b)
}
fn seg_key(end: &State, salt: &[u8], i: u32) -> [u8; 32] {
    hkdf32(&mxr::to_bytes(end), salt, &[b"TLH2 seg", &i.to_le_bytes()])
}
fn seg_aad(i: u32) -> Vec<u8> {
    [b"TLH2c".as_slice(), &i.to_le_bytes()].concat()
}
fn derive_x(sr: &[u8], salt: &[u8], n: &BigUint, bits: u32) -> BigUint {
    let mut b = vec![0u8; bits as usize / 8 + 16];
    hkdf_into(sr, salt, &[b"TLH2 x"], &mut b);
    from_be(&b) % n
}
pub(crate) fn ms_pos(t: u64, m: u32, j: u32) -> u64 {
    ((j as u128 * t as u128) / m as u128) as u64
}
fn ms_hash(j: u32, y: &BigUint, bytes: usize) -> [u8; 16] {
    let h = sha256(&[b"TLH2ms", &j.to_le_bytes(), &to_be(y, bytes)]);
    h[..16].try_into().unwrap()
}
fn kc_of(end: &State, salt: &[u8]) -> ([u8; 32], [u8; 16]) {
    let k = hkdf32(&mxr::to_bytes(end), salt, &[b"TLH2 K_C"]);
    (k, kcv_of(&k, salt))
}
fn kcv_of(kc: &[u8], salt: &[u8]) -> [u8; 16] {
    let mut v = [0u8; 16];
    hkdf_into(kc, salt, &[b"TLH2 kcvC"], &mut v);
    v
}
pub fn derive_time(kc: &[u8; 32], kr: &[u8; 32], hh: &[u8; 32]) -> [u8; 32] {
    hkdf32(&[kc.as_slice(), kr].concat(), hh, &[b"TLH2 time"])
}
/// Passwords are compared after Unicode NFC normalization, so "café" typed on any device works.
pub fn normalize_password(pw: &str) -> String {
    pw.nfc().collect()
}
fn file_key(kt: &[u8; 32], h: &Header, hh: &[u8; 32], password: Option<&str>) -> Result<[u8; 32]> {
    let mut ikm = kt.to_vec();
    if let Some(g) = &h.gate {
        let pw = normalize_password(password.ok_or_else(|| error(Code::Gate, "this capsule needs a password"))?);
        let params = argon2::Params::new(g.m_kib, g.t, g.p, Some(32)).map_err(|_| error(Code::Param, "bad password-hash parameters"))?;
        let mut o = [0u8; 32];
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into(pw.as_bytes(), &h.salt, &mut o)
            .map_err(|_| error(Code::Param, "password hashing failed"))?;
        ikm.extend_from_slice(&o);
    }
    Ok(hkdf32(&ikm, hh, &[b"TLH2 file"]))
}
fn commit_of(kf: &[u8; 32], hh: &[u8; 32]) -> [u8; 32] {
    hkdf32(kf, hh, &[b"TLH2 commit"])
}
fn chunk_nonce(i: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[16..].copy_from_slice(&i.to_be_bytes());
    n
}
fn chunk_aad(hh: &[u8; 32], i: u64, last: bool) -> Vec<u8> {
    [hh.as_slice(), &i.to_be_bytes(), &[last as u8]].concat()
}

/// For a chunk region of `body` bytes: (number of chunks, ciphertext length of the last chunk).
pub fn layout(body: u64, chunk: u32) -> Result<(u64, usize)> {
    let full = chunk as u64 + 16;
    if body < 16 {
        return fail(Code::Format, "capsule is truncated");
    }
    let n = body.div_ceil(full);
    let last = body - (n - 1) * full;
    if last < 16 {
        return fail(Code::Format, "payload ends inside a chunk tag (truncated or extended)");
    }
    Ok((n, last as usize))
}

/// Builds a capsule from a header and the bytes that follow it (commit + chunks). For tests.
pub fn assemble(h: &Header, tail: &[u8]) -> Vec<u8> {
    let hb = encode(h);
    [MAGIC.as_slice(), &(hb.len() as u32).to_be_bytes(), &hb, tail].concat()
}

/// Everything needed to write the payload of a capsule.
pub struct Sealed {
    /// "TLH2" || header length || header.
    pub prefix: Vec<u8>,
    pub hh: [u8; 32],
    pub k_time: [u8; 32],
    k_file: [u8; 32],
    pub chunk: u32,
}

/// Two-phase lock so the lane C chains can run anywhere (CPU threads, WebGPU).
pub struct LockJob {
    plan: Plan,
    opts: LockOpts,
    salt: [u8; 32],
    seeds: Vec<[u8; 32]>,
    pub lengths: Vec<u64>,
    pub starts: Vec<State>,
}

impl LockJob {
    /// Rejects up front every plan a receiver would reject, before any expensive work.
    pub fn new(plan: Plan, opts: LockOpts) -> Result<LockJob> {
        let bad = |m: &str| fail(Code::Param, m.to_string());
        let kmin = if opts.test { 2 } else { 1024 };
        if plan.p == 0 || plan.p > CAP_P {
            return bad("number of segments out of range");
        }
        if !plan.k.is_power_of_two() || plan.k < kmin || plan.k > 1 << 30 {
            return bad("k must be a power of two between 1024 and 2^30");
        }
        if ![2048, 3072, 4096].contains(&plan.bits) {
            return bad("N must be 2048, 3072 or 4096 bits");
        }
        if plan.t == 0 || plan.t > CAP_T || plan.m == 0 || plan.m > CAP_M || plan.m as u64 > plan.t {
            return bad("t or milestone count out of range");
        }
        if opts.chunk < CHUNK_MIN || opts.chunk > CHUNK_MAX {
            return bad("chunk size out of range");
        }
        if !opts.test && (opts.gate.m_kib < 19456 || plan.tb != 64) {
            return bad("test-only options in a real capsule");
        }
        let salt = rand32();
        let seeds: Vec<[u8; 32]> = (0..plan.p).map(|_| rand32()).collect();
        let lengths: Vec<u64> = if plan.win {
            let lo = plan.lmin.div_ceil(plan.k);
            let hi = plan.lmax / plan.k;
            if lo == 0 || hi < lo || plan.lmax > CAP_LSEG || plan.tb == 0 || plan.tb > 64 {
                return bad("bad window");
            }
            (0..plan.p).map(|_| plan.k * (lo + rand_below(hi - lo + 1))).collect()
        } else {
            if plan.l.len() != plan.p as usize || plan.l.iter().any(|&v| v == 0 || v > CAP_LSEG) {
                return bad("need one valid length per segment");
            }
            plan.l.clone()
        };
        let starts = seeds.iter().enumerate().map(|(i, s)| start_state(s, &salt, i as u32 + 1)).collect();
        Ok(LockJob { plan, opts, salt, seeds, lengths, starts })
    }

    /// Computes every chain on the CPU (all cores natively; one thread in WebAssembly).
    pub fn ends_cpu(&self) -> Vec<State> {
        let one = |(s, &l): (&State, &u64)| {
            let mut x = *s;
            mxr::run(&mut x, 0, l);
            x
        };
        #[cfg(not(target_arch = "wasm32"))]
        {
            use rayon::prelude::*;
            self.starts.par_iter().zip(self.lengths.par_iter()).map(one).collect()
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.starts.iter().zip(self.lengths.iter()).map(one).collect()
        }
    }

    /// Builds the header and keys from the chain ends.
    pub fn seal(&self, ends: &[State], password: Option<&str>) -> Result<Sealed> {
        let (plan, salt) = (&self.plan, &self.salt);
        let p = plan.p as usize;
        if ends.len() != p {
            return fail(Code::Param, "wrong number of chain ends");
        }
        if matches!(password, Some(pw) if pw.is_empty()) {
            return fail(Code::Param, "empty password");
        }
        // lane C
        let cs = (2..=p)
            .map(|i| ByteBuf::from(aead_seal(&seg_key(&ends[i - 2], salt, i as u32), &ZN, &seg_aad(i as u32), &self.seeds[i - 1])))
            .collect();
        let (kc, kcv) = kc_of(&ends[p - 1], salt);
        let mut c = LaneC {
            p: plan.p,
            k: plan.k,
            win: plan.win,
            s1: ByteBuf::from(self.seeds[0].to_vec()),
            cs,
            kcv: ByteBuf::from(kcv.to_vec()),
            l: None,
            lmin: None,
            lmax: None,
            tags: None,
            tb: None,
        };
        if plan.win {
            let mask = if plan.tb >= 64 { u64::MAX } else { (1u64 << plan.tb) - 1 };
            c.lmin = Some(plan.lmin.div_ceil(plan.k) * plan.k);
            c.lmax = Some(plan.lmax / plan.k * plan.k);
            c.tags = Some(
                ends.iter()
                    .enumerate()
                    .map(|(i, e)| ByteBuf::from((mxr::tag(i as u32 + 1, self.lengths[i], e) & mask).to_le_bytes().to_vec()))
                    .collect(),
            );
            if plan.tb < 64 {
                c.tb = Some(plan.tb);
            }
        } else {
            c.l = Some(self.lengths.clone());
        }
        // lane R: fresh modulus; the trapdoor phi(N) computes the result instantly (via CRT)
        let (bits, t, m) = (plan.bits, plan.t, plan.m);
        let bytes = bits as usize / 8;
        let (n, pp, qq) = loop {
            let pp = gen_prime(bits as u64 / 2);
            let qq = gen_prime(bits as u64 / 2);
            if pp == qq {
                continue;
            }
            let n = &pp * &qq;
            if check_modulus(&n, bits as u64).is_ok() {
                break (n, pp, qq);
            }
        };
        let (sr, x) = loop {
            let sr = rand32();
            let x = derive_x(&sr, salt, &n, bits);
            if check_x(&x, &n).is_ok() {
                break (sr, x);
            }
        };
        let one = BigUint::one();
        let (p1, q1) = (&pp - &one, &qq - &one);
        let qinv = qq.modinv(&pp).ok_or_else(|| error(Code::Param, "internal: q not invertible"))?;
        let (xp, xq, two) = (&x % &pp, &x % &qq, BigUint::from(2u32));
        let pow2 = |e: u64| -> BigUint {
            let e = BigUint::from(e);
            let yp = xp.modpow(&two.modpow(&e, &p1), &pp);
            let yq = xq.modpow(&two.modpow(&e, &q1), &qq);
            let d = (&yp + &pp - (&yq % &pp)) % &pp;
            &yq + &qq * ((d * &qinv) % &pp)
        };
        let mut hs = Vec::with_capacity(m as usize);
        let mut y = BigUint::zero();
        for j in 1..=m {
            let yj = pow2(ms_pos(t, m, j));
            hs.push(ByteBuf::from(ms_hash(j, &yj, bytes).to_vec()));
            if j == m {
                y = yj;
            }
        }
        let kr = hkdf32(&to_be(&y, bytes), salt, &[b"TLH2 K_R"]);
        let r = LaneR { bits, n: ByteBuf::from(to_be(&n, bytes)), sr: ByteBuf::from(sr.to_vec()), t, m, hs };
        let h = Header {
            fmt: FMT.into(),
            ver: VER,
            suite: SUITE,
            salt: ByteBuf::from(salt.to_vec()),
            c,
            r,
            gate: password.map(|_| self.opts.gate.clone()),
            pay: Pay { alg: PAY_ALG.into(), chunk: self.opts.chunk },
            cal: plan.cal.clone(),
        };
        let hb = encode(&h);
        if hb.len() > CAP_HEADER {
            return fail(Code::Param, "header too large: use fewer segments");
        }
        let hh = sha256(&[&hb]);
        let kt = derive_time(&kc, &kr, &hh);
        let kf = file_key(&kt, &h, &hh, password)?;
        let prefix = [MAGIC.as_slice(), &(hb.len() as u32).to_be_bytes(), &hb].concat();
        Ok(Sealed { prefix, hh, k_time: kt, k_file: kf, chunk: self.opts.chunk })
    }

    /// In-memory lock with chain ends computed elsewhere.
    pub fn finish(self, ends: &[State], payload: &[u8], password: Option<&str>) -> Result<Locked> {
        let s = self.seal(ends, password)?;
        let mut e = Encryptor::new(&s, Vec::with_capacity(s.prefix.len() + payload.len() + payload.len() / 64 + 64)).map_err(io_err)?;
        e.write_all(payload).map_err(io_err)?;
        let out = e.finish().map_err(io_err)?;
        parse(&out, self.opts.test)?; // a receiver must accept what we produce
        Ok(Locked { capsule: out, k_time: s.k_time })
    }
}

pub fn lock(plan: Plan, payload: &[u8], password: Option<&str>, opts: LockOpts) -> Result<Locked> {
    let job = LockJob::new(plan, opts)?;
    let ends = job.ends_cpu();
    job.finish(&ends, payload, password)
}

/// Chunks sealed or opened together (in parallel natively).
const BATCH: usize = if cfg!(target_arch = "wasm32") { 1 } else { 16 };

/// Seals chunks idx0, idx0+1, ... (the last one flagged if `last`), in parallel natively.
fn seal_batch(kf: &[u8; 32], hh: &[u8; 32], idx0: u64, chunks: &[Vec<u8>], last: bool) -> Vec<Vec<u8>> {
    let n = chunks.len();
    let one = |(i, c): (usize, &Vec<u8>)| {
        let idx = idx0 + i as u64;
        aead_seal(kf, &chunk_nonce(idx), &chunk_aad(hh, idx, last && i + 1 == n), c)
    };
    #[cfg(not(target_arch = "wasm32"))]
    {
        use rayon::prelude::*;
        chunks.par_iter().enumerate().map(one).collect()
    }
    #[cfg(target_arch = "wasm32")]
    {
        chunks.iter().enumerate().map(one).collect()
    }
}

/// Streaming payload writer: writes the prefix and commit, then seals `chunk`-byte chunks.
/// A full chunk is sealed only when more data arrives, so `finish` can flag the last one.
pub struct Encryptor<W: Write> {
    w: W,
    kf: [u8; 32],
    hh: [u8; 32],
    chunk: usize,
    buf: Vec<u8>,
    pending: Vec<Vec<u8>>,
    idx: u64,
}
impl<W: Write> Encryptor<W> {
    pub fn new(s: &Sealed, mut w: W) -> io::Result<Self> {
        w.write_all(&s.prefix)?;
        w.write_all(&commit_of(&s.k_file, &s.hh))?;
        Ok(Encryptor { w, kf: s.k_file, hh: s.hh, chunk: s.chunk as usize, buf: Vec::with_capacity(s.chunk as usize), pending: vec![], idx: 0 })
    }
    /// Seals the pending full chunks (none of them can be the last: more data followed).
    fn flush_pending(&mut self) -> io::Result<()> {
        for ct in seal_batch(&self.kf, &self.hh, self.idx, &self.pending, false) {
            self.w.write_all(&ct)?;
        }
        self.idx += self.pending.len() as u64;
        self.pending.clear();
        Ok(())
    }
    pub fn finish(mut self) -> io::Result<W> {
        self.flush_pending()?;
        let last = std::mem::take(&mut self.buf);
        for ct in seal_batch(&self.kf, &self.hh, self.idx, &[last], true) {
            self.w.write_all(&ct)?;
        }
        self.w.flush()?;
        Ok(self.w)
    }
}
impl<W: Write> Write for Encryptor<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut d = data;
        while !d.is_empty() {
            if self.buf.len() == self.chunk {
                let full = std::mem::replace(&mut self.buf, Vec::with_capacity(self.chunk));
                self.pending.push(full);
                if self.pending.len() >= BATCH {
                    self.flush_pending()?;
                }
            }
            let take = (self.chunk - self.buf.len()).min(d.len());
            self.buf.extend_from_slice(&d[..take]);
            d = &d[take..];
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(()) // a partial chunk cannot be sealed until we know whether it is the last
    }
}

/// Streaming payload reader. Verifies the key commitment first, then each chunk.
pub struct Decryptor<R: Read> {
    r: R,
    kf: [u8; 32],
    hh: [u8; 32],
    chunk: usize,
    n: u64,
    last_len: usize,
    idx: u64,
    buf: Vec<u8>,
    pos: usize,
    ready: std::collections::VecDeque<Vec<u8>>,
    /// Set when a chunk failed authentication.
    pub failed: bool,
}
impl<R: Read> Decryptor<R> {
    /// `r` must be positioned at the commit (capsule offset `cap.off`).
    pub fn new(cap: &Capsule, kt: &[u8; 32], password: Option<&str>, mut r: R) -> Result<Self> {
        let kf = file_key(kt, &cap.h, &cap.hh, password)?;
        let mut c = [0u8; 32];
        r.read_exact(&mut c).map_err(|_| error(Code::Format, "capsule is truncated"))?;
        if !ct_eq(&c, &commit_of(&kf, &cap.hh)) {
            return fail(Code::Auth, "wrong key or password (or the capsule was altered)");
        }
        let (n, last_len) = layout(cap.total - cap.off as u64 - 32, cap.h.pay.chunk)?;
        Ok(Decryptor { r, kf, hh: cap.hh, chunk: cap.h.pay.chunk as usize, n, last_len, idx: 0, buf: vec![], pos: 0, ready: Default::default(), failed: false })
    }
    /// Reads and opens up to BATCH chunks ahead (in parallel natively).
    fn next_chunk(&mut self) -> io::Result<bool> {
        if let Some(pt) = self.ready.pop_front() {
            self.buf = pt;
            self.pos = 0;
            return Ok(true);
        }
        if self.idx == self.n {
            return Ok(false);
        }
        let take = BATCH.min((self.n - self.idx) as usize);
        let mut cts = Vec::with_capacity(take);
        for i in 0..take {
            let last = self.idx + i as u64 + 1 == self.n;
            let mut ct = vec![0u8; if last { self.last_len } else { self.chunk + 16 }];
            self.r.read_exact(&mut ct)?;
            cts.push(ct);
        }
        let (kf, hh, idx0, n) = (self.kf, self.hh, self.idx, self.n);
        let one = |(i, ct): (usize, &Vec<u8>)| {
            let idx = idx0 + i as u64;
            aead_open(&kf, &chunk_nonce(idx), &chunk_aad(&hh, idx, idx + 1 == n), ct)
        };
        #[cfg(not(target_arch = "wasm32"))]
        let pts: Vec<Option<Vec<u8>>> = {
            use rayon::prelude::*;
            cts.par_iter().enumerate().map(one).collect()
        };
        #[cfg(target_arch = "wasm32")]
        let pts: Vec<Option<Vec<u8>>> = cts.iter().enumerate().map(one).collect();
        for pt in pts {
            match pt {
                Some(p) => self.ready.push_back(p),
                None => {
                    self.failed = true;
                    self.ready.clear();
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "a payload chunk failed authentication"));
                }
            }
        }
        self.idx += take as u64;
        self.next_chunk()
    }
}
impl<R: Read> Read for Decryptor<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.buf.len() {
            if !self.next_chunk()? {
                return Ok(0);
            }
        }
        let n = (self.buf.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn io_err(e: io::Error) -> Error {
    if e.kind() == io::ErrorKind::InvalidData {
        error(Code::Auth, "wrong key or password, or the payload is corrupted")
    } else {
        error(Code::Io, e.to_string())
    }
}

/// A parsed, fully validated capsule. `bytes` holds the whole capsule for in-memory use and is
/// empty when the capsule is read from disk as a stream.
#[derive(Clone, Debug)]
pub struct Capsule {
    pub h: Header,
    pub hh: [u8; 32],
    pub n: BigUint,
    pub x: BigUint,
    pub off: usize,
    pub total: u64,
    pub bytes: Vec<u8>,
}

/// Parses and validates from the first bytes of a capsule (at least prefix + header) and its size.
pub fn parse_header(b: &[u8], total: u64, test: bool) -> Result<Capsule> {
    if b.len() < 8 || &b[..4] != MAGIC {
        return fail(Code::Format, "not a TLH-2 capsule");
    }
    let hl = u32::from_be_bytes(b[4..8].try_into().unwrap()) as usize;
    if hl > CAP_HEADER || 8 + hl > b.len() || (8 + hl) as u64 > total {
        return fail(Code::Format, "bad header length");
    }
    let hb = &b[8..8 + hl];
    let h = decode(hb)?;
    validate(&h, test)?;
    let n = from_be(&h.r.n);
    check_modulus(&n, h.r.bits as u64)?;
    let x = derive_x(&h.r.sr, &h.salt, &n, h.r.bits);
    check_x(&x, &n)?;
    let off = 8 + hl;
    if total < off as u64 + 32 {
        return fail(Code::Format, "capsule is truncated");
    }
    layout(total - off as u64 - 32, h.pay.chunk)?;
    Ok(Capsule { hh: sha256(&[hb]), h, n, x, off, total, bytes: vec![] })
}

pub fn parse(b: &[u8], test: bool) -> Result<Capsule> {
    let mut c = parse_header(b, b.len() as u64, test)?;
    c.bytes = b.to_vec();
    Ok(c)
}

#[derive(Default, Clone, Debug, Serialize)]
pub struct Stats {
    pub steps_c: u64,
    pub squarings_r: u64,
    pub false_matches: u64,
    pub retries_c: u32,
    pub restarts_c: u32,
    pub faults_r: u32,
    pub restarts_r: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ckpt {
    pub hh: ByteBuf,
    pub seg: u32,
    pub pos: u64,
    pub st: ByteBuf,
    pub kc: Option<ByteBuf>,
    pub j: u32,
    pub rpos: u64,
    pub xm: ByteBuf,
    /// Lane R progress past the last verified milestone (checked at the next milestone).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rcur: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xcur: Option<ByteBuf>,
}

/// Incremental receiver. Run `work_c` and `work_r` (in parallel threads or workers if possible)
/// until both return true, then `k_time()`. Every result is self-checked: AEAD at each lane C
/// segment end, milestone hashes in lane R. Faults are retried, a bad checkpoint falls back to a
/// clean restart, and the solver never returns a wrong key silently.
pub struct Solver {
    pub cap: Capsule,
    pub stats: Stats,
    seg: u32,
    pos: u64,
    st: State,
    seg_start: Option<State>,
    tries: u32,
    resumed_c: bool,
    kc: Option<[u8; 32]>,
    want: u64,
    mask: u64,
    mont: Mont,
    j: u32,
    rpos: u64,
    good: (u32, u64, Vec<u32>),
    good_from_ckpt: bool,
    mid_from_ckpt: bool,
    faults_here: u32,
    kr: Option<[u8; 32]>,
    rr: BigUint,
    rinv: BigUint,
}

impl Solver {
    pub fn new(cap: Capsule) -> Result<Solver> {
        let st = start_state(&cap.h.c.s1, &cap.h.salt, 1);
        let limbs = cap.h.r.bits as usize / 32;
        let rr = (BigUint::one() << cap.h.r.bits) % &cap.n;
        let rinv = rr.modinv(&cap.n).ok_or_else(|| error(Code::Param, "N is not usable"))?;
        let mut mont = Mont::new(to_limbs(&cap.n, limbs)).ok_or_else(|| error(Code::Param, "N is even"))?;
        mont.set_x(&to_limbs(&(&cap.x * &rr % &cap.n), limbs));
        let good = (0, 0, mont.get_x());
        let mut s = Solver {
            cap,
            stats: Stats::default(),
            seg: 1,
            pos: 0,
            st,
            seg_start: Some(st),
            tries: 0,
            resumed_c: false,
            kc: None,
            want: 0,
            mask: 0,
            mont,
            j: 0,
            rpos: 0,
            good,
            good_from_ckpt: false,
            mid_from_ckpt: false,
            faults_here: 0,
            kr: None,
            rr,
            rinv,
        };
        s.load_tag();
        Ok(s)
    }

    fn load_tag(&mut self) {
        let c = &self.cap.h.c;
        if let (true, Some(tags)) = (c.win, c.tags.as_ref()) {
            self.want = u64::from_le_bytes(tags[self.seg as usize - 1][..8].try_into().unwrap());
            self.mask = match c.tb {
                Some(tb) if tb < 64 => (1u64 << tb) - 1,
                _ => u64::MAX,
            };
        }
    }

    pub fn lane_c_done(&self) -> bool {
        self.kc.is_some()
    }
    pub fn lane_r_done(&self) -> bool {
        self.kr.is_some()
    }
    pub fn kc(&self) -> Option<[u8; 32]> {
        self.kc
    }
    pub fn kr(&self) -> Option<[u8; 32]> {
        self.kr
    }
    pub fn k_time(&self) -> Option<[u8; 32]> {
        Some(derive_time(self.kc.as_ref()?, self.kr.as_ref()?, &self.cap.hh))
    }

    /// Progress of each lane in [0, 1] (lane C counts segments in window mode).
    pub fn progress(&self) -> (f64, f64) {
        let c = &self.cap.h.c;
        let pc = if self.kc.is_some() {
            1.0
        } else if let Some(l) = &c.l {
            let total: u64 = l.iter().sum();
            let done: u64 = l[..self.seg as usize - 1].iter().sum::<u64>() + self.pos;
            done as f64 / total as f64
        } else {
            (self.seg - 1) as f64 / c.p as f64
        };
        let pr = if self.kr.is_some() { 1.0 } else { self.rpos as f64 / self.cap.h.r.t as f64 };
        (pc, pr)
    }

    /// Advances lane C by at most `budget` steps. Returns true when lane C is finished.
    pub fn work_c(&mut self, budget: u64) -> Result<bool> {
        let mut left = budget;
        while self.kc.is_none() && left > 0 {
            if !self.cap.h.c.win {
                let l = self.cap.h.c.l.as_ref().unwrap()[self.seg as usize - 1];
                let n = left.min(l - self.pos);
                mxr::run(&mut self.st, self.pos, n);
                self.pos += n;
                left -= n;
                self.stats.steps_c += n;
                if self.pos == l && !self.end_segment() {
                    self.segment_failed()?;
                }
            } else {
                let (k, lmax) = (self.cap.h.c.k, self.cap.h.c.lmax.unwrap());
                if self.pos >= lmax {
                    self.segment_failed()?;
                    continue;
                }
                let n = left.min(lmax - self.pos);
                match mxr::find(&mut self.st, self.pos, n, k, self.seg, self.want, self.mask) {
                    Some(r) => {
                        self.pos += r;
                        left -= r;
                        self.stats.steps_c += r;
                        if !self.end_segment() {
                            self.stats.false_matches += 1;
                        }
                    }
                    None => {
                        self.pos += n;
                        left -= n;
                        self.stats.steps_c += n;
                    }
                }
            }
        }
        Ok(self.kc.is_some())
    }

    /// Checks the current state as the end of the current segment; advances if right.
    fn end_segment(&mut self) -> bool {
        let salt = self.cap.h.salt.to_vec();
        let (seg, p) = (self.seg, self.cap.h.c.p);
        if seg < p {
            let ct = &self.cap.h.c.cs[seg as usize - 1];
            match aead_open(&seg_key(&self.st, &salt, seg + 1), &ZN, &seg_aad(seg + 1), ct) {
                Some(seed) => {
                    self.seg += 1;
                    self.pos = 0;
                    self.st = start_state(&seed, &salt, self.seg);
                    self.seg_start = Some(self.st);
                    self.tries = 0;
                    self.resumed_c = false;
                    self.load_tag();
                    true
                }
                None => false,
            }
        } else {
            let (kc, kcv) = kc_of(&self.st, &salt);
            if ct_eq(&kcv, &self.cap.h.c.kcv) {
                self.kc = Some(kc);
                true
            } else {
                false
            }
        }
    }

    /// A segment check failed: re-run it (twice at most), or restart if we came from a checkpoint.
    fn segment_failed(&mut self) -> Result<()> {
        if let (Some(s0), true) = (self.seg_start, self.tries < 2) {
            self.tries += 1;
            self.stats.retries_c += 1;
            self.st = s0;
            self.pos = 0;
            return Ok(());
        }
        if self.resumed_c && self.stats.restarts_c == 0 {
            self.stats.restarts_c += 1;
            self.seg = 1;
            self.pos = 0;
            self.st = start_state(&self.cap.h.c.s1, &self.cap.h.salt, 1);
            self.seg_start = Some(self.st);
            self.tries = 0;
            self.resumed_c = false;
            self.load_tag();
            return Ok(());
        }
        fail(Code::Corrupt, format!("lane C segment {} failed its check: the capsule is corrupted or was tampered with", self.seg))
    }

    fn y_now(&self) -> BigUint {
        from_limbs(&self.mont.get_x()) * &self.rinv % &self.cap.n
    }

    fn restart_r(&mut self) {
        let limbs = self.cap.h.r.bits as usize / 32;
        self.j = 0;
        self.rpos = 0;
        self.mont.set_x(&to_limbs(&(&self.cap.x * &self.rr % &self.cap.n), limbs));
        self.good = (0, 0, self.mont.get_x());
        self.good_from_ckpt = false;
        self.faults_here = 0;
    }

    /// Advances lane R by at most `budget` squarings. Returns true when lane R is finished.
    pub fn work_r(&mut self, budget: u64) -> Result<bool> {
        let (t, m, bytes) = (self.cap.h.r.t, self.cap.h.r.m, self.cap.h.r.bits as usize / 8);
        let mut left = budget;
        while self.kr.is_none() && left > 0 {
            let target = ms_pos(t, m, self.j + 1);
            let n = left.min(target - self.rpos);
            self.mont.sqr(n);
            self.rpos += n;
            left -= n;
            self.stats.squarings_r += n;
            if self.rpos < target {
                break;
            }
            let y = self.y_now();
            if ct_eq(&ms_hash(self.j + 1, &y, bytes), &self.cap.h.r.hs[self.j as usize]) {
                self.j += 1;
                self.good = (self.j, self.rpos, self.mont.get_x());
                self.good_from_ckpt = false;
                self.mid_from_ckpt = false;
                self.faults_here = 0;
                if self.j == m {
                    self.kr = Some(hkdf32(&to_be(&y, bytes), &self.cap.h.salt, &[b"TLH2 K_R"]));
                }
            } else {
                self.stats.faults_r += 1;
                if self.mid_from_ckpt {
                    // unverified progress from a checkpoint was wrong: fall back to its milestone
                    self.mid_from_ckpt = false;
                    self.j = self.good.0;
                    self.rpos = self.good.1;
                    self.mont.set_x(&self.good.2.clone());
                } else if self.good_from_ckpt {
                    self.stats.restarts_r += 1;
                    self.restart_r();
                } else if self.faults_here < 2 {
                    self.faults_here += 1;
                    self.j = self.good.0;
                    self.rpos = self.good.1;
                    self.mont.set_x(&self.good.2.clone());
                } else {
                    return fail(Code::Fault, "lane R keeps failing its milestone check: this device may be unreliable, or the capsule is corrupted");
                }
            }
        }
        Ok(self.kr.is_some())
    }

    /// Serialized progress. Lane R is saved at its last verified milestone.
    pub fn checkpoint(&self) -> Vec<u8> {
        let bytes = self.cap.h.r.bits as usize / 8;
        let c = Ckpt {
            hh: ByteBuf::from(self.cap.hh.to_vec()),
            seg: self.seg,
            pos: self.pos,
            st: ByteBuf::from(mxr::to_bytes(&self.st).to_vec()),
            kc: self.kc.map(|k| ByteBuf::from(k.to_vec())),
            j: self.good.0,
            rpos: self.good.1,
            xm: ByteBuf::from(to_be(&from_limbs(&self.good.2), bytes)),
            rcur: (self.kr.is_none() && self.rpos > self.good.1).then_some(self.rpos),
            xcur: (self.kr.is_none() && self.rpos > self.good.1).then(|| ByteBuf::from(to_be(&from_limbs(&self.mont.get_x()), bytes))),
        };
        let mut v = vec![];
        ciborium::into_writer(&c, &mut v).expect("CBOR encode");
        v
    }

    pub fn resume(&mut self, b: &[u8]) -> Result<()> {
        let bad = |m: &str| error(Code::Ckpt, m);
        let c: Ckpt = ciborium::from_reader(b).map_err(|_| bad("unreadable checkpoint"))?;
        if c.hh.as_slice() != self.cap.hh {
            return Err(bad("this checkpoint belongs to another capsule"));
        }
        let (lc, lr) = (self.cap.h.c.clone(), self.cap.h.r.clone());
        let bytes = lr.bits as usize / 8;
        if c.seg == 0 || c.seg > lc.p || c.st.len() != 64 || c.j > lr.m || c.xm.len() != bytes || c.rpos != ms_pos(lr.t, lr.m, c.j) {
            return Err(bad("checkpoint fields out of range"));
        }
        let seg_len = if lc.win { lc.lmax.unwrap() } else { lc.l.as_ref().unwrap()[c.seg as usize - 1] };
        if c.pos > seg_len {
            return Err(bad("checkpoint position out of range"));
        }
        let xm = from_be(&c.xm);
        if xm >= self.cap.n {
            return Err(bad("checkpoint value out of range"));
        }
        match &c.kc {
            Some(kc) => {
                if kc.len() != 32 || !ct_eq(&kcv_of(kc, &self.cap.h.salt), &lc.kcv) {
                    return Err(bad("checkpoint lane C key is wrong"));
                }
                self.kc = Some(<[u8; 32]>::try_from(&kc[..]).unwrap());
            }
            None => {
                self.kc = None;
                self.seg = c.seg;
                self.pos = c.pos;
                self.st = mxr::from_bytes(&c.st);
                self.seg_start = None;
                self.tries = 0;
                self.resumed_c = true;
                self.load_tag();
            }
        }
        self.j = c.j;
        self.rpos = c.rpos;
        self.mont.set_x(&to_limbs(&xm, bytes / 4));
        self.good = (c.j, c.rpos, self.mont.get_x());
        self.good_from_ckpt = true;
        self.mid_from_ckpt = false;
        self.faults_here = 0;
        self.kr = None;
        if let (Some(rc), Some(xc)) = (c.rcur, c.xcur.as_ref()) {
            let xc = from_be(xc);
            if c.j < lr.m && rc > c.rpos && rc < ms_pos(lr.t, lr.m, c.j + 1) && xc < self.cap.n {
                self.rpos = rc;
                self.mont.set_x(&to_limbs(&xc, bytes / 4));
                self.mid_from_ckpt = true;
            }
        }
        if c.j == lr.m {
            let y = self.y_now();
            if ct_eq(&ms_hash(c.j, &y, bytes), &lr.hs[c.j as usize - 1]) {
                self.kr = Some(hkdf32(&to_be(&y, bytes), &self.cap.h.salt, &[b"TLH2 K_R"]));
            } else {
                self.stats.restarts_r += 1;
                self.restart_r();
            }
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn inject_fault_c(&mut self) {
        self.st[3] ^= 1 << 9;
    }
    #[doc(hidden)]
    pub fn inject_fault_r(&mut self) {
        self.mont.flip_bit(2, 5);
    }
}

/// Combines lane C progress from one checkpoint with lane R progress from another (same capsule).
pub fn merge_checkpoints(c_part: &[u8], r_part: &[u8]) -> Result<Vec<u8>> {
    let a: Ckpt = ciborium::from_reader(c_part).map_err(|_| error(Code::Ckpt, "unreadable checkpoint"))?;
    let b: Ckpt = ciborium::from_reader(r_part).map_err(|_| error(Code::Ckpt, "unreadable checkpoint"))?;
    if a.hh != b.hh {
        return fail(Code::Ckpt, "checkpoints belong to different capsules");
    }
    let m = Ckpt { j: b.j, rpos: b.rpos, xm: b.xm, rcur: b.rcur, xcur: b.xcur, ..a };
    let mut v = vec![];
    ciborium::into_writer(&m, &mut v).expect("CBOR encode");
    Ok(v)
}

/// Runs both lanes to completion (sequentially) within the given work budgets.
pub fn solve(cap: Capsule, budget_c: u64, budget_r: u64) -> Result<(Solver, [u8; 32])> {
    let mut s = Solver::new(cap)?;
    while !s.work_c(1 << 22)? {
        if s.stats.steps_c > budget_c {
            return fail(Code::Budget, "lane C work budget exceeded");
        }
    }
    while !s.work_r(1 << 12)? {
        if s.stats.squarings_r > budget_r {
            return fail(Code::Budget, "lane R work budget exceeded");
        }
    }
    let k = s.k_time().unwrap();
    Ok((s, k))
}

/// Runs lane C and lane R at the same time on two threads, so the wait is max(C, R).
#[cfg(not(target_arch = "wasm32"))]
pub fn solve_parallel(cap: &Capsule) -> Result<[u8; 32]> {
    let mut light = cap.clone();
    light.bytes = vec![];
    let mut a = Solver::new(light.clone())?;
    let mut b = Solver::new(light)?;
    let (kc, kr) = std::thread::scope(|s| {
        let ha = s.spawn(|| -> Result<[u8; 32]> {
            while !a.work_c(1 << 22)? {}
            Ok(a.kc().unwrap())
        });
        let hb = s.spawn(|| -> Result<[u8; 32]> {
            while !b.work_r(1 << 12)? {}
            Ok(b.kr().unwrap())
        });
        (ha.join().expect("lane C thread"), hb.join().expect("lane R thread"))
    });
    Ok(derive_time(&kc?, &kr?, &cap.hh))
}

/// In-memory open (the capsule must have been parsed with `parse`).
pub fn open(cap: &Capsule, kt: &[u8; 32], password: Option<&str>) -> Result<Vec<u8>> {
    if cap.bytes.len() as u64 != cap.total {
        return fail(Code::Io, "capsule bytes not loaded");
    }
    let mut d = Decryptor::new(cap, kt, password, &cap.bytes[cap.off..])?;
    let mut out = Vec::new();
    d.read_to_end(&mut out).map_err(io_err)?;
    Ok(out)
}
