//! Self-test suite. The same tests run natively (`untyl selftest`) and in the browser (WebAssembly).
use crate::bign::*;
use crate::calib::*;
use crate::capsule::*;
use crate::header::*;
use crate::mont::Mont;
use crate::mxr::{self, State};
use crate::util::*;
use num_bigint::BigUint;
use num_traits::One;
use serde::Serialize;
use serde_bytes::ByteBuf;

pub struct Ctx {
    pub quick: bool,
}
type T = std::result::Result<String, String>;
macro_rules! ensure {
    ($c:expr, $($m:tt)+) => { if !$c { return Err(format!($($m)+)); } };
}
fn ok<V, E: std::fmt::Display>(r: std::result::Result<V, E>) -> std::result::Result<V, String> {
    r.map_err(|e| e.to_string())
}

#[derive(Serialize, Clone, Debug)]
pub struct TestResult {
    pub name: String,
    pub ok: bool,
    pub ms: f64,
    pub detail: String,
}

const KAT: &str = include_str!("../tests/kat_native.json");

fn base() -> Plan {
    Plan { p: 3, k: 1024, win: false, l: vec![500, 700, 300], lmin: 0, lmax: 0, tb: 64, t: 200, m: 4, bits: 2048, cal: None }
}
fn topts() -> LockOpts {
    LockOpts { chunk: 1024, gate: Gate { kind: GATE_KIND.into(), m_kib: 8, t: 1, p: 1 }, test: true }
}
fn rand_state() -> State {
    mxr::from_bytes(&rand_vec(64))
}
fn words_hex(s: &State) -> String {
    s.iter().map(|w| format!("{w:08x}")).collect()
}
/// parse (test rules) + solve + open; returns plaintext and K_time.
fn solve_open(b: &[u8], pw: Option<&str>, bc: u64, br: u64) -> Result<(Vec<u8>, [u8; 32])> {
    let cap = parse(b, true)?;
    let (s, k) = solve(cap, bc, br)?;
    Ok((open(&s.cap, &k, pw)?, k))
}
fn code_of(e: &Error) -> String {
    format!("{:?}", e.code)
}

fn t_crypto(_: &Ctx) -> T {
    ensure!(hex(&sha256(&[b"abc"])) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256 vector");
    let salt: Vec<u8> = (0u8..=12).collect();
    let info: Vec<u8> = (0xf0u8..=0xf9).collect();
    let mut okm = [0u8; 42];
    hkdf_into(&[0x0b; 22], &salt, &[&info], &mut okm);
    ensure!(hex(&okm) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", "HKDF RFC 5869 case 1");
    let (k, n) = (rand32(), [7u8; 24]);
    let ct = aead_seal(&k, &n, b"aad", b"msg");
    ensure!(aead_open(&k, &n, b"aad", &ct).as_deref() == Some(&b"msg"[..]), "AEAD round trip");
    let mut bad = ct.clone();
    bad[0] ^= 1;
    ensure!(aead_open(&k, &n, b"aad", &bad).is_none() && aead_open(&k, &n, b"aaX", &ct).is_none(), "AEAD accepted tampering");
    Ok("SHA-256 and HKDF match published vectors; XChaCha20-Poly1305 rejects tampering".into())
}

fn t_kat(_: &Ctx) -> T {
    let k: serde_json::Value = ok(serde_json::from_str(KAT))?;
    let s0: State = std::array::from_fn(|i| 0x9E3779B9u32.wrapping_mul(i as u32 + 1));
    let mut a = s0;
    mxr::run(&mut a, 0, 1_000_000);
    ensure!(words_hex(&a) == k["mxr1"], "MXR-512 after 1,000,000 steps differs from the C kernel");
    ensure!(format!("{:016x}", mxr::tag(7, 1_000_000, &a)) == k["tag"], "tag differs from the C kernel");
    let mut b = s0;
    mxr::run(&mut b, 0xFFFF_FFF0, 100);
    ensure!(words_hex(&b) == k["mxr2"], "counter carry differs from the C kernel");
    let big = |key: &str| BigUint::parse_bytes(k["mont"][key].as_str().unwrap_or("").as_bytes(), 16).unwrap_or_default();
    let (n, x, out) = (big("N"), big("x"), big("out"));
    let mut m = Mont::new(to_limbs(&n, 64)).ok_or("bad KAT modulus")?;
    m.set_x(&to_limbs(&x, 64));
    m.sqr(k["mont"]["t"].as_u64().unwrap_or(0));
    ensure!(from_limbs(&m.get_x()) == out, "Montgomery squaring differs from the C kernel");
    Ok("MXR-512 (1,000,000 steps), tags, counter carry and 2048-bit Montgomery match the C kernel".into())
}

fn t_inverse(c: &Ctx) -> T {
    let n = if c.quick { 20_000 } else { 200_000 };
    for _ in 0..n {
        let x = rand_state();
        let ctr = rand_u64();
        let mut y = x;
        mxr::step(&mut y, ctr);
        mxr::inverse_step(&mut y, ctr);
        ensure!(x == y, "a step could not be undone");
    }
    Ok(format!("{n} random steps undone exactly: MXR-512 is a permutation"))
}

fn t_avalanche(c: &Ctx) -> T {
    let trials = if c.quick { 5_000 } else { 20_000 };
    let (mut sum, mut min) = ([0f64; 5], [512u32; 5]);
    for _ in 0..trials {
        let mut a = rand_state();
        let mut b = a;
        let bit = rand_below(512) as usize;
        b[bit / 32] ^= 1 << (bit % 32);
        for s in 1..=4usize {
            mxr::step(&mut a, s as u64);
            mxr::step(&mut b, s as u64);
            let d: u32 = a.iter().zip(&b).map(|(x, y)| (x ^ y).count_ones()).sum();
            sum[s] += d as f64;
            min[s] = min[s].min(d);
        }
    }
    let mean = |s: usize| sum[s] / trials as f64;
    ensure!(mean(3) > 254.0 && mean(3) < 258.0 && min[3] > 180, "no full avalanche after 3 steps (mean {:.1}, min {})", mean(3), min[3]);
    let nb = if c.quick { 1 << 15 } else { 1 << 17 };
    let mut ones = [0u32; 512];
    for _ in 0..nb {
        let mut a = rand_state();
        mxr::step(&mut a, 0);
        mxr::step(&mut a, 1);
        mxr::step(&mut a, 2);
        for (k, o) in ones.iter_mut().enumerate() {
            *o += (a[k / 32] >> (k % 32)) & 1;
        }
    }
    let dev = ones.iter().map(|&o| (o as f64 / nb as f64 - 0.5).abs()).fold(0.0, f64::max);
    let limit = 4.5 * 0.5 / (nb as f64).sqrt();
    ensure!(dev < limit, "output bits unbalanced: max deviation {dev:.4} (limit {limit:.4})");
    Ok(format!(
        "changed bits of 512 after 1/2/3/4 steps: {:.0}/{:.0}/{:.1}/{:.1} (ideal 256, min after 3 steps {}); max bit bias {dev:.4}",
        mean(1),
        mean(2),
        mean(3),
        mean(4),
        min[3]
    ))
}

fn t_find(_: &Ctx) -> T {
    let s = rand_state();
    let mut e = s;
    mxr::run(&mut e, 0, 3 * 1024);
    let tg = mxr::tag(9, 3 * 1024, &e);
    let mut a = s;
    ensure!(mxr::find(&mut a, 0, 10_000, 1024, 9, tg, u64::MAX) == Some(3 * 1024) && a == e, "search missed the end");
    let mut b = s;
    ensure!(mxr::find(&mut b, 0, 10_000, 1024, 9, tg ^ 1, u64::MAX).is_none(), "search matched a wrong tag");
    let (mut c, mut pos, mut got) = (s, 0u64, None);
    while pos < 10_000 {
        if let Some(r) = mxr::find(&mut c, pos, 777, 1024, 9, tg, u64::MAX) {
            got = Some(pos + r);
            break;
        }
        pos += 777;
    }
    ensure!(got == Some(3 * 1024) && c == e, "search across slices missed the end");
    Ok("finds the exact end, rejects wrong tags, works across slices".into())
}

fn t_mont(_: &Ctx) -> T {
    for bits in [2048u32, 3072, 4096] {
        for t in [0u64, 1, 2, 7, 300] {
            let nl = bits as usize / 32;
            let n = from_be(&rand_vec(bits as usize / 8)) | (BigUint::one() << (bits - 1)) | BigUint::one();
            let x = from_be(&rand_vec(bits as usize / 8)) % &n;
            let r = BigUint::one() << bits;
            let rinv = (&r % &n).modinv(&n).ok_or("no inverse")?;
            let mut m = Mont::new(to_limbs(&n, nl)).ok_or("even modulus")?;
            m.set_x(&to_limbs(&x, nl));
            m.sqr(t);
            let e = BigUint::one() << t;
            let want = x.modpow(&e, &n) * rinv.modpow(&(&e - 1u32), &n) % &n;
            ensure!(from_limbs(&m.get_x()) == want, "{bits}-bit, t = {t}: Montgomery differs from num-bigint");
        }
    }
    Ok("2048/3072/4096-bit Montgomery squaring matches num-bigint for t = 0, 1, 2, 7, 300".into())
}

fn t_lane_c_fixed(_: &Ctx) -> T {
    for p in [1u32, 2, 7, 33] {
        let l: Vec<u64> = (0..p).map(|_| 1 + rand_below(3000)).collect();
        let lk = ok(lock(Plan { p, l, t: 50, m: 1, ..base() }, b"x", None, topts()))?;
        let (pt, k) = ok(solve_open(&lk.capsule, None, u64::MAX, u64::MAX))?;
        ensure!(pt == b"x" && k == lk.k_time, "P = {p}: wrong result");
    }
    Ok("P = 1, 2, 7, 33 segments with random lengths".into())
}

fn t_lane_c_window(_: &Ctx) -> T {
    let lk = ok(lock(Plan { p: 5, win: true, lmin: 1024, lmax: 8192, t: 50, m: 1, ..base() }, b"window", None, topts()))?;
    let cap = ok(parse(&lk.capsule, true))?;
    ensure!(cap.h.c.l.is_none(), "segment lengths leaked into the header");
    let (pt, k) = ok(solve_open(&lk.capsule, None, u64::MAX, u64::MAX))?;
    ensure!(pt == b"window" && k == lk.k_time, "wrong result");
    Ok("5 hidden-length segments solved; lengths are not in the header".into())
}

fn t_false_matches(_: &Ctx) -> T {
    let lk = ok(lock(Plan { p: 6, win: true, lmin: 1024, lmax: 16384, tb: 3, t: 50, m: 1, ..base() }, b"fp", None, topts()))?;
    let cap = ok(parse(&lk.capsule, true))?;
    let (s, k) = ok(solve(cap, u64::MAX, u64::MAX))?;
    ensure!(k == lk.k_time, "wrong key");
    ensure!(s.stats.false_matches > 0, "test did not produce any false matches");
    Ok(format!("{} false tag matches (3-bit test tags) rejected by the AEAD check; correct key found", s.stats.false_matches))
}

fn t_lane_r(c: &Ctx) -> T {
    let mut cases = vec![(2048u32, 1u64, 1u32), (2048, 2, 2), (2048, 1000, 3), (2048, 30000, 16), (3072, 1000, 4)];
    if !c.quick {
        cases.push((3072, 5000, 1));
    }
    for &(bits, t, m) in &cases {
        let lk = ok(lock(Plan { t, m, bits, ..base() }, b"r", None, topts()))?;
        let (pt, k) = ok(solve_open(&lk.capsule, None, u64::MAX, u64::MAX))?;
        ensure!(pt == b"r" && k == lk.k_time, "bits {bits} t {t} m {m}: wrong result");
    }
    Ok(format!("{} cases (2048 and 3072 bits, t up to 30,000, up to 16 milestones)", cases.len()))
}

fn t_faults(_: &Ctx) -> T {
    let lk = ok(lock(Plan { p: 2, l: vec![50_000, 50_000], t: 20_000, m: 8, ..base() }, b"f", None, topts()))?;
    let mut s = ok(Solver::new(ok(parse(&lk.capsule, true))?))?;
    ok(s.work_c(20_000))?;
    s.inject_fault_c();
    while !ok(s.work_c(1 << 20))? {}
    ok(s.work_r(5_000))?;
    s.inject_fault_r();
    while !ok(s.work_r(4096))? {}
    ensure!(s.k_time() == Some(lk.k_time), "wrong key after faults");
    ensure!(s.stats.retries_c == 1 && s.stats.faults_r == 1, "faults not detected: {:?}", s.stats);
    Ok("a flipped bit in lane C was caught at the segment end and the segment re-run; a flipped bit in lane R was caught at the next milestone and re-run".into())
}

fn t_sizes(_: &Ctx) -> T {
    for len in [0usize, 1, 1023, 1024, 1025, 5000, 70_000] {
        let data = rand_vec(len);
        let lk = ok(lock(base(), &data, None, topts()))?;
        let (pt, _) = ok(solve_open(&lk.capsule, None, u64::MAX, u64::MAX))?;
        ensure!(pt == data, "{len} bytes: payload differs");
    }
    let data = rand_vec((1 << 20) + 3);
    let lk = ok(lock(base(), &data, None, LockOpts { chunk: 1 << 20, ..topts() }))?;
    ensure!(ok(solve_open(&lk.capsule, None, u64::MAX, u64::MAX))?.0 == data, "1 MiB + 3 bytes: payload differs");
    Ok("0, 1, 1023, 1024, 1025, 5000, 70,000 bytes (1 KiB chunks) and 1 MiB + 3 bytes (1 MiB chunks), byte-exact".into())
}

fn t_password(_: &Ctx) -> T {
    let lk = ok(lock(base(), b"secret", Some("correct horse battery staple"), topts()))?;
    let cap = ok(parse(&lk.capsule, true))?;
    let (s, k) = ok(solve(cap, u64::MAX, u64::MAX))?;
    ensure!(ok(open(&s.cap, &k, Some("correct horse battery staple")))? == b"secret", "right password failed");
    ensure!(matches!(open(&s.cap, &k, Some("wrong")), Err(e) if e.code == Code::Auth), "wrong password was not rejected");
    ensure!(matches!(open(&s.cap, &k, None), Err(e) if e.code == Code::Gate), "missing password was not reported");
    ensure!(matches!(lock(base(), b"x", Some(""), topts()), Err(e) if e.code == Code::Param), "empty password accepted");
    Ok("right password opens; wrong password -> Auth; no password -> Gate; empty password refused".into())
}

fn t_corrupt(c: &Ctx) -> T {
    let data = rand_vec(3000);
    let lk = ok(lock(base(), &data, None, topts()))?;
    let n = lk.capsule.len();
    let mut pos: Vec<usize> = (0..if c.quick { 100 } else { 300 }).map(|_| rand_below(n as u64) as usize).collect();
    pos.extend([0, 3, 4, 5, 6, 7, 8, n - 1]);
    let mut codes = std::collections::BTreeMap::new();
    for &p in &pos {
        let mut bad = lk.capsule.clone();
        bad[p] ^= 1 << rand_below(8);
        match solve_open(&bad, None, 200_000, 100_000) {
            Ok((pt, _)) => return Err(format!("corruption at byte {p} {}", if pt == data { "still opened" } else { "gave WRONG plaintext" })),
            Err(e) => *codes.entry(code_of(&e)).or_insert(0) += 1,
        }
    }
    Ok(format!("{} single-bit corruptions, all rejected: {codes:?}", pos.len()))
}

fn t_semantic(_: &Ctx) -> T {
    let lk = ok(lock(base(), b"payload", None, topts()))?;
    let cap = ok(parse(&lk.capsule, true))?;
    let ct = lk.capsule[cap.off..].to_vec();
    type M = Box<dyn Fn(&mut Header)>;
    let r32 = || ByteBuf::from(rand32().to_vec());
    let cases: Vec<(&str, M)> = vec![
        ("t + 1", Box::new(|h| h.r.t += 1)),
        ("first segment length + 1", Box::new(|h| h.c.l.as_mut().unwrap()[0] += 1)),
        ("seed s1", Box::new(move |h| h.c.s1 = r32())),
        ("salt", Box::new(move |h| h.salt = r32())),
        ("sealed seed", Box::new(|h| h.c.cs[0] = ByteBuf::from(rand_vec(48)))),
        ("milestone hash", Box::new(|h| h.r.hs[0] = ByteBuf::from(rand_vec(16)))),
        ("sR", Box::new(move |h| h.r.sr = r32())),
        ("key check value", Box::new(|h| h.c.kcv = ByteBuf::from(rand_vec(16)))),
        ("password gate added", Box::new(|h| h.gate = Some(Gate { kind: GATE_KIND.into(), m_kib: 8, t: 1, p: 1 }))),
        ("calibration note added", Box::new(|h| h.cal = Some(Cal { d: 5, tier: "x".into(), mode: "y".into() }))),
    ];
    let mut out = vec![];
    for (name, f) in &cases {
        let mut h = cap.h.clone();
        f(&mut h);
        match solve_open(&assemble(&h, &ct), None, 200_000, 100_000) {
            Ok(_) => return Err(format!("altered '{name}' still opened")),
            Err(e) => out.push(format!("{name}: {}", code_of(&e))),
        }
    }
    Ok(out.join("; "))
}

fn nextprime(mut p: BigUint) -> BigUint {
    loop {
        p += 2u32;
        if is_probable_prime(&p, 12) {
            return p;
        }
    }
}

fn t_hostile(c: &Ctx) -> T {
    let lk = ok(lock(base(), b"h", None, topts()))?;
    let cap = ok(parse(&lk.capsule, true))?;
    let ct = lk.capsule[cap.off..].to_vec();
    let n_of = |n: &BigUint| ByteBuf::from(to_be(n, 256));
    let p1024 = gen_prime(1024);
    let close = &p1024 * nextprime(p1024.clone());
    let square = &p1024 * &p1024;
    let small = loop {
        let m = (from_be(&rand_vec(256)) / 3u32) | BigUint::one();
        let n = m * 3u32;
        if n.bits() == 2048 {
            break n;
        }
    };
    let even = from_be(&cap.h.r.n) - 1u32;
    let mut short = cap.h.r.n.to_vec();
    short[0] = 0;
    type M = Box<dyn Fn(&mut Header)>;
    let mut cases: Vec<(&str, M)> = vec![
        ("N with a small factor", Box::new(move |h| h.r.n = n_of(&small))),
        ("N even", Box::new(move |h| h.r.n = n_of(&even))),
        ("N a perfect square", Box::new(move |h| h.r.n = n_of(&square))),
        ("N with close factors", Box::new(move |h| h.r.n = n_of(&close))),
        ("N too short", Box::new(move |h| h.r.n = ByteBuf::from(short.clone()))),
        ("1024-bit N", Box::new(|h| { h.r.bits = 1024; h.r.n = ByteBuf::from(rand_vec(128)); })),
        ("t = 0", Box::new(|h| h.r.t = 0)),
        ("t above cap", Box::new(|h| h.r.t = CAP_T + 1)),
        ("m = 0", Box::new(|h| { h.r.m = 0; h.r.hs.clear(); })),
        ("m > t", Box::new(|h| { h.r.t = 3; h.r.m = 4; })),
        ("k not a power of two", Box::new(|h| h.c.k = 1000)),
        ("k too small for real capsules", Box::new(|h| h.c.k = 512)),
        ("segment length 0", Box::new(|h| h.c.l.as_mut().unwrap()[0] = 0)),
        ("segment length above cap", Box::new(|h| h.c.l.as_mut().unwrap()[0] = CAP_LSEG + 1)),
        ("P = 0", Box::new(|h| h.c.p = 0)),
        ("P does not match the seeds", Box::new(|h| h.c.p = 4)),
        ("unknown suite", Box::new(|h| h.suite = 2)),
        ("unknown format", Box::new(|h| h.fmt = "TLH-3".into())),
        ("unknown version", Box::new(|h| h.ver = VER + 1)),
        ("weak password hashing", Box::new(|h| h.gate = Some(Gate { kind: GATE_KIND.into(), m_kib: 8, t: 1, p: 1 }))),
        ("short test tags in a real capsule", Box::new(|h| { h.c.win = true; h.c.l = None; h.c.lmin = Some(1024); h.c.lmax = Some(2048); h.c.tags = Some(vec![ByteBuf::from(vec![0u8; 8]); 3]); h.c.tb = Some(3); })),
        ("window max below min", Box::new(|h| { h.c.win = true; h.c.l = None; h.c.lmin = Some(4096); h.c.lmax = Some(2048); h.c.tags = Some(vec![ByteBuf::from(vec![0u8; 8]); 3]); })),
        ("salt 31 bytes", Box::new(|h| h.salt = ByteBuf::from(rand_vec(31)))),
        ("tiny payload chunks", Box::new(|h| h.pay.chunk = 100)),
        ("unknown payload algorithm", Box::new(|h| h.pay.alg = "AES".into())),
    ];
    let prime2048 = if c.quick { None } else { Some(gen_prime(2048)) };
    if let Some(pr) = prime2048 {
        cases.push(("N prime", Box::new(move |h| h.r.n = n_of(&pr))));
    }
    let mut out = vec![];
    for (name, f) in &cases {
        let mut h = cap.h.clone();
        f(&mut h);
        match parse(&assemble(&h, &ct), false) {
            Ok(_) => return Err(format!("'{name}' was accepted")),
            Err(e) if matches!(e.code, Code::Param | Code::Format) => out.push(format!("{name}: {}", e.msg)),
            Err(e) => return Err(format!("'{name}': unexpected error {e}")),
        }
    }
    Ok(format!("{} hostile or weak headers rejected — {}", out.len(), out.join("; ")))
}

fn t_noncanonical(_: &Ctx) -> T {
    let lk = ok(lock(base(), b"c", None, topts()))?;
    let cap = ok(parse(&lk.capsule, true))?;
    let ct = &lk.capsule[cap.off..];
    let hb = encode(&cap.h);
    let raw = |hb: &[u8]| [b"TLH2".as_slice(), &(hb.len() as u32).to_be_bytes(), hb, ct].concat();
    let mut v: ciborium::Value = ok(ciborium::from_reader(&hb[..]))?;
    let with_map = |v: &ciborium::Value, f: &dyn Fn(&mut Vec<(ciborium::Value, ciborium::Value)>)| {
        let mut v = v.clone();
        if let ciborium::Value::Map(m) = &mut v {
            f(m);
        }
        let mut o = vec![];
        ciborium::into_writer(&v, &mut o).unwrap();
        o
    };
    let extra = with_map(&v, &|m| m.push((ciborium::Value::Text("zz".into()), ciborium::Value::Integer(1.into()))));
    let dup = with_map(&v, &|m| m.push((ciborium::Value::Text("fmt".into()), ciborium::Value::Text("TLH-2".into()))));
    let pat = [0x63, b'v', b'e', b'r', VER as u8];
    let at = hb.windows(5).position(|w| w == pat).ok_or("ver field not found")?;
    let nonmin = [&hb[..at + 4], &[0x18, VER as u8], &hb[at + 5..]].concat();
    let trailing = [hb.as_slice(), &[0x00]].concat();
    if let ciborium::Value::Map(m) = &mut v {
        m.reverse();
    }
    let mut reordered = vec![];
    ok(ciborium::into_writer(&v, &mut reordered))?;
    let cases = [("unknown field", extra), ("duplicate key", dup), ("non-minimal integer", nonmin), ("trailing byte", trailing), ("reordered keys", reordered)];
    for (name, h) in &cases {
        match parse(&raw(h), true) {
            Ok(_) => return Err(format!("'{name}' accepted")),
            Err(e) => ensure!(e.code == Code::Format, "'{name}': {e}"),
        }
    }
    Ok("unknown field, duplicate key, non-minimal integer, trailing byte, reordered keys: all rejected".into())
}

fn t_truncate(_: &Ctx) -> T {
    let data = rand_vec(3000);
    let a = ok(lock(base(), &data, None, topts()))?;
    let b = ok(lock(base(), &rand_vec(3000), None, topts()))?;
    let ca = ok(parse(&a.capsule, true))?;
    let cb = ok(parse(&b.capsule, true))?;
    let mut checks: Vec<(&str, Vec<u8>)> = vec![];
    checks.push(("last byte removed", a.capsule[..a.capsule.len() - 1].to_vec()));
    checks.push(("byte appended", [a.capsule.as_slice(), &[0]].concat()));
    let o = ca.off + 32;
    let mut swapped = a.capsule.clone();
    swapped[o..o + 1040].copy_from_slice(&a.capsule[o + 1040..o + 2080]);
    swapped[o + 1040..o + 2080].copy_from_slice(&a.capsule[o..o + 1040]);
    checks.push(("first two chunks swapped", swapped));
    checks.push(("payload from another capsule", [&a.capsule[..ca.off], &b.capsule[cb.off..]].concat()));
    let mut out = vec![];
    for (name, bytes) in &checks {
        match solve_open(bytes, None, u64::MAX, u64::MAX) {
            Ok(_) => return Err(format!("'{name}' opened")),
            Err(e) => out.push(format!("{name}: {}", code_of(&e))),
        }
    }
    Ok(out.join("; "))
}

fn t_checkpoint(_: &Ctx) -> T {
    let lk = ok(lock(Plan { p: 4, l: vec![30_000; 4], t: 5000, m: 5, ..base() }, b"ck", None, topts()))?;
    let cap = ok(parse(&lk.capsule, true))?;
    let finish = |s: &mut Solver| -> Result<[u8; 32]> {
        while !s.work_c(10_000)? {}
        while !s.work_r(500)? {}
        Ok(s.k_time().unwrap())
    };
    let mut s = ok(Solver::new(cap.clone()))?;
    ok(s.work_c(70_000))?;
    ok(s.work_r(2600))?;
    let ck = s.checkpoint();
    let mut s2 = ok(Solver::new(cap.clone()))?;
    ok(s2.resume(&ck))?;
    ensure!(ok(finish(&mut s2))? == lk.k_time, "resumed solve gave a wrong key");
    ensure!(s2.stats.steps_c == 50_000 && s2.stats.squarings_r == 2400, "did not resume exactly where it stopped: {:?}", s2.stats);
    let other = ok(lock(base(), b"o", None, topts()))?;
    let mut s3 = ok(Solver::new(ok(parse(&other.capsule, true))?))?;
    ensure!(matches!(s3.resume(&ck), Err(e) if e.code == Code::Ckpt), "accepted another capsule's checkpoint");
    let mut c: Ckpt = ok(ciborium::from_reader(&ck[..]))?;
    c.st[5] ^= 1;
    let last = c.xm.len() - 1;
    c.xm[last] ^= 1;
    if let Some(x) = c.xcur.as_mut() {
        let l = x.len() - 1;
        x[l] ^= 1;
    }
    let mut bad = vec![];
    ok(ciborium::into_writer(&c, &mut bad))?;
    let mut s4 = ok(Solver::new(cap.clone()))?;
    ok(s4.resume(&bad))?;
    ensure!(ok(finish(&mut s4))? == lk.k_time, "corrupted checkpoint led to a wrong key");
    ensure!(s4.stats.restarts_c == 1 && s4.stats.restarts_r == 1, "corruption not handled by restart: {:?}", s4.stats);
    ensure!(matches!(s4.resume(b"garbage"), Err(e) if e.code == Code::Ckpt), "garbage checkpoint accepted");
    let mut c2: Ckpt = ok(ciborium::from_reader(&ck[..]))?;
    let x = c2.xcur.as_mut().ok_or("expected unverified lane R progress in the checkpoint")?;
    let l = x.len() - 1;
    x[l] ^= 1;
    let mut bad2 = vec![];
    ok(ciborium::into_writer(&c2, &mut bad2))?;
    let mut s5 = ok(Solver::new(cap.clone()))?;
    ok(s5.resume(&bad2))?;
    ensure!(ok(finish(&mut s5))? == lk.k_time, "corrupted unverified progress led to a wrong key");
    ensure!(s5.stats.faults_r == 1 && s5.stats.restarts_r == 0, "corrupted unverified progress not handled by falling back to the milestone: {:?}", s5.stats);
    Ok("resumed exactly where it stopped (mid-milestone); foreign and garbage checkpoints refused; corrupted unverified progress falls back to the last milestone; a fully corrupted checkpoint restarts both lanes cleanly".into())
}

fn t_unique(_: &Ctx) -> T {
    let a = ok(lock(base(), b"same", None, topts()))?;
    let b = ok(lock(base(), b"same", None, topts()))?;
    let (ca, cb) = (ok(parse(&a.capsule, true))?, ok(parse(&b.capsule, true))?);
    ensure!(ca.h.salt != cb.h.salt && ca.n != cb.n && a.k_time != b.k_time && ca.h.c.s1 != cb.h.c.s1, "two locks share secrets");
    Ok("fresh salt, seeds, modulus and keys every time".into())
}

fn t_plan(_: &Ctx) -> T {
    let durations = [1.0, 60.0, 3600.0, 86400.0, 30.0 * 86400.0, 365.0 * 86400.0, 3650.0 * 86400.0, 36500.0 * 86400.0];
    let mut n = 0;
    for mode in ["honest", "floor"] {
        for tier in ["everyday", "determined", "extreme"] {
            for rx in ["phone-low-chrome", "phone-mid-chrome", "x86-desktop-fast-native"] {
                for tx in ["phone-gpu", "laptop-gpu", "rtx5090"] {
                    let mut prev = 0.0;
                    for &secs in &durations {
                        let mut i = PlanInput::new(secs);
                        i.mode = mode.into();
                        i.tier = tier.into();
                        i.receiver = Some(rx.into());
                        i.sender = Some(tx.into());
                        let o = ok(plan(&i))?;
                        let p = &o.plan;
                        ensure!(p.p >= 1 && p.p <= CAP_P && p.l.len() == p.p as usize, "segments");
                        ensure!(p.l.iter().all(|&v| (1..=CAP_LSEG).contains(&v)), "lengths");
                        ensure!(p.t >= 1 && p.t <= CAP_T && p.m >= 1 && p.m <= 1024 && p.m as u64 <= p.t, "lane R parameters");
                        let tot = o.predicted.receiver.total[0];
                        ensure!(tot.is_finite() && tot > 0.0, "prediction not finite");
                        if mode == "honest" && !o.capped {
                            ensure!((tot / secs - 1.0).abs() < 0.03 || secs < 2.0, "{mode}/{tier}/{rx}/{tx} {secs}s: predicted {tot}");
                        }
                        if mode == "floor" && p.t < CAP_T {
                            let f = o.predicted.floors.iter().find(|f| f.tier == tier).unwrap().both;
                            ensure!(f >= secs * 0.99, "{mode}/{tier} {secs}s: floor only {f}");
                        }
                        ensure!(tot >= prev * 0.999, "prediction not monotonic in duration");
                        prev = tot;
                        n += 1;
                    }
                }
            }
        }
    }
    Ok(format!("{n} plans (1 second to 100 years, 2 modes, 3 tiers, 3 receivers, 3 senders): within caps, finite, monotonic, honest times within 3%, floors met"))
}

fn t_accuracy(c: &Ctx) -> T {
    let secs = if c.quick { 1.5 } else { 3.0 };
    let (sc, srr) = (measure_c(0.5), measure_r(0.5, 2048));
    let mut i = PlanInput::new(secs);
    i.receiver_speed = Some(Device { name: "this device".into(), lane_c: sc, lane_r: srr, src: "measured".into() });
    i.sender_speed = Some(Sender { name: "this device".into(), lock_thread: sc, lock_total: sc * 8.0, src: "measured".into() });
    i.p = 6;
    i.k = 1024;
    let o = ok(plan(&i))?;
    let lk = ok(lock(o.plan.clone(), b"cal", None, topts()))?;
    let mut s = ok(Solver::new(ok(parse(&lk.capsule, true))?))?;
    let t0 = now_ms();
    while !ok(s.work_c(1 << 22))? {}
    let tc = (now_ms() - t0) / 1000.0;
    let t1 = now_ms();
    while !ok(s.work_r(1 << 12))? {}
    let trr = (now_ms() - t1) / 1000.0;
    ensure!(s.k_time() == Some(lk.k_time), "wrong key");
    let (pc, pr) = (o.predicted.receiver.lane_c[0], o.predicted.receiver.lane_r);
    let msg = format!("lane C {tc:.2} s vs predicted {pc:.2} s; lane R {trr:.2} s vs predicted {pr:.2} s (speeds {:.1} M steps/s, {:.0} squarings/s)", sc / 1e6, srr);
    ensure!((tc / pc - 1.0).abs() < 0.15 && (trr / pr - 1.0).abs() < 0.15, "off by more than 15%: {msg}");
    Ok(msg)
}

fn t_parallel(_: &Ctx) -> T {
    if cfg!(target_arch = "wasm32") {
        return Ok("skipped: WebAssembly locks run on WebGPU (tested by the browser page)".into());
    }
    let job = ok(LockJob::new(Plan { p: 64, l: vec![100_000; 64], ..base() }, topts()))?;
    let par = job.ends_cpu();
    let seq: Vec<State> = job
        .starts
        .iter()
        .zip(&job.lengths)
        .map(|(s, &l)| {
            let mut x = *s;
            mxr::run(&mut x, 0, l);
            x
        })
        .collect();
    ensure!(par == seq, "parallel ends differ");
    Ok("64 chains on all cores equal the sequential result".into())
}

pub fn list() -> Vec<(&'static str, fn(&Ctx) -> T)> {
    vec![
        ("crypto: SHA-256, HKDF and XChaCha20-Poly1305", t_crypto as fn(&Ctx) -> T),
        ("MXR-512: equals the C reference (known answers)", t_kat),
        ("MXR-512: every step can be undone (permutation)", t_inverse),
        ("MXR-512: full avalanche in 3 steps, balanced bits", t_avalanche),
        ("MXR-512: hidden-window search", t_find),
        ("lane R: Montgomery squaring equals num-bigint", t_mont),
        ("lane C: fixed segments round trip", t_lane_c_fixed),
        ("lane C: hidden window round trip", t_lane_c_window),
        ("lane C: false tag matches are rejected", t_false_matches),
        ("lane R: RSW round trip (2048 and 3072 bits)", t_lane_r),
        ("faults: computation errors are caught and recovered", t_faults),
        ("capsule: payloads of many sizes, byte-exact", t_sizes),
        ("capsule: password gate (Argon2id)", t_password),
        ("capsule: random single-bit corruptions never open", t_corrupt),
        ("capsule: altered header fields never open", t_semantic),
        ("validation: hostile or weak parameters rejected", t_hostile),
        ("validation: non-canonical headers rejected", t_noncanonical),
        ("capsule: truncated, extended, reordered or spliced", t_truncate),
        ("solver: checkpoints, resume and bad checkpoints", t_checkpoint),
        ("capsule: two locks never share secrets", t_unique),
        ("calibration: planner sane from 1 second to 100 years", t_plan),
        ("calibration: predicted times match measured (±15%)", t_accuracy),
        ("lock: parallel chains equal sequential", t_parallel),
    ]
}

#[cfg(not(target_arch = "wasm32"))]
fn guarded(f: fn(&Ctx) -> T, c: &Ctx) -> T {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(c))).unwrap_or_else(|p| {
        let msg = p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()));
        Err(format!("panic: {}", msg.unwrap_or_default()))
    })
}
#[cfg(target_arch = "wasm32")]
fn guarded(f: fn(&Ctx) -> T, c: &Ctx) -> T {
    f(c)
}

pub fn run_one(name: &str, quick: bool) -> Option<TestResult> {
    let (n, f) = list().into_iter().find(|(n, _)| *n == name)?;
    let t0 = now_ms();
    let r = guarded(f, &Ctx { quick });
    let ms = now_ms() - t0;
    Some(match r {
        Ok(d) => TestResult { name: n.into(), ok: true, ms, detail: d },
        Err(e) => TestResult { name: n.into(), ok: false, ms, detail: e },
    })
}

pub fn run(filter: &str, quick: bool, log: &mut dyn FnMut(&TestResult)) -> Vec<TestResult> {
    let mut out = vec![];
    for (name, _) in list() {
        if !filter.is_empty() && !name.contains(filter) {
            continue;
        }
        let r = run_one(name, quick).unwrap();
        log(&r);
        out.push(r);
    }
    out
}
