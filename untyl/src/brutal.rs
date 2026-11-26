//! Brutal test campaign (native only). Every test tries to make TLH-2 fail:
//!  - chaos soak: random capsules, random work slicing, checkpoint swaps, injected faults
//!  - corruption soak: thousands of random mutations of real capsules must never open
//!  - structure-aware header fuzzing with boundary values
//!  - cryptanalytic statistics on MXR-512: differentials, linear bias, cube (algebraic degree),
//!    per-bit avalanche, reduced-width cycle census
//!  - Montgomery edge moduli and values; extreme counters; maximum segment counts
//!  - resource bombs in the header; planner fuzzing; lying calibration notes
//!  - Unicode passwords; key commitment; streaming equivalence; parallel solving
//!  - real files of many formats and folder shapes; hostile archives; CPU core/thermal effects
//! Run: `untyl brutal [filter] [--quick] [--corpus DIR]`.
use crate::archive::{self, Limits};
use crate::bign::*;
use crate::calib::*;
use crate::capsule::*;
use crate::files;
use crate::header::*;
use crate::mont::Mont;
use crate::mxr::{self, State, RK};
use crate::selftest::TestResult;
use crate::util::*;
use num_bigint::BigUint;
use num_traits::One;
use rayon::prelude::*;
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use unicode_normalization::UnicodeNormalization;

pub struct Ctx {
    pub quick: bool,
    pub corpus: Option<PathBuf>,
    pub tmp: PathBuf,
}
type T = std::result::Result<String, String>;
macro_rules! ensure {
    ($c:expr, $($m:tt)+) => { if !$c { return Err(format!($($m)+)); } };
}
fn ok<V, E: std::fmt::Display>(r: std::result::Result<V, E>) -> std::result::Result<V, String> {
    r.map_err(|e| e.to_string())
}
fn topts(chunk: u32) -> LockOpts {
    LockOpts { chunk, gate: Gate { kind: GATE_KIND.into(), m_kib: 8, t: 1, p: 1 }, test: true }
}
fn tiny() -> Plan {
    Plan { p: 3, k: 1024, win: false, l: vec![300, 400, 200], lmin: 0, lmax: 0, tb: 64, t: 100, m: 2, bits: 2048, cal: None }
}
fn rand_state() -> State {
    mxr::from_bytes(&rand_vec(64))
}
fn pick<'a, X>(v: &'a [X]) -> &'a X {
    &v[rand_below(v.len() as u64) as usize]
}

// ---------------------------------------------------------------- chaos soak
fn rand_plan() -> (Plan, LockOpts) {
    let win = rand_below(3) == 0;
    let p = 1 + rand_below(24) as u32;
    let k = 1u64 << (1 + rand_below(11));
    let t = 1 + rand_below(2500);
    let mut plan = Plan { p, k, win, l: vec![], lmin: 0, lmax: 0, tb: 64, t, m: 1 + rand_below(t.min(32)) as u32, bits: 2048, cal: None };
    if win {
        let lo = 1 + rand_below(4);
        plan.lmin = lo * k;
        plan.lmax = (lo + rand_below(6)) * k;
        if rand_below(3) == 0 {
            plan.tb = 1 + rand_below(6) as u32;
        }
    } else {
        plan.l = (0..p).map(|_| 1 + rand_below(4000)).collect();
    }
    plan.bits = match rand_below(25) {
        0 => 3072,
        1 => 4096,
        _ => 2048,
    };
    (plan, topts(1024 + rand_below(64 * 1024) as u32))
}
fn rand_password() -> Option<String> {
    match rand_below(4) {
        0 => None,
        1 => Some("p".into()),
        2 => Some("café 🔒 密码 \u{202e}evil\u{0301}".into()),
        _ => Some((0..1 + rand_below(200)).map(|_| char::from_u32(0x20 + rand_below(0x2fff) as u32).unwrap_or('x')).collect()),
    }
}
/// Solves with random slicing, random checkpoint/resume into fresh solvers, and up to two faults.
fn chaos_solve(cap: &Capsule) -> Result<([u8; 32], Stats)> {
    let mut s = Solver::new(cap.clone())?;
    let (mut faults, mut agg) = (0, Stats::default());
    for _ in 0..2_000_000 {
        if s.lane_c_done() && s.lane_r_done() {
            add(&mut agg, &s.stats);
            return Ok((s.k_time().unwrap(), agg));
        }
        match rand_below(12) {
            0 => {
                let ck = s.checkpoint();
                let mut s2 = Solver::new(cap.clone())?;
                s2.resume(&ck)?;
                add(&mut agg, &s.stats);
                s = s2;
            }
            1 if faults < 2 => {
                if !s.lane_c_done() {
                    s.inject_fault_c();
                } else {
                    s.inject_fault_r();
                }
                faults += 1;
            }
            _ => {
                if !s.lane_c_done() {
                    s.work_c(1 + rand_below(if rand_below(2) == 0 { 64 } else { 200_000 }))?;
                }
                if !s.lane_r_done() {
                    s.work_r(1 + rand_below(3000))?;
                }
            }
        }
    }
    fail(Code::Budget, "chaos solve did not finish")
}
fn add(a: &mut Stats, b: &Stats) {
    a.steps_c += b.steps_c;
    a.squarings_r += b.squarings_r;
    a.false_matches += b.false_matches;
    a.retries_c += b.retries_c;
    a.restarts_c += b.restarts_c;
    a.faults_r += b.faults_r;
    a.restarts_r += b.restarts_r;
}

fn t_chaos(c: &Ctx) -> T {
    let n = if c.quick { 60 } else { 400 };
    let all: Vec<Stats> = (0..n)
        .into_par_iter()
        .map(|i| -> std::result::Result<Stats, String> {
            let (plan, opts) = rand_plan();
            let pw = rand_password();
            let len = match rand_below(4) {
                0 => 0,
                1 => rand_below(10) as usize,
                2 => opts.chunk as usize * (1 + rand_below(3) as usize),
                _ => rand_below(150_000) as usize,
            };
            let data = rand_vec(len);
            let lk = lock(plan.clone(), &data, pw.as_deref(), opts).map_err(|e| format!("#{i} lock {plan:?}: {e}"))?;
            let cap = parse(&lk.capsule, true).map_err(|e| format!("#{i} parse: {e}"))?;
            let (k, st) = chaos_solve(&cap).map_err(|e| format!("#{i} solve {plan:?}: {e}"))?;
            if k != lk.k_time {
                return Err(format!("#{i}: wrong key {plan:?}"));
            }
            let pt = open(&cap, &k, pw.as_deref()).map_err(|e| format!("#{i} open: {e}"))?;
            if pt != data {
                return Err(format!("#{i}: payload differs"));
            }
            Ok(st)
        })
        .collect::<std::result::Result<_, String>>()?;
    let mut s = Stats::default();
    all.iter().for_each(|x| add(&mut s, x));
    Ok(format!(
        "{n} random capsules (1-24 segments, fixed and hidden windows, k = 2..2048, 2048/3072/4096-bit N, random chunk sizes and payloads, random Unicode passwords) solved with random work slices, random checkpoint/resume into fresh solvers and up to 2 injected faults each: all opened byte-exact. Totals: {} lane C steps, {} false tag matches, {} lane C re-runs, {} restarts from checkpoints, {} lane R faults recovered",
        s.steps_c, s.false_matches, s.retries_c, s.restarts_c + s.restarts_r, s.faults_r
    ))
}

// ---------------------------------------------------------------- corruption soak
fn mutate(b: &[u8]) -> (&'static str, Vec<u8>) {
    let mut v = b.to_vec();
    let n = v.len();
    let i = rand_below(n as u64) as usize;
    let l = (1 + rand_below(64) as usize).min(n - i);
    match rand_below(10) {
        0 => {
            v[i] ^= 1 << rand_below(8);
            ("bit flip", v)
        }
        1 => {
            v.insert(rand_below(n as u64 + 1) as usize, rand_below(256) as u8);
            ("byte inserted", v)
        }
        2 => {
            v.remove(i);
            ("byte deleted", v)
        }
        3 => {
            v.truncate(i);
            ("truncated", v)
        }
        4 => {
            v.extend(rand_vec(1 + rand_below(64) as usize));
            ("extended", v)
        }
        5 => {
            let seg = v[i..i + l].to_vec();
            v.splice(i..i, seg);
            ("range duplicated", v)
        }
        6 => {
            v[i..i + l].iter_mut().for_each(|x| *x = !*x);
            ("range inverted", v)
        }
        7 => {
            let j = rand_below(n as u64) as usize;
            v.swap(i, j);
            ("bytes swapped", v)
        }
        8 => {
            let j = rand_below(n as u64) as usize;
            let l2 = l.min(n - j);
            let src = v[j..j + l2].to_vec();
            v[i..i + l2.min(n - i)].copy_from_slice(&src[..l2.min(n - i)]);
            ("range copied over", v)
        }
        _ => {
            v[i] = v[i].wrapping_add(1 + rand_below(255) as u8);
            ("byte changed", v)
        }
    }
}

fn t_corrupt(c: &Ctx) -> T {
    let caps = if c.quick { 16 } else { 48 };
    let per = 50;
    let rows: Vec<(BTreeMap<String, u64>, u64)> = (0..caps)
        .into_par_iter()
        .map(|_| -> std::result::Result<_, String> {
            let (mut plan, opts) = rand_plan();
            plan.t = plan.t.min(300);
            plan.m = plan.m.min(plan.t as u32);
            if !plan.win {
                plan.p = plan.p.min(6);
                plan.l.truncate(plan.p as usize);
            }
            plan.bits = 2048;
            let pw = rand_password();
            let data = rand_vec(rand_below(5000) as usize);
            let lk = ok(lock(plan, &data, pw.as_deref(), opts))?;
            let (mut codes, mut noops) = (BTreeMap::new(), 0);
            for _ in 0..per {
                let (kind, m) = mutate(&lk.capsule);
                if m == lk.capsule {
                    noops += 1;
                    continue;
                }
                let r = parse(&m, true).and_then(|cap| solve(cap, 3_000_000, 50_000)).and_then(|(s, k)| open(&s.cap, &k, pw.as_deref()));
                match r {
                    Ok(pt) => return Err(format!("'{kind}' mutation {}", if pt == data { "still opened" } else { "gave WRONG plaintext" })),
                    Err(e) => *codes.entry(format!("{:?}", e.code)).or_insert(0u64) += 1,
                }
            }
            Ok((codes, noops))
        })
        .collect::<std::result::Result<_, String>>()?;
    let mut total = BTreeMap::new();
    let mut noops = 0;
    for (m, n) in rows {
        noops += n;
        for (k, v) in m {
            *total.entry(k).or_insert(0) += v;
        }
    }
    let rejected: u64 = total.values().sum();
    Ok(format!("{rejected} random mutations of {caps} capsules (10 kinds: flips, inserts, deletes, truncation, extension, duplication, inversion, swaps, copies, changes): none opened. Rejected as {total:?} ({noops} mutations were no-ops and skipped)"))
}

// ---------------------------------------------------------------- structure-aware header fuzz
fn t_header_fuzz(c: &Ctx) -> T {
    let n = if c.quick { 300 } else { 2000 };
    let data = b"header fuzz".to_vec();
    let lk = ok(lock(tiny(), &data, None, topts(1024)))?;
    let cap = ok(parse(&lk.capsule, true))?;
    let tail = lk.capsule[cap.off..].to_vec();
    let edges = [0u64, 1, 2, 3, 1023, 1024, 1025, CAP_T, CAP_T + 1, CAP_LSEG, CAP_LSEG + 1, u32::MAX as u64, u64::MAX];
    let rv = || if rand_below(2) == 0 { *pick(&edges) } else { rand_u64() >> rand_below(64) };
    let rb = |b: &ByteBuf| {
        let mut v = b.to_vec();
        match rand_below(3) {
            0 => v = rand_vec(v.len()),
            1 => v.truncate(rand_below(v.len() as u64 + 1) as usize),
            _ => v.extend(rand_vec(1 + rand_below(8) as usize)),
        }
        ByteBuf::from(v)
    };
    let mut codes = BTreeMap::new();
    for _ in 0..n {
        let mut h = cap.h.clone();
        for _ in 0..1 + rand_below(3) {
            match rand_below(16) {
                0 => h.r.t = rv(),
                1 => h.r.m = rv() as u32,
                2 => h.r.bits = *pick(&[0, 1024, 2047, 2048, 3072, 4096, 8192]),
                3 => h.c.p = rv() as u32,
                4 => h.c.k = rv(),
                5 => h.c.l = Some((0..rand_below(5)).map(|_| rv()).collect()),
                6 => h.c.win = !h.c.win,
                7 => h.c.lmin = Some(rv()),
                8 => h.c.lmax = Some(rv()),
                9 => h.c.tb = Some(rv() as u32),
                10 => h.pay.chunk = rv() as u32,
                11 => h.salt = rb(&h.salt),
                12 => h.r.n = rb(&h.r.n),
                13 => h.c.cs = h.c.cs.iter().map(rb).collect(),
                14 => h.gate = Some(Gate { kind: pick(&["argon2id", "scrypt", ""]).to_string(), m_kib: rv() as u32, t: rv() as u32, p: rv() as u32 }),
                _ => h.r.hs = h.r.hs.iter().map(rb).collect(),
            }
        }
        if h == cap.h {
            continue;
        }
        let bytes = assemble(&h, &tail);
        let r = std::panic::catch_unwind(|| parse(&bytes, true).and_then(|cap| solve(cap, 2_000_000, 20_000)).and_then(|(s, k)| open(&s.cap, &k, None)));
        match r {
            Err(_) => return Err(format!("PANIC on header {h:?}")),
            Ok(Ok(_)) => return Err(format!("altered header opened: {h:?}")),
            Ok(Err(e)) => *codes.entry(format!("{:?}", e.code)).or_insert(0) += 1,
        }
    }
    Ok(format!("{n} headers with 1-3 random or boundary field values (0, 1, caps, cap + 1, 2^64 - 1, wrong lengths): no panic, none opened: {codes:?}"))
}

// ---------------------------------------------------------------- cryptanalytic statistics
fn t_differential(c: &Ctx) -> T {
    let n = if c.quick { 20_000 } else { 100_000 };
    let mut out = vec![];
    for &(word, bit) in &[(15usize, 31u32), (0, 0), (7, 16), (1, 31), (8, 0)] {
        let mut row = vec![];
        for steps in 1..=4u64 {
            let mut counts: HashMap<State, u32> = HashMap::with_capacity(n);
            for _ in 0..n {
                let mut a = rand_state();
                let mut b = a;
                b[word] ^= 1 << bit;
                for s in 0..steps {
                    mxr::step(&mut a, s);
                    mxr::step(&mut b, s);
                }
                *counts.entry(std::array::from_fn(|i| a[i] ^ b[i])).or_insert(0) += 1;
            }
            let maxm = counts.values().copied().max().unwrap_or(0);
            if steps >= 3 {
                ensure!(maxm == 1, "difference in x[{word}] bit {bit}: an output difference repeated {maxm} times after {steps} steps");
            }
            row.push(format!("{steps}:{maxm}"));
        }
        out.push(format!("x[{word}].{bit} -> {}", row.join(" ")));
    }
    Ok(format!("{n} pairs per input difference; most frequent output difference after 1/2/3/4 steps: {} (3+ steps: every output difference unique)", out.join("; ")))
}

fn t_linear(c: &Ctx) -> T {
    let ns = if c.quick { 1 << 14 } else { 1 << 16 };
    let mut rows = vec![];
    for steps in [2u64, 4] {
        let ins: Vec<State> = (0..ns).map(|_| rand_state()).collect();
        let outs: Vec<State> = ins
            .par_iter()
            .map(|x| {
                let mut y = *x;
                for s in 0..steps {
                    mxr::step(&mut y, s);
                }
                y
            })
            .collect();
        let bit = |s: &State, b: usize| (s[b / 32] >> (b % 32)) & 1;
        let masks: Vec<(Vec<usize>, Vec<usize>)> = (0..4096)
            .map(|_| {
                let w = 1 + rand_below(3) as usize;
                ((0..w).map(|_| rand_below(512) as usize).collect(), (0..w).map(|_| rand_below(512) as usize).collect())
            })
            .collect();
        let worst = masks
            .par_iter()
            .map(|(mi, mo)| {
                let agree = ins
                    .iter()
                    .zip(&outs)
                    .filter(|(x, y)| mi.iter().fold(0, |a, &b| a ^ bit(x, b)) == mo.iter().fold(0, |a, &b| a ^ bit(y, b)))
                    .count();
                (agree as f64 / ns as f64 - 0.5).abs()
            })
            .reduce(|| 0.0, f64::max);
        let limit = 5.0 * 0.5 / (ns as f64).sqrt();
        if steps == 4 {
            ensure!(worst < limit, "linear bias {worst:.4} after 4 steps (limit {limit:.4})");
        }
        rows.push(format!("{steps} steps: max |bias| {worst:.4} (noise limit {limit:.4})"));
    }
    Ok(format!("4096 random input/output parity masks of weight 1-3 over {ns} samples: {}", rows.join("; ")))
}

fn t_cube(c: &Ctx) -> T {
    let trials = if c.quick { 16 } else { 32 };
    let mut rows = vec![];
    for &dim in &[4usize, 8, 12] {
        let mut row = vec![];
        for &steps in &[1u64, 2, 3, 4, 6] {
            let res: Vec<State> = (0..trials)
                .into_par_iter()
                .map(|_| {
                    let base = rand_state();
                    let mut bits = HashSet::new();
                    while bits.len() < dim {
                        bits.insert(rand_below(512) as usize);
                    }
                    let bits: Vec<usize> = bits.into_iter().collect();
                    let mut acc = [0u32; 16];
                    for mask in 0u32..(1 << dim) {
                        let mut s = base;
                        for (j, &b) in bits.iter().enumerate() {
                            if mask >> j & 1 == 1 {
                                s[b / 32] ^= 1 << (b % 32);
                            }
                        }
                        for t in 0..steps {
                            mxr::step(&mut s, t);
                        }
                        for w in 0..16 {
                            acc[w] ^= s[w];
                        }
                    }
                    acc
                })
                .collect();
            let mut or = [0u32; 16];
            let mut ones = 0u64;
            for r in &res {
                for w in 0..16 {
                    or[w] |= r[w];
                    ones += r[w].count_ones() as u64;
                }
            }
            let zero: u32 = or.iter().map(|w| w.count_zeros()).sum();
            let dens = ones as f64 / (trials as f64 * 512.0);
            if steps >= 4 && dim >= 8 {
                ensure!(zero == 0 && (dens - 0.5).abs() < 0.06, "cube dim {dim}, {steps} steps: {zero} output bits always 0, density {dens:.3} (low algebraic degree)");
            }
            row.push(format!("{steps}st:{zero}/{dens:.2}"));
        }
        rows.push(format!("dim {dim}: {}", row.join(" ")));
    }
    Ok(format!("cube sums over {trials} random cubes (always-zero output bits / density; random = 0 / 0.50): {}", rows.join("; ")))
}

fn t_bit_avalanche(c: &Ctx) -> T {
    let trials = if c.quick { 40 } else { 200 };
    let means: Vec<(usize, f64, u32)> = (0..512usize)
        .into_par_iter()
        .map(|bit| {
            let (mut sum, mut min) = (0f64, 512u32);
            for _ in 0..trials {
                let mut a = rand_state();
                let mut b = a;
                b[bit / 32] ^= 1 << (bit % 32);
                for s in 0..3 {
                    mxr::step(&mut a, s);
                    mxr::step(&mut b, s);
                }
                let d: u32 = a.iter().zip(&b).map(|(x, y)| (x ^ y).count_ones()).sum();
                sum += d as f64;
                min = min.min(d);
            }
            (bit, sum / trials as f64, min)
        })
        .collect();
    let worst = means.iter().cloned().fold((0, 512.0, 512), |a, b| if b.1 < a.1 { b } else { a });
    let wmin = means.iter().map(|m| m.2).min().unwrap();
    ensure!(worst.1 > 245.0 && wmin > 150, "input bit {} spreads to only {:.1} bits after 3 steps (min {})", worst.0, worst.1, wmin);
    Ok(format!("every one of the 512 input bits, {trials} trials each: weakest bit (x[{}] bit {}) still changes {:.1} of 512 bits after 3 steps; worst single trial {}", worst.0 / 32, worst.0 % 32, worst.1, wmin))
}

/// MXR-512 at word width w (16 words), counter-free, for cycle census.
fn step_w(x: &mut [u32; 16], w: u32) {
    let m = if w == 32 { u32::MAX } else { (1u32 << w) - 1 };
    let rot = |v: u32, r: u32| {
        let r = r % w;
        if r == 0 {
            v & m
        } else {
            ((v << r) | (v >> (w - r))) & m
        }
    };
    let mut c = x[0];
    for i in 0..16 {
        let (k, l) = ((i + 1) & 15, (i + 8) & 15);
        c = (rot(x[k], RK[i]) ^ rot(x[l], (RK[i] + 16) & 31)).wrapping_mul(c | 1) & m;
        x[k] = c;
    }
}
fn brent(w: u32, cap: u64) -> Option<u64> {
    let m = (1u64 << w) - 1;
    let mut t: [u32; 16] = std::array::from_fn(|_| (rand_u64() & m) as u32);
    let mut h = t;
    step_w(&mut h, w);
    let (mut power, mut lam, mut steps) = (1u64, 1u64, 1u64);
    while t != h {
        if power == lam {
            t = h;
            power <<= 1;
            lam = 0;
        }
        step_w(&mut h, w);
        lam += 1;
        steps += 1;
        if steps > cap {
            return None;
        }
    }
    Some(lam)
}
fn t_census(c: &Ctx) -> T {
    let mut s32: [u32; 16] = rand_state();
    let mut r32 = s32;
    mxr::step(&mut r32, 0);
    step_w(&mut s32, 32);
    ensure!(s32 == r32, "generic-width step disagrees with MXR-512 at 32 bits");
    let (starts2, cap2) = if c.quick { (24u64, 1u64 << 23) } else { (64, 1 << 24) };
    let found2: Vec<u64> = (0..starts2).into_par_iter().filter_map(|_| brent(2, cap2)).collect();
    let (starts4, cap4) = if c.quick { (16u64, 1u64 << 21) } else { (32, 1 << 22) };
    let found4: Vec<u64> = (0..starts4).into_par_iter().filter_map(|_| brent(4, cap4)).collect();
    // A random permutation of 2^32 states: P(cycle <= cap) = cap / 2^32 per start.
    let expect2 = starts2 as f64 * cap2 as f64 / 2f64.powi(32);
    ensure!((found2.len() as f64) <= expect2 * 4.0 + 4.0, "{} of {starts2} starts hit cycles under 2^{} at a 32-bit state (random would give ~{expect2:.1}): {found2:?}", found2.len(), cap2.trailing_zeros());
    ensure!(found4.is_empty(), "short cycles at a 64-bit state: {found4:?}");
    Ok(format!(
        "32-bit state (2-bit words): {} of {starts2} starts found a cycle under 2^{} (random permutation: ~{expect2:.2}); 64-bit state: {} of {starts4} under 2^{} (random: ~0)",
        found2.len(),
        cap2.trailing_zeros(),
        found4.len(),
        cap4.trailing_zeros()
    ))
}

// ---------------------------------------------------------------- arithmetic edges
fn t_mont_edges(_: &Ctx) -> T {
    let mut cases = 0;
    let one = BigUint::one();
    for bits in [2048u32, 3072, 4096] {
        let nl = bits as usize / 32;
        let top = &one << (bits - 1);
        let full = (&one << bits) - 1u32;
        let alt = from_limbs(&(0..nl).map(|i| if i % 2 == 0 { 0xFFFF_FFFF } else { 1 }).collect::<Vec<_>>()) | &top | &one;
        let mut low = vec![0u32; nl];
        low[0] = 0xFFFF_FFFF;
        low[nl - 1] = 0x8000_0000;
        let mods = vec![full.clone(), &top + 1u32, alt, from_limbs(&low), &full - (&one << (bits / 2)), from_be(&rand_vec(bits as usize / 8)) | &top | &one];
        for n in &mods {
            let r = (&one << bits) % n;
            let rinv = r.modinv(n).ok_or("no inverse")?;
            let xs = vec![BigUint::from(0u32), one.clone(), BigUint::from(2u32), n - 1u32, n - 2u32, r.clone(), (&r + n - 1u32) % n, n >> 1, from_be(&rand_vec(bits as usize / 8)) % n];
            for x in &xs {
                for t in [1u64, 2, 3, 17] {
                    let mut m = Mont::new(to_limbs(n, nl)).ok_or("even modulus")?;
                    m.set_x(&to_limbs(x, nl));
                    m.sqr(t);
                    let e = &one << t;
                    let want = x.modpow(&e, n) * rinv.modpow(&(&e - 1u32), n) % n;
                    ensure!(from_limbs(&m.get_x()) == want, "{bits}-bit edge modulus, t = {t}: Montgomery result differs");
                    cases += 1;
                }
            }
        }
    }
    Ok(format!("{cases} edge cases (moduli 2^b-1, 2^(b-1)+1, alternating limbs, all-ones low limb, 2^b-2^(b/2)-1, random; values 0, 1, 2, N-1, N-2, R, R-1, N/2, random) all equal num-bigint"))
}

fn t_counters(_: &Ctx) -> T {
    let s = rand_state();
    for pos0 in [(1u64 << 32) - 100, (1u64 << 44) - 100, u64::MAX - 50] {
        let mut a = s;
        mxr::run(&mut a, pos0, 200);
        let mut b = s;
        for i in 0..200 {
            mxr::step(&mut b, pos0.wrapping_add(i));
        }
        ensure!(a == b, "run() differs from step() near position {pos0}");
    }
    let k = 1024u64;
    let pos0 = (1u64 << 32) - 3 * k;
    let target = (1u64 << 32) + k;
    let mut e = s;
    mxr::run(&mut e, pos0, target - pos0);
    let tg = mxr::tag(5, target, &e);
    let mut x = s;
    ensure!(mxr::find(&mut x, pos0, 10 * k, k, 5, tg, u64::MAX) == Some(target - pos0) && x == e, "window search across 2^32 missed");
    Ok("counters crossing 2^32, 2^44 and 2^64 wrap consistently; the hidden-window search finds an end just past 2^32".into())
}

fn t_max_segments(c: &Ctx) -> T {
    let p = if c.quick { 16384 } else { CAP_P };
    let mut out = vec![];
    for win in [false, true] {
        let plan = if win { Plan { p, k: 2, win: true, lmin: 2, lmax: 6, tb: 64, ..tiny() } } else { Plan { p, l: vec![1; p as usize], ..tiny() } };
        let t0 = now_ms();
        let lk = ok(lock(plan, b"max segments", None, topts(1024)))?;
        let hl = u32::from_be_bytes(lk.capsule[4..8].try_into().unwrap()) as usize;
        let t1 = now_ms();
        let cap = ok(parse(&lk.capsule, true))?;
        let (s, k) = ok(solve(cap, u64::MAX, u64::MAX))?;
        ensure!(k == lk.k_time && ok(open(&s.cap, &k, None))? == b"max segments", "wrong result");
        out.push(format!("{} mode: header {:.2} MB, lock {:.1} s, solve {:.1} s", if win { "window" } else { "fixed" }, hl as f64 / 1e6, (t1 - t0) / 1000.0, (now_ms() - t1) / 1000.0));
    }
    Ok(format!("{p} segments (the cap): {}", out.join("; ")))
}

// ---------------------------------------------------------------- resource bombs
fn with_timeout<R: Send + 'static>(ms: u64, f: impl FnOnce() -> R + Send + 'static) -> Option<R> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_millis(ms)).ok()
}
fn find_bytes(h: &[u8], pat: &[u8]) -> Option<usize> {
    h.windows(pat.len()).position(|w| w == pat)
}
fn t_bombs(_: &Ctx) -> T {
    let lk = ok(lock(tiny(), b"b", None, topts(1024)))?;
    let cap = ok(parse(&lk.capsule, true))?;
    let hb = encode(&cap.h);
    let tail = lk.capsule[cap.off..].to_vec();
    let salt = find_bytes(&hb, &[0x64, b's', b'a', b'l', b't', 0x58, 0x20]).ok_or("salt not found")? + 5;
    let cs = find_bytes(&hb, &[0x62, b'c', b's', 0x82]).ok_or("cs not found")? + 3;
    let big = |hdr: u8| [vec![hdr], (1u64 << 40).to_be_bytes().to_vec()].concat();
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("byte string claiming 1 TiB", [&hb[..salt], &big(0x5b)[..], &hb[salt + 2..]].concat()),
        ("array claiming 2^40 items", [&hb[..cs], &big(0x9b)[..], &hb[cs + 1..]].concat()),
        ("map claiming 2^40 entries", [&big(0xbb)[..], &hb[1..]].concat()),
        ("200,000 nested arrays", [&hb[..salt], &vec![0x81u8; 200_000][..]].concat()),
        ("indefinite-length byte string of 4 MiB in 1-byte pieces", [&hb[..salt], &[0x5f], &[0x41, 0x00].repeat(2_000_000)[..], &[0xff], &hb[salt + 34..]].concat()),
        ("4 MiB of random bytes", rand_vec(4 << 20)),
        ("4 MiB of 0x9f (nested indefinite arrays)", vec![0x9f; 4 << 20]),
        ("4 MiB of 0xa1 (nested maps)", vec![0xa1; 4 << 20]),
        ("empty header", vec![]),
    ];
    cases.push(("header length field larger than the file", vec![]));
    let mut out = vec![];
    for (name, h) in cases {
        let mut bytes = [b"TLH2".as_slice(), &(h.len() as u32).to_be_bytes(), &h, &tail].concat();
        if name.starts_with("header length") {
            bytes = [b"TLH2".as_slice(), &u32::MAX.to_be_bytes(), &hb, &tail].concat();
        }
        let t0 = now_ms();
        match with_timeout(5000, move || parse(&bytes, true).map(|_| ()).map_err(|e| e.code)) {
            None => return Err(format!("'{name}': the parser did not return within 5 s")),
            Some(Ok(())) => return Err(format!("'{name}' was accepted")),
            Some(Err(code)) => out.push(format!("{name}: {code:?} in {:.0} ms", now_ms() - t0)),
        }
    }
    // Password hashing cost is capped: the worst allowed gate must stay bounded.
    let lim = Gate { kind: GATE_KIND.into(), m_kib: GATE_MAX_KIB, t: 10, p: 4 };
    let mut h = cap.h.clone();
    h.gate = Some(lim.clone());
    ensure!(validate(&h, false).is_ok(), "the maximum gate should be valid");
    h.gate = Some(Gate { m_kib: GATE_MAX_KIB + 1, ..lim });
    ensure!(validate(&h, false).is_err(), "a gate above the memory cap was accepted");
    out.push(format!("password hashing capped at {} MiB", GATE_MAX_KIB / 1024));
    Ok(out.join("; "))
}

// ---------------------------------------------------------------- planner and audit
fn t_plan_fuzz(c: &Ctx) -> T {
    let n = if c.quick { 5_000 } else { 50_000 };
    let rf = || -> f64 {
        match rand_below(10) {
            0 => f64::NAN,
            1 => f64::INFINITY,
            2 => -1.0,
            3 => 0.0,
            4 => 1e300,
            5 => (rand_u64() % 1000) as f64 * 1e-6,
            _ => (rand_u64() % 10_000_000_000) as f64 / 1000.0,
        }
    };
    let (good, built) = (AtomicU64::new(0), AtomicU64::new(0));
    (0..n).into_par_iter().try_for_each(|_| -> std::result::Result<(), String> {
        let mut i = PlanInput::new(1.0);
        i.seconds = rf();
        if rand_below(3) == 0 {
            i.margin = rf();
        }
        if rand_below(3) == 0 {
            i.lock_budget = rf();
        }
        i.p = match rand_below(5) {
            0 => 0,
            1 => u32::MAX,
            _ => rand_below(70_000) as u32,
        };
        i.bits = *pick(&[2048, 3072, 4096, 1024, 0, 5000]);
        i.k = match rand_below(5) {
            0 => 0,
            1 => 3,
            2 => 1 << 40,
            _ => 1 << rand_below(31),
        };
        let valid = rand_below(10) < 7;
        if valid {
            i.k = 1 << (10 + rand_below(21));
            i.bits = *pick(&[2048, 3072, 4096]);
            i.p = rand_below(60_001) as u32;
        }
        i.mode = pick(&["honest", "floor", if valid { "floor" } else { "x" }]).to_string();
        i.tier = pick(&["everyday", "determined", "extreme", if valid { "extreme" } else { "nope" }]).to_string();
        i.receiver = Some(pick(&["phone-low-chrome", "x86-desktop-fast-native", "mac-m2-chrome", if valid { "phone-mid-chrome" } else { "zzz" }]).to_string());
        i.sender = Some(pick(&["phone-gpu", "rtx5090", "laptop-gpu", "cpu-1-core", if valid { "cpu-8-cores" } else { "q" }]).to_string());
        if rand_below(4) == 0 {
            i.window = Some([rf(), rf()]);
        }
        if rand_below(6) == 0 {
            i.receiver_speed = Some(Device { name: "x".into(), lane_c: rf(), lane_r: rf(), src: String::new() });
        }
        let r = std::panic::catch_unwind(|| plan(&i)).map_err(|_| format!("planner PANICKED on {i:?}"))?;
        if let Ok(o) = r {
            good.fetch_add(1, Relaxed);
            let p = &o.plan;
            let pr = &o.predicted.receiver;
            if !(pr.total[0].is_finite() && pr.total[0] > 0.0 && pr.total[1] >= pr.total[0]) {
                return Err(format!("bad prediction {pr:?} for {i:?}"));
            }
            // Every plan must be lockable under the real (non-test) rules.
            if p.p <= 2048 || rand_below(50) == 0 {
                LockJob::new(p.clone(), LockOpts::default()).map_err(|e| format!("planner produced an unlockable plan ({e}) for {i:?}"))?;
                built.fetch_add(1, Relaxed);
            }
        }
        Ok(())
    })?;
    Ok(format!("{n} random planner inputs (NaN, infinity, negative, zero, 1e300, bad sizes, unknown names, reversed windows): no panic; {} accepted, every accepted plan valid and lockable ({} lock jobs built)", good.load(Relaxed), built.load(Relaxed)))
}

fn t_audit(_: &Ctx) -> T {
    let rx = Device { name: "x".into(), lane_c: 50e6, lane_r: 120e3, src: String::new() };
    let mut i = PlanInput::new(3600.0);
    i.receiver_speed = Some(rx.clone());
    let o = ok(plan(&i))?;
    let lk = ok(lock(Plan { p: 8, l: vec![1000; 8], ..o.plan.clone() }, b"a", None, topts(1024)))?;
    let mut h = ok(parse(&lk.capsule, true))?.h;
    h.cal = Some(Cal { d: 3600, tier: "everyday".into(), mode: "honest".into() });
    h.c.l = Some(vec![1u64 << 40; 8]);
    let a = audit(&h, &rx);
    ensure!(a.understated, "a capsule claiming 1 hour but needing {:.0} s was not flagged", a.honest_seconds[0]);
    h.c.l = Some(vec![(3600.0 * 50e6 / 8.0) as u64; 8]);
    h.r.t = (3600.0 * 120e3 * 0.9) as u64;
    let b = audit(&h, &rx);
    ensure!(!b.understated, "an honest capsule was flagged: {b:?}");
    Ok(format!("a note claiming 1 hour on a capsule needing {:.1} days is flagged; an honest note passes ({:.0} s computed)", a.honest_seconds[0] / 86400.0, b.honest_seconds[0]))
}

// ---------------------------------------------------------------- passwords, commitment, streaming
fn t_passwords(_: &Ctx) -> T {
    let nfc = "café Ångström 한국어 ﬁ";
    let nfd: String = nfc.nfd().collect();
    ensure!(nfc.as_bytes() != nfd.as_bytes(), "test needs different byte forms");
    let cases: Vec<(String, String)> = vec![
        (nfd.clone(), nfc.to_string()),
        (nfc.to_string(), nfd.clone()),
        ("🔒🔑🗝️ family".into(), "🔒🔑🗝️ family".into()),
        ("a\u{0}b".into(), "a\u{0}b".into()),
        ("x".repeat(10_000), "x".repeat(10_000)),
        ("\u{202e}gnp.exe".into(), "\u{202e}gnp.exe".into()),
    ];
    for (lockpw, openpw) in &cases {
        let lk = ok(lock(tiny(), b"pw", Some(lockpw), topts(1024)))?;
        let cap = ok(parse(&lk.capsule, true))?;
        let (s, k) = ok(solve(cap, u64::MAX, u64::MAX))?;
        ensure!(ok(open(&s.cap, &k, Some(openpw)))? == b"pw", "password {openpw:?} failed");
        ensure!(matches!(open(&s.cap, &k, Some(&format!("{openpw}x"))), Err(e) if e.code == Code::Auth), "a wrong password was accepted");
    }
    Ok("NFD-typed passwords open NFC-locked capsules and vice versa; emoji, NUL, 10,000-character and RTL-override passwords work; near-miss passwords fail".into())
}

fn t_commit(_: &Ctx) -> T {
    let data = rand_vec(5 << 20);
    let lk = ok(lock(tiny(), &data, Some("right"), topts(1 << 20)))?;
    let cap = ok(parse(&lk.capsule, true))?;
    let (s, k) = ok(solve(cap, u64::MAX, u64::MAX))?;
    let t0 = now_ms();
    ensure!(ok(open(&s.cap, &k, Some("right")))? == data, "right password failed");
    let right = now_ms() - t0;
    let t1 = now_ms();
    ensure!(matches!(open(&s.cap, &k, Some("wrong")), Err(e) if e.code == Code::Auth), "wrong password accepted");
    let wrong = now_ms() - t1;
    ensure!(wrong < right, "a wrong password was not stopped at the commitment ({wrong:.1} ms vs {right:.1} ms)");
    let mut bad = lk.capsule.clone();
    bad[s.cap.off + 7] ^= 1;
    let cb = ok(parse(&bad, true))?;
    ensure!(matches!(open(&cb, &k, Some("right")), Err(e) if e.code == Code::Auth), "an altered commitment was accepted");
    Ok(format!("a wrong password is rejected by the key commitment before any chunk is decrypted ({wrong:.1} ms vs {right:.1} ms to open 5 MiB); an altered commitment is rejected"))
}

fn t_streaming(_: &Ctx) -> T {
    let mut n = 0;
    for len in [0usize, 1, 1023, 1024, 1025, 2048, 4096, 4097, 100_000] {
        let job = ok(LockJob::new(tiny(), topts(1024)))?;
        let ends = job.ends_cpu();
        let s = ok(job.seal(&ends, None))?;
        let data = rand_vec(len);
        let mut e1 = ok(Encryptor::new(&s, Vec::new()))?;
        ok(e1.write_all(&data))?;
        let a = ok(e1.finish())?;
        let mut e2 = ok(Encryptor::new(&s, Vec::new()))?;
        let mut i = 0;
        while i < len {
            let step = (1 + rand_below(3000) as usize).min(len - i);
            ok(e2.write_all(&data[i..i + step]))?;
            i += step;
        }
        let b = ok(e2.finish())?;
        ensure!(a == b, "{len} bytes: writing in pieces changed the capsule");
        let cap = ok(parse(&a, true))?;
        let mut d = ok(Decryptor::new(&cap, &s.k_time, None, &a[cap.off..]))?;
        let mut got = vec![];
        let mut buf = vec![0u8; 1 + rand_below(700) as usize];
        loop {
            let r = ok(d.read(&mut buf))?;
            if r == 0 {
                break;
            }
            got.extend_from_slice(&buf[..r]);
        }
        ensure!(got == data, "{len} bytes: streaming read differs");
        n += 1;
    }
    Ok(format!("{n} sizes around chunk boundaries: writing in random pieces gives byte-identical capsules; reading in random small buffers gives the exact payload"))
}

fn t_parallel_solve(_: &Ctx) -> T {
    for plan in [Plan { p: 5, l: vec![20_000; 5], t: 5000, m: 7, ..tiny() }, Plan { p: 4, win: true, k: 1024, lmin: 2048, lmax: 8192, ..tiny() }] {
        let lk = ok(lock(plan, b"par", None, topts(1024)))?;
        let cap = ok(parse(&lk.capsule, true))?;
        ensure!(ok(solve_parallel(&cap))? == lk.k_time, "parallel solve gave a different key");
    }
    Ok("both lanes on two threads give the same key as the sequential solver (fixed and window modes)".into())
}

// ---------------------------------------------------------------- files and archives
#[derive(PartialEq, Debug)]
struct FileInfo {
    size: u64,
    sha: [u8; 32],
    mode: u32,
    mtime: i64,
}
#[derive(Default)]
struct Manifest {
    files: BTreeMap<String, FileInfo>,
    dirs: BTreeSet<String>,
    links: usize,
}
fn manifest(root: &Path) -> std::io::Result<Manifest> {
    use std::os::unix::fs::MetadataExt;
    let mut m = Manifest::default();
    fn walk(p: &Path, rel: &str, m: &mut Manifest) -> std::io::Result<()> {
        let md = fs::symlink_metadata(p)?;
        if md.file_type().is_symlink() {
            m.links += 1;
        } else if md.is_dir() {
            m.dirs.insert(rel.to_string());
            let mut kids: Vec<_> = fs::read_dir(p)?.collect::<std::io::Result<_>>()?;
            kids.sort_by_key(|e| e.file_name());
            for k in kids {
                walk(&k.path(), &format!("{rel}/{}", k.file_name().to_string_lossy()), m)?;
            }
        } else if md.is_file() {
            let mut h = Sha256::new();
            let mut f = fs::File::open(p)?;
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            m.files.insert(rel.to_string(), FileInfo { size: md.len(), sha: h.finalize().into(), mode: md.mode() & 0o777, mtime: md.mtime() });
        }
        Ok(())
    }
    walk(root, "", &mut m)?;
    Ok(m)
}
fn roundtrip(item: &Path, work: &Path, pw: Option<&str>) -> std::result::Result<(u64, u64, usize, f64, f64), String> {
    let cap = work.join("c.untyl");
    let out = work.join("out");
    let t0 = now_ms();
    let lr = files::lock_path(item, &cap, tiny(), topts(1 << 20), pw).map_err(|e| format!("{}: lock: {e}", item.display()))?;
    let t1 = now_ms();
    files::open_path(&cap, &out, pw, true, &Limits::default()).map_err(|e| format!("{}: open: {e}", item.display()))?;
    let t2 = now_ms();
    let a = manifest(item).map_err(|e| e.to_string())?;
    let b = manifest(&out.join(item.file_name().unwrap())).map_err(|e| e.to_string())?;
    if a.files != b.files {
        let diff: Vec<&String> = a.files.keys().filter(|k| a.files.get(*k) != b.files.get(*k)).take(5).collect();
        return Err(format!("{}: files differ after the round trip: {diff:?} (and {} vs {} files)", item.display(), a.files.len(), b.files.len()));
    }
    if a.dirs != b.dirs {
        return Err(format!("{}: folders differ", item.display()));
    }
    if b.links != 0 || lr.pack.skipped.len() != a.links {
        return Err(format!("{}: links not handled as expected ({} links, {} skipped)", item.display(), a.links, lr.pack.skipped.len()));
    }
    fs::remove_dir_all(work).map_err(|e| e.to_string())?;
    let bytes: u64 = a.files.values().map(|f| f.size).sum();
    Ok((a.files.len() as u64, bytes, a.links, (t1 - t0) / 1000.0, (t2 - t1) / 1000.0))
}
fn t_corpus(c: &Ctx) -> T {
    let root = match &c.corpus {
        Some(r) => r.clone(),
        None => return Ok("skipped: no --corpus folder given".into()),
    };
    let mut items: Vec<PathBuf> = ok(fs::read_dir(&root))?.filter_map(|e| e.ok().map(|e| e.path())).collect();
    items.sort();
    // every regular file under sys/ as its own capsule too
    if let Ok(rd) = fs::read_dir(root.join("sys")) {
        let mut more: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_file()).collect();
        more.sort();
        items.extend(more);
    }
    let rows: Vec<String> = items
        .par_iter()
        .enumerate()
        .map(|(i, item)| {
            let work = c.tmp.join(format!("corpus-{i}"));
            let _ = fs::remove_dir_all(&work);
            fs::create_dir_all(&work).map_err(|e| e.to_string())?;
            let pw = if i % 3 == 0 { Some("Tr0ub4dor & 3") } else { None };
            let (n, bytes, links, tl, to) = roundtrip(item, &work, pw)?;
            Ok(format!("{} ({n} files, {:.1} MB, {links} links skipped; lock {:.1} s, open {:.1} s)", item.file_name().unwrap().to_string_lossy(), bytes as f64 / 1e6, tl, to))
        })
        .collect::<std::result::Result<_, String>>()?;
    Ok(format!("{} items byte-exact with modes and timestamps: {}", rows.len(), rows.join("; ")))
}

fn raw_entry(out: &mut Vec<u8>, name: &[u8], kind: u8, data: &[u8], link: &[u8], mode: u32, size: Option<u64>) {
    let mut h = tar::Header::new_old();
    {
        let o = h.as_old_mut();
        let n = name.len().min(100);
        o.name[..n].copy_from_slice(&name[..n]);
        let l = link.len().min(100);
        o.linkname[..l].copy_from_slice(&link[..l]);
    }
    h.set_mode(mode);
    h.set_size(size.unwrap_or(data.len() as u64));
    h.set_mtime(0);
    h.set_entry_type(tar::EntryType::new(kind));
    h.set_cksum();
    out.extend_from_slice(h.as_bytes());
    out.extend_from_slice(data);
    out.resize(out.len() + (512 - data.len() % 512) % 512, 0);
}
fn pax(key: &str, val: &str) -> Vec<u8> {
    let body = format!("{key}={val}\n");
    let mut len = body.len() + 2;
    while format!("{len} {body}").len() != len {
        len += 1;
    }
    format!("{len} {body}").into_bytes()
}
fn t_hostile_archives(c: &Ctx) -> T {
    let base = c.tmp.join("hostile");
    let _ = fs::remove_dir_all(&base);
    ok(fs::create_dir_all(&base))?;
    let abs = base.join("ABS-evil.txt");
    let f = |name: &str| {
        let mut v = vec![];
        raw_entry(&mut v, name.as_bytes(), b'0', b"evil", b"", 0o644, None);
        v
    };
    let end = |mut v: Vec<u8>| {
        v.extend_from_slice(&[0u8; 1024]);
        v
    };
    let mut cases: Vec<(String, Vec<u8>)> = vec![];
    for name in ["../evil.txt", "a/../../evil.txt", "./../evil.txt", "", "/", ".", "..", "a/./../../evil.txt", "a/b/../../../evil.txt"] {
        cases.push((format!("path {name:?}"), end(f(name))));
    }
    cases.push(("absolute path".into(), end(f(&abs.to_string_lossy()))));
    let mut v = vec![];
    raw_entry(&mut v, b"link", b'2', b"", base.to_string_lossy().as_bytes(), 0o777, None);
    raw_entry(&mut v, b"link/evil.txt", b'0', b"evil", b"", 0o644, None);
    cases.push(("symlink pointing out, then a file through it".into(), end(v)));
    let mut v = vec![];
    raw_entry(&mut v, b"hl", b'1', b"", b"/etc/passwd", 0o644, None);
    cases.push(("hardlink to /etc/passwd".into(), end(v)));
    for (k, n) in [(b'3', "character device"), (b'4', "block device"), (b'6', "FIFO"), (b'S', "GNU sparse file"), (b'g', "PAX global header"), (b'V', "volume label"), (b'Z', "unknown type")] {
        let mut v = vec![];
        raw_entry(&mut v, b"dev", k, b"", b"", 0o644, None);
        cases.push((n.to_string(), end(v)));
    }
    cases.push(("duplicate file names".into(), end([f("dup.txt"), f("dup.txt")].concat())));
    let mut v = f("x");
    raw_entry(&mut v, b"x/", b'5', b"", b"", 0o755, None);
    cases.push(("file then folder with the same name".into(), end(v)));
    let mut v = vec![];
    raw_entry(&mut v, b"y/", b'5', b"", b"", 0o755, None);
    v.extend(f("y"));
    cases.push(("folder then file with the same name".into(), end(v)));
    cases.push(("NFC and NFD forms of one name".into(), end([f("caf\u{e9}.txt"), f("cafe\u{301}.txt")].concat())));
    let mut v = vec![];
    raw_entry(&mut v, b"././@LongLink", b'L', b"../longevil.txt\0", b"", 0o644, None);
    v.extend(f("placeholder"));
    cases.push(("GNU long name escaping the folder".into(), end(v)));
    let mut v = vec![];
    raw_entry(&mut v, b"pax", b'x', &pax("path", "../paxevil.txt"), b"", 0o644, None);
    v.extend(f("placeholder2"));
    cases.push(("PAX path escaping the folder".into(), end(v)));
    let mut v = vec![];
    raw_entry(&mut v, b"pax", b'x', &pax("linkpath", "/etc"), b"", 0o644, None);
    raw_entry(&mut v, b"l2", b'2', b"", b"x", 0o777, None);
    cases.push(("PAX link path".into(), end(v)));
    let mut v = vec![];
    raw_entry(&mut v, b"huge", b'0', &vec![7u8; 1000], b"", 0o644, Some(1 << 40));
    cases.push(("entry claiming 1 TiB, data cut short".into(), v));
    let deep: String = std::iter::repeat_n("d/", 300).collect::<String>() + "f";
    let mut v = vec![];
    raw_entry(&mut v, b"././@LongLink", b'L', format!("{deep}\0").as_bytes(), b"", 0o644, None);
    v.extend(f("placeholder3"));
    cases.push(("path 300 folders deep".into(), end(v)));
    let mut v = vec![];
    raw_entry(&mut v, b"././@LongLink", b'L', format!("{}\0", "n".repeat(300)).as_bytes(), b"", 0o644, None);
    v.extend(f("placeholder4"));
    cases.push(("a 300-byte name".into(), end(v)));
    cases.push(("random bytes".into(), rand_vec(5000)));
    cases.push(("truncated header block".into(), f("ok.txt")[..300].to_vec()));
    let mut results = vec![];
    for (i, (name, tarb)) in cases.iter().enumerate() {
        let dir = base.join(format!("case{i}"));
        ok(fs::create_dir_all(&dir))?;
        let capf = dir.join("c.untyl");
        let lk = ok(lock(tiny(), tarb, None, topts(1024)))?;
        ok(fs::write(&capf, &lk.capsule))?;
        let r = files::open_path(&capf, &dir.join("out"), None, true, &Limits::default());
        match r {
            Ok(_) => return Err(format!("'{name}' was extracted")),
            Err(e) => results.push(format!("{:?}", e.code)),
        }
        let left: Vec<String> = ok(fs::read_dir(&dir))?.filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned())).collect();
        ensure!(left == ["c.untyl"], "'{name}': left files behind: {left:?}");
    }
    ensure!(!abs.exists(), "a file was written through an absolute path");
    let mut evil = vec![];
    for e in walk_all(&base) {
        let n = e.file_name().unwrap().to_string_lossy().to_lowercase();
        if n.contains("evil") || n.starts_with("dev") || n == "hl" || n == "link" {
            evil.push(e.display().to_string());
        }
    }
    ensure!(evil.is_empty(), "files escaped or were planted: {evil:?}");
    // setuid/setgid bits are stripped from accepted files
    let mut v = vec![];
    raw_entry(&mut v, b"suid", b'0', b"#!/bin/sh\n", b"", 0o6755, None);
    let lk = ok(lock(tiny(), &[v, vec![0u8; 1024]].concat(), None, topts(1024)))?;
    let dir = base.join("suid");
    ok(fs::create_dir_all(&dir))?;
    ok(fs::write(dir.join("c.untyl"), &lk.capsule))?;
    ok(files::open_path(&dir.join("c.untyl"), &dir.join("out"), None, true, &Limits::default()))?;
    let mode = ok(fs::metadata(dir.join("out/suid")))?.permissions().mode() & 0o7777;
    ensure!(mode == 0o755, "setuid/setgid not stripped (mode {mode:o})");
    // On Unix a backslash is an ordinary character: "a\\..\\..\\x" must become one file inside the target.
    let lk = ok(lock(tiny(), &end(f("a\\..\\..\\x.txt")), None, topts(1024)))?;
    let dir = base.join("backslash");
    ok(fs::create_dir_all(&dir))?;
    ok(fs::write(dir.join("c.untyl"), &lk.capsule))?;
    ok(files::open_path(&dir.join("c.untyl"), &dir.join("out"), None, true, &Limits::default()))?;
    let inside: Vec<String> = ok(fs::read_dir(dir.join("out")))?.filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned())).collect();
    ensure!(inside == ["a\\..\\..\\x.txt"], "backslash name not kept as one literal file: {inside:?}");
    // entry and size limits
    let many: Vec<u8> = (0..101).flat_map(|i| f(&format!("f{i}"))).chain(std::iter::repeat_n(0u8, 1024)).collect();
    ensure!(archive::unpack(&many[..], &base.join("lim1"), &Limits { max_entries: 100, ..Default::default() }).is_err(), "entry limit ignored");
    let big = end({
        let mut v = vec![];
        raw_entry(&mut v, b"big", b'0', &vec![1u8; 5000], b"", 0o644, None);
        v
    });
    ensure!(archive::unpack(&big[..], &base.join("lim2"), &Limits { max_bytes: 4096, ..Default::default() }).is_err(), "size limit ignored");
    let mut codes = BTreeMap::new();
    for r in &results {
        *codes.entry(r.clone()).or_insert(0) += 1;
    }
    Ok(format!("{} hostile archives inside capsules refused with nothing left behind ({codes:?}); setuid/setgid stripped; entry and size limits enforced", cases.len()))
}
/// Anything `lock` accepts must open again byte-exact; anything it cannot guarantee it refuses.
fn t_lock_open_consistency(c: &Ctx) -> T {
    let base = c.tmp.join("consistency");
    let _ = fs::remove_dir_all(&base);
    let mk = |rel: &str, data: &[u8]| -> std::io::Result<()> {
        let p = base.join("src").join(rel);
        fs::create_dir_all(p.parent().unwrap())?;
        fs::write(p, data)
    };
    ok(mk("t/back\\slash.txt", b"1"))?;
    ok(mk("t/.\\..\\looks-like-escape.txt", b"2"))?;
    ok(mk("t/trailing-dot.", b"3"))?;
    ok(mk("t/trailing-space ", b"4"))?;
    ok(mk("t/CON.txt", b"5"))?;
    ok(mk("t/x:y?z*.txt", b"6"))?;
    ok(mk(&("t/".to_string() + &"é".repeat(127)), b"7"))?;
    ok(mk(&(std::iter::repeat_n("d", 250).collect::<Vec<_>>().join("/") + "/ok.txt"), b"8"))?;
    let src = base.join("src");
    ok(fs::create_dir_all(base.join("w1")))?;
    let r = roundtrip(&src, &base.join("w1"), None);
    ensure!(r.is_ok(), "a tree we can lock did not open again: {r:?}");
    // 300 levels deep: allowed by macOS, beyond the extraction limit, so lock must refuse.
    let deep = base.join("deep");
    let mut p = deep.clone();
    for _ in 0..300 {
        p.push("d");
    }
    ok(fs::create_dir_all(&p))?;
    ok(fs::write(p.join("f"), b"x"))?;
    let out = base.join("deep.untyl");
    match files::lock_path(&deep, &out, tiny(), topts(1024), None) {
        Ok(_) => return Err("a 300-level tree was locked even though it could not be opened again".into()),
        Err(e) => ensure!(e.code == Code::Param && !out.exists(), "deep tree: unexpected {e}"),
    }
    // A top-level symbolic link is followed, not stored as an empty capsule.
    let link = base.join("link-to-src");
    ok(std::os::unix::fs::symlink(&src, &link))?;
    let lr = ok(files::lock_path(&link, &base.join("link.untyl"), tiny(), topts(1024), None))?;
    ensure!(lr.pack.files == 8, "locking a link stored {} files instead of 8", lr.pack.files);
    Ok("backslashes, fake escapes, trailing dots and spaces, Windows device names, :?* names, 254-byte names and 250-level paths lock and open byte-exact; a 300-level tree is refused at lock time; a top-level link is followed".into())
}

fn walk_all(p: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    if let Ok(rd) = fs::read_dir(p) {
        for e in rd.flatten() {
            let path = e.path();
            out.push(path.clone());
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                out.extend(walk_all(&path));
            }
        }
    }
    out
}

fn t_tamper_files(c: &Ctx) -> T {
    let src = c.tmp.join("tamper-src");
    let _ = fs::remove_dir_all(&src);
    ok(fs::create_dir_all(src.join("sub")))?;
    ok(fs::write(src.join("a.bin"), rand_vec(300_000)))?;
    ok(fs::write(src.join("sub/b.txt"), b"hello"))?;
    let capf = c.tmp.join("tamper.untyl");
    let _ = fs::remove_file(&capf);
    ok(files::lock_path(&src, &capf, tiny(), topts(4096), None))?;
    let orig = ok(fs::read(&capf))?;
    let n = if c.quick { 40 } else { 150 };
    let mut codes = BTreeMap::new();
    for i in 0..n {
        let (kind, m) = mutate(&orig);
        if m == orig {
            continue;
        }
        let dir = c.tmp.join(format!("tamper-{i}"));
        let _ = fs::remove_dir_all(&dir);
        ok(fs::create_dir_all(&dir))?;
        ok(fs::write(dir.join("c.untyl"), &m))?;
        match files::open_path(&dir.join("c.untyl"), &dir.join("out"), None, true, &Limits::default()) {
            Ok(_) => return Err(format!("a '{kind}' mutation of a folder capsule was extracted")),
            Err(e) => *codes.entry(format!("{:?}", e.code)).or_insert(0) += 1,
        }
        let left: Vec<String> = ok(fs::read_dir(&dir))?.filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned())).collect();
        ensure!(left == ["c.untyl"], "a '{kind}' mutation left partial output: {left:?}");
        let _ = fs::remove_dir_all(&dir);
    }
    Ok(format!("{n} random mutations of a folder capsule on disk: none extracted, no partial output left: {codes:?}"))
}

// ---------------------------------------------------------------- calibration robustness
fn t_cores(c: &Ctx) -> T {
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let secs = if c.quick { 0.5 } else { 1.5 };
    let speeds: Vec<f64> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..threads).map(|_| s.spawn(move || measure_c(secs))).collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let (mn, mx) = speeds.iter().fold((f64::MAX, 0f64), |a, &b| (a.0.min(b), a.1.max(b)));
    let windows: Vec<f64> = (0..if c.quick { 5 } else { 15 }).map(|_| measure_c(1.0)).collect();
    let (wmn, wmx) = windows.iter().fold((f64::MAX, 0f64), |a, &b| (a.0.min(b), a.1.max(b)));
    ensure!(mn > 0.0, "a core made no progress");
    Ok(format!(
        "{threads} threads at once: slowest core {:.1} M steps/s, fastest {:.1} (ratio {:.2}); one thread over {} one-second windows: {:.1}-{:.1} M steps/s (drift {:.1}%)",
        mn / 1e6,
        mx / 1e6,
        mx / mn,
        windows.len(),
        wmn / 1e6,
        wmx / 1e6,
        (wmx / wmn - 1.0) * 100.0
    ))
}

pub fn list() -> Vec<(&'static str, fn(&Ctx) -> T)> {
    vec![
        ("chaos: random capsules, slicing, checkpoints and faults", t_chaos as fn(&Ctx) -> T),
        ("corruption: random mutations of capsules never open", t_corrupt),
        ("fuzz: structure-aware header values", t_header_fuzz),
        ("crypto: differential trails die within 3 steps", t_differential),
        ("crypto: no linear bias after 4 steps", t_linear),
        ("crypto: cube sums (algebraic degree)", t_cube),
        ("crypto: every input bit avalanches", t_bit_avalanche),
        ("crypto: reduced-width cycle census", t_census),
        ("arithmetic: Montgomery edge moduli and values", t_mont_edges),
        ("arithmetic: extreme counters", t_counters),
        ("limits: maximum number of segments", t_max_segments),
        ("limits: header and password-hash bombs", t_bombs),
        ("planner: random and hostile inputs", t_plan_fuzz),
        ("audit: a lying calibration note is caught", t_audit),
        ("passwords: Unicode forms and odd passwords", t_passwords),
        ("payload: key commitment", t_commit),
        ("payload: streaming equals in-memory", t_streaming),
        ("solver: lanes in parallel threads", t_parallel_solve),
        ("files: real files and folders, byte-exact", t_corpus),
        ("files: hostile archives inside capsules", t_hostile_archives),
        ("files: corrupted folder capsules on disk", t_tamper_files),
        ("files: anything we can lock, we can open", t_lock_open_consistency),
        ("calibration: cores at once and sustained speed", t_cores),
    ]
}

pub fn run(filter: &str, quick: bool, corpus: Option<PathBuf>, tmp: PathBuf, log: &mut dyn FnMut(&TestResult)) -> Vec<TestResult> {
    let ctx = Ctx { quick, corpus, tmp };
    let _ = fs::create_dir_all(&ctx.tmp);
    let mut out = vec![];
    for (name, f) in list() {
        if !filter.is_empty() && !name.contains(filter) {
            continue;
        }
        let t0 = now_ms();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&ctx))).unwrap_or_else(|p| {
            let m = p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()));
            Err(format!("PANIC: {}", m.unwrap_or_default()))
        });
        let res = match r {
            Ok(d) => TestResult { name: name.into(), ok: true, ms: now_ms() - t0, detail: d },
            Err(e) => TestResult { name: name.into(), ok: false, ms: now_ms() - t0, detail: e },
        };
        log(&res);
        out.push(res);
    }
    out
}
