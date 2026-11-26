//! Calibration (ALGORITHM.md §3.9–§3.10): device speeds, attacker tiers, the planner, benchmarks.
//!
//! Units: lane_c = MXR-512 steps/s on one core; lane_r = 2048-bit squarings/s on one core
//! (other sizes scale by (2048/bits)^2.35, measured: 3072-bit is 2.6x and 4096-bit 5.2x slower). Senders: lock_thread = steps/s per parallel chain,
//! lock_total = steps/s in total. Every entry says whether it was measured or estimated.
use crate::bign::{from_be, to_limbs};
use crate::capsule::Plan;
use crate::header::{Cal, CAP_LSEG, CAP_T};
use crate::mont::Mont;
use crate::mxr;
use crate::util::*;
use num_bigint::BigUint;
use num_traits::One;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Device {
    pub name: String,
    pub lane_c: f64,
    pub lane_r: f64,
    pub src: String,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Sender {
    pub name: String,
    pub lock_thread: f64,
    pub lock_total: f64,
    pub src: String,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Tier {
    pub name: String,
    pub c: f64,
    pub r: f64,
    pub what: String,
}

fn dv(name: &str, c: f64, r: f64, src: &str) -> Device {
    Device { name: name.into(), lane_c: c, lane_r: r, src: src.into() }
}
fn sd(name: &str, th: f64, tot: f64, src: &str) -> Sender {
    Sender { name: name.into(), lock_thread: th, lock_total: tot, src: src.into() }
}
fn tr(name: &str, c: f64, r: f64, what: &str) -> Tier {
    Tier { name: name.into(), c, r, what: what.into() }
}

/// Honest receivers (our own code).
pub fn devices() -> Vec<Device> {
    vec![
        dv("mac-m2-native", 50e6, 0.59e6, "measured: Rust native (64-bit limbs), Apple M2, 2026-11-26"),
        dv("mac-m2-chrome", 50.1e6, 0.118e6, "measured: WebAssembly in Chrome 158, Apple M2, 2026-11-26"),
        dv("mac-m2-safari", 52.0e6, 0.117e6, "measured: WebAssembly in Safari 27.2, Apple M2, 2026-11-26"),
        dv("mac-m2-firefox", 53.6e6, 0.193e6, "measured: WebAssembly in Firefox 161, Apple M2, 2026-11-26"),
        dv("x86-desktop-fast-native", 89e6, 0.9e6, "estimate: 5.7 GHz, 4 cycles per multiply; 64-bit limbs"),
        dv("phone-flagship-chrome", 40e6, 0.09e6, "estimate: 3.3 GHz big core, WebAssembly"),
        dv("phone-mid-chrome", 28e6, 0.05e6, "estimate: 2.4 GHz core, WebAssembly"),
        dv("phone-low-chrome", 15e6, 0.02e6, "estimate: 2.0 GHz in-order core, WebAssembly"),
    ]
}
/// Sender lock hardware (lane C chains in parallel).
pub fn senders() -> Vec<Sender> {
    vec![
        sd("cpu-1-core", 28e6, 28e6, "estimate"),
        sd("cpu-8-cores", 50e6, 4e8, "estimate"),
        sd("phone-gpu", 2e6, 5e9, "estimate"),
        sd("laptop-gpu", 2.8e6, 6.5e9, "measured: WebGPU in Chrome 158, Apple M2 10-core GPU (saturates at ~8,192 chains)"),
        sd("rtx5090", 2e7, 6.7e11, "estimate from EtherDream's published GPU/CPU ratios"),
    ]
}
/// Attackers the floor is guaranteed against.
pub fn tiers() -> Vec<Tier> {
    vec![
        tr("everyday", 89e6, 1.8e6, "fastest desktop CPU, best native code (lane R: GMP-class, ~550 ns per squaring)"),
        tr("determined", 107e6, 28.6e6, "rented cloud FPGA (lane R ~35 ns per squaring; lane C no faster than a CPU, +20%)"),
        tr("extreme", 284e6, 66.7e6, "custom ASIC estimates (lane C ~3.5 ns per step; lane R ~15 ns per squaring)"),
    ]
}

fn find<T: Clone>(v: Vec<T>, name: &str, key: impl Fn(&T) -> &str, what: &str) -> Result<T> {
    v.iter().find(|x| key(x) == name).cloned().ok_or_else(|| error(Code::Param, format!("unknown {what} '{name}'")))
}

#[derive(Deserialize, Clone, Debug)]
pub struct PlanInput {
    pub seconds: f64,
    #[serde(default = "d_mode")]
    pub mode: String,
    #[serde(default = "d_tier")]
    pub tier: String,
    pub receiver: Option<String>,
    pub receiver_speed: Option<Device>,
    pub sender: Option<String>,
    pub sender_speed: Option<Sender>,
    #[serde(default = "d_p")]
    pub p: u32,
    #[serde(default = "d_bits")]
    pub bits: u32,
    #[serde(default = "d_margin")]
    pub margin: f64,
    #[serde(default = "d_budget")]
    pub lock_budget: f64,
    pub window: Option<[f64; 2]>,
    #[serde(default = "d_k")]
    pub k: u64,
}
fn d_mode() -> String {
    "honest".into()
}
fn d_tier() -> String {
    "everyday".into()
}
fn d_p() -> u32 {
    4096
}
fn d_bits() -> u32 {
    2048
}
fn d_margin() -> f64 {
    1.25
}
fn d_budget() -> f64 {
    600.0
}
fn d_k() -> u64 {
    65536
}
impl PlanInput {
    pub fn new(seconds: f64) -> PlanInput {
        serde_json::from_value(serde_json::json!({ "seconds": seconds })).unwrap()
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct Times {
    /// [shortest, longest] (they differ only for a hidden window).
    pub lane_c: [f64; 2],
    pub lane_r: f64,
    pub total: [f64; 2],
}
#[derive(Serialize, Clone, Debug)]
pub struct Floor {
    pub tier: String,
    /// Attacker must finish both lanes.
    pub both: f64,
    /// If someone finds a shortcut in MXR-512.
    pub if_lane_c_broken: f64,
    /// If a quantum computer breaks RSW.
    pub if_quantum: f64,
}
#[derive(Serialize, Clone, Debug)]
pub struct Prediction {
    pub receiver: Times,
    pub devices: Vec<(String, Times)>,
    pub floors: Vec<Floor>,
    pub lock_seconds: Vec<(String, f64)>,
    pub sender_lock_seconds: f64,
}
#[derive(Serialize, Clone, Debug)]
pub struct PlanOut {
    pub plan: Plan,
    pub capped: bool,
    pub warnings: Vec<String>,
    pub predicted: Prediction,
}

/// Lane R cost relative to 2048 bits (measured exponent 2.35).
pub fn rscale(bits: u32) -> f64 {
    (2048.0 / bits as f64).powf(2.35)
}

fn lock_rate(p: u32, s: &Sender) -> f64 {
    (p as f64 * s.lock_thread).min(s.lock_total)
}

pub fn plan(i: &PlanInput) -> Result<PlanOut> {
    if !(i.seconds.is_finite() && i.seconds > 0.0 && i.seconds <= 1e12) {
        return fail(Code::Param, "seconds must be positive (at most 10^12)");
    }
    if !(i.margin.is_finite() && (1.0..=100.0).contains(&i.margin)) {
        return fail(Code::Param, "margin must be between 1 and 100");
    }
    if !(i.lock_budget.is_finite() && i.lock_budget > 0.0) {
        return fail(Code::Param, "lock budget must be positive");
    }
    if !(1024..=1 << 30).contains(&i.k) {
        return fail(Code::Param, "k must be between 1024 and 2^30");
    }
    let rx = match (&i.receiver_speed, &i.receiver) {
        (Some(d), _) => d.clone(),
        (None, Some(n)) => find(devices(), n, |d| &d.name, "receiver")?,
        _ => find(devices(), "phone-mid-chrome", |d| &d.name, "receiver")?,
    };
    let tx = match (&i.sender_speed, &i.sender) {
        (Some(s), _) => s.clone(),
        (None, Some(n)) => find(senders(), n, |s| &s.name, "sender")?,
        _ => find(senders(), "laptop-gpu", |s| &s.name, "sender")?,
    };
    let at = find(tiers(), &i.tier, |t| &t.name, "tier")?;
    let sane = |v: f64| v.is_finite() && v > 0.0;
    if !(sane(rx.lane_c) && sane(rx.lane_r) && sane(tx.lock_thread) && sane(tx.lock_total)) {
        return fail(Code::Param, "device speeds must be positive");
    }
    if ![2048, 3072, 4096].contains(&i.bits) {
        return fail(Code::Param, "bits must be 2048, 3072 or 4096");
    }
    if !i.k.is_power_of_two() || i.k < 2 {
        return fail(Code::Param, "k must be a power of two");
    }
    let honest = match i.mode.as_str() {
        "honest" => true,
        "floor" => false,
        _ => return fail(Code::Param, "mode must be 'honest' or 'floor'"),
    };
    let sr = rscale(i.bits);
    let (hon_c, hon_r, att_c, att_r) = (rx.lane_c, rx.lane_r * sr, at.c, at.r * sr);
    let mut p = i.p.clamp(1, 60000);
    let wanted = if honest { i.seconds * hon_c } else { i.seconds * att_c * i.margin };
    let cap = i.lock_budget * lock_rate(p, &tx);
    let capped = wanted > cap && i.window.is_none();
    let lc = if capped { cap } else { wanted };
    p = p.min(lc.floor().max(1.0) as u32);
    let mut plan = Plan {
        p,
        k: i.k,
        win: false,
        l: vec![],
        lmin: 0,
        lmax: 0,
        tb: 64,
        t: 1,
        m: 1,
        bits: i.bits,
        cal: Some(Cal { d: i.seconds.round() as u64, tier: at.name.clone(), mode: i.mode.clone() }),
    };
    let sum_min = if let Some([a, b]) = i.window {
        if !(a.is_finite() && b.is_finite() && a > 0.0 && b >= a && b <= 1e12) {
            return fail(Code::Param, "window must be [shortest, longest] seconds");
        }
        let kf = i.k as f64;
        let to_l = |s: f64| ((s * hon_c / p as f64 / kf).round().max(1.0) * kf).min(CAP_LSEG as f64) as u64;
        plan.win = true;
        plan.lmin = to_l(a);
        plan.lmax = to_l(b).max(plan.lmin);
        (plan.lmin * p as u64) as f64
    } else {
        let lseg = (lc / p as f64).floor().clamp(1.0, CAP_LSEG as f64) as u64;
        plan.l = vec![lseg; p as usize];
        (lseg * p as u64) as f64
    };
    let honest_c = sum_min / hon_c;
    let t = match (honest, capped) {
        (true, true) => i.seconds * hon_r,
        (false, true) => i.seconds * att_r * i.margin,
        _ => honest_c * hon_r * 0.97,
    };
    plan.t = (t.round() as u64).clamp(1, CAP_T);
    // A milestone about every minute of honest work: fast fault detection and fine checkpoints.
    plan.m = ((plan.t as f64 / hon_r / 60.0).ceil() as u64).clamp(1, 1024.min(plan.t)) as u32;
    let mut warnings = vec![];
    if capped {
        warnings.push(format!(
            "lane C is limited by the sender's {:.0}-second lock budget; lane R carries the rest, so the floor against special hardware is lower",
            i.lock_budget
        ));
    }
    if plan.t == CAP_T {
        warnings.push("lane R reached its maximum length".into());
    }
    let predicted = predict(&plan, &rx, &tx);
    Ok(PlanOut { plan, capped, warnings, predicted })
}

fn times(plan: &Plan, d: &Device) -> Times {
    let sr = rscale(plan.bits);
    let (lo, hi) = if plan.win {
        ((plan.lmin * plan.p as u64) as f64, (plan.lmax * plan.p as u64) as f64)
    } else {
        let s = plan.l.iter().sum::<u64>() as f64;
        (s, s)
    };
    let c = [lo / d.lane_c, hi / d.lane_c];
    let r = plan.t as f64 / (d.lane_r * sr);
    Times { lane_c: c, lane_r: r, total: [c[0].max(r), c[1].max(r)] }
}

pub fn predict(plan: &Plan, rx: &Device, tx: &Sender) -> Prediction {
    let sr = rscale(plan.bits);
    let sum_lo = if plan.win { (plan.lmin * plan.p as u64) as f64 } else { plan.l.iter().sum::<u64>() as f64 };
    let sum_hi = if plan.win { (plan.lmax * plan.p as u64) as f64 } else { sum_lo };
    let floors = tiers()
        .into_iter()
        .map(|a| {
            let (c, r) = (sum_lo / a.c, plan.t as f64 / (a.r * sr));
            Floor { tier: a.name, both: c.max(r), if_lane_c_broken: r, if_quantum: c }
        })
        .collect();
    Prediction {
        receiver: times(plan, rx),
        devices: devices().iter().map(|d| (d.name.clone(), times(plan, d))).collect(),
        floors,
        lock_seconds: senders().iter().map(|s| (s.name.clone(), sum_hi / lock_rate(plan.p, s))).collect(),
        sender_lock_seconds: sum_hi / lock_rate(plan.p, tx),
    }
}

/// Measures this device's lane C speed (steps/s, one core).
pub fn measure_c(secs: f64) -> f64 {
    let mut s = mxr::from_bytes(&rand_vec(64));
    mxr::run(&mut s, 0, 1 << 16);
    let (mut done, mut n) = (0u64, 1u64 << 16);
    let t0 = now_ms();
    while now_ms() - t0 < secs * 1000.0 {
        mxr::run(&mut s, done, n);
        done += n;
        n = (n * 2).min(1 << 24);
    }
    let r = done as f64 / ((now_ms() - t0) / 1000.0);
    std::hint::black_box(s);
    r
}

/// Measures this device's lane R speed (squarings/s at `bits`, one core).
pub fn measure_r(secs: f64, bits: u32) -> f64 {
    let limbs = bits as usize / 32;
    let n = from_be(&rand_vec(bits as usize / 8)) | (BigUint::one() << (bits - 1)) | BigUint::one();
    let mut m = Mont::new(to_limbs(&n, limbs)).unwrap();
    m.set_x(&to_limbs(&(from_be(&rand_vec(bits as usize / 8)) % &n), limbs));
    m.sqr(32);
    let (mut done, mut q) = (0u64, 32u64);
    let t0 = now_ms();
    while now_ms() - t0 < secs * 1000.0 {
        m.sqr(q);
        done += q;
        q = (q * 2).min(1 << 14);
    }
    done as f64 / ((now_ms() - t0) / 1000.0)
}

#[derive(Serialize, Clone, Debug)]
pub struct Bench {
    pub lane_c_steps_s: f64,
    pub lane_r_sq_s: Vec<(u32, f64)>,
}
pub fn bench(secs: f64) -> Bench {
    Bench { lane_c_steps_s: measure_c(secs), lane_r_sq_s: [2048u32, 3072, 4096].iter().map(|&b| (b, measure_r(secs / 2.0, b))).collect() }
}

/// What a receiver can check before spending any compute: the real work in the header, the
/// time it will take here, and whether the sender's calibration note understates it.
#[derive(Serialize, Clone, Debug)]
pub struct Audit {
    pub lane_c_steps: [u64; 2],
    pub lane_r_squarings: u64,
    pub bits: u32,
    /// [shortest, longest] honest seconds on the given device.
    pub honest_seconds: [f64; 2],
    pub stated_seconds: Option<u64>,
    /// The note claims a much shorter wait than the parameters require.
    pub understated: bool,
    pub floors: Vec<Floor>,
}

pub fn audit(h: &crate::header::Header, rx: &Device) -> Audit {
    let p = h.c.p as u64;
    let (lo, hi) = match (&h.c.l, h.c.lmin, h.c.lmax) {
        (Some(l), _, _) => {
            let s = l.iter().sum::<u64>();
            (s, s)
        }
        (None, Some(a), Some(b)) => (a * p, b * p),
        _ => (0, 0),
    };
    let rs = rscale(h.r.bits);
    let r_s = h.r.t as f64 / (rx.lane_r * rs);
    let honest = [(lo as f64 / rx.lane_c).max(r_s), (hi as f64 / rx.lane_c).max(r_s)];
    let stated = h.cal.as_ref().map(|c| c.d);
    let understated = matches!(&h.cal, Some(c) if c.mode == "honest" && honest[0] > c.d as f64 * 1.5 + 60.0);
    let floors = tiers()
        .into_iter()
        .map(|a| {
            let (c, r) = (lo as f64 / a.c, h.r.t as f64 / (a.r * rs));
            Floor { tier: a.name, both: c.max(r), if_lane_c_broken: r, if_quantum: c }
        })
        .collect();
    Audit { lane_c_steps: [lo, hi], lane_r_squarings: h.r.t, bits: h.r.bits, honest_seconds: honest, stated_seconds: stated, understated, floors }
}
