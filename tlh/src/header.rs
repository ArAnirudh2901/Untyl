//! Capsule header: strict, canonical CBOR (ALGORITHM.md §3.8). Unknown fields, duplicate keys,
//! non-minimal encodings and trailing bytes are all rejected (decode, re-encode, compare).
use crate::util::{error, fail, Code, Result};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

pub const FMT: &str = "TLH-2";
pub const VER: u32 = 1;
pub const SUITE: u32 = 1;
pub const PAY_ALG: &str = "XC20P-STREAM";
pub const GATE_KIND: &str = "argon2id";

pub const CAP_P: u32 = 65536;
pub const CAP_LSEG: u64 = 1 << 44;
pub const CAP_T: u64 = 1 << 52;
pub const CAP_M: u32 = 1024;
pub const CAP_HEADER: usize = 4 << 20;
pub const CHUNK_MIN: u32 = 1024;
pub const CHUNK_MAX: u32 = 16 << 20;
pub const GATE_MAX_KIB: u32 = 262_144; // 256 MiB: a hostile capsule must not exhaust a phone's memory

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub fmt: String,
    pub ver: u32,
    pub suite: u32,
    pub salt: ByteBuf,
    pub c: LaneC,
    pub r: LaneR,
    pub gate: Option<Gate>,
    pub pay: Pay,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cal: Option<Cal>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LaneC {
    pub p: u32,
    pub k: u64,
    pub win: bool,
    pub s1: ByteBuf,
    pub cs: Vec<ByteBuf>,
    pub kcv: ByteBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l: Option<Vec<u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lmin: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lmax: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<ByteBuf>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tb: Option<u32>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LaneR {
    pub bits: u32,
    pub n: ByteBuf,
    pub sr: ByteBuf,
    pub t: u64,
    pub m: u32,
    pub hs: Vec<ByteBuf>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Gate {
    pub kind: String,
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Pay {
    pub alg: String,
    pub chunk: u32,
}

/// Informational: how the capsule was calibrated (bound into the header hash).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Cal {
    pub d: u64,
    pub tier: String,
    pub mode: String,
}

pub fn encode(h: &Header) -> Vec<u8> {
    let mut v = Vec::new();
    ciborium::into_writer(h, &mut v).expect("CBOR encode");
    v
}

pub fn decode(b: &[u8]) -> Result<Header> {
    let h: Header = ciborium::from_reader(b).map_err(|e| error(Code::Format, format!("header is not valid: {e}")))?;
    if encode(&h) != b {
        return fail(Code::Format, "header is not in canonical form");
    }
    Ok(h)
}

fn len_is(b: &[u8], n: usize, what: &str) -> Result<()> {
    if b.len() != n {
        return fail(Code::Format, format!("{what} must be {n} bytes"));
    }
    Ok(())
}

/// Structural checks. `test` relaxes a few limits for fast tests (never for real capsules).
pub fn validate(h: &Header, test: bool) -> Result<()> {
    use Code::*;
    if h.fmt != FMT || h.ver != VER {
        return fail(Format, "unknown format or version");
    }
    if h.suite != SUITE {
        return fail(Param, "unknown algorithm suite");
    }
    len_is(&h.salt, 32, "salt")?;

    let c = &h.c;
    if c.p == 0 || c.p > CAP_P {
        return fail(Param, "number of segments out of range");
    }
    let kmin = if test { 2 } else { 1024 };
    if c.k < kmin || c.k > 1 << 30 || !c.k.is_power_of_two() {
        return fail(Param, "k must be a power of two between 1024 and 2^30");
    }
    len_is(&c.s1, 32, "s1")?;
    if c.cs.len() != c.p as usize - 1 {
        return fail(Format, "need one sealed seed per segment after the first");
    }
    for x in &c.cs {
        len_is(x, 48, "sealed seed")?;
    }
    len_is(&c.kcv, 16, "kcv")?;
    if !c.win {
        if c.lmin.is_some() || c.lmax.is_some() || c.tags.is_some() || c.tb.is_some() {
            return fail(Format, "fixed mode carries window fields");
        }
        let l = c.l.as_ref().ok_or_else(|| error(Format, "missing segment lengths"))?;
        if l.len() != c.p as usize {
            return fail(Format, "need one length per segment");
        }
        if l.iter().any(|&v| v == 0 || v > CAP_LSEG) {
            return fail(Param, "segment length out of range");
        }
    } else {
        if c.l.is_some() {
            return fail(Format, "window mode carries segment lengths");
        }
        let (lmin, lmax) = match (c.lmin, c.lmax) {
            (Some(a), Some(b)) => (a, b),
            _ => return fail(Format, "missing window bounds"),
        };
        if lmin < c.k || lmax < lmin || lmax > CAP_LSEG || lmin % c.k != 0 || lmax % c.k != 0 {
            return fail(Param, "window bounds out of range");
        }
        let tags = c.tags.as_ref().ok_or_else(|| error(Format, "missing tags"))?;
        if tags.len() != c.p as usize {
            return fail(Format, "need one tag per segment");
        }
        for t in tags {
            len_is(t, 8, "tag")?;
        }
        if let Some(tb) = c.tb {
            if !test {
                return fail(Param, "shortened tags are for tests only");
            }
            if tb == 0 || tb > 64 {
                return fail(Param, "tag bits out of range");
            }
        }
    }

    let r = &h.r;
    if ![2048, 3072, 4096].contains(&r.bits) {
        return fail(Param, "N must be 2048, 3072 or 4096 bits");
    }
    len_is(&r.n, r.bits as usize / 8, "N")?;
    len_is(&r.sr, 32, "sR")?;
    if r.t == 0 || r.t > CAP_T {
        return fail(Param, "t out of range");
    }
    if r.m == 0 || r.m > CAP_M || r.m as u64 > r.t {
        return fail(Param, "milestone count out of range");
    }
    if r.hs.len() != r.m as usize {
        return fail(Format, "need one hash per milestone");
    }
    for x in &r.hs {
        len_is(x, 16, "milestone hash")?;
    }

    if let Some(g) = &h.gate {
        let mmin = if test { 8 } else { 19456 };
        if g.kind != GATE_KIND || g.m_kib < mmin || g.m_kib > GATE_MAX_KIB || g.t == 0 || g.t > 10 || g.p == 0 || g.p > 4 {
            return fail(Param, "password-hash parameters out of range");
        }
    }
    if h.pay.alg != PAY_ALG {
        return fail(Param, "unknown payload algorithm");
    }
    if h.pay.chunk < CHUNK_MIN || h.pay.chunk > CHUNK_MAX {
        return fail(Param, "payload chunking out of range");
    }
    if let Some(cal) = &h.cal {
        if cal.tier.len() > 32 || cal.mode.len() > 16 {
            return fail(Format, "calibration note too long");
        }
    }
    Ok(())
}
