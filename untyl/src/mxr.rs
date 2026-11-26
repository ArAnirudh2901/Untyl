//! MXR-512, the lane C step function (ALGORITHM.md §3.2): a permutation on 16 × u32.
//! One step injects the counter, then runs 16 strictly serial operations:
//!   c = (rotl(x[i+1], r_i) ^ rotl(x[i+8], r_i + 16)) * (c | 1);  x[i+1] = c
//! Only `| 1` and the multiply sit on the critical path. Full avalanche after 3 steps.
use crate::util::sha256;

pub type State = [u32; 16];
pub const RK: [u32; 16] = [5, 11, 17, 23, 29, 3, 9, 15, 21, 27, 1, 7, 13, 19, 25, 31];

macro_rules! op {
    ($x:ident, $c:ident, $i:literal, $r:literal) => {{
        let k = ($i + 1) & 15;
        let l = ($i + 8) & 15;
        $c = ($x[k].rotate_left($r) ^ $x[l].rotate_left(($r + 16) & 31)).wrapping_mul($c | 1);
        $x[k] = $c;
    }};
}

#[inline(always)]
pub fn step(x: &mut State, ctr: u64) {
    x[0] ^= ctr as u32;
    x[1] ^= (ctr >> 32) as u32;
    let mut c = x[0];
    op!(x, c, 0, 5);
    op!(x, c, 1, 11);
    op!(x, c, 2, 17);
    op!(x, c, 3, 23);
    op!(x, c, 4, 29);
    op!(x, c, 5, 3);
    op!(x, c, 6, 9);
    op!(x, c, 7, 15);
    op!(x, c, 8, 21);
    op!(x, c, 9, 27);
    op!(x, c, 10, 1);
    op!(x, c, 11, 7);
    op!(x, c, 12, 13);
    op!(x, c, 13, 19);
    op!(x, c, 14, 25);
    op!(x, c, 15, 31);
}

/// Runs n steps; step j uses counter pos0 + j (the position inside the segment).
/// Work is split into short blocks: browser engines that only switch to optimized code at a
/// function call (Firefox) then reach full speed within milliseconds.
pub fn run(x: &mut State, pos0: u64, n: u64) {
    const BLOCK: u64 = 1 << 14;
    let mut done = 0;
    while done < n {
        let k = (n - done).min(BLOCK);
        run_block(x, pos0.wrapping_add(done), k);
        done += k;
    }
}
#[inline(never)]
fn run_block(x: &mut State, pos0: u64, n: u64) {
    let mut s = *x;
    for i in 0..n {
        step(&mut s, pos0.wrapping_add(i));
    }
    *x = s;
}

/// Undoes one step (used by tests to prove the step is a permutation).
pub fn inverse_step(x: &mut State, ctr: u64) {
    for i in (0..16).rev() {
        let (k, l) = ((i + 1) & 15, (i + 8) & 15);
        let m = x[i] | 1;
        let mut iv = m;
        for _ in 0..5 {
            iv = iv.wrapping_mul(2u32.wrapping_sub(m.wrapping_mul(iv)));
        }
        let old = x[k].wrapping_mul(iv) ^ x[l].rotate_left((RK[i] + 16) & 31);
        x[k] = old.rotate_right(RK[i]);
    }
    x[0] ^= ctr as u32;
    x[1] ^= (ctr >> 32) as u32;
}

pub fn to_bytes(x: &State) -> [u8; 64] {
    let mut b = [0u8; 64];
    for (i, w) in x.iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    b
}
pub fn from_bytes(b: &[u8]) -> State {
    std::array::from_fn(|i| u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]))
}

/// tag = first 8 bytes (little-endian) of SHA-256("TLH2tag\0" || seg || pos || state).
pub fn tag(seg: u32, pos: u64, x: &State) -> u64 {
    let h = sha256(&[b"TLH2tag\0", &seg.to_le_bytes(), &pos.to_le_bytes(), &to_bytes(x)]);
    u64::from_le_bytes(h[..8].try_into().unwrap())
}

/// Hidden-window search: runs up to n steps from pos0. At every position that is a multiple of
/// k (a power of two) it compares (tag & mask) with `want`. Returns the steps taken at the first
/// match (state left there), or None after n steps.
pub fn find(x: &mut State, pos0: u64, n: u64, k: u64, seg: u32, want: u64, mask: u64) -> Option<u64> {
    let kmask = k - 1;
    let end = pos0 + n;
    let mut pos = pos0;
    let mut s = *x;
    while pos < end {
        let next = (pos | kmask) + 1;
        let stop = next.min(end);
        while pos < stop {
            step(&mut s, pos);
            pos += 1;
        }
        if pos == next && (tag(seg, pos, &s) & mask) == want {
            *x = s;
            return Some(pos - pos0);
        }
    }
    *x = s;
    None
}
