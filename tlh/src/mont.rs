//! Montgomery squaring for lane R (RSW). 32-bit limbs with 64-bit products: native speed in
//! WebAssembly, portable everywhere. Checked against the C kernel and num-bigint by the self-tests.

pub struct Mont {
    n: Vec<u32>,
    n0: u32,
    t: Vec<u32>,
    /// The working value, little-endian limbs, in the Montgomery domain (x·R mod N).
    pub x: Vec<u32>,
}

impl Mont {
    /// `n`: modulus limbs, little-endian. Returns None if n is empty or even.
    pub fn new(n: Vec<u32>) -> Option<Mont> {
        if n.is_empty() || n[0] & 1 == 0 {
            return None;
        }
        let mut inv = n[0];
        for _ in 0..5 {
            inv = inv.wrapping_mul(2u32.wrapping_sub(n[0].wrapping_mul(inv))); // N0^-1 mod 2^32
        }
        let len = n.len();
        Some(Mont { n0: inv.wrapping_neg(), t: vec![0; len + 2], x: vec![0; len], n })
    }

    /// x = x^(2^times) in the Montgomery domain (each step: x = x^2 · R^-1 mod N).
    pub fn sqr(&mut self, times: u64) {
        for _ in 0..times {
            self.sqr_once();
        }
    }

    fn sqr_once(&mut self) {
        let n = self.n.len();
        let n0 = self.n0;
        let t = &mut self.t[..n + 2];
        let a = &self.x[..n];
        let nn = &self.n[..n];
        t.fill(0);
        for i in 0..n {
            let bi = a[i] as u64;
            let mut c: u64 = 0;
            for j in 0..n {
                let s = t[j] as u64 + a[j] as u64 * bi + c;
                t[j] = s as u32;
                c = s >> 32;
            }
            let s = t[n] as u64 + c;
            t[n] = s as u32;
            t[n + 1] = (s >> 32) as u32;
            let m = t[0].wrapping_mul(n0) as u64;
            let s = t[0] as u64 + m * nn[0] as u64;
            let mut c = s >> 32;
            for j in 1..n {
                let s = t[j] as u64 + m * nn[j] as u64 + c;
                t[j - 1] = s as u32;
                c = s >> 32;
            }
            let s = t[n] as u64 + c;
            t[n - 1] = s as u32;
            t[n] = t[n + 1].wrapping_add((s >> 32) as u32);
        }
        // Result < 2N: subtract N once if needed.
        let mut ge = t[n] != 0;
        if !ge {
            ge = true;
            for j in (0..n).rev() {
                if t[j] != nn[j] {
                    ge = t[j] > nn[j];
                    break;
                }
            }
        }
        if ge {
            let mut b = 0u64;
            for j in 0..n {
                let d = (t[j] as u64).wrapping_sub(nn[j] as u64).wrapping_sub(b);
                self.x[j] = d as u32;
                b = d >> 63;
            }
        } else {
            self.x[..n].copy_from_slice(&t[..n]);
        }
    }
}
