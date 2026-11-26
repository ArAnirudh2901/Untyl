//! Montgomery squaring for lane R (RSW). 64-bit CPUs use 64-bit limbs with 128-bit products;
//! 32-bit CPUs and WebAssembly use 32-bit limbs with 64-bit products. R = 2^bits either way, so both
//! give bit-identical results (checked against the C kernel, num-bigint and across platforms).

#[cfg(target_pointer_width = "64")]
type Limb = u64;
#[cfg(target_pointer_width = "64")]
type Wide = u128;
#[cfg(not(target_pointer_width = "64"))]
type Limb = u32;
#[cfg(not(target_pointer_width = "64"))]
type Wide = u64;
const LB: u32 = Limb::BITS;
const PER: usize = (LB / 32) as usize; // u32 words per limb

pub struct Mont {
    n: Vec<Limb>,
    n0: Limb,
    t: Vec<Limb>,
    x: Vec<Limb>,
    words: usize,
}

fn pack(w: &[u32]) -> Vec<Limb> {
    w.chunks(PER).map(|c| c.iter().enumerate().fold(0 as Limb, |a, (i, &v)| a | ((v as Limb) << (32 * i)))).collect()
}

impl Mont {
    /// `n`: modulus as little-endian u32 words; must be odd, with a word count divisible by
    /// the limb size (2048/3072/4096-bit moduli always are).
    pub fn new(n: Vec<u32>) -> Option<Mont> {
        if n.is_empty() || n[0] & 1 == 0 || n.len() % PER != 0 {
            return None;
        }
        let words = n.len();
        let n = pack(&n);
        let mut inv = n[0];
        for _ in 0..6 {
            inv = inv.wrapping_mul((2 as Limb).wrapping_sub(n[0].wrapping_mul(inv))); // N0^-1 mod 2^LB
        }
        let len = n.len();
        Some(Mont { n0: inv.wrapping_neg(), t: vec![0; len + 2], x: vec![0; len], n, words })
    }

    /// The working value (Montgomery domain) as little-endian u32 words.
    pub fn get_x(&self) -> Vec<u32> {
        self.x.iter().flat_map(|&l| (0..PER).map(move |i| (l >> (32 * i)) as u32)).take(self.words).collect()
    }
    pub fn set_x(&mut self, w: &[u32]) {
        let mut v = w.to_vec();
        v.resize(self.words, 0);
        self.x = pack(&v);
    }
    /// Flips one bit of the working value (fault-injection tests).
    pub fn flip_bit(&mut self, word: usize, bit: u32) {
        self.x[word / PER] ^= (1 as Limb) << (32 * (word % PER) as u32 + bit);
    }

    /// x = x^(2^times) in the Montgomery domain (each step: x = x^2 * R^-1 mod N).
    pub fn sqr(&mut self, times: u64) {
        for _ in 0..times {
            self.sqr_once();
        }
    }

    #[inline(never)] // a separate function lets browser engines tier it up between calls
    fn sqr_once(&mut self) {
        let n = self.n.len();
        let n0 = self.n0;
        let t = &mut self.t[..n + 2];
        let a = &self.x[..n];
        let nn = &self.n[..n];
        t.fill(0);
        for i in 0..n {
            let bi = a[i] as Wide;
            let mut c: Wide = 0;
            for j in 0..n {
                let s = t[j] as Wide + a[j] as Wide * bi + c;
                t[j] = s as Limb;
                c = s >> LB;
            }
            let s = t[n] as Wide + c;
            t[n] = s as Limb;
            t[n + 1] = (s >> LB) as Limb;
            let m = t[0].wrapping_mul(n0) as Wide;
            let s = t[0] as Wide + m * nn[0] as Wide;
            let mut c = s >> LB;
            for j in 1..n {
                let s = t[j] as Wide + m * nn[j] as Wide + c;
                t[j - 1] = s as Limb;
                c = s >> LB;
            }
            let s = t[n] as Wide + c;
            t[n - 1] = s as Limb;
            t[n] = t[n + 1].wrapping_add((s >> LB) as Limb);
        }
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
            let mut b: Limb = 0;
            for j in 0..n {
                let (d1, o1) = t[j].overflowing_sub(nn[j]);
                let (d2, o2) = d1.overflowing_sub(b);
                self.x[j] = d2;
                b = (o1 | o2) as Limb;
            }
        } else {
            self.x[..n].copy_from_slice(&t[..n]);
        }
    }
}
