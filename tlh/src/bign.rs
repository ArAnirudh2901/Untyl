//! Big-integer helpers for lane R: conversions, prime generation, modulus and base checks.
use crate::util::{fail, rand_vec, Code, Result};
use num_bigint::BigUint;
use num_integer::Integer;
use num_traits::{One, Zero};
use std::sync::OnceLock;

pub fn from_be(b: &[u8]) -> BigUint {
    BigUint::from_bytes_be(b)
}
/// Fixed-length big-endian encoding. Caller guarantees x fits.
pub fn to_be(x: &BigUint, len: usize) -> Vec<u8> {
    let b = x.to_bytes_be();
    let b = if x.is_zero() { vec![] } else { b };
    assert!(b.len() <= len, "integer does not fit");
    let mut o = vec![0u8; len - b.len()];
    o.extend_from_slice(&b);
    o
}
pub fn to_limbs(x: &BigUint, n: usize) -> Vec<u32> {
    let mut d = x.to_u32_digits();
    d.resize(n, 0);
    d
}
pub fn from_limbs(l: &[u32]) -> BigUint {
    BigUint::new(l.to_vec())
}

pub fn small_primes() -> &'static [u32] {
    static P: OnceLock<Vec<u32>> = OnceLock::new();
    P.get_or_init(|| {
        let n = 20000usize;
        let mut comp = vec![false; n + 1];
        let mut out = vec![];
        for i in 2..=n {
            if !comp[i] {
                out.push(i as u32);
                let mut j = i * i;
                while j <= n {
                    comp[j] = true;
                    j += i;
                }
            }
        }
        out
    })
}
/// Product of all primes below 20,000.
pub fn primorial() -> &'static BigUint {
    static P: OnceLock<BigUint> = OnceLock::new();
    P.get_or_init(|| small_primes().iter().fold(BigUint::one(), |a, &p| a * p))
}

/// Miller–Rabin with random bases (after trial division).
pub fn is_probable_prime(n: &BigUint, rounds: u32) -> bool {
    let two = BigUint::from(2u32);
    if n < &two {
        return false;
    }
    for &p in small_primes().iter().take(300) {
        if *n == BigUint::from(p) {
            return true;
        }
        if (n % p).is_zero() {
            return false;
        }
    }
    let one = BigUint::one();
    let nm1 = n - &one;
    let s = nm1.trailing_zeros().unwrap_or(0);
    let d = &nm1 >> s;
    let bytes = (n.bits() as usize).div_ceil(8) + 8;
    'outer: for _ in 0..rounds {
        let a = BigUint::from_bytes_le(&rand_vec(bytes)) % (n - 3u32) + &two;
        let mut x = a.modpow(&d, n);
        if x == one || x == nm1 {
            continue;
        }
        for _ in 1..s {
            x = &x * &x % n;
            if x == nm1 {
                continue 'outer;
            }
        }
        return false;
    }
    true
}

/// Random prime with exactly `bits` bits and its top two bits set (so p·q has 2·bits bits).
pub fn gen_prime(bits: u64) -> BigUint {
    let sieve = &small_primes()[1..2000];
    loop {
        let mut c = BigUint::from_bytes_be(&rand_vec(bits.div_ceil(8) as usize)) % (BigUint::one() << bits);
        c |= BigUint::from(3u32) << (bits - 2);
        c |= BigUint::one();
        let rems: Vec<u32> = sieve.iter().map(|&p| (&c % p).to_u32_digits().first().copied().unwrap_or(0)).collect();
        let mut delta = 0u32;
        while delta < 40000 {
            if rems.iter().zip(sieve).all(|(&r, &p)| (r + delta) % p != 0) {
                let cand = &c + delta;
                if cand.bits() != bits {
                    break;
                }
                if is_probable_prime(&cand, 12) {
                    return cand;
                }
            }
            delta += 2;
        }
    }
}

/// Rejects moduli that let anyone skip the squaring work, or that are malformed.
pub fn check_modulus(n: &BigUint, bits: u64) -> Result<()> {
    let bad = |m: &str| fail(Code::Param, m);
    if n.bits() != bits {
        return bad("N has the wrong size");
    }
    if n.is_even() {
        return bad("N is even");
    }
    if !n.gcd(primorial()).is_one() {
        return bad("N has a small factor");
    }
    let mut a = n.sqrt();
    if &a * &a == *n {
        return bad("N is a perfect square");
    }
    for _ in 0..64 {
        a += 1u32;
        let b2 = &a * &a - n;
        let b = b2.sqrt();
        if &b * &b == b2 {
            return bad("N's two factors are too close together (Fermat factoring)");
        }
    }
    if is_probable_prime(n, 4) {
        return bad("N is prime, so anyone could skip the work");
    }
    Ok(())
}

/// Rejects bases of low order or sharing a factor with N.
pub fn check_x(x: &BigUint, n: &BigUint) -> Result<()> {
    if x <= &BigUint::one() || *x == n - 1u32 {
        return fail(Code::Param, "x has low order");
    }
    if !x.gcd(n).is_one() {
        return fail(Code::Param, "x shares a factor with N");
    }
    Ok(())
}
