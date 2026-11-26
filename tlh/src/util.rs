//! Shared helpers: errors, randomness, SHA-256, HKDF, XChaCha20-Poly1305, a monotonic clock.
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use std::fmt;

/// Error classes. Every rejection a receiver can see maps to one of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Code {
    /// Not a capsule, malformed or non-canonical header, wrong length.
    Format,
    /// Parameters out of range, weak or hostile modulus.
    Param,
    /// A lane C check failed: corrupted or tampered capsule.
    Corrupt,
    /// Lane R milestone checks keep failing: unreliable device or corrupted capsule.
    Fault,
    /// Checkpoint unreadable or from another capsule.
    Ckpt,
    /// Payload authentication failed: wrong key or password, or corrupted payload.
    Auth,
    /// A password is required.
    Gate,
    /// The caller's work budget ran out.
    Budget,
    /// File system error.
    Io,
    /// The archive inside the capsule tried something unsafe (path escape, link, device...).
    Unsafe,
}

#[derive(Debug, Clone)]
pub struct Error {
    pub code: Code,
    pub msg: String,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.msg)
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;
pub fn fail<T>(code: Code, msg: impl Into<String>) -> Result<T> {
    Err(Error { code, msg: msg.into() })
}
pub fn error(code: Code, msg: impl Into<String>) -> Error {
    Error { code, msg: msg.into() }
}

pub fn rand_fill(b: &mut [u8]) {
    getrandom::getrandom(b).expect("system random source failed");
}
pub fn rand32() -> [u8; 32] {
    let mut b = [0u8; 32];
    rand_fill(&mut b);
    b
}
pub fn rand_vec(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    rand_fill(&mut b);
    b
}
pub fn rand_u64() -> u64 {
    let mut b = [0u8; 8];
    rand_fill(&mut b);
    u64::from_le_bytes(b)
}
/// Uniform in [0, n). Panics if n == 0.
pub fn rand_below(n: u64) -> u64 {
    let zone = u64::MAX - u64::MAX % n;
    loop {
        let r = rand_u64();
        if r < zone {
            return r % n;
        }
    }
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
pub fn hkdf_into(ikm: &[u8], salt: &[u8], info: &[&[u8]], out: &mut [u8]) {
    let info = info.concat();
    Hkdf::<Sha256>::new(Some(salt), ikm).expand(&info, out).expect("HKDF output too long");
}
pub fn hkdf32(ikm: &[u8], salt: &[u8], info: &[&[u8]]) -> [u8; 32] {
    let mut o = [0u8; 32];
    hkdf_into(ikm, salt, info, &mut o);
    o
}
pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(XNonce::from_slice(nonce), Payload { msg: pt, aad })
        .expect("AEAD encrypt")
}
pub fn aead_open(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    XChaCha20Poly1305::new(Key::from_slice(key)).decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad }).ok()
}
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Milliseconds from an arbitrary start, monotonic.
#[cfg(not(target_arch = "wasm32"))]
pub fn now_ms() -> f64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static T0: OnceLock<Instant> = OnceLock::new();
    T0.get_or_init(Instant::now).elapsed().as_secs_f64() * 1000.0
}
#[cfg(target_arch = "wasm32")]
pub fn now_ms() -> f64 {
    use wasm_bindgen::JsCast;
    let g = js_sys::global();
    if let Ok(p) = js_sys::Reflect::get(&g, &"performance".into()) {
        if let Ok(f) = js_sys::Reflect::get(&p, &"now".into()) {
            if let Ok(f) = f.dyn_into::<js_sys::Function>() {
                if let Some(v) = f.call0(&p).ok().and_then(|v| v.as_f64()) {
                    return v;
                }
            }
        }
    }
    js_sys::Date::now()
}
