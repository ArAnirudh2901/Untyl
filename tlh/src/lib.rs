//! TLH-2 core (ALGORITHM.md). A time-lock capsule ANDs two lanes:
//! - lane C: linked MXR-512 chains (post-quantum, small hardware gap, GPU-parallel lock);
//! - lane R: RSW repeated squaring (instant lock, classical safety net).
//!
//! Also here: the HKDF combiner, the XChaCha20-Poly1305 STREAM payload, a strict canonical-CBOR
//! header, the calibration planner, and a self-test suite that runs natively and in the browser.
pub mod bign;
pub mod calib;
pub mod capsule;
pub mod header;
pub mod mont;
pub mod mxr;
pub mod selftest;
pub mod util;
#[cfg(target_arch = "wasm32")]
pub mod wasm;
#[cfg(not(target_arch = "wasm32"))]
pub mod archive;
#[cfg(all(unix, not(target_arch = "wasm32")))]
pub mod brutal;
#[cfg(not(target_arch = "wasm32"))]
pub mod files;
