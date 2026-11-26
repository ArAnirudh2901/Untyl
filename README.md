# Untyl

Locked until it is time. Untyl seals files and folders so they open only after a chosen time,
fully offline, using the TLH-2 time-lock algorithm (two independent lanes ANDed together:
MXR-512 sequential chains and RSW repeated squaring), with optional password gate and expiry design.

- Algorithm: [ALGORITHM.md](ALGORITHM.md) · Expiry: [EXPIRY.md](EXPIRY.md) · Hardware TimeKey: [HARDWARE.md](HARDWARE.md) · Design: [DESIGN.md](DESIGN.md)
- Testing (attack suite, fuzzing, crash and disk tests, cross-platform matrix): [TESTING.md](TESTING.md)
- Code: `untyl/` (Rust core, native CLI `tlh`, WebAssembly + WebGPU web build); `core/` C reference kernel (test oracle)

Status: research prototype. External cryptanalysis is still required before any security claim.

## Build and test

```
cd tlh
cargo build --release
./target/release/untyl selftest            # 23 correctness tests
./target/release/untyl brutal --quick      # attack suite
tests/systest.sh <work-dir> <corpus-dir> # crash, disk and volume tests
wasm-pack build --target web --release   # browser build; then serve and open web/index.html
```
