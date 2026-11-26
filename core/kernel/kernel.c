// TLH-2 kernel (prototype v0): the hot loops of the reference implementation.
//   - MXR-512 lane C steps (ALGORITHM.md §3.2) and the hidden-window tag search (§3.5)
//   - SHA-256 (FIPS 180-4), used for tags
//   - Montgomery squaring for lane R (RSW), 32-bit limbs, any size up to 4096 bits
// One source builds natively (tests, known-answer values) and to WebAssembly (emcc, standalone).
// From JavaScript, 64-bit arguments and results are BigInt.
#include <stdint.h>
#include <string.h>
#ifdef __EMSCRIPTEN__
#include <emscripten.h>
#define API EMSCRIPTEN_KEEPALIVE
#else
#define API
#endif

/* ---------------- SHA-256 ---------------- */
static const uint32_t K256[64] = {
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha_block(uint32_t h[8], const uint8_t *p) {
  uint32_t w[64];
  for (int i = 0; i < 16; i++)
    w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
  for (int i = 0; i < 64; i++) {
    uint32_t t1 = hh + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
    uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static void sha256(const uint8_t *m, uint32_t len, uint8_t out[32]) {
  uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  uint32_t i = 0;
  for (; i + 64 <= len; i += 64) sha_block(h, m + i);
  uint8_t blk[128];
  uint32_t r = len - i, tot = (r < 56) ? 64 : 128;
  memcpy(blk, m + i, r);
  blk[r] = 0x80;
  memset(blk + r + 1, 0, tot - r - 1);
  uint64_t bits = (uint64_t)len * 8;
  for (int j = 0; j < 8; j++) blk[tot - 1 - j] = (uint8_t)(bits >> (8 * j));
  sha_block(h, blk);
  if (tot == 128) sha_block(h, blk + 64);
  for (int j = 0; j < 8; j++) {
    out[4 * j] = (uint8_t)(h[j] >> 24); out[4 * j + 1] = (uint8_t)(h[j] >> 16);
    out[4 * j + 2] = (uint8_t)(h[j] >> 8); out[4 * j + 3] = (uint8_t)h[j];
  }
}

static uint8_t io_buf[1 << 16], out_buf[32];
API uint8_t *io_ptr(void) { return io_buf; }
API uint8_t *out_ptr(void) { return out_buf; }
API void k_sha256(uint32_t len) { sha256(io_buf, len > sizeof io_buf ? (uint32_t)sizeof io_buf : len, out_buf); }

/* ---------------- MXR-512 (lane C) ---------------- */
// One step: inject the counter, then one ring pass of 16 serial multiplies.
// Op i updates word k = i+1: c = (rotl(x[k], r_i) ^ rotl(x[l], r_i + 16)) * (c | 1), x[k] = c, with l = i+8.
// Both rotations are off the critical path; rotating x[l] too gives full avalanche after 3 steps, not 4.
static const unsigned RKs[16] = {5, 11, 17, 23, 29, 3, 9, 15, 21, 27, 1, 7, 13, 19, 25, 31};
#define ROTL(v, n) (((v) << (n)) | ((v) >> (32 - (n))))
#define OP(i, r) { c = (ROTL(x[((i) + 1) & 15], r) ^ ROTL(x[((i) + 8) & 15], ((r) + 16) & 31)) * (c | 1u); x[((i) + 1) & 15] = c; }
static inline void mxr_step(uint32_t x[16], uint64_t ctr) {
  x[0] ^= (uint32_t)ctr;
  x[1] ^= (uint32_t)(ctr >> 32);
  uint32_t c = x[0];
  OP(0, 5) OP(1, 11) OP(2, 17) OP(3, 23) OP(4, 29) OP(5, 3) OP(6, 9) OP(7, 15)
  OP(8, 21) OP(9, 27) OP(10, 1) OP(11, 7) OP(12, 13) OP(13, 19) OP(14, 25) OP(15, 31)
}

static uint32_t mx_state[16];
API uint32_t *mx_state_ptr(void) { return mx_state; }

// Runs n steps; step j uses counter pos0 + j (the position inside the segment).
API void mx_run(uint64_t pos0, uint64_t n) {
  uint32_t x[16];
  memcpy(x, mx_state, sizeof x);
  for (uint64_t i = 0; i < n; i++) mxr_step(x, pos0 + i);
  memcpy(mx_state, x, sizeof x);
}

// tag = first 8 bytes (little-endian) of SHA-256("TLH2tag\0" || seg u32le || pos u64le || state 64B le)
static uint64_t mx_tag_of(uint32_t seg, uint64_t pos, const uint32_t x[16]) {
  uint8_t m[84], o[32];
  memcpy(m, "TLH2tag", 8);
  for (int j = 0; j < 4; j++) m[8 + j] = (uint8_t)(seg >> (8 * j));
  for (int j = 0; j < 8; j++) m[12 + j] = (uint8_t)(pos >> (8 * j));
  for (int i = 0; i < 16; i++)
    for (int j = 0; j < 4; j++) m[20 + 4 * i + j] = (uint8_t)(x[i] >> (8 * j));
  sha256(m, sizeof m, o);
  uint64_t t = 0;
  for (int j = 0; j < 8; j++) t |= (uint64_t)o[j] << (8 * j);
  return t;
}
API uint64_t mx_tag(uint32_t seg, uint64_t pos) { return mx_tag_of(seg, pos, mx_state); }

// Hidden-window search. Runs up to n steps from position pos0. Whenever the new position is a
// multiple of k (kmask = k - 1, k a power of two), compares (tag & tmask) with want.
// Returns the steps done when it matches (state left at the match), or -1 after n steps.
API int64_t mx_find(uint64_t pos0, uint64_t n, uint64_t kmask, uint32_t seg, uint64_t want, uint64_t tmask) {
  uint32_t x[16];
  memcpy(x, mx_state, sizeof x);
  uint64_t pos = pos0, end = pos0 + n;
  while (pos < end) {
    uint64_t next = (pos | kmask) + 1, stop = next < end ? next : end;
    for (; pos < stop; pos++) mxr_step(x, pos);
    if (pos == next && (mx_tag_of(seg, pos, x) & tmask) == want) {
      memcpy(mx_state, x, sizeof x);
      return (int64_t)(pos - pos0);
    }
  }
  memcpy(mx_state, x, sizeof x);
  return -1;
}

/* ---------------- Montgomery squaring (lane R) ---------------- */
#define MO_MAX 128 /* limbs: 4096 bits */
static uint32_t mo_N[MO_MAX], mo_x[MO_MAX], mo_t[MO_MAX + 2];
static uint32_t mo_n = 0, mo_n0 = 0; /* limb count; -N^-1 mod 2^32 */
API uint32_t *mo_N_ptr(void) { return mo_N; }
API uint32_t *mo_x_ptr(void) { return mo_x; }

API int32_t mo_setup(uint32_t n) {
  if (n == 0 || n > MO_MAX || !(mo_N[0] & 1u)) return -1;
  uint32_t inv = mo_N[0];
  for (int i = 0; i < 5; i++) inv *= 2u - mo_N[0] * inv; /* Newton: N0^-1 mod 2^32 */
  mo_n = n;
  mo_n0 = 0u - inv;
  return 0;
}

// r = a * b * R^-1 mod N (CIOS). Inputs < N; output < N. r may alias a or b.
static void mont_mul(uint32_t *r, const uint32_t *a, const uint32_t *b) {
  const uint32_t n = mo_n;
  uint32_t *t = mo_t;
  memset(t, 0, (n + 2) * sizeof *t);
  for (uint32_t i = 0; i < n; i++) {
    uint64_t C = 0, bi = b[i], s;
    for (uint32_t j = 0; j < n; j++) { s = (uint64_t)t[j] + (uint64_t)a[j] * bi + C; t[j] = (uint32_t)s; C = s >> 32; }
    s = (uint64_t)t[n] + C; t[n] = (uint32_t)s; t[n + 1] = (uint32_t)(s >> 32);
    uint32_t m = t[0] * mo_n0;
    s = (uint64_t)t[0] + (uint64_t)m * mo_N[0]; C = s >> 32;
    for (uint32_t j = 1; j < n; j++) { s = (uint64_t)t[j] + (uint64_t)m * mo_N[j] + C; t[j - 1] = (uint32_t)s; C = s >> 32; }
    s = (uint64_t)t[n] + C; t[n - 1] = (uint32_t)s; C = s >> 32;
    t[n] = t[n + 1] + (uint32_t)C;
  }
  int ge = t[n] != 0;
  if (!ge) {
    ge = 1;
    for (int j = (int)n - 1; j >= 0; j--) if (t[j] != mo_N[j]) { ge = t[j] > mo_N[j]; break; }
  }
  if (ge) {
    uint64_t B = 0;
    for (uint32_t j = 0; j < n; j++) { uint64_t d = (uint64_t)t[j] - mo_N[j] - B; r[j] = (uint32_t)d; B = (d >> 32) & 1u; }
  } else {
    memcpy(r, t, n * sizeof *t);
  }
}

// x = x^(2^t) in the Montgomery domain (each step: x = x^2 * R^-1 mod N).
API void mo_sqr(uint64_t t) { for (uint64_t i = 0; i < t; i++) mont_mul(mo_x, mo_x, mo_x); }
