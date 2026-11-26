// TLH-2 Phase 0: lane C step-function latency and short-cycle checks (native).
// Build: cc -O2 -o steps steps.c    Run: ./steps
// Candidates: MX-512b (default), MX-512 (TLH-1, with ChaCha double round),
// MRX-256 (Gemini review 1; first-iteration acc bug fixed), EtherDream mulxor (reference).
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>

static double now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC_RAW, &t); return t.tv_sec * 1e9 + t.tv_nsec; }

// Rotate within a w-bit word (w = 32 for real use; small w for reduced-width cycle tests).
static inline uint32_t rotl(uint32_t x, unsigned r, unsigned w, uint32_t m) {
  r %= w;
  return r ? (((x << r) | (x >> (w - r))) & m) : (x & m);
}

// MX-512b: 16 words, 32 serial multiplies per step.
static inline void mx512b(uint32_t X[16], uint64_t ctr, unsigned w, uint32_t m) {
  uint32_t a = (X[0] ^ (uint32_t)ctr) & m, b = (X[1] ^ (uint32_t)(ctr >> 32)) & m;
  for (int i = 0; i < 16; i++) {
    a = ((a ^ X[i]) * (b | 1)) & m;
    b = ((b ^ rotl(a, 13, w, m)) * (X[(i + 8) & 15] | 1)) & m;
    X[i] ^= a ^ rotl(b, 7, w, m);
  }
}

#define R32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))
#define QR(a, b, c, d) a += b; d ^= a; d = R32(d, 16); c += d; b ^= c; b = R32(b, 12); \
                       a += b; d ^= a; d = R32(d, 8);  c += d; b ^= c; b = R32(b, 7);
static inline void chacha_dr(uint32_t x[16]) {
  QR(x[0], x[4], x[8], x[12]) QR(x[1], x[5], x[9], x[13]) QR(x[2], x[6], x[10], x[14]) QR(x[3], x[7], x[11], x[15])
  QR(x[0], x[5], x[10], x[15]) QR(x[1], x[6], x[11], x[12]) QR(x[2], x[7], x[8], x[13]) QR(x[3], x[4], x[9], x[14])
}

// MRX-256: 8 words, 8 serial multiplies per iteration. acc carries s[7] across iterations
// (Gemini's listing set acc = a before the loop, which zeroes a's input on the first iteration).
static uint32_t RC[8];
static const unsigned RR[8] = {13, 17, 11, 19, 7, 15, 9, 21};
static inline void mrx256(uint32_t s[8], uint64_t i, unsigned w, uint32_t m) {
  uint32_t acc = s[7];
  for (int j = 0; j < 8; j++) {
    uint32_t mul = ((s[(j + 1) & 7] << 1) | 1) & m;
    s[j] = rotl((((s[j] ^ acc) * mul) + RC[j]) & m, RR[j], w, m);
    acc = s[j];
  }
  s[0] ^= (uint32_t)i & m;
  s[4] = (s[4] + (uint32_t)(i >> 32)) & m;
}

// EtherDream mulxor (reference; T-function).
static uint32_t EC[8];
static inline void ed_step(uint32_t *s, unsigned w, uint32_t m) {
  uint32_t a = s[0], b = s[1];
  for (int j = 0; j < 8; j += 2) { a = (a * EC[j]) & m; b ^= a; b = (b * EC[j + 1]) & m; a ^= b; }
  s[0] = a; s[1] = b;
}


// MXR-512 ring (v0.4 candidate): invertible. Each op updates one word from the word just
// updated (serial chain: xor + mul only on the critical path), its own rotated old value
// (off-path; breaks the T-function property), and a multiplier word 8 places ahead.
static const unsigned RK[16] = {5, 11, 17, 23, 29, 3, 9, 15, 21, 27, 1, 7, 13, 19, 25, 31};
static inline void mxr512(uint32_t X[16], uint64_t ctr, unsigned w, uint32_t m) {
  X[0] ^= (uint32_t)ctr & m; X[1] ^= (uint32_t)(ctr >> 32) & m;
  for (int i = 0; i < 16; i++) {
    int j = i, k = (i + 1) & 15, l = (i + 8) & 15;
    X[k] = ((rotl(X[k], RK[i], w, m) ^ X[j]) * (X[l] | 1)) & m;
  }
}
static uint32_t inv32(uint32_t a) { uint32_t x = a; for (int i = 0; i < 5; i++) x *= 2 - a * x; return x; }
static void mxr512_inv(uint32_t X[16], uint64_t ctr) {
  for (int i = 15; i >= 0; i--) {
    int j = i, k = (i + 1) & 15, l = (i + 8) & 15;
    uint32_t t = (X[k] * inv32(X[l] | 1)) ^ X[j];
    X[k] = (t >> RK[i]) | (t << (32 - RK[i]));
  }
  X[0] ^= (uint32_t)ctr; X[1] ^= (uint32_t)(ctr >> 32);
}
static void f_mxr(uint32_t *s, unsigned w, uint32_t m) { mxr512(s, 0, w, m); }


// Variant B: the chain value enters as the multiplier (c | 1); the rotated old word is xored with a far word.
static inline void mxr512b(uint32_t X[16], uint64_t ctr, unsigned w, uint32_t m) {
  X[0] ^= (uint32_t)ctr & m; X[1] ^= (uint32_t)(ctr >> 32) & m;
  for (int i = 0; i < 16; i++) {
    int j = i, k = (i + 1) & 15, l = (i + 8) & 15;
    X[k] = ((rotl(X[k], RK[i], w, m) ^ X[l]) * (X[j] | 1)) & m;
  }
}
static void mxr512b_inv(uint32_t X[16], uint64_t ctr) {
  for (int i = 15; i >= 0; i--) {
    int j = i, k = (i + 1) & 15, l = (i + 8) & 15;
    uint32_t t = (X[k] * inv32(X[j] | 1)) ^ X[l];
    X[k] = (t >> RK[i]) | (t << (32 - RK[i]));
  }
  X[0] ^= (uint32_t)ctr; X[1] ^= (uint32_t)(ctr >> 32);
}
static void f_mxrb(uint32_t *s, unsigned w, uint32_t m) { mxr512b(s, 0, w, m); }

// Register-resident runners (chain value c never touches memory).
#define RING_A(i) { const int k = ((i) + 1) & 15, l = ((i) + 8) & 15; c = (R32(x[k], RK[i]) ^ c) * (x[l] | 1); x[k] = c; }
#define RING_B(i) { const int k = ((i) + 1) & 15, l = ((i) + 8) & 15; c = (R32(x[k], RK[i]) ^ x[l]) * (c | 1); x[k] = c; }
#define ALL16(M) M(0) M(1) M(2) M(3) M(4) M(5) M(6) M(7) M(8) M(9) M(10) M(11) M(12) M(13) M(14) M(15)
static void run_ringA(uint32_t X[16], uint64_t n) {
  uint32_t x[16]; memcpy(x, X, 64);
  for (uint64_t s = 0; s < n; s++) { x[0] ^= (uint32_t)s; x[1] ^= (uint32_t)(s >> 32); uint32_t c = x[0]; ALL16(RING_A) }
  memcpy(X, x, 64);
}
static void run_ringB(uint32_t X[16], uint64_t n) {
  uint32_t x[16]; memcpy(x, X, 64);
  for (uint64_t s = 0; s < n; s++) { x[0] ^= (uint32_t)s; x[1] ^= (uint32_t)(s >> 32); uint32_t c = x[0]; ALL16(RING_B) }
  memcpy(X, x, 64);
}

// Variant C: c' = Y * (2c + 1), computed as (Y << 1) * c + Y so ARM uses one madd (the +Y and
// the odd-forcing leave the critical path). Y = rotl(x[k], r) ^ x[l] is off-path.
static inline void mxr512c(uint32_t X[16], uint64_t ctr, unsigned w, uint32_t m) {
  X[0] ^= (uint32_t)ctr & m; X[1] ^= (uint32_t)(ctr >> 32) & m;
  for (int i = 0; i < 16; i++) {
    int j = i, k = (i + 1) & 15, l = (i + 8) & 15;
    uint32_t Y = rotl(X[k], RK[i], w, m) ^ X[l];
    X[k] = (Y * ((X[j] << 1) | 1)) & m;
  }
}
static void mxr512c_inv(uint32_t X[16], uint64_t ctr) {
  for (int i = 15; i >= 0; i--) {
    int j = i, k = (i + 1) & 15, l = (i + 8) & 15;
    uint32_t t = (X[k] * inv32((X[j] << 1) | 1)) ^ X[l];
    X[k] = (t >> RK[i]) | (t << (32 - RK[i]));
  }
  X[0] ^= (uint32_t)ctr; X[1] ^= (uint32_t)(ctr >> 32);
}
static void f_mxrc(uint32_t *s, unsigned w, uint32_t m) { mxr512c(s, 0, w, m); }
#define RING_C(i) { const int k = ((i) + 1) & 15, l = ((i) + 8) & 15; uint32_t Y = R32(x[k], RK[i]) ^ x[l]; c = (Y << 1) * c + Y; x[k] = c; }
static void run_ringC(uint32_t X[16], uint64_t n) {
  uint32_t x[16]; memcpy(x, X, 64);
  for (uint64_t s = 0; s < n; s++) { x[0] ^= (uint32_t)s; x[1] ^= (uint32_t)(s >> 32); uint32_t c = x[0]; ALL16(RING_C) }
  memcpy(X, x, 64);
}

#define RUNB(NAME, FN, REF, N) do { uint32_t S[16], T[16]; for (int k = 0; k < 16; k++) S[k] = T[k] = 0x9E3779B9u * (k + 1); \
    double t0 = now_ns(); FN(S, (N)); double dt = now_ns() - t0;                                                   \
    for (uint64_t i = 0; i < (N); i++) REF(T, i, 32, M32);                                                          \
    printf("%-30s %8.2f ns/step  %6.3f ns per serial multiply  (matches reference: %s)\n",                       \
           NAME, dt / (N), dt / (N) / 16, memcmp(S, T, 64) ? "NO" : "yes"); } while (0)

#define M32 0xffffffffu
#define BENCH(NAME, WORDS, LINKS, ITERS, STEP) do {                                   \
    uint32_t S[16]; for (int k = 0; k < 16; k++) S[k] = 0x9E3779B9u * (k + 1);         \
    double t0 = now_ns();                                                              \
    for (uint64_t i = 0; i < (ITERS); i++) { STEP; }                                   \
    double dt = now_ns() - t0; uint32_t h = 0; for (int k = 0; k < (WORDS); k++) h ^= S[k]; \
    printf("%-30s %8.2f ns/step  %6.3f ns per serial multiply  (chk %08x)\n",        \
           NAME, dt / (ITERS), dt / (ITERS) / (LINKS), h);                             \
  } while (0)

// Brent cycle finder on the counter-free core; returns cycle length, or 0 if none within cap.
static uint64_t brent(void (*f)(uint32_t *, unsigned, uint32_t), int n, unsigned w, uint32_t m, uint64_t cap) {
  uint32_t t[16], h[16];
  for (int k = 0; k < n; k++) t[k] = (uint32_t)arc4random() & m;
  memcpy(h, t, sizeof t); f(h, w, m);
  uint64_t power = 1, lam = 1, steps = 1;
  while (memcmp(t, h, n * 4)) {
    if (power == lam) { memcpy(t, h, sizeof t); power <<= 1; lam = 0; }
    f(h, w, m); lam++;
    if (++steps > cap) return 0;
  }
  return lam;
}
static void f_mx(uint32_t *s, unsigned w, uint32_t m) { mx512b(s, 0, w, m); }
static void f_mrx(uint32_t *s, unsigned w, uint32_t m) { mrx256(s, 0, w, m); }
static void f_ed(uint32_t *s, unsigned w, uint32_t m) { ed_step(s, w, m); }

static void census(const char *name, void (*f)(uint32_t *, unsigned, uint32_t), int n, unsigned w, int starts, uint64_t cap) {
  uint32_t m = (w == 32) ? M32 : ((1u << w) - 1);
  int bits = n * w;
  double rnd = sqrt(M_PI * pow(2.0, bits) / 8.0);
  printf("%-10s %2d words x %2u bits = %3d-bit state, cap 2^%d: ", name, n, w, bits, (int)log2((double)cap));
  for (int s = 0; s < starts; s++) {
    uint64_t c = brent(f, n, w, m, cap);
    if (c) printf("%llu ", (unsigned long long)c); else printf("none ");
  }
  printf(" (random mapping ~%.3g)\n", rnd);
}

int main(void) {
  for (int j = 0; j < 8; j++) { RC[j] = arc4random(); EC[j] = arc4random() | 1; }
  puts("== Latency (native, one core) ==");
  BENCH("MX-512b (default)", 16, 32, 20000000ull, mx512b(S, i, 32, M32));
  BENCH("MX-512 (TLH-1, + ChaCha DR)", 16, 32, 20000000ull, (mx512b(S, i, 32, M32), chacha_dr(S)));
  BENCH("ChaCha double round only", 16, 1, 50000000ull, chacha_dr(S));
  RUNB("MXR-512 ring A (xor chain)", run_ringA, mxr512, 40000000ull);
  RUNB("MXR-512 ring B (mul chain)", run_ringB, mxr512b, 40000000ull);
  RUNB("MXR-512 ring C (madd chain)", run_ringC, mxr512c, 40000000ull);
  BENCH("MRX-256 (rival)", 8, 8, 100000000ull, mrx256(S, i, 32, M32));
  BENCH("EtherDream mulxor (ref)", 2, 8, 100000000ull, ed_step(S, 32, M32));
  puts("\n== Short-cycle census (counter-free core) ==");
  census("EtherDream", f_ed, 2, 8, 6, 1ull << 24);
  census("EtherDream", f_ed, 2, 16, 6, 1ull << 26);
  census("MRX-256", f_mrx, 8, 4, 8, 1ull << 26);
  census("MRX-256", f_mrx, 8, 8, 4, 1ull << 24);
  census("MX-512b", f_mx, 16, 2, 8, 1ull << 26);
  census("MX-512b", f_mx, 16, 4, 6, 1ull << 24);
  census("MXR-512", f_mxr, 16, 2, 8, 1ull << 26);
  census("MXR-512", f_mxr, 16, 4, 6, 1ull << 24);
  census("MXR-512B", f_mxrb, 16, 2, 8, 1ull << 26);
  census("MXR-512B", f_mxrb, 16, 4, 6, 1ull << 24);
  { int bad = 0; for (int t = 0; t < 100000; t++) { uint32_t X[16], Y[16]; uint64_t c = ((uint64_t)arc4random() << 32) | arc4random();
      for (int k = 0; k < 16; k++) X[k] = arc4random(); memcpy(Y, X, sizeof X); mxr512b(Y, c, 32, M32); mxr512b_inv(Y, c); bad += memcmp(X, Y, sizeof X) != 0; }
    printf("MXR-512 B inverse round-trip: %d failures / 100000\n", bad); }
  census("MXR-512C", f_mxrc, 16, 2, 8, 1ull << 26);
  census("MXR-512C", f_mxrc, 16, 4, 6, 1ull << 24);
  { int bad = 0; for (int t = 0; t < 100000; t++) { uint32_t X[16], Y[16]; uint64_t c = ((uint64_t)arc4random() << 32) | arc4random();
      for (int k = 0; k < 16; k++) X[k] = arc4random(); memcpy(Y, X, sizeof X); mxr512c(Y, c, 32, M32); mxr512c_inv(Y, c); bad += memcmp(X, Y, sizeof X) != 0; }
    printf("MXR-512 C inverse round-trip: %d failures / 100000\n", bad); }
  { int bad = 0; for (int t = 0; t < 100000; t++) { uint32_t X[16], Y[16]; uint64_t c = ((uint64_t)arc4random() << 32) | arc4random();
      for (int k = 0; k < 16; k++) X[k] = arc4random(); memcpy(Y, X, sizeof X); mxr512(Y, c, 32, M32); mxr512_inv(Y, c); bad += memcmp(X, Y, sizeof X) != 0; }
    printf("MXR-512 A inverse round-trip: %d failures / 100000\n", bad); }
  return 0;
}
