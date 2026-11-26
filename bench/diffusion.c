// Diffusion vs speed for MXR-512 variants. A: Y = rotl(x[k],r) ^ x[l]. B: Y = rotl(x[k],r) ^ rotl(x[l],r+16).
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#define ROTL(v, n) (((v) << (n)) | ((v) >> (32 - (n))))
#define OPA(i, r) { c = (ROTL(x[((i)+1)&15], r) ^ x[((i)+8)&15]) * (c | 1u); x[((i)+1)&15] = c; }
#define OPB(i, r) { c = (ROTL(x[((i)+1)&15], r) ^ ROTL(x[((i)+8)&15], ((r)+16)&31)) * (c | 1u); x[((i)+1)&15] = c; }
#define RING(OP) OP(0,5) OP(1,11) OP(2,17) OP(3,23) OP(4,29) OP(5,3) OP(6,9) OP(7,15) OP(8,21) OP(9,27) OP(10,1) OP(11,7) OP(12,13) OP(13,19) OP(14,25) OP(15,31)
static inline void stepA(uint32_t x[16], uint64_t t) { x[0] ^= (uint32_t)t; x[1] ^= (uint32_t)(t >> 32); uint32_t c = x[0]; RING(OPA) }
static inline void stepB(uint32_t x[16], uint64_t t) { x[0] ^= (uint32_t)t; x[1] ^= (uint32_t)(t >> 32); uint32_t c = x[0]; RING(OPB) }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC_RAW, &t); return t.tv_sec + t.tv_nsec * 1e-9; }
typedef void (*stepfn)(uint32_t *, uint64_t);
static void sA(uint32_t *x, uint64_t t) { stepA(x, t); }
static void sB(uint32_t *x, uint64_t t) { stepB(x, t); }
static void aval(const char *name, stepfn f) {
  double sum[9] = {0}; int mn[9]; for (int s = 0; s < 9; s++) mn[s] = 512;
  for (int t = 0; t < 20000; t++) {
    uint32_t a[16], b[16]; for (int k = 0; k < 16; k++) a[k] = arc4random();
    memcpy(b, a, 64); int bit = arc4random() % 512; b[bit / 32] ^= 1u << (bit % 32);
    for (int s = 1; s <= 8; s++) { f(a, s); f(b, s); int d = 0; for (int k = 0; k < 16; k++) d += __builtin_popcount(a[k] ^ b[k]); sum[s] += d; if (d < mn[s]) mn[s] = d; }
  }
  printf("%s avalanche mean/min by step:", name); for (int s = 1; s <= 8; s++) printf("  %d:%.0f/%d", s, sum[s] / 20000, mn[s]); printf("\n");
}
int main(void) {
  aval("A (current)", sA); aval("B (rotate both)", sB);
  for (int rep = 0; rep < 2; rep++) {
    uint32_t x[16]; for (int k = 0; k < 16; k++) x[k] = k * 0x9E3779B9u;
    double t0 = now(); for (uint64_t i = 0; i < 20000000; i++) stepA(x, i); double a = now() - t0; uint32_t ha = x[0];
    for (int k = 0; k < 16; k++) x[k] = k * 0x9E3779B9u;
    t0 = now(); for (uint64_t i = 0; i < 20000000; i++) stepB(x, i); double b = now() - t0;
    printf("speed: A %.2f ns/step, B %.2f ns/step (chk %08x %08x)\n", a / 2e7 * 1e9, b / 2e7 * 1e9, ha, x[0]);
  }
}
