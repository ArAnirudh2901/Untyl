// Native tests and known-answer values (KATs) for the TLH-2 kernel.
// Usage: kernel_test <kat.json>   (exit code 1 on any failure)
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "kernel.c"

static int fails = 0;
#define CHECK(cond, ...) do { if (!(cond)) { fails++; printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); } } while (0)

static double now_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC_RAW, &t); return t.tv_sec + t.tv_nsec * 1e-9; }
static void tohex(const uint8_t *b, int n, char *o) { for (int i = 0; i < n; i++) sprintf(o + 2 * i, "%02x", b[i]); }
static void words_hex(const uint32_t *w, int n, char *o) { for (int i = 0; i < n; i++) sprintf(o + 8 * i, "%08x", w[i]); }
static void limbs_hex_be(const uint32_t *w, int n, char *o) { for (int i = 0; i < n; i++) sprintf(o + 8 * i, "%08x", w[n - 1 - i]); }
static int popcount32(uint32_t v) { return __builtin_popcount(v); }

// Undo one MXR-512 step (proves the step is a permutation).
static void inv_step(uint32_t x[16], uint64_t ctr) {
  for (int i = 15; i >= 0; i--) {
    int k = (i + 1) & 15, l = (i + 8) & 15;
    uint32_t m = x[i] | 1u, iv = m;
    for (int z = 0; z < 5; z++) iv *= 2u - m * iv;
    unsigned s = (RKs[i] + 16) & 31;
    uint32_t old = (x[k] * iv) ^ ((x[l] << s) | (x[l] >> (32 - s)));
    x[k] = (old >> RKs[i]) | (old << (32 - RKs[i]));
  }
  x[0] ^= (uint32_t)ctr;
  x[1] ^= (uint32_t)(ctr >> 32);
}

static uint32_t sm = 0x12345678u;
static uint32_t splitmix32(void) {
  uint32_t z = (sm += 0x9E3779B9u);
  z = (z ^ (z >> 16)) * 0x85EBCA6Bu;
  z = (z ^ (z >> 13)) * 0xC2B2AE35u;
  return z ^ (z >> 16);
}

int main(int argc, char **argv) {
  char hx[2048];
  /* 1. SHA-256 known answers (FIPS 180-4 examples) */
  struct { const char *m, *h; } kv[] = {
    {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
    {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"}};
  for (int i = 0; i < 3; i++) {
    uint8_t o[32];
    sha256((const uint8_t *)kv[i].m, (uint32_t)strlen(kv[i].m), o);
    tohex(o, 32, hx);
    CHECK(!strcmp(hx, kv[i].h), "sha256 vector %d", i);
  }
  {
    uint8_t *mil = malloc(1000000), o[32];
    memset(mil, 'a', 1000000);
    sha256(mil, 1000000, o);
    tohex(o, 32, hx);
    CHECK(!strcmp(hx, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"), "sha256 million a");
    free(mil);
  }

  /* 2. MXR-512 is a permutation: 200,000 random round trips through the inverse */
  int bad = 0;
  for (int t = 0; t < 200000; t++) {
    uint32_t x[16], y[16];
    uint64_t c = ((uint64_t)arc4random() << 32) | arc4random();
    for (int k = 0; k < 16; k++) x[k] = arc4random();
    memcpy(y, x, sizeof x);
    mxr_step(y, c);
    inv_step(y, c);
    bad += memcmp(x, y, sizeof x) != 0;
  }
  CHECK(bad == 0, "inverse round trip: %d failures", bad);

  /* 3. Avalanche: flip one input bit, count changed output bits after 1..4 steps (ideal 256 of 512) */
  double asum[5] = {0}; int amin[5] = {512, 512, 512, 512, 512};
  for (int t = 0; t < 20000; t++) {
    uint32_t a[16], b[16];
    for (int k = 0; k < 16; k++) a[k] = arc4random();
    memcpy(b, a, sizeof a);
    int bit = (int)(arc4random() % 512);
    b[bit / 32] ^= 1u << (bit % 32);
    for (int s = 1; s <= 4; s++) {
      mxr_step(a, (uint64_t)s); mxr_step(b, (uint64_t)s);
      int d = 0; for (int k = 0; k < 16; k++) d += popcount32(a[k] ^ b[k]);
      asum[s] += d; if (d < amin[s]) amin[s] = d;
    }
  }
  printf("avalanche (mean/min changed bits of 512): 1 step %.0f/%d, 2 steps %.0f/%d, 3 steps %.1f/%d, 4 steps %.1f/%d\n",
         asum[1] / 2e4, amin[1], asum[2] / 2e4, amin[2], asum[3] / 2e4, amin[3], asum[4] / 2e4, amin[4]);
  double av2 = asum[3] / 2e4;
  CHECK(av2 > 254 && av2 < 258 && amin[3] > 180, "full avalanche after 3 steps");
  CHECK(asum[4] / 2e4 > 254 && amin[4] > 180, "full avalanche after 4 steps");

  /* 4. Output bit balance after 2 steps from random starts */
  static uint32_t ones[512];
  const int NB = 1 << 17;
  for (int t = 0; t < NB; t++) {
    uint32_t a[16];
    for (int k = 0; k < 16; k++) a[k] = arc4random();
    mxr_step(a, 0); mxr_step(a, 1);
    for (int k = 0; k < 512; k++) ones[k] += (a[k / 32] >> (k % 32)) & 1u;
  }
  double maxdev = 0;
  for (int k = 0; k < 512; k++) { double d = (double)ones[k] / NB - 0.5; if (d < 0) d = -d; if (d > maxdev) maxdev = d; }
  printf("bit balance: largest deviation from 50%% over 512 bits = %.4f (sampling noise ~0.005)\n", maxdev);
  CHECK(maxdev < 0.008, "bit balance");

  /* 5. Tag search finds the end and rejects a wrong tag */
  {
    uint32_t s[16];
    for (int k = 0; k < 16; k++) s[k] = arc4random();
    memcpy(mx_state, s, 64); mx_run(0, 3 * 1024);
    uint64_t tg = mx_tag(9, 3 * 1024);
    uint32_t endst[16]; memcpy(endst, mx_state, 64);
    memcpy(mx_state, s, 64);
    int64_t r = mx_find(0, 10000, 1023, 9, tg, ~0ull);
    CHECK(r == 3 * 1024 && !memcmp(mx_state, endst, 64), "mx_find exact");
    memcpy(mx_state, s, 64);
    CHECK(mx_find(0, 10000, 1023, 9, tg ^ 1, ~0ull) == -1, "mx_find wrong tag");
  }

  /* 6. Known answers shared with the WASM build (checked again in JavaScript) */
  uint32_t s0[16];
  for (int i = 0; i < 16; i++) s0[i] = 0x9E3779B9u * (uint32_t)(i + 1);
  memcpy(mx_state, s0, 64); mx_run(0, 1000000);
  char mxr1[200]; words_hex(mx_state, 16, mxr1);
  uint64_t tag = mx_tag(7, 1000000);
  memcpy(mx_state, s0, 64); mx_run(0xFFFFFFF0ull, 100);
  char mxr2[200]; words_hex(mx_state, 16, mxr2);

  for (int i = 0; i < 64; i++) mo_N[i] = splitmix32();
  mo_N[63] |= 0x80000000u; mo_N[0] |= 1u;
  for (int i = 0; i < 63; i++) mo_x[i] = splitmix32();
  mo_x[63] = mo_N[63] >> 1;
  char Nh[600], xh[600], oh[600];
  limbs_hex_be(mo_N, 64, Nh); limbs_hex_be(mo_x, 64, xh);
  CHECK(mo_setup(64) == 0, "mo_setup");
  mo_sqr(1000);
  limbs_hex_be(mo_x, 64, oh);

  /* 7. Native speed (reference only; the product runs WASM) */
  memcpy(mx_state, s0, 64);
  double t0 = now_s(); mx_run(0, 20000000); double dtC = now_s() - t0;
  t0 = now_s(); mo_sqr(20000); double dtR = now_s() - t0;
  printf("native: MXR-512 %.2f ns/step (%.1f M steps/s); 2048-bit Montgomery squaring %.0f ns (32-bit limbs)\n",
         dtC / 2e7 * 1e9, 2e7 / dtC / 1e6, dtR / 20000 * 1e9);

  FILE *f = fopen(argc > 1 ? argv[1] : "kat_native.json", "w");
  if (!f) { printf("cannot write KAT file\n"); return 1; }
  fprintf(f, "{\"mxr1\":\"%s\",\"mxr2\":\"%s\",\"tag\":\"%016llx\",\"mont\":{\"N\":\"%s\",\"x\":\"%s\",\"t\":1000,\"out\":\"%s\"},"
             "\"native\":{\"laneC_steps_s\":%.0f,\"laneR2048_sq_s\":%.0f},\"inverse_failures\":%d,\"avalanche2\":%.2f,\"bitdev\":%.5f}\n",
          mxr1, mxr2, (unsigned long long)tag, Nh, xh, oh, 2e7 / dtC, 20000 / dtR, bad, av2, maxdev);
  fclose(f);
  printf(fails ? "kernel_test: %d FAILED\n" : "kernel_test: all native checks passed\n", fails);
  return fails ? 1 : 0;
}
