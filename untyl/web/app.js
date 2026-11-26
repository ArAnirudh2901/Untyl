// Runs the Rust self-test suite (WebAssembly), benchmarks, and the WebGPU lock tests in the browser.
// Results go to window.RESULTS; the page title becomes DONE or ERROR.
import init, * as tlh from '../pkg/untyl.js';
import { gpuInit, gpuRunChains } from './gpu.js';

const out = document.getElementById('out');
const log = (s) => { out.textContent += s + '\n'; };
const tick = () => new Promise((r) => setTimeout(r, 0));
const R = (window.RESULTS = { status: 'running', ua: navigator.userAgent, cores: navigator.hardwareConcurrency, tests: [] });
const quick = new URLSearchParams(location.search).has('quick');

function randState() { const s = new Uint32Array(16); crypto.getRandomValues(s); return s; }

async function gpuTests(g) {
  const res = { adapter: g.info };
  // 1. GPU chains must equal the WebAssembly kernel exactly.
  const starts = [], L = [];
  for (let i = 0; i < 64; i++) { starts.push(randState()); L.push(1 + Math.floor(Math.random() * 5000)); }
  const ends = await gpuRunChains(g, starts, L);
  let bad = 0;
  for (let i = 0; i < 64; i++) { const ref = tlh.mxr_run(starts[i], 0, L[i]); if (ref.some((w, j) => w !== ends[i][j])) bad++; }
  res.equal = bad === 0;
  log(`${bad ? 'FAIL' : 'PASS'} gpu: WebGPU chains equal the WebAssembly kernel (64 chains, random lengths, ${bad} mismatches)`);
  // 2. End to end: lock on the GPU, solve and open in WebAssembly (production validation rules).
  const P = 256;
  const job = new tlh.JsLockJob(JSON.stringify({ p: P, k: 1024, l: Array(P).fill(20000), t: 2000, m: 4, bits: 2048 }), false);
  const st = job.starts(), lens = Array.from(job.lengths());
  const ss = Array.from({ length: P }, (_, i) => st.slice(i * 16, i * 16 + 16));
  const ge = await gpuRunChains(g, ss, lens);
  const flat = new Uint32Array(P * 16);
  ge.forEach((e, i) => flat.set(e, i * 16));
  const msg = 'locked on the GPU, opened in WebAssembly';
  const cap = job.finish(flat, new TextEncoder().encode(msg), undefined);
  const s = new tlh.JsSolver(cap, false);
  while (!s.work_c(1 << 22)) await tick();
  while (!s.work_r(4096)) await tick();
  res.e2e = new TextDecoder().decode(s.open(undefined)) === msg;
  log(`${res.e2e ? 'PASS' : 'FAIL'} gpu: lock on WebGPU (256 chains), solve and open in WebAssembly`);
  // 3. Lock throughput versus number of chains.
  res.rates = [];
  let perChain = 0, best = 0;
  for (const p of [64, 1024, 8192, 32768]) {
    const st = Array.from({ length: p }, randState);
    const len = p === 64 ? 20000 : Math.max(2000, Math.round((Math.min(p * perChain, best * 4) * 1.5) / p));
    const t0 = performance.now();
    await gpuRunChains(g, st, Array(p).fill(len));
    const sec = (performance.now() - t0) / 1000, rate = (p * len) / sec;
    if (p === 64) perChain = len / sec;
    best = Math.max(best, rate);
    res.rates.push({ chains: p, steps_per_chain: len, seconds: sec, steps_per_s: rate, per_chain_steps_per_s: len / sec });
    log(`gpu lock rate with ${p} chains: ${(rate / 1e6).toFixed(0)} M steps/s total, ${(len / sec / 1e6).toFixed(2)} M steps/s per chain`);
    await tick();
  }
  return res;
}

const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
const sha = async (u8) => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', u8)));

async function xplat() {
  const res = {};
  // native -> browser: production rules, 64 MiB Argon2id password
  const meta = await (await fetch('../xplat/native.json')).json();
  const capN = new Uint8Array(await (await fetch('../xplat/native.untyl')).arrayBuffer());
  const t0 = performance.now();
  const s = new tlh.JsSolver(capN, false);
  while (!s.work_c(1 << 22)) await tick();
  while (!s.work_r(4096)) await tick();
  const pt = s.open(meta.password);
  res.native_to_browser = (await sha(pt)) === meta.sha256;
  log(`${res.native_to_browser ? 'PASS' : 'FAIL'} xplat: a native capsule (64 MiB Argon2id password) opens in the browser (${((performance.now() - t0) / 1000).toFixed(1)} s)`);
  // browser -> native
  const data = new Uint8Array(200000);
  for (let i = 0; i < data.length; i += 65536) crypto.getRandomValues(data.subarray(i, Math.min(data.length, i + 65536)));
  const pw = 'browser → native ✓ ü';
  const job = new tlh.JsLockJob(JSON.stringify({ p: 8, k: 1024, l: Array(8).fill(100000), t: 10000, m: 4, bits: 2048 }), false);
  const cap = job.finish_cpu(data, pw);
  res.capsule_hex = hex(cap);
  res.sha256 = await sha(data);
  res.password = pw;
  log(`made a ${cap.length}-byte capsule in the browser for the native side to open`);
  return res;
}

(async () => {
  try {
    await init();
    if (new URLSearchParams(location.search).has('bench')) { R.bench = JSON.parse(tlh.bench(2.0)); R.status = 'done'; await fetch('/results', { method: 'POST', body: JSON.stringify(R) }); document.title = 'DONE'; return; }
    try { R.xplat = await xplat(); } catch (e) { log('FAIL xplat: ' + e); R.xplat = { error: String(e) }; }
    if (new URLSearchParams(location.search).has('xplat')) { R.status = 'done'; document.title = 'DONE'; await fetch('/results', { method: 'POST', body: JSON.stringify(R) }); return; }
    log(`untyl ${tlh.version()} (WebAssembly) — ${navigator.userAgent}`);
    for (const name of JSON.parse(tlh.test_names())) {
      await tick();
      const r = JSON.parse(tlh.run_test(name, quick));
      R.tests.push(r);
      log(`${r.ok ? 'PASS' : 'FAIL'} ${r.name} (${r.ms.toFixed(0)} ms)${r.detail ? ' — ' + r.detail : ''}`);
    }
    await tick();
    R.bench = JSON.parse(tlh.bench(2.0));
    log('bench ' + JSON.stringify(R.bench));
    let g = null;
    try { g = await gpuInit(); } catch (e) { log('WebGPU error: ' + e.message); R.gpuError = e.message; }
    if (g) R.gpu = await gpuTests(g); else log('WebGPU not available');
    R.status = 'done';
    document.title = 'DONE';
  } catch (e) {
    R.status = 'error';
    R.error = String((e && e.stack) || e);
    log('ERROR ' + R.error);
    document.title = 'ERROR';
  }
  // Report back to the local test server (127.0.0.1 only).
  try { await fetch('/results', { method: 'POST', body: JSON.stringify(R) }); log('results saved'); } catch (e) { log('could not save results: ' + e.message); }
})();
