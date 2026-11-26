// WebGPU sender lock for lane C: runs many MXR-512 chains in parallel.
// The shader is generated from the same rotation table as the Rust core (src/mxr.rs).
const RK = [5, 11, 17, 23, 29, 3, 9, 15, 21, 27, 1, 7, 13, 19, 25, 31];

function shader() {
  let ops = '';
  for (let i = 0; i < 16; i++) {
    const k = (i + 1) & 15, l = (i + 8) & 15, r = RK[i], s = (r + 16) & 31;
    ops += `    c = (rotl(x[${k}], ${r}u) ^ rotl(x[${l}], ${s}u)) * (c | 1u); x[${k}] = c;\n`;
  }
  return `
struct P { lo: u32, hi: u32, count: u32, pad: u32 };
@group(0) @binding(0) var<storage, read_write> st: array<u32>;
@group(0) @binding(1) var<storage, read> steps: array<u32>;
@group(0) @binding(2) var<uniform> p: P;
fn rotl(v: u32, r: u32) -> u32 { return (v << r) | (v >> (32u - r)); }
@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) g: vec3<u32>) {
  let id = g.x;
  if (id >= p.count) { return; }
  let n = steps[id];
  if (n == 0u) { return; }
  var x: array<u32, 16>;
  for (var i = 0u; i < 16u; i = i + 1u) { x[i] = st[id * 16u + i]; }
  var lo = p.lo;
  var hi = p.hi;
  for (var s = 0u; s < n; s = s + 1u) {
    x[0] = x[0] ^ lo;
    x[1] = x[1] ^ hi;
    var c = x[0];
${ops}    lo = lo + 1u;
    if (lo == 0u) { hi = hi + 1u; }
  }
  for (var i = 0u; i < 16u; i = i + 1u) { st[id * 16u + i] = x[i]; }
}`;
}

export async function gpuInit() {
  if (!navigator.gpu) return null;
  const adapter = await navigator.gpu.requestAdapter({ powerPreference: 'high-performance' });
  if (!adapter) return null;
  const device = await adapter.requestDevice();
  const module = device.createShaderModule({ code: shader() });
  const errs = (await module.getCompilationInfo()).messages.filter((m) => m.type === 'error');
  if (errs.length) throw new Error('WGSL: ' + errs.map((m) => m.message).join('; '));
  const pipeline = await device.createComputePipelineAsync({ layout: 'auto', compute: { module, entryPoint: 'main' } });
  const i = adapter.info || {};
  return { device, pipeline, info: { vendor: i.vendor, architecture: i.architecture, description: i.description } };
}

// starts: array of Uint32Array(16); lengths: array of step counts. Returns the end states.
// Work is split into dispatches of ~targetMs so the GPU watchdog never fires.
export async function gpuRunChains(g, starts, lengths, targetMs = 60) {
  const { device, pipeline } = g;
  const P = starts.length, U = GPUBufferUsage;
  const st = new Uint32Array(P * 16);
  starts.forEach((s, i) => st.set(s, i * 16));
  const stBuf = device.createBuffer({ size: st.byteLength, usage: U.STORAGE | U.COPY_SRC | U.COPY_DST });
  device.queue.writeBuffer(stBuf, 0, st);
  const stepBuf = device.createBuffer({ size: Math.max(16, P * 4), usage: U.STORAGE | U.COPY_DST });
  const uBuf = device.createBuffer({ size: 16, usage: U.UNIFORM | U.COPY_DST });
  const readBuf = device.createBuffer({ size: st.byteLength, usage: U.MAP_READ | U.COPY_DST });
  const bind = device.createBindGroup({
    layout: pipeline.getBindGroupLayout(0),
    entries: [{ binding: 0, resource: { buffer: stBuf } }, { binding: 1, resource: { buffer: stepBuf } }, { binding: 2, resource: { buffer: uBuf } }],
  });
  const maxL = lengths.reduce((a, b) => Math.max(a, b), 0);
  const steps = new Uint32Array(P);
  let done = 0, n = 2048;
  while (done < maxL) {
    const step = Math.min(n, maxL - done);
    for (let i = 0; i < P; i++) steps[i] = Math.max(0, Math.min(step, lengths[i] - done));
    device.queue.writeBuffer(stepBuf, 0, steps);
    device.queue.writeBuffer(uBuf, 0, new Uint32Array([done % 4294967296, Math.floor(done / 4294967296), P, 0]));
    const enc = device.createCommandEncoder();
    const pass = enc.beginComputePass();
    pass.setPipeline(pipeline);
    pass.setBindGroup(0, bind);
    pass.dispatchWorkgroups(Math.ceil(P / 64));
    pass.end();
    const t0 = performance.now();
    device.queue.submit([enc.finish()]);
    await device.queue.onSubmittedWorkDone();
    const dt = performance.now() - t0;
    done += step;
    n = Math.max(256, Math.min(1 << 22, Math.round((step * targetMs) / Math.max(dt, 1))));
  }
  const enc = device.createCommandEncoder();
  enc.copyBufferToBuffer(stBuf, 0, readBuf, 0, st.byteLength);
  device.queue.submit([enc.finish()]);
  await readBuf.mapAsync(GPUMapMode.READ);
  const res = new Uint32Array(readBuf.getMappedRange().slice(0));
  readBuf.unmap();
  [stBuf, stepBuf, uBuf, readBuf].forEach((b) => b.destroy());
  return starts.map((_, i) => res.slice(i * 16, i * 16 + 16));
}
