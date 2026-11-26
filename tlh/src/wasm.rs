//! WebAssembly bindings for the browser (wasm-bindgen).
use crate::calib;
use crate::capsule::*;
use crate::mxr::{self, State};
use crate::selftest;
use crate::util::Error;
use wasm_bindgen::prelude::*;

fn je(e: Error) -> JsError {
    JsError::new(&e.to_string())
}
fn js<E: std::fmt::Display>(e: E) -> JsError {
    JsError::new(&e.to_string())
}

#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").into()
}

#[wasm_bindgen]
pub fn test_names() -> String {
    serde_json::to_string(&selftest::list().iter().map(|(n, _)| *n).collect::<Vec<_>>()).unwrap()
}

#[wasm_bindgen]
pub fn run_test(name: &str, quick: bool) -> String {
    serde_json::to_string(&selftest::run_one(name, quick)).unwrap()
}

#[wasm_bindgen]
pub fn bench(secs: f64) -> String {
    serde_json::to_string(&calib::bench(secs)).unwrap()
}

#[wasm_bindgen]
pub fn plan(input_json: &str) -> Result<String, JsError> {
    let i: calib::PlanInput = serde_json::from_str(input_json).map_err(js)?;
    Ok(serde_json::to_string(&calib::plan(&i).map_err(je)?).unwrap())
}

/// Runs n MXR-512 steps from position pos (used to verify GPU results).
#[wasm_bindgen]
pub fn mxr_run(state: Vec<u32>, pos: f64, n: f64) -> Vec<u32> {
    let mut s: State = state.try_into().unwrap_or([0; 16]);
    mxr::run(&mut s, pos as u64, n as u64);
    s.to_vec()
}

#[wasm_bindgen]
pub struct JsLockJob {
    job: Option<LockJob>,
}

#[wasm_bindgen]
impl JsLockJob {
    #[wasm_bindgen(constructor)]
    pub fn new(plan_json: &str, test: bool) -> Result<JsLockJob, JsError> {
        let plan: Plan = serde_json::from_str(plan_json).map_err(js)?;
        let mut opts = LockOpts::default();
        if test {
            opts.test = true;
            opts.chunk = 1024;
            opts.gate.m_kib = 8;
            opts.gate.t = 1;
        }
        Ok(JsLockJob { job: Some(LockJob::new(plan, opts).map_err(je)?) })
    }
    /// Chain start states, 16 words per chain.
    pub fn starts(&self) -> Vec<u32> {
        self.job.as_ref().map(|j| j.starts.iter().flatten().copied().collect()).unwrap_or_default()
    }
    pub fn lengths(&self) -> Vec<f64> {
        self.job.as_ref().map(|j| j.lengths.iter().map(|&l| l as f64).collect()).unwrap_or_default()
    }
    /// Finishes with chain ends computed elsewhere (e.g. WebGPU), 16 words per chain.
    pub fn finish(&mut self, ends: Vec<u32>, payload: &[u8], password: Option<String>) -> Result<Vec<u8>, JsError> {
        let job = self.job.take().ok_or_else(|| JsError::new("lock job already finished"))?;
        let ends: Vec<State> = ends.chunks_exact(16).map(|c| c.try_into().unwrap()).collect();
        Ok(job.finish(&ends, payload, password.as_deref()).map_err(je)?.capsule)
    }
    /// Finishes by computing the chains here (one thread).
    pub fn finish_cpu(&mut self, payload: &[u8], password: Option<String>) -> Result<Vec<u8>, JsError> {
        let job = self.job.take().ok_or_else(|| JsError::new("lock job already finished"))?;
        let ends = job.ends_cpu();
        Ok(job.finish(&ends, payload, password.as_deref()).map_err(je)?.capsule)
    }
}

#[wasm_bindgen]
pub struct JsSolver {
    s: Solver,
}

#[wasm_bindgen]
impl JsSolver {
    #[wasm_bindgen(constructor)]
    pub fn new(capsule: &[u8], test: bool) -> Result<JsSolver, JsError> {
        Ok(JsSolver { s: Solver::new(parse(capsule, test).map_err(je)?).map_err(je)? })
    }
    pub fn work_c(&mut self, steps: f64) -> Result<bool, JsError> {
        self.s.work_c(steps as u64).map_err(je)
    }
    pub fn work_r(&mut self, squarings: f64) -> Result<bool, JsError> {
        self.s.work_r(squarings as u64).map_err(je)
    }
    pub fn checkpoint(&self) -> Vec<u8> {
        self.s.checkpoint()
    }
    pub fn resume(&mut self, b: &[u8]) -> Result<(), JsError> {
        self.s.resume(b).map_err(je)
    }
    pub fn status(&self) -> String {
        let (c, r) = self.s.progress();
        serde_json::json!({ "lane_c": c, "lane_r": r, "stats": self.s.stats }).to_string()
    }
    pub fn open(&self, password: Option<String>) -> Result<Vec<u8>, JsError> {
        let k = self.s.k_time().ok_or_else(|| JsError::new("both lanes must finish first"))?;
        open(&self.s.cap, &k, password.as_deref()).map_err(je)
    }
}
