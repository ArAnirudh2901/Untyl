//! Native command line.
//!   untyl selftest [filter] [--quick] [--json FILE]
//!   untyl brutal   [filter] [--quick] [--corpus DIR] [--json FILE]
//!   untyl bench
//!   untyl lock  <file-or-folder> <out.untyl> --seconds S [--tier T] [--mode honest|floor] [--receiver NAME] [--password-env VAR]
//!   untyl open  <in.untyl> <out-folder> [--password-env VAR]
//!   untyl audit <in.untyl>
//!   untyl mkseeds <dir>          (seed inputs for the fuzzers)
use std::path::{Path, PathBuf};
#[cfg(unix)]
use untyl::brutal;
use untyl::{archive::Limits, calib, capsule::*, files, header::*, selftest, util::*};

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1))
}
fn positional(args: &[String]) -> Vec<String> {
    let mut out = vec![];
    let mut skip = false;
    for a in args.iter().skip(1) {
        if skip {
            skip = false;
            continue;
        }
        if a.starts_with("--") {
            skip = !matches!(a.as_str(), "--quick" | "--no-ckpt");
            continue;
        }
        out.push(a.clone());
    }
    out
}
fn print_result(r: &selftest::TestResult) {
    let detail = if r.detail.is_empty() { String::new() } else { format!(" — {}", r.detail) };
    println!("{} {} ({:.0} ms){}", if r.ok { "PASS" } else { "FAIL" }, r.name, r.ms, detail);
}
fn finish(res: &[selftest::TestResult], json: Option<&String>) -> ! {
    let failed = res.iter().filter(|r| !r.ok).count();
    println!("\n{}/{} passed", res.len() - failed, res.len());
    if let Some(p) = json {
        std::fs::write(p, serde_json::to_string_pretty(res).unwrap()).expect("write results");
    }
    std::process::exit(if failed == 0 { 0 } else { 1 })
}
fn password(args: &[String]) -> Option<String> {
    flag(args, "--password-env").and_then(|v| std::env::var(v).ok())
}
fn this_device(secs: f64) -> calib::Device {
    calib::Device { name: "this device".into(), lane_c: calib::measure_c(secs), lane_r: calib::measure_r(secs, 2048), src: "measured now".into() }
}
fn platform() -> String {
    format!("{}-{}-{}-endian-{}-bit", std::env::consts::OS, std::env::consts::ARCH, if cfg!(target_endian = "big") { "big" } else { "little" }, usize::BITS)
}
fn die(e: impl std::fmt::Display) -> ! {
    eprintln!("error: {e}");
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let quick = args.iter().any(|a| a == "--quick");
    let json = flag(&args, "--json");
    let pos = positional(&args);
    match args.first().map(String::as_str) {
        Some("selftest") => {
            let res = selftest::run(pos.first().map(String::as_str).unwrap_or(""), quick, &mut print_result);
            finish(&res, json)
        }
        #[cfg(unix)]
        Some("brutal") => {
            let tmp = std::env::var("UNTYL_TMP").map(PathBuf::from).unwrap_or_else(|_| std::env::temp_dir().join(format!("untyl-brutal-{}", std::process::id())));
            let corpus = flag(&args, "--corpus").map(PathBuf::from);
            let res = brutal::run(pos.first().map(String::as_str).unwrap_or(""), quick, corpus, tmp, &mut print_result);
            finish(&res, json)
        }
        Some("bench") => println!("{}", serde_json::to_string_pretty(&calib::bench(2.0)).unwrap()),
        Some("lock") => {
            let [input, output] = [&pos[0], &pos[1]].map(PathBuf::from);
            let mut i = calib::PlanInput::new(flag(&args, "--seconds").and_then(|s| s.parse().ok()).unwrap_or_else(|| die("--seconds is required")));
            if let Some(t) = flag(&args, "--tier") {
                i.tier = t.clone();
            }
            if let Some(m) = flag(&args, "--mode") {
                i.mode = m.clone();
            }
            i.receiver = flag(&args, "--receiver").cloned();
            let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as f64;
            let me = this_device(0.3);
            i.sender_speed = Some(calib::Sender { name: "this computer".into(), lock_thread: me.lane_c, lock_total: me.lane_c * cores, src: "measured now".into() });
            i.p = (4.0 * cores) as u32;
            let o = calib::plan(&i).unwrap_or_else(|e| die(e));
            for w in &o.warnings {
                println!("note: {w}");
            }
            println!("locking: {} segments, lane R t = {}; expected lock time {:.0} s", o.plan.p, o.plan.t, o.predicted.sender_lock_seconds);
            let pw = password(&args);
            let r = files::lock_path(&input, &output, o.plan, LockOpts::default(), pw.as_deref()).unwrap_or_else(|e| die(e));
            println!("locked {} files, {} folders, {:.1} MB into {} ({:.1} MB)", r.pack.files, r.pack.dirs, r.pack.bytes as f64 / 1e6, output.display(), r.bytes as f64 / 1e6);
            for s in &r.pack.skipped {
                println!("skipped {s}");
            }
            for (name, t) in &o.predicted.devices {
                println!("  opens on {name}: ~{:.0} s", t.total[0]);
            }
        }
        Some("open") => {
            let [input, outdir] = [&pos[0], &pos[1]].map(PathBuf::from);
            let cap = files::inspect(&input, false).unwrap_or_else(|e| die(e));
            let a = calib::audit(&cap.h, &this_device(0.3));
            println!("this capsule needs ~{:.0} s here (stated by the sender: {:?} s)", a.honest_seconds[0], a.stated_seconds);
            if a.understated {
                println!("WARNING: the sender's note understates the real work");
            }
            let ck = if args.iter().any(|a| a == "--no-ckpt") { None } else { Some(files::ckpt_path(&input)) };
            if let Some(p) = ck.as_ref().filter(|p| p.exists()) {
                println!("resuming from {}", p.display());
            }
            // Live estimate from the measured progress rate (machine load changes real speed).
            let t0 = std::time::Instant::now();
            let first = std::sync::Mutex::new(None::<(f64, f64, f64)>);
            let report = |c: f64, r: f64| {
                let now = t0.elapsed().as_secs_f64();
                let (c0, r0, s0) = *first.lock().unwrap().get_or_insert((c, r, now));
                let dt = (now - s0).max(1e-9);
                let left = |p: f64, p0: f64| if p >= 1.0 { 0.0 } else if p > p0 { (1.0 - p) * dt / (p - p0) } else { f64::NAN };
                let eta = left(c, c0).max(left(r, r0));
                println!("progress: lane C {:.1}%, lane R {:.1}%, about {} left", c * 100.0, r * 100.0, if eta.is_finite() { format!("{eta:.0} s") } else { "? s".into() });
            };
            let k = files::solve_resumable(&cap, ck.as_deref(), 2.0, &report).unwrap_or_else(|e| die(e));
            let r = files::open_with_key(&input, &cap, &k, &outdir, password(&args).as_deref(), &Limits::default()).unwrap_or_else(|e| die(e));
            println!("opened {} files, {} folders, {:.1} MB into {}", r.files, r.dirs, r.bytes as f64 / 1e6, outdir.display());
        }
        Some("audit") => {
            let cap = files::inspect(Path::new(&pos[0]), false).unwrap_or_else(|e| die(e));
            println!("{}", serde_json::to_string_pretty(&calib::audit(&cap.h, &this_device(0.5))).unwrap());
        }
        Some("mkseeds") => mkseeds(Path::new(&pos[0])),
        Some("xmake") | Some("mkxplat") => {
            // Locks a capsule under production rules (64 MiB Argon2id password) for other platforms to open.
            let dir = Path::new(&pos[0]);
            let name = pos.get(1).cloned().unwrap_or_else(|| "native".into());
            std::fs::create_dir_all(dir).unwrap();
            let mut data: Vec<u8> = (0..=255u8).collect();
            data.extend(rand_vec(300_000));
            let pw = format!("{name} → ✓ café");
            let plan = Plan { p: 8, k: 1024, win: false, l: vec![200_000; 8], lmin: 0, lmax: 0, tb: 64, t: 20_000, m: 5, bits: 2048, cal: None };
            let lk = lock(plan, &data, Some(&pw), LockOpts::default()).unwrap_or_else(|e| die(e));
            std::fs::write(dir.join(format!("{name}.untyl")), &lk.capsule).unwrap();
            let meta = serde_json::json!({ "sha256": hex(&sha256(&[&data])), "password": pw, "platform": platform() });
            std::fs::write(dir.join(format!("{name}.json")), meta.to_string()).unwrap();
            println!("{} locked {}.untyl", platform(), name);
        }
        Some("xopen") => {
            // Opens every capsule in the folder (made on other platforms) and checks the payload.
            let dir = Path::new(&pos[0]);
            let mut names: Vec<_> = std::fs::read_dir(dir).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "json")).collect();
            names.sort();
            let mut failed = 0;
            for j in names {
                let meta: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&j).unwrap()).unwrap();
                let bytes = std::fs::read(j.with_extension("tlh")).unwrap();
                let r = parse(&bytes, false).and_then(|cap| {
                    let k = solve_parallel(&cap)?;
                    open(&cap, &k, meta["password"].as_str())
                });
                let ok = matches!(&r, Ok(pt) if hex(&sha256(&[pt])) == meta["sha256"].as_str().unwrap_or(""));
                failed += !ok as u32;
                println!("{} capsule from {} opened on {}{}", if ok { "PASS" } else { "FAIL" }, meta["platform"].as_str().unwrap_or("?"), platform(), match r { Err(e) => format!(": {e}"), _ => String::new() });
            }
            std::process::exit(if failed == 0 { 0 } else { 1 });
        }
        Some("xcheck") => {
            // Opens the capsule the browser made (production rules) and checks its payload hash.
            let r: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&pos[0]).unwrap()).unwrap();
            let x = &r["xplat"];
            let hexs = x["capsule_hex"].as_str().unwrap_or_else(|| die("no browser capsule in results"));
            let bytes: Vec<u8> = (0..hexs.len() / 2).map(|i| u8::from_str_radix(&hexs[2 * i..2 * i + 2], 16).unwrap()).collect();
            let cap = parse(&bytes, false).unwrap_or_else(|e| die(e));
            let k = solve_parallel(&cap).unwrap_or_else(|e| die(e));
            let pt = open(&cap, &k, x["password"].as_str()).unwrap_or_else(|e| die(e));
            let same = hex(&sha256(&[&pt])) == x["sha256"].as_str().unwrap_or("");
            println!("{} browser-made capsule ({} bytes) opened natively, payload {}", if same { "PASS" } else { "FAIL" }, bytes.len(), if same { "identical" } else { "DIFFERENT" });
            std::process::exit(if same { 0 } else { 1 });
        }
        _ => eprintln!("usage: untyl selftest|brutal|bench|lock|open|audit|mkseeds (see the top of src/bin/untyl.rs)"),
    }
}

/// Valid inputs for the coverage-guided fuzzers to mutate.
fn mkseeds(dir: &Path) {
    let t = LockOpts { chunk: 1024, gate: Gate { kind: GATE_KIND.into(), m_kib: 8, t: 1, p: 1 }, test: true };
    let base = Plan { p: 3, k: 1024, win: false, l: vec![300, 400, 200], lmin: 0, lmax: 0, tb: 64, t: 100, m: 2, bits: 2048, cal: None };
    for d in ["parse", "header", "resume", "unpack", "plan"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let plans = [base.clone(), Plan { win: true, lmin: 1024, lmax: 4096, l: vec![], ..base.clone() }, Plan { p: 1, l: vec![50], t: 3, m: 3, ..base.clone() }];
    for (i, p) in plans.iter().enumerate() {
        let lk = lock(p.clone(), &rand_vec(3000), if i == 1 { Some("pw") } else { None }, t.clone()).unwrap();
        std::fs::write(dir.join(format!("parse/c{i}.untyl")), &lk.capsule).unwrap();
        let cap = parse(&lk.capsule, true).unwrap();
        std::fs::write(dir.join(format!("header/h{i}.cbor")), encode(&cap.h)).unwrap();
    }
    let lk = lock(Plan { p: 3, l: vec![5000; 3], t: 2000, m: 4, ..base }, b"fixture", None, t).unwrap();
    std::fs::write(dir.join("resume-fixture.untyl"), &lk.capsule).unwrap();
    let mut s = Solver::new(parse(&lk.capsule, true).unwrap()).unwrap();
    for i in 0..6 {
        std::fs::write(dir.join(format!("resume/k{i}.ck")), s.checkpoint()).unwrap();
        let _ = s.work_c(3000);
        let _ = s.work_r(400);
    }
    let src = dir.join("tree");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(src.join("a.txt"), b"hello").unwrap();
    std::fs::write(src.join("sub/b.bin"), rand_vec(700)).unwrap();
    let (v, _) = untyl::archive::pack(&src, Vec::new()).unwrap();
    std::fs::write(dir.join("unpack/tree.tar"), v).unwrap();
    std::fs::write(dir.join("plan/p0.json"), r#"{"seconds": 3600, "tier": "determined", "receiver": "phone-mid-chrome", "sender": "laptop-gpu"}"#).unwrap();
    std::fs::write(dir.join("plan/p1.json"), r#"{"seconds": 86400, "mode": "floor", "window": [80000, 90000], "p": 64}"#).unwrap();
    println!("seeds written to {}", dir.display());
}
