//! File and folder capsules on disk: streaming, constant memory, atomic results.
use crate::archive::{self, Limits, PackReport, UnpackReport};
use crate::capsule::*;
use crate::header::CAP_HEADER;
use crate::util::*;
use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

fn ioe(e: io::Error) -> Error {
    error(Code::Io, e.to_string())
}
fn sibling(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}
/// A unique temporary name next to `p`, so a crashed run never blocks the next one.
fn partial(p: &Path) -> PathBuf {
    sibling(p, &format!(".untyl-partial-{}", hex(&rand_vec(6))))
}

pub struct LockReport {
    pub pack: PackReport,
    pub k_time: [u8; 32],
    pub bytes: u64,
}

/// Locks a file or folder into `output` (written as `output.partial`, renamed when complete).
pub fn lock_path(input: &Path, output: &Path, plan: Plan, opts: LockOpts, password: Option<&str>) -> Result<LockReport> {
    let tmp = partial(output);
    if output.exists() {
        return fail(Code::Io, "output already exists");
    }
    let test = opts.test;
    let job = LockJob::new(plan, opts)?;
    let ends = job.ends_cpu();
    let sealed = job.seal(&ends, password)?;
    let res = (|| -> Result<PackReport> {
        let f = fs::File::create(&tmp).map_err(ioe)?;
        let enc = Encryptor::new(&sealed, BufWriter::with_capacity(1 << 20, f)).map_err(ioe)?;
        let (enc, rep) = archive::pack(input, enc)?;
        let w = enc.finish().map_err(ioe)?;
        w.into_inner().map_err(|e| ioe(e.into_error()))?.sync_all().map_err(ioe)?;
        let len = fs::metadata(&tmp).map_err(ioe)?.len();
        parse_header(&read_head(&tmp)?, len, test)?; // a receiver must accept it
        Ok(rep)
    })();
    match res {
        Ok(rep) => {
            let bytes = fs::metadata(&tmp).map_err(ioe)?.len();
            fs::rename(&tmp, output).map_err(ioe)?;
            Ok(LockReport { pack: rep, k_time: sealed.k_time, bytes })
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Reads the prefix and header of a capsule file.
pub fn read_head(path: &Path) -> Result<Vec<u8>> {
    let mut f = fs::File::open(path).map_err(ioe)?;
    let mut pre = [0u8; 8];
    f.read_exact(&mut pre).map_err(|_| error(Code::Format, "not a TLH-2 capsule"))?;
    let hl = u32::from_be_bytes(pre[4..8].try_into().unwrap()) as usize;
    if hl > CAP_HEADER {
        return fail(Code::Format, "bad header length");
    }
    let mut head = pre.to_vec();
    head.resize(8 + hl, 0);
    f.read_exact(&mut head[8..]).map_err(|_| error(Code::Format, "capsule is truncated"))?;
    Ok(head)
}

/// Parses and validates a capsule file without reading its payload.
pub fn inspect(path: &Path, test: bool) -> Result<Capsule> {
    let len = fs::metadata(path).map_err(ioe)?.len();
    parse_header(&read_head(path)?, len, test)
}

/// Solves, authenticates every chunk and extracts. The result appears at `outdir` only if
/// everything succeeded; otherwise nothing is left behind.
pub fn open_path(capsule: &Path, outdir: &Path, password: Option<&str>, test: bool, lim: &Limits) -> Result<UnpackReport> {
    let cap = inspect(capsule, test)?;
    let k = solve_resumable(&cap, None, 5.0, &|_, _| {})?;
    open_with_key(capsule, &cap, &k, outdir, password, lim)
}

/// Checkpoint file used by `solve_resumable` for a capsule at `capsule`.
pub fn ckpt_path(capsule: &Path) -> PathBuf {
    sibling(capsule, ".untyl-ckpt")
}

/// Solves both lanes on two threads. With `ckpt`, progress is saved there every `every_s`
/// seconds (atomically) and resumed from it, so a crash or power cut loses at most that much.
pub fn solve_resumable(cap: &Capsule, ckpt: Option<&Path>, every_s: f64, progress: &(dyn Fn(f64, f64) + Sync)) -> Result<[u8; 32]> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    let mut light = cap.clone();
    light.bytes = vec![];
    let mut a = Solver::new(light.clone())?;
    let mut b = Solver::new(light)?;
    if let Some(p) = ckpt {
        if let Ok(bytes) = fs::read(p) {
            if a.resume(&bytes).is_ok() {
                b.resume(&bytes)?;
            }
        }
    }
    let (a, b, done) = (Mutex::new(a), Mutex::new(b), AtomicBool::new(false));
    let save = || -> Result<()> {
        if let Some(p) = ckpt {
            let ca = a.lock().unwrap().checkpoint();
            let cb = b.lock().unwrap().checkpoint();
            let m = merge_checkpoints(&ca, &cb)?;
            let tmp = partial(p);
            fs::write(&tmp, &m).map_err(ioe)?;
            fs::rename(&tmp, p).map_err(ioe)?;
        }
        Ok(())
    };
    let (rc, rr) = std::thread::scope(|s| {
        let ha = s.spawn(|| -> Result<()> {
            loop {
                if a.lock().unwrap().work_c(1 << 21)? {
                    return Ok(());
                }
                std::thread::yield_now();
            }
        });
        let hb = s.spawn(|| -> Result<()> {
            loop {
                if b.lock().unwrap().work_r(1 << 11)? {
                    return Ok(());
                }
                std::thread::yield_now();
            }
        });
        s.spawn(|| {
            let mut last = now_ms();
            while !done.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(50));
                if now_ms() - last >= every_s * 1000.0 {
                    let _ = save();
                    let (pc, _) = a.lock().unwrap().progress();
                    let (_, pr) = b.lock().unwrap().progress();
                    progress(pc, pr);
                    last = now_ms();
                }
            }
        });
        let rc = ha.join().expect("lane C thread");
        let rr = hb.join().expect("lane R thread");
        done.store(true, Ordering::Relaxed);
        (rc, rr)
    });
    if rc.is_err() || rr.is_err() {
        let _ = save();
        rc?;
        rr?;
    }
    let (kc, kr) = (a.lock().unwrap().kc().unwrap(), b.lock().unwrap().kr().unwrap());
    if let Some(p) = ckpt {
        let _ = fs::remove_file(p);
    }
    Ok(derive_time(&kc, &kr, &cap.hh))
}

pub fn open_with_key(capsule: &Path, cap: &Capsule, k: &[u8; 32], outdir: &Path, password: Option<&str>, lim: &Limits) -> Result<UnpackReport> {
    let tmp = partial(outdir);
    if outdir.exists() {
        return fail(Code::Io, "output folder already exists");
    }
    let mut f = fs::File::open(capsule).map_err(ioe)?;
    if f.metadata().map_err(ioe)?.len() != cap.total {
        return fail(Code::Io, "capsule changed on disk");
    }
    f.seek(SeekFrom::Start(cap.off as u64)).map_err(ioe)?;
    let mut dec = Decryptor::new(cap, k, password, BufReader::with_capacity(1 << 20, f))?;
    let res = archive::unpack(&mut dec, &tmp, lim).and_then(|rep| {
        // Authenticate everything after the archive's end marker too.
        io::copy(&mut dec, &mut io::sink()).map_err(|_| error(Code::Auth, "the payload is corrupted"))?;
        Ok(rep)
    });
    let res = match res {
        Err(_) if dec.failed => Err(error(Code::Auth, "the payload is corrupted or was altered")),
        r => r,
    };
    match res {
        Ok(rep) => {
            fs::rename(&tmp, outdir).map_err(ioe)?;
            Ok(rep)
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            Err(e)
        }
    }
}
