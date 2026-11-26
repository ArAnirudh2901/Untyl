//! Files and folders as a tar stream. `pack` walks a path; `unpack` extracts safely.
//!
//! Extraction accepts only regular files and directories with relative paths that never leave
//! the target folder. It never overwrites, never creates links, and strips setuid/setgid/sticky
//! bits, so a hostile sender cannot write outside the target or plant privileged files.
use crate::util::{error, Code, Error, Result};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};
use unicode_normalization::UnicodeNormalization;

fn ioe(e: io::Error) -> Error {
    error(Code::Io, e.to_string())
}
/// Unix keeps the permission bits; other systems keep only "read-only".
#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(mode))
}
#[cfg(not(unix))]
fn set_mode(p: &Path, mode: u32) -> io::Result<()> {
    let mut perm = fs::metadata(p)?.permissions();
    perm.set_readonly(mode & 0o200 == 0);
    fs::set_permissions(p, perm)
}
fn unsafe_(msg: impl Into<String>) -> Error {
    error(Code::Unsafe, msg)
}

#[derive(Default, Debug, Clone, serde::Serialize)]
pub struct PackReport {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub skipped: Vec<String>,
}

/// Packs a file or folder. The top-level entry is the input's own name; a top-level symbolic
/// link is followed. Every name is checked against the extraction rules first, so a capsule we
/// create can always be opened again.
pub fn pack<W: Write>(src: &Path, w: W) -> Result<(W, PackReport)> {
    let name = src.file_name().ok_or_else(|| error(Code::Io, "input has no file name"))?.to_owned();
    let real = if fs::symlink_metadata(src).map_err(ioe)?.file_type().is_symlink() { fs::canonicalize(src).map_err(ioe)? } else { src.to_path_buf() };
    let mut b = tar::Builder::new(w);
    b.follow_symlinks(false);
    let mut r = PackReport::default();
    let mut seen = HashSet::new();
    walk(&mut b, &real, Path::new(&name), &mut r, &mut seen)?;
    let w = b.into_inner().map_err(ioe)?;
    Ok((w, r))
}

fn header_for(m: &fs::Metadata) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.set_metadata_in_mode(m, tar::HeaderMode::Complete);
    h.set_uid(0); // do not leak the sender's account ids
    h.set_gid(0);
    h
}

fn walk<W: Write>(b: &mut tar::Builder<W>, path: &Path, rel: &Path, r: &mut PackReport, seen: &mut HashSet<String>) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(ioe)?;
    let ft = m.file_type();
    if !ft.is_symlink() {
        safe_rel(rel, &Limits::default()).map_err(|e| error(Code::Param, format!("cannot lock {}: {} (it could not be opened again)", rel.display(), e.msg)))?;
        if !seen.insert(rel.to_string_lossy().nfc().collect::<String>()) {
            return Err(error(Code::Param, format!("cannot lock {}: another name differs only in Unicode form", rel.display())));
        }
    }
    if ft.is_symlink() {
        r.skipped.push(format!("{} (symbolic link)", rel.display()));
    } else if ft.is_dir() {
        let mut h = header_for(&m);
        h.set_size(0);
        b.append_data(&mut h, rel, io::empty()).map_err(ioe)?;
        r.dirs += 1;
        let mut kids: Vec<fs::DirEntry> = fs::read_dir(path).map_err(ioe)?.collect::<io::Result<_>>().map_err(ioe)?;
        kids.sort_by_key(|e| e.file_name());
        for k in kids {
            walk(b, &k.path(), &rel.join(k.file_name()), r, seen)?;
        }
    } else if ft.is_file() {
        let f = fs::File::open(path).map_err(ioe)?;
        let mut h = header_for(&m);
        b.append_data(&mut h, rel, f.take(m.len())).map_err(ioe)?;
        if fs::symlink_metadata(path).map_err(ioe)?.len() != m.len() {
            return Err(error(Code::Io, format!("{} changed while it was being locked", rel.display())));
        }
        r.files += 1;
        r.bytes += m.len();
    } else {
        r.skipped.push(format!("{} (special file)", rel.display()));
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct Limits {
    pub max_entries: u64,
    pub max_bytes: u64,
    pub max_depth: usize,
    pub max_path: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Limits { max_entries: 1_000_000, max_bytes: u64::MAX, max_depth: 256, max_path: 4096 }
    }
}

#[derive(Default, Debug, Clone, serde::Serialize)]
pub struct UnpackReport {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
}

/// Names Windows cannot create or that alias devices.
pub fn windows_reserved(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    let dev = matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (base.len() == 4 && (base.starts_with("COM") || base.starts_with("LPT")) && matches!(base.as_bytes()[3], b'1'..=b'9'));
    dev || name.ends_with('.') || name.ends_with(' ') || name.chars().any(|c| "<>:\"|?*".contains(c) || (c as u32) < 32)
}

/// Turns an archive path into a safe relative path, or explains why it is refused.
pub fn safe_rel(p: &Path, lim: &Limits) -> Result<PathBuf> {
    let s = p.to_string_lossy();
    // A backslash is an ordinary character on Unix but a separator on Windows.
    if (cfg!(windows) && s.contains('\\')) || s.contains('\0') {
        return Err(unsafe_(format!("refused path {s:?}: backslash or NUL")));
    }
    if s.len() > lim.max_path {
        return Err(unsafe_("refused path: too long"));
    }
    let mut out = PathBuf::new();
    let mut depth = 0;
    for c in p.components() {
        match c {
            Component::Normal(x) => {
                if x.len() > 255 {
                    return Err(unsafe_("refused path: a name is longer than 255 bytes"));
                }
                if cfg!(windows) && windows_reserved(&x.to_string_lossy()) {
                    return Err(unsafe_(format!("refused path {s:?}: not a valid Windows name")));
                }
                out.push(x);
                depth += 1;
            }
            Component::CurDir => {}
            _ => return Err(unsafe_(format!("refused path {s:?}: absolute, or leaves the folder"))),
        }
    }
    if depth == 0 {
        return Err(unsafe_("refused an empty path"));
    }
    if depth > lim.max_depth {
        return Err(unsafe_("refused path: nested too deeply"));
    }
    Ok(out)
}

/// Extracts into `dest`, which must not exist yet. On error the caller removes `dest`.
pub fn unpack<R: Read>(r: R, dest: &Path, lim: &Limits) -> Result<UnpackReport> {
    fs::create_dir(dest).map_err(ioe)?;
    let mut a = tar::Archive::new(r);
    let mut rep = UnpackReport::default();
    let mut seen = HashSet::new();
    let mut dirs: Vec<(PathBuf, u32)> = vec![];
    let (mut total, mut count) = (0u64, 0u64);
    for e in a.entries().map_err(|e| unsafe_(format!("not a valid archive: {e}")))? {
        let mut e = e.map_err(|e| unsafe_(format!("broken archive entry: {e}")))?;
        count += 1;
        if count > lim.max_entries {
            return Err(unsafe_("archive has too many entries"));
        }
        let raw = e.path().map_err(|e| unsafe_(format!("bad entry name: {e}")))?.into_owned();
        let rel = safe_rel(&raw, lim)?;
        let key: String = rel.to_string_lossy().nfc().collect();
        if !seen.insert(key) {
            return Err(unsafe_(format!("duplicate entry {}", rel.display())));
        }
        let out = dest.join(&rel);
        let mode = e.header().mode().unwrap_or(0o644) & 0o777;
        let kind = e.header().entry_type();
        if kind.is_dir() {
            fs::create_dir_all(&out).map_err(|e| unsafe_(format!("cannot create folder {}: {e}", rel.display())))?;
            dirs.push((out, mode));
            rep.dirs += 1;
        } else if kind.is_file() || kind == tar::EntryType::Continuous {
            if let Some(p) = out.parent() {
                fs::create_dir_all(p).map_err(|e| unsafe_(format!("cannot create folder for {}: {e}", rel.display())))?;
            }
            let mut f = OpenOptions::new().write(true).create_new(true).open(&out).map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    unsafe_(format!("{} collides with another name in the archive (names differing only by case or Unicode form?)", rel.display()))
                } else {
                    error(Code::Io, format!("this disk cannot create {}: {e}", rel.display()))
                }
            })?;
            // Read errors come from the archive (corrupt or hostile); write errors from the disk.
            let mut buf = vec![0u8; 1 << 16];
            let mut n = 0u64;
            loop {
                let r = match e.read(&mut buf) {
                    Ok(0) => break,
                    Ok(r) => r,
                    Err(err) => return Err(unsafe_(format!("broken data for {}: {err}", rel.display()))),
                };
                n += r as u64;
                if total + n > lim.max_bytes {
                    return Err(unsafe_("archive is larger than allowed"));
                }
                f.write_all(&buf[..r]).map_err(|err| error(Code::Io, format!("cannot write {}: {err}", rel.display())))?;
            }
            total += n;
            if let Ok(t) = e.header().mtime() {
                let _ = f.set_modified(UNIX_EPOCH + Duration::from_secs(t));
            }
            drop(f);
            set_mode(&out, mode).map_err(ioe)?;
            rep.files += 1;
            rep.bytes += n;
        } else {
            return Err(unsafe_(format!("{}: {:?} entries are not allowed (only files and folders)", rel.display(), kind)));
        }
    }
    for (d, mode) in dirs.into_iter().rev() {
        let _ = set_mode(&d, mode | 0o700);
    }
    Ok(rep)
}
