//! Filesystem access for a vault directory: validated relative paths, atomic writes, locking,
//! and file layout.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use crate::crypto::random;
use crate::day::Day;
use crate::error::{Error, Result};

pub const VAULT_FILE: &str = "vault.json";
pub const SEGMENTS_DIR: &str = "segments";
const LOCK_FILE: &str = ".lock";
const TMP_MARKER: &str = ".tmp-";

#[derive(Clone)]
pub struct FsStore {
    root: PathBuf,
}

impl FsStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolves a vault-relative path, rejecting anything that could escape the vault
    /// (absolute paths, `..`, prefixes).
    fn resolve(&self, rel: &str) -> Result<PathBuf> {
        let p = Path::new(rel);
        if rel.is_empty() || !p.components().all(|c| matches!(c, Component::Normal(_))) {
            return Err(Error::malformed(rel, "invalid path inside vault"));
        }
        Ok(self.root.join(p))
    }

    pub fn exists(&self, rel: &str) -> bool {
        self.resolve(rel).is_ok_and(|p| p.exists())
    }

    pub fn read(&self, rel: &str, max_len: u64) -> Result<Vec<u8>> {
        let path = self.resolve(rel)?;
        let len = fs::metadata(&path)?.len();
        if len > max_len {
            return Err(Error::malformed(rel, "file too large"));
        }
        Ok(fs::read(path)?)
    }

    /// Writes `bytes` so that the file either has its old content or the complete new content,
    /// never a partial write.
    pub fn write_atomic(&self, rel: &str, bytes: &[u8]) -> Result<()> {
        let path = self.resolve(rel)?;
        let dir = path.parent().expect("resolved paths have a parent");
        create_private_dir_all(dir)?;
        let name = path
            .file_name()
            .expect("resolved paths have a file name")
            .to_string_lossy();
        let tmp = dir.join(format!(".{name}{TMP_MARKER}{}", hex(&random::<6>()?)));

        let result = (|| -> io::Result<()> {
            let mut f = open_private_new(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &path)?;
            sync_dir(dir)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        Ok(result?)
    }

    pub fn remove(&self, rel: &str) -> Result<()> {
        let path = self.resolve(rel)?;
        fs::remove_file(&path)?;
        if let Some(dir) = path.parent() {
            sync_dir(dir)?;
        }
        Ok(())
    }

    /// Lists all `.sdx` files under `segments/`, as vault-relative paths with `/` separators.
    pub fn list_segments(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        let base = self.root.join(SEGMENTS_DIR);
        if base.exists() {
            walk(&base, SEGMENTS_DIR, &mut out)?;
        }
        out.sort();
        Ok(out)
    }

    /// Removes leftovers of interrupted atomic writes. Their contents are ciphertext anyway.
    pub fn cleanup_temp_files(&self) -> Result<usize> {
        fn go(dir: &Path, n: &mut usize) -> io::Result<()> {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                if entry.file_type()?.is_dir() {
                    go(&path, n)?;
                } else if entry.file_name().to_string_lossy().contains(TMP_MARKER) {
                    fs::remove_file(&path)?;
                    *n += 1;
                }
            }
            Ok(())
        }
        let mut n = 0;
        if self.root.exists() {
            go(&self.root, &mut n)?;
        }
        Ok(n)
    }

    /// Takes an exclusive advisory lock on the vault for the lifetime of the guard.
    pub fn lock_exclusive(&self) -> Result<VaultLock> {
        create_private_dir_all(&self.root)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.root.join(LOCK_FILE))?;
        match file.try_lock() {
            Ok(()) => Ok(VaultLock { _file: file }),
            Err(fs::TryLockError::WouldBlock) => Err(Error::VaultBusy),
            Err(fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }
}

/// Released (unlocked) when dropped, together with the file handle.
pub struct VaultLock {
    _file: File,
}

fn walk(dir: &Path, rel: &str, out: &mut Vec<String>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let rel_child = format!("{rel}/{name}");
        if entry.file_type()?.is_dir() {
            walk(&entry.path(), &rel_child, out)?;
        } else if name.ends_with(".sdx") {
            out.push(rel_child);
        }
    }
    Ok(())
}

pub fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

fn open_private_new(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `segments/YYYY/MM/YYYY-MM-DD_<first 4 bytes of file_id>.sdx`.
pub fn standard_segment_path(day: Day, file_id: &[u8; 16]) -> String {
    let (y, m, _) = day.ymd();
    format!(
        "{SEGMENTS_DIR}/{y:04}/{m:02}/{day}_{}.sdx",
        hex(&file_id[..4])
    )
}

/// `segments/x/<first byte hex>/<file_id hex>.sdx`.
pub fn hidden_segment_path(file_id: &[u8; 16]) -> String {
    format!(
        "{SEGMENTS_DIR}/x/{}/{}.sdx",
        hex(&file_id[..1]),
        hex(file_id)
    )
}

/// Extracts the day from a standard-mode file name, if it has that shape.
pub fn day_from_standard_path(rel: &str) -> Option<Day> {
    let name = rel.rsplit('/').next()?;
    let (date, rest) = name.split_once('_')?;
    if rest.len() != 8 + 4 || !rest.ends_with(".sdx") {
        return None;
    }
    date.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_escaping_paths() {
        let s = FsStore::new("/tmp/vault");
        for p in ["../x", "/etc/passwd", "a/../../b", "", "./a"] {
            assert!(s.resolve(p).is_err(), "{p}");
        }
        assert!(s.resolve("segments/2026/09/a.sdx").is_ok());
    }

    #[test]
    fn atomic_write_and_list() {
        let dir = tempfile::tempdir().unwrap();
        let s = FsStore::new(dir.path());
        let day = Day::from_ymd(2026, 9, 28).unwrap();
        let rel = standard_segment_path(day, &[0xab; 16]);
        assert_eq!(rel, "segments/2026/09/2026-09-28_abababab.sdx");
        s.write_atomic(&rel, b"one").unwrap();
        s.write_atomic(&rel, b"two").unwrap();
        assert_eq!(s.read(&rel, 10).unwrap(), b"two");
        assert_eq!(s.list_segments().unwrap(), vec![rel.clone()]);
        assert_eq!(day_from_standard_path(&rel), Some(day));
        assert_eq!(day_from_standard_path(&hidden_segment_path(&[1; 16])), None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join(&rel))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn second_lock_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let s = FsStore::new(dir.path());
        let g = s.lock_exclusive().unwrap();
        assert!(matches!(s.lock_exclusive(), Err(Error::VaultBusy)));
        drop(g);
        assert!(s.lock_exclusive().is_ok());
    }
}
