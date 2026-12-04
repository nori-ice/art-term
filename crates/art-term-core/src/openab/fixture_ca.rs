//! Shared debug-fixture CA file loader. Platforms resolve the path —
//! `ART_TERM_OPENAB_FIXTURE_CA` on desktop/TUI, the operator-root
//! filename on Android — and call [`load`]; the env convention itself
//! stays platform-side. Every embedder shares one hardened read: the
//! pre-open metadata check, a `NOFOLLOW` open on unix, an opened-file
//! identity re-check, and a bounded read that rejects empty and
//! over-limit files.
use super::api::ApiError;
use std::io::Read;
use std::path::Path;

const MAX_CA_BYTES: u64 = 65536;
/// One byte past the limit so an over-limit file is detected by the
/// bytes actually read rather than by a truncated stream.
const READ_LIMIT: u64 = MAX_CA_BYTES + 1;

/// Read the fixture CA file at `path`. The path must be absolute and
/// name a plain non-symlink file of 1..=64 KiB; anything else is
/// `ApiError::Storage`.
pub fn load(path: &Path) -> Result<Vec<u8>, ApiError> {
    if !path.is_absolute() {
        return Err(ApiError::Storage);
    }
    let metadata = std::fs::symlink_metadata(path).map_err(|_| ApiError::Storage)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || !(1..=MAX_CA_BYTES).contains(&metadata.len())
    {
        return Err(ApiError::Storage);
    }
    let file = open_no_follow(path)?;
    // The opened descriptor must name the same file the metadata
    // check approved, so a path swapped between check and open cannot
    // smuggle in a symlink or a different file.
    let opened = file.metadata().map_err(|_| ApiError::Storage)?;
    if !opened.is_file() || !same_file(&metadata, &opened) {
        return Err(ApiError::Storage);
    }
    let mut bytes = Vec::new();
    file.take(READ_LIMIT)
        .read_to_end(&mut bytes)
        .map_err(|_| ApiError::Storage)?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_CA_BYTES {
        return Err(ApiError::Storage);
    }
    Ok(bytes)
}

/// Open for reading without following a final-component symlink.
/// `rustix` supplies the arch-correct `O_NOFOLLOW` on every unix —
/// the raw constant differs between Linux arches and Android bionic.
#[cfg(unix)]
fn open_no_follow(path: &Path) -> Result<std::fs::File, ApiError> {
    use rustix::fs::{open, Mode, OFlags};
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ApiError::Storage)?;
    Ok(std::fs::File::from(fd))
}

/// No `O_NOFOLLOW` outside unix; the metadata check plus the
/// opened-file identity comparison below still bound the read.
#[cfg(not(unix))]
fn open_no_follow(path: &Path) -> Result<std::fs::File, ApiError> {
    std::fs::File::open(path).map_err(|_| ApiError::Storage)
}

#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.ino() == b.ino() && a.dev() == b.dev()
}

#[cfg(not(unix))]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    a.len() == b.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_ca(dir: &tempfile::TempDir, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn loads_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_ca(&dir, "ca.der", b"fixture-ca");
        assert_eq!(load(&path).unwrap(), b"fixture-ca");
    }

    #[test]
    fn accepts_size_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_ca(&dir, "ca.der", &vec![0xAB; 65536]);
        assert_eq!(load(&path).unwrap().len(), 65536);
    }

    #[test]
    fn rejects_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load(&dir.path().join("absent.der")).is_err());
    }

    #[test]
    fn rejects_relative_path() {
        assert!(load(Path::new("ca.der")).is_err());
    }

    #[test]
    fn rejects_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load(dir.path()).is_err());
    }

    #[test]
    fn rejects_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_ca(&dir, "ca.der", b"");
        assert!(load(&path).is_err());
    }

    #[test]
    fn rejects_over_limit_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_ca(&dir, "ca.der", &vec![0xCD; 65537]);
        assert!(load(&path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = write_ca(&dir, "real.der", b"fixture-ca");
        let link = dir.path().join("link.der");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(load(&link).is_err());
    }
}
