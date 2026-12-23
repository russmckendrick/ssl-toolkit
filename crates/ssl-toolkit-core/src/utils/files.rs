//! Save files without losing old ones or exposing private keys

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Write a new file. Refuses to replace one unless `force` is set, and keeps
/// other users out of files that are `private`.
pub fn save(path: &Path, bytes: &[u8], private: bool, force: bool) -> io::Result<()> {
    let explain = |e: io::Error| {
        let message = match e.kind() {
            io::ErrorKind::AlreadyExists => {
                format!(
                    "{} already exists. Use --force to replace it",
                    path.display()
                )
            }
            _ => format!(
                "{}: {}",
                path.display(),
                crate::tls::handshake::plain_io_error(&e)
            ),
        };
        io::Error::new(e.kind(), message)
    };
    if !force {
        return create(path, private)
            .and_then(|mut f| f.write_all(bytes))
            .map_err(explain);
    }
    // Write beside the old file and swap, so a failure leaves the old one whole.
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.tmp", std::process::id()));
    let temp: PathBuf = path.with_file_name(name);
    create(&temp, private)
        .and_then(|mut f| f.write_all(bytes))
        .and_then(|()| std::fs::rename(&temp, path))
        .inspect_err(|_| {
            std::fs::remove_file(&temp).ok();
        })
        .map_err(explain)
}

fn create(path: &Path, private: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_old_files_unless_forced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.pem");
        save(&path, b"one", false, false).unwrap();
        let e = save(&path, b"two", false, false).unwrap_err();
        assert!(e.to_string().contains("--force"));
        assert_eq!(std::fs::read(&path).unwrap(), b"one");
        save(&path, b"two", false, true).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn private_files_are_private_even_when_replacing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.pem");
        save(&path, b"public", false, false).unwrap();
        save(&path, b"secret", true, true).unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
}
