//! Guards against running as the wrong system user.
//!
//! SQLite creates `onyx.db` (and its `-wal`/`-shm` files) with the uid of
//! whoever opens it first. If an admin command runs as root while the
//! service runs as `onyxmail`, the service ends up with a database it can
//! read but not write ("attempt to write a readonly database").

use std::path::Path;

use anyhow::bail;

use crate::config::Config;

/// Set to `1` to skip the data-directory owner check.
pub const OVERRIDE_ENV: &str = "ONYX_ALLOW_WRONG_USER";

/// Refuse to continue when the effective user is not the owner of
/// `data_dir`: files created now would be unusable for the service.
pub fn check_data_dir_owner(cfg: &Config) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if std::env::var(OVERRIDE_ENV).is_ok_and(|v| v == "1") {
            return Ok(());
        }
        let Ok(meta) = std::fs::metadata(&cfg.data_dir) else {
            return Ok(()); // not created yet: whoever creates it owns it
        };
        // SAFETY: geteuid has no preconditions and cannot fail.
        let me = unsafe { libc::geteuid() };
        let owner = meta.uid();
        if owner != me {
            let owner_name = user_name(owner);
            bail!(
                "{} is owned by {owner_name}, but this command runs as {}.\n\
                 Files it creates would not be writable by the service. Run it as the owner:\n  \
                 sudo -u {owner_name} onyx-server ...\n\
                 (set {OVERRIDE_ENV}=1 to skip this check)",
                cfg.data_dir.display(),
                user_name(me),
            );
        }
    }
    #[cfg(not(unix))]
    let _ = cfg;
    Ok(())
}

/// Fail early, with a fix, when existing database files cannot be written.
pub fn check_db_writable(db_path: &Path) -> anyhow::Result<()> {
    let mut bad = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        let p = format!("{}{suffix}", db_path.display());
        let p = Path::new(&p);
        if !p.exists() {
            continue;
        }
        if let Err(e) = std::fs::OpenOptions::new().write(true).open(p) {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                bad.push(describe(p));
            } else {
                return Err(anyhow::Error::new(e).context(format!("opening {}", p.display())));
            }
        }
    }
    if !bad.is_empty() {
        let dir = db_path.parent().unwrap_or(Path::new("."));
        bail!(
            "the database is not writable by this user:\n  {}\n\
             This usually means an admin command was run as root instead of `sudo -u onyxmail`.\n\
             Fix: sudo chown -R onyxmail:onyxmail {}",
            bad.join("\n  "),
            dir.display(),
        );
    }
    Ok(())
}

fn describe(p: &Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = std::fs::metadata(p) {
            return format!("{} (owner {})", p.display(), user_name(m.uid()));
        }
    }
    p.display().to_string()
}

/// Name for a uid from /etc/passwd, or the number.
#[cfg(unix)]
fn user_name(uid: u32) -> String {
    std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                let mut f = l.split(':');
                let name = f.next()?;
                let id: u32 = f.nth(1)?.parse().ok()?;
                (id == uid).then(|| name.to_string())
            })
        })
        .unwrap_or_else(|| format!("uid {uid}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writable_db_passes() {
        let d = tempfile::tempdir().unwrap();
        let db = d.path().join("onyx.db");
        assert!(check_db_writable(&db).is_ok()); // missing files are fine
        std::fs::write(&db, b"").unwrap();
        assert!(check_db_writable(&db).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn readonly_db_is_reported() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root can write anything
        }
        let d = tempfile::tempdir().unwrap();
        let db = d.path().join("onyx.db");
        std::fs::write(&db, b"").unwrap();
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o444)).unwrap();
        let e = check_db_writable(&db).unwrap_err().to_string();
        assert!(e.contains("chown"), "{e}");
    }
}
