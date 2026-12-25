//! Local secret storage for the bridge.
//!
//! Account data (API token, **unlocked private key**, bridge password) and
//! the metadata cache are sealed with a random 256-bit *vault key*. The vault
//! key lives in the OS keychain when available, otherwise in a 0600 file.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use onyx_client::SavedSession;
use serde::{Deserialize, Serialize};

pub fn data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("ONYX_BRIDGE_DIR") {
        return PathBuf::from(d);
    }
    #[cfg(target_os = "windows")]
    if let Ok(a) = std::env::var("APPDATA") {
        return PathBuf::from(a).join("onyx-bridge");
    }
    let home = std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    #[cfg(target_os = "macos")]
    return home.join("Library/Application Support/onyx-bridge");
    #[allow(unreachable_code)]
    std::env::var("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home.join(".config"))
        .join("onyx-bridge")
}

fn write_private(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub struct Vault {
    dir: PathBuf,
    key: [u8; 32],
}

#[derive(Serialize, Deserialize)]
pub struct AccountFile {
    pub session: SavedSession,
    /// Password local mail clients use for IMAP/SMTP on 127.0.0.1.
    pub bridge_password: String,
}

const KEYCHAIN_SERVICE: &str = "onyx-bridge";

#[cfg(feature = "keychain")]
fn keychain_get_or_create(dir: &Path) -> anyhow::Result<[u8; 32]> {
    let account = format!("vault-key:{}", dir.display());
    let entry = keyring::Entry::new(KEYCHAIN_SERVICE, &account)?;
    match entry.get_password() {
        Ok(hexkey) => parse_key(&hexkey),
        Err(keyring::Error::NoEntry) => {
            let key: [u8; 32] = rand::random();
            entry.set_password(&hex::encode(key))?;
            // Read back: some backends accept writes but persist nothing.
            parse_key(&entry.get_password()?)
        }
        Err(e) => Err(e.into()),
    }
}

fn parse_key(s: &str) -> anyhow::Result<[u8; 32]> {
    let v = hex::decode(s.trim()).context("vault key is not hex")?;
    v.try_into()
        .map_err(|_| anyhow::anyhow!("vault key has the wrong length"))
}

impl Vault {
    /// Open (or create) the vault in `dir`.
    pub fn open(dir: PathBuf, use_keychain: bool) -> anyhow::Result<Self> {
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let key_file = dir.join("vault.key");
        let key = if key_file.exists() {
            parse_key(&std::fs::read_to_string(&key_file)?)?
        } else {
            #[cfg(feature = "keychain")]
            let from_keychain = if use_keychain {
                match keychain_get_or_create(&dir) {
                    Ok(k) => Some(k),
                    Err(e) => {
                        tracing::warn!(
                            "OS keychain unavailable ({e}); storing the vault key in {}",
                            key_file.display()
                        );
                        None
                    }
                }
            } else {
                None
            };
            #[cfg(not(feature = "keychain"))]
            let from_keychain: Option<[u8; 32]> = {
                let _ = use_keychain;
                None
            };
            match from_keychain {
                Some(k) => k,
                None => {
                    let k: [u8; 32] = rand::random();
                    write_private(&key_file, hex::encode(k).as_bytes())?;
                    k
                }
            }
        };
        Ok(Self { dir, key })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn account_path(&self, address: &str) -> PathBuf {
        self.dir
            .join("accounts")
            .join(format!("{}.sealed", sanitize(address)))
    }

    pub fn cache_path(&self, address: &str) -> PathBuf {
        self.dir
            .join("cache")
            .join(format!("{}.sealed", sanitize(address)))
    }

    /// Contacts and calendars, for address book and calendar apps.
    pub fn dav_path(&self, address: &str) -> PathBuf {
        self.dir
            .join("cache")
            .join(format!("{}.dav.sealed", sanitize(address)))
    }

    pub fn seal(&self, data: &[u8], label: &str) -> Vec<u8> {
        onyx_crypto::lock::seal(&self.key, data, label.as_bytes())
    }

    pub fn open_sealed(&self, data: &[u8], label: &str) -> anyhow::Result<Vec<u8>> {
        onyx_crypto::lock::open(&self.key, data, label.as_bytes())
            .map_err(|_| anyhow::anyhow!("cannot decrypt local data (vault key changed?)"))
    }

    pub fn write_sealed(&self, path: &Path, data: &[u8], label: &str) -> anyhow::Result<()> {
        write_private(path, &self.seal(data, label))
    }

    pub fn read_sealed(&self, path: &Path, label: &str) -> anyhow::Result<Vec<u8>> {
        self.open_sealed(&std::fs::read(path)?, label)
    }

    pub fn save_account(&self, a: &AccountFile) -> anyhow::Result<()> {
        let addr = &a.session.account.username;
        self.write_sealed(
            &self.account_path(addr),
            &serde_json::to_vec(a)?,
            &format!("account:{addr}"),
        )
    }

    pub fn load_account(&self, address: &str) -> anyhow::Result<AccountFile> {
        let p = self.account_path(address);
        if !p.exists() {
            bail!("not logged in as {address}; run `onyx-bridge login`");
        }
        Ok(serde_json::from_slice(&self.read_sealed(
            &p,
            &format!("account:{}", address.to_lowercase()),
        )?)?)
    }

    pub fn remove_account(&self, address: &str) -> anyhow::Result<()> {
        let _ = std::fs::remove_file(self.account_path(address));
        let _ = std::fs::remove_file(self.cache_path(address));
        let _ = std::fs::remove_file(self.dav_path(address));
        Ok(())
    }

    pub fn list_accounts(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.dir.join("accounts"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                e.file_name()
                    .to_str()
                    .and_then(|n| n.strip_suffix(".sealed"))
                    .map(|s| s.to_string())
            })
            .collect();
        v.sort();
        v
    }
}

fn sanitize(addr: &str) -> String {
    addr.to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "@.-_+".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn generate_bridge_password() -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut r = rand::thread_rng();
    (0..20)
        .map(|_| CHARS[r.gen_range(0..CHARS.len())] as char)
        .collect()
}

/// Constant-time string comparison.
pub fn ct_eq(a: &str, b: &str) -> bool {
    use sha2::{Digest, Sha256};
    let (x, y) = (Sha256::digest(a.as_bytes()), Sha256::digest(b.as_bytes()));
    x.iter()
        .zip(y.iter())
        .fold(0u8, |acc, (p, q)| acc | (p ^ q))
        == 0
}
