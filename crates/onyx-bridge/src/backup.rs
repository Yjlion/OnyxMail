//! `export`, `import` and `decrypt-backup`: whole mailboxes to and from
//! files, for backups and for changing servers.

use std::fs::File;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use onyx_client::Session;
use onyx_client::archive::{self, ExportOptions, FileKind, FolderRef, Format, Importer};

use crate::vault::Vault;

/// The account to work on: the named one, or the only one there is.
pub fn session(vault: &Vault, user: Option<&str>) -> anyhow::Result<Session> {
    let name = match user {
        Some(u) => u.trim().to_lowercase(),
        None => match vault.list_accounts().as_slice() {
            [one] => one.clone(),
            [] => bail!("no accounts; run `onyx-bridge login` first"),
            _ => bail!("more than one account is configured; choose one with --user"),
        },
    };
    Ok(Session::restore(&vault.load_account(&name)?.session)?)
}

/// The backup password, from the environment variable `var` or a prompt.
pub fn password(var: Option<&str>, new: bool) -> anyhow::Result<String> {
    if let Some(v) = var {
        return std::env::var(v).with_context(|| format!("${v} is not set"));
    }
    let p = rpassword::prompt_password("Backup password: ")?;
    if new {
        if p.chars().count() < 8 {
            bail!("use at least 8 characters");
        }
        if rpassword::prompt_password("Again: ")? != p {
            bail!("the passwords do not match");
        }
    }
    Ok(p)
}

/// A progress line on a terminal; silent otherwise.
fn progress(done: u64, total: u64) -> bool {
    if std::io::stderr().is_terminal() {
        let pct = (done * 100).checked_div(total).unwrap_or(100);
        eprint!("\r{done} of {total} ({pct}%)  ");
    }
    true
}

/// Create a file only the user can read; never overwrite one.
fn create_private(path: &Path) -> anyhow::Result<File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
        .with_context(|| format!("creating {}", path.display()))
}

pub struct Export {
    pub out: PathBuf,
    pub format: Format,
    /// Folder names; empty for all.
    pub folders: Vec<String>,
    pub contacts: bool,
    pub calendars: bool,
    pub password: Option<String>,
    pub volume_size: usize,
}

pub async fn export(s: &Session, e: Export) -> anyhow::Result<()> {
    std::fs::create_dir_all(&e.out).with_context(|| format!("creating {}", e.out.display()))?;
    let folders = if e.folders.is_empty() {
        None
    } else {
        let all = s.mailboxes().await?;
        let mut ids = Vec::new();
        for n in &e.folders {
            let m = all.iter().find(|m| m.name.eq_ignore_ascii_case(n));
            ids.push(m.with_context(|| format!("there is no folder {n:?}"))?.id);
        }
        Some(ids)
    };
    let opts = ExportOptions {
        format: e.format,
        folders,
        contacts: e.contacts,
        calendars: e.calendars,
        password: e.password,
        volume_size: e.volume_size,
    };
    let mut written = Vec::new();
    let report = s
        .export(&opts, &progress, |v| {
            let path = e.out.join(&v.name);
            create_private(&path)
                .and_then(|mut f| Ok(f.write_all(&v.data).and_then(|()| f.sync_all())?))
                .map_err(|e| onyx_client::Error::Other(format!("{e:#}")))?;
            written.push(path);
            Ok(())
        })
        .await?;
    if std::io::stderr().is_terminal() {
        eprintln!();
    }
    println!(
        "Exported {} messages, {} contacts and {} events to:",
        report.messages, report.contacts, report.events
    );
    for p in written {
        println!("  {}", p.display());
    }
    if !report.failed.is_empty() {
        for f in &report.failed {
            eprintln!("not exported: {f}");
        }
        bail!("{} items could not be read", report.failed.len());
    }
    Ok(())
}

pub async fn import(
    s: &Session,
    files: &[PathBuf],
    folder: Option<&str>,
    password_env: Option<&str>,
) -> anyhow::Result<()> {
    let target = match folder {
        None => None,
        Some(n) => {
            let find = |all: Vec<onyx_proto::Mailbox>| {
                all.into_iter()
                    .find(|m| m.name.eq_ignore_ascii_case(n))
                    .map(|m| m.id)
            };
            match find(s.mailboxes().await?) {
                Some(id) => Some(id),
                None => find(s.create_mailbox(n).await?),
            }
        }
    };
    let mut im = Importer::new(s, target).await?;
    let mut pw: Option<String> = None;
    for path in files {
        let name = path.display().to_string();
        let mut f = File::open(path).with_context(|| format!("opening {name}"))?;
        let size = f.metadata()?.len();
        let mut start = Vec::new();
        (&mut f).take(512).read_to_end(&mut start)?;
        let kind = archive::detect(&start);
        // Zip and mbox files can be larger than memory, so read them from
        // the disk.
        let f = File::open(path)?;
        match kind {
            FileKind::Zip => im.add_zip(std::io::BufReader::new(f), &progress).await?,
            FileKind::Mbox => {
                let stem = path.file_name().unwrap_or_default().to_string_lossy();
                let to: FolderRef = archive::folder_of(&stem);
                im.add_mbox(&to, f, size, &progress).await?;
            }
            _ => {
                let mut data = std::fs::read(path)?;
                if kind == FileKind::Encrypted {
                    if pw.is_none() {
                        pw = Some(password(password_env, false)?);
                    }
                    data = archive::open_backup(pw.as_deref().unwrap_or_default(), &data)
                        .with_context(|| name.clone())?;
                }
                im.add_file(&name, &data, &progress).await?;
            }
        }
        if im.is_over() {
            break;
        }
    }
    im.flush().await?;
    if std::io::stderr().is_terminal() {
        eprintln!();
    }
    let r = &im.report;
    println!(
        "Imported {} messages, {} contacts and {} events; {} messages were already there.",
        r.messages, r.contacts, r.events, r.duplicates
    );
    for f in &r.failed {
        eprintln!("not imported: {f}");
    }
    if let Some(why) = &r.stopped {
        bail!("stopped: {why}. Import the same files again to continue once there is room.");
    }
    if !r.failed.is_empty() {
        bail!("{} items were not imported", r.failed.len());
    }
    Ok(())
}

/// Turn an encrypted backup into an ordinary zip file.
pub fn decrypt(file: &Path, out: Option<PathBuf>, password: &str) -> anyhow::Result<PathBuf> {
    let data = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let plain = archive::open_backup(password, &data)?;
    let out = match out {
        Some(o) => o,
        None if file.extension().is_some_and(|e| e == "pgp") => file.with_extension(""),
        None => bail!("choose a name for the decrypted file with --out"),
    };
    create_private(&out)?.write_all(&plain)?;
    Ok(out)
}
