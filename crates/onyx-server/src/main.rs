use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use onyx_server::config::Config;
use onyx_server::dkim::DkimKeys;
use onyx_server::util::now;
use onyx_server::{admin, db, ownership, server};

#[derive(Parser)]
#[command(
    name = "onyx-server",
    version,
    about = "OnyxMail: self-hosted end-to-end encrypted mail server"
)]
struct Cli {
    /// Path to the configuration file.
    #[arg(
        short,
        long,
        env = "ONYX_CONFIG",
        default_value = "/etc/onyxmail/onyx.toml",
        global = true
    )]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a configuration file, data directory and DKIM keys.
    Init {
        #[arg(long)]
        hostname: String,
        #[arg(long)]
        domain: String,
        #[arg(long, default_value = "/var/lib/onyxmail")]
        data_dir: PathBuf,
    },
    /// Run the server.
    Serve,
    /// Print the DNS records to publish.
    Dns,
    /// Manage users.
    #[command(subcommand)]
    User(UserCmd),
    /// Catch-all addresses: mail for unknown addresses on a domain.
    #[command(subcommand)]
    Catchall(CatchallCmd),
    /// Inspect the outbound queue.
    #[command(subcommand)]
    Queue(QueueCmd),
    /// Two-node replication (see doc/replication.md).
    #[command(subcommand)]
    Replication(ReplCmd),
}

#[derive(Subcommand)]
enum ReplCmd {
    /// Create the shared replication key (on the first node).
    Init,
    /// Show the state of replication with the peer.
    Status,
    /// Print the secrets the second node needs (server secret, DKIM keys,
    /// replication key) as one bundle. Keep it private.
    ExportSecrets,
    /// Install a bundle from `export-secrets` (read from the file, or stdin).
    ImportSecrets {
        file: Option<PathBuf>,
        /// Replace secrets that already exist here.
        #[arg(long)]
        force: bool,
    },
    /// Copy everything from the peer and send back what only this node has.
    /// For a new second node, or after the peer was away longer than the
    /// log is kept. Stop the server on this node first.
    Resync,
}

#[derive(Subcommand)]
enum UserCmd {
    /// Create a user and print a one-time signup link.
    Add {
        address: String,
        #[arg(long)]
        admin: bool,
        /// Days until the signup link expires.
        #[arg(long, default_value_t = 7)]
        days: i64,
    },
    /// List users.
    List,
    /// Disable login and mail delivery for a user.
    Disable { address: String },
    /// Re-enable a user.
    Enable { address: String },
    /// Turn off two-factor authentication for a user who lost their
    /// authenticator and recovery codes.
    #[command(name = "reset-2fa")]
    Reset2fa { address: String },
    /// Reset a user who forgot their password. Their keys and ALL their mail are
    /// deleted (nobody, including the server, can decrypt it), and a new signup link is printed.
    Reset {
        address: String,
        #[arg(long)]
        yes: bool,
    },
    /// Set a user's storage quota: a size such as 5G, "default" (the
    /// server's [limits] default_quota) or "unlimited".
    Quota { address: String, size: String },
    /// Permanently delete a user and all their mail.
    Delete {
        address: String,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum CatchallCmd {
    /// List catch-all addresses.
    List,
    /// Deliver mail for unknown addresses on DOMAIN to USER.
    Set { domain: String, user: String },
    /// Stop catching mail for unknown addresses on DOMAIN.
    Clear { domain: String },
}

#[derive(Subcommand)]
enum QueueCmd {
    /// List queued outbound messages.
    List,
    /// Retry all queued messages now.
    Retry,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("ONYX_LOG")
                .or_else(|_| tracing_subscriber::EnvFilter::try_from_default_env())
                .unwrap_or_else(|_| "info,sqlx=warn,hickory=warn".into()),
        )
        .init();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Init {
            hostname,
            domain,
            data_dir,
        } => init(&cli.config, &hostname, &domain, &data_dir).await,
        Cmd::Serve => {
            let cfg = Config::load(&cli.config)?;
            ownership::check_data_dir_owner(&cfg)?;
            let st = server::build_state(cfg, true).await?;
            tokio::select! {
                r = server::run(st) => r,
                _ = shutdown_signal() => {
                    tracing::info!("shutting down");
                    Ok(())
                }
            }
        }
        Cmd::Dns => {
            let cfg = Config::load(&cli.config)?;
            print_dns(&cfg)
        }
        Cmd::User(c) => user_cmd(&checked_config(&cli.config)?, c).await,
        Cmd::Catchall(c) => catchall_cmd(&checked_config(&cli.config)?, c).await,
        Cmd::Queue(c) => queue_cmd(&checked_config(&cli.config)?, c).await,
        Cmd::Replication(c) => {
            checked_config(&cli.config)?;
            repl_cmd(&cli.config, c).await
        }
    }
}

/// Load the config and make sure we run as the owner of its data_dir.
fn checked_config(path: &Path) -> anyhow::Result<Config> {
    let cfg = Config::load(path)?;
    ownership::check_data_dir_owner(&cfg)?;
    Ok(cfg)
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("signal handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

async fn init(path: &Path, hostname: &str, domain: &str, data_dir: &Path) -> anyhow::Result<()> {
    if path.exists() {
        bail!("{} already exists; refusing to overwrite", path.display());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    std::fs::write(path, Config::example(hostname, domain, data_dir))?;
    let cfg = Config::load(path)?;
    std::fs::create_dir_all(&cfg.data_dir)?;
    server::load_or_create_secret(&cfg)?;
    DkimKeys::generate_if_missing(&cfg.dkim_dir())?;
    // Create the database now, so it gets the same owner as the keys.
    db::open(&cfg.db_path()).await?.close().await;
    println!("Wrote {}\n", path.display());
    print_dns(&cfg)?;
    println!("\nNext steps:");
    println!(
        "  1. Make sure ports 25, 80 and 443 reach this machine: the certificate for {hostname} comes from Let's Encrypt ([acme] in the config)."
    );
    println!(
        "  2. onyx-server --config {} user add you@{domain} --admin",
        path.display()
    );
    println!("  3. onyx-server --config {} serve", path.display());
    Ok(())
}

fn print_dns(cfg: &Config) -> anyhow::Result<()> {
    println!("Publish these DNS records:\n");
    for r in admin::dns_records(cfg)? {
        let value = if r.rtype == "TXT" {
            format!("\"{}\"", r.value)
        } else {
            r.value
        };
        println!("  {:<40} {:<6} {value}", r.name, r.rtype);
        if let Some(n) = r.note {
            println!("  {:<40} {:<6} ({n})", "", "");
        }
    }
    if cfg.relay.is_some() {
        println!(
            "\nNote: you use a relay; replace <your-relay> in the SPF records with its SPF include."
        );
    }
    Ok(())
}

fn print_invite(inv: &onyx_proto::InviteResponse) {
    let days = (inv.expires_at - now() + 3599) / 86400;
    println!(
        "Signup link for {} (valid {days} days):\n\n  {}\n",
        inv.address, inv.url
    );
    println!(
        "The user chooses their password in the browser; their encryption keys are generated there."
    );
}

async fn catchall_cmd(cfg: &Config, c: CatchallCmd) -> anyhow::Result<()> {
    if let Some(r) = &cfg.replication {
        onyx_server::replication::set_node(&r.node_id);
    }
    let pool = db::open(&cfg.db_path()).await?;
    match c {
        CatchallCmd::List => {
            for c in admin::list_catchall(&pool).await? {
                println!("*@{:<38} -> {}", c.domain, c.user);
            }
        }
        CatchallCmd::Set { domain, user } => {
            let c = admin::set_catchall(&pool, cfg, &domain, &user).await?;
            println!(
                "mail for unknown addresses on {} now goes to {}",
                c.domain, c.user
            );
        }
        CatchallCmd::Clear { domain } => {
            if !admin::clear_catchall(&pool, &domain).await? {
                bail!("{domain} has no catch-all");
            }
            println!("removed the catch-all of {domain}");
        }
    }
    Ok(())
}

/// A size for people: 1.5 GiB, 200 MiB, 12 KiB.
fn size(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 || v >= 100.0 || v.fract() < 0.05 {
        format!("{v:.0} {}", UNITS[u])
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

async fn user_cmd(cfg: &Config, c: UserCmd) -> anyhow::Result<()> {
    if let Some(r) = &cfg.replication {
        onyx_server::replication::set_node(&r.node_id);
    }
    let pool = db::open(&cfg.db_path()).await?;
    match c {
        UserCmd::Add {
            address,
            admin: is_admin,
            days,
        } => print_invite(&admin::add_user(&pool, cfg, &address, is_admin, days).await?),
        UserCmd::List => {
            println!(
                "{:<40} {:<10} {:>8} {:>21}",
                "ADDRESS", "STATE", "MESSAGES", "STORAGE / QUOTA"
            );
            for u in admin::list_users(&pool, cfg).await? {
                let quota = u.quota.map_or("unlimited".into(), size);
                println!(
                    "{:<40} {:<10} {:>8} {:>21}{}{}",
                    u.address,
                    u.state,
                    u.messages,
                    format!("{} / {quota}", size(u.storage_bytes.max(0) as u64)),
                    if u.is_admin { "  (admin)" } else { "" },
                    if u.totp { "  (2fa)" } else { "" }
                );
            }
        }
        UserCmd::Disable { address } => {
            let u = admin::find_user(&pool, &address).await?;
            admin::set_disabled(&pool, u.id, true).await?;
            println!("disabled {}", u.username);
        }
        UserCmd::Enable { address } => {
            let u = admin::find_user(&pool, &address).await?;
            admin::set_disabled(&pool, u.id, false).await?;
            println!("enabled {}", u.username);
        }
        UserCmd::Quota { address, size: s } => {
            let quota = match s.to_ascii_lowercase().as_str() {
                "default" => None,
                "unlimited" | "none" | "0" => Some(0),
                other => Some(onyx_server::config::parse_size(other).with_context(|| {
                    format!("invalid size {other:?} (try 5G, default or unlimited)")
                })?),
            };
            let u = admin::find_user(&pool, &address).await?;
            admin::set_quota(&pool, u.id, quota).await?;
            let shown = match quota {
                None if cfg.limits.default_quota == 0 => "the server default (unlimited)".into(),
                None => format!("the server default ({})", size(cfg.limits.default_quota)),
                Some(0) => "unlimited".into(),
                Some(q) => size(q),
            };
            println!("quota of {} is now {shown}", u.username);
        }
        UserCmd::Reset2fa { address } => {
            let u = admin::find_user(&pool, &address).await?;
            admin::reset_2fa(&pool, u.id).await?;
            println!("two-factor authentication turned off for {}", u.username);
        }
        UserCmd::Reset { address, yes } => {
            if !yes {
                bail!("this permanently deletes all of the user's mail; re-run with --yes");
            }
            let u = admin::find_user(&pool, &address).await?;
            print_invite(&admin::reset_user(&pool, cfg, u.id).await?);
        }
        UserCmd::Delete { address, yes } => {
            if !yes {
                bail!("this permanently deletes the user and all their mail; re-run with --yes");
            }
            let u = admin::find_user(&pool, &address).await?;
            let n = admin::delete_user(&pool, cfg, u.id).await?;
            println!("deleted {} ({n} message blobs removed)", u.username);
        }
    }
    Ok(())
}

async fn queue_cmd(cfg: &Config, c: QueueCmd) -> anyhow::Result<()> {
    let pool = db::open(&cfg.db_path()).await?;
    match c {
        QueueCmd::List => {
            let items = admin::queue_list(&pool).await?;
            if items.is_empty() {
                println!("queue is empty");
            }
            for q in items {
                println!(
                    "#{} {} -> {}  attempts={} next in {}s\n    {}",
                    q.id,
                    q.from,
                    q.rcpts.join(", "),
                    q.attempts,
                    (q.next_attempt - now()).max(0),
                    q.last_error.unwrap_or_default()
                );
            }
        }
        QueueCmd::Retry => {
            let n = admin::queue_retry(&pool).await?;
            println!("{n} messages will be retried within 30 seconds by the running server");
        }
    }
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SecretsBundle {
    server_secret: String,
    replication_key: String,
    /// DKIM key files by name.
    dkim: std::collections::BTreeMap<String, String>,
}

async fn repl_cmd(config: &Path, c: ReplCmd) -> anyhow::Result<()> {
    use base64::Engine;
    use onyx_server::replication;
    let b64 = base64::engine::general_purpose::STANDARD;
    let cfg = Config::load(config)?;
    match c {
        ReplCmd::Init => {
            let path = cfg.replication_key_path();
            if replication::create_key(&path)? {
                println!("Created the replication key {}.", path.display());
            } else {
                println!("The replication key {} already exists.", path.display());
            }
            println!();
            println!("Next:");
            println!(
                "  1. Add a [replication] section to {} (node_id = \"a\").",
                config.display()
            );
            println!(
                "  2. Run `onyx-server replication export-secrets > bundle` and copy the bundle"
            );
            println!("     to the second server over a secure channel.");
            println!("  3. There: `onyx-server replication import-secrets bundle`, configure");
            println!(
                "     [replication] with node_id = \"b\", run `onyx-server replication resync`,"
            );
            println!("     then start it.");
            Ok(())
        }
        ReplCmd::ExportSecrets => {
            let mut dkim = std::collections::BTreeMap::new();
            if let Ok(dir) = std::fs::read_dir(cfg.dkim_dir()) {
                for e in dir.flatten() {
                    if e.path().is_file() {
                        dkim.insert(
                            e.file_name().to_string_lossy().into_owned(),
                            b64.encode(std::fs::read(e.path())?),
                        );
                    }
                }
            }
            let bundle = SecretsBundle {
                server_secret: b64.encode(server::load_or_create_secret(&cfg)?),
                replication_key: std::fs::read_to_string(cfg.replication_key_path())
                    .context("no replication key: run `onyx-server replication init` first")?
                    .trim()
                    .to_string(),
                dkim,
            };
            println!("{}", serde_json::to_string_pretty(&bundle)?);
            Ok(())
        }
        ReplCmd::ImportSecrets { file, force } => {
            let text = match file {
                Some(f) => std::fs::read_to_string(&f)
                    .with_context(|| format!("reading {}", f.display()))?,
                None => std::io::read_to_string(std::io::stdin())?,
            };
            let b: SecretsBundle = serde_json::from_str(&text).context("not a secrets bundle")?;
            let write = |path: PathBuf, data: &[u8]| -> anyhow::Result<()> {
                if path.exists() && !force && std::fs::read(&path)? != data {
                    bail!(
                        "{} exists and differs; use --force to replace it",
                        path.display()
                    );
                }
                if let Some(d) = path.parent() {
                    std::fs::create_dir_all(d)?;
                }
                std::fs::write(&path, data)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
                }
                println!("wrote {}", path.display());
                Ok(())
            };
            write(cfg.secret_path(), &b64.decode(&b.server_secret)?)?;
            write(
                cfg.replication_key_path(),
                format!("{}\n", b.replication_key).as_bytes(),
            )?;
            for (name, data) in &b.dkim {
                if name.contains(['/', '\\']) || name.starts_with('.') {
                    bail!("bad file name in bundle: {name}");
                }
                write(cfg.dkim_dir().join(name), &b64.decode(data)?)?;
            }
            Ok(())
        }
        ReplCmd::Status => {
            let st = server::build_state(cfg, false).await?;
            let Some(s) = replication::status(&st).await? else {
                bail!("replication is not configured ([replication] in the config)");
            };
            let ago = |t: Option<i64>| match t {
                Some(t) => format!("{}s ago", now() - t),
                None => "never".into(),
            };
            println!("node:              {}", s.node_id);
            println!("peer:              {}", s.peer_url);
            println!(
                "state:             {}",
                if s.connected {
                    "connected"
                } else {
                    "NOT CONNECTED"
                }
            );
            println!("last contact:      {}", ago(s.last_contact));
            println!("peer pulled from us: {}", ago(s.peer_pulled_at));
            println!("to apply here:     {}", s.behind);
            println!("not yet at peer:   {}", s.unsent);
            println!("conflicts settled: {}", s.conflicts);
            if let Some(e) = s.last_error {
                println!("last error:        {e}");
            }
            Ok(())
        }
        ReplCmd::Resync => {
            let st = server::build_state(cfg, false).await?;
            println!("Copying from the peer...");
            let r = replication::snapshot::resync(&st).await?;
            println!(
                "Done: {} items applied, {} deletions, {} items queued for the peer.",
                r.applied, r.deletions, r.sent_back
            );
            Ok(())
        }
    }
}
