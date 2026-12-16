use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use onyx_server::config::Config;
use onyx_server::dkim::DkimKeys;
use onyx_server::util::{new_token, normalize_address, now, sha256_hex};
use onyx_server::{db, server, store};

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
    /// Inspect the outbound queue.
    #[command(subcommand)]
    Queue(QueueCmd),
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
    /// Reset a user who forgot their password. Their keys and ALL their mail are
    /// deleted (nobody, including the server, can decrypt it), and a new signup link is printed.
    Reset {
        address: String,
        #[arg(long)]
        yes: bool,
    },
    /// Permanently delete a user and all their mail.
    Delete {
        address: String,
        #[arg(long)]
        yes: bool,
    },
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
                .unwrap_or_else(|_| "info,sqlx=warn,hickory=warn".into()),
        )
        .init();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Init {
            hostname,
            domain,
            data_dir,
        } => init(&cli.config, &hostname, &domain, &data_dir),
        Cmd::Serve => {
            let cfg = Config::load(&cli.config)?;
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
        Cmd::User(c) => user_cmd(&Config::load(&cli.config)?, c).await,
        Cmd::Queue(c) => queue_cmd(&Config::load(&cli.config)?, c).await,
    }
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

fn init(path: &Path, hostname: &str, domain: &str, data_dir: &Path) -> anyhow::Result<()> {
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
    println!("Wrote {}\n", path.display());
    print_dns(&cfg)?;
    println!("\nNext steps:");
    println!(
        "  1. Obtain a TLS certificate for {hostname} (e.g. certbot certonly --standalone -d {hostname}) and check [tls] in the config."
    );
    println!(
        "  2. onyx-server --config {} user add you@{domain} --admin",
        path.display()
    );
    println!("  3. onyx-server --config {} serve", path.display());
    Ok(())
}

fn print_dns(cfg: &Config) -> anyhow::Result<()> {
    let keys = DkimKeys::load(&cfg.dkim_dir(), &cfg.dkim.selector)?;
    println!(
        "Publish these DNS records (replace <server-ip> with this server's public IPv4 address):\n"
    );
    println!("  {:<40} A      <server-ip>", cfg.hostname);
    println!(
        "  (and set the reverse DNS / PTR record of <server-ip> to {})",
        cfg.hostname
    );
    for d in &cfg.domains {
        println!();
        println!("  {:<40} MX     10 {}.", d, cfg.hostname);
        println!("  {:<40} TXT    \"v=spf1 mx -all\"", d);
        println!(
            "  {:<40} TXT    \"v=DMARC1; p=quarantine; adkim=s; aspf=s\"",
            format!("_dmarc.{d}")
        );
        for (name, value) in keys.dns_records(d)? {
            println!("  {name:<40} TXT    \"{value}\"");
        }
        println!(
            "  {:<40} CNAME  {}.   (optional: lets other clients find your OpenPGP keys)",
            format!("openpgpkey.{d}"),
            cfg.hostname
        );
    }
    if cfg.relay.is_some() {
        println!(
            "\nNote: you use a relay; add the relay's SPF include (e.g. include:relay.example) to the SPF records."
        );
    }
    Ok(())
}

async fn issue_invite(
    pool: &sqlx::SqlitePool,
    cfg: &Config,
    user_id: i64,
    username: &str,
    days: i64,
) -> anyhow::Result<()> {
    let token = new_token();
    sqlx::query("DELETE FROM invites WHERE user_id = ?")
        .bind(user_id)
        .execute(pool)
        .await?;
    sqlx::query("INSERT INTO invites (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
        .bind(sha256_hex(token.as_bytes()))
        .bind(user_id)
        .bind(now() + days * 86400)
        .execute(pool)
        .await?;
    let scheme = if cfg.http.tls || cfg.http.trust_proxy {
        "https"
    } else {
        "http"
    };
    println!(
        "Signup link for {username} (valid {days} days):\n\n  {scheme}://{}/#/signup/{token}\n",
        cfg.hostname
    );
    println!(
        "The user chooses their password in the browser; their encryption keys are generated there."
    );
    Ok(())
}

async fn find_user(pool: &sqlx::SqlitePool, address: &str) -> anyhow::Result<store::User> {
    store::user_by_name(pool, address)
        .await?
        .with_context(|| format!("no such user: {address}"))
}

async fn user_cmd(cfg: &Config, c: UserCmd) -> anyhow::Result<()> {
    let pool = db::open(&cfg.db_path()).await?;
    match c {
        UserCmd::Add {
            address,
            admin,
            days,
        } => {
            let address = normalize_address(&address);
            if !onyx_smtpd::valid_address(&address) {
                bail!("invalid address");
            }
            let domain = address.rsplit_once('@').unwrap().1;
            if !cfg.is_local_domain(domain) {
                bail!(
                    "{domain} is not one of the configured domains: {:?}",
                    cfg.domains
                );
            }
            let id = store::create_user(&pool, &address, admin).await?;
            issue_invite(&pool, cfg, id, &address, days).await?;
        }
        UserCmd::List => {
            type Row = (String, bool, bool, Option<Vec<u8>>, i64);
            let rows: Vec<Row> = sqlx::query_as(
                "SELECT username, is_admin, disabled, public_key, (SELECT COUNT(*) FROM messages WHERE user_id = users.id) FROM users ORDER BY username",
            )
            .fetch_all(&pool)
            .await?;
            println!("{:<40} {:<10} {:>8}", "ADDRESS", "STATE", "MESSAGES");
            for (u, admin, disabled, pk, n) in rows {
                let state = if disabled {
                    "disabled"
                } else if pk.is_none() {
                    "invited"
                } else {
                    "active"
                };
                println!(
                    "{:<40} {:<10} {:>8}{}",
                    u,
                    state,
                    n,
                    if admin { "  (admin)" } else { "" }
                );
            }
        }
        UserCmd::Disable { address } => {
            let u = find_user(&pool, &address).await?;
            sqlx::query("UPDATE users SET disabled = 1 WHERE id = ?")
                .bind(u.id)
                .execute(&pool)
                .await?;
            sqlx::query("DELETE FROM sessions WHERE user_id = ?")
                .bind(u.id)
                .execute(&pool)
                .await?;
            println!("disabled {}", u.username);
        }
        UserCmd::Enable { address } => {
            let u = find_user(&pool, &address).await?;
            sqlx::query("UPDATE users SET disabled = 0 WHERE id = ?")
                .bind(u.id)
                .execute(&pool)
                .await?;
            println!("enabled {}", u.username);
        }
        UserCmd::Reset { address, yes } => {
            if !yes {
                bail!("this permanently deletes all of the user's mail; re-run with --yes");
            }
            let u = find_user(&pool, &address).await?;
            let mut tx = pool.begin().await?;
            sqlx::query("DELETE FROM messages WHERE user_id = ?")
                .bind(u.id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM sessions WHERE user_id = ?")
                .bind(u.id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("UPDATE users SET salt = NULL, auth_hash = NULL, public_key = NULL, fingerprint = NULL, locked_key = NULL, tombstone_floor = modseq + 1, modseq = modseq + 1 WHERE id = ?")
                .bind(u.id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            gc_orphan_blobs(cfg, &pool).await?;
            issue_invite(&pool, cfg, u.id, &u.username, 7).await?;
        }
        UserCmd::Delete { address, yes } => {
            if !yes {
                bail!("this permanently deletes the user and all their mail; re-run with --yes");
            }
            let u = find_user(&pool, &address).await?;
            sqlx::query("DELETE FROM users WHERE id = ?")
                .bind(u.id)
                .execute(&pool)
                .await?;
            gc_orphan_blobs(cfg, &pool).await?;
            println!("deleted {}", u.username);
        }
    }
    Ok(())
}

/// Remove blob files no message references any more.
async fn gc_orphan_blobs(cfg: &Config, pool: &sqlx::SqlitePool) -> anyhow::Result<()> {
    let live: std::collections::HashSet<String> =
        sqlx::query_scalar("SELECT DISTINCT blob_hash FROM messages")
            .fetch_all(pool)
            .await?
            .into_iter()
            .collect();
    let mut removed = 0;
    let Ok(dirs) = std::fs::read_dir(cfg.blob_dir()) else {
        return Ok(());
    };
    for d in dirs.flatten() {
        let Ok(files) = std::fs::read_dir(d.path()) else {
            continue;
        };
        for f in files.flatten() {
            let name = f.file_name().to_string_lossy().to_string();
            if !live.contains(&name) {
                let _ = std::fs::remove_file(f.path());
                removed += 1;
            }
        }
    }
    println!("removed {removed} message blobs");
    Ok(())
}

async fn queue_cmd(cfg: &Config, c: QueueCmd) -> anyhow::Result<()> {
    let pool = db::open(&cfg.db_path()).await?;
    match c {
        QueueCmd::List => {
            let rows: Vec<(i64, String, String, i64, i64, Option<String>)> =
                sqlx::query_as("SELECT id, mail_from, rcpts, attempts, next_attempt, last_error FROM outbound ORDER BY id").fetch_all(&pool).await?;
            if rows.is_empty() {
                println!("queue is empty");
            }
            for (id, from, rcpts, attempts, next, err) in rows {
                println!(
                    "#{id} {from} -> {rcpts}  attempts={attempts} next in {}s\n    {}",
                    (next - now()).max(0),
                    err.unwrap_or_default()
                );
            }
        }
        QueueCmd::Retry => {
            let n = sqlx::query("UPDATE outbound SET next_attempt = 0")
                .execute(&pool)
                .await?
                .rows_affected();
            println!("{n} messages will be retried within 30 seconds by the running server");
        }
    }
    Ok(())
}
