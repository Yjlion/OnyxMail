use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use onyx_server::config::Config;
use onyx_server::dkim::DkimKeys;
use onyx_server::util::now;
use onyx_server::{admin, db, server};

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

async fn user_cmd(cfg: &Config, c: UserCmd) -> anyhow::Result<()> {
    let pool = db::open(&cfg.db_path()).await?;
    match c {
        UserCmd::Add {
            address,
            admin: is_admin,
            days,
        } => print_invite(&admin::add_user(&pool, cfg, &address, is_admin, days).await?),
        UserCmd::List => {
            println!("{:<40} {:<10} {:>8}", "ADDRESS", "STATE", "MESSAGES");
            for u in admin::list_users(&pool).await? {
                println!(
                    "{:<40} {:<10} {:>8}{}{}",
                    u.address,
                    u.state,
                    u.messages,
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
