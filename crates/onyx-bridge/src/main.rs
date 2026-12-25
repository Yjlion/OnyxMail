use std::io::IsTerminal;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use onyx_bridge::backup;
use onyx_bridge::cache::Account;
use onyx_bridge::vault::{self, AccountFile, Vault};
use onyx_client::archive::Format;
use onyx_client::{Client, Session};

#[derive(Parser)]
#[command(
    name = "onyx-bridge",
    version,
    about = "OnyxMail bridge: use any desktop mail client with your encrypted OnyxMail account"
)]
struct Cli {
    /// Directory for account data and caches.
    #[arg(long, env = "ONYX_BRIDGE_DIR", global = true)]
    dir: Option<std::path::PathBuf>,
    /// Do not use the OS keychain; keep the vault key in a file instead.
    #[arg(long, global = true)]
    no_keychain: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Log in to an OnyxMail account (your password is only used locally).
    Login {
        /// Server URL, e.g. https://mail.example.com
        #[arg(long)]
        server: String,
        /// Your address, e.g. you@example.com
        #[arg(long)]
        user: String,
        /// Read the password from this environment variable instead of prompting.
        #[arg(long)]
        password_env: Option<String>,
        /// Code from your authenticator app (asked for when needed if not given).
        #[arg(long)]
        totp: Option<String>,
    },
    /// Remove an account from this computer.
    Logout { user: String },
    /// Show configured accounts and the settings for your mail client.
    Status {
        #[arg(long, default_value = "127.0.0.1:1143")]
        imap: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:1025")]
        smtp: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:1180")]
        dav: SocketAddr,
    },
    /// Show (or regenerate) the password your mail client uses to talk to the bridge.
    Password {
        user: String,
        #[arg(long)]
        regenerate: bool,
    },
    /// Run the local IMAP, SMTP, CardDAV and CalDAV servers.
    Serve {
        #[arg(long, default_value = "127.0.0.1:1143")]
        imap: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:1025")]
        smtp: SocketAddr,
        /// Contacts (CardDAV) and calendars (CalDAV).
        #[arg(long, default_value = "127.0.0.1:1180")]
        dav: SocketAddr,
        /// Do not serve contacts and calendars.
        #[arg(long)]
        no_dav: bool,
        /// Serve contacts and calendars over TLS with this certificate (PEM).
        #[arg(long, requires = "tls_key")]
        tls_cert: Option<std::path::PathBuf>,
        #[arg(long, requires = "tls_cert")]
        tls_key: Option<std::path::PathBuf>,
        /// Allow listening on non-loopback addresses (over IMAP and SMTP, mail and passwords then cross your network unencrypted!).
        #[arg(long)]
        allow_remote: bool,
    },
    /// Save all mail, contacts and calendars to files, encrypted with a password.
    Export {
        /// Directory to put the files in.
        #[arg(long)]
        out: std::path::PathBuf,
        /// The account, if more than one is configured.
        #[arg(long)]
        user: Option<String>,
        /// mbox (one file per folder) or eml (one file per message).
        #[arg(long, default_value = "mbox", value_parser = ["mbox", "eml"])]
        format: String,
        /// Only this folder (can be given more than once).
        #[arg(long = "folder")]
        folders: Vec<String>,
        /// Leave out the contacts.
        #[arg(long)]
        no_contacts: bool,
        /// Leave out the calendars.
        #[arg(long)]
        no_calendars: bool,
        /// Read the backup password from this environment variable instead of prompting.
        #[arg(long, conflicts_with = "plain")]
        password_env: Option<String>,
        /// Do not encrypt: anyone who gets the files can read all your mail.
        #[arg(long)]
        plain: bool,
        /// Start a new file after this many megabytes of mail.
        #[arg(long, default_value_t = 500, value_parser = clap::value_parser!(u32).range(1..=2000))]
        volume_size: u32,
    },
    /// Import mail, contacts and calendars from an export, or from mbox, .eml, .vcf, .ics and zip files.
    Import {
        #[arg(required = true)]
        files: Vec<std::path::PathBuf>,
        #[arg(long)]
        user: Option<String>,
        /// Put all messages in this folder instead of the ones the files name.
        #[arg(long)]
        folder: Option<String>,
        /// Read the backup password from this environment variable instead of prompting.
        #[arg(long)]
        password_env: Option<String>,
    },
    /// Decrypt a file made by `export` (works without an account or server).
    DecryptBackup {
        file: std::path::PathBuf,
        /// Where to write the zip file (default: the name without .pgp).
        #[arg(long)]
        out: Option<std::path::PathBuf>,
        #[arg(long)]
        password_env: Option<String>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("ONYX_LOG")
                // (The OpenPGP library warns about every key it unlocks.)
                .unwrap_or_else(|_| "info,pgp=error".into()),
        )
        .init();
    let _ = onyx_bridge_crypto_provider().install_default();
    let cli = Cli::parse();
    if let Cmd::DecryptBackup {
        file,
        out,
        password_env,
    } = cli.cmd
    {
        let pw = backup::password(password_env.as_deref(), false)?;
        let out = backup::decrypt(&file, out, &pw)?;
        println!("Wrote {}. It is not encrypted.", out.display());
        return Ok(());
    }
    let vault = Arc::new(Vault::open(
        cli.dir.clone().unwrap_or_else(vault::data_dir),
        !cli.no_keychain,
    )?);
    match cli.cmd {
        Cmd::Login {
            server,
            user,
            password_env,
            totp,
        } => {
            let password = match password_env {
                Some(var) => std::env::var(&var).with_context(|| format!("${var} is not set"))?,
                None => rpassword::prompt_password(format!("Password for {user}: "))?,
            };
            println!("Deriving keys (this takes a few seconds)...");
            let pending = Client::new(&server)
                .prepare_login(&user, &password)
                .await
                .context("login failed")?;
            let mut code = totp;
            let session = loop {
                let second = code.as_deref().map(|c| {
                    if c.trim().len() > 8 {
                        onyx_client::SecondFactor::RecoveryCode(c)
                    } else {
                        onyx_client::SecondFactor::Totp(c)
                    }
                });
                match pending.finish("onyx-bridge", second).await {
                    Ok(s) => break s,
                    Err(e)
                        if e.needs_totp() || (e.bad_totp() && std::io::stdin().is_terminal()) =>
                    {
                        if e.bad_totp() {
                            eprintln!("That code was wrong or already used.");
                        } else if pending
                            .second_factor_options()
                            .await
                            .is_ok_and(|o| !o.totp && o.passkey.is_some())
                        {
                            eprintln!(
                                "This account signs in with a passkey, which the bridge cannot use. \
                                 Enter one of your recovery codes instead."
                            );
                        }
                        code = Some(rpassword::prompt_password(
                            "Two-factor code (or a recovery code): ",
                        )?);
                    }
                    Err(e) => return Err(anyhow::Error::from(e).context("login failed")),
                }
            };
            let addr = session.account.username.clone();
            let bridge_password = match vault.load_account(&addr) {
                Ok(a) => a.bridge_password,
                Err(_) => vault::generate_bridge_password(),
            };
            vault.save_account(&AccountFile {
                session: session.save()?,
                bridge_password: bridge_password.clone(),
            })?;
            println!(
                "\nLogged in as {addr} (key {}).",
                session.account.fingerprint
            );
            print_client_settings(
                &addr,
                &bridge_password,
                "127.0.0.1:1143".parse()?,
                "127.0.0.1:1025".parse()?,
                "127.0.0.1:1180".parse()?,
            );
            println!("\nStart the bridge with: onyx-bridge serve");
        }
        Cmd::Logout { user } => {
            if let Ok(a) = vault.load_account(&user)
                && let Ok(s) = Session::restore(&a.session)
            {
                let _ = s.logout().await;
            }
            vault.remove_account(&user)?;
            println!("Removed {user} from this computer.");
        }
        Cmd::Status { imap, smtp, dav } => {
            let accounts = vault.list_accounts();
            if accounts.is_empty() {
                println!(
                    "No accounts. Run: onyx-bridge login --server https://mail.example.com --user you@example.com"
                );
            }
            for a in accounts {
                match vault.load_account(&a) {
                    Ok(f) => {
                        println!("{} on {}", f.session.account.username, f.session.server);
                        print_client_settings(
                            &f.session.account.username,
                            &f.bridge_password,
                            imap,
                            smtp,
                            dav,
                        );
                        println!();
                    }
                    Err(e) => println!("{a}: {e}"),
                }
            }
            println!("Data directory: {}", vault.dir().display());
        }
        Cmd::Password { user, regenerate } => {
            let mut f = vault.load_account(&user)?;
            if regenerate {
                f.bridge_password = vault::generate_bridge_password();
                vault.save_account(&f)?;
            }
            println!("{}", f.bridge_password);
        }
        Cmd::DecryptBackup { .. } => unreachable!("handled above"),
        Cmd::Export {
            out,
            user,
            format,
            folders,
            no_contacts,
            no_calendars,
            password_env,
            plain,
            volume_size,
        } => {
            let s = backup::session(&vault, user.as_deref())?;
            let password = match plain {
                true => None,
                false => Some(backup::password(password_env.as_deref(), true)?),
            };
            let opts = backup::Export {
                out,
                format: match format.as_str() {
                    "eml" => Format::Eml,
                    _ => Format::Mbox,
                },
                folders,
                contacts: !no_contacts,
                calendars: !no_calendars,
                password,
                volume_size: volume_size as usize * 1024 * 1024,
            };
            backup::export(&s, opts).await?;
        }
        Cmd::Import {
            files,
            user,
            folder,
            password_env,
        } => {
            let s = backup::session(&vault, user.as_deref())?;
            backup::import(&s, &files, folder.as_deref(), password_env.as_deref()).await?;
        }
        Cmd::Serve {
            imap,
            smtp,
            dav,
            no_dav,
            tls_cert,
            tls_key,
            allow_remote,
        } => {
            let dav = (!no_dav).then_some(dav);
            let local = |a: &SocketAddr| a.ip().is_loopback();
            if !allow_remote && !(local(&imap) && local(&smtp) && dav.iter().all(local)) {
                bail!("refusing to listen on a non-loopback address without --allow-remote");
            }
            let tls = match (tls_cert, tls_key) {
                (Some(c), Some(k)) => Some(onyx_bridge::dav::acceptor(c, k)?),
                _ => None,
            };
            if tls.is_none() && !dav.iter().all(local) {
                bail!(
                    "contacts and calendars are only served to other devices over TLS; give --tls-cert and --tls-key"
                );
            }
            let names = vault.list_accounts();
            if names.is_empty() {
                bail!("no accounts; run `onyx-bridge login` first");
            }
            let mut accounts = Vec::new();
            for n in names {
                let f = vault.load_account(&n)?;
                let session = Session::restore(&f.session)?;
                accounts.push(Account::new(session, f.bridge_password, vault.clone()));
            }
            for a in &accounts {
                match a.sync().await {
                    Ok(()) => tracing::info!(account = a.address(), "synchronised"),
                    Err(e) if e.is_unauthorized() => bail!(
                        "{}: session expired; run `onyx-bridge login` again",
                        a.address()
                    ),
                    Err(e) => tracing::warn!(
                        account = a.address(),
                        "initial sync failed (will retry): {e}"
                    ),
                }
                if dav.is_some() {
                    a.enable_dav().await;
                }
                tokio::spawn(a.clone().run_sync_loop());
                if dav.is_some() {
                    // Opening many events for the first time takes a while;
                    // mail need not wait for it.
                    let a = a.clone();
                    tokio::spawn(async move {
                        if let Err(e) = a.sync_dav().await {
                            tracing::warn!(
                                account = a.address(),
                                "contacts and calendars (will retry): {e}"
                            );
                        }
                    });
                }
            }
            let accounts = Arc::new(accounts);
            let il = tokio::net::TcpListener::bind(imap)
                .await
                .with_context(|| format!("binding IMAP {imap}"))?;
            let sl = tokio::net::TcpListener::bind(smtp)
                .await
                .with_context(|| format!("binding SMTP {smtp}"))?;
            tracing::info!("IMAP on {imap}, SMTP on {smtp}");
            if let Some(dav) = dav {
                let l = tokio::net::TcpListener::bind(dav)
                    .await
                    .with_context(|| format!("binding CardDAV and CalDAV {dav}"))?;
                let scheme = if tls.is_some() { "https" } else { "http" };
                tracing::info!("contacts and calendars on {scheme}://{dav}/");
                tokio::spawn(onyx_bridge::dav::run(l, accounts.clone(), tls));
            }
            tokio::spawn(onyx_bridge::imap::run(il, accounts.clone()));
            tokio::spawn(onyx_bridge::smtp::run(sl, accounts.clone()));
            tokio::signal::ctrl_c().await?;
            for a in accounts.iter() {
                a.save_snapshot().await;
            }
        }
    }
    Ok(())
}

#[allow(deprecated)]
fn onyx_bridge_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn print_client_settings(
    user: &str,
    pass: &str,
    imap: SocketAddr,
    smtp: SocketAddr,
    dav: SocketAddr,
) {
    println!("Settings for your apps:");
    println!(
        "  IMAP server: {}  port {}  security: none  (local only)",
        imap.ip(),
        imap.port()
    );
    println!(
        "  SMTP server: {}  port {}  security: none  (local only)",
        smtp.ip(),
        smtp.port()
    );
    println!("  Contacts and calendars (CardDAV, CalDAV): http://{dav}/");
    println!("  Username:    {user}");
    println!("  Password:    {pass}   (bridge password, not your account password)");
}
