use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use clap::{Parser, Subcommand};

use echom_server::cert::write_dev_cert;
use echom_server::config::Config;
use echom_server::serve;
use echom_server::store::Store;

#[derive(Parser)]
#[command(name = "echom-server", version, about = "echom tunnel server")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Listen for agents and public HTTPS connections.
    Serve {
        #[arg(long)]
        config: PathBuf,
    },
    /// Write a development CA and a certificate for a domain and *.domain.
    Cert {
        #[arg(long)]
        domain: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Create and list users.
    User {
        #[arg(long)]
        config: PathBuf,
        #[command(subcommand)]
        command: UserCommand,
    },
    /// Create, list, and revoke agent tokens.
    Token {
        #[arg(long)]
        config: PathBuf,
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// Grant hostnames to users.
    Grant {
        #[arg(long)]
        config: PathBuf,
        #[command(subcommand)]
        command: GrantCommand,
    },
}

#[derive(Subcommand)]
enum UserCommand {
    /// Add a user. Ephemeral subdomains are allowed unless --no-ephemeral is set.
    Add {
        name: String,
        #[arg(long)]
        no_ephemeral: bool,
    },
    List,
    /// Allow or deny minting random subdomains of the base domain.
    Ephemeral {
        name: String,
        enabled: bool,
    },
}

#[derive(Subcommand)]
enum TokenCommand {
    /// Print a new token. It is shown once.
    Create {
        #[arg(long)]
        user: String,
        #[arg(long)]
        name: String,
    },
    List {
        #[arg(long)]
        user: String,
    },
    Revoke {
        token_id: String,
    },
}

#[derive(Subcommand)]
enum GrantCommand {
    /// Grant an exact hostname or a one-label wildcard such as *.example.com.
    Add {
        #[arg(long)]
        user: String,
        #[arg(long)]
        domain: String,
    },
    List,
    Remove {
        domain: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "echom_server=info".into()),
        )
        .init();
    match Cli::parse().command {
        Command::Serve { config } => {
            let config = Config::load(&config)?;
            let server = serve::start(config).await?;
            tokio::signal::ctrl_c()
                .await
                .context("failed to wait for ctrl-c")?;
            server.shutdown().await?;
        }
        Command::Cert { domain, out } => {
            let issued = write_dev_cert(&domain, &out)?;
            println!("ca: {}", issued.ca_pem.display());
            println!("certificate: {}", issued.cert_pem.display());
            println!("key: {}", issued.key_pem.display());
        }
        Command::User { config, command } => {
            let store = open_store(&config).await?;
            match command {
                UserCommand::Add { name, no_ephemeral } => {
                    let user = store.create_user(&name, !no_ephemeral).await?;
                    println!("{}", user.id);
                }
                UserCommand::List => {
                    for user in store.list_users().await? {
                        println!("{}\tephemeral={}\t{}", user.name, user.ephemeral, user.id);
                    }
                }
                UserCommand::Ephemeral { name, enabled } => {
                    store.set_ephemeral(&name, enabled).await?;
                }
            }
        }
        Command::Token { config, command } => {
            let store = open_store(&config).await?;
            match command {
                TokenCommand::Create { user, name } => {
                    let token = store.create_token(&user, &name).await?;
                    eprintln!("Save this token now. It is not shown again.");
                    println!("{token}");
                }
                TokenCommand::List { user } => {
                    for token in store.list_tokens(&user).await? {
                        let state = if token.revoked_at.is_some() {
                            "revoked"
                        } else {
                            "active"
                        };
                        println!("{}\t{}\t{}", token.id, token.name, state);
                    }
                }
                TokenCommand::Revoke { token_id } => {
                    store.revoke_token(&token_id).await?;
                }
            }
        }
        Command::Grant { config, command } => {
            let store = open_store(&config).await?;
            match command {
                GrantCommand::Add { user, domain } => {
                    let grant = store.add_grant(&user, &domain).await?;
                    println!("granted {} to {}", grant.pattern, grant.user_name);
                }
                GrantCommand::List => {
                    for grant in store.list_grants().await? {
                        println!("{}\t{}", grant.pattern, grant.user_name);
                    }
                }
                GrantCommand::Remove { domain } => {
                    store.remove_grant(&domain).await?;
                }
            }
        }
    }
    Ok(())
}

async fn open_store(path: &Path) -> anyhow::Result<Store> {
    let config = Config::load(path)?;
    if !(config.database_url.starts_with("postgres://")
        || config.database_url.starts_with("postgresql://")
        || config.database_url.starts_with("sqlite:"))
    {
        bail!("unsupported database_url");
    }
    tokio::fs::create_dir_all(&config.data_dir).await?;
    let store = Store::open(&config.database_url).await?;
    store.migrate().await?;
    Ok(store)
}
