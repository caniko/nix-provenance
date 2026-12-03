use std::io;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use provenance_t3_enroll::{
    ClientPairOptions, Config, RevokeTarget, Summary, list_client_sessions, load_manifest,
    pair_client, revoke_client_sessions, run,
};

#[derive(Parser)]
#[command(
    about = "Enroll native T3/M3 Code environments and clients for one existing Unix user",
    version
)]
struct Cli {
    /// Public, non-secret enrollment manifest.
    #[arg(long, global = true, env = "PROVENANCE_T3_ENROLL_MANIFEST")]
    manifest: Option<PathBuf>,
    /// Attempts per native operation (reconcile mode). Retries repeat the same declared capability.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=10))]
    attempts: u32,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Pair an interactive client (phone, tablet, browser) over declared routes as terminal QR codes.
    PairClient(PairClientArgs),
    /// List active client sessions on a declared environment without revealing tokens.
    ClientSessions(PeerArgs),
    /// Revoke client sessions on a declared environment by session id or client label.
    RevokeClient(RevokeClientArgs),
}

#[derive(Args)]
struct PeerArgs {
    /// Target peer selector (owner host, environment id, or discovered label). Defaults to local owner.
    #[arg(long)]
    peer: Option<String>,
}

#[derive(Args)]
struct PairClientArgs {
    /// Human-readable client label stored with the pairing token and session (for example `can-phone`).
    #[arg(long)]
    label: String,
    /// Target peer selector (owner host, environment id, or discovered label). Defaults to local owner.
    #[arg(long)]
    peer: Option<String>,
    /// Optional 1-based route index among the peer's non-loopback client URLs (omit to walk all routes in order).
    #[arg(long, value_parser = clap::value_parser!(usize))]
    route: Option<usize>,
    /// One-time pairing token TTL (for example `5m`, `15m`, `1h`).
    #[arg(long, default_value = "5m")]
    ttl: String,
    /// Also print the raw pairing URL beneath each QR code on the interactive terminal.
    #[arg(long)]
    show_url: bool,
    /// Explicit `qrencode` command or absolute path.
    #[arg(long, default_value = "qrencode")]
    qrencode: PathBuf,
}

#[derive(Args)]
struct RevokeClientArgs {
    /// Target peer selector (owner host, environment id, or discovered label). Defaults to local owner.
    #[arg(long)]
    peer: Option<String>,
    /// Exact session id to revoke.
    #[arg(long, conflicts_with = "label")]
    session_id: Option<String>,
    /// Client label to revoke (skips provenance-t3-enroll managed desktop sessions).
    #[arg(long, conflicts_with = "session_id")]
    label: Option<String>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let manifest_path = cli
        .manifest
        .context("missing --manifest PATH (or PROVENANCE_T3_ENROLL_MANIFEST)")?;
    let manifest = load_manifest(&manifest_path)?;
    let config = Config {
        attempts: cli.attempts,
        retry_delay: Duration::from_secs(2),
        desktop_timeout: Duration::from_secs(120),
        owner_timeout: Duration::from_secs(30),
        command_timeout: Duration::from_secs(30),
        ssh: PathBuf::from("ssh"),
    };

    match cli.command {
        None => {
            let summary = run(&manifest, &config)?;
            print_summary(&summary);
        }
        Some(Command::PairClient(args)) => {
            let options = ClientPairOptions {
                label: args.label,
                peer: args.peer,
                route: args.route,
                ttl: args.ttl,
                qrencode: args.qrencode,
                show_url: args.show_url,
                require_tty: true,
            };
            let stdin = io::stdin();
            let stdout = io::stdout();
            let summary = pair_client(
                &manifest,
                &config,
                &options,
                &mut stdin.lock(),
                &mut stdout.lock(),
            )?;
            println!(
                "Minted {} pairing route(s) for {} on {} ({}).",
                summary.routes.len(),
                summary.label,
                summary.environment_label,
                summary.environment_id
            );
        }
        Some(Command::ClientSessions(args)) => {
            let sessions = list_client_sessions(&manifest, &config, args.peer.as_deref())?;
            if sessions.is_empty() {
                println!("No active sessions.");
            } else {
                for session in sessions {
                    let label = session.label.as_deref().unwrap_or("<unlabeled>");
                    let kind = if session.managed { "managed" } else { "client" };
                    let device = session
                        .device_type
                        .as_deref()
                        .filter(|d| *d != "unknown")
                        .unwrap_or("-");
                    let expires = session.expires_at.as_deref().unwrap_or("-");
                    println!(
                        "{}  [{kind}]  label={label}  device={device}  expires={expires}",
                        session.session_id
                    );
                }
            }
        }
        Some(Command::RevokeClient(args)) => {
            let target = match (args.session_id, args.label) {
                (Some(id), None) => RevokeTarget::SessionId(id),
                (None, Some(label)) => RevokeTarget::Label(label),
                _ => bail!("provide exactly one of --session-id or --label"),
            };
            let revoked =
                revoke_client_sessions(&manifest, &config, args.peer.as_deref(), &target)?;
            if revoked.is_empty() {
                println!("No matching client sessions found.");
            } else {
                for id in revoked {
                    println!("revoked {id}");
                }
            }
        }
    }
    Ok(())
}

fn print_summary(summary: &Summary) {
    for peer in &summary.peers {
        println!(
            "{} {} ({})",
            if peer.linked { "linked" } else { "kept" },
            peer.label,
            peer.environment_id
        );
    }
    if let Some(imported) = &summary.imported {
        println!(
            "imported desktop connections: {} targets, {} profiles, {} credentials",
            imported.targets, imported.profiles, imported.credentials
        );
    }
}
