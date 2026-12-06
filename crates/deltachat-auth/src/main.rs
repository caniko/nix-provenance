mod account;
mod protection;
mod rpc;

use account::{Account, EncryptedInput, TransportOptions};
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Failure(u8, &'static str);
type Result<T, E = Failure> = std::result::Result<T, E>;

impl Failure {
    const fn invalid(message: &'static str) -> Self {
        Self(2, message)
    }
}

#[derive(Parser)]
#[command(version, about, disable_help_subcommand = true)]
struct Cli {
    #[command(subcommand)]
    command: Operation,
}

#[derive(Subcommand)]
enum Operation {
    /// Reconcile an existing mailbox into the Delta Chat account manager.
    Login(Login),
    /// Prompt on the controlling terminal and write the document to private stdout.
    Enroll(account::Enroll),
    /// Decrypt and validate an account document without starting Delta Chat.
    Validate(EncryptedInput),
    /// Report the supported credential formats and native login interface.
    Capabilities,
}

#[derive(Args)]
struct Login {
    #[command(flatten)]
    input: EncryptedInput,
    #[command(flatten)]
    transport: TransportOptions,
    #[arg(long, default_value = "deltachat-rpc-server")]
    rpc_server: PathBuf,
    #[arg(long)]
    accounts_dir: Option<PathBuf>,
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=300))]
    timeout_seconds: u64,
    /// Maximum configuration attempts, including the first.
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u64).range(1..=10))]
    retry_attempts: u64,
    /// Seconds to wait before retrying a transient mail connection failure.
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..=60))]
    retry_delay_seconds: u64,
}

fn accounts_dir(override_path: Option<PathBuf>) -> Result<PathBuf> {
    let absolute_env_path = |key| {
        std::env::var_os(key)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    match override_path {
        Some(path) if path.is_absolute() => Ok(path),
        Some(_) => Err(Failure::invalid("Accounts directory must be absolute")),
        None => absolute_env_path("XDG_CONFIG_HOME")
            .or_else(|| absolute_env_path("HOME").map(|path| path.join(".config")))
            .map(|path| path.join("DeltaChat/accounts"))
            .ok_or(Failure::invalid(
                "No absolute Delta Chat accounts directory",
            )),
    }
}

fn run(operation: Operation) -> Result<()> {
    if matches!(operation, Operation::Capabilities) {
        println!(
            r#"{{"interface":"deltachat-rpc-server stdio","core":"2.69.0","accountFormats":["json","toml"],"identityTypes":["x25519","ssh-ed25519"],"socketSecurity":["ssl","starttls"]}}"#
        );
        return Ok(());
    }
    protection::acquire()?;
    match operation {
        Operation::Enroll(args) => account::enroll(args),
        Operation::Validate(args) => Account::decrypt(&args).map(drop),
        Operation::Login(args) => {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(args.timeout_seconds);
            let directory = accounts_dir(args.accounts_dir)?;
            let mut account = Account::decrypt(&args.input)?;
            account.transport.apply(args.transport);
            account.transport.validate()?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| Failure::invalid("Cannot initialize the Delta Chat login runtime"))?;
            runtime.block_on(rpc::login(
                &args.rpc_server,
                &directory,
                &account,
                deadline,
                args.retry_attempts,
                Duration::from_secs(args.retry_delay_seconds),
            ))
        }
        Operation::Capabilities => unreachable!(),
    }
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(code, message)) => {
            eprintln!("deltachat-auth: {message}");
            ExitCode::from(code)
        }
    }
}
