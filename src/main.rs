mod config;
mod mtproto;
mod proxy;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use config::{default_config_path, load_or_create, save, AppConfig};
use proxy::{run, ProxyOptions};
use std::{path::PathBuf, process::Command as ProcessCommand};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "tg2l")]
#[command(about = "Telegram Desktop WebSocket bridge proxy")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    Run(RunArgs),
    InitConfig(InitConfigArgs),
    OpenInTelegram(OpenArgs),
}

#[derive(Debug, Clone, Args)]
struct RunArgs {
    #[arg(long, default_value_os_t = default_config_path())]
    config: PathBuf,
    #[arg(long)]
    host: Option<String>,
    #[arg(long)]
    port: Option<u16>,
    #[arg(long = "dc-ip", value_name = "DC:IP")]
    dc_ip: Vec<String>,
    #[arg(short = 'v', long)]
    verbose: bool,
}

impl Default for RunArgs {
    fn default() -> Self {
        Self {
            config: default_config_path(),
            host: None,
            port: None,
            dc_ip: Vec::new(),
            verbose: false,
        }
    }
}

#[derive(Debug, Clone, Args)]
struct InitConfigArgs {
    #[arg(long, default_value_os_t = default_config_path())]
    config: PathBuf,
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Clone, Args)]
struct OpenArgs {
    #[arg(long, default_value_os_t = default_config_path())]
    config: PathBuf,
    #[arg(long)]
    print_only: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Some(Command::Run(args)) => run_command(args).await,
        Some(Command::InitConfig(args)) => init_config_command(args),
        Some(Command::OpenInTelegram(args)) => open_in_telegram_command(args),
        None => run_command(RunArgs::default()).await,
    }
}

async fn run_command(args: RunArgs) -> Result<()> {
    let mut config = load_or_create(&args.config)
        .with_context(|| format!("failed to load config from {}", args.config.display()))?;

    apply_run_overrides(&mut config, &args);
    init_tracing(config.verbose);

    let dc_map = config::parse_dc_ip_entries(&config.dc_ip).context("invalid DC configuration")?;
    info!("Config file: {}", args.config.display());
    info!("Telegram URL: {}", config.tg_url());

    run(ProxyOptions {
        host: config.host.clone(),
        port: config.port,
        dc_map,
    })
    .await
    .with_context(|| format!("failed to start proxy on {}:{}", config.host, config.port))
}

fn init_config_command(args: InitConfigArgs) -> Result<()> {
    if args.config.exists() && !args.force {
        println!("Config already exists: {}", args.config.display());
        return Ok(());
    }

    let config = AppConfig::default();
    save(&args.config, &config)
        .with_context(|| format!("failed to write {}", args.config.display()))?;

    println!("Config written: {}", args.config.display());
    println!("{}", serde_json::to_string_pretty(&config)?);
    Ok(())
}

fn open_in_telegram_command(args: OpenArgs) -> Result<()> {
    let config = load_or_create(&args.config)
        .with_context(|| format!("failed to load config from {}", args.config.display()))?;
    let url = config.tg_url();

    if args.print_only {
        println!("{url}");
        return Ok(());
    }

    open_url(&url)?;

    println!("{url}");
    Ok(())
}

fn open_url(url: &str) -> Result<()> {
    let (mut command, launcher) = open_url_command(url)?;
    let status = command
        .status()
        .with_context(|| format!("failed to invoke {launcher}"))?;

    if !status.success() {
        bail!("{launcher} failed with status {status}");
    }

    Ok(())
}

fn open_url_command(url: &str) -> Result<(ProcessCommand, &'static str)> {
    if cfg!(target_os = "macos") {
        let mut command = ProcessCommand::new("open");
        command.arg(url);
        return Ok((command, "macOS open command"));
    }

    if cfg!(target_os = "linux") {
        let mut command = ProcessCommand::new("xdg-open");
        command.arg(url);
        return Ok((command, "Linux xdg-open command"));
    }

    if cfg!(target_os = "windows") {
        let mut command = ProcessCommand::new("cmd");
        command.args(["/C", "start", "", url]);
        return Ok((command, "Windows start command"));
    }

    bail!("automatic tg:// opening is not supported on this platform; use --print-only")
}

fn apply_run_overrides(config: &mut AppConfig, args: &RunArgs) {
    if let Some(host) = &args.host {
        config.host = host.clone();
    }
    if let Some(port) = args.port {
        config.port = port;
    }
    if !args.dc_ip.is_empty() {
        config.dc_ip = args.dc_ip.clone();
    }
    if args.verbose {
        config.verbose = true;
    }

    config.normalize();
}

fn init_tracing(verbose: bool) {
    let default_filter = if verbose { "debug" } else { "info" };
    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));

    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .compact()
        .init();
}
