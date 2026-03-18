use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use std::{path::PathBuf, process::Command as ProcessCommand};
use tg2l::{
    config::{
        default_config_path, load_or_create, parse_dc_ip_entries,
        parse_upstream_socks5_endpoint, save, AppConfig,
    },
    proxy::{run, ProxyOptions},
    relay::{run as run_relay, RelayOptions},
    routing::RoutingPolicy,
    transparent,
};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "tg2l")]
#[command(about = "Local SOCKS5 proxy and relay with Telegram WebSocket bridging, routing policies, and optional upstream SOCKS5 chaining")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    Run(RunArgs),
    InitConfig(InitConfigArgs),
    OpenInTelegram(OpenArgs),
    Relay(RelayArgs),
    Transparent,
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
    #[arg(long, value_name = "HOST:PORT")]
    upstream_socks5: Option<String>,
    #[arg(long, value_name = "USERNAME")]
    upstream_user: Option<String>,
    #[arg(long, value_name = "PASSWORD")]
    upstream_pass: Option<String>,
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
            upstream_socks5: None,
            upstream_user: None,
            upstream_pass: None,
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

#[derive(Debug, Clone, Args)]
struct RelayArgs {
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    #[arg(long, default_value_t = 2080)]
    port: u16,
    #[arg(long, value_name = "USERNAME")]
    user: Option<String>,
    #[arg(long, value_name = "PASSWORD")]
    pass: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Some(Command::Run(args)) => run_command(args).await,
        Some(Command::InitConfig(args)) => init_config_command(args),
        Some(Command::OpenInTelegram(args)) => open_in_telegram_command(args),
        Some(Command::Relay(args)) => relay_command(args).await,
        Some(Command::Transparent) => transparent::run(),
        None => run_command(RunArgs::default()).await,
    }
}

async fn run_command(args: RunArgs) -> Result<()> {
    let mut config = load_or_create(&args.config)
        .with_context(|| format!("failed to load config from {}", args.config.display()))?;

    apply_run_overrides(&mut config, &args)?;
    config.validate()?;
    init_tracing(config.verbose);

    let dc_map = parse_dc_ip_entries(&config.dc_ip).context("invalid DC configuration")?;
    let routing_policy = RoutingPolicy::compile(
        config.default_route,
        &config.routing_rules,
        config.upstream_socks5.is_some(),
    )
    .context("invalid routing configuration")?;
    info!("Config file: {}", args.config.display());
    info!("Telegram URL: {}", config.tg_url());
    if let Some(upstream) = &config.upstream_socks5 {
        info!("Upstream SOCKS5: {}", upstream.endpoint());
    }
    info!(
        "Routing: default={:?}, rules={}",
        routing_policy.default_action(),
        routing_policy.rule_count()
    );

    run(ProxyOptions {
        host: config.host.clone(),
        port: config.port,
        dc_map,
        upstream_socks5: config.upstream_socks5.clone(),
        routing_policy,
    })
    .await
    .with_context(|| format!("failed to start proxy on {}:{}", config.host, config.port))
}

async fn relay_command(args: RelayArgs) -> Result<()> {
    let options = RelayOptions {
        host: args.host,
        port: args.port,
        username: args.user,
        password: args.pass,
    };
    options.validate()?;

    run_relay(options)
        .await
        .with_context(|| "failed to start relay server")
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

fn apply_run_overrides(config: &mut AppConfig, args: &RunArgs) -> Result<()> {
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

    if let Some(endpoint) = &args.upstream_socks5 {
        let mut upstream = parse_upstream_socks5_endpoint(endpoint)?;
        if let Some(username) = &args.upstream_user {
            upstream.username = Some(username.clone());
        }
        if let Some(password) = &args.upstream_pass {
            upstream.password = Some(password.clone());
        }
        config.upstream_socks5 = Some(upstream);
    } else if args.upstream_user.is_some() || args.upstream_pass.is_some() {
        let upstream = config.upstream_socks5.as_mut().context(
            "--upstream-user/--upstream-pass require upstream_socks5 in the config or --upstream-socks5",
        )?;
        if let Some(username) = &args.upstream_user {
            upstream.username = Some(username.clone());
        }
        if let Some(password) = &args.upstream_pass {
            upstream.password = Some(password.clone());
        }
    }

    config.normalize();
    Ok(())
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
