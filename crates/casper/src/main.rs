use anyhow::{Context, Result, bail};
use casper::{
    collect::Collector,
    config::{Config, duration},
    operational,
    store::{Store, monitoring_lock},
};
use clap::{Parser, Subcommand};
use serde::Serialize;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    sync::mpsc,
    time::Instant,
};

#[derive(Parser)]
#[command(
    name = "casper",
    version,
    about = "The friendly ghost in the machine: a resident SRE agent"
)]
struct Cli {
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[arg(long, global = true)]
    state: Option<PathBuf>,
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write a private example configuration. Never overwrites a file.
    Init,
    /// Run monitoring in the foreground (systemd will supervise this process).
    Start {
        #[arg(long, conflicts_with = "iterations")]
        once: bool,
        #[arg(long, value_parser=clap::value_parser!(u32).range(1..))]
        iterations: Option<u32>,
        /// Stop when standard input closes. For a program that runs Casper as its
        /// child, so Casper never outlives it.
        #[arg(long)]
        stop_on_stdin_close: bool,
    },
    Status,
    Health,
    Inventory,
    Incidents,
    Incident {
        id: String,
    },
    History {
        #[arg(long, default_value="50", value_parser=clap::value_parser!(u32).range(1..=1000))]
        limit: u32,
    },
    /// Show retained, redacted journal and application-file evidence.
    Logs {
        #[arg(long, default_value="50", value_parser=clap::value_parser!(u32).range(1..=1000))]
        limit: u32,
        #[arg(long)]
        errors: bool,
        #[arg(long, conflicts_with = "errors")]
        groups: bool,
    },
    /// Ask a read-only operational question. Outages leave a persisted retry.
    Ask {
        question: String,
        #[arg(long)]
        queue: bool,
    },
    /// Investigate a retained incident by ID.
    Investigate {
        id: String,
        #[arg(long)]
        queue: bool,
    },
    /// List persisted investigations, or show one result.
    Investigations {
        id: Option<String>,
        #[arg(long, default_value="50", value_parser=clap::value_parser!(u32).range(1..=1000))]
        limit: u32,
    },
    /// Serve a local MCP server over stdio (read-only tools on retained state).
    Mcp,
    /// List the persistent webhook queue, or requeue dead-lettered events.
    Webhooks {
        #[arg(long, default_value="50", value_parser=clap::value_parser!(u32).range(1..=1000))]
        limit: u32,
        #[arg(long)]
        retry_failed: bool,
    },
    /// Request an approval-gated shell command (requires shell.enabled).
    /// The approval binds to this exact command line.
    Run {
        /// Associate this command's audit trail with an existing incident.
        #[arg(long)]
        incident: Option<String>,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// List open shell requests; --all includes decided and expired ones.
    Approvals {
        #[arg(long)]
        all: bool,
        #[arg(long, default_value="20", value_parser=clap::value_parser!(u32).range(1..=1000))]
        limit: u32,
    },
    /// Approve a pending shell request. It executes exactly once.
    Approve {
        id: String,
    },
    /// Reject a pending shell request.
    Reject {
        id: String,
    },
    /// Process due queued investigations without starting monitoring.
    RetryInvestigations {
        #[arg(long, default_value="1", value_parser=clap::value_parser!(u32).range(1..=100))]
        limit: u32,
    },
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    Doctor,
    Version,
}

#[derive(Subcommand)]
enum ConfigCommand {
    Validate,
}

fn output(value: &impl Serialize, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string(value)?);
    } else {
        println!("{}", serde_json::to_string_pretty(value)?);
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let config_path = cli
        .config
        .clone()
        .unwrap_or_else(|| "/etc/casper/config.yaml".into());
    if matches!(cli.command, Command::Version) {
        return output(
            &serde_json::json!({"name":"casper","version":env!("CARGO_PKG_VERSION")}),
            cli.json,
        );
    }
    if matches!(cli.command, Command::Init) {
        if let Some(parent) = config_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&config_path)
            .context("cannot create configuration (existing files are never overwritten)")?;
        file.write_all(include_str!("../../../config.example.yaml").as_bytes())?;
        file.sync_all()?;
        return output(
            &serde_json::json!({"config":config_path,"next":"Review the configuration, then run casper start"}),
            cli.json,
        );
    }
    let mut config = if cli.config.is_some()
        || config_path.exists()
        || matches!(cli.command, Command::Config { .. })
    {
        Config::load(&config_path)?
    } else {
        Config::default()
    };
    if let Some(path) = cli.state {
        config.storage.path = path;
    }
    config.validate()?;
    if cfg!(target_os = "macos") {
        let skipped = config.disable_linux_collectors();
        if !skipped.is_empty() && matches!(cli.command, Command::Start { .. }) {
            eprintln!(
                "Casper does not watch these on macOS: {}",
                skipped.join(", ")
            );
        }
    }
    let approve_action = matches!(cli.command, Command::Approve { .. });
    match cli.command {
        Command::Start {
            once,
            iterations,
            stop_on_stdin_close,
        } => {
            if !cfg!(any(target_os = "linux", target_os = "macos")) {
                bail!("monitoring requires Linux or macOS");
            }
            let _lock = monitoring_lock(&config.storage.path)?;
            let mut store = Store::open(&config.storage.path)?;
            let _investigations = casper::investigation::Worker::start(&config);
            let _webhooks = casper::webhook::Worker::start(&config);
            let _dashboard = config
                .dashboard
                .enabled
                .then(|| casper::dashboard::Worker::start(&config))
                .flatten();
            let _slack = casper::slack::Worker::start(&config);
            let _shell = casper::shell::Worker::start(&config);
            let mut collector = Collector::default();
            store.save_inventory(
                &collector.discover(config.monitoring.max_processes)?,
                chrono::Utc::now().timestamp(),
            )?;
            let interval = duration(&config.monitoring.interval)?;
            let discovery_interval = duration(&config.monitoring.discovery_interval)?;
            let mut last_discovery = Instant::now();
            let mut file_logs = config.application_logs.clone();
            let mut discovered = Vec::new();
            let mut refresh_discovered = |store: &mut Store,
                                          file_logs: &mut casper::config::ApplicationLogs|
             -> Result<()> {
                if !config.application_logs.discover {
                    return Ok(());
                }
                let found = casper::log_discovery::discover(
                    &config.application_logs,
                    std::path::Path::new("/proc"),
                    std::time::SystemTime::now(),
                );
                let names: Vec<String> = found.iter().map(|s| s.name.clone()).collect();
                if names != discovered {
                    store.record_discovered_logs(&found, chrono::Utc::now().timestamp())?;
                    discovered = names;
                }
                file_logs.sources = config.application_logs.sources.clone();
                file_logs.sources.extend(found);
                Ok(())
            };
            refresh_discovered(&mut store, &mut file_logs)?;
            let (stop, receiver) = mpsc::channel();
            if stop_on_stdin_close {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
                    let _ = stop.send(());
                });
            }
            ctrlc::set_handler(move || {
                let _ = stop.send(());
            })?;
            let limit = if once { Some(1) } else { iterations };
            let mut count = 0_u32;
            loop {
                let mut sample = collector.sample(chrono::Utc::now().timestamp());
                let mut transitions = Vec::new();
                if !config.dependencies.checks.is_empty() {
                    let checks = casper::dependencies::collect(&config.dependencies);
                    if checks.iter().any(|c| c.ok.is_none()) {
                        sample
                            .warnings
                            .push("Dependency check coverage incomplete".into());
                    }
                    sample.dependencies = Some(checks);
                }
                if config.docker.read_only_proxy_url.is_some() {
                    match casper::containers::collect(&config.docker) {
                        Ok(batch) => {
                            sample.containers = Some(batch.containers);
                            sample.warnings.extend(batch.warnings);
                        }
                        Err(_) => sample.warnings.push(
                            "Docker proxy coverage unavailable or exceeds collection limits".into(),
                        ),
                    }
                }
                sample.boot_id = casper::collect::boot_id();
                if config.network.enabled {
                    match casper::network::collect(
                        std::path::Path::new("/proc"),
                        std::path::Path::new("/sys"),
                        &config.network,
                    ) {
                        Ok(mut network) => {
                            if config.dependencies.infer {
                                casper::dependency_discovery::discover(
                                    &config.dependencies,
                                    std::path::Path::new("/proc"),
                                    &mut network,
                                );
                                sample.warnings.extend(network.inference_warnings.clone());
                            }
                            if network.dns.values().any(Option::is_none)
                                || network
                                    .interfaces
                                    .iter()
                                    .any(|i| i.admin_up && i.carrier.is_none())
                            {
                                sample
                                    .warnings
                                    .push("Network probe coverage incomplete".into());
                            }
                            sample.network = Some(network);
                        }
                        Err(_) => sample.warnings.push(
                            "Network coverage unavailable or exceeds collection limits".into(),
                        ),
                    }
                }
                if config.services.enabled {
                    match operational::services(config.services.max_units) {
                        Ok(services) => sample.services = Some(services),
                        Err(_) => sample.warnings.push(
                            "systemd service coverage unavailable or exceeds collection limits"
                                .into(),
                        ),
                    }
                }
                if config.journal.enabled {
                    match operational::journal(
                        store.journal_position()?.as_ref(),
                        sample.timestamp,
                        &config.journal,
                    ) {
                        Ok(batch) => {
                            if batch.truncated {
                                sample.warnings.push("Journal backlog remains; collection will resume at the saved cursor".into());
                            }
                            transitions.extend(store.record_journal(
                                &batch,
                                sample.timestamp,
                                &config,
                            )?);
                        }
                        Err(_) => {
                            store.journal_gap()?;
                            sample.warnings.push("Journal coverage unavailable; check journal access and collection limits".into());
                        }
                    }
                } else {
                    store.journal_gap()?;
                }
                let (file_warnings, file_transitions) =
                    store.collect_application_logs(&file_logs, sample.timestamp, &config)?;
                sample.warnings.extend(file_warnings);
                transitions.extend(file_transitions);
                transitions.extend(store.record(&sample, &config)?);
                for transition in transitions {
                    if cli.json {
                        output(
                            &serde_json::json!({"transition":transition,"timestamp":sample.timestamp}),
                            true,
                        )?;
                    } else {
                        println!("{transition}");
                    }
                }
                count = count.saturating_add(1);
                if limit.is_some_and(|limit| count >= limit) {
                    break;
                }
                match receiver.recv_timeout(interval) {
                    Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
                if last_discovery.elapsed() >= discovery_interval {
                    match collector.discover(config.monitoring.max_processes) {
                        Ok(inventory) => {
                            store.save_inventory(&inventory, chrono::Utc::now().timestamp())?;
                        }
                        Err(_) => eprintln!("Casper discovery is temporarily unavailable"),
                    }
                    refresh_discovered(&mut store, &mut file_logs)?;
                    last_discovery = Instant::now();
                }
            }
        }
        Command::Config {
            command: ConfigCommand::Validate,
        } => {
            output(
                &serde_json::json!({"valid":true,"ai_configured":config.ai.is_some()}),
                cli.json,
            )?;
        }
        Command::Doctor => {
            output(
                &serde_json::json!({
                    "platform_supported":cfg!(any(target_os="linux",target_os="macos")),
                    "proc_available":std::path::Path::new("/proc/stat").is_file(),
                    "state_exists":config.storage.path.join("casper.db").is_file(),
                    "unprivileged":!rustix::process::getuid().is_root(),
                    "ai_configured":config.ai.is_some(),
                    "execution_enabled":config.shell.enabled,
                    "public_listener":false,
                    "tls_key_exchange":casper_net::key_exchange_groups()
                }),
                cli.json,
            )?;
        }
        Command::Ask { question, queue } => {
            investigate(&config, &question, None, queue, cli.json)?;
        }
        Command::Investigate { id, queue } => {
            investigate(
                &config,
                "Investigate this incident using retained evidence.",
                Some(&id),
                queue,
                cli.json,
            )?;
        }
        Command::Mcp => casper::mcp::serve(&config.storage.path)?,
        Command::Webhooks {
            limit,
            retry_failed,
        } => {
            if retry_failed {
                let mut store = Store::open(&config.storage.path)?;
                let requeued = store.retry_failed_webhooks(chrono::Utc::now().timestamp())?;
                output(&serde_json::json!({"requeued":requeued}), cli.json)?;
            } else {
                let store = Store::read_only(&config.storage.path)?;
                output(&store.webhooks(limit as usize)?, cli.json)?;
            }
        }
        Command::Run { command, incident } => {
            if !config.shell.enabled {
                bail!("shell execution is not enabled in the configuration");
            }
            let mut store = Store::open(&config.storage.path)?;
            let command = command.join(" ");
            let id = store.create_shell_request_for_incident(
                "cli",
                &command,
                &config,
                incident.as_deref(),
            )?;
            output(
                &serde_json::json!({"id":id,"status":"pending","command":command}),
                cli.json,
            )?;
        }
        Command::Approvals { all, limit } => {
            let mut store = Store::open(&config.storage.path)?;
            output(&store.shell_requests(!all, limit as usize)?, cli.json)?;
        }
        Command::Approve { id } | Command::Reject { id } => {
            let approve = approve_action;
            let mut store = Store::open(&config.storage.path)?;
            store.decide_shell_request(&id, approve, "cli")?;
            output(
                &serde_json::json!({"id":id,"status":if approve {"approved"} else {"rejected"}}),
                cli.json,
            )?;
        }
        Command::RetryInvestigations { limit } => {
            let ai = config.ai.as_ref().context("AI is not configured")?;
            let _lock = casper::store::investigation_lock(&config.storage.path)?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(async {
                let provider = casper::investigation::provider(ai);
                for _ in 0..limit {
                    let mut store = Store::open(&config.storage.path)?;
                    let Some(claimed) = store.claim_investigation(None, ai)? else {
                        break;
                    };
                    casper::investigation::process_claimed(
                        provider.as_ref(),
                        ai,
                        &claimed,
                        &config.storage.path,
                        Some(&config),
                    )
                    .await?;
                    output(
                        &store.investigations(Some(&claimed.job.id), 1)?[0],
                        cli.json,
                    )?;
                }
                Ok::<_, anyhow::Error>(())
            })?;
        }
        command => {
            let store = Store::read_only(&config.storage.path)?;
            match command {
                Command::Status | Command::Health => {
                    let sample = store.latest()?;
                    let fresh = sample.as_ref().is_some_and(|s| {
                        let age = chrono::Utc::now().timestamp().saturating_sub(s.timestamp);
                        age >= 0
                            && age
                                <= 2 * duration(&config.monitoring.interval).unwrap().as_secs()
                                    as i64
                    });
                    let incidents = store.grouped_incidents()?;
                    let active = incidents.iter().filter(|i| i.status != "resolved").count();
                    let complete = sample.as_ref().is_some_and(|s| {
                        ["cpu", "memory", "disk", "inodes"]
                            .iter()
                            .all(|m| s.metrics.contains_key(*m))
                            && s.warnings.is_empty()
                    });
                    let healthy = fresh && active == 0 && complete;
                    output(
                        &serde_json::json!({"healthy":healthy,"sample_fresh":fresh,"active_incidents":active,"sample":sample,"execution_enabled":false,"ai_configured":config.ai.is_some()}),
                        cli.json,
                    )?;
                    if matches!(command, Command::Health) && !healthy {
                        std::process::exit(2);
                    }
                }
                Command::Inventory => output(&store.inventory()?, cli.json)?,
                Command::Investigations { id, limit } => {
                    let jobs = store.investigations(id.as_deref(), limit)?;
                    if id.is_some() {
                        output(jobs.first().context("investigation not found")?, cli.json)?;
                    } else {
                        output(&jobs, cli.json)?;
                    }
                }
                Command::Incidents => output(&store.grouped_incidents()?, cli.json)?,
                Command::Incident { id } => {
                    let incidents = store.incidents(Some(&id))?;
                    output(incidents.first().context("incident not found")?, cli.json)?;
                }
                Command::History { limit } => output(&store.activity(limit as usize)?, cli.json)?,
                Command::Logs {
                    limit,
                    errors,
                    groups,
                } => {
                    if groups {
                        output(&store.error_groups(limit as usize)?, cli.json)?;
                    } else {
                        output(&store.logs(limit as usize, errors)?, cli.json)?;
                    }
                }
                _ => unreachable!(),
            }
        }
    }
    Ok(())
}

fn investigate(
    config: &Config,
    question: &str,
    incident: Option<&str>,
    queue: bool,
    json: bool,
) -> Result<()> {
    let ai = config.ai.as_ref().context("AI is not configured")?;
    let mut store = Store::open(&config.storage.path)?;
    let id = store.enqueue_investigation(question, incident, ai)?;
    if !queue && let Ok(_lock) = casper::store::investigation_lock(&config.storage.path) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let provider = casper::investigation::provider(ai);
            if let Some(claimed) = store.claim_investigation(Some(&id), ai)? {
                casper::investigation::process_claimed(
                    provider.as_ref(),
                    ai,
                    &claimed,
                    &config.storage.path,
                    Some(config),
                )
                .await?;
            }
            Ok::<_, anyhow::Error>(())
        })?;
    }
    output(&store.investigations(Some(&id), 1)?[0], json)
}
