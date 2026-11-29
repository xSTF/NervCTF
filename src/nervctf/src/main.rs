use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use serde_json::json;
use nervctf::{
    challenge_manager::sync::needs_update,
    ctfd_api::{
        models::{Challenge, ChallengeType, FlagContent, HintContent, State, Tag},
        CtfdClient,
    },
    directory_scanner::DirectoryScanner,
    EventConfig,
    fix::run_fix,
    load_config,
    setup::{run_setup, run_upgrade},
    validator::validate_challenges,
};
use std::collections::HashMap;
use std::env;
use std::io::Write;
use std::path::PathBuf;

/// The CTFd version that NervCTF is tested and validated against.
/// Update this constant and re-run 'nervctf probe' when upgrading CTFd.
const TESTED_CTFD_VERSION: &str = "3.7.3";

/// Schema and capability data returned by the remote monitor's probe endpoint.
#[derive(Debug, serde::Deserialize)]
struct ProbeData {
    probed_at: String,
    ctfd_version_tag: Option<String>,
    ctfd_version_source: String,
    is_team_mode: Option<bool>,
    challenges_cols: Vec<String>,
    has_dynamic_table: bool,
    dynamic_cols: Vec<String>,
    has_next_id: bool,
    has_attribution: bool,
    has_logic: bool,
    has_position: bool,
    dynamic_inline: bool,
    dynamic_partial: bool,
    has_instance_table: bool,
    cap_challenge_crud: String,
    cap_dynamic_scoring: String,
    cap_player_auth: String,
    cap_instance_flags: String,
    cap_redis_sync: String,
    probe_notes: Vec<String>,
}

#[derive(Parser)]
#[command(name = "nervctf")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "Minimalistic CTFd Challenge Management CLI", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Challenges directory path (defaults to current directory)
    #[arg(short, long, default_value = ".")]
    challenges_dir: PathBuf,

    /// Verbose output
    #[arg(short, long)]
    verbose: bool,

    /// Run remote monitor via Docker Compose
    #[arg(short, long)]
    remote: bool,

    /// Remote monitor URL (overrides MONITOR_URL env var and .nervctf.yml)
    #[arg(long)]
    monitor_url: Option<String>,

    /// Remote monitor token (overrides MONITOR_TOKEN env var and .nervctf.yml)
    #[arg(long)]
    monitor_token: Option<String>,
}

#[derive(Subcommand)]
enum Commands {
    /// Deploy and sync challenges: creates new ones and updates changed ones
    Deploy {
        /// Show diff without applying changes
        #[arg(short, long)]
        dry_run: bool,
        /// Force re-deploy all challenges even if up to date (re-syncs files to runner, rebuilds images)
        #[arg(long)]
        recreate: bool,
        /// Delete remote challenges that no longer exist locally
        #[arg(long)]
        prune: bool,
    },

    /// List all challenges found locally
    List {
        /// Show detailed information
        #[arg(short, long)]
        detailed: bool,
    },

    /// Scan directory for challenges and print statistics
    Scan {
        /// Show per-challenge detail
        #[arg(short, long)]
        detailed: bool,
    },

    /// Set up a remote CTFd environment (Docker, plugins, SSH access)
    Setup {
        /// Upgrade an existing deployment: push new plugin + binary, rebuild image, restart containers
        #[arg(long)]
        upgrade: bool,
    },

    /// Scan and fix common issues in challenge.yml files
    Fix {
        /// Preview changes without modifying any files
        #[arg(short, long)]
        dry_run: bool,
    },

    /// Validate challenge YAML files and report errors/warnings
    Validate {
        /// Show full field-by-field dictionary for every challenge
        #[arg(long)]
        debug: bool,
    },

    /// Probe the remote monitor for CTFd compatibility and display a capability matrix.
    /// Exits with code 1 if any capability is 'broken'.
    Probe {
        /// Force a fresh probe even if a recent result is cached on the monitor.
        #[arg(long, default_value_t = false)]
        refresh: bool,
        /// Output raw JSON instead of the formatted table.
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Apply declarative CTFd event settings from the `event:` block in .nervctf.yml
    Event {
        /// Print the mapped settings without applying them
        #[arg(long)]
        show: bool,
    },
}

/// Split-machine mode: SSH target for rsyncing challenge files to the runner.
struct RunnerTarget {
    /// e.g. "docker@192.168.1.50"
    ssh_target: String,
    /// Remote path where challenges are stored, e.g. "/home/docker/challenges"
    challenges_dir: String,
    /// Optional private key path (ssh_key_path in .nervctf.yml), passed as -i to ssh/rsync.
    ssh_key: Option<String>,
}

// ── Queue types for deferred phases ──────────────────────────────────────────

struct FileUploadJob {
    challenge_id: u32,
    source_path: String,
    files: Vec<String>,
}

struct ReqJob {
    challenge_id: u32,
    prereq_names: Vec<String>,
}

struct NextJob {
    challenge_id: u32,
    next_name: String,
}

// ── Entry point ───────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Setup/upgrade have no config and no base_dir — handle them first.
    if let Commands::Setup { upgrade } = cli.command {
        if upgrade {
            return run_upgrade();
        }
        return run_setup();
    }

    // Load config from .nervctf.yml — always search from CWD upwards so the
    // file is found regardless of what --base-dir is set to.
    let cwd = env::current_dir().unwrap_or_else(|_| cli.challenges_dir.clone());
    let (file_config, config_path) = load_config(&cwd);

    // Resolve effective challenges_path: CLI flag > .nervctf.yml > "."
    // We treat the clap default (".") as "not explicitly set", so the config
    // file can override it.
    let effective_base_dir: PathBuf = if cli.challenges_dir != PathBuf::from(".") {
        cli.challenges_dir.clone() // explicitly passed by the user
    } else {
        file_config
            .challenges_path
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or(cli.challenges_dir.clone())
    };

    // Commands that only need base_dir (no CTFd credentials required)
    if let Commands::Fix { dry_run } = cli.command {
        return run_fix(&effective_base_dir, dry_run);
    }
    if let Commands::Validate { debug } = cli.command {
        return validate_command(&effective_base_dir, debug);
    }

    // Resolve monitor config: CLI flag > env var > config file (required)
    // monitor_url is derived from monitor_ip + monitor_port (not stored in file).
    let monitor_url = cli
        .monitor_url
        .or_else(|| env::var("MONITOR_URL").ok())
        .or_else(|| {
            let ip = file_config.monitor_ip.as_deref()?;
            let port = file_config.monitor_port.as_deref().unwrap_or("33133");
            Some(format!("http://{}:{}", ip, port))
        })
        .ok_or_else(|| anyhow!("monitor_ip (or --monitor-url / MONITOR_URL) is required in .nervctf.yml"))?;

    let monitor_token = cli
        .monitor_token
        .or_else(|| env::var("MONITOR_TOKEN").ok())
        .or_else(|| file_config.monitor_token.clone())
        .ok_or_else(|| anyhow!("MONITOR_TOKEN is required (set via --monitor-token, MONITOR_TOKEN env var, or .nervctf.yml)"))?;

    if cli.verbose {
        match &config_path {
            Some(p) => println!("config: {}", p.display()),
            None => println!("config: none found (using env vars / CLI flags only)"),
        }
        println!("monitor: {}", monitor_url);
        println!("base-dir: {}", effective_base_dir.display());
    }

    if cli.remote {
        let status = std::process::Command::new("docker")
            .args(["compose", "-f", "./remote-monitor/docker-compose.yml", "up"])
            .status()
            .expect("Failed to run docker compose");
        std::process::exit(status.code().unwrap_or(1));
    }

    let client = CtfdClient::new(&monitor_url, &monitor_token)?;

    // Build runner target if split-machine mode is configured
    let runner_target = match (&file_config.runner_ip, &file_config.runner_user) {
        (Some(ip), Some(user)) if !ip.is_empty() => Some(RunnerTarget {
            ssh_target: format!("{}@{}", user, ip),
            challenges_dir: format!("/home/{}/challenges", user),
            ssh_key: file_config.ssh_key_path.clone(),
        }),
        _ => None,
    };

    let scanner = DirectoryScanner::new();

    match cli.command {
        Commands::Deploy { dry_run, recreate, prune } => {
            deploy_challenges(&client, &scanner, &effective_base_dir, dry_run, recreate, prune, runner_target.as_ref()).await?;
        }
        Commands::List { detailed } => {
            list_challenges(&scanner, &effective_base_dir, detailed).await?;
        }
        Commands::Scan { detailed } => {
            scan_challenges(&scanner, &effective_base_dir, detailed).await?;
        }
        Commands::Probe { refresh, json } => {
            run_probe(&client, refresh, json).await?;
        }
        Commands::Event { show } => {
            run_event(&client, file_config.event.as_ref(), show).await?;
        }
        Commands::Setup { .. } | Commands::Fix { .. } | Commands::Validate { .. } => {
            unreachable!("handled before credential resolution")
        }
    }

    Ok(())
}

// ── validate ──────────────────────────────────────────────────────────────────

fn validate_command(base_dir: &PathBuf, debug: bool) -> Result<()> {
    use nervctf::ScanFailure;

    let scanner = DirectoryScanner::new();
    let (challenges, failures): (_, Vec<ScanFailure>) =
        scanner.scan_directory_full(base_dir, debug)?;

    if challenges.is_empty() && failures.is_empty() {
        println!("note: no challenge files found in {}", base_dir.display());
        return Ok(());
    }

    let total = challenges.len() + failures.len();
    if failures.is_empty() {
        println!("validating {} challenge(s)...\n", total);
    } else {
        println!(
            "validating {} challenge(s) ({} failed to parse)...\n",
            total,
            failures.len()
        );
    }

    let report = validate_challenges(&challenges);
    report.print(&challenges, &failures, debug);

    if report.has_errors() || !failures.is_empty() {
        std::process::exit(1);
    }
    Ok(())
}

// ── probe ─────────────────────────────────────────────────────────────────────

/// Call the monitor's probe endpoint, display a capability matrix, and exit with
/// code 1 if any critical capability is reported as 'broken'.
async fn run_probe(client: &CtfdClient, refresh: bool, json_output: bool) -> anyhow::Result<()> {
    let endpoint = if refresh {
        "/admin/probe?refresh=true"
    } else {
        "/admin/probe"
    };

    let probe: ProbeData = match client
        .execute::<ProbeData, serde_json::Value>(
            reqwest::Method::GET,
            endpoint,
            None::<&serde_json::Value>,
        )
        .await?
    {
        Some(p) => p,
        None => anyhow::bail!("Empty response from probe endpoint"),
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&probe_as_json(&probe))?);
        return Ok(());
    }

    print_probe_table(&probe);

    // Exit 1 if any critical capability is broken
    let has_broken = [
        &probe.cap_challenge_crud,
        &probe.cap_dynamic_scoring,
        &probe.cap_player_auth,
        &probe.cap_instance_flags,
    ]
    .iter()
    .any(|s| s.as_str() == "broken");

    if has_broken {
        std::process::exit(1);
    }

    Ok(())
}

// ── event ─────────────────────────────────────────────────────────────────────

/// Map the friendly `event:` block to CTFd `configs` keys and PUT it to the monitor.
async fn run_event(
    client: &CtfdClient,
    event: Option<&EventConfig>,
    show: bool,
) -> Result<()> {
    let event = event.ok_or_else(|| {
        anyhow!("no `event:` block in .nervctf.yml — add one before running `nervctf event apply`")
    })?;

    let mut payload = serde_json::Map::new();
    if let Some(v) = &event.name {
        payload.insert("ctf_name".into(), json!(v));
    }
    if let Some(v) = &event.description {
        payload.insert("ctf_description".into(), json!(v));
    }
    if let Some(v) = &event.start {
        payload.insert("start".into(), json!(v));
    }
    if let Some(v) = &event.end {
        payload.insert("end".into(), json!(v));
    }
    if let Some(v) = &event.user_mode {
        payload.insert("user_mode".into(), json!(v));
    }
    if let Some(v) = &event.challenge_visibility {
        payload.insert("challenge_visibility".into(), json!(v));
    }
    if let Some(v) = &event.registration_visibility {
        payload.insert("registration_visibility".into(), json!(v));
    }
    if let Some(v) = &event.score_visibility {
        payload.insert("score_visibility".into(), json!(v));
    }
    if let Some(v) = &event.account_visibility {
        payload.insert("account_visibility".into(), json!(v));
    }
    if let Some(v) = &event.verify_emails {
        payload.insert("verify_emails".into(), json!(v));
    }
    if payload.is_empty() {
        anyhow::bail!("`event:` block has no settings to apply");
    }
    let payload = serde_json::Value::Object(payload);

    if show {
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    let result: Option<serde_json::Value> = client
        .execute::<serde_json::Value, _>(reqwest::Method::PUT, "/admin/event", Some(&payload))
        .await?;
    let written = result
        .as_ref()
        .and_then(|v| v.get("written"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    println!("event settings applied ({} key(s))", written);
    Ok(())
}

/// Serialize a `ProbeData` into a `serde_json::Value` for `--json` output.
fn probe_as_json(probe: &ProbeData) -> serde_json::Value {
    json!({
        "probed_at": probe.probed_at,
        "ctfd_version_tag": probe.ctfd_version_tag,
        "ctfd_version_source": probe.ctfd_version_source,
        "is_team_mode": probe.is_team_mode,
        "challenges_cols": probe.challenges_cols,
        "has_dynamic_table": probe.has_dynamic_table,
        "dynamic_cols": probe.dynamic_cols,
        "has_next_id": probe.has_next_id,
        "has_attribution": probe.has_attribution,
        "has_logic": probe.has_logic,
        "has_position": probe.has_position,
        "dynamic_inline": probe.dynamic_inline,
        "dynamic_partial": probe.dynamic_partial,
        "has_instance_table": probe.has_instance_table,
        "cap_challenge_crud": probe.cap_challenge_crud,
        "cap_dynamic_scoring": probe.cap_dynamic_scoring,
        "cap_player_auth": probe.cap_player_auth,
        "cap_instance_flags": probe.cap_instance_flags,
        "cap_redis_sync": probe.cap_redis_sync,
        "probe_notes": probe.probe_notes,
    })
}

/// Print a human-readable capability matrix from a `ProbeData` response.
fn print_probe_table(probe: &ProbeData) {
    let version = probe.ctfd_version_tag.as_deref().unwrap_or("unknown");
    let source = &probe.ctfd_version_source;
    let mode = match probe.is_team_mode {
        Some(true) => "team",
        Some(false) => "user (WARNING: instance auth broken)",
        None => "unknown",
    };

    println!("\nNervCTF <-> CTFd Compatibility Report");
    println!("══════════════════════════════════════");
    println!("CTFd version : {} (source: {})", version, source);
    println!("CTFd mode    : {}", mode);
    println!("Probed at    : {}", probe.probed_at);
    println!();

    let rows = [
        ("Challenge CRUD",           &probe.cap_challenge_crud),
        ("Dynamic scoring",          &probe.cap_dynamic_scoring),
        ("Player authentication",    &probe.cap_player_auth),
        ("Instance flag lifecycle",  &probe.cap_instance_flags),
        ("Redis cache invalidation", &probe.cap_redis_sync),
    ];

    println!("{:<28}  {:<10}", "Capability", "Status");
    println!("{}", "-".repeat(42));
    for (name, status) in &rows {
        let label = match status.as_str() {
            "ok"       => "[ok]      ",
            "degraded" => "[DEGRADED]",
            "broken"   => "[BROKEN]  ",
            _          => "[unknown] ",
        };
        println!("{:<28}  {}", name, label);
    }

    if !probe.challenges_cols.is_empty() {
        println!();
        println!("Schema fingerprint:");
        println!("  challenges       : {}", probe.challenges_cols.join(", "));
        if probe.has_dynamic_table {
            let dyn_desc = if probe.dynamic_cols.len() == 1 {
                format!(
                    "{} (stub-only — scoring is inline in challenges)",
                    probe.dynamic_cols.join(", ")
                )
            } else {
                probe.dynamic_cols.join(", ")
            };
            println!("  dynamic_challenge: {}", dyn_desc);
        } else {
            println!("  dynamic_challenge: (table absent)");
        }
    }

    if !probe.probe_notes.is_empty() {
        println!();
        println!("Warnings:");
        for note in &probe.probe_notes {
            println!("  • {}", note);
        }
    }
    println!();
}

// ── deploy ────────────────────────────────────────────────────────────────────

async fn deploy_challenges(
    client: &CtfdClient,
    scanner: &DirectoryScanner,
    base_dir: &PathBuf,
    dry_run: bool,
    recreate: bool,
    prune: bool,
    runner: Option<&RunnerTarget>,
) -> Result<()> {
    use std::path::Path;

    let (local_challenges, failures) = scanner.scan_directory_full(base_dir, false)?;
    if !failures.is_empty() {
        eprintln!("\n[!] {} challenge file(s) failed to parse:", failures.len());
        for f in &failures {
            eprintln!("    - {}: {}", f.path.display(), f.error);
        }
        if dry_run {
            eprintln!("[x] aborting dry run due to parse failures.");
            return Ok(());
        }
        eprintln!("[!] continuing deploy with successfully parsed challenges only.\n");
    }
    if local_challenges.is_empty() && failures.is_empty() {
        println!("note: no challenge files found in {}", base_dir.display());
        return Ok(());
    }
    println!("local:  {} challenge(s)", local_challenges.len());

    println!("\nvalidating challenges...");
    let report = validate_challenges(&local_challenges);
    let no_failures: Vec<nervctf::ScanFailure> = vec![];
    report.print(&local_challenges, &no_failures, false);
    if report.has_errors() {
        println!("\n[x] fix the errors above before deploying. run `nervctf validate` for details.");
        return Ok(());
    }
    if !report.is_clean() {
        println!();
    }

    let remote_challenges = client.get_challenges().await?.unwrap_or_default();
    println!("remote: {} challenge(s)", remote_challenges.len());

    let remote_map: HashMap<String, &Challenge> = remote_challenges
        .iter()
        .map(|c| (c.name.clone(), c))
        .collect();

    let mut to_create: Vec<&Challenge> = Vec::new();
    let mut to_update: Vec<(&Challenge, u32)> = Vec::new();
    // Challenges whose type changed: CTFd PATCH doesn't call the new type's create(),
    // so changing type via PATCH leaves the plugin table row (e.g. dynamic_challenge)
    // missing → CTFd 500 on access. Must delete + recreate instead.
    let mut to_recreate: Vec<(&Challenge, u32)> = Vec::new();
    let mut up_to_date_names: Vec<&str> = Vec::new();

    for local in &local_challenges {
        if let Some(remote) = remote_map.get(&local.name) {
            let remote_id = remote
                .id
                .ok_or_else(|| anyhow!("Remote challenge '{}' has no ID", local.name))?;
            if remote.challenge_type != local.challenge_type {
                to_recreate.push((local, remote_id));
            } else if recreate || needs_update(remote, local) {
                to_update.push((local, remote_id));
            } else {
                up_to_date_names.push(&local.name);
            }
        } else {
            to_create.push(local);
        }
    }

    // Compute orphans: remote challenges not present in local set
    let local_names: std::collections::HashSet<&str> =
        local_challenges.iter().map(|c| c.name.as_str()).collect();
    let orphans: Vec<&Challenge> = remote_challenges
        .iter()
        .filter(|c| !local_names.contains(c.name.as_str()))
        .collect();

    println!("\ndiff:");
    println!("{}", "=".repeat(50));
    if !to_create.is_empty() {
        println!("[+] CREATE ({}):", to_create.len());
        for c in &to_create { println!("    - {}", c.name); }
    }
    if !to_recreate.is_empty() {
        println!("[↺] TYPE CHANGE — delete + recreate ({}):", to_recreate.len());
        for (c, _) in &to_recreate { println!("    - {}", c.name); }
    }
    if !to_update.is_empty() {
        println!("[~] UPDATE ({}):", to_update.len());
        for (c, _) in &to_update { println!("    - {}", c.name); }
    }
    if !up_to_date_names.is_empty() {
        println!("[=] UP-TO-DATE ({}):", up_to_date_names.len());
        for name in &up_to_date_names { println!("    - {}", name); }
    }
    if !orphans.is_empty() {
        if prune {
            println!("[-] PRUNE ({}):", orphans.len());
        } else {
            println!("[!] ORPHAN ({}) (use --prune to delete):", orphans.len());
        }
        for c in &orphans { println!("    - {}", c.name); }
    }
    println!("{}", "=".repeat(50));

    if dry_run {
        println!("note: dry run -- no changes applied.");
        return Ok(());
    }

    if to_create.is_empty() && to_update.is_empty() && to_recreate.is_empty() {
        println!("everything is up to date.");
        return Ok(());
    }

    if !recreate {
        print!("Proceed? (y/N): ");
        std::io::stdout().flush()?;
        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;
        if input.trim().to_lowercase() != "y" {
            println!("aborted.");
            return Ok(());
        }
    }

    // Fetch stored probe to check for blocking compatibility issues.
    // Uses the cached result (no refresh) — fast, no extra MariaDB queries.
    // If the cached probe reports dynamic_scoring == "broken" (which commonly happens
    // when remote-monitor booted before MariaDB/CTFd finished initializing), refresh
    // once before blocking deploy.
    let mut probe_result = client
        .execute::<ProbeData, serde_json::Value>(
            reqwest::Method::GET,
            "/admin/probe",
            None::<&serde_json::Value>,
        )
        .await;

    if matches!(&probe_result, Ok(Some(p)) if p.cap_dynamic_scoring == "broken") {
        if let Ok(Some(fresh)) = client
            .execute::<ProbeData, serde_json::Value>(
                reqwest::Method::GET,
                "/admin/probe?refresh=true",
                None::<&serde_json::Value>,
            )
            .await
        {
            probe_result = Ok(Some(fresh));
        }
    }

    match probe_result {
        Ok(Some(probe)) => {
            // Gate: broken dynamic_scoring blocks deploy entirely
            if probe.cap_dynamic_scoring == "broken" {
                eprintln!(
                    "[x] CTFd dynamic_challenge schema is in a partial migration state.\n    \
                     Deploying dynamic challenges would cause runtime SQL errors.\n    \
                     Fix the CTFd schema (complete or revert the migration) before deploying."
                );
                std::process::exit(1);
            }
            // Summary line for degraded
            let degraded: Vec<&str> = [
                ("challenge_crud",  probe.cap_challenge_crud.as_str()),
                ("dynamic_scoring", probe.cap_dynamic_scoring.as_str()),
                ("player_auth",     probe.cap_player_auth.as_str()),
                ("instance_flags",  probe.cap_instance_flags.as_str()),
                ("redis_sync",      probe.cap_redis_sync.as_str()),
            ]
            .iter()
            .filter(|(_, s)| *s == "degraded")
            .map(|(n, _)| *n)
            .collect();

            if !degraded.is_empty() {
                eprintln!(
                    "[~] {} degraded capability(-ies): {}. Run 'nervctf probe' for details.",
                    degraded.len(),
                    degraded.join(", ")
                );
            }

            // C8: Version drift detection
            if let Some(ref tag) = probe.ctfd_version_tag {
                if tag != TESTED_CTFD_VERSION {
                    eprintln!(
                        "[!] CTFd version mismatch: probe reports '{}', NervCTF tested against '{}'.\n    \
                         Run 'nervctf probe --refresh' to update the compatibility report. Proceeding with caution.",
                        tag, TESTED_CTFD_VERSION
                    );
                }
            }
        }
        Ok(None) | Err(_) => {
            // Probe unavailable — warn but do not block (monitor may be running an older version)
            eprintln!("[~] Could not fetch CTFd compatibility probe. Run 'nervctf probe' to check compatibility.");
        }
    }

    println!("\n-- phase 1: cores, flags, tags, hints");
    let mut file_jobs: Vec<FileUploadJob> = Vec::new();
    let mut req_jobs: Vec<ReqJob> = Vec::new();
    let mut next_jobs: Vec<NextJob> = Vec::new();
    let mut created = 0usize;
    let mut updated = 0usize;

    for local in &to_create {
        print!("  [+] {}: ", local.name);
        std::io::stdout().flush()?;
        match create_challenge_phase1(client, local).await {
            Ok((id, has_files, has_reqs, has_next)) => {
                println!("ok (ID {})", id);
                created += 1;
                if local.challenge_type == ChallengeType::Instance {
                    if let Err(e) = deploy_instance(client, local, id, runner).await {
                        eprintln!("  [!] instance deploy error for '{}': {}", local.name, e);
                    }
                }
                if has_files {
                    file_jobs.push(FileUploadJob {
                        challenge_id: id,
                        source_path: local.source_path.clone(),
                        files: local.files.as_ref().cloned().unwrap_or_default(),
                    });
                }
                if has_reqs {
                    req_jobs.push(ReqJob {
                        challenge_id: id,
                        prereq_names: local.requirements.as_ref().unwrap().prerequisite_names(),
                    });
                }
                if let Some(next_name) = has_next {
                    next_jobs.push(NextJob { challenge_id: id, next_name });
                }
            }
            Err(e) => eprintln!("[x] {}", e),
        }
    }

    for (local, remote_id) in &to_recreate {
        print!("  [↺] {}: delete old... ", local.name);
        std::io::stdout().flush()?;
        if let Err(e) = client.delete_challenge(*remote_id).await {
            eprintln!("[x] delete failed for '{}': {}", local.name, e);
            continue;
        }
        print!("create new... ");
        std::io::stdout().flush()?;
        match create_challenge_phase1(client, local).await {
            Ok((id, has_files, has_reqs, has_next)) => {
                println!("ok (ID {})", id);
                created += 1;
                if local.challenge_type == ChallengeType::Instance {
                    if let Err(e) = deploy_instance(client, local, id, runner).await {
                        eprintln!("  [!] instance deploy error for '{}': {}", local.name, e);
                    }
                }
                if has_files {
                    file_jobs.push(FileUploadJob {
                        challenge_id: id,
                        source_path: local.source_path.clone(),
                        files: local.files.as_ref().cloned().unwrap_or_default(),
                    });
                }
                if has_reqs {
                    req_jobs.push(ReqJob {
                        challenge_id: id,
                        prereq_names: local.requirements.as_ref().unwrap().prerequisite_names(),
                    });
                }
                if let Some(next_name) = has_next {
                    next_jobs.push(NextJob { challenge_id: id, next_name });
                }
            }
            Err(e) => eprintln!("[x] {}", e),
        }
    }

    for (local, remote_id) in &to_update {
        print!("  [~] {}: ", local.name);
        std::io::stdout().flush()?;
        match update_challenge_phase1(client, *remote_id, local).await {
            Ok((has_files, has_reqs, has_next)) => {
                println!("ok (ID {})", remote_id);
                updated += 1;
                if local.challenge_type == ChallengeType::Instance {
                    if let Err(e) = deploy_instance(client, local, *remote_id, runner).await {
                        eprintln!("  [!] instance deploy error for '{}': {}", local.name, e);
                    }
                }
                if has_files {
                    file_jobs.push(FileUploadJob {
                        challenge_id: *remote_id,
                        source_path: local.source_path.clone(),
                        files: local.files.as_ref().cloned().unwrap_or_default(),
                    });
                }
                if has_reqs {
                    req_jobs.push(ReqJob {
                        challenge_id: *remote_id,
                        prereq_names: local.requirements.as_ref().unwrap().prerequisite_names(),
                    });
                }
                if let Some(next_name) = has_next {
                    next_jobs.push(NextJob { challenge_id: *remote_id, next_name });
                }
            }
            Err(e) => eprintln!("[x] {}", e),
        }
    }

    if !file_jobs.is_empty() {
        println!("\n-- phase 2: uploading files");
        for job in &file_jobs {
            let mut file_parts: Vec<(String, reqwest::multipart::Part)> = Vec::new();
            let mut missing: Vec<&str> = Vec::new();
            for file in &job.files {
                let file_path = Path::new(&job.source_path).join(file);
                if file_path.exists() {
                    let file_bytes = tokio::fs::read(&file_path).await?;
                    let filename = file_path.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(file.as_str())
                        .to_string();
                    let part = reqwest::multipart::Part::bytes(file_bytes).file_name(filename);
                    file_parts.push((file.clone(), part));
                } else {
                    missing.push(file.as_str());
                }
            }
            for f in &missing { eprintln!("  [!] not found: {}/{}", job.source_path, f); }
            if file_parts.is_empty() { continue; }
            let mut form = reqwest::multipart::Form::new()
                .text("challenge_id", job.challenge_id.to_string())
                .text("type", "challenge");
            let names: Vec<String> = file_parts.iter().map(|(n, _)| n.clone()).collect();
            for (_, part) in file_parts { form = form.part("file", part); }
            match client.upload_file("/files", form).await {
                Ok(_) => println!("  [+] uploaded {} file(s) -> challenge {}: {}", names.len(), job.challenge_id, names.join(", ")),
                Err(e) => eprintln!("  [x] upload for challenge {}: {}", job.challenge_id, e),
            }
        }
    }

    let needs_name_to_id = !req_jobs.is_empty() || !next_jobs.is_empty();
    let post_phase_remote: Vec<Challenge> = if needs_name_to_id {
        client.get_challenges().await?.unwrap_or_default()
    } else {
        Vec::new()
    };
    let name_to_id: HashMap<String, u32> = post_phase_remote.iter()
        .filter_map(|c| c.id.map(|id| (c.name.clone(), id)))
        .collect();

    if !req_jobs.is_empty() {
        println!("\n-- phase 3: patching requirements");
        for job in &req_jobs {
            let mut prereq_ids: Vec<u32> = Vec::new();
            for req in &job.prereq_names {
                if req.trim().is_empty() { continue; }
                if let Ok(id) = req.parse::<u32>() {
                    prereq_ids.push(id);
                } else if let Some(&id) = name_to_id.get(req.as_str()) {
                    prereq_ids.push(id);
                } else {
                    eprintln!("  [!] prerequisite '{}' not found on remote", req);
                }
            }
            if !prereq_ids.is_empty() {
                let req_data = serde_json::json!({ "requirements": { "prerequisites": prereq_ids } });
                match client.update_challenge(job.challenge_id, &req_data).await {
                    Ok(_) => println!("  [ok] requirements set for challenge {}", job.challenge_id),
                    Err(e) => eprintln!("  [x] requirements for {}: {}", job.challenge_id, e),
                }
            }
        }
    }

    if !next_jobs.is_empty() {
        println!("\n-- phase 4: patching next pointers");
        for job in &next_jobs {
            if let Some(&next_id) = name_to_id.get(job.next_name.as_str()) {
                let next_data = serde_json::json!({ "next_id": next_id });
                match client.update_challenge(job.challenge_id, &next_data).await {
                    Ok(_) => println!("  [ok] next -> '{}' (ID {}) for challenge {}", job.next_name, next_id, job.challenge_id),
                    Err(e) => eprintln!("  [x] next for {}: {}", job.challenge_id, e),
                }
            } else {
                eprintln!("  [!] next challenge '{}' not found on remote", job.next_name);
            }
        }
    }

    if prune && !orphans.is_empty() {
        println!("\n-- phase 5: pruning orphaned challenges");
        for orphan in &orphans {
            if let Some(id) = orphan.id {
                match client.delete_challenge(id).await {
                    Ok(_) => println!("  [-] deleted '{}' (ID {})", orphan.name, id),
                    Err(e) => eprintln!("  [x] failed to delete '{}' (ID {}): {}", orphan.name, id, e),
                }
            } else {
                eprintln!("  [!] orphan '{}' has no ID, skipping", orphan.name);
            }
        }
    }

    println!("\ndone.");
    println!("   Created:    {}", created);
    println!("   Updated:    {}", updated);
    println!("   Up-to-date: {}", up_to_date_names.len());
    if !orphans.is_empty() {
        if prune {
            println!("   Pruned:     {}", orphans.len());
        } else {
            println!("   Orphaned:   {} (run with --prune to delete)", orphans.len());
        }
    }
    Ok(())
}

/// Spread `InstanceConfig` fields as top-level keys in a JSON payload so the
/// nervctf_instance CTFd plugin can read them from `request.get_json()`.
fn merge_instance_fields(
    payload: &mut serde_json::Value,
    instance: &Option<nervctf::ctfd_api::models::InstanceConfig>,
) {
    let Some(inst) = instance else { return };
    if let Ok(serde_json::Value::Object(map)) = serde_json::to_value(inst) {
        for (k, v) in map {
            if v != serde_json::Value::Null {
                payload[k] = v;
            }
        }
    }
}

/// Spread `Extra` fields as top-level keys in a JSON payload.
/// The `dynamic` plugin passes request data as `**kwargs` to the SQLAlchemy model
/// constructor — it doesn't accept a nested `extra` dict.
fn merge_extra_fields(payload: &mut serde_json::Value, extra: &nervctf::ctfd_api::models::Extra) {
    if let Ok(serde_json::Value::Object(map)) = serde_json::to_value(extra) {
        for (k, v) in map {
            if v != serde_json::Value::Null {
                payload[k] = v;
            }
        }
    }
}

/// Normalize description newlines for CTFd's Markdown renderer.
///
/// CTFd renders descriptions as Markdown (CommonMark). A single \n inside a
/// paragraph is a soft break — rendered as a space. Authors write multi-line
/// YAML block scalars expecting each line to appear on its own line, so we
/// convert single \n to \n\n (paragraph breaks). Existing double newlines are
/// preserved; runs of 3+ newlines are collapsed to 2.
fn normalize_description(desc: &str) -> String {
    let mut out = desc.replace('\n', "\n\n");
    loop {
        let collapsed = out.replace("\n\n\n", "\n\n");
        if collapsed == out { break; }
        out = collapsed;
    }
    out.trim_end().to_string()
}

/// Determine the CTFd challenge type string and description for a challenge.
/// Instance challenges are deployed as `"instance"` (requires the nervctf_instance CTFd plugin).
fn resolve_challenge_type_and_description(challenge: &Challenge) -> (String, String) {
    let base_desc = normalize_description(challenge.description.as_deref().unwrap_or(""));
    match challenge.challenge_type {
        ChallengeType::Instance => ("instance".to_string(), base_desc),
        ChallengeType::Dynamic => ("dynamic".to_string(), base_desc),
        ChallengeType::Standard => ("standard".to_string(), base_desc),
    }
}

/// Register an instance challenge with the remote monitor after CTFd creation/update.
async fn deploy_instance(
    monitor_client: &CtfdClient,
    challenge: &Challenge,
    ctfd_id: u32,
    runner: Option<&RunnerTarget>,
) -> Result<()> {
    use reqwest::Method;

    let inst = match &challenge.instance {
        Some(i) => i,
        None => return Ok(()), // no instance config, nothing to register
    };

    let backend_str = serde_json::to_value(&inst.backend)
        .ok()
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .unwrap_or_else(|| "docker".to_string());

    let register_payload = json!({
        "challenge_name": challenge.name,
        "ctfd_id": ctfd_id,
        "backend": backend_str,
        "config_json": serde_json::to_string(inst)?,
    });

    match monitor_client
        .execute::<serde_json::Value, _>(
            Method::POST,
            "/instance/register",
            Some(&register_payload),
        )
        .await
    {
        Ok(_) => println!("   [ok] instance registered with monitor"),
        Err(e) => eprintln!("   [!] monitor registration failed for '{}': {}", challenge.name, e),
    }

    // If Compose backend with relative compose_file, sync challenge dir for pre-building.
    // Split-machine mode: rsync directly to runner then tell monitor to build via SSH.
    // Single-machine mode: tar+upload to monitor's /instance/build-compose.
    if let nervctf::ctfd_api::models::InstanceBackend::Compose = inst.backend {
        if let Some(cf) = &inst.compose_file {
            let is_local = !cf.starts_with('/');
            if is_local {
                let context_dir = std::path::PathBuf::from(&challenge.source_path);
                let sanitized = challenge.name.to_lowercase()
                    .chars()
                    .map(|c| if c.is_alphanumeric() || c == '-' { c } else { '-' })
                    .collect::<String>()
                    .trim_matches('-')
                    .to_string();

                if let Some(rt) = runner {
                    // Split-machine mode: rsync to runner, then tell monitor to build on runner

                    // Verify the compose file exists locally before attempting the sync.
                    let local_compose = context_dir.join(cf);
                    if !local_compose.exists() {
                        eprintln!(
                            "   [!] compose file not found locally for '{}': {} (skipping sync)",
                            challenge.name,
                            local_compose.display()
                        );
                    } else {
                    let remote_dir = format!("{}/{}", rt.challenges_dir.trim_end_matches('/'), sanitized);

                    // Pre-create the remote directory via SSH so rsync never needs
                    // --mkpath, which requires rsync ≥ 3.2.3 on the runner.
                    let key_args: Vec<String> = rt.ssh_key.as_ref()
                        .map(|k| vec!["-i".to_string(), k.clone()])
                        .unwrap_or_default();
                    let mut mkdir_cmd = tokio::process::Command::new("ssh");
                    mkdir_cmd.args([
                        "-o", "StrictHostKeyChecking=no",
                        "-o", "UserKnownHostsFile=/dev/null",
                        "-o", "LogLevel=ERROR",
                        "-o", "BatchMode=yes",
                    ]);
                    for arg in &key_args { mkdir_cmd.arg(arg); }
                    mkdir_cmd.args([&rt.ssh_target, &format!("mkdir -p '{}'", remote_dir)]);
                    let mkdir_status = mkdir_cmd.status().await;
                    if !matches!(mkdir_status, Ok(s) if s.success()) {
                        eprintln!("   [!] failed to create remote dir on runner: {}", remote_dir);
                    }

                    let ssh_e = {
                        let key_flag = rt.ssh_key.as_ref()
                            .map(|k| format!(" -i {}", k))
                            .unwrap_or_default();
                        format!("ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR{}", key_flag)
                    };
                    let status = tokio::process::Command::new("rsync")
                        .args([
                            "-az", "--delete",
                            "-e", &ssh_e,
                            &format!("{}/", context_dir.display()),
                            &format!("{}:{}/", rt.ssh_target, remote_dir),
                        ])
                        .status()
                        .await;
                    match status {
                        Ok(s) if s.success() => {
                            println!("   [ok] challenge files synced to runner:{}", remote_dir);
                            // Tell the monitor to build images on the runner
                            let build_payload = json!({
                                "challenge_name": challenge.name,
                                "compose_file": cf,
                                "challenges_dir": rt.challenges_dir,
                            });
                            match monitor_client
                                .execute_long::<serde_json::Value, _>(
                                    Method::POST,
                                    "/instance/build-compose-remote",
                                    Some(&build_payload),
                                    std::time::Duration::from_secs(1200), // 20 min: compose builds can be slow
                                )
                                .await
                            {
                                Ok(_) => println!("   [ok] images built on runner"),
                                Err(e) => eprintln!("   [!] remote build failed for '{}': {}", challenge.name, e),
                            }
                        }
                        Ok(s) => eprintln!("   [!] rsync to runner failed (exit {})", s.code().unwrap_or(-1)),
                        Err(e) => eprintln!("   [!] rsync spawn failed: {}", e),
                    }
                    } // end local compose exists
                } else {
                    // Single-machine mode: tar+upload to monitor
                    match tokio::process::Command::new("tar")
                        .args(["-czf", "-", "."])
                        .current_dir(&context_dir)
                        .output()
                        .await
                    {
                        Ok(out) if out.status.success() => {
                            let form = reqwest::multipart::Form::new()
                                .text("challenge_name", challenge.name.clone())
                                .part(
                                    "context",
                                    reqwest::multipart::Part::bytes(out.stdout)
                                        .file_name("context.tar.gz")
                                        .mime_str("application/gzip")
                                        .unwrap(),
                                );
                            match monitor_client
                                .upload_file_with_timeout(
                                    "/instance/build-compose",
                                    form,
                                    std::time::Duration::from_secs(1200),
                                )
                                .await
                            {
                                Ok(_) => println!("   [ok] compose context uploaded and images built on monitor"),
                                Err(e) => eprintln!("   [!] monitor compose build failed for '{}': {}", challenge.name, e),
                            }
                        }
                        Ok(out) => eprintln!(
                            "   [!] tar failed for '{}': {}",
                            challenge.name,
                            String::from_utf8_lossy(&out.stderr)
                        ),
                        Err(e) => eprintln!(
                            "   [!] failed to create build context for '{}': {}",
                            challenge.name, e
                        ),
                    }
                }
            }
        }
    }

    // If Docker backend with local image path, pack and send the build context
    if let nervctf::ctfd_api::models::InstanceBackend::Docker = inst.backend {
        if let Some(img) = &inst.image {
            let is_local = img == "." || img.starts_with("./") || img.starts_with("../");
            if is_local {
                let context_dir = if img == "." {
                    std::path::PathBuf::from(&challenge.source_path)
                } else {
                    std::path::PathBuf::from(&challenge.source_path).join(img)
                };

                // Docker backend: always tar+upload (monitor handles SSH build if split mode)
                match tokio::process::Command::new("tar")
                    .args(["-czf", "-", "."])
                    .current_dir(&context_dir)
                    .output()
                    .await
                {
                    Ok(out) if out.status.success() => {
                        let form = reqwest::multipart::Form::new()
                            .text("challenge_name", challenge.name.clone())
                            .part(
                                "context",
                                reqwest::multipart::Part::bytes(out.stdout)
                                    .file_name("context.tar.gz")
                                    .mime_str("application/gzip")
                                    .unwrap(),
                            );
                        match monitor_client
                            .upload_file_with_timeout(
                                "/instance/build",
                                form,
                                std::time::Duration::from_secs(1200),
                            )
                            .await
                        {
                            Ok(_) => println!("   [ok] image build triggered on monitor"),
                            Err(e) => eprintln!("   [!] monitor build failed for '{}': {}", challenge.name, e),
                        }
                    }
                    Ok(out) => eprintln!(
                        "   [!] tar failed for '{}': {}",
                        challenge.name,
                        String::from_utf8_lossy(&out.stderr)
                    ),
                    Err(e) => eprintln!(
                        "   [!] failed to create build context for '{}': {}",
                        challenge.name, e
                    ),
                }
            }
        }
    }

    Ok(())
}

/// Phase 1 for a new challenge: POST core, flags, tags, topics, hints.
/// Returns `(id, has_files, has_requirements, next_challenge_name)`.
async fn create_challenge_phase1(
    client: &CtfdClient,
    challenge: &Challenge,
) -> Result<(u32, bool, bool, Option<String>)> {
    use reqwest::Method;

    let state_str = match challenge.state.as_ref().unwrap_or(&State::Visible) {
        State::Visible => "visible",
        State::Hidden => "hidden",
    };

    // Resolve the CTFd challenge type and description for instance challenges
    let (ctfd_type, description) = resolve_challenge_type_and_description(challenge);

    let mut payload = json!({
        "name":        challenge.name,
        "category":    challenge.category,
        "description": description,
        "value":       challenge.value,
        "type":        ctfd_type,
        "state":       state_str,
    });
    if let Some(ref ci) = challenge.connection_info {
        payload["connection_info"] = json!(ci);
    }
    if let Some(attempts) = challenge.attempts {
        payload["attempts"] = json!(attempts);
    }
    // Merge scoring extra fields for Dynamic challenges (and Instance with decay scoring)
    if let Some(ref extra) = challenge.extra {
        if matches!(challenge.challenge_type, ChallengeType::Dynamic)
            || (challenge.challenge_type == ChallengeType::Instance && extra.initial.is_some())
        {
            merge_extra_fields(&mut payload, extra);
        }
    }
    // Include instance config fields so the CTFd plugin can store them
    if challenge.challenge_type == ChallengeType::Instance {
        merge_instance_fields(&mut payload, &challenge.instance);
    }

    let created: Challenge = client
        .execute::<Challenge, _>(Method::POST, "/challenges", Some(&payload))
        .await?
        .ok_or_else(|| anyhow!("No response body from challenge creation"))?;
    let id = created
        .id
        .ok_or_else(|| anyhow!("Created challenge returned no ID"))?;

    // Post sub-resources; on any error delete the partially-created challenge
    // so CTFd is never left with a broken entry.
    let sub_result: Result<()> = async {
        post_flags(client, id, &challenge.flags).await?;
        post_tags(client, id, &challenge.tags).await?;
        post_topics(client, id, &challenge.topics).await?;
        post_hints(client, id, &challenge.hints).await?;
        Ok(())
    }.await;
    if let Err(e) = sub_result {
        let _ = client.delete_challenge(id).await;
        return Err(e);
    }

    let has_files = challenge
        .files
        .as_ref()
        .map(|f| !f.is_empty())
        .unwrap_or(false);
    let has_reqs = challenge.requirements.is_some();
    Ok((id, has_files, has_reqs, challenge.next.clone()))
}

/// Phase 1 for an existing challenge: PATCH core, replace flags/tags/hints, delete old files.
/// Returns `(has_files, has_requirements, next_challenge_name)`.
async fn update_challenge_phase1(
    client: &CtfdClient,
    challenge_id: u32,
    challenge: &Challenge,
) -> Result<(bool, bool, Option<String>)> {
    let state_str = match challenge.state.as_ref().unwrap_or(&State::Visible) {
        State::Visible => "visible",
        State::Hidden => "hidden",
    };

    let (ctfd_type, description) = resolve_challenge_type_and_description(challenge);

    let mut payload = json!({
        "name":        challenge.name,
        "category":    challenge.category,
        "description": description,
        "type":        ctfd_type,
        "value":       challenge.value,
        "state":       state_str,
    });
    if let Some(ref ci) = challenge.connection_info {
        payload["connection_info"] = json!(ci);
    }
    if let Some(attempts) = challenge.attempts {
        payload["attempts"] = json!(attempts);
    }
    if let Some(ref extra) = challenge.extra {
        if matches!(challenge.challenge_type, ChallengeType::Dynamic)
            || (challenge.challenge_type == ChallengeType::Instance && extra.initial.is_some())
        {
            merge_extra_fields(&mut payload, extra);
        }
    }
    if challenge.challenge_type == ChallengeType::Instance {
        merge_instance_fields(&mut payload, &challenge.instance);
    }
    client.update_challenge(challenge_id, &payload).await?;

    // Replace flags (best-effort: skip if CTFd sub-endpoints are unavailable,
    // e.g. when Challenge Visibility is set to Private in CTFd Admin → Config)
    replace_flags(client, challenge_id, &challenge.flags).await?;
    replace_tags(client, challenge_id, &challenge.tags).await?;
    replace_topics(client, challenge_id, &challenge.topics).await?;
    replace_hints(client, challenge_id, &challenge.hints).await?;
    let has_files = sync_files(client, challenge_id, &challenge.files).await;
    let has_reqs = challenge.requirements.is_some();
    Ok((has_files, has_reqs, challenge.next.clone()))
}

// ── Sub-resource replace helpers ──────────────────────────────────────────────

/// Returns true if the error looks like a non-JSON / HTML response (login redirect,
/// CTFd Private-mode catch-all, or missing endpoint).
fn is_html_or_redirect(e: &anyhow::Error) -> bool {
    let msg = e.to_string();
    msg.contains("<!DOCTYPE") || msg.contains("/login") || msg.contains("Redirecting")
        || msg.contains("JSON parse error")
}

async fn replace_flags(
    client: &CtfdClient,
    challenge_id: u32,
    flags: &Option<Vec<FlagContent>>,
) -> Result<()> {
    match client.get_challenge_flags_endpoint(challenge_id).await {
        Ok(Some(existing)) => {
            let arr = existing.as_array().cloned().unwrap_or_default();
            // Compare (content, type, data) tuples so that a type or data change
            // (e.g. static → regex, or case_sensitive → case_insensitive) is detected
            // even when the flag content string is identical.
            let mut remote: Vec<(String, String, String)> = arr.iter()
                .filter_map(|f| {
                    let content = f.get("content")?.as_str()?.to_string();
                    let type_ = f.get("type").and_then(|v| v.as_str()).unwrap_or("static").to_string();
                    let data = f.get("data").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    Some((content, type_, data))
                })
                .collect();
            remote.sort();
            let mut local: Vec<(String, String, String)> = flags.as_ref().map(|fs| fs.iter().map(|f| match f {
                FlagContent::Simple(s) => (s.clone(), "static".to_string(), "".to_string()),
                FlagContent::Detailed { content, type_, data, .. } => (
                    content.clone(),
                    type_.as_str().to_string(),
                    data.as_ref().map(|d| d.as_str().to_string()).unwrap_or_default(),
                ),
            }).collect()).unwrap_or_default();
            local.sort();
            if remote == local {
                return Ok(());
            }
            for flag in &arr {
                if let Some(id) = flag.get("id").and_then(|v| v.as_u64()) {
                    client.delete_flag(id as u32).await?;
                }
            }
            post_flags(client, challenge_id, flags).await?;
        }
        Ok(None) => post_flags(client, challenge_id, flags).await?,
        Err(e) if is_html_or_redirect(&e) => {
            eprintln!(
                "  [!] challenge {}: flags endpoint unavailable (CTFd Private mode?) -- \
                 flags not updated. set Visibility to Public in CTFd Admin -> Config.",
                challenge_id
            );
        }
        Err(e) => return Err(e),
    }
    Ok(())
}

async fn replace_tags(
    client: &CtfdClient,
    challenge_id: u32,
    tags: &Option<Vec<Tag>>,
) -> Result<()> {
    match client.get_challenge_tags_endpoint(challenge_id).await {
        Ok(Some(existing)) => {
            let arr = existing.as_array().cloned().unwrap_or_default();
            let mut remote: Vec<String> = arr.iter()
                .filter_map(|t| t.get("value").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .collect();
            remote.sort();
            let mut local: Vec<String> = tags.as_ref().map(|ts| ts.iter().map(|t| match t {
                Tag::Simple(s) => s.clone(),
                Tag::Detailed { value, .. } => value.clone(),
            }).collect()).unwrap_or_default();
            local.sort();
            if remote == local {
                return Ok(());
            }
            for tag in &arr {
                if let Some(id) = tag.get("id").and_then(|v| v.as_u64()) {
                    client.delete_tag(id as u32).await?;
                }
            }
            post_tags(client, challenge_id, tags).await?;
        }
        Ok(None) => post_tags(client, challenge_id, tags).await?,
        Err(e) if is_html_or_redirect(&e) => {
            eprintln!("  [!] challenge {}: tags endpoint unavailable -- tags not updated.", challenge_id);
        }
        Err(e) => return Err(e),
    }
    Ok(())
}

async fn replace_hints(
    client: &CtfdClient,
    challenge_id: u32,
    hints: &Option<Vec<HintContent>>,
) -> Result<()> {
    match client.get_challenge_hints_endpoint(challenge_id).await {
        Ok(Some(existing)) => {
            let arr = existing.as_array().cloned().unwrap_or_default();
            // Compare (content, cost) tuples so that a cost change is not silently dropped
            // when the hint text is unchanged — needs_update fires for the cost diff but
            // the old content-only check here would skip the actual replace.
            let mut remote: Vec<(String, u32)> = arr.iter()
                .filter_map(|h| {
                    let content = h.get("content")?.as_str()?.to_string();
                    let cost = h.get("cost").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    Some((content, cost))
                })
                .collect();
            remote.sort();
            let mut local: Vec<(String, u32)> = hints.as_ref().map(|hs| hs.iter().map(|h| match h {
                HintContent::Simple(s) => (s.clone(), 0u32),
                HintContent::Detailed { content, cost, .. } => (content.clone(), cost.unwrap_or(0)),
            }).collect()).unwrap_or_default();
            local.sort();
            if remote == local {
                return Ok(());
            }
            for hint in &arr {
                if let Some(id) = hint.get("id").and_then(|v| v.as_u64()) {
                    client.delete_hint(id as u32).await?;
                }
            }
            post_hints(client, challenge_id, hints).await?;
        }
        Ok(None) => post_hints(client, challenge_id, hints).await?,
        Err(e) if is_html_or_redirect(&e) => {
            eprintln!("  [!] challenge {}: hints endpoint unavailable -- hints not updated.", challenge_id);
        }
        Err(e) => return Err(e),
    }
    Ok(())
}

async fn replace_topics(
    client: &CtfdClient,
    challenge_id: u32,
    topics: &Option<Vec<String>>,
) -> Result<()> {
    use reqwest::Method;

    let existing_val = client
        .execute::<serde_json::Value, serde_json::Value>(
            Method::GET,
            &format!("/topics?challenge_id={}", challenge_id),
            None,
        )
        .await;

    match existing_val {
        Ok(Some(resp)) => {
            // parse_response already extracted the "data" field, so resp IS the data array
            let arr = resp.as_array().cloned().unwrap_or_default();

            let mut remote: Vec<String> = arr.iter()
                .filter_map(|t| t.get("value").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .collect();
            remote.sort();
            let mut local: Vec<String> = topics.as_ref()
                .map(|ts| ts.clone())
                .unwrap_or_default();
            local.sort();

            if remote == local {
                return Ok(());
            }

            // Delete extras (topics present remotely but not locally)
            let local_set: std::collections::HashSet<&str> =
                local.iter().map(|s| s.as_str()).collect();
            for entry in &arr {
                let val = entry.get("value").and_then(|v| v.as_str()).unwrap_or("");
                if !local_set.contains(val) {
                    if let Some(id) = entry.get("id").and_then(|v| v.as_u64()) {
                        let _ = client.request_without_body(
                            Method::DELETE,
                            &format!("/topics/{}", id),
                            None::<&serde_json::Value>,
                        ).await;
                    }
                }
            }

            // Add missing (topics present locally but not remotely)
            let remote_set: std::collections::HashSet<&str> =
                remote.iter().map(|s| s.as_str()).collect();
            let to_add: Option<Vec<String>> = {
                let missing: Vec<String> = topics.as_ref()
                    .map(|ts| ts.iter().filter(|t| !remote_set.contains(t.as_str())).cloned().collect())
                    .unwrap_or_default();
                if missing.is_empty() { None } else { Some(missing) }
            };
            post_topics(client, challenge_id, &to_add).await?;
        }
        Ok(None) => post_topics(client, challenge_id, topics).await?,
        Err(e) if is_html_or_redirect(&e) => {
            eprintln!("  [!] challenge {}: topics endpoint unavailable -- topics not updated.", challenge_id);
        }
        Err(e) => return Err(e),
    }
    Ok(())
}

/// Compare remote filenames with local file list. If identical, return false (no re-upload needed).
/// If different, delete remote files and return true so phase 2 re-uploads the local set.
/// On endpoint error (CTFd Private mode), prints a warning and returns false to avoid duplicates.
async fn sync_files(
    client: &CtfdClient,
    challenge_id: u32,
    local_files: &Option<Vec<String>>,
) -> bool {
    let mut local_names: Vec<String> = local_files.as_ref()
        .map(|fs| fs.iter()
            .map(|f| std::path::Path::new(f)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(f.as_str())
                .to_string())
            .collect())
        .unwrap_or_default();
    local_names.sort();

    if local_names.is_empty() {
        return false;
    }

    match client.get_challenge_files_endpoint(challenge_id).await {
        Ok(Some(existing)) => {
            let arr = existing.as_array().cloned().unwrap_or_default();
            let mut remote_names: Vec<String> = arr.iter()
                .filter_map(|f| f.get("location").and_then(|v| v.as_str())
                    .and_then(|loc| loc.split('/').next_back())
                    .map(|s| s.to_string()))
                .collect();
            remote_names.sort();
            if remote_names == local_names {
                return false; // already in sync
            }
            // Delete remote files before phase 2 re-uploads
            for file in &arr {
                if let Some(id) = file.get("id").and_then(|v| v.as_u64()) {
                    let _ = client.delete_file(id as u32).await;
                }
            }
            true
        }
        Ok(None) => true, // no remote files yet, upload local ones
        Err(e) if is_html_or_redirect(&e) => {
            eprintln!("  [!] challenge {}: files endpoint unavailable -- files not synced.", challenge_id);
            false // don't re-upload blindly if we can't delete first
        }
        Err(e) => { eprintln!("   [!] failed to check files: {}", e); true }
    }
}

async fn post_flags(
    client: &CtfdClient,
    challenge_id: u32,
    flags: &Option<Vec<FlagContent>>,
) -> Result<()> {
    use reqwest::Method;
    if let Some(flags) = flags {
        for flag in flags {
            let data = match flag {
                FlagContent::Simple(content) => json!({
                    "challenge_id": challenge_id,
                    "content":      content,
                    "type":         "static",
                    "data":         "",
                }),
                FlagContent::Detailed {
                    type_,
                    content,
                    data,
                    ..
                } => {
                    let data_val = data
                        .as_ref()
                        .map(|d| serde_json::to_value(d).unwrap_or_default())
                        .unwrap_or(serde_json::Value::String(String::new()));
                    json!({
                        "challenge_id": challenge_id,
                        "content":      content,
                        "type":         serde_json::to_value(type_).unwrap_or_default(),
                        "data":         data_val,
                    })
                }
            };
            client
                .execute::<serde_json::Value, _>(Method::POST, "/flags", Some(&data))
                .await?;
        }
    }
    Ok(())
}

async fn post_tags(client: &CtfdClient, challenge_id: u32, tags: &Option<Vec<Tag>>) -> Result<()> {
    use reqwest::Method;
    if let Some(tags) = tags {
        for tag in tags {
            let value = match tag {
                Tag::Simple(s) => s.as_str(),
                Tag::Detailed { value, .. } => value.as_str(),
            };
            client
                .execute::<serde_json::Value, _>(
                    Method::POST,
                    "/tags",
                    Some(&json!({ "challenge_id": challenge_id, "value": value })),
                )
                .await?;
        }
    }
    Ok(())
}

async fn post_topics(
    client: &CtfdClient,
    challenge_id: u32,
    topics: &Option<Vec<String>>,
) -> Result<()> {
    use reqwest::Method;
    if let Some(topics) = topics {
        for topic in topics {
            client
                .execute::<serde_json::Value, _>(
                    Method::POST,
                    "/topics",
                    Some(&json!({
                        "challenge_id": challenge_id,
                        "value":        topic,
                        "type":         "challenge",
                    })),
                )
                .await?;
        }
    }
    Ok(())
}

async fn post_hints(
    client: &CtfdClient,
    challenge_id: u32,
    hints: &Option<Vec<HintContent>>,
) -> Result<()> {
    use reqwest::Method;
    if let Some(hints) = hints {
        for hint in hints {
            let (content, cost) = match hint {
                HintContent::Simple(s) => (s.as_str(), 0u32),
                HintContent::Detailed { content, cost, .. } => {
                    (content.as_str(), cost.unwrap_or(0))
                }
            };
            client
                .execute::<serde_json::Value, _>(
                    Method::POST,
                    "/hints",
                    Some(&json!({
                        "challenge_id": challenge_id,
                        "content":      content,
                        "cost":         cost,
                    })),
                )
                .await?;
        }
    }
    Ok(())
}

// ── list / scan ───────────────────────────────────────────────────────────────

async fn list_challenges(
    scanner: &DirectoryScanner,
    base_dir: &PathBuf,
    detailed: bool,
) -> Result<()> {
    let challenges = scanner.scan_directory(base_dir)?;

    if challenges.is_empty() {
        println!("note: no challenge files found");
        return Ok(());
    }

    println!("found {} challenges:", challenges.len());
    for challenge in challenges {
        if detailed {
            match challenge.to_yaml_string() {
                Ok(yaml) => println!("{}", yaml),
                Err(e) => println!("Failed to serialize: {}", e),
            }
        } else {
            println!(
                "  - {} ({}) - {} pts",
                challenge.name, challenge.category, challenge.value
            );
        }
    }
    Ok(())
}

async fn scan_challenges(
    scanner: &DirectoryScanner,
    base_dir: &PathBuf,
    detailed: bool,
) -> Result<()> {
    let challenges = scanner.scan_directory(base_dir)?;

    if challenges.is_empty() {
        println!("note: no challenge files found");
        return Ok(());
    }

    if detailed {
        println!("\n{} challenges:", challenges.len());
        for c in &challenges {
            println!("  - {} ({}) - {} pts", c.name, c.category, c.value);
            if let Some(flags) = &c.flags {
                println!("    Flags: {}", flags.len());
            }
            if let Some(hints) = &c.hints {
                println!("    Hints: {}", hints.len());
            }
        }
    } else {
        println!("found {} challenges", challenges.len());
    }

    let stats = scanner.get_stats(&challenges);
    stats.print();
    Ok(())
}
