use anyhow::{anyhow, Result};
use dialoguer::{Confirm, Input, Password, Select};
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;
use tempfile::tempdir;

use crate::{find_config_path, load_config, save_config, AdminConfig, Config};

const PLAYBOOK: &str = include_str!("../assets/nervctf_playbook.yml");
const UPGRADE_PLAYBOOK: &str = include_str!("../assets/nervctf_upgrade_playbook.yml");
const PREFLIGHT_PLAYBOOK: &str = include_str!("../assets/nervctf_preflight_playbook.yml");

/// The CTFd plugin, embedded at build time so a standalone/release binary can
/// deploy it without the source tree. Keep in sync with `assets/ctfd-plugin/`;
/// a file added there but not listed here will silently not be shipped.
const CTFD_PLUGIN_FILES: &[(&str, &str)] = &[
    ("__init__.py", include_str!("../assets/ctfd-plugin/__init__.py")),
    ("models/__init__.py", include_str!("../assets/ctfd-plugin/models/__init__.py")),
    ("models/challenge.py", include_str!("../assets/ctfd-plugin/models/challenge.py")),
    ("assets/create.html", include_str!("../assets/ctfd-plugin/assets/create.html")),
    ("assets/create.js", include_str!("../assets/ctfd-plugin/assets/create.js")),
    ("assets/update.html", include_str!("../assets/ctfd-plugin/assets/update.html")),
    ("assets/update.js", include_str!("../assets/ctfd-plugin/assets/update.js")),
    ("assets/view.html", include_str!("../assets/ctfd-plugin/assets/view.html")),
    ("assets/view.js", include_str!("../assets/ctfd-plugin/assets/view.js")),
];

fn home_dir() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

fn list_ssh_pubkeys() -> Vec<PathBuf> {
    let ssh_dir = home_dir().join(".ssh");
    fs::read_dir(&ssh_dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.extension().map(|e| e == "pub").unwrap_or(false))
                .collect()
        })
        .unwrap_or_default()
}

fn generate_ssh_key() -> Result<PathBuf> {
    let key_path = home_dir().join(".ssh").join("nervctf_ansible_id_rsa");
    let status = Command::new("ssh-keygen")
        .args([
            "-t",
            "rsa",
            "-b",
            "4096",
            "-f",
            key_path.to_str().unwrap(),
            "-N",
            "",
        ])
        .status()?;
    if !status.success() {
        return Err(anyhow!("ssh-keygen failed"));
    }
    Ok(key_path.with_extension("pub"))
}

fn generate_token() -> Result<String> {
    let mut buf = [0u8; 32];
    let mut f = fs::File::open("/dev/urandom")
        .map_err(|e| anyhow!("Failed to open /dev/urandom: {}", e))?;
    f.read_exact(&mut buf)
        .map_err(|e| anyhow!("Failed to read /dev/urandom: {}", e))?;
    Ok(buf.iter().map(|b| format!("{:02x}", b)).collect())
}

fn workspace_root_from(start: &std::path::Path) -> Option<PathBuf> {
    let mut dir = start.to_path_buf();
    loop {
        let toml = dir.join("Cargo.toml");
        if toml.exists() {
            if let Ok(content) = fs::read_to_string(&toml) {
                if content.contains("[workspace]") {
                    return Some(dir);
                }
            }
        }
        if !dir.pop() {
            return None;
        }
    }
}

fn find_workspace_root() -> Option<PathBuf> {
    // Try from the current working directory first (normal dev workflow).
    if let Ok(cwd) = std::env::current_dir() {
        if let Some(root) = workspace_root_from(&cwd) {
            return Some(root);
        }
    }
    // Fall back to walking up from the nervctf executable's location
    // (covers the case where the user runs dist/nervctf-* from outside the repo).
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            if let Some(root) = workspace_root_from(exe_dir) {
                return Some(root);
            }
        }
    }
    None
}

fn find_monitor_binary() -> Option<PathBuf> {
    // Names to search for, in preference order (musl static first — no interpreter issues)
    const NAMES: &[&str] = &[
        "remote-monitor",
        "remote-monitor-linux-x86_64-static",
        "remote-monitor-linux-x86_64",
        "remote-monitor-linux-aarch64-static",
        "remote-monitor-linux-aarch64",
    ];

    // 1. Next to the running nervctf exe (covers dist/ when user runs dist/nervctf-*)
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in NAMES {
                let candidate = dir.join(name);
                if candidate.exists() {
                    return Some(candidate);
                }
            }
        }
    }

    // 2. Cargo build output (covers dev workflow where user runs from workspace root)
    if let Some(root) = find_workspace_root() {
        let targets = [
            "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
            "",
        ];
        for profile in &["release", "debug"] {
            for target in &targets {
                let candidate = if target.is_empty() {
                    root.join("target").join(profile).join("remote-monitor")
                } else {
                    root.join("target").join(target).join(profile).join("remote-monitor")
                };
                if candidate.exists() {
                    return Some(candidate);
                }
            }
        }
    }

    None
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BuildMode { Auto, Source, Prebuilt }

/// `NERVCTF_BUILD` env var wins over `.nervctf.yml: monitor_build`.
fn build_mode(config: &Config) -> Result<BuildMode> {
    let raw = std::env::var("NERVCTF_BUILD").ok().or_else(|| config.monitor_build.clone());
    parse_build_mode(raw.as_deref())
}

fn parse_build_mode(raw: Option<&str>) -> Result<BuildMode> {
    match raw.map(str::trim) {
        None | Some("") | Some("auto") => Ok(BuildMode::Auto),
        Some("source") => Ok(BuildMode::Source),
        Some("prebuilt") => Ok(BuildMode::Prebuilt),
        Some(o) => Err(anyhow!("monitor_build is '{}'; use one of: auto, source, prebuilt", o)),
    }
}

struct BuildPlan {
    monitor_binary: Option<PathBuf>,
    tap_binary: Option<PathBuf>,
    src_tarball: Option<PathBuf>,
    _tmp: Option<tempfile::TempDir>, // keeps the tarball alive until ansible finishes
}

impl BuildPlan {
    fn on_target(&self) -> bool { self.src_tarball.is_some() }
    fn monitor_deploys(&self) -> bool { self.on_target() || self.monitor_binary.is_some() }
    fn tap_deploys(&self) -> bool { self.on_target() || self.tap_binary.is_some() }

    fn push_evars(&self, evars: &mut Vec<String>) {
        if let Some(t) = &self.src_tarball {
            evars.push("build_on_target=true".into());
            evars.push(format!("src_tarball={}", t.display()));
            evars.push("monitor_deploy=true".into());
            evars.push("tap_deploy=true".into());
        } else {
            if let Some(b) = &self.monitor_binary {
                evars.push("monitor_deploy=true".into());
                evars.push(format!("monitor_binary={}", b.display()));
            }
            if let Some(b) = &self.tap_binary {
                evars.push("tap_deploy=true".into());
                evars.push(format!("tap_binary={}", b.display()));
            }
        }
    }

    fn describe(&self) {
        if self.on_target() {
            println!("  remote-monitor + nervctf-tap: will be BUILT FROM SOURCE on the target (Docker)");
            return;
        }
        match &self.monitor_binary {
            Some(p) => println!("  remote-monitor: prebuilt {}", p.display()),
            None => println!("  [!] remote-monitor: nothing to deploy (no binary, no source)"),
        }
        match &self.tap_binary {
            Some(p) => println!("  nervctf-tap:    prebuilt {}", p.display()),
            None => println!("  [!] nervctf-tap: nothing to deploy (capture challenges will fail)"),
        }
    }
}

fn make_source_tarball() -> Result<(PathBuf, tempfile::TempDir)> {
    let root = find_workspace_root().ok_or_else(|| anyhow!(
        "building on the target needs the workspace source, but no Cargo workspace was found \
         from the current directory or next to this executable. Run from a checkout, or set \
         monitor_build: prebuilt."
    ))?;
    if !root.join("Cargo.lock").exists() {
        return Err(anyhow!("{} has no Cargo.lock (needed for --locked)", root.display()));
    }
    let tmp = tempdir()?;
    let out = tmp.path().join("nervctf-src.tar.gz");
    // Add any other workspace members that live outside src/ to this list.
    let status = Command::new("tar")
        .args(["--exclude=target", "--exclude=.git", "-czf"])
        .arg(&out).arg("-C").arg(&root)
        .args(["Cargo.toml", "Cargo.lock", "src"])
        .status()
        .map_err(|e| anyhow!("failed to run tar: {e}"))?;
    if !status.success() {
        return Err(anyhow!("tar failed while packaging the workspace source"));
    }
    Ok((out, tmp))
}

fn missing_binaries_error(has_monitor: bool, has_tap: bool) -> anyhow::Error {
    let mut missing = Vec::new();
    if !has_monitor {
        missing.push("remote-monitor");
    }
    if !has_tap {
        missing.push("nervctf-tap");
    }
    anyhow!(
        "Missing prebuilt binary/binaries: {}.\n\
         Either:\n\
         - Put the prebuilt binaries next to `nervctf` (or build them locally), or\n\
         - Set `monitor_build: source` in .nervctf.yml (or NERVCTF_BUILD=source) to build from source on the target.",
        missing.join(", ")
    )
}

fn resolve_auto(monitor_binary: Option<PathBuf>, tap_binary: Option<PathBuf>) -> Result<BuildPlan> {
    if monitor_binary.is_some() && tap_binary.is_some() {
        Ok(BuildPlan {
            monitor_binary,
            tap_binary,
            src_tarball: None,
            _tmp: None,
        })
    } else {
        Err(missing_binaries_error(
            monitor_binary.is_some(),
            tap_binary.is_some(),
        ))
    }
}

fn resolve_build(mode: BuildMode) -> Result<BuildPlan> {
    let prebuilt = || (find_monitor_binary(), find_tap_binary());
    let from_binaries = |m, t| BuildPlan { monitor_binary: m, tap_binary: t, src_tarball: None, _tmp: None };
    let from_source = |(tar, tmp)| BuildPlan {
        monitor_binary: None, tap_binary: None, src_tarball: Some(tar), _tmp: Some(tmp),
    };
    match mode {
        BuildMode::Prebuilt => { let (m, t) = prebuilt(); Ok(from_binaries(m, t)) }
        BuildMode::Source => Ok(from_source(make_source_tarball()?)),
        BuildMode::Auto => {
            let (m, t) = prebuilt();
            resolve_auto(m, t)
        }
    }
}

fn find_tap_binary() -> Option<PathBuf> {
    // Names to search for, in preference order (musl static first — no interpreter issues)
    const NAMES: &[&str] = &[
        "nervctf-tap",
        "nervctf-tap-linux-x86_64-static",
        "nervctf-tap-linux-x86_64",
        "nervctf-tap-linux-aarch64-static",
        "nervctf-tap-linux-aarch64",
    ];

    // 1. Next to the running nervctf exe (covers dist/ when user runs dist/nervctf-*)
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in NAMES {
                let candidate = dir.join(name);
                if candidate.exists() {
                    return Some(candidate);
                }
            }
        }
    }

    // 2. Cargo build output (covers dev workflow where user runs from workspace root)
    if let Some(root) = find_workspace_root() {
        let targets = [
            "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
            "",
        ];
        for profile in &["release", "debug"] {
            for target in &targets {
                let candidate = if target.is_empty() {
                    root.join("target").join(profile).join("nervctf-tap")
                } else {
                    root.join("target").join(target).join(profile).join("nervctf-tap")
                };
                if candidate.exists() {
                    return Some(candidate);
                }
            }
        }
    }

    None
}

fn find_plugin_src() -> Option<PathBuf> {
    // Prefer an on-disk copy (dev checkout, or a user-supplied copy next to the
    // binary) so it can be edited without rebuilding.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("ctfd-plugin");
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
    }
    // Check in the workspace source tree (dev mode)
    if let Some(root) = find_workspace_root() {
        let candidate = root
            .join("src")
            .join("nervctf")
            .join("assets")
            .join("ctfd-plugin");
        if candidate.is_dir() {
            return Some(candidate);
        }
    }
    // Fall back to the copy embedded in this binary.
    match materialize_embedded_plugin() {
        Ok(dir) => Some(dir),
        Err(e) => {
            eprintln!("  [!] could not extract embedded CTFd plugin: {e}");
            None
        }
    }
}

/// Extract the embedded CTFd plugin into a per-user cache directory and return
/// its path. Written on every run (overwrite), so the directory stays in sync
/// with the binary. Must remain on disk until the provisioning playbook finishes.
fn materialize_embedded_plugin() -> Result<PathBuf> {
    static PLUGIN_DIR: OnceLock<PathBuf> = OnceLock::new();
    if let Some(dir) = PLUGIN_DIR.get() {
        return Ok(dir.clone());
    }
    let dir = plugin_cache_dir();
    // The cache path is per-user; refuse to follow a symlink placed there.
    if let Ok(meta) = fs::symlink_metadata(&dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(anyhow!(
                "refusing to use plugin cache path '{}': not a plain directory",
                dir.display()
            ));
        }
    }
    fs::create_dir_all(&dir)?;
    for (rel, contents) in CTFD_PLUGIN_FILES {
        let dest = dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, contents)?;
    }
    let _ = PLUGIN_DIR.set(dir.clone());
    Ok(dir)
}

/// Stable location for the extracted embedded plugin: `$XDG_CACHE_HOME/nervctf/ctfd-plugin`,
/// else `~/.cache/nervctf/ctfd-plugin`, else a per-process directory under the
/// system temp dir.
fn plugin_cache_dir() -> PathBuf {
    if let Some(base) = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        return base.join("nervctf").join("ctfd-plugin");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home)
            .join(".cache")
            .join("nervctf")
            .join("ctfd-plugin");
    }
    std::env::temp_dir().join(format!("nervctf-ctfd-plugin-{}", std::process::id()))
}

/// True if `name` resolves to a file somewhere on `PATH`.
fn command_exists(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|dir| dir.join(name).is_file())
        })
        .unwrap_or(false)
}

/// The controller-side tools the provisioning path depends on. Checked before
/// any prompts or config writes so setup fails fast with an actionable message.
fn require_local_prerequisites() -> Result<()> {
    if !command_exists(&ansible_program()) {
        return Err(anyhow!(
            "`{ansible}` not found in PATH. `nervctf setup` drives provisioning through Ansible.\n\
             Install it, or point the CLI at a specific binary with ANSIBLE_PLAYBOOK=/path/to/ansible-playbook:\n\
             \x20 nix develop .#            (this repo's dev shell provides Ansible)\n\
             \x20 pipx install ansible     (any Linux/macOS host)\n\
             \x20 apt install ansible      (Debian/Ubuntu)\n\
             Ansible cannot run on a Windows controller.",
            ansible = ansible_program()
        ));
    }
    for tool in ["ssh", "rsync"] {
        if !command_exists(tool) {
            return Err(anyhow!(
                "`{tool}` not found in PATH — required to reach the target host and transfer files."
            ));
        }
    }
    Ok(())
}

/// Name of the ansible-playbook executable: `ANSIBLE_PLAYBOOK` overrides the
/// default if set (useful when it is outside PATH).
fn ansible_program() -> String {
    std::env::var("ANSIBLE_PLAYBOOK").unwrap_or_else(|_| "ansible-playbook".to_string())
}

/// Run the embedded preflight playbook against the inventory. Fails fast (and
/// with a readable message) when a host would make provisioning unusable —
/// notably a missing passwordless sudo for the `become: yes` plays.
fn run_preflight(inventory: &str, evars: &[String]) -> Result<()> {
    println!("\nRunning preflight checks...");
    run_ansible_playbook(PREFLIGHT_PLAYBOOK, inventory, evars).map_err(|e| {
        anyhow!(
            "{e}\n\nPreflight failed — the deployment would not work in its current state. \
             Fix the reported issue(s) on the target host(s) and re-run."
        )
    })
}


/// Resolve a hostname to an IP address using the CLI machine's DNS stack.
/// Returns the original string unchanged if it is already an IP or resolution fails.
fn resolve_host_to_ip(host: &str) -> String {
    use std::net::{IpAddr, ToSocketAddrs};
    if host.parse::<IpAddr>().is_ok() {
        return host.to_string();
    }
    match format!("{}:22", host).to_socket_addrs() {
        Ok(mut addrs) => addrs
            .next()
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| {
                eprintln!(
                    "  [!] DNS lookup for '{}' returned no addresses — using hostname as-is",
                    host
                );
                host.to_string()
            }),
        Err(e) => {
            eprintln!(
                "  [!] Could not resolve '{}': {} — using hostname as-is (may fail inside Docker)",
                host, e
            );
            host.to_string()
        }
    }
}

fn prompt_with_default(prompt: &str, default: Option<&str>) -> Result<String> {
    let mut builder = Input::new().with_prompt(prompt);
    if let Some(d) = default {
        builder = builder.default(d.to_string());
    }
    Ok(builder.interact_text()?)
}

/// Expand a leading `~/` to `$HOME`. `ssh -i` and Ansible's file lookups do not
/// expand `~`, so a config value copied from the example (`~/.ssh/id_rsa`) must
/// be made absolute before it is stored or used.
fn expand_tilde(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest).to_string_lossy().to_string();
        }
    }
    path.to_string()
}

/// `.nervctf.yml` stores the *private* SSH key: `nervctf deploy` passes it to
/// `ssh`/`rsync` as `-i`. Older setups may have written the matching `*.pub`
/// path instead, so normalise those back to the private key.
fn private_key_path(path: &str) -> String {
    path.strip_suffix(".pub").unwrap_or(path).to_string()
}

/// Contents of the public key matching `key`, where `key` is either a `*.pub`
/// file or a private key that has a sibling `*.pub` (or can be derived from with
/// `ssh-keygen -y`). Used by the setup playbook to authorise the key remotely.
fn public_key_contents(key: &str) -> Result<String> {
    let path = std::path::Path::new(key);
    if path.extension().map(|e| e == "pub").unwrap_or(false) {
        return fs::read_to_string(path)
            .map(|s| s.trim().to_string())
            .map_err(|e| anyhow!("cannot read SSH public key '{}': {}", key, e));
    }
    let sibling = PathBuf::from(format!("{}.pub", key));
    if sibling.exists() {
        return fs::read_to_string(&sibling)
            .map(|s| s.trim().to_string())
            .map_err(|e| anyhow!("cannot read SSH public key '{}': {}", sibling.display(), e));
    }
    let out = Command::new("ssh-keygen")
        .args(["-y", "-f", key])
        .output()
        .map_err(|e| anyhow!("failed to run `ssh-keygen -y -f {}`: {}", key, e))?;
    if !out.status.success() {
        return Err(anyhow!(
            "`ssh-keygen -y -f {}` failed: {}",
            key,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Add the event and first-admin settings to the Ansible extra-vars. The
/// playbooks write them into the CTFd container environment, where the plugin
/// consumes them only while CTFd has not been set up.
/// The only two values CTFd accepts for `user_mode`.
///
/// CTFd's `get_model()` returns `Users` for "users", `Teams` for "teams", and **None**
/// for anything else — after which every mode-dependent page (`/challenges`,
/// `/admin/statistics`) raises `AttributeError: 'NoneType' object has no attribute
/// 'id'` and returns 500. A typo as small as `user_mode: user` in `.nervctf.yml` was
/// therefore enough to take a live CTF's player-facing pages down, because this value
/// was passed straight through to CTFd's first-run setup unchecked.
pub const VALID_USER_MODES: &[&str] = &["users", "teams"];

fn push_event_and_admin_evars(config: &Config, evars: &mut Vec<String>) -> Result<()> {
    // The plugin needs an event name to complete CTFd's first-run setup. If the
    // config has no `event:` block, pass a default so setup never leaves CTFd
    // stuck on the wizard.
    let (name, description, user_mode) = match config.event {
        Some(ref ev) => (
            ev.name.as_deref(),
            ev.description.as_deref(),
            ev.user_mode.as_deref(),
        ),
        None => (Some("NervCTF"), Some(""), None),
    };
    if let Some(v) = name {
        evars.push(format!("event_name={}", v));
    }
    if let Some(v) = description {
        evars.push(format!("event_description={}", v));
    }
    if let Some(v) = user_mode {
        if !VALID_USER_MODES.contains(&v) {
            return Err(anyhow!(
                "event.user_mode is '{}', which CTFd does not understand — use one of: {}.\n\
                 CTFd resolves any other value to no account model at all, which makes\n\
                 /challenges and /admin/statistics return 500 for every user.",
                v,
                VALID_USER_MODES.join(", "),
            ));
        }
        evars.push(format!("user_mode={}", v));
    }
    if let Some(ref ad) = config.admin {
        // Emit the admin block only when all three fields are present; a partial
        // block must not reach the plugin.
        if let (Some(user), Some(email), Some(password)) =
            (ad.user.as_deref(), ad.email.as_deref(), ad.password.as_deref())
        {
            if !user.is_empty() && !email.is_empty() && !password.is_empty() {
                evars.push(format!("admin_user={}", user));
                evars.push(format!("admin_email={}", email));
                evars.push(format!("admin_password={}", password));
            }
        }
    }
    Ok(())
}

pub fn run_setup() -> Result<()> {
    require_local_prerequisites()?;
    println!("==============================================");
    println!(" NervCTF Setup: Automated CTFd Environment");
    println!("----------------------------------------------");
    println!("This will:");
    println!(" - Install Docker and CTFd on the remote machine");
    println!(" - Configure SSH access for the deployment user");
    println!(" - Deploy the Remote Monitor");
    println!("==============================================\n");

    let cwd = std::env::current_dir()?;
    let config_path = find_config_path(&cwd);
    let (mut config, existing_path) = load_config(&cwd);

    if let Some(ref p) = existing_path {
        println!("Using config: {}", p.display());
    } else {
        println!("No .nervctf.yml found -- will create {}", config_path.display());
    }
    println!();

    // ── CHALLENGES_PATH ────────────────────────────────────────────────────────
    let base_dir = loop {
        let input = prompt_with_default(
            "Local challenges directory",
            Some(config.challenges_path.as_deref().unwrap_or(".")),
        )?;
        let p = std::path::Path::new(&input);
        if p == std::path::Path::new(".") || p.is_dir() {
            break input;
        }
        println!("  [!] '{}' is not an existing directory. Try again.", input);
    };

    // ── MONITOR_IP ────────────────────────────────────────────────────────────
    let monitor_ip = {
        let default = config.monitor_ip.as_deref();
        if let Some(ip) = default {
            println!("Monitor IP [{}]: ", ip);
        }
        let ip = prompt_with_default("CTFd/monitor machine IP address", default)?;
        if ip.trim().is_empty() {
            return Err(anyhow!("IP address is required"));
        }
        ip
    };

    // ── MONITOR_USER ──────────────────────────────────────────────────────────
    let monitor_user = prompt_with_default(
        "Remote sudo user",
        Some(config.monitor_user.as_deref().unwrap_or("root")),
    )?;

    // ── RUNNER (split-machine mode, optional) ─────────────────────────────────
    let runner_ip_input = prompt_with_default(
        "Challenge runner IP (blank = same machine as CTFd)",
        Some(config.runner_ip.as_deref().unwrap_or("")),
    )?;
    let (runner_ip, runner_user) = if !runner_ip_input.trim().is_empty() {
        let ru = prompt_with_default(
            "Runner sudo user",
            Some(config.runner_user.as_deref().unwrap_or("root")),
        )?;
        // Resolve hostname → IP on the CLI machine now.
        // The CTFd host's Docker container won't have Tailscale / split-DNS and
        // therefore cannot resolve Tailscale hostnames like "remote-instances".
        let resolved = resolve_host_to_ip(&runner_ip_input);
        if resolved != runner_ip_input {
            println!("  [ok] '{}' resolved to {} (IP will be stored in config)", runner_ip_input, resolved);
        }
        (Some(resolved), Some(ru))
    } else {
        (None, None)
    };

    // ── MONITOR_CTFD_PATH ─────────────────────────────────────────────────────
    let ctfd_path_default = config
        .monitor_ctfd_path
        .clone()
        .unwrap_or_else(|| format!("/home/{}/CTFd", monitor_user));
    let ctfd_path = prompt_with_default(
        "CTFd installation path on remote",
        Some(&ctfd_path_default),
    )?;

    // ── MONITOR_PORT ──────────────────────────────────────────────────────────
    let monitor_port = prompt_with_default(
        "Remote Monitor port",
        Some(config.monitor_port.as_deref().unwrap_or("33133")),
    )?;

    // ── MONITOR_TOKEN ─────────────────────────────────────────────────────────
    let monitor_token = if let Some(ref token) = config.monitor_token {
        println!(
            "Using existing monitor token ({}...)",
            &token[..8.min(token.len())]
        );
        token.clone()
    } else {
        println!("Generating new monitor token...");
        generate_token()?
    };

    // ── SSH_KEY_PATH ──────────────────────────────────────────────────────────
    // `ssh_key_path` in .nervctf.yml is the PRIVATE key: `nervctf deploy` passes
    // it to ssh/rsync as `-i`. The setup playbook instead needs the matching
    // PUBLIC key to authorise it on the remote host, so resolve and pass both
    // separately (passing the private key to `authorized_key` would insert a
    // key that can never authenticate).
    let selected_key_raw = if let Some(ref key) = config.ssh_key_path {
        println!("Using existing SSH key: {}", key);
        key.clone()
    } else {
        let pubkeys = list_ssh_pubkeys();
        let key_path = if pubkeys.is_empty() {
            println!("No SSH keys found in ~/.ssh.");
            let generate = Confirm::new()
                .with_prompt("Generate a new SSH key?")
                .default(true)
                .interact()?;
            if generate {
                generate_ssh_key()?
            } else {
                return Err(anyhow!("No SSH key selected"));
            }
        } else {
            let mut options: Vec<String> =
                pubkeys.iter().map(|p| p.display().to_string()).collect();
            options.push("Generate new key".to_string());
            let selection = Select::new()
                .with_prompt("Select SSH key")
                .items(&options)
                .default(0)
                .interact()?;
            if selection == pubkeys.len() {
                generate_ssh_key()?
            } else {
                pubkeys[selection].clone()
            }
        };
        key_path.to_string_lossy().to_string()
    };
    // Neither `ssh -i` nor Ansible's file lookups expand `~`, so make it absolute.
    let selected_key = expand_tilde(&selected_key_raw);
    let ssh_key_path = private_key_path(&selected_key);
    let ssh_pubkey = public_key_contents(&selected_key)?;

    // ── CTFd first-run admin ──────────────────────────────────────────────────
    // Stored in .nervctf.yml and passed to the CTFd container. The plugin uses
    // it only while CTFd's `setup` flag is absent or false, so `setup --upgrade`
    // can recreate the admin if the database is reset.
    let existing_admin = config.admin.clone().unwrap_or_default();
    let admin_user = prompt_with_default(
        "CTFd admin username",
        Some(existing_admin.user.as_deref().unwrap_or("admin")),
    )?;
    let admin_email = prompt_with_default(
        "CTFd admin email",
        Some(existing_admin.email.as_deref().unwrap_or("admin@example.com")),
    )?;
    let admin_password = {
        let has_existing = existing_admin
            .password
            .as_deref()
            .map(|p| !p.is_empty())
            .unwrap_or(false);
        let input = Password::new()
            .with_prompt(if has_existing {
                "CTFd admin password (blank = keep existing)"
            } else {
                "CTFd admin password"
            })
            .allow_empty_password(true)
            .interact()?;
        if input.is_empty() {
            existing_admin.password.clone().unwrap_or_default()
        } else {
            input
        }
    };
    if admin_password.is_empty() {
        return Err(anyhow!(
            "CTFd admin password is required to create the first admin"
        ));
    }
    config.admin = Some(AdminConfig {
        user: Some(admin_user),
        email: Some(admin_email),
        password: Some(admin_password),
    });

    // ── Save config before deployment ─────────────────────────────────────────
    config.challenges_path = Some(base_dir.clone());
    config.monitor_ip = Some(monitor_ip.clone());
    config.monitor_user = Some(monitor_user.clone());
    config.runner_ip = runner_ip.clone();
    config.runner_user = runner_user.clone();
    config.monitor_ctfd_path = Some(ctfd_path.clone());
    config.monitor_port = Some(monitor_port.clone());
    config.monitor_token = Some(monitor_token.clone());
    config.ssh_key_path = Some(ssh_key_path.clone());

    save_config(&config, &config_path)?;
    println!("  [ok] config saved to {}", config_path.display());

    // ── Find remote-monitor & nervctf-tap binaries / build plan ───────────────
    let plan = resolve_build(build_mode(&config)?)?;
    plan.describe();

    // ── Find CTFd plugin source ────────────────────────────────────────────────
    let plugin_src = find_plugin_src();
    match &plugin_src {
        Some(p) => println!("  Found CTFd plugin: {}", p.display()),
        None => println!("  [!] CTFd plugin not found -- plugin will not be deployed."),
    }

    // ── Build ansible extra-vars ───────────────────────────────────────────────
    let mut evars: Vec<String> = vec![
        format!("ssh_pubkey={}", ssh_pubkey),
        format!("ctfd_path={}", ctfd_path),
        format!("monitor_token={}", monitor_token),
        format!("monitor_port={}", monitor_port),
        format!("max_concurrent_provisions={}", config.max_concurrent_provisions.unwrap_or(4)),
        format!("max_instances_per_team={}", config.max_instances_per_team.unwrap_or(0)),
    ];
    plan.push_evars(&mut evars); 
    if let Some(ref plugin) = plugin_src {
        evars.push(format!("plugin_src={}", plugin.display()));
    }
    // Only passed when true: an absent var leaves CTFd's bundled nginx untouched,
    // so this cannot change the behaviour of an existing deployment by accident.
    if config.external_proxy.unwrap_or(false) {
        evars.push("external_proxy=true".to_string());
    }
    if let Some(ref rip) = runner_ip {
        evars.push(format!("runner_ip={}", rip));
    }
    if let Some(ref ruser) = runner_user {
        evars.push(format!("runner_user={}", ruser));
    }
    if let Some(ref domain) = config.ctfd_domain {
        if !domain.is_empty() {
            evars.push(format!("ctfd_domain={}", domain));
        }
    }
    if let Some(ref domain) = config.runner_domain {
        if !domain.is_empty() {
            evars.push(format!("runner_domain={}", domain));
        }
    }
    push_event_and_admin_evars(&config, &mut evars)?;
    let mut inventory = format!(
        "[ctfd]\n{} ansible_user={} ansible_ssh_common_args='-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null'\n",
        monitor_ip, monitor_user
    );
    if let (Some(ref rip), Some(ref ruser)) = (&runner_ip, &runner_user) {
        inventory.push_str(&format!(
            "\n[runner]\n{} ansible_user={} ansible_ssh_common_args='-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null'\n",
            rip, ruser
        ));
    }

    run_preflight(&inventory, &evars)?;

    println!("\nRunning Ansible playbook...");
    run_ansible_playbook(PLAYBOOK, &inventory, &evars)?;

    let monitor_url = format!("http://{}:{}", monitor_ip, monitor_port);
    println!("\nNervCTF setup complete!");
    println!("  Admin Panel:  {}/admin", monitor_url);
    println!("  Token:        {}", monitor_token);
    println!("  Config:       {}", config_path.display());
    if !plan.monitor_deploys() {
        println!("  [!] Note: Remote Monitor was not deployed (no binary, no source).");
    }
    if !plan.tap_deploys() {
        println!("  [!] Note: nervctf-tap was not deployed (capture challenges will fail).");
    }
    // Grafana (host resource monitoring via Prometheus/node-exporter) is always installed.
    if runner_ip.is_some() {
        println!(
            "  Grafana:      http://{}:3000 (user: admin, password: {})",
            monitor_ip, monitor_token
        );
        println!("  [!] split-machine mode: Grafana is bound to all interfaces on the");
        println!("      CTFd host — firewall port 3000 yourself.");
    } else {
        println!("  Grafana:      loopback-only — tunnel in with:");
        println!("    ssh -L 3000:localhost:3000 {}@{}", monitor_user, monitor_ip);
        println!("    then open http://localhost:3000 (user: admin, password: {})", monitor_token);
    }
    println!(
        "  Player traffic for `log_proxy: true` HTTP challenges: Grafana → \"NervCTF Player Traffic\" dashboard."
    );
    Ok(())
}

// ── Shared ansible runner ─────────────────────────────────────────────────────

/// Write the playbook + inventory to a tempdir and invoke ansible-playbook.
/// Extra vars are serialised to a JSON file and passed via `-e @<path>` so
/// that values containing spaces or special characters are handled correctly.
/// Requires `ansible-playbook` to be present in PATH.
fn run_ansible_playbook(playbook: &str, inventory: &str, evars: &[String]) -> Result<()> {
    let tmp = tempdir()?;
    let playbook_path = tmp.path().join("playbook.yml");
    let inventory_path = tmp.path().join("inventory.ini");
    let cfg_path = tmp.path().join("ansible.cfg");
    fs::write(&playbook_path, playbook)?;
    fs::write(&inventory_path, inventory)?;
    // Suppress deprecation/system warnings that come from Ansible's own internal
    // modules (e.g. synchronize using deprecated _text imports) — nothing we can
    // fix in the playbook YAML itself.
    fs::write(&cfg_path,
        "[defaults]\ndeprecation_warnings = False\nsystem_warnings = False\n"
    )?;

    // Build a JSON object from "key=value" strings and write it to a temp file.
    // ansible-playbook accepts `-e @/path/to/file.json` for structured vars.
    let mut json_map = serde_json::Map::new();
    for ev in evars {
        if let Some((key, value)) = ev.split_once('=') {
            json_map.insert(key.to_string(), serde_json::Value::String(value.to_string()));
        }
    }
    let evars_json = serde_json::to_string(&serde_json::Value::Object(json_map))?;
    let evars_path = tmp.path().join("evars.json");
    fs::write(&evars_path, &evars_json)?;

    let args: Vec<String> = vec![
        "-i".to_string(),
        inventory_path.to_str().unwrap().to_string(),
        playbook_path.to_str().unwrap().to_string(),
        "-e".to_string(),
        format!("@{}", evars_path.to_str().unwrap()),
    ];

    let status = Command::new(ansible_program())
        .args(&args)
        .env("ANSIBLE_CONFIG", cfg_path.to_str().unwrap())
        .status()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                anyhow!("`{}` not found in PATH. Install Ansible (pipx install ansible / apt install ansible) or set ANSIBLE_PLAYBOOK=/path/to/ansible-playbook", ansible_program())
            } else {
                e.into()
            }
        })?;

    if !status.success() {
        return Err(anyhow!(
            "ansible-playbook failed with exit code {:?}",
            status.code()
        ));
    }
    Ok(())
}

// ── Upgrade ───────────────────────────────────────────────────────────────────

/// Upgrade an existing NervCTF deployment: push the updated CTFd plugin, rebuild
/// the remote-monitor Docker image, and restart the affected containers.
/// Reads connection details from the existing .nervctf.yml. Prompts only for the
/// admin block when an older config predates it, then applies it on restart.
pub fn run_upgrade() -> Result<()> {
    require_local_prerequisites()?;
    println!("==============================================");
    println!(" NervCTF Upgrade: Updating Deployed Services");
    println!("----------------------------------------------");
    println!("This will:");
    println!(" - Sync the CTFd plugin (rsync, delete stale files)");
    println!(" - Copy the new remote-monitor binary");
    println!(" - Rebuild the nervctf-monitor Docker image");
    println!(" - Restart the remote-monitor container");
    println!(" - Restart CTFd (to reload the plugin)");
    println!("==============================================\n");

    let cwd = std::env::current_dir()?;
    let (mut config, config_file) = load_config(&cwd);

    // Require an existing config — upgrade makes no sense without a prior setup.
    let config_file = config_file.ok_or_else(|| {
        anyhow!(
            "No .nervctf.yml found. Run `nervctf setup` first to create a deployment."
        )
    })?;
    println!("Using config: {}", config_file.display());

    // Older configs predate the first-admin block. Collect it now so the plugin
    // can complete CTFd's first-run setup on the next restart.
    if config.admin.is_none() {
        let admin_user = prompt_with_default("CTFd admin username", Some("admin"))?;
        let admin_email =
            prompt_with_default("CTFd admin email", Some("admin@example.com"))?;
        let admin_password = Password::new()
            .with_prompt("CTFd admin password")
            .interact()?;
        if admin_password.is_empty() {
            return Err(anyhow!(
                "CTFd admin password is required to create the first admin"
            ));
        }
        config.admin = Some(AdminConfig {
            user: Some(admin_user),
            email: Some(admin_email),
            password: Some(admin_password),
        });
        save_config(&config, &config_file)?;
        println!("  [ok] admin settings saved to {}", config_file.display());
    }

    let monitor_ip = config.monitor_ip.as_deref().ok_or_else(|| {
        anyhow!("monitor_ip not set in .nervctf.yml — run `nervctf setup` to fix.")
    })?;
    let monitor_user = config.monitor_user.as_deref().unwrap_or("root");
    let ctfd_path_default = format!("/home/{}/CTFd", monitor_user);
    let ctfd_path = config
        .monitor_ctfd_path
        .as_deref()
        .unwrap_or(&ctfd_path_default);
    let monitor_port = config.monitor_port.as_deref().unwrap_or("33133");

    // ── Find local artifacts ───────────────────────────────────────────────────
    let plan = resolve_build(build_mode(&config)?)?;
    let plugin_src = find_plugin_src();

    if !plan.monitor_deploys() && plugin_src.is_none() {
        return Err(anyhow!(
            "Neither the remote-monitor binary nor the CTFd plugin could be found locally.\n\
             Build the binary first:\n\
             cargo build --release --target x86_64-unknown-linux-musl -p remote-monitor"
        ));
    }

    println!("Target:   {}@{}", monitor_user, monitor_ip);
    println!("CTFd dir: {}", ctfd_path);
    plan.describe();

    match &plugin_src {
        Some(p) => println!("CTFd plugin:    {}", p.display()),
        None     => println!("[!] CTFd plugin not found — skipping plugin upgrade"),
    }

    println!();
    let confirmed = Confirm::new()
        .with_prompt("Proceed with upgrade?")
        .default(true)
        .interact()?;
    if !confirmed {
        println!("Aborted.");
        return Ok(());
    }

    // ── Build extra-vars ───────────────────────────────────────────────────────
    let mut evars: Vec<String> = vec![
        format!("ctfd_path={}", ctfd_path),
        format!("monitor_port={}", monitor_port),
        format!("max_concurrent_provisions={}", config.max_concurrent_provisions.unwrap_or(4)),
        format!("max_instances_per_team={}", config.max_instances_per_team.unwrap_or(0)),
    ];
    plan.push_evars(&mut evars);
    if let Some(ref plugin) = plugin_src {
        evars.push(format!("plugin_src={}", plugin.display()));
    }
    // Only passed when true: an absent var leaves CTFd's bundled nginx untouched,
    // so this cannot change the behaviour of an existing deployment by accident.
    if config.external_proxy.unwrap_or(false) {
        evars.push("external_proxy=true".to_string());
    }
    // Pass runner vars so the upgrade playbook can write the correct
    // RUNNER_SSH_TARGET / CHALLENGES_BASE_DIR into the docker-compose override.
    if let Some(ref rip) = config.runner_ip {
        if !rip.is_empty() {
            evars.push(format!("runner_ip={}", rip));
        }
    }
    if let Some(ref ruser) = config.runner_user {
        if !ruser.is_empty() {
            evars.push(format!("runner_user={}", ruser));
        }
    }
    if let Some(ref token) = config.monitor_token {
        evars.push(format!("monitor_token={}", token));
    }
    if let Some(ref domain) = config.ctfd_domain {
        if !domain.is_empty() {
            evars.push(format!("ctfd_domain={}", domain));
        }
    }
    if let Some(ref domain) = config.runner_domain {
        if !domain.is_empty() {
            evars.push(format!("runner_domain={}", domain));
        }
    }
    push_event_and_admin_evars(&config, &mut evars)?;

    let mut inventory = format!(
        "[ctfd]\n{} ansible_user={} ansible_ssh_common_args='-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null'\n",
        monitor_ip, monitor_user
    );
    if let (Some(ref rip), Some(ref ruser)) = (&config.runner_ip, &config.runner_user) {
        if !rip.is_empty() {
            inventory.push_str(&format!(
                "\n[runner]\n{} ansible_user={} ansible_ssh_common_args='-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null'\n",
                rip, ruser
            ));
        }
    }

    run_preflight(&inventory, &evars)?;

    println!("\nRunning upgrade playbook...");
    run_ansible_playbook(UPGRADE_PLAYBOOK, &inventory, &evars)?;

    let monitor_url = format!("http://{}:{}", monitor_ip, monitor_port);
    let upgrade_token = config.monitor_token.as_deref().unwrap_or("-");
    println!("\nUpgrade complete!");
    println!("  Admin Panel:  {}/admin", monitor_url);
    println!("  Token:        {}", upgrade_token);
    let runner_configured = config.runner_ip.as_deref().is_some_and(|s| !s.is_empty());
    if runner_configured {
        println!(
            "  Grafana:      http://{}:3000 (user: admin, password: {})",
            monitor_ip, upgrade_token
        );
        println!("  [!] split-machine mode: Grafana is bound to all interfaces on the");
        println!("      CTFd host — firewall port 3000 yourself.");
    } else {
        println!("  Grafana:      loopback-only — tunnel in with:");
        println!("    ssh -L 3000:localhost:3000 {}@{}", monitor_user, monitor_ip);
        println!("    then open http://localhost:3000 (user: admin, password: {})", upgrade_token);
    }
    println!(
        "  Player traffic for `log_proxy: true` HTTP challenges: Grafana → \"NervCTF Player Traffic\" dashboard."
    );
    Ok(())
}


#[cfg(test)]
mod user_mode_tests {
    use super::{push_event_and_admin_evars, VALID_USER_MODES};
    use crate::utils::Config;

    fn cfg(yaml: &str) -> Config {
        serde_yaml::from_str(yaml).expect("parse config")
    }

    #[test]
    fn a_mistyped_user_mode_is_rejected_before_it_reaches_ctfd() {
        // The exact typo that took a live CTF's /challenges and /admin/statistics
        // down: CTFd resolves "user" to no account model and returns 500.
        let c = cfg("event:\n  name: x\n  user_mode: user\n");
        let mut evars = Vec::new();
        let err = push_event_and_admin_evars(&c, &mut evars)
            .expect_err("'user' must not be accepted");
        let msg = err.to_string();
        assert!(msg.contains("user_mode is 'user'"), "{}", msg);
        assert!(msg.contains("users, teams"), "{}", msg);
        // Nothing may be emitted for a rejected config.
        assert!(!evars.iter().any(|e| e.starts_with("user_mode=")), "{:?}", evars);
    }

    #[test]
    fn both_valid_modes_pass_through_verbatim() {
        for mode in VALID_USER_MODES {
            let c = cfg(&format!("event:\n  name: x\n  user_mode: {}\n", mode));
            let mut evars = Vec::new();
            push_event_and_admin_evars(&c, &mut evars).expect("valid mode");
            assert!(
                evars.contains(&format!("user_mode={}", mode)),
                "{:?}",
                evars
            );
        }
    }

    #[test]
    fn an_absent_user_mode_is_still_allowed() {
        // Omitting it is legitimate: CTFd keeps whatever it already has, and the
        // plugin defaults to teams on a first-run setup.
        let c = cfg("event:\n  name: x\n");
        let mut evars = Vec::new();
        push_event_and_admin_evars(&c, &mut evars).expect("absent mode is fine");
        assert!(!evars.iter().any(|e| e.starts_with("user_mode=")), "{:?}", evars);
    }

    #[test]
    fn case_and_whitespace_variants_are_rejected_not_silently_coerced() {
        // CTFd compares the raw string, so "Users" and " users" are just as broken
        // as "user". Failing loudly beats guessing what was meant.
        for bad in ["Users", "TEAMS", " users", "team", "individual", ""] {
            let c = cfg(&format!("event:\n  name: x\n  user_mode: \"{}\"\n", bad));
            let mut evars = Vec::new();
            assert!(
                push_event_and_admin_evars(&c, &mut evars).is_err(),
                "{:?} should be rejected",
                bad
            );
        }
    }

    #[test]
    fn parse_build_mode_accepts_known_modes_and_rejects_unknown() {
        use super::{parse_build_mode, BuildMode};
        assert_eq!(parse_build_mode(None).unwrap(), BuildMode::Auto);
        assert_eq!(parse_build_mode(Some("")).unwrap(), BuildMode::Auto);
        assert_eq!(parse_build_mode(Some(" auto ")).unwrap(), BuildMode::Auto);
        assert_eq!(parse_build_mode(Some("source")).unwrap(), BuildMode::Source);
        assert_eq!(parse_build_mode(Some("prebuilt")).unwrap(), BuildMode::Prebuilt);
        assert!(parse_build_mode(Some("invalid")).is_err());
    }

    #[test]
    fn auto_mode_fails_loudly_when_binaries_are_missing() {
        use super::resolve_auto;
        use std::path::PathBuf;

        let err = resolve_auto(None, None).err().expect("both missing");
        let msg = err.to_string();
        assert!(msg.contains("remote-monitor, nervctf-tap"), "{}", msg);
        assert!(msg.contains("monitor_build: source"), "{}", msg);

        let err_tap = resolve_auto(Some(PathBuf::from("/tmp/remote-monitor")), None)
            .err()
            .expect("tap missing");
        assert!(err_tap.to_string().contains("nervctf-tap"), "{}", err_tap);

        assert!(resolve_auto(
            Some(PathBuf::from("/tmp/remote-monitor")),
            Some(PathBuf::from("/tmp/nervctf-tap")),
        ).is_ok());
    }
}
