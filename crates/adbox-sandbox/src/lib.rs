//! Agent Dev Box sandbox: the coding agent and every command adbox runs for it are confined.
//!
//! * Files: Landlock. System directories read-only, the project and a private TMPDIR read-write,
//!   configured toolchain directories. Home secrets, the signing key and adbox's state are out of reach.
//! * Network: seccomp. `connect`/`bind` are performed by a supervisor outside the sandbox, which lets a
//!   process reach only the egress proxy, the adbox API and ports its own session bound on loopback.
//!   UDP, raw sockets, io_uring and ptrace are refused.
//! * Egress: an allow-listing proxy and a secret broker ([`proxy`]); every refusal is journalled.
//! * Kill switch: every session is registered; `adbox kill` stops the whole tree.
//!
//! Fail closed: without Landlock and seccomp user notifications the sandbox does not start.

pub mod landlock;
pub mod probe;
pub mod proxy;
pub mod seccomp;

use adbox_runner::{looks_secret, Jail, Net};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub use seccomp::Events;

/// Placeholder put where a brokered secret would be in the agent's environment.
pub const PLACEHOLDER: &str = "adbox-brokered-placeholder";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerCfg {
    pub name: String,
    pub upstream: String,
    /// Header the broker sets, e.g. `x-api-key` or `authorization`.
    pub header: String,
    /// Text before the secret in the header value, e.g. `"Bearer "`.
    #[serde(default)]
    pub prefix: String,
    /// Environment variable on the trusted side holding the secret. In the agent's environment the
    /// same variable holds a placeholder.
    pub env: String,
    /// Environment variable that receives the broker URL in the agent's environment
    /// (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, ...).
    #[serde(default)]
    pub base_url_env: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxCfg {
    /// Extra read-only paths (toolchains).
    #[serde(default = "default_read")]
    pub read: Vec<String>,
    /// Extra read-write paths (package caches).
    #[serde(default)]
    pub write: Vec<String>,
    /// Loopback ports the agent may reach (a dev database).
    #[serde(default)]
    pub local_ports: Vec<u16>,
    /// Hosts the agent may reach through the proxy (`host`, `*.host`, `host:port`).
    #[serde(default = "default_allow")]
    pub allow: Vec<String>,
    /// Hosts engines (osv-scanner) may reach.
    #[serde(default = "default_tools_allow")]
    pub tools_allow: Vec<String>,
    #[serde(default)]
    pub broker: Vec<BrokerCfg>,
    /// Let allow-listed names resolve to private addresses (off: no DNS tricks onto local services).
    #[serde(default)]
    pub allow_private: bool,
}

fn default_read() -> Vec<String> {
    [
        "~/.cargo/bin",
        "~/.cargo/registry",
        "~/.cargo/git",
        "~/.rustup",
        "~/.nvm",
        "~/.local/bin",
        "~/.bun/bin",
        "~/.deno/bin",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn default_allow() -> Vec<String> {
    [
        "registry.npmjs.org",
        "registry.yarnpkg.com",
        "pypi.org",
        "files.pythonhosted.org",
        "index.crates.io",
        "static.crates.io",
        "crates.io",
        "proxy.golang.org",
        "sum.golang.org",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn default_tools_allow() -> Vec<String> {
    ["api.osv.dev", "osv-vulnerabilities.storage.googleapis.com", "api.deps.dev", "registry.npmjs.org", "pypi.org"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

impl Default for SandboxCfg {
    fn default() -> Self {
        serde_json::from_value(json!({})).unwrap()
    }
}

impl SandboxCfg {
    pub fn from_value(v: &Value) -> Result<Self> {
        if v.is_null() {
            return Ok(Self::default());
        }
        serde_json::from_value(v.clone()).context("[sandbox] section")
    }
}

pub fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/nonexistent"))
}

pub fn expand(p: &str) -> PathBuf {
    match p.strip_prefix("~/") {
        Some(rest) => home().join(rest),
        None if p == "~" => home(),
        None => PathBuf::from(p),
    }
}

/// Paths an agent must never be given, whatever the config says.
pub fn sensitive(state_dir: &Path, key_dir: Option<&Path>) -> Vec<PathBuf> {
    let h = home();
    let mut v: Vec<PathBuf> = [
        ".ssh",
        ".aws",
        ".gnupg",
        ".config",
        ".azure",
        ".kube",
        ".docker",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        ".cargo/credentials.toml",
        ".cargo/credentials",
        ".local/share/keyrings",
        ".password-store",
        ".claude/.credentials.json",
    ]
    .iter()
    .map(|s| h.join(s))
    .collect();
    v.push(state_dir.to_path_buf());
    v.extend(key_dir.map(Path::to_path_buf));
    v
}

/// A grant is refused when it is a sensitive path, lies inside one, or contains one (`~`, `~/.cargo`).
pub fn check_grant(p: &Path, sensitive: &[PathBuf]) -> Result<()> {
    let p = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    if p == Path::new("/") {
        bail!("[sandbox] grants the whole filesystem");
    }
    for s in sensitive {
        let s = std::fs::canonicalize(s).unwrap_or_else(|_| s.clone());
        if p.starts_with(&s) || s.starts_with(&p) {
            bail!("[sandbox] grant {} would expose {}; grant a narrower directory", p.display(), s.display());
        }
    }
    Ok(())
}

const SYSTEM_RO: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/etc",
    "/opt",
    "/proc",
    "/sys",
    "/snap",
    "/nix/store",
    "/run/systemd/resolve",
];

/// Everything a session needs to confine a process.
#[derive(Clone)]
pub struct SandboxJail {
    root: PathBuf,
    ro: Vec<PathBuf>,
    rw: Vec<PathBuf>,
    tmp: PathBuf,
    agent_proxy: u16,
    tools_proxy: u16,
    api_port: Option<u16>,
    local_ports: Vec<u16>,
    bound: Arc<Mutex<BTreeSet<u16>>>,
    agent_env: Vec<(String, String)>,
    remove_env: Vec<String>,
    events: Events,
    prog: Arc<Vec<seccomp::SockFilter>>,
}

fn socketpair() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) } != 0 {
        bail!("socketpair: {}", std::io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

impl SandboxJail {
    fn ruleset(&self) -> Result<landlock::Ruleset> {
        let mut rs = landlock::Ruleset::new()?;
        for p in SYSTEM_RO.iter().map(PathBuf::from).chain(self.ro.iter().cloned()) {
            rs.allow(&p, landlock::RO)?;
        }
        let rw = rs.rw();
        for p in [PathBuf::from("/dev"), self.root.clone(), self.tmp.clone()].into_iter().chain(self.rw.iter().cloned())
        {
            rs.allow(&p, rw)?;
        }
        Ok(rs)
    }

    fn proxy_url(&self, net: Net) -> Option<String> {
        match net {
            Net::Agent => Some(format!("http://127.0.0.1:{}", self.agent_proxy)),
            Net::Tools => Some(format!("http://127.0.0.1:{}", self.tools_proxy)),
            Net::None => None,
        }
    }

    pub fn tmp(&self) -> &Path {
        &self.tmp
    }
}

const PROXY_VARS: &[&str] =
    &["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "NO_PROXY", "no_proxy"];

impl Jail for SandboxJail {
    fn scratch(&self) -> Option<PathBuf> {
        Some(self.tmp.clone())
    }

    fn spawn(&self, cmd: &mut Command, net: Net) -> Result<Child> {
        let rs = self.ruleset()?;
        // environment: no credentials, proxies for this kind of process, private temp dir
        for (k, _) in std::env::vars() {
            if looks_secret(&k) || PROXY_VARS.contains(&k.as_str()) {
                cmd.env_remove(&k);
            }
        }
        for k in &self.remove_env {
            cmd.env_remove(k);
        }
        cmd.env("TMPDIR", &self.tmp).env("ADBOX_SANDBOX", "1");
        if let Some(u) = self.proxy_url(net) {
            for k in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
                cmd.env(k, &u);
            }
            cmd.env("NO_PROXY", "127.0.0.1,localhost,::1").env("no_proxy", "127.0.0.1,localhost,::1");
        }
        if net == Net::Agent {
            for (k, v) in &self.agent_env {
                cmd.env(k, v);
            }
        }
        let mut ports: BTreeSet<u16> = BTreeSet::new();
        match net {
            Net::Agent => {
                ports.insert(self.agent_proxy);
                ports.extend(self.api_port);
                ports.extend(&self.local_ports);
            }
            Net::Tools => {
                ports.insert(self.tools_proxy);
            }
            Net::None => {}
        }
        let policy = seccomp::NetPolicy {
            ports,
            bound: self.bound.clone(),
            unix_dirs: vec![
                std::fs::canonicalize(&self.root).unwrap_or(self.root.clone()),
                std::fs::canonicalize(&self.tmp).unwrap_or(self.tmp.clone()),
            ],
        };
        let (parent, child) = socketpair()?;
        let (rs_fd, child_fd) = (rs.raw(), child.as_raw_fd());
        let prog = self.prog.clone();
        unsafe {
            cmd.pre_exec(move || {
                // async-signal-safe only: raw syscalls, no allocation
                // the tree dies with the trusted side: nothing keeps running unsupervised
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if landlock::restrict_self(rs_fd) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let fprog = seccomp::fprog(&prog);
                let lfd = seccomp::install(&fprog);
                if lfd < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if !seccomp::send_fd(child_fd, lfd) {
                    return Err(std::io::Error::last_os_error());
                }
                libc::close(lfd);
                Ok(())
            });
        }
        let ch = cmd.spawn().context("spawn in the sandbox")?;
        drop(child);
        drop(rs);
        let listener = match seccomp::recv_fd(parent.as_raw_fd()) {
            Ok(l) => l,
            Err(e) => {
                let _ = unsafe { libc::kill(ch.id() as i32, libc::SIGKILL) };
                return Err(e);
            }
        };
        let events = self.events.clone();
        std::thread::spawn(move || seccomp::supervise(listener, policy, events));
        Ok(ch)
    }
}

/// What a session was started with.
pub struct SessionSpec {
    pub root: PathBuf,
    pub state_dir: PathBuf,
    pub key_dir: Option<PathBuf>,
    pub cfg: SandboxCfg,
    pub api_port: Option<u16>,
    pub events: Events,
}

pub struct Session {
    pub id: String,
    pub dir: PathBuf,
    pub jail: SandboxJail,
    pub agent_proxy: u16,
    pub tools_proxy: u16,
    pub killed: Arc<AtomicBool>,
    pub grants: Value,
}

/// Can this machine run the sandbox? `Err` explains why not.
pub fn available() -> Result<i64> {
    let abi = landlock::abi();
    if abi < 1 {
        bail!("Landlock is not enabled on this kernel (needs Linux 5.13+ with landlock in the LSM list)");
    }
    Ok(abi)
}

fn rand_id() -> String {
    let mut b = [0u8; 6];
    let _ = getrandom(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn getrandom(b: &mut [u8]) -> bool {
    unsafe { libc::getrandom(b.as_mut_ptr().cast(), b.len(), 0) == b.len() as isize }
}

impl Session {
    pub fn start(spec: SessionSpec) -> Result<Session> {
        available()?;
        let root = std::fs::canonicalize(&spec.root)?;
        let state = std::fs::canonicalize(&spec.state_dir).unwrap_or(spec.state_dir.clone());
        if state.starts_with(&root) {
            bail!(
                "adbox state ({}) is inside the project, where the sandboxed agent can write it. Move it out: \
                 `[project] state_dir = \"~/.local/state/adbox/{{id}}\"` in .adbox/config.toml or ADBOX_STATE_DIR",
                state.display()
            );
        }
        let sens = sensitive(&state, spec.key_dir.as_deref());
        if sens.iter().any(|s| root.starts_with(s)) {
            bail!("the project {} lies inside a protected directory", root.display());
        }
        let id = rand_id();
        let dir = state.join("sessions").join(&id);
        let tmp = dir.join("tmp");
        std::fs::create_dir_all(&tmp)?;
        let mut ro = vec![];
        let mut rw = vec![];
        for (list, out) in [(&spec.cfg.read, &mut ro), (&spec.cfg.write, &mut rw)] {
            for p in list {
                let p = expand(p);
                if p.exists() {
                    check_grant(&p, &sens)?;
                    out.push(p);
                }
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            ro.push(exe);
        }
        let killed = Arc::new(AtomicBool::new(false));
        let mut brokers = vec![];
        let mut agent_env = vec![];
        let mut remove_env = vec![];
        let mut dlp: Vec<String> =
            std::env::vars().filter(|(k, v)| looks_secret(k) && v.len() >= 8).map(|(_, v)| v).collect();
        let egress_events = spec.events.clone();
        for b in &spec.cfg.broker {
            let secret = std::env::var(&b.env).unwrap_or_default();
            if secret.is_empty() {
                (spec.events)("sandbox.broker_unset", json!({"broker": b.name, "env": b.env}));
            }
            dlp.push(secret.clone());
            brokers.push(proxy::Broker {
                name: b.name.clone(),
                upstream: b.upstream.clone(),
                header: b.header.clone(),
                value: format!("{}{}", b.prefix, secret),
            });
            remove_env.push(b.env.clone());
            agent_env.push((b.env.clone(), PLACEHOLDER.to_string()));
        }
        dlp.retain(|s| s.len() >= 8);
        let agent = proxy::Egress {
            name: "agent".into(),
            allow: spec.cfg.allow.clone(),
            brokers: brokers.clone(),
            dlp: dlp.clone(),
            allow_private: spec.cfg.allow_private,
            events: egress_events.clone(),
            killed: killed.clone(),
        };
        let tools = proxy::Egress {
            name: "tools".into(),
            allow: spec.cfg.tools_allow.clone(),
            brokers: vec![],
            dlp,
            allow_private: spec.cfg.allow_private,
            events: egress_events,
            killed: killed.clone(),
        };
        let agent_proxy = agent.start()?;
        let tools_proxy = tools.start()?;
        for b in &spec.cfg.broker {
            if let Some(var) = &b.base_url_env {
                agent_env.push((var.clone(), format!("http://127.0.0.1:{agent_proxy}/broker/{}", b.name)));
            }
        }
        let read_only: Vec<String> =
            SYSTEM_RO.iter().map(|s| s.to_string()).chain(ro.iter().map(|p| p.display().to_string())).collect();
        let read_write: Vec<String> = ["/dev".to_string(), root.display().to_string(), tmp.display().to_string()]
            .into_iter()
            .chain(rw.iter().map(|p| p.display().to_string()))
            .collect();
        let grants = json!({
            "read_only": read_only,
            "read_write": read_write,
            "agent_allow": spec.cfg.allow, "tools_allow": spec.cfg.tools_allow,
            "brokers": spec.cfg.broker.iter().map(|b| &b.name).collect::<Vec<_>>(),
            "local_ports": spec.cfg.local_ports,
        });
        let jail = SandboxJail {
            root: root.clone(),
            ro,
            rw,
            tmp,
            agent_proxy,
            tools_proxy,
            api_port: spec.api_port,
            local_ports: spec.cfg.local_ports.clone(),
            bound: Arc::new(Mutex::new(BTreeSet::new())),
            agent_env,
            remove_env,
            events: spec.events.clone(),
            prog: Arc::new(seccomp::program()),
        };
        Ok(Session { id, dir, jail, agent_proxy, tools_proxy, killed, grants })
    }

    /// Record the session so `adbox kill` can find it.
    pub fn register(&self, command: &[String]) -> Result<()> {
        let info = json!({"id": self.id, "pid": std::process::id(), "command": command, "grants": self.grants});
        std::fs::write(self.dir.join("session.json"), serde_json::to_vec_pretty(&info)?)?;
        Ok(())
    }

    /// Has `adbox kill` asked this session to stop?
    pub fn kill_requested(&self) -> bool {
        let k = self.dir.join("killed");
        if k.exists() {
            self.killed.store(true, Ordering::SeqCst);
        }
        self.killed.load(Ordering::SeqCst)
    }

    pub fn finish(&self) {
        let _ = std::fs::remove_dir_all(self.dir.join("tmp"));
        let _ = std::fs::write(self.dir.join("ended"), "");
    }
}

/// `pid`'s descendants (children of children, ...), from /proc.
pub fn descendants(pid: u32) -> Vec<u32> {
    let mut parent: BTreeMap<u32, u32> = BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let Some(p) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            if let Ok(stat) = std::fs::read_to_string(format!("/proc/{p}/stat")) {
                // pid (comm) state ppid ...: comm may contain spaces and parens
                if let Some(rest) = stat.rsplit_once(')').map(|x| x.1) {
                    if let Some(pp) = rest.split_whitespace().nth(1).and_then(|s| s.parse().ok()) {
                        parent.insert(p, pp);
                    }
                }
            }
        }
    }
    let mut out = vec![];
    let mut frontier = vec![pid];
    while let Some(x) = frontier.pop() {
        for (c, pp) in &parent {
            if *pp == x && !out.contains(c) {
                out.push(*c);
                frontier.push(*c);
            }
        }
    }
    out
}

/// Kill every process below `pid` until none is left (a fork loop cannot outrun it for long).
pub fn kill_tree(pid: u32) -> usize {
    let mut total = 0;
    for _ in 0..50 {
        let d = descendants(pid);
        if d.is_empty() {
            break;
        }
        for p in &d {
            unsafe { libc::kill(*p as i32, libc::SIGKILL) };
        }
        total += d.len();
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    total
}

/// Live sessions under a state directory.
pub fn sessions(state_dir: &Path) -> Vec<Value> {
    let mut out = vec![];
    if let Ok(rd) = std::fs::read_dir(state_dir.join("sessions")) {
        for e in rd.flatten() {
            let d = e.path();
            if d.join("ended").exists() {
                continue;
            }
            if let Ok(v) = std::fs::read(d.join("session.json")).map(|b| serde_json::from_slice::<Value>(&b)) {
                let Ok(v) = v else { continue };
                let pid = v["pid"].as_u64().unwrap_or(0) as i32;
                if pid > 0 && unsafe { libc::kill(pid, 0) } == 0 {
                    out.push(v);
                }
            }
        }
    }
    out
}

/// The kill switch: mark the session killed (the proxy refuses from now on), kill its whole tree.
pub fn kill(state_dir: &Path, id: Option<&str>) -> Result<Vec<Value>> {
    let mut out = vec![];
    for s in sessions(state_dir) {
        let sid = s["id"].as_str().unwrap_or_default();
        if id.is_some_and(|i| i != sid) {
            continue;
        }
        let dir = state_dir.join("sessions").join(sid);
        std::fs::write(dir.join("killed"), "")?;
        let pid = s["pid"].as_u64().unwrap_or(0) as u32;
        let n = kill_tree(pid);
        out.push(json!({"session": sid, "pid": pid, "killed_processes": n}));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_cannot_expose_secrets() {
        let state = PathBuf::from("/var/tmp/adbox-state-x");
        let s = sensitive(&state, None);
        assert!(check_grant(&home(), &s).is_err(), "home contains ~/.ssh");
        assert!(check_grant(&home().join(".ssh/keys"), &s).is_err());
        assert!(check_grant(&home().join(".cargo"), &s).is_err(), "~/.cargo holds credentials.toml");
        assert!(check_grant(&home().join(".cargo/registry"), &s).is_ok());
        assert!(check_grant(Path::new("/"), &s).is_err());
        assert!(check_grant(&state.join("x"), &s).is_err());
    }

    #[test]
    fn config_defaults_and_unknown_keys() {
        let c = SandboxCfg::from_value(&Value::Null).unwrap();
        assert!(c.allow.iter().any(|h| h == "registry.npmjs.org"));
        assert!(SandboxCfg::from_value(&json!({"alow": []})).is_err(), "typos are errors");
    }
}
