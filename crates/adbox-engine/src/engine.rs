use crate::config::Config;
use adbox_core::{Ctx, Module};
use adbox_modules::project::{self, ProjectModel};
use adbox_policy::{Policy, Waivers};
use adbox_runner::{Runner, ToolsLock};
use adbox_store::Store;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const DIR: &str = ".adbox";

/// Environment variables that coding agents set. Presence = the caller is an agent.
pub const AGENT_ENV: &[&str] = &[
    "ADBOX_AGENT",
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CODEX_SANDBOX",
    "CODEX_SANDBOX_NETWORK_DISABLED",
    "CODEX_THREAD_ID",
    "OPENCODE",
    "OPENCODE_SESSION_ID",
    "GEMINI_CLI",
    "CURSOR_AGENT",
];

pub fn agent_env() -> Option<String> {
    AGENT_ENV.iter().find(|k| std::env::var_os(k).is_some()).map(|k| k.to_string())
}

pub fn actor() -> String {
    match agent_env() {
        Some(v) => format!("agent:{v}"),
        None => "human".into(),
    }
}

/// Short stable id of a project: the first 12 hex of sha256 of its canonical path.
pub fn project_id(root: &Path) -> String {
    let name = root.file_name().and_then(|n| n.to_str()).unwrap_or("project");
    format!("{name}-{}", &adbox_core::sha256_hex(root.display().to_string().as_bytes())[..12])
}

/// `ADBOX_STATE_DIR`, else `[project] state_dir` (`~` and `{id}` expanded), else `.adbox/state`.
pub fn state_dir(root: &Path, dir: &Path, config: &Config) -> PathBuf {
    let expand = |s: &str| {
        let s = s.replace("{id}", &project_id(root));
        match (s.strip_prefix("~/"), std::env::var_os("HOME")) {
            (Some(rest), Some(h)) => PathBuf::from(h).join(rest),
            _ => PathBuf::from(s),
        }
    };
    if let Some(d) = std::env::var_os("ADBOX_STATE_DIR").filter(|d| !d.is_empty()) {
        return expand(&d.to_string_lossy());
    }
    match &config.project.state_dir {
        Some(s) => {
            let p = expand(s);
            if p.is_absolute() {
                p
            } else {
                root.join(p)
            }
        }
        None => dir.join("state"),
    }
}

pub struct Engine {
    pub root: PathBuf,
    pub dir: PathBuf,
    pub config: Config,
    pub policy: Policy,
    pub waivers: Waivers,
    pub store: Store,
    pub runner: Runner,
    /// Built-in modules, then the third-party ones installed from a registry (`.adbox/modules/`).
    pub modules: Vec<Box<dyn Module>>,
    /// Installed modules that could not be loaded (changed binary, bad manifest).
    pub module_errors: Vec<String>,
    pub project: ProjectModel,
    /// Project test run, at most once per engine (see ledger).
    pub tests_cache: std::sync::OnceLock<Option<crate::ledger::TestsResult>>,
}

impl Engine {
    /// Walk up from `start` to the directory that holds `.adbox/`.
    pub fn find_root(start: &Path) -> Option<PathBuf> {
        let start = std::fs::canonicalize(start).ok()?;
        start.ancestors().find(|p| p.join(DIR).is_dir()).map(Path::to_path_buf)
    }

    pub fn open(root: &Path) -> Result<Self> {
        let root = std::fs::canonicalize(root).with_context(|| format!("no such directory {}", root.display()))?;
        let dir = root.join(DIR);
        anyhow::ensure!(dir.is_dir(), "{} is not initialised: run `adbox init`", root.display());
        let config = Config::load(&dir.join("config.toml"))?;
        let policy = Policy::load(&dir.join("policy.toml"))?;
        let waivers = Waivers::load(&dir.join("waivers.toml"))?;
        let store = Store::open_at(&state_dir(&root, &dir, &config))?;
        let runner = Runner::new(ToolsLock::load(&dir.join("tools.lock"))?, config.runner.require_pins);
        let project = project::detect(&root);
        let mut modules = adbox_modules::builtin();
        let builtin: Vec<String> = modules.iter().map(|m| m.manifest().id).collect();
        let (installed, mut module_errors) = crate::extmod::load_installed(&dir, &builtin, &config.section("wasm"));
        modules.extend(installed);
        module_errors.extend(crate::extmod::unmet_requires(&modules, &builtin, &config.modules.enabled));
        Ok(Self {
            root,
            dir,
            config,
            policy,
            waivers,
            store,
            runner,
            modules,
            module_errors,
            project,
            tests_cache: Default::default(),
        })
    }

    /// An enabled built-in module. A disabled module does nothing: no scan, verify, fix or hook.
    pub fn module(&self, id: &str) -> Option<&dyn Module> {
        self.modules.iter().find(|m| m.manifest().id == id && self.is_enabled(id)).map(|m| m.as_ref())
    }

    pub fn is_builtin(&self, id: &str) -> bool {
        self.modules.iter().any(|m| m.manifest().id == id)
    }

    pub fn is_enabled(&self, id: &str) -> bool {
        self.config.modules.enabled.iter().any(|m| m == id)
    }

    /// Findings of a disabled built-in module do not count anywhere (gate, next, hooks).
    /// Imported SARIF findings (`import/<tool>`) are not owned by a built-in module and always count.
    pub fn counts(&self, f: &adbox_core::Finding) -> bool {
        if self.is_builtin(&f.module) {
            return self.is_enabled(&f.module);
        }
        // a removed third-party module is like a disabled one
        !crate::extmod::load_lock(&self.dir).removed.contains(&f.module)
    }

    /// Why a module cannot act on a finding, for error messages.
    pub fn unavailable(&self, id: &str) -> String {
        if self.is_builtin(id) {
            format!("module {id} is disabled in .adbox/config.toml (`adbox module --enable {id}`)")
        } else {
            format!("{id} findings come from an import; they close by re-importing a newer report")
        }
    }

    pub fn enabled(&self) -> Vec<&dyn Module> {
        self.modules
            .iter()
            .filter(|m| self.config.modules.enabled.contains(&m.manifest().id))
            .map(|m| m.as_ref())
            .collect()
    }

    pub fn test_command(&self) -> Option<Vec<String>> {
        self.config.test.command.clone().or_else(|| self.project.test_command.clone())
    }

    /// Context for one module, with its config section and engine-provided values.
    pub fn ctx(&self, module: &str) -> Ctx<'_> {
        self.ctx_with(module, Value::Null)
    }

    pub fn ctx_with(&self, module: &str, extra: Value) -> Ctx<'_> {
        let mut cfg = self.config.section(module);
        if !cfg.is_object() {
            cfg = json!({});
        }
        if module == "verification" {
            if let Some(b) = &self.config.project.base {
                cfg["base"] = json!(b);
            }
            if let Some(t) = self.test_command() {
                cfg["test_command"] = json!(t);
            }
        }
        if module == "code-health" {
            if let Some(b) = &self.config.project.base {
                cfg["base"] = json!(b);
            }
        }
        if module == "runtime" {
            if let Some(b) = &self.config.project.base {
                cfg["base"] = json!(b);
            }
            cfg["delivery"] = self.config.section("delivery");
            cfg["state_dir"] = json!(self.store.state_dir().display().to_string());
        }
        if module == "sast" {
            cfg["delivery"] = self.config.section("delivery");
        }
        if module == "agent-guard" {
            if let Some(b) = &self.config.project.base {
                cfg["base"] = json!(b);
            }
            cfg["sandbox"] = self.config.section("sandbox");
            cfg["state_dir"] = json!(self.store.state_dir().display().to_string());
            if let Some(k) = crate::approvals::key_path().parent() {
                cfg["key_dir"] = json!(k.display().to_string());
            }
        }
        if module == "task-contract" {
            if let Some((id, base, c)) = self.active_task() {
                cfg["task"] = json!({"id": id, "base": base, "contract": adbox_modules::task_contract::to_value(&c)});
            }
        }
        if module == "verification" {
            // the approved contract raises the bar; it never lowers what config.toml asks for
            if let Some((_, _, c)) = self.active_task() {
                if let Some(min) = c.done.diff_coverage {
                    let cur = cfg.get("diff_coverage_min").and_then(|v| v.as_u64()).unwrap_or(0);
                    cfg["diff_coverage_min"] = json!(cur.max(min as u64));
                }
                if c.done.mutation {
                    cfg["mutation"] = json!(true);
                }
                if let Some(n) = c.done.flaky_runs {
                    let cur = cfg.get("flaky_runs").and_then(|v| v.as_u64()).unwrap_or(0);
                    cfg["flaky_runs"] = json!(cur.max(n as u64));
                }
            }
        }
        if let Value::Object(m) = extra {
            for (k, v) in m {
                cfg[k] = v;
            }
        }
        Ctx { root: &self.root, runner: &self.runner, config: cfg, evidence_dir: self.store.evidence_dir() }
    }

    /// The task being worked on: `(id, base commit, approved-or-not contract)`.
    /// Whether the contract is signed is the gate's business (it is a protected file).
    pub fn active_task(&self) -> Option<(String, String, adbox_modules::task_contract::Contract)> {
        let st: Value = self.store.read_json("task.json").ok()?;
        let id = st.get("id")?.as_str()?.to_string();
        let base = st.get("base")?.as_str()?.to_string();
        let c =
            adbox_modules::task_contract::Contract::load(&self.dir.join("tasks").join(format!("{id}.toml"))).ok()?;
        Some((id, base, c))
    }

    pub fn audit(&self, event: &str, data: Value) {
        if let Err(e) = self.store.audit(&actor(), event, data) {
            eprintln!("adbox: audit write failed: {e}");
        }
    }
}
