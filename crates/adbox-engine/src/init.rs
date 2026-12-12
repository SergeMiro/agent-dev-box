//! `adbox init` and `adbox agent-install`: connect a repository without touching its code.

use crate::approvals;
use crate::engine::{agent_env, DIR};
use adbox_modules::project;
use adbox_runner::{pin, ToolsLock};
use anyhow::Result;
use serde_json::{json, Value};
use std::io::IsTerminal;
use std::path::Path;

const POLICY: &str = r#"# Agent Dev Box policy. Protected file: changes need `adbox approve --protected`.
# Modes: off | shadow (report what would block) | enforce (block) | ask (a human decides).
# Keys: "<module>" or "<module>/<rule>"; the most specific wins. New rules start in shadow.

[defaults]
mode = "shadow"
min_severity = "high"

[rules.supply-chain]
mode = "enforce"
min_severity = "medium"

[rules.verification]
mode = "enforce"
min_severity = "high"

[rules.secrets]
mode = "shadow"        # switch to enforce once the shadow findings look right
min_severity = "high"

[rules.task-contract]
mode = "enforce"       # the contract is human-approved: what it demands blocks
min_severity = "medium"

[rules."task-contract/criterion-unchecked"]
mode = "ask"           # no command checks it: a human confirms

[rules.access]
mode = "enforce"       # RoleGraph findings are reproduced requests, not guesses
min_severity = "medium"

[rules.agent-guard]
mode = "enforce"       # a sandbox escape or a missing sandbox blocks
min_severity = "high"

[rules.sast]
mode = "shadow"        # new static rules report first; enforce them one by one
min_severity = "medium"

[rules.ai-security]
mode = "enforce"       # a completed attack chain blocks; alerts are reported
min_severity = "high"

[rules.runtime]
mode = "enforce"       # an error in a running environment blocks the release
min_severity = "high"

# Who may do what. Anything not listed: risk class decides (high = human).
[actions]
"pr.create" = "agent"
"merge.preprod" = "human"
"merge.production" = "human"
"migration" = "human"
"policy.change" = "human"
"secret.rotate" = "human"

[budget]
max_fix_attempts = 3
max_stop_blocks = 5
"#;

const WAIVERS: &str = r#"# Waivers: an exception needs a reason and an expiry date. Protected file.
# [[waiver]]
# id = "sc-0123456789ab"            # finding id, or "module/rule"
# reason = "dev-only tool, not shipped"
# expires = "2027-03-01"
# by = "name"
"#;

fn config(root: &Path) -> String {
    let pm = project::detect(root);
    let test = match &pm.test_command {
        Some(t) => format!("# detected: {:?}\n# command = {:?}", t, t),
        None => "# command = [\"make\", \"test\"]".into(),
    };
    format!(
        r#"# Agent Dev Box configuration. Protected file.
# Detected stacks: {stacks}

[project]
# base = "main"            # branch changes are measured against

[test]
{test}

[modules]
enabled = ["supply-chain", "secrets", "verification", "task-contract", "access"]
# Off until set up: "agent-guard" (needs state_dir outside the project), "sast" (needs opengrep
# pinned), "ai-security" (needs ShieldTrail events), "runtime" (needs [delivery.envs] and OTLP).

[agent]
# Headless agent for fixes without a deterministic plan. The task prompt is the last argument.
# command = ["claude", "-p", "--permission-mode", "acceptEdits"]

[runner]
require_pins = true        # external tools must match .adbox/tools.lock

[supply-chain]
min_package_age_days = 7
exclude = []               # directories osv-scanner skips

[secrets]
history = false            # true: also scan git history

# Test environments for `adbox env up`; the app listens on $PORT and exports OTLP/HTTP JSON.
# [delivery.envs.test]
# start = ["npm", "start"]
# ready = "/health"
# setup = [["npm", "ci"]]

# `adbox sandbox -- <agent>` (Linux, Landlock). Defaults shown; see docs/SANDBOX.md.
# [sandbox]
# read = ["~/.cargo/bin", "~/.cargo/registry", "~/.rustup", "~/.nvm", "~/.local/bin"]
# write = []                # package caches the agent may fill, e.g. "~/.npm"
# allow = ["registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "index.crates.io", "static.crates.io"]
# local_ports = []          # loopback services the agent may reach (a dev database)
# [[sandbox.broker]]        # the agent gets a placeholder key and a URL to this broker
# name = "anthropic"
# upstream = "https://api.anthropic.com"
# header = "x-api-key"
# env = "ANTHROPIC_API_KEY"
# base_url_env = "ANTHROPIC_BASE_URL"
"#,
        stacks = if pm.stacks.is_empty() { "none".into() } else { pm.stacks.join(", ") },
    )
}

pub fn init(root: &Path, force: bool) -> Result<Value> {
    let dir = root.join(DIR);
    let mut created = vec![];
    std::fs::create_dir_all(dir.join("state"))?;
    let mut write = |name: &str, content: &str| -> Result<()> {
        let p = dir.join(name);
        if force || !p.exists() {
            std::fs::write(&p, content)?;
            created.push(name.to_string());
        }
        Ok(())
    };
    write("config.toml", &config(root))?;
    write("policy.toml", POLICY)?;
    write("waivers.toml", WAIVERS)?;
    write(".gitignore", "state/\n")?;
    if force || !dir.join("approvers.toml").exists() {
        std::fs::write(dir.join("approvers.toml"), "# Public keys allowed to sign approvals.lock.\n")?;
        created.push("approvers.toml".into());
    }
    let mut pinned = vec![];
    let lock_path = dir.join("tools.lock");
    let mut lock = ToolsLock::load(&lock_path)?;
    for t in ["osv-scanner", "betterleaks", "gitleaks"] {
        if force || !lock.tools.contains_key(t) {
            if let Ok(p) = pin(t) {
                lock.tools.insert(t.into(), p);
                pinned.push(t);
            }
        }
    }
    lock.save(&lock_path)?;

    let human = agent_env().is_none() && std::io::stdin().is_terminal();
    let signed = if human { Some(approvals::sign_protected(&dir, &whoami())?) } else { None };
    let store = adbox_store::Store::open(&dir)?;
    store.audit(
        &crate::engine::actor(),
        "init",
        json!({"created": created, "pinned": pinned, "signed": signed.is_some()}),
    )?;
    Ok(json!({
        "initialised": dir.display().to_string(),
        "created": created,
        "pinned_tools": pinned,
        "project": project::detect(root),
        "signed": signed,
        "next": if signed.is_some() {
            vec!["adbox scan", "adbox gate", "adbox agent-install --agent claude"]
        } else {
            vec!["a human runs `adbox approve --protected` in a terminal (agents cannot)", "adbox scan", "adbox gate"]
        },
    }))
}

fn whoami() -> String {
    std::env::var("USER").unwrap_or_else(|_| "human".into())
}

fn merge(dst: &mut Value, src: Value) {
    match (dst, src) {
        (Value::Object(d), Value::Object(s)) => {
            for (k, v) in s {
                merge(d.entry(k).or_insert(Value::Null), v);
            }
        }
        (d, s) => *d = s,
    }
}

/// Install hooks and the MCP server for a coding agent. Existing settings are kept.
pub fn agent_install(root: &Path, agent: &str, bin: &str) -> Result<Value> {
    anyhow::ensure!(agent == "claude", "only `claude` is supported in this version (codex and opencode come next)");
    let settings_path = root.join(".claude/settings.json");
    std::fs::create_dir_all(root.join(".claude"))?;
    let mut settings: Value = std::fs::read_to_string(&settings_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));
    let ours = |sub: &str| json!({"type": "command", "command": format!("{bin} hook {sub}")});
    let hooks = settings.as_object_mut().unwrap().entry("hooks").or_insert_with(|| json!({}));
    for (event, matcher, sub) in
        [("PreToolUse", Some("Bash|Write|Edit|MultiEdit|NotebookEdit"), "pre-tool-use"), ("Stop", None, "stop")]
    {
        let list = hooks.as_object_mut().unwrap().entry(event).or_insert_with(|| json!([]));
        let arr = list.as_array_mut().unwrap();
        arr.retain(|h| !h.to_string().contains(" hook pre-tool-use") && !h.to_string().contains(" hook stop"));
        let mut entry = json!({"hooks": [ours(sub)]});
        if let Some(m) = matcher {
            entry["matcher"] = json!(m);
        }
        arr.push(entry);
    }
    std::fs::write(&settings_path, serde_json::to_string_pretty(&settings)? + "\n")?;

    let mcp_path = root.join(".mcp.json");
    let mut mcp: Value = std::fs::read_to_string(&mcp_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));
    merge(&mut mcp, json!({"mcpServers": {"adbox": {"command": bin, "args": ["mcp"]}}}));
    std::fs::write(&mcp_path, serde_json::to_string_pretty(&mcp)? + "\n")?;
    Ok(json!({"agent": agent, "settings": settings_path.display().to_string(), "mcp": mcp_path.display().to_string(),
              "hooks": ["PreToolUse: adbox hook pre-tool-use", "Stop: adbox hook stop"]}))
}
