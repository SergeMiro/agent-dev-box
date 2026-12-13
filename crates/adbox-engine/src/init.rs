//! `adbox init` and `adbox agent-install`: connect a repository without touching its code.

use crate::approvals;
use crate::engine::{agent_env, DIR};
use adbox_modules::project;
use adbox_runner::{pin, ToolsLock};
use anyhow::{Context, Result};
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

[rules.code-health]
mode = "shadow"        # reported, not blocking; enforce with [code-health] new_only = true as a ratchet
min_severity = "medium"

[rules."code-health/architecture"]
mode = "enforce"       # a [[code-health.forbid]] rule a human wrote is meant to hold
min_severity = "high"

[rules.project-memory]
mode = "enforce"       # a broken lesson is a regression the project already paid for once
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
# Per agent session (Agent Guard, enforced by the PreToolUse hook). 0 = no limit.
# Past a limit every tool call is refused until a human runs `adbox budget-reset`.
tool_calls = 0
edits = 0
commands = 0
minutes = 0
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
# pinned), "ai-security" (needs ShieldTrail events), "runtime" (needs [delivery.envs] and OTLP),
# "code-health" (set thresholds first), "project-memory" (once .adbox/memory/ or ADRs exist).
# Third-party WASM modules: `adbox module-add` with [registry] url and trusted publisher keys.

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
    match agent {
        "claude" => install_claude(root, bin),
        "codex" => install_codex(root, bin),
        "opencode" => install_opencode(root, bin),
        other => anyhow::bail!("unknown agent `{other}`: claude, codex or opencode"),
    }
}

fn read_json(p: &Path) -> Result<Value> {
    match std::fs::read_to_string(p) {
        Ok(s) => serde_json::from_str(&s)
            .with_context(|| format!("{} is not plain JSON (comments?); add adbox to it by hand", p.display())),
        Err(_) => Ok(json!({})),
    }
}

/// Claude Code's hook list format, also read by Codex: our entries replace earlier adbox ones, others stay.
fn add_hooks(settings: &mut Value, bin: &str, pre_matcher: Option<&str>) {
    let ours = |sub: &str| json!({"type": "command", "command": format!("{bin} hook {sub}"), "timeout": 120});
    let hooks = settings.as_object_mut().unwrap().entry("hooks").or_insert_with(|| json!({}));
    for (event, matcher, sub) in [("PreToolUse", pre_matcher, "pre-tool-use"), ("Stop", None, "stop")] {
        let list = hooks.as_object_mut().unwrap().entry(event).or_insert_with(|| json!([]));
        let arr = list.as_array_mut().unwrap();
        arr.retain(|h| !h.to_string().contains(" hook pre-tool-use") && !h.to_string().contains(" hook stop"));
        let mut entry = json!({"hooks": [ours(sub)]});
        if let Some(m) = matcher {
            entry["matcher"] = json!(m);
        }
        arr.push(entry);
    }
}

/// Codex: `.codex/hooks.json` (same format as Claude Code) and the MCP server in `.codex/config.toml`.
/// Codex loads both only for a trusted project and runs a new hook only after a human reviews it
/// (`/hooks` in the TUI): adbox cannot and should not approve itself.
fn install_codex(root: &Path, bin: &str) -> Result<Value> {
    let dir = root.join(".codex");
    std::fs::create_dir_all(&dir)?;
    let hooks_path = dir.join("hooks.json");
    let mut hooks = read_json(&hooks_path)?;
    // no matcher: Codex names its tools differently by version (Bash, exec_command, apply_patch)
    add_hooks(&mut hooks, bin, None);
    std::fs::write(&hooks_path, serde_json::to_string_pretty(&hooks)? + "\n")?;

    let cfg_path = dir.join("config.toml");
    let text = std::fs::read_to_string(&cfg_path).unwrap_or_default();
    let mut doc: toml::Table = text.parse().with_context(|| format!("{} is not valid TOML", cfg_path.display()))?;
    let want: toml::Value = toml::Value::Table(
        [
            ("command".to_string(), toml::Value::String(bin.to_string())),
            ("args".to_string(), toml::Value::Array(vec![toml::Value::String("mcp".into())])),
        ]
        .into_iter()
        .collect(),
    );
    let have = doc.get("mcp_servers").and_then(|m| m.get("adbox")).cloned();
    if have.is_none() {
        // append, so the human's comments and layout stay
        let mut t = text.clone();
        if !t.is_empty() && !t.ends_with('\n') {
            t.push('\n');
        }
        t.push_str(&format!(
            "\n[mcp_servers.adbox]\ncommand = {}\nargs = [\"mcp\"]\n",
            toml::Value::String(bin.into())
        ));
        std::fs::write(&cfg_path, t)?;
    } else if have.as_ref() != Some(&want) {
        doc.entry("mcp_servers")
            .or_insert_with(|| toml::Value::Table(Default::default()))
            .as_table_mut()
            .context("mcp_servers is not a table")?
            .insert("adbox".into(), want);
        std::fs::write(&cfg_path, toml::to_string(&doc)?)?;
    }
    Ok(json!({"agent": "codex", "hooks": hooks_path.display().to_string(), "mcp": cfg_path.display().to_string(),
              "next": "Trust the project in Codex, then review and enable the two adbox hooks with /hooks. \
                       Codex does not run an unreviewed hook, and adbox does not mark its own hooks as trusted."}))
}

const OPENCODE_PLUGIN: &str = include_str!("../assets/opencode-plugin.js");

/// OpenCode: a plugin in `.opencode/plugins/adbox.js` that feeds `tool.execute.before` to
/// `adbox hook pre-tool-use` (throwing blocks the tool) and `session.idle` to `adbox hook stop`
/// (a failed gate is sent back to the session as the next prompt), plus the MCP server in `opencode.json`.
fn install_opencode(root: &Path, bin: &str) -> Result<Value> {
    let pdir = root.join(".opencode/plugins");
    std::fs::create_dir_all(&pdir)?;
    let plugin = pdir.join("adbox.js");
    std::fs::write(&plugin, OPENCODE_PLUGIN.replace("__ADBOX_BIN__", &serde_json::to_string(bin)?))?;
    let cfg_path = root.join("opencode.json");
    let mut cfg = read_json(&cfg_path)?;
    if cfg.get("$schema").is_none() {
        cfg["$schema"] = json!("https://opencode.ai/config.json");
    }
    merge(&mut cfg, json!({"mcp": {"adbox": {"type": "local", "command": [bin, "mcp"], "enabled": true}}}));
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg)? + "\n")?;
    Ok(json!({"agent": "opencode", "plugin": plugin.display().to_string(), "mcp": cfg_path.display().to_string(),
              "hooks": ["tool.execute.before: adbox hook pre-tool-use", "session.idle: adbox hook stop"]}))
}

fn install_claude(root: &Path, bin: &str) -> Result<Value> {
    let settings_path = root.join(".claude/settings.json");
    std::fs::create_dir_all(root.join(".claude"))?;
    let mut settings: Value = std::fs::read_to_string(&settings_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));
    add_hooks(&mut settings, bin, Some("Bash|Write|Edit|MultiEdit|NotebookEdit"));
    std::fs::write(&settings_path, serde_json::to_string_pretty(&settings)? + "\n")?;

    let mcp_path = root.join(".mcp.json");
    let mut mcp: Value = std::fs::read_to_string(&mcp_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));
    merge(&mut mcp, json!({"mcpServers": {"adbox": {"command": bin, "args": ["mcp"]}}}));
    std::fs::write(&mcp_path, serde_json::to_string_pretty(&mcp)? + "\n")?;
    Ok(
        json!({"agent": "claude", "settings": settings_path.display().to_string(), "mcp": mcp_path.display().to_string(),
              "hooks": ["PreToolUse: adbox hook pre-tool-use", "Stop: adbox hook stop"]}),
    )
}
