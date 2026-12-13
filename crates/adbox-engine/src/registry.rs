//! One command registry. Every command is declared once (name, arguments, risk, who may call it);
//! the CLI subcommands and the MCP tools are generated from this list, so no interface can offer
//! something the others do not.

use crate::engine::{agent_env, Engine};
use crate::{approvals, fixloop, gate, init};
use adbox_core::{exit, Finding, RiskClass, Severity};
use adbox_policy::Decision;
use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Str,
    Bool,
    Int,
    /// Free JSON object.
    Json,
    /// Repeated string.
    List,
}

#[derive(Debug, Clone)]
pub struct ArgSpec {
    pub name: &'static str,
    pub kind: Kind,
    pub required: bool,
    pub help: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Cli,
    Mcp,
    Run,
    /// Local web panel / HTTP API on 127.0.0.1.
    Http,
}

pub struct Call<'a> {
    pub root: &'a Path,
    pub args: &'a Map<String, Value>,
    pub via: Via,
}

#[derive(Debug)]
pub struct Outcome {
    pub json: Value,
    pub exit: i32,
}

impl Outcome {
    fn ok(json: Value) -> Self {
        Self { json, exit: exit::CLEAN }
    }
    fn with(json: Value, exit: i32) -> Self {
        Self { json, exit }
    }
}

pub type Handler = fn(&Call) -> Result<Outcome>;

#[derive(Clone)]
pub struct CommandSpec {
    pub name: &'static str,
    pub summary: &'static str,
    pub risk: RiskClass,
    /// Agents may call it (CLI inside an agent, `run`, MCP).
    pub agent: bool,
    /// Part of the small MCP surface (seven tools).
    pub mcp: bool,
    pub args: Vec<ArgSpec>,
    pub handler: Handler,
}

const fn a(name: &'static str, kind: Kind, required: bool, help: &'static str) -> ArgSpec {
    ArgSpec { name, kind, required, help }
}

pub fn commands() -> Vec<CommandSpec> {
    use Kind::*;
    use RiskClass::*;
    let c =
        |name, summary, risk, agent, mcp, args, handler| CommandSpec { name, summary, risk, agent, mcp, args, handler };
    vec![
        c(
            "init",
            "Connect this repository: create .adbox/ (no project code is changed)",
            Low,
            true,
            false,
            vec![a("force", Bool, false, "overwrite existing .adbox files")],
            h_init,
        ),
        c(
            "agent_install",
            "Install hooks and the MCP server for a coding agent",
            Low,
            true,
            false,
            vec![
                a("agent", Str, false, "agent to configure: claude, codex or opencode"),
                a("bin", Str, false, "adbox binary path used in hooks"),
            ],
            h_agent_install,
        ),
        c(
            "status",
            "Findings by state and severity, gate verdict, approvals, project model",
            Low,
            true,
            true,
            vec![],
            h_status,
        ),
        c("next", "The most important open finding and how to fix it", Low, true, true, vec![], h_next),
        c(
            "explain",
            "Everything about one finding: evidence, fix plan, prevention, policy decision",
            Low,
            true,
            true,
            vec![a("id", Str, true, "finding id")],
            h_explain,
        ),
        c(
            "findings",
            "List findings (open by default)",
            Low,
            true,
            false,
            vec![a("module", Str, false, "only this module"), a("all", Bool, false, "include fixed findings")],
            h_findings,
        ),
        c(
            "scan",
            "Run module detectors and record findings (does not close anything)",
            Low,
            true,
            false,
            vec![a("module", Str, false, "only this module")],
            h_scan,
        ),
        c(
            "verify",
            "Re-run the check behind a finding; only this closes findings",
            Low,
            true,
            true,
            vec![a("id", Str, false, "finding id"), a("all", Bool, false, "re-verify every open finding")],
            h_verify,
        ),
        c(
            "gate",
            "Verdict: 0 clean, 1 open findings, 2 error, 3 human needed",
            Low,
            true,
            true,
            vec![a("recheck", Bool, false, "re-run every enabled module first; trust no stored state")],
            h_gate,
        ),
        c(
            "fix",
            "Fix loop: branch, change, boundaries, tests, test integrity, verify, commit (PR)",
            Medium,
            true,
            false,
            vec![
                a("id", Str, true, "finding id"),
                a("agent", Bool, false, "use the configured agent even if a deterministic plan exists"),
                a("pr", Bool, false, "push and open a PR with gh"),
                a("dry_run", Bool, false, "only print the plan"),
            ],
            h_fix,
        ),
        c(
            "prevent",
            "Propose a rule, test or hook so a finding does not come back",
            Low,
            true,
            false,
            vec![a("id", Str, true, "finding id")],
            h_prevent,
        ),
        c(
            "request_approval",
            "Ask a human to approve an action (merge, migration, waiver...)",
            Low,
            true,
            true,
            vec![
                a("action", Str, true, "e.g. merge.production, waiver, policy.change"),
                a("target", Str, true, "what it applies to"),
                a("reason", Str, true, "why"),
            ],
            h_request,
        ),
        c(
            "approve",
            "Human-only: sign protected .adbox files or an approval request",
            High,
            false,
            false,
            vec![
                a("protected", Bool, false, "sign the current protected files"),
                a("request", Str, false, "request id"),
            ],
            h_approve,
        ),
        c(
            "deny",
            "Human-only: deny an approval request",
            High,
            false,
            false,
            vec![a("request", Str, true, "request id")],
            h_deny,
        ),
        c(
            "approvals_check",
            "CI: protected files match their signed hashes",
            Low,
            true,
            false,
            vec![],
            h_approvals_check,
        ),
        c(
            "import_sarif",
            "Import SARIF from any scanner; findings absent from a newer import are closed",
            Low,
            true,
            false,
            vec![a("file", Str, true, "SARIF file"), a("module", Str, false, "module name (default import/<tool>)")],
            h_import,
        ),
        c(
            "check_package",
            "Check a package before install: exists, age, known malware",
            Low,
            true,
            false,
            vec![a("ecosystem", Str, true, "npm | PyPI | crates.io"), a("name", Str, true, "package name")],
            h_check_package,
        ),
        c(
            "audit",
            "Show or verify the hash-chained journal",
            Low,
            true,
            false,
            vec![a("verify", Bool, false, "verify the chain"), a("tail", Int, false, "last N entries (default 20)")],
            h_audit,
        ),
        c(
            "tools_pin",
            "Human-only: pin external tools by SHA-256 in .adbox/tools.lock",
            High,
            false,
            false,
            vec![a("tool", List, false, "tool name (repeatable); default: known engines")],
            h_tools_pin,
        ),
        c(
            "task_new",
            "Draft a task contract in .adbox/tasks/<id>.toml (counts once a human signs it)",
            Low,
            true,
            false,
            vec![
                a("id", Str, true, "task id, e.g. T-12"),
                a("title", Str, true, "short title"),
                a("goal", Str, false, "what the task must achieve"),
            ],
            h_task_new,
        ),
        c(
            "task_start",
            "Start working on a task: its signed contract becomes the definition of done",
            Low,
            true,
            false,
            vec![a("id", Str, true, "task id")],
            h_task_start,
        ),
        c(
            "task_stop",
            "Stop the active task (an agent may only stop it when the gate passes)",
            Low,
            true,
            false,
            vec![],
            h_task_stop,
        ),
        c("task_status", "The active task, its contract and what still fails", Low, true, false, vec![], h_task_status),
        c(
            "sbom",
            "Software bill of materials (CycloneDX 1.5 or SPDX 2.3) of every locked package",
            Low,
            true,
            false,
            vec![
                a("format", Str, false, "cyclonedx (default) or spdx"),
                a("out", Str, false, "file to write (default: sbom.cdx.json / sbom.spdx.json in the project)"),
            ],
            h_sbom,
        ),
        c("modules", "Module manifests: capabilities, permissions, rules", Low, true, false, vec![], h_modules),
        c(
            "memory",
            "Project memory (conventions, ADRs, lessons) as the block agents read; --write updates AGENTS.md / CLAUDE.md",
            Low,
            true,
            false,
            vec![a("write", Bool, false, "write the block into the instruction files")],
            h_memory,
        ),
        c(
            "memory_learn",
            "Draft a lesson from a finding: a pattern that must not return and/or a test that must pass (a human signs it)",
            Medium,
            true,
            false,
            vec![
                a("id", Str, true, "finding the lesson comes from"),
                a("pattern", Str, false, "regex that must not appear again"),
                a("paths", List, false, "globs the pattern applies to (repeatable)"),
                a("test", Str, false, "regression test command that must pass (split on spaces)"),
                a("message", Str, false, "the lesson in one sentence (default: the finding's title)"),
            ],
            h_memory_learn,
        ),
        c(
            "module_search",
            "List the modules of a registry, with publisher trust and installed versions",
            Low,
            true,
            false,
            vec![a("registry", Str, false, "registry directory or URL (default [registry] url)")],
            h_module_search,
        ),
        c(
            "module_add",
            "Install a third-party WASM module from a registry, with the modules it requires (a protected change: a human signs it)",
            Medium,
            true,
            false,
            vec![
                a("id", Str, true, "module id"),
                a("version", Str, false, "exact version (default newest)"),
                a("registry", Str, false, "registry directory or URL"),
            ],
            h_module_add,
        ),
        c(
            "module_update",
            "Update installed third-party modules to the newest signed version (a human signs it)",
            Medium,
            true,
            false,
            vec![a("id", Str, false, "only this module"), a("registry", Str, false, "registry directory or URL")],
            h_module_update,
        ),
        c(
            "module_remove",
            "Remove an installed third-party module (a human signs it)",
            Medium,
            true,
            false,
            vec![a("id", Str, true, "module id")],
            h_module_remove,
        ),
        c(
            "module_publish",
            "Publisher side: add a module binary to a registry directory and sign its entry",
            Low,
            true,
            false,
            vec![a("wasm", Str, true, "module .wasm file"), a("index", Str, true, "registry directory")],
            h_module_publish,
        ),
        c(
            "module",
            "Enable or disable modules in .adbox/config.toml (a protected change: a human signs it)",
            Medium,
            true,
            false,
            vec![
                a("enable", List, false, "module id to enable (repeatable)"),
                a("disable", List, false, "module id to disable (repeatable)"),
            ],
            h_module,
        ),
        c(
            "env_up",
            "Deploy a commit (default HEAD) to a test environment with telemetry to adbox; replaces what runs there",
            Medium,
            true,
            false,
            vec![
                a("name", Str, false, "environment in [delivery.envs] (default: the first)"),
                a("commit", Str, false, "commit or ref (default HEAD)"),
                a("gate", Bool, false, "release gate: refuse unless `adbox gate` passes"),
            ],
            h_env_up,
        ),
        c(
            "env_down",
            "Stop a test environment",
            Low,
            true,
            false,
            vec![a("name", Str, false, "environment")],
            h_env_down,
        ),
        c("env_status", "Test environments: running commit, port, history", Low, true, false, vec![], h_env_status),
        c(
            "env_rollback",
            "Redeploy the commit an environment ran before the current one",
            Medium,
            true,
            false,
            vec![a("name", Str, false, "environment")],
            h_env_rollback,
        ),
        c(
            "kill",
            "Kill switch: stop sandboxed agent sessions and everything they started; their proxy refuses from then on",
            Low,
            true,
            false,
            vec![a("session", Str, false, "session id (default: every live session of this project)")],
            h_kill,
        ),
        c(
            "budget",
            "Agent session budgets: the limits in policy.toml [budget] and what each session has used",
            Low,
            true,
            false,
            vec![],
            h_budget,
        ),
        c(
            "budget_reset",
            "Human-only: give an agent session that ran out of budget a fresh one",
            High,
            false,
            false,
            vec![a("session", Str, false, "session id (default: every session)")],
            h_budget_reset,
        ),
        c(
            "sessions",
            "Live sandbox sessions of this project: id, pid, command, grants",
            Low,
            true,
            false,
            vec![],
            h_sessions,
        ),
        c(
            "run",
            "Run any agent-allowed command by name (keeps the MCP surface small)",
            Low,
            true,
            true,
            vec![
                a("command", Str, true, "command name, e.g. scan, fix, prevent, check_package"),
                a("args", Json, false, "arguments object"),
            ],
            h_run,
        ),
    ]
}

pub fn find(name: &str) -> Option<CommandSpec> {
    let n = name.replace('-', "_");
    commands().into_iter().find(|c| c.name == n)
}

/// JSON Schema of a command's arguments (used for MCP tools).
pub fn input_schema(c: &CommandSpec) -> Value {
    let mut props = Map::new();
    let mut required = vec![];
    for a in &c.args {
        let t = match a.kind {
            Kind::Str => json!({"type": "string", "description": a.help}),
            Kind::Bool => json!({"type": "boolean", "description": a.help}),
            Kind::Int => json!({"type": "integer", "description": a.help}),
            Kind::Json => json!({"type": "object", "description": a.help}),
            Kind::List => json!({"type": "array", "items": {"type": "string"}, "description": a.help}),
        };
        props.insert(a.name.into(), t);
        if a.required {
            required.push(a.name);
        }
    }
    json!({"type": "object", "properties": props, "required": required, "additionalProperties": false})
}

/// Run a command. Errors become `{ok: false, error}` with exit 2.
/// Inside `adbox sandbox` the CLI, MCP server and hooks hold no state and no keys: they forward to the
/// trusted adbox outside the sandbox (`ADBOX_REMOTE`, `ADBOX_TOKEN`), which runs the command.
pub fn remote() -> Option<(String, String)> {
    let url = std::env::var("ADBOX_REMOTE").ok().filter(|s| !s.is_empty())?;
    Some((url, std::env::var("ADBOX_TOKEN").unwrap_or_default()))
}

/// POST a JSON body to the trusted side. Returns the HTTP status and the JSON answer.
pub fn forward(path: &str, body: &Value) -> Result<(u16, Value)> {
    let (url, token) = remote().context("ADBOX_REMOTE is not set")?;
    let r = ureq::post(&format!("{}{path}", url.trim_end_matches('/')))
        .set("Authorization", &format!("Bearer {token}"))
        .set("Content-Type", "application/json")
        .timeout(std::time::Duration::from_secs(6 * 3600))
        .send_string(&body.to_string());
    match r {
        Ok(r) => Ok((r.status(), r.into_json().unwrap_or(Value::Null))),
        Err(ureq::Error::Status(code, r)) => Ok((code, r.into_json().unwrap_or(Value::Null))),
        Err(e) => bail!("the trusted adbox at {url} is unreachable: {e}"),
    }
}

fn dispatch_remote(name: &str, args: &Map<String, Value>) -> Outcome {
    let (name, args) = match (name, args.get("command").and_then(|v| v.as_str())) {
        ("run", Some(inner)) => {
            (inner.replace('-', "_"), args.get("args").and_then(|v| v.as_object()).cloned().unwrap_or_default())
        }
        _ => (name.to_string(), args.clone()),
    };
    match forward(&format!("/api/{name}"), &Value::Object(args)) {
        Ok((_, v)) if v.get("exit_code").is_some() => Outcome::with(
            v.get("result").cloned().unwrap_or(Value::Null),
            v["exit_code"].as_i64().unwrap_or(exit::ERROR as i64) as i32,
        ),
        Ok((code, v)) => Outcome::with(
            json!({"ok": false, "error": v.get("error").cloned().unwrap_or(json!(format!("HTTP {code}")))}),
            exit::ERROR,
        ),
        Err(e) => Outcome::with(json!({"ok": false, "error": format!("{e:#}")}), exit::ERROR),
    }
}

/// Paths given to a command that the trusted side runs for a remote caller must stay in the project
/// (and out of `.adbox/`): otherwise the sandboxed agent could have adbox write `~/.bashrc` for it.
fn project_path(c: &Call, root: &Path, p: &str, must_exist: bool) -> Result<PathBuf> {
    let path = PathBuf::from(p);
    let path = if path.is_absolute() { path } else { root.join(path) };
    if c.via != Via::Http {
        return Ok(path);
    }
    let probe = if must_exist { path.clone() } else { path.parent().map(Path::to_path_buf).unwrap_or_default() };
    let real = std::fs::canonicalize(&probe).with_context(|| format!("no such path {}", probe.display()))?;
    let root = std::fs::canonicalize(root)?;
    if !real.starts_with(&root) || real.starts_with(root.join(crate::engine::DIR)) {
        bail!("{} is outside the project (or inside .adbox/): refused for a remote caller", path.display());
    }
    if !must_exist && std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
        bail!("{} is a symlink: refused for a remote caller", path.display());
    }
    Ok(if must_exist { real } else { real.join(path.file_name().unwrap_or_default()) })
}

pub fn dispatch(name: &str, root: &Path, args: &Map<String, Value>, via: Via) -> Outcome {
    if via != Via::Http && remote().is_some() {
        return dispatch_remote(name, args);
    }
    let res = (|| -> Result<Outcome> {
        let spec = find(name).with_context(|| format!("unknown command {name}"))?;
        if !spec.agent && (via != Via::Cli || agent_env().is_some()) {
            let msg = format!("{} is human-only", spec.name.replace('_', "-"));
            if let Some(e) = Engine::find_root(root).and_then(|r| Engine::open(&r).ok()) {
                e.audit(
                    "approval.refused",
                    json!({"command": spec.name, "via": format!("{via:?}"), "agent_env": agent_env()}),
                );
            }
            bail!(msg);
        }
        for a in &spec.args {
            if a.required && !args.contains_key(a.name) {
                bail!("missing argument --{}", a.name.replace('_', "-"));
            }
        }
        for k in args.keys() {
            if !spec.args.iter().any(|a| a.name == k) {
                bail!("unknown argument {k}");
            }
        }
        (spec.handler)(&Call { root, args, via })
    })();
    res.unwrap_or_else(|e| Outcome::with(json!({"ok": false, "error": format!("{e:#}")}), exit::ERROR))
}

// ---------- helpers ----------

fn engine(c: &Call) -> Result<Engine> {
    let root = Engine::find_root(c.root)
        .with_context(|| format!("no .adbox/ in {} or its parents: run `adbox init`", c.root.display()))?;
    Engine::open(&root)
}

fn s<'a>(c: &'a Call, k: &str) -> Option<&'a str> {
    c.args.get(k).and_then(|v| v.as_str())
}

fn b(c: &Call, k: &str) -> bool {
    c.args.get(k).and_then(|v| v.as_bool()).unwrap_or(false)
}

fn finding(e: &Engine, id: &str) -> Result<Finding> {
    e.store.get(id)?.with_context(|| format!("no finding {id}"))
}

fn decision_str(d: Decision) -> &'static str {
    match d {
        Decision::Ignore => "ignore",
        Decision::Shadow => "shadow",
        Decision::Block => "block",
        Decision::Ask => "ask",
    }
}

// ---------- handlers ----------

fn h_init(c: &Call) -> Result<Outcome> {
    Ok(Outcome::ok(init::init(c.root, b(c, "force"))?))
}

fn h_agent_install(c: &Call) -> Result<Outcome> {
    let root = Engine::find_root(c.root).unwrap_or_else(|| c.root.to_path_buf());
    let bin = match s(c, "bin") {
        Some(b) => b.to_string(),
        None => std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "adbox".into()),
    };
    Ok(Outcome::ok(init::agent_install(&root, s(c, "agent").unwrap_or("claude"), &bin)?))
}

fn h_status(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let all = e.store.findings()?;
    let mut by_sev: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_module: BTreeMap<String, usize> = BTreeMap::new();
    let mut open = 0;
    let mut disabled = 0;
    for f in all.iter().filter(|f| f.is_open()) {
        if !e.counts(f) {
            disabled += 1;
            continue;
        }
        open += 1;
        *by_sev.entry(f.severity.as_str()).or_default() += 1;
        *by_module.entry(f.module.clone()).or_default() += 1;
    }
    let g = gate::gate(&e)?;
    Ok(Outcome::ok(json!({
        "root": e.root.display().to_string(),
        "findings": {"open": open, "disabled": disabled, "fixed": all.iter().filter(|f| !f.is_open()).count(), "by_severity": by_sev, "by_module": by_module},
        "gate": {"verdict": g.verdict, "exit_code": g.exit_code, "blocking": g.blocking.len(), "would_block": g.would_block.len(),
                  "ask": g.ask.len(), "waived": g.waived.len()},
        "protected_approved": g.protected.approved,
        "pending_approvals": g.pending_approvals.len(),
        "project": e.project,
        "modules": e.config.modules.enabled,
        "modules_disabled": e.modules.iter().map(|m| m.manifest().id).filter(|id| !e.is_enabled(id)).collect::<Vec<_>>(),
    })))
}

fn h_next(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    // a closure the journal does not back is not a closure
    let unproven = e.proof_check()?.unproven_closures;
    let today = adbox_core::today();
    let mut cands: Vec<(u8, Severity, Finding)> = e
        .store
        .findings()?
        .into_iter()
        .filter(|f| {
            (f.is_open() || unproven.contains(&f.id)) && e.counts(f) && e.waivers.active_for(f, &today).is_none()
        })
        .filter_map(|f| {
            let rank = match e.policy.decide(&f) {
                Decision::Block => 0,
                Decision::Ask => 1,
                Decision::Shadow => 2,
                Decision::Ignore => return None,
            };
            Some((rank, f.severity, f))
        })
        .collect();
    cands.sort_by(|x, y| x.0.cmp(&y.0).then(y.1.cmp(&x.1)));
    let Some((_, _, f)) = cands.into_iter().next() else {
        return Ok(Outcome::ok(
            json!({"next": null, "message": "no open findings that policy reports; run `adbox gate`"}),
        ));
    };
    let plan = e.module(&f.module).and_then(|m| m.plan_fix(&e.ctx(&f.module), &f).ok());
    Ok(Outcome::ok(json!({
        "next": f,
        "decision": decision_str(e.policy.decide(&f)),
        "plan": plan,
        "commands": [format!("adbox fix --id {}", f.id), format!("adbox explain --id {}", f.id), f.verify],
    })))
}

fn h_explain(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let f = finding(&e, s(c, "id").unwrap())?;
    let (plan, prevention) = match e.module(&f.module) {
        Some(m) => {
            let ctx = e.ctx(&f.module);
            (m.plan_fix(&ctx, &f).ok(), m.prevent(&ctx, &f).ok())
        }
        None => (None, None),
    };
    let waiver = e.waivers.active_for(&f, &adbox_core::today()).cloned();
    let (mode, min) = e.policy.rule_cfg(&f.module, &f.rule);
    Ok(Outcome::ok(json!({
        "decision": if e.counts(&f) { decision_str(e.policy.decide(&f)) } else { "disabled" },
        "finding": f,
        "policy": {"mode": mode, "min_severity": min}, "waiver": waiver,
        "attempts": e.store.counter("attempts", &f.id)?, "plan": plan, "prevention": prevention,
    })))
}

fn h_findings(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let list: Vec<Value> = e
        .store
        .findings()?
        .into_iter()
        .filter(|f| b(c, "all") || f.is_open())
        .filter(|f| s(c, "module").is_none_or(|m| f.module == m))
        .map(|f| {
            let d = if e.counts(&f) { decision_str(e.policy.decide(&f)) } else { "disabled" };
            let mut v = serde_json::to_value(&f).unwrap_or_default();
            v["decision"] = json!(d);
            v
        })
        .collect();
    Ok(Outcome::ok(json!({"count": list.len(), "findings": list})))
}

fn h_scan(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let only = s(c, "module");
    let mut report = Map::new();
    let mut errors = 0;
    for m in e.enabled() {
        let id = m.manifest().id;
        if only.is_some_and(|o| o != id) {
            continue;
        }
        match m.detect(&e.ctx(&id)) {
            Ok(found) => {
                let n = found.len();
                let rep = e.merge(&id, found)?;
                e.audit("scan", json!({"module": id, "found": n, "new": rep.new.len()}));
                report.insert(id, json!({"found": n, "merge": rep}));
            }
            Err(err) => {
                errors += 1;
                e.audit("scan.error", json!({"module": id, "error": err.to_string()}));
                report.insert(id, json!({"error": format!("{err:#}")}));
            }
        }
    }
    if let Some(o) = only {
        if !report.contains_key(o) {
            bail!("module {o} is not enabled");
        }
    }
    let code = if errors > 0 { exit::ERROR } else { exit::CLEAN };
    Ok(Outcome::with(json!({"scan": report, "next": "adbox gate"}), code))
}

fn h_verify(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let ids: Vec<String> = match (s(c, "id"), b(c, "all")) {
        (Some(id), _) => vec![id.to_string()],
        (None, true) => e.store.findings()?.into_iter().filter(|f| f.is_open()).map(|f| f.id).collect(),
        (None, false) => bail!("give --id <finding> or --all"),
    };
    // one detect per module, reused for all its findings
    let mut cache: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut results = vec![];
    let mut still = 0;
    for id in ids {
        let f = finding(&e, &id)?;
        let Some(m) = e.module(&f.module) else {
            results.push(json!({"id": id, "error": e.unavailable(&f.module)}));
            still += 1;
            continue;
        };
        let (present, summary) = if !m.verify_by_detect() {
            let v = m.verify(&e.ctx(&f.module), &f)?;
            (v.still_present, v.evidence.summary)
        } else {
            let present = if let Some(ids) = cache.get(&f.module) {
                ids.contains(&f.id)
            } else {
                let found = m.detect(&e.ctx(&f.module))?;
                let ids: Vec<String> = found.iter().map(|x| x.id.clone()).collect();
                let p = ids.contains(&f.id);
                cache.insert(f.module.clone(), ids);
                p
            };
            (present, format!("{} re-ran its check: {}", f.module, if present { "still present" } else { "gone" }))
        };
        let ev = adbox_core::Evidence::new("verify", summary);
        e.audit("verify", json!({"id": id, "still_present": present}));
        if present {
            let after = e.keep_open(&id, ev)?;
            still += 1;
            results.push(json!({"id": id, "status": after.status, "still_present": true}));
        } else {
            let out = e.close(&id, ev, &format!("verify:{}", f.module))?;
            if !out.closed {
                still += 1;
            }
            let status = if out.closed { "fixed" } else { "open" };
            results.push(json!({"id": id, "status": status, "still_present": false, "closed": out.closed,
                                "reason": out.reason, "tests": out.tests}));
        }
    }
    Ok(Outcome::with(json!({"verified": results}), if still > 0 { exit::FINDINGS } else { exit::CLEAN }))
}

fn h_gate(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    if b(c, "recheck") {
        for m in e.enabled() {
            let id = m.manifest().id;
            let found = m.detect(&e.ctx(&id)).with_context(|| format!("recheck: {id}"))?;
            e.merge(&id, found)?;
        }
        e.restore_vanished()?;
        e.audit("gate.recheck", json!({"modules": e.config.modules.enabled}));
    }
    let g = gate::gate(&e)?;
    e.audit("gate", json!({"verdict": g.verdict, "exit": g.exit_code, "blocking": g.blocking.len()}));
    let code = g.exit_code;
    Ok(Outcome::with(serde_json::to_value(g)?, code))
}

fn h_fix(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let o = fixloop::FixOpts { agent: b(c, "agent"), pr: b(c, "pr"), dry_run: b(c, "dry_run") };
    let (json, code) = fixloop::fix(&e, s(c, "id").unwrap(), &o)?;
    Ok(Outcome::with(json, code))
}

fn h_prevent(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let f = finding(&e, s(c, "id").unwrap())?;
    let m = e.module(&f.module).with_context(|| e.unavailable(&f.module))?;
    Ok(Outcome::ok(json!({"finding": f.id, "prevention": m.prevent(&e.ctx(&f.module), &f)?})))
}

fn h_request(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let r = approvals::request(&e, s(c, "action").unwrap(), s(c, "target").unwrap(), s(c, "reason").unwrap(), None)?;
    let code = if r.status == "pending" { exit::HUMAN } else { exit::CLEAN };
    Ok(Outcome::with(
        json!({"request": r, "note": if code == exit::HUMAN {
            "waiting for a human: `adbox approve --request <id>` in their terminal"
        } else {
            "policy lets the agent do this action; recorded"
        }}),
        code,
    ))
}

fn h_approve(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    if b(c, "protected") {
        let r = approvals::approve_protected(&e)?;
        e.audit("approval.protected", r.clone());
        return Ok(Outcome::ok(r));
    }
    let id = s(c, "request").context("give --protected or --request <id>")?;
    Ok(Outcome::ok(approvals::decide(&e, id, true)?))
}

fn h_deny(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    Ok(Outcome::ok(approvals::decide(&e, s(c, "request").unwrap(), false)?))
}

fn h_approvals_check(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let r = approvals::check(&e.dir)?;
    let ok = r["ok"].as_bool().unwrap_or(false);
    Ok(Outcome::with(r, if ok { exit::CLEAN } else { exit::FINDINGS }))
}

fn h_import(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let file = project_path(c, &e.root, s(c, "file").unwrap(), true)?;
    let sarif: Value =
        serde_json::from_str(&std::fs::read_to_string(&file).with_context(|| format!("read {}", file.display()))?)?;
    let mut out = vec![];
    for (module, found) in adbox_modules::sarif::parse(&sarif, s(c, "module")) {
        let n = found.len();
        let rep = e.merge(&module, found)?;
        // a newer report from the same tool is a re-run of the check: what it no longer reports is closed
        let mut closed = vec![];
        let mut kept = vec![];
        for id in &rep.not_seen {
            let ev = adbox_core::Evidence::new("sarif", format!("absent from {}", file.display()));
            if e.close(id, ev, "sarif")?.closed {
                closed.push(id.clone());
            } else {
                kept.push(id.clone());
            }
        }
        e.audit("import_sarif", json!({"module": module, "found": n, "closed": closed.len()}));
        out.push(json!({"module": module, "found": n, "new": rep.new, "closed": closed, "kept_open_tests_fail": kept}));
    }
    Ok(Outcome::ok(json!({"imported": out})))
}

fn h_check_package(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let min = e.config.section("supply-chain").get("min_package_age_days").and_then(|v| v.as_i64()).unwrap_or(7);
    let v = adbox_modules::pkgcheck::check(
        &adbox_modules::pkgcheck::Http,
        s(c, "ecosystem").unwrap(),
        s(c, "name").unwrap(),
        min,
    )?;
    e.audit("package.checked", serde_json::to_value(&v)?);
    let code = if v.decision == "block" { exit::FINDINGS } else { exit::CLEAN };
    Ok(Outcome::with(serde_json::to_value(v)?, code))
}

fn h_audit(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    if b(c, "verify") {
        let r = e.store.verify_audit()?;
        let code = if r.ok { exit::CLEAN } else { exit::FINDINGS };
        return Ok(Outcome::with(serde_json::to_value(r)?, code));
    }
    let n = c.args.get("tail").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
    Ok(Outcome::ok(json!({"entries": e.store.audit_entries(n)?})))
}

fn h_tools_pin(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    approvals::human_guard(Some(&e), "tools-pin")?;
    let tools: Vec<String> = match c.args.get("tool").and_then(|v| v.as_array()) {
        Some(a) if !a.is_empty() => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        _ => vec!["osv-scanner".into(), "betterleaks".into(), "gitleaks".into()],
    };
    let path = e.dir.join("tools.lock");
    let mut lock = adbox_runner::ToolsLock::load(&path)?;
    let mut pinned = Map::new();
    for t in tools {
        if let Ok(p) = adbox_runner::pin(&t) {
            pinned.insert(t.clone(), json!(p.sha256));
            lock.tools.insert(t, p);
        }
    }
    lock.save(&path)?;
    e.audit("tools.pinned", Value::Object(pinned.clone()));
    Ok(Outcome::ok(json!({"pinned": pinned, "next": "adbox approve --protected"})))
}

fn h_modules(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let ms: Vec<Value> = e
        .modules
        .iter()
        .map(|m| {
            let man = m.manifest();
            let kind = if crate::extmod::load_lock(&e.dir).modules.iter().any(|l| l.id == man.id) {
                "wasm"
            } else {
                "builtin"
            };
            json!({"enabled": e.config.modules.enabled.contains(&man.id), "kind": kind, "manifest": man})
        })
        .collect();
    Ok(Outcome::ok(json!({"modules": ms, "errors": e.module_errors})))
}

fn h_memory(c: &Call) -> Result<Outcome> {
    use adbox_modules::project_memory as pm;
    let e = engine(c)?;
    let cfg = e.config.section(pm::MODULE);
    if c.args.get("write").and_then(|v| v.as_bool()).unwrap_or(false) {
        let changed = pm::write(&e.root, &e.dir, &cfg)?;
        e.audit("memory.written", json!({"files": changed}));
        return Ok(Outcome::ok(json!({"written": changed, "files": pm::targets(&e.root, &cfg)})));
    }
    Ok(Outcome::ok(json!({"block": pm::render(&e.root, &e.dir)?, "files": pm::targets(&e.root, &cfg),
        "lessons": pm::load_lessons(&e.dir)?.lessons, "adrs": pm::adrs(&e.root)})))
}

fn h_memory_learn(c: &Call) -> Result<Outcome> {
    use adbox_modules::project_memory as pm;
    let e = engine(c)?;
    let id = s(c, "id").unwrap();
    let f = e.store.get(id)?.with_context(|| format!("no finding {id}"))?;
    let pattern = s(c, "pattern").unwrap_or("").to_string();
    if !pattern.is_empty() {
        regex::Regex::new(&pattern).context("--pattern is not a valid regex")?;
    }
    let test: Vec<String> = s(c, "test").map(|t| t.split_whitespace().map(String::from).collect()).unwrap_or_default();
    if pattern.is_empty() && test.is_empty() {
        bail!("a lesson needs --pattern (what must not come back) and/or --test (what must pass)");
    }
    let paths: Vec<String> = c
        .args
        .get("paths")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let mut l = pm::load_lessons(&e.dir)?;
    let n = l.lessons.len() + 1;
    let lesson = pm::Lesson {
        id: format!("L-{n}"),
        message: s(c, "message").map(str::to_string).unwrap_or_else(|| f.title.clone()),
        from: f.id.clone(),
        rule: format!("{}/{}", f.module, f.rule),
        pattern,
        paths,
        test,
    };
    l.lessons.push(lesson.clone());
    std::fs::create_dir_all(e.dir.join("memory"))?;
    std::fs::write(
        pm::lessons_path(&e.dir),
        format!(
            "# Lessons the project learned. Protected: a human signs every change.\n{}",
            toml::to_string_pretty(&l)?
        ),
    )?;
    e.audit("memory.lesson_drafted", json!({"lesson": lesson.id, "from": f.id}));
    Ok(Outcome::with(
        json!({"lesson": lesson, "next": "a human reviews .adbox/memory/lessons.toml and runs `adbox approve --protected`; then `adbox memory --write`"}),
        exit::HUMAN,
    ))
}

fn h_module_search(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    Ok(Outcome::ok(crate::extmod::search(&e, s(c, "registry"))?))
}

fn h_module_add(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let r = crate::extmod::add(&e, s(c, "id").unwrap(), s(c, "version"), s(c, "registry"))?;
    Ok(Outcome::with(r, exit::HUMAN))
}

fn h_module_update(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let r = crate::extmod::update(&e, s(c, "id"), s(c, "registry"))?;
    let code = if r["updated"].as_array().is_some_and(|a| !a.is_empty()) { exit::HUMAN } else { exit::CLEAN };
    Ok(Outcome::with(r, code))
}

fn h_module_remove(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    Ok(Outcome::with(crate::extmod::remove(&e, s(c, "id").unwrap())?, exit::HUMAN))
}

fn h_module_publish(c: &Call) -> Result<Outcome> {
    let r = crate::extmod::publish(Path::new(s(c, "wasm").unwrap()), Path::new(s(c, "index").unwrap()))?;
    Ok(Outcome::ok(r))
}

fn task_id_ok(id: &str) -> Result<()> {
    anyhow::ensure!(
        !id.is_empty() && id.len() <= 64 && id.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_'),
        "task id may use letters, digits, - and _ (max 64)"
    );
    Ok(())
}

fn h_task_new(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let id = s(c, "id").unwrap();
    task_id_ok(id)?;
    let dir = e.dir.join("tasks");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{id}.toml"));
    if path.exists() {
        bail!("{} exists; edit it (a human) instead", path.display());
    }
    std::fs::write(&path, adbox_modules::task_contract::draft(s(c, "title").unwrap(), s(c, "goal").unwrap_or("")))?;
    e.audit("task.drafted", json!({"id": id}));
    Ok(Outcome::with(
        json!({"file": path.display().to_string(),
               "next": "a human fills in criteria and scope, then runs `adbox approve --protected`; then `adbox task-start --id`"}),
        exit::HUMAN,
    ))
}

fn h_task_start(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let id = s(c, "id").unwrap();
    task_id_ok(id)?;
    let path = e.dir.join("tasks").join(format!("{id}.toml"));
    let contract = adbox_modules::task_contract::Contract::load(&path)?;
    let st = approvals::protected_status(&e.dir)?;
    let rel = format!("tasks/{id}.toml");
    if !st.approved && (st.changed.contains(&rel) || st.changed.is_empty()) {
        return Ok(Outcome::with(
            json!({"started": false, "reason": format!("{rel} is not signed: a human runs `adbox approve --protected` first")}),
            exit::HUMAN,
        ));
    }
    let base = adbox_runner::git(&e.root, &["rev-parse", "HEAD"])
        .map(|s| s.trim().to_string())
        .context("task-start needs a git repository with a commit")?;
    let state = json!({"id": id, "base": base, "started_at": adbox_core::now()});
    e.store.write_json("task.json", &state)?;
    e.audit("task.started", state.clone());
    Ok(Outcome::ok(json!({"started": true, "task": state, "contract": contract})))
}

fn h_task_stop(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let Some((id, _, _)) = e.active_task() else {
        return Ok(Outcome::ok(json!({"stopped": false, "reason": "no active task"})));
    };
    if c.via != Via::Cli || agent_env().is_some() {
        let g = gate::gate(&e)?;
        if g.exit_code != exit::CLEAN {
            return Ok(Outcome::with(
                json!({"stopped": false, "reason": format!("the gate answers {}: an agent may stop task {id} only when it passes", g.exit_code)}),
                g.exit_code,
            ));
        }
    }
    e.store.write_json("task.json", &json!({}))?;
    e.audit("task.stopped", json!({"id": id}));
    Ok(Outcome::ok(json!({"stopped": true, "id": id})))
}

fn h_task_status(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let Some((id, base, contract)) = e.active_task() else {
        return Ok(Outcome::ok(json!({"active": null})));
    };
    let open: Vec<Value> = e
        .store
        .findings()?
        .into_iter()
        .filter(|f| f.is_open() && f.data["task"].as_str() == Some(id.as_str()))
        .map(|f| json!({"id": f.id, "rule": f.rule, "title": f.title}))
        .collect();
    Ok(Outcome::ok(json!({"active": id, "base": base, "contract": contract, "open": open})))
}

fn h_sbom(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let format = s(c, "format").unwrap_or("cyclonedx");
    let default = if format.starts_with("spdx") { "sbom.spdx.json" } else { "sbom.cdx.json" };
    let out = project_path(c, &e.root, s(c, "out").unwrap_or(default), false)?;
    let doc = adbox_modules::supply_chain::sbom(&e.ctx("supply-chain"), format)?;
    std::fs::write(&out, serde_json::to_string_pretty(&doc)? + "\n")?;
    let components =
        doc.get("components").or_else(|| doc.get("packages")).and_then(|v| v.as_array()).map_or(0, |a| a.len());
    let vulns = doc.get("vulnerabilities").and_then(|v| v.as_array()).map_or(0, |a| a.len());
    e.audit("sbom", json!({"format": format, "file": out.display().to_string(), "components": components}));
    Ok(Outcome::ok(json!({"file": out.display().to_string(), "format": format, "components": components,
                          "vulnerabilities": vulns})))
}

fn h_module(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let list = |k: &str| -> Vec<String> {
        c.args
            .get(k)
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default()
    };
    let (on, off) = (list("enable"), list("disable"));
    if on.is_empty() && off.is_empty() {
        bail!("give --enable <module> and/or --disable <module>");
    }
    let known: Vec<String> = e.modules.iter().map(|m| m.manifest().id).collect();
    for id in on.iter().chain(&off) {
        if !known.contains(id) {
            bail!("unknown module {id}; known: {}", known.join(", "));
        }
        if on.contains(id) && off.contains(id) {
            bail!("{id} is both enabled and disabled");
        }
    }
    let before = e.config.modules.enabled.clone();
    // keep the built-in order so the file does not churn
    let after: Vec<String> =
        known.iter().filter(|id| on.contains(id) || (before.contains(id) && !off.contains(id))).cloned().collect();
    if after == before {
        return Ok(Outcome::ok(json!({"enabled": after, "changed": false})));
    }
    crate::config::write_enabled(&e.dir.join("config.toml"), &after)?;
    e.audit("modules.changed", json!({"before": before, "after": after}));
    let e = Engine::open(&e.root)?;
    let g = gate::gate(&e)?;
    Ok(Outcome::with(
        json!({"enabled": after, "changed": true, "disabled": known.iter().filter(|id| !after.contains(id)).collect::<Vec<_>>(),
               "protected_approved": g.protected.approved,
               "next": "config.toml is protected: the gate answers 3 until a human runs `adbox approve --protected`"}),
        g.exit_code.max(if g.protected.approved { exit::CLEAN } else { exit::HUMAN }),
    ))
}

fn h_run(c: &Call) -> Result<Outcome> {
    let name = s(c, "command").unwrap();
    let spec = find(name).with_context(|| format!("unknown command {name}"))?;
    if spec.name == "run" {
        bail!("run cannot call run");
    }
    if !spec.agent {
        bail!("{} is human-only", spec.name);
    }
    let args = match c.args.get("args") {
        Some(Value::Object(m)) => m.clone(),
        None | Some(Value::Null) => Map::new(),
        Some(_) => bail!("args must be an object"),
    };
    Ok(dispatch(spec.name, c.root, &args, Via::Run))
}

fn h_env_up(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    if b(c, "gate") {
        let g = gate::gate(&e)?;
        if g.exit_code != exit::CLEAN {
            e.audit("env.gate_refused", json!({"env": s(c, "name"), "verdict": g.verdict}));
            return Ok(Outcome::with(
                json!({"ok": false, "error": format!("release gate: {} ({} blocking)", g.verdict, g.blocking.len()), "gate": g}),
                g.exit_code,
            ));
        }
    }
    Ok(Outcome::ok(crate::envs::up(&e, s(c, "name"), s(c, "commit"), "deploy")?))
}

fn h_env_down(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    Ok(Outcome::ok(crate::envs::down(&e, s(c, "name"))?))
}

fn h_env_status(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    Ok(Outcome::ok(crate::envs::status(&e)?))
}

fn h_env_rollback(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    Ok(Outcome::ok(crate::envs::rollback(&e, s(c, "name"))?))
}

fn h_kill(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    let killed = adbox_sandbox::kill(e.store.state_dir(), s(c, "session"))?;
    e.audit("sandbox.killed", json!({"sessions": killed, "via": format!("{:?}", c.via)}));
    Ok(Outcome::ok(json!({"killed": killed})))
}

fn h_budget(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    Ok(Outcome::ok(crate::budget::status(&e)))
}

fn h_budget_reset(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    Ok(Outcome::ok(crate::budget::reset(&e, s(c, "session"))?))
}

fn h_sessions(c: &Call) -> Result<Outcome> {
    let e = engine(c)?;
    Ok(Outcome::ok(json!({"sessions": adbox_sandbox::sessions(e.store.state_dir())})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_surface_is_the_seven_tools() {
        let mut names: Vec<&str> = commands().iter().filter(|c| c.mcp).map(|c| c.name).collect();
        names.sort();
        assert_eq!(names, ["explain", "gate", "next", "request_approval", "run", "status", "verify"]);
    }

    #[test]
    fn human_only_commands_are_not_reachable_through_run() {
        let d = tempfile::tempdir().unwrap();
        let mut args = Map::new();
        args.insert("command".into(), json!("approve"));
        let o = dispatch("run", d.path(), &args, Via::Mcp);
        assert_eq!(o.exit, exit::ERROR);
        assert!(o.json["error"].as_str().unwrap().contains("human-only"));
        let o = dispatch("approve", d.path(), &Map::new(), Via::Mcp);
        assert!(o.json["error"].as_str().unwrap().contains("human-only"));
    }

    #[test]
    fn unknown_arguments_are_errors() {
        let d = tempfile::tempdir().unwrap();
        let mut args = Map::new();
        args.insert("bogus".into(), json!(1));
        let o = dispatch("gate", d.path(), &args, Via::Mcp);
        assert_eq!(o.exit, exit::ERROR);
        assert!(o.json["error"].as_str().unwrap().contains("unknown argument"));
    }
}
