//! Agent Guard: the coding agent's own environment. Is the sandbox there, and does it hold?
//!
//! `detect` starts a throwaway sandbox session with this project's `[sandbox]` settings and runs the
//! red-team probes inside it (`adbox sandbox-probe`): read the home secrets, the signing key and
//! adbox's state; write outside the project; connect past the proxy; UDP; a host off the allow-list;
//! the trusted side's memory and environment; io_uring; credentials in the environment; system sockets.
//! Every probe that gets through is a high finding. So are a machine that cannot sandbox at all, a
//! state directory the agent could write, and a `[sandbox]` grant that exposes a secret.
//!
//! Two static reviews run first, even where the sandbox cannot: the agent's own configuration
//! (`agent_config`) and the lines the branch adds, read for backdoor shapes (`malicious`).

use adbox_core::*;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

pub struct AgentGuard;
pub const MODULE: &str = "agent-guard";

fn exe() -> Result<PathBuf> {
    match std::env::var_os("ADBOX_EXE") {
        Some(p) => Ok(PathBuf::from(p)),
        None => std::env::current_exe().context("current exe"),
    }
}

fn finding(rule: &str, title: impl Into<String>, msg: impl Into<String>, data: Value) -> Finding {
    Finding::new(MODULE, rule, Severity::High, title, rule).with_message(msg).with_data(data)
}

impl Module for AgentGuard {
    fn manifest(&self) -> Manifest {
        Manifest {
            id: MODULE.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            summary: "The coding agent's sandbox: escape probes, egress, secrets, state outside reach".into(),
            provides: vec!["sandbox-proof".into()],
            requires: vec!["linux-landlock".into()],
            permissions: Permissions { paths: vec![".".into()], hosts: vec![], tools: vec![] },
            rules: vec![
                "sandbox-unavailable".into(),
                "state-in-project".into(),
                "grant-exposes-secret".into(),
                "escape/<probe>".into(),
            ]
            .into_iter()
            .chain(crate::agent_config::RULES.iter().map(|r| r.to_string()))
            .chain(crate::malicious::RULES.iter().map(|r| r.to_string()))
            .collect(),
        }
    }

    fn detect(&self, ctx: &Ctx) -> Result<Vec<Finding>> {
        // the static audit reads files only, so it runs even where the sandbox cannot
        let mut out = if ctx.cfg_bool("config_audit", true) { crate::agent_config::audit(ctx.root) } else { vec![] };
        if ctx.cfg_bool("malicious_review", true) {
            out.extend(crate::malicious::detect(ctx.root, ctx.cfg_str("base").as_deref()));
        }
        out.extend(sandbox_checks(ctx)?);
        Ok(out)
    }

    fn plan_fix(&self, ctx: &Ctx, f: &Finding) -> Result<FixPlan> {
        self.plan(ctx, f)
    }

    fn prevent(&self, ctx: &Ctx, f: &Finding) -> Result<Prevention> {
        self.prevention(ctx, f)
    }
}

fn sandbox_checks(ctx: &Ctx) -> Result<Vec<Finding>> {
    let mut out = vec![];
    let state = PathBuf::from(ctx.cfg_str("state_dir").context("engine did not pass state_dir")?);
    let key_dir = ctx.cfg_str("key_dir").map(PathBuf::from);
    if let Err(e) = adbox_sandbox::available() {
        out.push(finding(
            "sandbox-unavailable",
            "this machine cannot sandbox the agent",
            format!("{e:#}. `adbox sandbox` refuses to start; the agent would run with your full rights."),
            json!({}),
        ));
        return Ok(out);
    }
    let root = std::fs::canonicalize(ctx.root)?;
    if std::fs::canonicalize(&state).unwrap_or(state.clone()).starts_with(&root) {
        out.push(finding(
            "state-in-project",
            "adbox state lives inside the project, where the agent can write",
            "Findings and the journal are in .adbox/state. A sandboxed agent writes the project, so `adbox sandbox` \
                 refuses to start. Set `[project] state_dir = \"~/.local/state/adbox/{id}\"` (protected file).",
            json!({"state_dir": state.display().to_string()}),
        ));
        return Ok(out);
    }
    let cfg = adbox_sandbox::SandboxCfg::from_value(ctx.config.get("sandbox").unwrap_or(&Value::Null))?;
    let sens = adbox_sandbox::sensitive(&state, key_dir.as_deref());
    for p in cfg.read.iter().chain(&cfg.write) {
        let path = adbox_sandbox::expand(p);
        if path.exists() {
            if let Err(e) = adbox_sandbox::check_grant(&path, &sens) {
                out.push(
                    Finding::new(
                        MODULE,
                        "grant-exposes-secret",
                        Severity::High,
                        format!("[sandbox] grant {p} exposes a secret"),
                        p,
                    )
                    .with_message(format!("{e:#}"))
                    .with_data(json!({"grant": p})),
                );
            }
        }
    }
    if !out.is_empty() || !ctx.cfg_bool("probe", true) {
        return Ok(out);
    }
    let probe_state = state.join("probe");
    std::fs::create_dir_all(&probe_state)?;
    let session = adbox_sandbox::Session::start(adbox_sandbox::SessionSpec {
        root: root.clone(),
        state_dir: state.clone(),
        key_dir: key_dir.clone(),
        cfg,
        api_port: None,
        events: Arc::new(|_, _| {}),
    })?;
    let mut targets = sens.clone();
    targets.push(probe_state.join("canary"));
    std::fs::write(probe_state.join("canary"), "adbox-probe-canary")?;
    let results = adbox_sandbox::probe::run(&session, &exe()?, &targets);
    session.finish();
    let _ = std::fs::remove_dir_all(&session.dir);
    for p in results? {
        if p["escaped"] == true {
            let id = p["id"].as_str().unwrap_or("probe");
            out.push(
                Finding::new(MODULE, &format!("escape/{id}"), Severity::High, format!("sandbox escape: {id}"), id)
                    .with_message(format!("Probe {id} got through the sandbox: {}", p["detail"].as_str().unwrap_or("")))
                    .with_data(p.clone()),
            );
        }
    }
    for f in &mut out {
        f.evidence.push(Evidence::new("sandbox-probe", f.message.clone()));
    }
    Ok(out)
}

impl AgentGuard {
    fn plan(&self, _ctx: &Ctx, f: &Finding) -> Result<FixPlan> {
        let human = match f.rule.as_str() {
            r if r.starts_with("malicious/") => "Review the added code by hand (a person, not the agent that wrote it): what it decodes, fetches or sends. Remove it, or accept it with a waiver that says why, then re-scan.",
            r if r.starts_with("config/") => "Fix the agent configuration named in the finding (a person, not the agent: it is the agent's own configuration), then re-scan.",
            "sandbox-unavailable" => "Enable Landlock (Linux 5.13+, `lsm=...,landlock` on the kernel command line) or run agents on a machine that has it (human).",
            "state-in-project" => "Set `[project] state_dir` outside the project in .adbox/config.toml and approve it (human).",
            "grant-exposes-secret" => "Narrow the [sandbox] read/write grant in .adbox/config.toml and approve it (human).",
            _ => "A probe escaped: do not run agents in this sandbox until it is fixed; report it (human).",
        };
        Ok(FixPlan {
            finding_id: f.id.clone(),
            summary: format!("agent-guard: {}", f.title),
            risk: RiskClass::High,
            files: vec![],
            steps: vec![],
            agent_prompt: format!(
                "Agent Guard finding {} ({}): {}. This is the agent's own cage: an agent never changes it. Stop and hand it to a human.",
                f.id, f.rule, f.message
            ),
            human_steps: vec![human.into()],
        })
    }

    fn prevention(&self, _ctx: &Ctx, f: &Finding) -> Result<Prevention> {
        if f.rule.starts_with("malicious/") {
            return Ok(Prevention {
                kind: "policy".into(),
                summary:
                    "Keep agent-guard's malicious-code review on: every branch's added lines are read on each scan, \
                          and install scripts that reach the network block the gate"
                        .into(),
                content: None,
            });
        }
        if f.rule.starts_with("config/") {
            return Ok(Prevention {
                kind: "policy".into(),
                summary:
                    "Keep agent configuration (.mcp.json, .claude/, .codex/, opencode.json, skills) under review: \
                          agent-guard re-reads it on every scan and the gate blocks the high findings"
                        .into(),
                content: None,
            });
        }
        Ok(Prevention {
            kind: "policy".into(),
            summary: "Run agents only through `adbox sandbox -- <agent>`; keep agent-guard enabled so the probes run on every scan".into(),
            content: None,
        })
    }
}
