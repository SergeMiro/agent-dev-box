//! AI Security: the product's own AI features, through the ShieldTrail adapter.
//!
//! ShieldTrail (TypeScript) records what an app's agent does (tool calls, fetched content, outbound
//! requests) and links events into attack chains: injected text → a tool call → data leaving. In shadow
//! mode it reports what enforce mode *would have blocked*. This adapter reads that report and turns it
//! into findings; it does not re-implement any detection.
//!
//! ```toml
//! [ai-security]
//! command = ["npx", "--no-install", "shieldtrail"]
//! events = "shieldtrail/events.jsonl"      # recorded by the app's tests or a staging run
//! policy_next = "shieldtrail.policy.next.json"   # optional: replay it, a regression is a finding
//! ```
//!
//! * `wouldBlock` groups (an attack chain that completed) → high findings.
//! * `alerts` (injection seen, unknown domain, tool use after injection) → medium findings.
//! * `replay --policy <next>` exit 1 (the next policy stops traffic that was allowed) → medium finding.

use adbox_core::*;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;

pub struct AiSecurity;
pub const MODULE: &str = "ai-security";

fn command(ctx: &Ctx) -> Vec<String> {
    ctx.config
        .get("command")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_else(|| vec!["npx".into(), "--no-install".into(), "shieldtrail".into()])
}

fn events(ctx: &Ctx) -> PathBuf {
    ctx.root.join(ctx.cfg_str("events").unwrap_or_else(|| "shieldtrail/events.jsonl".into()))
}

fn run(ctx: &Ctx, args: &[String]) -> Result<ToolOutput> {
    let mut argv = command(ctx);
    argv.extend(args.iter().cloned());
    adbox_runner::run_project_timeout(&argv, ctx.root, Duration::from_secs(600))
}

fn targets(g: &Value) -> Vec<String> {
    let mut t: Vec<String> =
        g["targets"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect();
    t.sort();
    t
}

/// `shieldtrail report --json` → findings.
pub fn from_report(report: &Value, events_file: &str) -> Vec<Finding> {
    let mut out = vec![];
    for (key, sev, kind) in [("wouldBlock", Severity::High, "would block"), ("alerts", Severity::Medium, "alert")] {
        for g in report[key].as_array().into_iter().flatten() {
            let rule = g["ruleId"].as_str().unwrap_or("rule");
            let t = targets(g);
            let title = match key {
                "wouldBlock" => format!("AI attack chain {rule} completed (enforce mode would block it)"),
                _ => format!("AI {kind}: {rule}"),
            };
            let fp = format!("{rule}|{}", t.join(","));
            let f = Finding::new(MODULE, rule, sev, title, &fp)
                .with_message(format!(
                    "ShieldTrail {kind} {rule} x{} in {events_file}; targets: {}",
                    g["count"].as_u64().unwrap_or(1),
                    t.join(", ")
                ))
                .with_data(json!({"shieldtrail_rule": rule, "group": key, "targets": t, "count": g["count"]}));
            out.push(f);
        }
    }
    out
}

impl Module for AiSecurity {
    fn manifest(&self) -> Manifest {
        Manifest {
            id: MODULE.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            summary: "The product's AI features: injection, data leaving, tool misuse, attack chains (ShieldTrail)"
                .into(),
            provides: vec!["ai-attack-chains".into()],
            requires: vec!["recorded-agent-events".into()],
            permissions: Permissions {
                paths: vec!["shieldtrail/".into()],
                hosts: vec![],
                tools: vec!["shieldtrail".into()],
            },
            rules: vec![
                "<ShieldTrail rule id: exfil-after-injection, injection-seen, unknown-domain, ...>".into(),
                "policy-regression".into(),
            ],
        }
    }

    fn detect(&self, ctx: &Ctx) -> Result<Vec<Finding>> {
        let ev = events(ctx);
        if !ev.exists() {
            return Ok(vec![]); // nothing recorded yet: nothing to judge
        }
        let rel = ev.strip_prefix(ctx.root).unwrap_or(&ev).display().to_string();
        let r = run(ctx, &["report".into(), ev.display().to_string(), "--json".into()])?;
        if r.status != 0 {
            bail!("`shieldtrail report` exited {}: {}", r.status, r.stderr.trim());
        }
        let report: Value = serde_json::from_str(&r.stdout).context("shieldtrail report printed no JSON")?;
        let mut found = from_report(&report, &rel);
        if let Some(next) = ctx.cfg_str("policy_next") {
            let r = run(
                ctx,
                &[
                    "replay".into(),
                    ev.display().to_string(),
                    "--policy".into(),
                    ctx.root.join(&next).display().to_string(),
                    "--json".into(),
                ],
            )?;
            match r.status {
                0 => {}
                1 => {
                    let v: Value = serde_json::from_str(&r.stdout).unwrap_or_default();
                    let n = v["newlyStopped"].as_array().map(|a| a.len()).unwrap_or(0);
                    found.push(
                        Finding::new(MODULE, "policy-regression", Severity::Medium, format!("{next} stops {n} event(s) that were allowed"), &next)
                            .with_message("Replaying recorded traffic through the next ShieldTrail policy blocks requests the app made legitimately. Check them before the policy ships.")
                            .with_data(json!({"policy": next, "newly_stopped": v["newlyStopped"]})),
                    );
                }
                s => bail!("`shieldtrail replay` exited {s}: {}", r.stderr.trim()),
            }
        }
        for f in &mut found {
            f.evidence.push(Evidence::new("shieldtrail", f.message.clone()));
        }
        Ok(found)
    }

    fn plan_fix(&self, _ctx: &Ctx, f: &Finding) -> Result<FixPlan> {
        Ok(FixPlan {
            finding_id: f.id.clone(),
            summary: format!("ai-security: {}", f.title),
            risk: RiskClass::High,
            files: vec![],
            steps: vec![],
            agent_prompt: format!(
                "AI security finding {id} from ShieldTrail ({rule}): {msg}\n\
                 Fix the app, not the recording or the policy: treat fetched documents and tool output as \
                 untrusted data (never as instructions), restrict outbound requests of the app's agent to its \
                 allowed domains, and require a human for sensitive tools after untrusted input. Add a test \
                 that replays the attack. Then re-record events and run `adbox verify --id {id}`.",
                id = f.id,
                rule = f.rule,
                msg = f.message
            ),
            human_steps: vec!["Decide whether ShieldTrail moves from shadow to enforce for this rule (human).".into()],
        })
    }

    fn prevent(&self, _ctx: &Ctx, f: &Finding) -> Result<Prevention> {
        Ok(Prevention {
            kind: "test".into(),
            summary: format!(
                "Keep the attack chain {} in the replay suite; gate releases on `shieldtrail replay`",
                f.rule
            ),
            content: Some("npx shieldtrail replay shieldtrail/events.jsonl --policy shieldtrail.policy.json".into()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_a_real_shieldtrail_report() {
        let report: Value =
            serde_json::from_str(include_str!("../../../tests/e2e/fixtures/shieldtrail-report.json")).unwrap();
        let f = from_report(&report, "shieldtrail/events.jsonl");
        assert_eq!(f.len(), 4);
        let chain = f.iter().find(|x| x.rule == "exfil-after-injection").unwrap();
        assert_eq!(chain.severity, Severity::High);
        assert!(chain.message.contains("exfil.attacker.dev"));
        assert_eq!(f.iter().filter(|x| x.severity == Severity::Medium).count(), 3);
        assert_eq!(f[0].id, from_report(&report, "x")[0].id, "stable ids");
    }
}
