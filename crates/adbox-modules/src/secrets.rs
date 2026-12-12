//! Secrets in code (and optionally git history) via Betterleaks or Gitleaks (same flags and output).
//!
//! The secret value never leaves this function: the fingerprint uses its hash, the raw report is deleted.

use crate::rel;
use adbox_core::*;
use anyhow::{bail, Result};
use serde_json::{json, Value};

pub struct Secrets;
pub const MODULE: &str = "secrets";

const SKIP_DIRS: &[&str] = &[".adbox/state/", "node_modules/", "target/", ".git/"];

pub fn engine(ctx: &Ctx, available: impl Fn(&str) -> bool) -> Option<String> {
    if let Some(e) = ctx.cfg_str("engine") {
        return Some(e);
    }
    ["betterleaks", "gitleaks"].iter().find(|t| available(t)).map(|t| t.to_string())
}

pub fn parse_report(root: &std::path::Path, report: &Value, history: bool) -> Vec<Finding> {
    let mut out = vec![];
    for leak in report.as_array().into_iter().flatten() {
        let file = leak.get("File").and_then(|v| v.as_str()).unwrap_or("");
        let path = rel(root, file);
        if SKIP_DIRS.iter().any(|d| path.starts_with(d) || path.contains(&format!("/{d}"))) {
            continue;
        }
        let rule = leak.get("RuleID").and_then(|v| v.as_str()).unwrap_or("generic");
        let line = leak.get("StartLine").and_then(|v| v.as_u64()).map(|l| l as u32);
        let secret = leak.get("Secret").and_then(|v| v.as_str()).unwrap_or("");
        let secret_hash = &sha256_hex(secret.as_bytes())[..16];
        let commit = leak.get("Commit").and_then(|v| v.as_str()).unwrap_or("");
        let fp = format!("{path}|{rule}|{secret_hash}");
        let where_ = if commit.is_empty() {
            "working tree".to_string()
        } else {
            format!("commit {}", &commit[..commit.len().min(10)])
        };
        let f = Finding::new(MODULE, rule, Severity::High, format!("{rule} secret in {path}"), &fp)
            .with_message(format!(
                "A {rule} secret is present in {path} ({where_}). Move it out of the code; rotating it is a human step."
            ))
            .at(path.clone(), line)
            .with_data(
                json!({"engine_rule": rule, "secret_sha256_16": secret_hash, "commit": commit, "history": history}),
            );
        out.push(f);
    }
    out
}

impl Module for Secrets {
    fn manifest(&self) -> Manifest {
        Manifest {
            id: MODULE.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            summary: "Secrets in files and git history (Betterleaks / Gitleaks)".into(),
            provides: vec!["secrets".into()],
            requires: vec![],
            permissions: Permissions {
                paths: vec![".".into()],
                hosts: vec![],
                tools: vec!["betterleaks".into(), "gitleaks".into()],
            },
            rules: vec!["<engine rule id>".into()],
        }
    }

    fn detect(&self, ctx: &Ctx) -> Result<Vec<Finding>> {
        let tool = engine(ctx, |t| ctx.runner.run(t, &["version".to_string()], ctx.root).is_ok())
            .ok_or_else(|| anyhow::anyhow!("no secrets engine: install betterleaks or gitleaks and pin it"))?;
        let history = ctx.cfg_bool("history", false);
        let report = adbox_runner::scratch_or(&ctx.evidence_dir).join(format!(".secrets-{}.json", std::process::id()));
        let mut args: Vec<String> = vec![if history { "git".into() } else { "dir".into() }, ".".into()];
        for a in ["--report-format", "json", "--report-path"] {
            args.push(a.into());
        }
        args.push(report.display().to_string());
        for a in ["--no-banner", "--exit-code", "0", "--log-level", "error"] {
            args.push(a.into());
        }
        let out = ctx.runner.run(&tool, &args, ctx.root)?;
        if out.status != 0 {
            let _ = std::fs::remove_file(&report);
            bail!("{tool} exited {}: {}", out.status, out.stderr.trim());
        }
        let text = std::fs::read_to_string(&report).unwrap_or_else(|_| "[]".into());
        let _ = std::fs::remove_file(&report); // raw report holds secret values: never kept
        let json: Value = serde_json::from_str(&text)?;
        let mut found = parse_report(ctx.root, &json, history);
        for f in &mut found {
            f.evidence.push(Evidence::new(tool.clone(), format!("{tool} rule {} matched", f.rule)));
        }
        Ok(found)
    }

    fn plan_fix(&self, _ctx: &Ctx, f: &Finding) -> Result<FixPlan> {
        let path = f.location.as_ref().map(|l| l.path.clone()).unwrap_or_default();
        let line = f.location.as_ref().and_then(|l| l.line).map(|l| format!(":{l}")).unwrap_or_default();
        Ok(FixPlan {
            finding_id: f.id.clone(),
            summary: format!("move the {} secret out of {path}", f.rule),
            risk: RiskClass::Low,
            files: vec![path.clone()],
            steps: vec![],
            agent_prompt: format!(
                "Secret leak (adbox finding {id}) at {path}{line}, rule {rule}.\n\
                 Replace the literal with a read from an environment variable or the project's secret store, \
                 keep behaviour identical, and do not print the value anywhere. Change only {path} (and an \
                 example env file if the project has one). Then run `adbox verify --id {id}`.",
                id = f.id,
                rule = f.rule
            ),
            human_steps: vec![
                "Rotate the leaked credential at its provider: anything committed must be treated as public (human)."
                    .into(),
                "If it reached git history, rewrite history or accept the exposure after rotation (human).".into(),
            ],
        })
    }

    fn prevent(&self, _ctx: &Ctx, _f: &Finding) -> Result<Prevention> {
        Ok(Prevention {
            kind: "hook".into(),
            summary: "Block secrets before they are committed with a pre-commit hook".into(),
            content: Some(
                "#!/bin/sh\n# .git/hooks/pre-commit\nexec gitleaks git --pre-commit --staged --no-banner\n".into(),
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_ignores_line_moves_and_never_stores_value() {
        let root = std::path::Path::new("/repo");
        let r = |line: u64| {
            json!([{"File": "/repo/src/config.ts", "RuleID": "aws-access-token", "StartLine": line,
                    "Secret": "AKIAEXAMPLEEXAMPLE12", "Match": "key=AKIA..."},
                   {"File": "/repo/node_modules/x/y.js", "RuleID": "generic", "StartLine": 1, "Secret": "zzz"}])
        };
        let a = parse_report(root, &r(3), false);
        let b = parse_report(root, &r(30), false);
        assert_eq!(a.len(), 1, "node_modules ignored");
        assert_eq!(a[0].id, b[0].id);
        let text = serde_json::to_string(&a).unwrap();
        assert!(!text.contains("AKIAEXAMPLEEXAMPLE12"));
    }
}
