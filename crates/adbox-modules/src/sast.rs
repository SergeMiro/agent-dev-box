//! SAST: the project's own code, through opengrep (LGPL fork of Semgrep CE, same rule format).
//!
//! opengrep runs as a pinned external engine with no network: bundled rules (`assets/sast-rules.yml`)
//! plus the project's own in `.adbox/rules/sast/*.yml` (protected files: the agent cannot weaken them).
//! New rules start in shadow mode (policy), so a noisy rule reports before it blocks.
//! With `[sast] dast = true` the module also starts the app and probes it (`dast`): DAST and API checks.

use crate::rel;
use adbox_core::*;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

pub struct Sast;
pub const MODULE: &str = "sast";
pub const BUNDLED: &str = include_str!("../assets/sast-rules.yml");

const EXCLUDE: &[&str] = &["node_modules", "target", ".adbox", "dist", "build", "vendor", ".venv", ".git"];

fn severity(s: &str) -> Severity {
    match s {
        "ERROR" | "CRITICAL" | "HIGH" => Severity::High,
        "WARNING" | "MEDIUM" => Severity::Medium,
        _ => Severity::Low,
    }
}

/// opengrep JSON → findings. The fingerprint is path, rule and the matched text (not the line), so a
/// finding keeps its id when code above it moves.
pub fn parse(root: &std::path::Path, report: &Value) -> Vec<Finding> {
    let mut out = vec![];
    for r in report["results"].as_array().into_iter().flatten() {
        let rule = r["check_id"].as_str().unwrap_or("rule").rsplit('.').next().unwrap_or("rule").to_string();
        let path = rel(root, r["path"].as_str().unwrap_or(""));
        let line = r["start"]["line"].as_u64().map(|l| l as u32);
        let text = r["extra"]["lines"].as_str().unwrap_or("").trim().to_string();
        let msg = r["extra"]["message"].as_str().unwrap_or("").to_string();
        let fp = format!("{path}|{rule}|{}", &sha256_hex(text.as_bytes())[..16]);
        let f = Finding::new(
            MODULE,
            &rule,
            severity(r["extra"]["severity"].as_str().unwrap_or("INFO")),
            format!("{rule} in {path}"),
            &fp,
        )
        .with_message(msg)
        .at(path, line)
        .with_data(json!({"engine": "opengrep", "rule": rule, "code": text.chars().take(300).collect::<String>()}));
        out.push(f);
    }
    out
}

fn project_rules(root: &std::path::Path) -> Vec<String> {
    let dir = root.join(".adbox/rules/sast");
    let mut v: Vec<String> = std::fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "yml" || e == "yaml"))
        .map(|p| p.display().to_string())
        .collect();
    v.sort();
    v
}

impl Module for Sast {
    fn manifest(&self) -> Manifest {
        Manifest {
            id: MODULE.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            summary: "Static analysis of the project's own code (opengrep, bundled and project rules)".into(),
            provides: vec!["sast".into()],
            requires: vec![],
            permissions: Permissions { paths: vec![".".into()], hosts: vec![], tools: vec!["opengrep".into()] },
            rules: BUNDLED
                .lines()
                .filter_map(|l| l.trim().strip_prefix("- id: "))
                .map(str::to_string)
                .chain(crate::dast::RULES.iter().map(|r| r.to_string()))
                .collect(),
        }
    }

    fn detect(&self, ctx: &Ctx) -> Result<Vec<Finding>> {
        let rules = adbox_runner::scratch_or(&ctx.evidence_dir).join(format!(".sast-rules-{}.yml", std::process::id()));
        std::fs::write(&rules, BUNDLED)?;
        let mut args: Vec<String> =
            vec!["scan".into(), "--json".into(), "--quiet".into(), "--config".into(), rules.display().to_string()];
        for r in project_rules(ctx.root) {
            args.extend(["--config".into(), r]);
        }
        for e in EXCLUDE {
            args.push(format!("--exclude={e}"));
        }
        args.push(".".into());
        let out = ctx.runner.run("opengrep", &args, ctx.root);
        let _ = std::fs::remove_file(&rules);
        let out = out?;
        // opengrep: 0 = ran (findings or not); anything else is an engine failure, never a pass
        if out.status != 0 {
            let tail: String = out.stderr.lines().rev().take(5).collect::<Vec<_>>().join(" | ");
            bail!("opengrep exited {}: {tail}", out.status);
        }
        let report: Value = serde_json::from_str(&out.stdout).context("opengrep printed no JSON")?;
        let errors: Vec<String> = report["errors"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|e| e["level"].as_str() != Some("warn"))
            .map(|e| e["message"].as_str().unwrap_or("").chars().take(200).collect())
            .collect();
        if !errors.is_empty() && report["results"].as_array().is_none_or(|r| r.is_empty()) {
            bail!("opengrep reported errors and no results: {}", errors.join(" | "));
        }
        let mut found = parse(ctx.root, &report);
        for f in &mut found {
            f.evidence.push(Evidence::new("opengrep", format!("opengrep rule {} matched", f.rule)));
        }
        if ctx.cfg_bool("dast", false) {
            found.extend(crate::dast::detect(ctx)?);
        }
        Ok(found)
    }

    fn plan_fix(&self, _ctx: &Ctx, f: &Finding) -> Result<FixPlan> {
        if f.data["kind"] == "dast" {
            return Ok(FixPlan {
                finding_id: f.id.clone(),
                summary: format!("fix {}", f.title),
                risk: RiskClass::Medium,
                files: vec![],
                steps: vec![],
                agent_prompt: crate::dast::fix_prompt(f),
                human_steps: vec![],
            });
        }
        let path = f.location.as_ref().map(|l| l.path.clone()).unwrap_or_default();
        let line = f.location.as_ref().and_then(|l| l.line).map(|l| format!(":{l}")).unwrap_or_default();
        Ok(FixPlan {
            finding_id: f.id.clone(),
            summary: format!("fix {} in {path}", f.rule),
            risk: RiskClass::Medium,
            files: vec![path.clone()],
            steps: vec![],
            agent_prompt: format!(
                "SAST finding {id} ({rule}) at {path}{line}: {msg}\nCode: {code}\n\
                 Fix the cause (parameters instead of string building, an argument array instead of a shell, \
                 escaping instead of raw HTML, verification on). Do not silence the rule with a comment and do \
                 not edit .adbox/rules. Add a test that fails on the old code. Then run `adbox verify --id {id}`.",
                id = f.id,
                rule = f.rule,
                msg = f.message,
                code = f.data["code"].as_str().unwrap_or("")
            ),
            human_steps: vec![],
        })
    }

    fn prevent(&self, _ctx: &Ctx, f: &Finding) -> Result<Prevention> {
        Ok(Prevention {
            kind: "rule".into(),
            summary: format!(
                "Keep rule {} enforced; move it from shadow to enforce in policy.toml once it is quiet",
                f.rule
            ),
            content: Some(format!("[rules.\"sast/{}\"]\nmode = \"enforce\"\n", f.rule)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_opengrep_json() {
        let root = std::path::Path::new("/repo");
        let r = |line: u64| {
            json!({"results": [{"check_id": "tmp.rules.py-sql-formatting", "path": "src/db.py",
                "start": {"line": line}, "extra": {"severity": "ERROR", "message": "SQL built with an f-string",
                "lines": "    c.execute(f\"SELECT {x}\")"}}], "errors": []})
        };
        let a = parse(root, &r(5));
        assert_eq!(a.len(), 1);
        assert_eq!((a[0].rule.as_str(), a[0].severity), ("py-sql-formatting", Severity::High));
        assert_eq!(a[0].id, parse(root, &r(50))[0].id, "id survives line moves");
        assert!(Sast.manifest().rules.contains(&"gha-script-injection".to_string()));
    }
}
