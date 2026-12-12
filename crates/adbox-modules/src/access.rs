//! Access: the app's access model and proof it holds, through the RoleGraph adapter.
//!
//! RoleGraph (TypeScript, Next.js) signs in as every role, calls every endpoint as every role and
//! records a deterministic verdict in `rolegraph/state.json`. This adapter does not re-implement any
//! of that: it reads RoleGraph's open findings, maps them onto the one finding model, and re-checks a
//! finding with `rolegraph verify --id`, so RoleGraph's own repro decides when an access leak is gone.
//!
//! ```toml
//! [access]
//! command = ["npx", "--no-install", "rolegraph"]   # RoleGraph as the project installed it
//! refresh = [["ci"]]                                # optional: run before reading the state
//! state = "rolegraph/state.json"
//! ```

use adbox_core::*;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;

pub struct Access;
pub const MODULE: &str = "access";

fn strs(v: &Value) -> Option<Vec<String>> {
    v.as_array()?.iter().map(|x| x.as_str().map(str::to_string)).collect()
}

fn command(ctx: &Ctx) -> Vec<String> {
    ctx.config
        .get("command")
        .and_then(strs)
        .unwrap_or_else(|| vec!["npx".into(), "--no-install".into(), "rolegraph".into()])
}

fn state_path(ctx: &Ctx) -> PathBuf {
    ctx.root.join(ctx.cfg_str("state").unwrap_or_else(|| "rolegraph/state.json".into()))
}

fn run(ctx: &Ctx, args: &[&str], secs: u64) -> Result<ToolOutput> {
    let mut argv = command(ctx);
    argv.extend(args.iter().map(|s| s.to_string()));
    let r = adbox_runner::run_project_timeout(&argv, ctx.root, Duration::from_secs(secs))?;
    // RoleGraph: 0 ok, 1 findings open, 3 a human is needed; 2 = usage or runtime error
    if ![0, 1, 3].contains(&r.status) {
        let tail: String = r.stderr.lines().rev().take(3).collect::<Vec<_>>().join(" | ");
        bail!("`{}` exited {}: {tail}", argv.join(" "), r.status);
    }
    Ok(r)
}

fn read_state(ctx: &Ctx) -> Result<Option<Value>> {
    let p = state_path(ctx);
    if !p.exists() {
        return Ok(None);
    }
    let v: Value =
        serde_json::from_str(&std::fs::read_to_string(&p)?).with_context(|| format!("parse {}", p.display()))?;
    anyhow::ensure!(v["version"] == 1, "{}: unsupported RoleGraph state version {}", p.display(), v["version"]);
    Ok(Some(v))
}

fn severity(s: &str) -> Severity {
    match s {
        "high" => Severity::High,
        "medium" => Severity::Medium,
        _ => Severity::Low,
    }
}

/// RoleGraph finding → adbox finding. The RoleGraph id is the fingerprint, so ids are stable.
pub fn map(rg: &Value) -> Option<Finding> {
    let id = rg["id"].as_str()?;
    let kind = rg["type"].as_str().unwrap_or("finding");
    let detail: String = rg["detail"].as_str().unwrap_or("").chars().take(2000).collect();
    let mut f = Finding::new(
        MODULE,
        kind,
        severity(rg["severity"].as_str().unwrap_or("low")),
        rg["title"].as_str()?,
        id,
    )
    .with_message(detail)
    .with_data(json!({
        "rolegraph_id": id, "role": rg["role"], "source": rg["source"], "verify": rg["verify"], "flaky": rg["flaky"],
    }));
    f.verify = format!("adbox verify --id {} (runs `rolegraph verify --id {id}`)", f.id);
    Some(f)
}

pub fn open_findings(state: &Value) -> Vec<Finding> {
    state["findings"].as_array().into_iter().flatten().filter(|f| f["status"] == "open").filter_map(map).collect()
}

impl Module for Access {
    fn manifest(&self) -> Manifest {
        Manifest {
            id: MODULE.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            summary: "Access model and proof it holds (role × endpoint, owner/tenant/field leaks) via RoleGraph".into(),
            provides: vec!["access-matrix".into()],
            requires: vec!["running-app".into()],
            permissions: Permissions {
                paths: vec!["rolegraph/".into()],
                hosts: vec!["localhost".into()],
                tools: vec!["rolegraph".into()],
            },
            rules: vec!["<RoleGraph finding type: api_leak, field_leak, survived_mutation, ...>".into()],
        }
    }

    fn detect(&self, ctx: &Ctx) -> Result<Vec<Finding>> {
        for r in ctx.config.get("refresh").and_then(|v| v.as_array()).into_iter().flatten() {
            let args = strs(r).context("[access] refresh must be a list of argument lists")?;
            run(ctx, &args.iter().map(String::as_str).collect::<Vec<_>>(), 3600)?;
        }
        Ok(read_state(ctx)?.map(|s| open_findings(&s)).unwrap_or_default())
    }

    fn verify_by_detect(&self) -> bool {
        false
    }

    fn verify(&self, ctx: &Ctx, f: &Finding) -> Result<VerifyOutcome> {
        let rg = f.data["rolegraph_id"].as_str().context("not a RoleGraph finding")?;
        let r = run(ctx, &["verify", "--id", rg], 900)?;
        let still = read_state(ctx)?
            .map(|s| open_findings(&s).iter().any(|x| x.id == f.id))
            .context("RoleGraph state is gone")?;
        let summary = format!(
            "`rolegraph verify --id {rg}` exited {}: {}",
            r.status,
            if still { "leak still reproduces" } else { "RoleGraph's repro no longer reproduces it" }
        );
        Ok(VerifyOutcome { still_present: still, evidence: Evidence::new("rolegraph", summary) })
    }

    fn plan_fix(&self, _ctx: &Ctx, f: &Finding) -> Result<FixPlan> {
        Ok(FixPlan {
            finding_id: f.id.clone(),
            summary: format!("access: {}", f.title),
            risk: RiskClass::Medium,
            files: vec![],
            steps: vec![],
            agent_prompt: format!(
                "Access finding {id} from RoleGraph ({rule}, role {role}): {title}\n{msg}\n\
                 Fix the authorization in the app's own guard (route handler, middleware, server action). \
                 Do not change the RoleGraph expectations or config: they are human-approved. \
                 Then run `adbox verify --id {id}`; RoleGraph replays the request as that role.",
                id = f.id,
                rule = f.rule,
                role = f.data["role"].as_str().unwrap_or("?"),
                title = f.title,
                msg = f.message
            ),
            human_steps: vec![],
        })
    }

    fn prevent(&self, _ctx: &Ctx, _f: &Finding) -> Result<Prevention> {
        Ok(Prevention {
            kind: "test".into(),
            summary: "Keep the generated Playwright access test for this role and endpoint in the suite".into(),
            content: Some("npx rolegraph generate && npx rolegraph test".into()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_rolegraph_state() {
        let state = json!({"version": 1, "findings": [
            {"id": "api_leak:client:DELETE:/api/users/:id", "type": "api_leak", "source": "matrix", "role": "client",
             "title": "A second client reaches another client's resource", "detail": "Owner check missing",
             "severity": "high", "status": "open", "firstSeen": "x", "lastSeen": "y",
             "verify": {"kind": "matrix", "role": "client", "method": "DELETE", "path": "/api/users/:id", "horizontal": true}},
            {"id": "x", "type": "unreachable", "source": "explore", "title": "t", "severity": "low", "status": "fixed",
             "firstSeen": "x", "lastSeen": "y"}
        ]});
        let f = open_findings(&state);
        assert_eq!(f.len(), 1, "fixed RoleGraph findings are not open here");
        assert_eq!((f[0].module.as_str(), f[0].rule.as_str(), f[0].severity), ("access", "api_leak", Severity::High));
        assert_eq!(f[0].data["rolegraph_id"], "api_leak:client:DELETE:/api/users/:id");
        assert_eq!(f[0].id, open_findings(&state)[0].id, "stable id");
        assert!(f[0].id.starts_with("ac-"), "{}", f[0].id);
    }
}
