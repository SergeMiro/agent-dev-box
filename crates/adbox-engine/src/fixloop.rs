//! The common fix loop: branch -> change (deterministic plan or agent) -> boundaries -> tests ->
//! test integrity -> re-verify the finding -> commit (-> PR). Any failure rolls the branch back.

use crate::approvals;
use crate::engine::Engine;
use adbox_core::{exit, Evidence, FixPlan, FixStep, RiskClass};
use adbox_modules::verification;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Default, Clone)]
pub struct FixOpts {
    /// Hand the change to the configured agent even if a deterministic plan exists.
    pub agent: bool,
    /// Push the branch and open a PR with `gh`.
    pub pr: bool,
    /// Only show the plan.
    pub dry_run: bool,
}

/// Untracked build artefacts that never count as part of a fix.
const ARTEFACTS: &[&str] = &["node_modules/", "target/", "__pycache__/", ".venv/", ".pytest_cache/", ".adbox/"];

fn git(root: &Path, args: &[&str]) -> Result<String> {
    Ok(adbox_runner::git(root, args)?.trim().to_string())
}

/// Changed paths (tracked modifications and untracked files), minus artefacts.
fn changed(root: &Path) -> Result<Vec<String>> {
    // not `git()`: it trims, and the leading space of " M path" is part of the format
    let s = adbox_runner::git(root, &["status", "--porcelain", "--untracked-files=all"])?;
    Ok(s.lines()
        .filter(|l| l.len() > 3)
        .map(|l| {
            let p = &l[3..];
            p.rsplit(" -> ").next().unwrap_or(p).trim_matches('"').to_string()
        })
        .filter(|p| !ARTEFACTS.iter().any(|a| p.starts_with(a) || p.contains(&format!("/{a}"))))
        .collect())
}

fn tail(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

fn req_name(line: &str) -> Option<String> {
    let l = line.trim();
    if l.is_empty() || l.starts_with('#') || l.starts_with('-') {
        return None;
    }
    let end = l.find(|c: char| "=<>!~[; @".contains(c)).unwrap_or(l.len());
    Some(l[..end].to_string())
}

fn norm_py(n: &str) -> String {
    n.to_ascii_lowercase().replace(['_', '.'], "-")
}

pub fn apply_step(root: &Path, step: &FixStep) -> Result<String> {
    match step {
        FixStep::Run { argv, cwd } => {
            let out = adbox_runner::run_project(argv, &root.join(cwd))?;
            if out.status != 0 {
                bail!(
                    "`{}` exited {}: {}",
                    argv.join(" "),
                    out.status,
                    tail(&format!("{}\n{}", out.stdout, out.stderr), 15)
                );
            }
            Ok(format!("ran `{}` in {cwd}", argv.join(" ")))
        }
        FixStep::SetJson { file, path, value } => {
            let p = root.join(file);
            let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(&p)?)?;
            let mut cur = &mut doc;
            for (i, k) in path.iter().enumerate() {
                if i + 1 == path.len() {
                    cur[k.as_str()] = value.clone();
                } else {
                    if !cur.get(k.as_str()).is_some_and(|v| v.is_object()) {
                        cur[k.as_str()] = json!({});
                    }
                    cur = cur.get_mut(k.as_str()).unwrap();
                }
            }
            std::fs::write(&p, serde_json::to_string_pretty(&doc)? + "\n")?;
            Ok(format!("set {} in {file}", path.join(".")))
        }
        FixStep::PinRequirement { file, name, version } => {
            let p = root.join(file);
            let text = std::fs::read_to_string(&p).unwrap_or_default();
            let mut found = false;
            let mut lines: Vec<String> = text
                .lines()
                .map(|l| match req_name(l) {
                    Some(n) if norm_py(&n) == norm_py(name) => {
                        found = true;
                        let marker = l.find(';').map(|i| format!(" {}", l[i..].trim())).unwrap_or_default();
                        let extras = l
                            .find('[')
                            .and_then(|i| l[i..].find(']').map(|j| l[i..=i + j].to_string()))
                            .unwrap_or_default();
                        format!("{n}{extras}=={version}{marker}")
                    }
                    _ => l.to_string(),
                })
                .collect();
            if !found {
                lines.push(format!("{name}=={version}"));
            }
            std::fs::write(&p, lines.join("\n") + "\n")?;
            Ok(format!("pinned {name}=={version} in {file}"))
        }
    }
}

pub fn fix(e: &Engine, id: &str, o: &FixOpts) -> Result<(Value, i32)> {
    let f = e.store.get(id)?.with_context(|| format!("no finding {id}"))?;
    if !f.is_open() {
        return Ok((json!({"status": "already_fixed", "finding": id}), exit::CLEAN));
    }
    let m = e.module(&f.module).with_context(|| e.unavailable(&f.module))?;
    let ctx = e.ctx(&f.module);
    let plan: FixPlan = m.plan_fix(&ctx, &f)?;
    if o.dry_run {
        return Ok((json!({"status": "plan", "plan": plan}), exit::CLEAN));
    }
    let max = e.policy.budget.max_fix_attempts;
    let attempts = e.store.counter("attempts", id)?;
    if attempts >= max {
        return Ok((
            json!({"status": "needs_human", "reason": format!("{attempts} of {max} fix attempts used"), "plan": plan}),
            exit::HUMAN,
        ));
    }
    if plan.risk == RiskClass::High {
        let r = approvals::request(e, "fix.high-risk", id, &plan.summary, Some(RiskClass::High))?;
        return Ok((json!({"status": "needs_human", "approval_request": r, "plan": plan}), exit::HUMAN));
    }
    let root = &e.root;
    git(root, &["rev-parse", "--git-dir"]).context("adbox fix needs a git repository")?;
    let dirty = changed(root)?;
    if !dirty.is_empty() {
        bail!("working tree has uncommitted changes ({}); commit or stash them first", dirty.join(", "));
    }
    let orig = git(root, &["rev-parse", "--abbrev-ref", "HEAD"])?;
    let orig_sha = git(root, &["rev-parse", "HEAD"])?;
    let mut branch = format!("adbox/fix-{id}");
    if git(root, &["rev-parse", "--verify", "--quiet", &format!("refs/heads/{branch}")]).is_ok() {
        branch = format!("{branch}-{}", attempts + 1);
        let _ = git(root, &["branch", "-D", &branch]);
    }
    git(root, &["checkout", "-q", "-b", &branch])?;
    e.audit("fix.started", json!({"finding": id, "branch": branch, "plan": plan.summary}));

    let mut log: Vec<String> = vec![];
    let result = (|| -> Result<Value> {
        // 1. change
        let mode = if !o.agent && !plan.steps.is_empty() {
            for s in &plan.steps {
                log.push(apply_step(root, s)?);
            }
            "deterministic"
        } else if let Some(cmd) = &e.config.agent.command {
            let task = e.store.state_dir().join(format!("task-{id}.md"));
            std::fs::write(&task, &plan.agent_prompt)?;
            let mut argv = cmd.clone();
            argv.push(plan.agent_prompt.clone());
            let out = adbox_runner::run_project(&argv, root)?;
            log.push(format!("agent `{}` exited {}", cmd.join(" "), out.status));
            if out.status != 0 {
                bail!("agent exited {}: {}", out.status, tail(&out.stderr, 10));
            }
            "agent"
        } else {
            bail!("NEEDS_AGENT");
        };
        // 2. test integrity (before boundaries: a cheating test edit must become a finding) against the starting commit
        let vctx = e.ctx_with("verification", json!({"base_ref": orig_sha}));
        let vm = adbox_modules::verification::Verification;
        let integrity = adbox_core::Module::detect(&vm, &vctx)?;
        if !integrity.is_empty() {
            let rules: Vec<String> = integrity.iter().map(|f| format!("{} {}", f.rule, f.title)).collect();
            for f in integrity {
                e.open_finding(f)?;
            }
            bail!("test integrity broken: {}", rules.join("; "));
        }
        // 3. boundaries
        let files = changed(root)?;
        if files.is_empty() {
            bail!("the fix changed nothing");
        }
        if !plan.files.is_empty() {
            let out: Vec<&String> = files.iter().filter(|p| !plan.files.contains(p)).collect();
            if !out.is_empty() {
                bail!("the fix touched files outside its boundary {:?}: {:?}", plan.files, out);
            }
        }
        if let Some((task, _, c)) = e.active_task() {
            let out: Vec<&String> = files.iter().filter(|p| !c.in_scope(p)).collect();
            if !out.is_empty() {
                bail!("the fix touched files outside task {task}'s scope: {:?}", out);
            }
        }
        // 4. tests
        let mut tests = json!(null);
        if let Some(cmd) = e.test_command() {
            let r = verification::run_tests(root, &cmd, &e.store.evidence_dir())?;
            tests = json!({"command": cmd, "exit": r.status, "log": r.log});
            if r.status != 0 {
                bail!("tests failed (`{}` exited {}); log: {}", cmd.join(" "), r.status, r.log);
            }
            log.push(format!("tests passed: `{}`", cmd.join(" ")));
        } else {
            log.push("no test command detected: tests not run".into());
        }
        // 5. re-verify the finding itself
        let v = m.verify(&ctx, &f)?;
        if v.still_present {
            bail!("finding still present after the fix: {}", v.evidence.summary);
        }
        Ok(json!({"mode": mode, "files": files, "tests": tests, "verify": v.evidence}))
    })();

    match result {
        Ok(detail) => {
            let files: Vec<String> =
                detail["files"].as_array().unwrap().iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
            let mut add = vec!["add", "--"];
            add.extend(files.iter().map(String::as_str));
            git(root, &add)?;
            let msg =
                format!("adbox: {}\n\nFinding {id}: {}\nVerified by `adbox verify --id {id}`.", plan.summary, f.title);
            git(root, &["commit", "-q", "-m", &msg])?;
            let commit = git(root, &["rev-parse", "HEAD"])?;
            // The fix lives on its branch. On the current branch the problem is still there, so the
            // finding stays open until the branch is merged and `verify` runs where it landed.
            let mut fixed = e.store.get(id)?.context("finding vanished")?;
            fixed.evidence.push(Evidence::new(
                "fix-branch",
                format!("verified fix on {branch} at {}; closes after merge + verify", &commit[..10]),
            ));
            fixed.data["fix_branch"] = json!(branch);
            e.store.upsert(fixed)?;
            e.store.set_counter("attempts", id, 0)?;
            let mut pr = Value::Null;
            if o.pr {
                pr = match open_pr(root, &branch, &orig, &plan, &f, &detail) {
                    Ok(url) => json!({"url": url}),
                    Err(err) => json!({"error": err.to_string()}),
                };
            }
            git(root, &["checkout", "-q", &orig])?;
            e.audit("fix.succeeded", json!({"finding": id, "branch": branch, "commit": commit}));
            Ok((
                json!({"status": "fixed", "finding": id, "branch": branch, "commit": commit, "detail": detail,
                       "log": log, "pr": pr,
                       "next": "merge needs a human review; after the merge `adbox verify --id` closes the finding"}),
                exit::CLEAN,
            ))
        }
        Err(err) => {
            let _ = git(root, &["reset", "-q", "--hard"]);
            let _ = git(root, &["clean", "-fdq", "-e", ".adbox", "-e", "node_modules", "-e", "target"]);
            let _ = git(root, &["checkout", "-q", &orig]);
            let _ = git(root, &["branch", "-q", "-D", &branch]);
            if err.to_string() == "NEEDS_AGENT" {
                return Ok((
                    json!({"status": "needs_agent", "finding": id, "plan": plan,
                           "reason": "no deterministic steps and no [agent] command configured; give agent_prompt to a coding agent"}),
                    exit::HUMAN,
                ));
            }
            let n = attempts + 1;
            e.store.set_counter("attempts", id, n)?;
            e.audit("fix.failed", json!({"finding": id, "branch": branch, "reason": err.to_string(), "attempt": n}));
            let code = if n >= max { exit::HUMAN } else { exit::FINDINGS };
            Ok((
                json!({"status": "failed", "finding": id, "reason": err.to_string(), "attempt": n, "max_attempts": max,
                       "rolled_back": true, "log": log, "plan": plan}),
                code,
            ))
        }
    }
}

fn open_pr(
    root: &Path,
    branch: &str,
    base: &str,
    plan: &FixPlan,
    f: &adbox_core::Finding,
    detail: &Value,
) -> Result<String> {
    let title = &f.title;
    // Pushing needs the user's credentials, and repository config the agent may have written
    // (credential helpers, ssh commands, ext:: transports) would run with them. Inside a sandbox
    // session the branch is left for a human to push.
    anyhow::ensure!(
        !adbox_runner::jailed(),
        "inside a sandbox session the fix stays on {branch}; push it from outside: git push -u origin {branch}"
    );
    let out = Command::new("git").args(["push", "-q", "-u", "origin", branch]).current_dir(root).output()?;
    anyhow::ensure!(out.status.success(), "git push: {}", String::from_utf8_lossy(&out.stderr).trim());
    let body = format!(
        "Opened by `adbox fix`.\n\n**Finding:** {title} (`{}`)\n**Plan:** {}\n**Mode:** {}\n**Files:** {}\n**Tests:** {}\n**Verify:** {}\n\n{}\n\nMerging is a human decision.",
        f.id,
        plan.summary,
        detail["mode"],
        detail["files"],
        detail["tests"]["command"],
        detail["verify"]["summary"],
        f.data["pr_context"].as_str().unwrap_or(&f.message)
    );
    let out = Command::new("gh")
        .args([
            "pr",
            "create",
            "--head",
            branch,
            "--base",
            base,
            "--title",
            &format!("adbox: {}", plan.summary),
            "--body",
            &body,
        ])
        .current_dir(root)
        .output()?;
    if !out.status.success() {
        bail!("gh pr create: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_requirement_keeps_extras_and_markers() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("requirements.txt"),
            "# deps\nRequests[socks]==2.19.0 ; python_version>'3'\nflask\n",
        )
        .unwrap();
        let s = FixStep::PinRequirement {
            file: "requirements.txt".into(),
            name: "requests".into(),
            version: "2.32.4".into(),
        };
        apply_step(d.path(), &s).unwrap();
        let s2 = FixStep::PinRequirement {
            file: "requirements.txt".into(),
            name: "urllib3".into(),
            version: "2.5.0".into(),
        };
        apply_step(d.path(), &s2).unwrap();
        let t = std::fs::read_to_string(d.path().join("requirements.txt")).unwrap();
        assert_eq!(t, "# deps\nRequests[socks]==2.32.4 ; python_version>'3'\nflask\nurllib3==2.5.0\n");
    }

    #[test]
    fn set_json_keeps_key_order() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("package.json"), "{\"name\":\"x\",\"dependencies\":{\"a\":\"1\"}}").unwrap();
        let s = FixStep::SetJson {
            file: "package.json".into(),
            path: vec!["overrides".into(), "minimist".into()],
            value: json!("1.2.8"),
        };
        apply_step(d.path(), &s).unwrap();
        let t = std::fs::read_to_string(d.path().join("package.json")).unwrap();
        assert!(t.find("\"name\"").unwrap() < t.find("\"overrides\"").unwrap());
        assert!(t.contains("\"minimist\": \"1.2.8\""));
    }
}
