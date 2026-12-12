//! Task Contract: what must be true when a task is done, approved by a human before the agent works.
//!
//! A contract lives in `.adbox/tasks/<id>.toml` (protected, signed with the rest of `.adbox/`):
//!
//! ```toml
//! title = "Owner check on DELETE /api/users/:id"
//! goal = "A client can delete only their own user"
//!
//! [[criteria]]
//! id = "owner-check"
//! text = "A second client gets 403 on DELETE /api/users/:id"
//! check = ["node", "--test", "test/owner.test.js"]     # must exit 0; no check = a human decides
//!
//! [scope]
//! allow = ["src/api/users/**", "test/**"]              # files the task may change
//! deny = ["src/auth/**"]                               # never, even if allowed above
//!
//! [done]
//! tests = true            # the project tests pass (default)
//! diff_coverage = 80      # % of changed lines executed by the tests (Verification)
//! mutation = true         # mutants of changed lines must be killed (Verification)
//! flaky_runs = 3          # run the tests this many times; differing results = flaky (Verification)
//! ```
//!
//! While a task is active (`adbox task-start --id`), this module reports criteria that fail, criteria
//! nobody can check by code, and changed files outside the scope. The scope also feeds the fix loop
//! and the PreToolUse hook; the `done` section feeds Verification.

use adbox_core::*;
use anyhow::{Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;

pub struct TaskContract;
pub const MODULE: &str = "task-contract";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub goal: String,
    #[serde(default)]
    pub criteria: Vec<Criterion>,
    #[serde(default)]
    pub scope: Scope,
    #[serde(default)]
    pub done: Done,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Criterion {
    pub id: String,
    pub text: String,
    #[serde(default)]
    pub check: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Done {
    #[serde(default = "yes")]
    pub tests: bool,
    #[serde(default)]
    pub diff_coverage: Option<u32>,
    #[serde(default)]
    pub mutation: bool,
    #[serde(default)]
    pub flaky_runs: Option<u32>,
}

fn yes() -> bool {
    true
}

impl Default for Done {
    fn default() -> Self {
        Self { tests: true, diff_coverage: None, mutation: false, flaky_runs: None }
    }
}

impl Contract {
    pub fn load(path: &Path) -> Result<Self> {
        let s = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let c: Contract = toml::from_str(&s).with_context(|| format!("parse {}", path.display()))?;
        let mut ids = std::collections::BTreeSet::new();
        for cr in &c.criteria {
            anyhow::ensure!(ids.insert(cr.id.as_str()), "criterion id {} is used twice", cr.id);
        }
        Ok(c)
    }

    /// May the task change this path (relative, forward slashes)?
    pub fn in_scope(&self, path: &str) -> bool {
        if self.scope.deny.iter().any(|g| glob(g).is_match(path)) {
            return false;
        }
        self.scope.allow.is_empty() || self.scope.allow.iter().any(|g| glob(g).is_match(path))
    }
}

/// `**` any depth, `*` within one directory, `?` one character; a trailing `/` means "everything under".
pub fn glob(pat: &str) -> Regex {
    let pat = if pat.ends_with('/') { format!("{pat}**") } else { pat.to_string() };
    let mut re = String::from("^");
    let mut chars = pat.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' if chars.peek() == Some(&'*') => {
                chars.next();
                if chars.peek() == Some(&'/') {
                    chars.next();
                    re.push_str("(.*/)?");
                } else {
                    re.push_str(".*");
                }
            }
            '*' => re.push_str("[^/]*"),
            '?' => re.push_str("[^/]"),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
    }
    re.push('$');
    Regex::new(&re).unwrap_or_else(|_| Regex::new("^$").unwrap())
}

fn git(root: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git").args(args).current_dir(root).output().context("run git")?;
    anyhow::ensure!(out.status.success(), "git {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Files changed since `base`: committed, staged, unstaged and untracked; `.adbox/` excluded.
pub fn changed_since(root: &Path, base: &str) -> Result<Vec<String>> {
    let mut files: Vec<String> = git(root, &["diff", "--name-only", "-M", base, "--", ".", ":(exclude).adbox"])?
        .lines()
        .map(str::to_string)
        .collect();
    for l in git(root, &["ls-files", "--others", "--exclude-standard", "--", ".", ":(exclude).adbox"])?.lines() {
        files.push(l.to_string());
    }
    files.sort();
    files.dedup();
    Ok(files)
}

/// The active task as the engine hands it over: `{id, base, contract}`.
pub fn active(ctx: &Ctx) -> Option<(String, String, Contract)> {
    let t = ctx.config.get("task")?;
    let id = t.get("id")?.as_str()?.to_string();
    let base = t.get("base")?.as_str()?.to_string();
    let c: Contract = serde_json::from_value(t.get("contract")?.clone()).ok()?;
    Some((id, base, c))
}

impl Module for TaskContract {
    fn manifest(&self) -> Manifest {
        Manifest {
            id: MODULE.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            summary: "The active task's approved contract: acceptance criteria run as checks, change scope".into(),
            provides: vec!["expectations".into(), "change-scope".into()],
            requires: vec![],
            permissions: Permissions { paths: vec![".".into()], hosts: vec![], tools: vec!["git".into()] },
            rules: vec!["criterion-unmet".into(), "criterion-unchecked".into(), "out-of-scope".into()],
        }
    }

    fn detect(&self, ctx: &Ctx) -> Result<Vec<Finding>> {
        let Some((task, base, c)) = active(ctx) else { return Ok(vec![]) };
        let mut out = vec![];
        for cr in &c.criteria {
            let fp = format!("{task}\0{}", cr.id);
            if cr.check.is_empty() {
                out.push(
                    Finding::new(MODULE, "criterion-unchecked", Severity::Medium, format!("{task}: {}", cr.text), &fp)
                        .with_message("no command checks this criterion: a human has to confirm it")
                        .with_data(json!({"task": task, "criterion": cr.id})),
                );
                continue;
            }
            let r = adbox_runner::run_project(&cr.check, ctx.root)?;
            if r.status != 0 {
                let log = ctx.evidence_dir.join(format!("criterion-{}-{}.log", cr.id, now().replace(':', "")));
                std::fs::write(
                    &log,
                    format!("$ {}\nexit {}\n{}\n{}", cr.check.join(" "), r.status, r.stdout, r.stderr),
                )?;
                let mut e = Evidence::new("criterion", format!("`{}` exited {}", cr.check.join(" "), r.status));
                e.raw = Some(log.display().to_string());
                out.push(
                    Finding::new(MODULE, "criterion-unmet", Severity::High, format!("{task}: {}", cr.text), &fp)
                        .with_message(format!("acceptance check `{}` exited {}", cr.check.join(" "), r.status))
                        .with_data(json!({"task": task, "criterion": cr.id, "check": cr.check}))
                        .with_evidence(e),
                );
            }
        }
        if ctx.root.join(".git").exists() {
            for path in changed_since(ctx.root, &base)? {
                if !c.in_scope(&path) {
                    out.push(
                        Finding::new(
                            MODULE,
                            "out-of-scope",
                            Severity::High,
                            format!("{task}: {path} is outside the task's scope"),
                            &format!("{task}\0{path}"),
                        )
                        .at(path.clone(), None)
                        .with_message(format!("allowed: {:?}; denied: {:?}", c.scope.allow, c.scope.deny))
                        .with_data(json!({"task": task, "path": path})),
                    );
                }
            }
        }
        Ok(out)
    }

    fn plan_fix(&self, ctx: &Ctx, f: &Finding) -> Result<FixPlan> {
        let (task, _, c) = active(ctx).context("no active task")?;
        let crit: Option<&Criterion> = c.criteria.iter().find(|x| Some(x.id.as_str()) == f.data["criterion"].as_str());
        let prompt = match f.rule.as_str() {
            "out-of-scope" => format!(
                "Task {task} may only change {:?} (never {:?}). Revert your change to {} or ask the human to widen \
                 the contract; do not edit .adbox/tasks yourself. Then run `adbox verify --id {}`.",
                c.scope.allow, c.scope.deny, f.data["path"], f.id
            ),
            _ => format!(
                "Task {task}: {}\nGoal: {}\nAcceptance criterion {}: {}\nIts check: `{}`. Make it pass by changing the \
                 code, not the check, inside the scope {:?}. Then run `adbox verify --id {}`.",
                c.title,
                c.goal,
                crit.map_or("", |x| x.id.as_str()),
                crit.map_or("", |x| x.text.as_str()),
                crit.map(|x| x.check.join(" ")).unwrap_or_default(),
                c.scope.allow,
                f.id
            ),
        };
        Ok(FixPlan {
            finding_id: f.id.clone(),
            summary: format!("task {task}: {}", f.rule),
            risk: RiskClass::Medium,
            files: vec![],
            steps: vec![],
            agent_prompt: prompt,
            human_steps: if f.rule == "criterion-unchecked" {
                vec!["Confirm the criterion by hand and record a waiver, or add a `check` command to the contract."
                    .into()]
            } else {
                vec![]
            },
        })
    }

    fn prevent(&self, _ctx: &Ctx, f: &Finding) -> Result<Prevention> {
        Ok(match f.rule.as_str() {
            "criterion-unchecked" => Prevention {
                kind: "test".into(),
                summary: "Give every acceptance criterion a `check` command so code, not a person, confirms it".into(),
                content: None,
            },
            _ => Prevention {
                kind: "hook".into(),
                summary: "The PreToolUse hook refuses edits outside an active task's scope".into(),
                content: Some("adbox agent-install --agent claude".into()),
            },
        })
    }
}

/// Starter contract written by `adbox task-new` (a draft until a human signs it).
pub fn draft(title: &str, goal: &str) -> String {
    format!(
        "# Task contract. Protected: it counts only once a human runs `adbox approve --protected`.\n\
         title = {title:?}\n\
         goal = {goal:?}\n\n\
         # Each criterion should have a command that exits 0 when it holds.\n\
         # [[criteria]]\n# id = \"example\"\n# text = \"what must be true\"\n# check = [\"npm\", \"test\"]\n\n\
         [scope]\n\
         allow = []      # empty: any file; otherwise globs like \"src/api/**\"\n\
         deny = []\n\n\
         [done]\n\
         tests = true\n\
         # diff_coverage = 80\n# mutation = true\n# flaky_runs = 3\n"
    )
}

pub fn to_value(c: &Contract) -> Value {
    serde_json::to_value(c).unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob("src/**").is_match("src/a/b.rs"));
        assert!(glob("src/**/*.ts").is_match("src/x.ts"));
        assert!(glob("src/**/*.ts").is_match("src/a/b/x.ts"));
        assert!(!glob("src/*.ts").is_match("src/a/x.ts"));
        assert!(glob("test/").is_match("test/a.js"));
        assert!(!glob("test/").is_match("tests/a.js"));
        assert!(glob("a?.js").is_match("ab.js"));
        assert!(!glob("a.js").is_match("aXjs"), "dots are literal");
    }

    #[test]
    fn scope() {
        let c: Contract =
            toml::from_str("[scope]\nallow = [\"src/**\", \"test/**\"]\ndeny = [\"src/auth/**\"]\n").unwrap();
        assert!(c.in_scope("src/api/users.ts"));
        assert!(c.in_scope("test/a.test.js"));
        assert!(!c.in_scope("src/auth/session.ts"));
        assert!(!c.in_scope("package.json"));
        assert!(Contract::default().in_scope("anything"));
        assert!(toml::from_str::<Contract>("[scope]\nalow = []\n").is_err(), "typos are errors");
    }

    #[test]
    fn draft_parses() {
        let c: Contract = toml::from_str(&draft("t \"q\"", "g")).unwrap();
        assert_eq!(c.title, "t \"q\"");
        assert!(c.done.tests);
    }
}
