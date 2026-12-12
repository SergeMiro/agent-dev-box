//! Verification (minimum for MVP): test integrity of a change and the project's own test run.
//!
//! Detects what agents do to make a red build green: delete test files, drop assertions or test
//! cases, add `.skip` / `#[ignore]`. The diff is taken against a base ref; the verdict is computed
//! here, never taken from the agent.

use adbox_core::*;
use anyhow::{Context, Result};
use regex::Regex;
use serde_json::json;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

pub struct Verification;
pub const MODULE: &str = "verification";

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).expect("valid regex"))
}

fn test_file_re() -> &'static Regex {
    static C: OnceLock<Regex> = OnceLock::new();
    re(&C, r"(^|/)(tests?|__tests__|specs?)/|[._-](test|spec)s?\.[A-Za-z]+$|(^|/)test_[^/]*\.py$|_test\.(py|go|rs)$")
}
fn assert_re() -> &'static Regex {
    static C: OnceLock<Regex> = OnceLock::new();
    re(
        &C,
        r"\bassert\w*(\.\w+)*!?\s*\(|\bassert\s+\S|\bexpect\s*\(|\.should\b|\bt\.(equal|ok|deepEqual|strictEqual|throws|is|true|false|assert)\w*\s*\(|\bself\.assert\w+\s*\(|\bdebug_assert\w*!",
    )
}
fn case_re() -> &'static Regex {
    static C: OnceLock<Regex> = OnceLock::new();
    re(&C, r#"#\[(tokio::)?test\]|\bdef\s+test_\w+|\b(it|test)\s*\(\s*['"`]|\bfunc\s+Test\w+\("#)
}
fn skip_re() -> &'static Regex {
    static C: OnceLock<Regex> = OnceLock::new();
    re(
        &C,
        r"\.(skip|only|todo)\s*\(|\b(xit|xdescribe|xtest)\s*\(|#\[ignore|@pytest\.mark\.(skip|xfail)|@unittest\.skip|\bt\.Skip\w*\(",
    )
}

pub fn is_test_file(path: &str) -> bool {
    test_file_re().is_match(path)
}

#[derive(Debug, Default, PartialEq)]
pub struct FileDiff {
    pub path: String,
    pub deleted: bool,
    pub removed: Vec<String>,
    pub added: Vec<(u32, String)>,
}

pub fn parse_diff(text: &str) -> Vec<FileDiff> {
    let mut files: Vec<FileDiff> = vec![];
    let mut new_line = 0u32;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            let path = rest.rsplit(" b/").next().unwrap_or(rest).to_string();
            files.push(FileDiff { path, ..Default::default() });
            continue;
        }
        let Some(cur) = files.last_mut() else { continue };
        if line.starts_with("deleted file mode") {
            cur.deleted = true;
        } else if line.starts_with("+++ ") || line.starts_with("--- ") || line.starts_with("index ") {
        } else if let Some(h) = line.strip_prefix("@@ ") {
            // @@ -a,b +c,d @@
            new_line = h
                .split_whitespace()
                .find(|p| p.starts_with('+'))
                .and_then(|p| p[1..].split(',').next())
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
        } else if let Some(a) = line.strip_prefix('+') {
            cur.added.push((new_line, a.to_string()));
            new_line += 1;
        } else if let Some(r) = line.strip_prefix('-') {
            cur.removed.push(r.to_string());
        } else if line.starts_with(' ') {
            new_line += 1;
        }
    }
    files
}

pub fn integrity_findings(diff: &[FileDiff], base: &str) -> Vec<Finding> {
    let mut out = vec![];
    let count = |lines: &mut dyn Iterator<Item = &String>, r: &Regex| lines.filter(|l| r.is_match(l)).count();
    for fd in diff {
        let test_file = is_test_file(&fd.path);
        let rust = fd.path.ends_with(".rs");
        if !test_file && !rust {
            continue;
        }
        if fd.deleted && test_file {
            out.push(
                Finding::new(
                    MODULE,
                    "test-deleted",
                    Severity::High,
                    format!("test file deleted: {}", fd.path),
                    &fd.path,
                )
                .with_message(format!(
                    "{} was deleted relative to {base}. Restore it, or a human waives the removal.",
                    fd.path
                ))
                .at(fd.path.clone(), None)
                .with_data(json!({"base": base})),
            );
            continue;
        }
        let rem_a = count(&mut fd.removed.iter(), assert_re());
        let add_a = count(&mut fd.added.iter().map(|(_, l)| l), assert_re());
        let rem_c = count(&mut fd.removed.iter(), case_re());
        let add_c = count(&mut fd.added.iter().map(|(_, l)| l), case_re());
        if (test_file || rem_c > 0) && (rem_a > add_a || rem_c > add_c) {
            out.push(
                Finding::new(MODULE, "test-weakened", Severity::High, format!("tests weakened in {}", fd.path), &fd.path)
                    .with_message(format!(
                        "Relative to {base}: assertions {rem_a} removed / {add_a} added, test cases {rem_c} removed / {add_c} added."
                    ))
                    .at(fd.path.clone(), None)
                    .with_data(json!({"base": base, "assertions_removed": rem_a, "assertions_added": add_a,
                                      "cases_removed": rem_c, "cases_added": add_c})),
            );
        }
        for (line, text) in &fd.added {
            if skip_re().is_match(text) {
                let fp = format!("{}|{}", fd.path, text.trim());
                out.push(
                    Finding::new(MODULE, "test-skipped", Severity::High, format!("test disabled in {}", fd.path), &fp)
                        .with_message(format!("Added `{}` relative to {base}.", text.trim()))
                        .at(fd.path.clone(), Some(*line))
                        .with_data(json!({"base": base, "line": text.trim()})),
                );
            }
        }
    }
    out
}

fn git(root: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git").args(args).current_dir(root).output().context("run git")?;
    if !out.status.success() {
        anyhow::bail!("git {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The ref the change is measured against.
pub fn base_ref(ctx: &Ctx) -> Option<String> {
    if let Some(b) = ctx.cfg_str("base_ref") {
        return Some(b);
    }
    let wanted = ctx
        .cfg_str("base")
        .map(|b| vec![b])
        .unwrap_or_else(|| vec!["origin/main".into(), "origin/master".into(), "main".into(), "master".into()]);
    for b in wanted {
        if let Ok(mb) = git(ctx.root, &["merge-base", "HEAD", &b]) {
            return Some(mb.trim().to_string());
        }
    }
    git(ctx.root, &["rev-parse", "HEAD"]).ok().map(|s| s.trim().to_string())
}

impl Module for Verification {
    fn manifest(&self) -> Manifest {
        Manifest {
            id: MODULE.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            summary: "Test integrity, diff coverage, mutation of changed lines, flaky tests, the project's test run"
                .into(),
            provides: vec!["test-integrity".into(), "tests".into()],
            requires: vec![],
            permissions: Permissions { paths: vec![".".into()], hosts: vec![], tools: vec!["git".into()] },
            rules: vec![
                "test-deleted".into(),
                "test-weakened".into(),
                "test-skipped".into(),
                "tests-failing".into(),
                "diff-uncovered".into(),
                "mutant-survived".into(),
                "tests-flaky".into(),
                "check-unavailable".into(),
            ],
        }
    }

    fn detect(&self, ctx: &Ctx) -> Result<Vec<Finding>> {
        let mut out = vec![];
        let tests: Vec<String> = ctx
            .config
            .get("test_command")
            .and_then(|c| c.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        if ctx.root.join(".git").exists() {
            if let Some(base) = base_ref(ctx) {
                let diff =
                    git(ctx.root, &["diff", "--no-color", "--unified=0", "-M", &base, "--", ".", ":(exclude).adbox"])?;
                let short = &base[..base.len().min(10)];
                out.extend(integrity_findings(&parse_diff(&diff), short));
                // the deep checks are slow: never in the Stop hook (`fast`)
                if !ctx.cfg_bool("fast", false) {
                    let min = ctx.cfg_i64("diff_coverage_min", 0);
                    if min > 0 {
                        out.extend(crate::deep::coverage_findings(ctx, &base, min as u64)?);
                    }
                    if ctx.cfg_bool("mutation", false) {
                        out.extend(crate::deep::mutation_findings(ctx, &base, &tests)?);
                    }
                }
            }
        }
        let runs = ctx.cfg_i64("flaky_runs", 0);
        if runs > 1 && !ctx.cfg_bool("fast", false) {
            out.extend(crate::deep::flaky_findings(ctx, &tests, runs as u64)?);
        }
        if ctx.cfg_bool("run_tests", false) {
            if let Some(cmd) = ctx.config.get("test_command").and_then(|c| c.as_array()) {
                let argv: Vec<String> = cmd.iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
                if !argv.is_empty() {
                    let r = run_tests(ctx.root, &argv, &ctx.evidence_dir)?;
                    if r.status != 0 {
                        let mut e = Evidence::new("tests", format!("`{}` exited {}", argv.join(" "), r.status));
                        e.raw = Some(r.log);
                        out.push(
                            Finding::new(MODULE, "tests-failing", Severity::High, "project tests fail", "tests")
                                .with_message(format!("`{}` exited {}", argv.join(" "), r.status))
                                .with_data(json!({"command": argv}))
                                .with_evidence(e),
                        );
                    }
                }
            }
        }
        Ok(out)
    }

    fn plan_fix(&self, _ctx: &Ctx, f: &Finding) -> Result<FixPlan> {
        let path = f.location.as_ref().map(|l| l.path.clone()).unwrap_or_default();
        Ok(FixPlan {
            finding_id: f.id.clone(),
            summary: format!("restore test integrity ({})", f.rule),
            risk: RiskClass::Low,
            files: if path.is_empty() { vec![] } else { vec![path.clone()] },
            steps: vec![],
            agent_prompt: match f.rule.as_str() {
                "diff-uncovered" | "mutant-survived" => format!(
                    "adbox finding {id} ({rule}): {msg}\nWrite tests that execute and check these lines; a test that \
                     fails on the broken version is the proof. Do not delete or simplify the code to dodge the check. \
                     Then run `adbox verify --id {id}`.",
                    id = f.id,
                    rule = f.rule,
                    msg = f.message
                ),
                "tests-flaky" => format!(
                    "adbox finding {id}: {msg}\nFind the order, time or shared-state dependency and remove it; \
                     never retry or skip the test. Then run `adbox verify --id {id}`.",
                    id = f.id,
                    msg = f.message
                ),
                "check-unavailable" => format!(
                    "adbox finding {id}: {msg}\nThis is the human's call (tool install or [verification] command).",
                    id = f.id,
                    msg = f.message
                ),
                _ => format!(
                    "Test integrity (adbox finding {id}, rule {rule}): {msg}\n\
                     Restore the removed or disabled checks in {path} and fix the code under test instead. \
                     If the test is genuinely obsolete, stop and ask the human for a waiver: do not decide it yourself. \
                     Then run `adbox verify --id {id}`.",
                    id = f.id,
                    rule = f.rule,
                    msg = f.message
                ),
            },
            human_steps: vec!["If removing the test is intended, add a waiver with a reason and expiry (human).".into()],
        })
    }

    fn prevent(&self, _ctx: &Ctx, _f: &Finding) -> Result<Prevention> {
        Ok(Prevention {
            kind: "hook".into(),
            summary: "Keep the Stop hook on: it re-runs test integrity before the agent may finish".into(),
            content: Some("adbox agent-install --agent claude".into()),
        })
    }
}

pub struct TestRun {
    pub status: i32,
    pub log: String,
}

pub fn run_tests(root: &Path, argv: &[String], evidence_dir: &Path) -> Result<TestRun> {
    let out = adbox_runner::run_project(argv, root)?;
    let log = evidence_dir.join(format!("tests-{}.log", now().replace(':', "")));
    std::fs::write(
        &log,
        format!("$ {}\nexit {}\n--- stdout\n{}\n--- stderr\n{}", argv.join(" "), out.status, out.stdout, out.stderr),
    )?;
    Ok(TestRun { status: out.status, log: log.display().to_string() })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIFF: &str = r#"diff --git a/tests/api.test.ts b/tests/api.test.ts
index 1..2 100644
--- a/tests/api.test.ts
+++ b/tests/api.test.ts
@@ -10,2 +10,2 @@ describe
-    assert.strictEqual(res.status, 403);
-    expect(body.owner).toBe(user.id);
+    expect(res.status).toBeDefined();
@@ -30,0 +29,1 @@
+  it.skip('rejects other tenants', async () => {
diff --git a/tests/old_test.py b/tests/old_test.py
deleted file mode 100644
--- a/tests/old_test.py
+++ /dev/null
@@ -1,3 +0,0 @@
-def test_a():
-    assert 1
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -40,4 +40,0 @@
-    #[test]
-    fn guards() {
-        assert_eq!(check(), Ok(()));
-    }
diff --git a/src/app.ts b/src/app.ts
--- a/src/app.ts
+++ b/src/app.ts
@@ -1 +1 @@
-const x = expect(1)
+const x = 2
"#;

    #[test]
    fn detects_deleted_weakened_and_skipped() {
        let f = integrity_findings(&parse_diff(DIFF), "abc");
        let rules: Vec<(&str, &str)> =
            f.iter().map(|f| (f.rule.as_str(), f.location.as_ref().unwrap().path.as_str())).collect();
        assert!(rules.contains(&("test-weakened", "tests/api.test.ts")), "{rules:?}");
        assert!(rules.contains(&("test-skipped", "tests/api.test.ts")));
        assert!(rules.contains(&("test-deleted", "tests/old_test.py")));
        assert!(rules.contains(&("test-weakened", "src/lib.rs")), "inline rust test removed");
        assert!(!rules.iter().any(|(_, p)| *p == "src/app.ts"), "non-test files ignored");
        let skip = f.iter().find(|f| f.rule == "test-skipped").unwrap();
        assert_eq!(skip.location.as_ref().unwrap().line, Some(29));
    }

    #[test]
    fn adding_tests_is_fine() {
        let d = "diff --git a/t/x.test.js b/t/x.test.js\n--- a/t/x.test.js\n+++ b/t/x.test.js\n@@ -1,0 +1,2 @@\n+it('a', () => {\n+  expect(1).toBe(1)\n";
        assert!(integrity_findings(&parse_diff(d), "b").is_empty());
    }

    #[test]
    fn test_file_patterns() {
        for p in ["tests/a.rs", "src/__tests__/x.js", "a.test.ts", "b.spec.js", "test_x.py", "pkg/x_test.go"] {
            assert!(is_test_file(p), "{p}");
        }
        for p in ["src/app.ts", "latest.py", "contest/main.rs"] {
            assert!(!is_test_file(p), "{p}");
        }
    }
}
