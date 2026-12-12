//! Verification beyond test integrity: does the test suite actually check the change?
//!
//! * **Diff coverage**: the share of changed lines the tests execute (LCOV from the stack's own tool).
//! * **Mutation**: each changed line is broken on purpose (a guard removed, a comparison flipped);
//!   a mutant no test notices means the change is not checked. Same idea as RoleGraph's `mutate`.
//! * **Flaky tests**: the suite run several times must give the same answer.
//!
//! Every number is computed here from tool output; nothing is taken from the agent. A check that cannot
//! run (no coverage tool, no test command) is a finding too: "could not check" never passes silently.

use crate::verification::{parse_diff, MODULE};
use adbox_core::*;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const CODE_EXT: &[&str] = &["js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx", "py", "rs", "go"];
const SKIP_DIRS: &[&str] = &["node_modules/", "target/", ".adbox/", "dist/", "build/", "__pycache__/", ".venv/"];

fn git(root: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git").args(args).current_dir(root).output().context("run git")?;
    anyhow::ensure!(out.status.success(), "git {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn is_source(path: &str) -> bool {
    let ext = path.rsplit('.').next().unwrap_or("");
    CODE_EXT.contains(&ext) && !crate::verification::is_test_file(path) && !SKIP_DIRS.iter().any(|d| path.contains(d))
}

/// Lines added since `base` in source files (not tests), including untracked new files.
pub fn added_source_lines(root: &Path, base: &str) -> Result<BTreeMap<String, Vec<(u32, String)>>> {
    let diff = git(root, &["diff", "--no-color", "--unified=0", "-M", base, "--", ".", ":(exclude).adbox"])?;
    let mut out: BTreeMap<String, Vec<(u32, String)>> = BTreeMap::new();
    for fd in parse_diff(&diff) {
        if !fd.deleted && is_source(&fd.path) && !fd.added.is_empty() {
            out.insert(fd.path, fd.added);
        }
    }
    for p in git(root, &["ls-files", "--others", "--exclude-standard", "--", ".", ":(exclude).adbox"])?.lines() {
        if is_source(p) {
            if let Ok(s) = std::fs::read_to_string(root.join(p)) {
                out.insert(p.to_string(), s.lines().enumerate().map(|(i, l)| (i as u32 + 1, l.to_string())).collect());
            }
        }
    }
    Ok(out)
}

/// A line that does something (not blank, a comment, a lone bracket or an import).
pub fn code_like(line: &str) -> bool {
    let t = line.trim();
    !(t.is_empty()
        || t.starts_with("//")
        || t.starts_with('#')
        || t.starts_with("/*")
        || t.starts_with('*')
        || t.chars().all(|c| "{}()[];,".contains(c))
        || t.starts_with("import ")
        || t.starts_with("use ")
        || t.starts_with("from ")
        || t.starts_with("mod ")
        || t.starts_with("pub mod "))
}

// ---------------- coverage ----------------

/// LCOV → path (relative to root) → line → hits.
pub fn parse_lcov(text: &str, root: &Path) -> BTreeMap<String, BTreeMap<u32, u64>> {
    let mut out: BTreeMap<String, BTreeMap<u32, u64>> = BTreeMap::new();
    let mut cur: Option<String> = None;
    let root_s = root.display().to_string();
    for l in text.lines() {
        if let Some(p) = l.strip_prefix("SF:") {
            let p = p.trim();
            let rel = p.strip_prefix(&root_s).map(|r| r.trim_start_matches('/')).unwrap_or(p);
            cur = Some(rel.trim_start_matches("./").replace('\\', "/"));
        } else if let Some(d) = l.strip_prefix("DA:") {
            let mut it = d.split(',');
            if let (Some(c), Some(n), Some(h)) = (cur.as_ref(), it.next(), it.next()) {
                if let (Ok(n), Ok(h)) = (n.trim().parse::<u32>(), h.trim().parse::<u64>()) {
                    let e = out.entry(c.clone()).or_default().entry(n).or_default();
                    *e = (*e).max(h);
                }
            }
        } else if l.starts_with("end_of_record") {
            cur = None;
        }
    }
    out
}

#[derive(Debug, Default, PartialEq)]
pub struct DiffCoverage {
    pub covered: usize,
    pub total: usize,
    /// path → uncovered line numbers
    pub uncovered: BTreeMap<String, Vec<u32>>,
}

impl DiffCoverage {
    pub fn pct(&self) -> f64 {
        if self.total == 0 {
            100.0
        } else {
            self.covered as f64 * 100.0 / self.total as f64
        }
    }
}

pub fn diff_coverage(
    added: &BTreeMap<String, Vec<(u32, String)>>,
    lcov: &BTreeMap<String, BTreeMap<u32, u64>>,
) -> DiffCoverage {
    let mut r = DiffCoverage::default();
    for (path, lines) in added {
        let file = lcov.get(path);
        for (n, text) in lines {
            let hit = match file {
                // the coverage tool knows which lines are executable
                Some(f) => match f.get(n) {
                    Some(h) => *h > 0,
                    None => continue,
                },
                // a changed file the tests never loaded: every line of code in it is uncovered
                None if code_like(text) => false,
                None => continue,
            };
            r.total += 1;
            if hit {
                r.covered += 1;
            } else {
                r.uncovered.entry(path.clone()).or_default().push(*n);
            }
        }
    }
    r
}

fn stacks(root: &Path) -> Vec<&'static str> {
    let mut s = vec![];
    if root.join("package.json").exists() {
        s.push("node");
    }
    if root.join("Cargo.toml").exists() {
        s.push("rust");
    }
    if ["pyproject.toml", "requirements.txt", "setup.py"].iter().any(|f| root.join(f).exists()) {
        s.push("python");
    }
    s
}

/// The commands that write LCOV to `{lcov}`: `coverage_command` from config (one argv or a list of
/// argvs), else the stack's usual tool.
pub fn coverage_commands(ctx: &Ctx) -> Vec<Vec<String>> {
    let strs = |v: &Value| -> Option<Vec<String>> {
        v.as_array()?.iter().map(|x| x.as_str().map(str::to_string)).collect::<Option<Vec<_>>>()
    };
    if let Some(v) = ctx.config.get("coverage_command") {
        if let Some(one) = strs(v) {
            return vec![one];
        }
        if let Some(many) = v.as_array().map(|a| a.iter().filter_map(strs).collect::<Vec<_>>()) {
            return many;
        }
    }
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    match stacks(ctx.root).first() {
        Some(&"node") => vec![v(&[
            "node",
            "--test",
            "--experimental-test-coverage",
            "--test-reporter=lcov",
            "--test-reporter-destination={lcov}",
        ])],
        Some(&"python") => vec![
            v(&["python3", "-m", "coverage", "run", "-m", "unittest", "discover"]),
            v(&["python3", "-m", "coverage", "lcov", "-o", "{lcov}"]),
        ],
        Some(&"rust") => vec![v(&["cargo", "llvm-cov", "--lcov", "--output-path", "{lcov}"])],
        _ => vec![],
    }
}

fn unavailable(rule_hint: &str, why: String) -> Finding {
    Finding::new(MODULE, "check-unavailable", Severity::High, format!("{rule_hint} could not run"), rule_hint)
        .with_message(format!(
            "{why}. A check that cannot run does not pass: install the tool or set the command in [verification]."
        ))
        .with_data(json!({"check": rule_hint}))
}

pub fn coverage_findings(ctx: &Ctx, base: &str, min: u64) -> Result<Vec<Finding>> {
    let added = added_source_lines(ctx.root, base)?;
    if added.is_empty() {
        return Ok(vec![]);
    }
    let cmds = coverage_commands(ctx);
    if cmds.is_empty() {
        return Ok(vec![unavailable("diff-coverage", "no coverage command for this stack".into())]);
    }
    let lcov_path = ctx.evidence_dir.join(format!("lcov-{}.info", now().replace(':', "")));
    let mut log = String::new();
    for c in &cmds {
        let argv: Vec<String> = c.iter().map(|a| a.replace("{lcov}", &lcov_path.display().to_string())).collect();
        let r = adbox_runner::run_project_timeout(&argv, ctx.root, Duration::from_secs(900))?;
        log.push_str(&format!("$ {}\nexit {}\n{}\n{}\n", argv.join(" "), r.status, r.stdout, r.stderr));
        if r.status != 0 && !lcov_path.exists() {
            let tail: String = r.stderr.lines().rev().take(3).collect::<Vec<_>>().join(" | ");
            return Ok(vec![unavailable("diff-coverage", format!("`{}` exited {}: {tail}", argv.join(" "), r.status))]);
        }
    }
    let text = std::fs::read_to_string(&lcov_path).unwrap_or_default();
    if text.is_empty() {
        return Ok(vec![unavailable("diff-coverage", "the coverage command wrote no LCOV".into())]);
    }
    let cov = diff_coverage(&added, &parse_lcov(&text, ctx.root));
    if cov.total == 0 || cov.pct() + 1e-9 >= min as f64 {
        return Ok(vec![]);
    }
    let detail: Vec<String> = cov.uncovered.iter().map(|(p, ls)| format!("{p}: {ls:?}")).collect();
    let mut e =
        Evidence::new("coverage", format!("{} of {} changed lines executed by the tests", cov.covered, cov.total));
    e.raw = Some(lcov_path.display().to_string());
    Ok(vec![Finding::new(
        MODULE,
        "diff-uncovered",
        Severity::High,
        format!("changed lines covered by tests: {:.0}% < {min}%", cov.pct()),
        "diff-coverage",
    )
    .with_message(format!("Uncovered changed lines: {}", detail.join("; ")))
    .with_data(json!({"covered": cov.covered, "total": cov.total, "min": min, "uncovered": cov.uncovered}))
    .with_evidence(e)])
}

// ---------------- mutation ----------------

const OPS: &[(&str, &str)] = &[
    ("===", "!=="),
    ("!==", "==="),
    ("==", "!="),
    ("!=", "=="),
    (">=", "<"),
    ("<=", ">"),
    ("&&", "||"),
    ("||", "&&"),
    (" and ", " or "),
    (" or ", " and "),
    (" > ", " <= "),
    (" < ", " >= "),
    ("true", "false"),
    ("false", "true"),
    ("True", "False"),
    ("False", "True"),
    (" + ", " - "),
    (" - ", " + "),
];

#[derive(Debug, Clone, PartialEq)]
pub struct Mutant {
    pub path: String,
    pub line: u32,
    pub original: String,
    pub mutated: String,
    pub op: String,
}

fn is_guard(t: &str) -> bool {
    (t.starts_with("if ") || t.starts_with("if(") || t.starts_with("unless "))
        && ["return", "throw", "raise", "panic!", "bail!", "abort", "exit"].iter().any(|k| t.contains(k))
}

/// One mutant per changed line of code: remove a guard, else flip the first operator found.
pub fn mutants(added: &BTreeMap<String, Vec<(u32, String)>>, max: usize) -> Vec<Mutant> {
    let mut out = vec![];
    for (path, lines) in added {
        for (n, text) in lines {
            if out.len() >= max {
                return out;
            }
            let t = text.trim();
            if !code_like(text) {
                continue;
            }
            if is_guard(t) {
                out.push(Mutant {
                    path: path.clone(),
                    line: *n,
                    original: text.clone(),
                    mutated: String::new(),
                    op: "remove guard".into(),
                });
                continue;
            }
            if let Some((a, b)) = OPS.iter().find(|(a, _)| text.contains(a)) {
                out.push(Mutant {
                    path: path.clone(),
                    line: *n,
                    original: text.clone(),
                    mutated: text.replacen(a, b, 1),
                    op: format!("{} → {}", a.trim(), b.trim()),
                });
            }
        }
    }
    out
}

fn pending_path(ctx: &Ctx) -> PathBuf {
    ctx.evidence_dir.parent().unwrap_or(&ctx.evidence_dir).join("mutation-pending.json")
}

/// Put back any file a killed mutation run left changed. Called before every run.
pub fn restore_pending(ctx: &Ctx) -> Result<Vec<String>> {
    let p = pending_path(ctx);
    let Ok(s) = std::fs::read_to_string(&p) else { return Ok(vec![]) };
    let v: Value = serde_json::from_str(&s).unwrap_or(Value::Null);
    let mut restored = vec![];
    if let (Some(path), Some(content)) = (v["path"].as_str(), v["content"].as_str()) {
        std::fs::write(ctx.root.join(path), content)?;
        restored.push(path.to_string());
    }
    std::fs::remove_file(&p)?;
    Ok(restored)
}

/// Restores the original file when dropped, even on an early return or a panic.
struct Restore<'a> {
    file: PathBuf,
    original: String,
    pending: &'a Path,
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        let _ = std::fs::write(&self.file, &self.original);
        let _ = std::fs::remove_file(self.pending);
    }
}

fn apply(content: &str, m: &Mutant) -> Option<String> {
    let mut lines: Vec<&str> = content.split('\n').collect();
    let i = m.line.checked_sub(1)? as usize;
    if lines.get(i).map(|l| l.trim_end_matches('\r')) != Some(m.original.trim_end_matches('\r')) {
        return None; // file moved on since the diff
    }
    lines[i] = &m.mutated;
    Some(lines.join("\n"))
}

pub fn mutation_findings(ctx: &Ctx, base: &str, tests: &[String]) -> Result<Vec<Finding>> {
    restore_pending(ctx)?;
    let added = added_source_lines(ctx.root, base)?;
    let max = ctx.cfg_i64("mutation_max", 15).max(1) as usize;
    let ms = mutants(&added, max);
    if ms.is_empty() {
        return Ok(vec![]);
    }
    if tests.is_empty() {
        return Ok(vec![unavailable("mutation", "no test command".into())]);
    }
    // baseline: the unmutated suite must pass, and sets the time budget per mutant
    let t0 = Instant::now();
    let base_run = adbox_runner::run_project_timeout(tests, ctx.root, Duration::from_secs(900))?;
    if base_run.status != 0 {
        return Ok(vec![]); // tests-failing is reported on its own; mutants mean nothing on a red suite
    }
    let budget = (t0.elapsed() * 3).max(Duration::from_secs(10));
    let pending = pending_path(ctx);
    let mut out = vec![];
    let mut killed = 0;
    for m in &ms {
        let file = ctx.root.join(&m.path);
        let Ok(original) = std::fs::read_to_string(&file) else { continue };
        let Some(mutated) = apply(&original, m) else { continue };
        std::fs::write(&pending, serde_json::to_vec(&json!({"path": m.path, "content": original}))?)?;
        let guard = Restore { file: file.clone(), original, pending: &pending };
        std::fs::write(&file, mutated)?;
        let r = adbox_runner::run_project_timeout(tests, ctx.root, budget)?;
        drop(guard);
        if r.status != 0 {
            killed += 1;
            continue;
        }
        let fp = format!("{}\0{}\0{}", m.path, m.original.trim(), m.op);
        out.push(
            Finding::new(
                MODULE,
                "mutant-survived",
                Severity::High,
                format!("{}:{}: {} — no test noticed", m.path, m.line, m.op),
                &fp,
            )
            .at(m.path.clone(), Some(m.line))
            .with_message(format!(
                "Line {} `{}` was changed to `{}` and every test still passed: this change is not checked. \
                 Add a test that fails on the mutant.",
                m.line,
                m.original.trim(),
                if m.mutated.is_empty() { "(removed)" } else { m.mutated.trim() }
            ))
            .with_data(
                json!({"path": m.path, "line": m.line, "original": m.original, "mutated": m.mutated, "op": m.op}),
            ),
        );
    }
    let _ = std::fs::write(
        ctx.evidence_dir.join(format!("mutation-{}.json", now().replace(':', ""))),
        serde_json::to_vec_pretty(&json!({"mutants": ms.len(), "killed": killed, "survived": out.len()}))?,
    );
    Ok(out)
}

// ---------------- flaky ----------------

pub fn flaky_findings(ctx: &Ctx, tests: &[String], runs: u64) -> Result<Vec<Finding>> {
    if tests.is_empty() {
        return Ok(vec![unavailable("flaky-tests", "no test command".into())]);
    }
    let mut statuses = vec![];
    for _ in 0..runs {
        statuses.push(adbox_runner::run_project_timeout(tests, ctx.root, Duration::from_secs(900))?.status);
    }
    let passed = statuses.iter().filter(|s| **s == 0).count();
    if passed == 0 || passed == statuses.len() {
        return Ok(vec![]);
    }
    Ok(vec![Finding::new(
        MODULE,
        "tests-flaky",
        Severity::High,
        format!("tests are flaky: {passed} of {runs} runs passed"),
        "flaky",
    )
    .with_message(format!("`{}` gave different results on the same code: {statuses:?}", tests.join(" ")))
    .with_data(json!({"runs": runs, "statuses": statuses}))])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lcov_and_diff_coverage() {
        let root = Path::new("/p");
        let lcov = "TN:\nSF:/p/src/a.js\nDA:1,1\nDA:2,0\nDA:4,3\nend_of_record\nSF:src/b.py\nDA:1,0\nend_of_record\n";
        let l = parse_lcov(lcov, root);
        assert_eq!(l["src/a.js"][&2], 0);
        assert_eq!(l["src/b.py"][&1], 0);
        let mut added = BTreeMap::new();
        added.insert("src/a.js".to_string(), vec![(1, "x()".into()), (2, "y()".into()), (3, "// c".into())]);
        added.insert("src/new.js".to_string(), vec![(1, "import z from 'z'".into()), (2, "z()".into())]);
        let c = diff_coverage(&added, &l);
        assert_eq!((c.covered, c.total), (1, 3), "line 3 not executable; new.js not loaded: its code line counts");
        assert_eq!(c.uncovered["src/a.js"], vec![2]);
        assert_eq!(c.uncovered["src/new.js"], vec![2]);
        assert!((c.pct() - 33.3).abs() < 0.1);
    }

    #[test]
    fn mutants_are_deterministic() {
        let mut added = BTreeMap::new();
        added.insert(
            "src/a.js".to_string(),
            vec![
                (1, "  if (user.id !== owner) return deny();".into()),
                (2, "  const ok = a === b && c;".into()),
                (3, "  // a comment with == inside".into()),
                (4, "  total = x + y;".into()),
                (5, "  call();".into()),
            ],
        );
        let ms = mutants(&added, 10);
        let ops: Vec<(u32, &str)> = ms.iter().map(|m| (m.line, m.op.as_str())).collect();
        assert_eq!(ops, vec![(1, "remove guard"), (2, "=== → !=="), (4, "+ → -")]);
        assert_eq!(ms[1].mutated, "  const ok = a !== b && c;");
        assert_eq!(mutants(&added, 1).len(), 1);
        assert_eq!(
            apply(
                "a\n  call();\nb",
                &Mutant {
                    line: 2,
                    original: "  call();".into(),
                    mutated: "x".into(),
                    path: String::new(),
                    op: String::new()
                }
            ),
            Some("a\nx\nb".into())
        );
        assert_eq!(apply("a\nchanged\n", &ms[0]), None, "stale diff: no mutation");
    }

    #[test]
    fn source_files() {
        assert!(is_source("src/a.ts"));
        assert!(!is_source("src/a.test.ts"));
        assert!(!is_source("node_modules/x/index.js"));
        assert!(!is_source("README.md"));
    }
}
