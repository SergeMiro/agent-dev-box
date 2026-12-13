//! Code Health: complexity, long functions, duplication, swallowed errors, architecture rules and the
//! debt register (TODO / FIXME / HACK markers), and dead code: a private function whose name appears
//! nowhere else in the project.
//!
//! Heuristic and language-light on purpose: JavaScript/TypeScript, Python, Rust, Go, Java, C#, PHP,
//! Ruby are read as text, functions are found by their header and their body by braces (or indentation
//! for Python). It does not build an AST; numbers are estimates and the thresholds are configurable.
//!
//! ```toml
//! [code-health]
//! max_complexity = 15        # decision points per function
//! max_function_lines = 80
//! duplicate_lines = 8        # identical non-blank lines in a row, in two places
//! new_only = true            # only files changed since [project] base (a ratchet for old code)
//! [[code-health.forbid]]     # architecture: what may not import what
//! from = "src/ui/**"
//! to = "src/db/**"
//! reason = "UI goes through src/api"
//! ```

use crate::task_contract::glob;
use adbox_core::{Ctx, Finding, FixPlan, Manifest, Module, Permissions, Prevention, RiskClass, Severity};
use adbox_runner::git;
use anyhow::Result;
use regex::Regex;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

pub const MODULE: &str = "code-health";

pub struct CodeHealth;

const EXTS: &[&str] =
    &["js", "jsx", "mjs", "cjs", "ts", "tsx", "py", "rs", "go", "java", "cs", "php", "rb", "kt", "swift"];

fn lang(path: &str) -> &str {
    path.rsplit('.').next().unwrap_or("")
}

/// Project source files (tracked and untracked, not ignored), without `.adbox/` and vendored code.
pub fn source_files(root: &Path) -> Vec<String> {
    let out = git(root, &["ls-files", "-co", "--exclude-standard", "--", ".", ":(exclude).adbox"]).unwrap_or_default();
    out.lines()
        .filter(|l| EXTS.contains(&lang(l)))
        .filter(|l| {
            !l.split('/').any(|c| matches!(c, "node_modules" | "vendor" | "dist" | "build" | "target" | "third_party"))
        })
        .filter(|l| !l.ends_with(".min.js"))
        .map(str::to_string)
        .collect()
}

fn changed_since(root: &Path, base: &str) -> Option<Vec<String>> {
    let mut v: Vec<String> =
        git(root, &["diff", "--name-only", &format!("{base}...HEAD")]).ok()?.lines().map(str::to_string).collect();
    v.extend(git(root, &["diff", "--name-only", "HEAD"]).unwrap_or_default().lines().map(str::to_string));
    v.extend(
        git(root, &["ls-files", "--others", "--exclude-standard"]).unwrap_or_default().lines().map(str::to_string),
    );
    Some(v)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Func {
    pub name: String,
    pub start: usize,
    pub end: usize,
    pub complexity: usize,
}

fn header_re() -> &'static Regex {
    static C: OnceLock<Regex> = OnceLock::new();
    C.get_or_init(|| {
        Regex::new(
            r"(?x)
            ^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*(?P<a>[A-Za-z_$][\w$]*)\s*\(   # js function
          | ^\s*(?:export\s+)?(?:const|let|var)\s+(?P<b>[A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>  # js arrow
          | ^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?fn\s+(?P<c>\w+)            # rust
          | ^\s*func\s+(?:\([^)]*\)\s*)?(?P<d>\w+)\s*\(                                                   # go
          | ^\s*(?:async\s+)?def\s+(?P<e>\w+)\s*\(                                                         # python
          | ^\s*(?:(?:public|private|protected|static|final|override|async|virtual|internal)\s+)+[\w<>\[\],.?\s]+?\s(?P<f>\w+)\s*\([^;]*$  # java/c#
          | ^\s*(?:public\s+|private\s+|protected\s+|static\s+)*function\s+(?P<g>\w+)\s*\(                  # php
            ",
        )
        .unwrap()
    })
}

fn decisions(line: &str, py: bool) -> usize {
    static C: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (c_like, python) = C.get_or_init(|| {
        (
            Regex::new(r"\b(if|for|while|case|catch|match)\b|&&|\|\||\?\s*[^.:?]|\belse\s+if\b").unwrap(),
            Regex::new(r"\b(if|elif|for|while|except|and|or|case)\b").unwrap(),
        )
    });
    // drop string literals and line comments, roughly
    let mut s = String::new();
    let mut q: Option<char> = None;
    let mut prev = ' ';
    for ch in line.chars() {
        match q {
            Some(c) if ch == c && prev != '\\' => q = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' || ch == '`' => q = Some(ch),
            None => s.push(ch),
        }
        prev = ch;
    }
    let s =
        if py { s.split('#').next().unwrap_or("").to_string() } else { s.split("//").next().unwrap_or("").to_string() };
    let re = if py { python } else { c_like };
    // `else if` counts once: the alternation already matched `if`
    re.find_iter(&s).filter(|m| !m.as_str().starts_with("else")).count()
}

/// Functions with their line span (1-based, inclusive) and a cyclomatic estimate (1 + decisions).
pub fn functions(path: &str, text: &str) -> Vec<Func> {
    let lines: Vec<&str> = text.lines().collect();
    let py = lang(path) == "py";
    let mut out = vec![];
    for (i, l) in lines.iter().enumerate() {
        let Some(c) = header_re().captures(l) else { continue };
        let name =
            ["a", "b", "c", "d", "e", "f", "g"].iter().find_map(|k| c.name(k)).map(|m| m.as_str()).unwrap_or("?");
        if matches!(name, "if" | "for" | "while" | "switch" | "catch" | "return" | "new") {
            continue;
        }
        let end = if py {
            let ind = l.len() - l.trim_start().len();
            let mut e = i;
            for (j, m) in lines.iter().enumerate().skip(i + 1) {
                if m.trim().is_empty() {
                    continue;
                }
                if m.len() - m.trim_start().len() <= ind {
                    break;
                }
                e = j;
            }
            e
        } else {
            let mut depth = 0i32;
            let mut opened = false;
            let mut e = i;
            'outer: for (j, m) in lines.iter().enumerate().skip(i) {
                for ch in m.chars() {
                    match ch {
                        '{' => {
                            depth += 1;
                            opened = true;
                        }
                        '}' => depth -= 1,
                        _ => {}
                    }
                    if opened && depth == 0 {
                        e = j;
                        break 'outer;
                    }
                }
                // an arrow function without braces, or a declaration without a body
                if !opened && (m.trim_end().ends_with(';') || j > i + 3) {
                    e = j;
                    break;
                }
                e = j;
            }
            e
        };
        let complexity = 1 + lines[i..=end].iter().skip(1).map(|l| decisions(l, py)).sum::<usize>();
        out.push(Func { name: name.to_string(), start: i + 1, end: end + 1, complexity });
    }
    out
}

fn swallowed(path: &str, text: &str) -> Vec<(usize, String)> {
    static C: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (js, py) = C.get_or_init(|| {
        (
            Regex::new(r"catch\s*(\([^)]*\))?\s*\{\s*(//[^\n]*)?\s*\}").unwrap(),
            Regex::new(r"(?m)^(\s*)except[^:\n]*:\s*(#[^\n]*)?\n\s*pass\b").unwrap(),
        )
    });
    let re = if lang(path) == "py" { py } else { js };
    re.find_iter(text)
        .map(|m| {
            (text[..m.start()].matches('\n').count() + 1, m.as_str().split_whitespace().collect::<Vec<_>>().join(" "))
        })
        .collect()
}

fn imports(path: &str, text: &str) -> Vec<(usize, String)> {
    static C: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (js, py) = C.get_or_init(|| {
        (
            Regex::new(r#"(?:import\s[^'"]*?from\s*|import\s*\(?\s*|require\s*\(\s*)['"]([^'"]+)['"]"#).unwrap(),
            Regex::new(r"(?m)^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))").unwrap(),
        )
    });
    let dir = Path::new(path).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
    let mut out = vec![];
    for (i, l) in text.lines().enumerate() {
        if lang(path) == "py" {
            for c in py.captures_iter(l) {
                let m = c.get(1).or(c.get(2)).unwrap().as_str();
                if !m.starts_with('.') {
                    out.push((i + 1, m.replace('.', "/")));
                }
            }
        } else {
            for c in js.captures_iter(l) {
                let m = &c[1];
                if m.starts_with('.') {
                    out.push((i + 1, normalize(&format!("{dir}/{m}"))));
                } else if m.starts_with('/') || m.starts_with("src/") {
                    out.push((i + 1, normalize(m.trim_start_matches('/'))));
                }
            }
        }
    }
    out
}

fn normalize(p: &str) -> String {
    let mut parts: Vec<&str> = vec![];
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    parts.join("/")
}

/// The import target matches `to` as written or with a source extension / index file.
fn target_matches(to: &Regex, target: &str) -> bool {
    to.is_match(target)
        || EXTS.iter().any(|e| to.is_match(&format!("{target}.{e}")) || to.is_match(&format!("{target}/index.{e}")))
        || to.is_match(&format!("{target}/__init__.py"))
}

fn markers(text: &str) -> Vec<(usize, String, String)> {
    static C: OnceLock<Regex> = OnceLock::new();
    let re = C.get_or_init(|| Regex::new(r"(?:#|//|/\*|\*|--)\s*(TODO|FIXME|HACK|XXX)\b[:(]?\s*(.*)").unwrap());
    text.lines()
        .enumerate()
        .filter_map(|(i, l)| re.captures(l).map(|c| (i + 1, c[1].to_string(), c[2].trim().to_string())))
        .collect()
}

fn ident_re() -> &'static Regex {
    static C: OnceLock<Regex> = OnceLock::new();
    C.get_or_init(|| Regex::new(r"[A-Za-z_$][\w$]*").unwrap())
}

/// Methods called by a language or a framework, never by name in the project.
const IMPLICIT: &[&str] = &[
    "main",
    "init",
    "new",
    "fmt",
    "drop",
    "from",
    "into",
    "eq",
    "ne",
    "hash",
    "clone",
    "default",
    "deref",
    "deref_mut",
    "next",
    "cmp",
    "partial_cmp",
    "from_str",
    "as_ref",
    "as_mut",
    "index",
    "serialize",
    "deserialize",
    "try_from",
    "poll",
    "call",
    "render",
    "setup",
    "teardown",
    "constructor",
    "toString",
    "valueOf",
];

/// A function only its own file (or package) can call, so "no other mention" means unused.
/// Decorated / attributed functions are skipped: a framework calls them.
fn private_fn(path: &str, lines: &[&str], idx: usize, name: &str) -> bool {
    if IMPLICIT.contains(&name) || name.starts_with("test") || name.starts_with("__") {
        return false;
    }
    let prev = lines[..idx].iter().rev().map(|l| l.trim()).find(|l| !l.is_empty()).unwrap_or("");
    if prev.starts_with("#[") || prev.starts_with('@') || prev.starts_with("[") {
        return false;
    }
    let head = lines[idx].trim_start();
    match lang(path) {
        "rs" => !head.starts_with("pub") && !head.contains("extern"),
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" => !head.starts_with("export") && !head.starts_with("static"),
        "py" => name.starts_with('_'),
        "go" => name.chars().next().is_some_and(|c| c.is_lowercase()),
        "java" | "cs" | "php" | "kt" | "swift" => head.starts_with("private"),
        _ => false,
    }
}

impl Module for CodeHealth {
    fn manifest(&self) -> Manifest {
        Manifest {
            id: MODULE.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            summary: "complexity, long functions, duplication, swallowed errors, architecture rules, debt register"
                .into(),
            provides: vec!["code-health".into(), "debt".into()],
            requires: vec![],
            permissions: Permissions { paths: vec![".".into()], hosts: vec![], tools: vec!["git".into()] },
            rules: [
                "complexity",
                "long-function",
                "duplication",
                "swallowed-error",
                "architecture",
                "debt",
                "dead-code",
            ]
            .map(String::from)
            .to_vec(),
        }
    }

    fn detect(&self, ctx: &Ctx) -> Result<Vec<Finding>> {
        let max_cx = ctx.cfg_i64("max_complexity", 15) as usize;
        let max_lines = ctx.cfg_i64("max_function_lines", 80) as usize;
        let dup_n = ctx.cfg_i64("duplicate_lines", 8).max(3) as usize;
        let files = source_files(ctx.root);
        // ratchet: rules apply to changed files; duplication compares them with all files
        let scope: Option<Vec<String>> = if ctx.cfg_bool("new_only", false) {
            ctx.cfg_str("base").and_then(|b| changed_since(ctx.root, &b))
        } else {
            None
        };
        let in_scope = |f: &str| match &scope {
            None => true,
            Some(s) => s.iter().any(|x| x == f),
        };
        let forbid: Vec<(Regex, Regex, String, String, String)> = ctx
            .config
            .get("forbid")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|r| {
                let (from, to) = (r["from"].as_str()?, r["to"].as_str()?);
                Some((
                    glob(from),
                    glob(to),
                    from.to_string(),
                    to.to_string(),
                    r["reason"].as_str().unwrap_or("").to_string(),
                ))
            })
            .collect();
        let mut out = vec![];
        let mut windows: BTreeMap<String, Vec<(String, usize)>> = BTreeMap::new();
        let mut names: BTreeMap<String, usize> = BTreeMap::new();
        let mut private_fns: Vec<(String, Func)> = vec![];
        for f in &files {
            let Ok(text) = std::fs::read_to_string(ctx.root.join(f)) else { continue };
            if text.len() > 2 << 20 {
                continue;
            }
            for w in ident_re().find_iter(&text) {
                *names.entry(w.as_str().to_string()).or_default() += 1;
            }
            let norm: Vec<(usize, String)> = text
                .lines()
                .enumerate()
                .map(|(i, l)| (i + 1, l.split_whitespace().collect::<Vec<_>>().join(" ")))
                .filter(|(_, l)| l.len() > 3 && !matches!(l.as_str(), "}" | "};" | "});" | ")" | "]" | "end"))
                .collect();
            for w in norm.windows(dup_n) {
                let key = w.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n");
                windows.entry(key).or_default().push((f.clone(), w[0].0));
            }
            if !in_scope(f) {
                continue;
            }
            let lines: Vec<&str> = text.lines().collect();
            for func in functions(f, &text) {
                if private_fn(f, &lines, func.start - 1, &func.name) {
                    private_fns.push((f.clone(), func.clone()));
                }
                let n = func.end - func.start + 1;
                if func.complexity > max_cx {
                    out.push(
                        Finding::new(
                            MODULE,
                            "complexity",
                            Severity::Medium,
                            format!("{} in {f} is complex ({})", func.name, func.complexity),
                            &format!("{f}:{}", func.name),
                        )
                        .with_message(format!("cyclomatic estimate {} > {max_cx}; split it", func.complexity))
                        .at(f.clone(), Some(func.start as u32))
                        .with_data(json!({"function": func.name, "complexity": func.complexity, "limit": max_cx})),
                    );
                }
                if n > max_lines {
                    out.push(
                        Finding::new(
                            MODULE,
                            "long-function",
                            Severity::Low,
                            format!("{} in {f} has {n} lines", func.name),
                            &format!("{f}:{}", func.name),
                        )
                        .with_message(format!("{n} lines > {max_lines}"))
                        .at(f.clone(), Some(func.start as u32))
                        .with_data(json!({"function": func.name, "lines": n, "limit": max_lines})),
                    );
                }
            }
            for (line, snippet) in swallowed(f, &text) {
                out.push(
                    Finding::new(
                        MODULE,
                        "swallowed-error",
                        Severity::Medium,
                        format!("error swallowed in {f}"),
                        &format!("{f}:{snippet}"),
                    )
                    .with_message(format!("`{snippet}`: handle, log or rethrow it"))
                    .at(f.clone(), Some(line as u32)),
                );
            }
            for (from, to, fs, ts, reason) in &forbid {
                if !from.is_match(f) {
                    continue;
                }
                for (line, target) in imports(f, &text) {
                    if target_matches(to, &target) {
                        out.push(
                            Finding::new(
                                MODULE,
                                "architecture",
                                Severity::High,
                                format!("{f} imports {target} ({fs} may not use {ts})"),
                                &format!("{f}->{target}"),
                            )
                            .with_message(if reason.is_empty() {
                                format!("{fs} may not import {ts}")
                            } else {
                                reason.clone()
                            })
                            .at(f.clone(), Some(line as u32))
                            .with_data(json!({"from": fs, "to": ts, "import": target})),
                        );
                    }
                }
            }
            for (line, kind, text) in markers(&text) {
                out.push(
                    Finding::new(
                        MODULE,
                        "debt",
                        Severity::Info,
                        format!("{kind} in {f}: {text}"),
                        &format!("{f}:{kind}:{text}"),
                    )
                    .with_message(text.clone())
                    .at(f.clone(), Some(line as u32))
                    .with_data(json!({"marker": kind})),
                );
            }
        }
        if ctx.cfg_bool("dead_code", true) {
            for (f, func) in &private_fns {
                if names.get(&func.name).copied().unwrap_or(0) <= 1 {
                    out.push(
                        Finding::new(
                            MODULE,
                            "dead-code",
                            Severity::Low,
                            format!("{} in {f} is never used", func.name),
                            &format!("{f}:{}:dead", func.name),
                        )
                        .with_message(format!(
                            "private function {} ({} lines) is not referenced anywhere in the project; delete it",
                            func.name,
                            func.end - func.start + 1
                        ))
                        .at(f.clone(), Some(func.start as u32))
                        .with_data(json!({"function": func.name})),
                    );
                }
            }
        }
        // one finding per pair of places, not per overlapping window
        let mut seen: Vec<(String, usize, String, usize)> = vec![];
        for (key, places) in &windows {
            if places.len() < 2 || !places.iter().any(|(f, _)| in_scope(f)) {
                continue;
            }
            // lead with a place in scope, so the finding points at the new code
            let mut ps = places.clone();
            ps.sort_by_key(|(f, _)| !in_scope(f));
            let (a, b) = (&ps[0], &ps[1]);
            if a.0 == b.0 && b.1 < a.1 + dup_n {
                continue;
            }
            let near = seen.iter().any(|(fa, la, fb, lb)| {
                *fa == a.0 && *fb == b.0 && a.1.abs_diff(*la) < dup_n && b.1.abs_diff(*lb) < dup_n
            });
            if near {
                continue;
            }
            seen.push((a.0.clone(), a.1, b.0.clone(), b.1));
            let h = &adbox_core::sha256_hex(key.as_bytes())[..12];
            out.push(
                Finding::new(
                    MODULE,
                    "duplication",
                    Severity::Medium,
                    format!("{dup_n}+ lines duplicated: {}:{} and {}:{}", a.0, a.1, b.0, b.1),
                    h,
                )
                .with_message(format!("the same {dup_n} lines appear {} times; extract them", places.len()))
                .at(a.0.clone(), Some(a.1 as u32))
                .with_data(json!({"places": places.iter().map(|(f, l)| format!("{f}:{l}")).collect::<Vec<_>>()})),
            );
        }
        Ok(out)
    }

    fn plan_fix(&self, _ctx: &Ctx, f: &Finding) -> Result<FixPlan> {
        let what = match f.rule.as_str() {
            "complexity" | "long-function" => "Split the function into smaller ones with names that say what they do; keep behaviour and tests unchanged.",
            "duplication" => "Extract the duplicated lines into one function used by every place listed in the finding data.",
            "swallowed-error" => "Handle the error: log it with context, recover deliberately, or rethrow. An empty handler hides failures.",
            "architecture" => "Remove the forbidden import; go through the layer the rule's reason names.",
            "dead-code" => "Delete the unused function (and anything only it used). If it is called by reflection or a framework, say so in a comment and accept the finding instead.",
            _ => "Resolve the marker or move it to the issue tracker, then delete the comment.",
        };
        Ok(FixPlan {
            finding_id: f.id.clone(),
            summary: f.title.clone(),
            risk: RiskClass::Low,
            files: f.location.iter().map(|l| l.path.clone()).collect(),
            steps: vec![],
            agent_prompt: format!(
                "{what}\n\nFinding {}: {}\n{}\nThen run `adbox verify --id {}`.",
                f.id, f.title, f.message, f.id
            ),
            human_steps: vec![],
        })
    }

    fn prevent(&self, _ctx: &Ctx, f: &Finding) -> Result<Prevention> {
        Ok(Prevention {
            kind: "policy".into(),
            summary: match f.rule.as_str() {
                "architecture" => {
                    "keep the [[code-health.forbid]] rule and set [rules.code-health] mode = \"enforce\"".into()
                }
                _ => "set [code-health] new_only = true and enforce code-health: new code may not add more".into(),
            },
            content: Some("[rules.code-health]\nmode = \"enforce\"\nmin_severity = \"medium\"\n".into()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn functions_and_complexity() {
        let js = "function a(x) {\n  if (x) { return 1; }\n  for (;;) { if (x && y) break; }\n  return x ? 1 : 2;\n}\nconst b = (y) => {\n  return y;\n};\n";
        let f = functions("a.js", js);
        assert_eq!(f[0], Func { name: "a".into(), start: 1, end: 5, complexity: 6 });
        assert_eq!((f[1].name.as_str(), f[1].start, f[1].end, f[1].complexity), ("b", 6, 8, 1));
        let py = "def h(x):\n    if x and y:\n        return 1\n    elif z:\n        pass\n    return 2\n\ndef k():\n    return 3\n";
        let f = functions("a.py", py);
        assert_eq!((f[0].name.as_str(), f[0].end, f[0].complexity), ("h", 6, 4));
        assert_eq!((f[1].name.as_str(), f[1].start), ("k", 8));
        // strings and comments do not count
        assert_eq!(decisions(r#"log("if && for") // while"#, false), 0);
    }

    #[test]
    fn swallowed_imports_markers() {
        assert_eq!(swallowed("a.js", "try { x() } catch (e) {}\n").len(), 1);
        assert_eq!(swallowed("a.js", "try { x() } catch (e) { log(e) }\n").len(), 0);
        assert_eq!(swallowed("a.py", "try:\n    x()\nexcept Exception:\n    pass\n")[0].0, 3);
        let i = imports(
            "src/ui/page.js",
            "import db from '../db/conn';\nconst x = require('./x');\nimport React from 'react';\n",
        );
        assert_eq!(i, vec![(1, "src/db/conn".to_string()), (2, "src/ui/x".to_string())]);
        assert!(target_matches(&glob("src/db/**"), "src/db/conn"));
        assert_eq!(imports("app/a.py", "from app.db import conn\nimport os\n")[0].1, "app/db");
        assert_eq!(markers("x // TODO: later\n# FIXME(security) prices\n")[1].1, "FIXME");
    }

    #[test]
    fn private_functions() {
        let rs = ["fn a() {}", "pub fn b() {}", "#[test]", "fn c() {}", "fn fmt() {}"];
        assert!(private_fn("x.rs", &rs, 0, "a"));
        assert!(!private_fn("x.rs", &rs, 1, "b"));
        assert!(!private_fn("x.rs", &rs, 3, "c"), "attributed");
        assert!(!private_fn("x.rs", &rs, 4, "fmt"), "trait method");
        let js = ["function a() {}", "export function b() {}", "@Get()", "handler() {}"];
        assert!(private_fn("x.js", &js, 0, "a"));
        assert!(!private_fn("x.js", &js, 1, "b"));
        assert!(!private_fn("x.ts", &js, 3, "handler"));
        assert!(private_fn("x.py", &["def _h():"], 0, "_h"));
        assert!(!private_fn("x.py", &["def h():"], 0, "h"), "public Python may be imported from outside");
        assert!(private_fn("x.go", &["func helper() {"], 0, "helper"));
        assert!(!private_fn("x.go", &["func Helper() {"], 0, "Helper"));
    }
}
