//! Supply Chain: vulnerable dependencies via OSV-Scanner, a deterministic upgrade plan per stack.

use crate::rel;
use adbox_core::version::{cmp_versions, major};
use adbox_core::*;
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::Path;

pub struct SupplyChain;

pub const MODULE: &str = "supply-chain";
pub const RULE: &str = "vulnerable-dependency";

fn norm(eco: &str, name: &str) -> String {
    if eco == "PyPI" {
        name.to_ascii_lowercase().replace(['_', '.'], "-")
    } else {
        name.to_string()
    }
}

/// For one advisory: None = does not concern this package; Some(None) = affected, no fix; Some(Some(v)) = fixed in v.
fn fixed_for(vuln: &Value, eco: &str, name: &str, current: &str) -> Option<Option<String>> {
    let mut concerns = false;
    for aff in vuln.get("affected").and_then(|a| a.as_array()).into_iter().flatten() {
        let pe = aff.pointer("/package/ecosystem").and_then(|v| v.as_str()).unwrap_or("");
        let pn = aff.pointer("/package/name").and_then(|v| v.as_str()).unwrap_or("");
        if pe != eco || norm(eco, pn) != norm(eco, name) {
            continue;
        }
        concerns = true;
        for range in aff.get("ranges").and_then(|r| r.as_array()).into_iter().flatten() {
            if range.get("type").and_then(|t| t.as_str()) == Some("GIT") {
                continue;
            }
            let mut introduced: Option<String> = None;
            for ev in range.get("events").and_then(|e| e.as_array()).into_iter().flatten() {
                if let Some(i) = ev.get("introduced").and_then(|v| v.as_str()) {
                    introduced = Some(i.to_string());
                } else if let Some(fx) = ev.get("fixed").and_then(|v| v.as_str()) {
                    if let Some(i) = introduced.take() {
                        let from_ok = i == "0" || cmp_versions(current, &i) != Ordering::Less;
                        if from_ok && cmp_versions(current, fx) == Ordering::Less {
                            return Some(Some(fx.to_string()));
                        }
                    }
                } else if let Some(la) = ev.get("last_affected").and_then(|v| v.as_str()) {
                    if let Some(i) = introduced.take() {
                        let from_ok = i == "0" || cmp_versions(current, &i) != Ordering::Less;
                        if from_ok && cmp_versions(current, la) != Ordering::Greater {
                            return Some(None);
                        }
                    }
                }
            }
        }
    }
    concerns.then_some(None)
}

fn is_direct(root: &Path, dir: &str, eco: &str, name: &str) -> bool {
    let d = root.join(dir);
    match eco {
        "npm" => std::fs::read_to_string(d.join("package.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .map(|p| {
                ["dependencies", "devDependencies", "optionalDependencies"]
                    .iter()
                    .any(|k| p.get(k).and_then(|m| m.get(name)).is_some())
            })
            .unwrap_or(false),
        "crates.io" => std::fs::read_to_string(d.join("Cargo.toml"))
            .map(|s| {
                let re = regex::Regex::new(&format!(r"(?m)^\s*{}\s*=", regex::escape(name))).unwrap();
                re.is_match(&s)
            })
            .unwrap_or(false),
        "PyPI" => std::fs::read_to_string(d.join("requirements.txt"))
            .map(|s| s.lines().any(|l| req_name(l).map(|n| norm(eco, &n) == norm(eco, name)).unwrap_or(false)))
            .unwrap_or(false),
        _ => false,
    }
}

fn req_name(line: &str) -> Option<String> {
    let l = line.trim();
    if l.is_empty() || l.starts_with('#') || l.starts_with('-') {
        return None;
    }
    let end = l.find(|c: char| "=<>!~[; @".contains(c)).unwrap_or(l.len());
    Some(l[..end].to_string())
}

fn severity_of(pkg: &Value) -> Severity {
    let mut best: Option<Severity> = None;
    for g in pkg.get("groups").and_then(|g| g.as_array()).into_iter().flatten() {
        if let Some(s) = g.get("max_severity").and_then(|s| s.as_str()).and_then(|s| s.parse::<f64>().ok()) {
            let s = Severity::from_cvss(s);
            best = Some(best.map_or(s, |b| b.max(s)));
        }
    }
    if best.is_none() {
        for v in pkg.get("vulnerabilities").and_then(|v| v.as_array()).into_iter().flatten() {
            if let Some(s) = v.pointer("/database_specific/severity").and_then(|s| s.as_str()).and_then(Severity::parse)
            {
                best = Some(best.map_or(s, |b| b.max(s)));
            }
        }
    }
    best.unwrap_or(Severity::Medium)
}

/// Normalize OSV-Scanner JSON into findings. Pure; tested on recorded output.
pub fn parse_osv(root: &Path, out: &Value) -> Vec<Finding> {
    let mut by_id: BTreeMap<String, Finding> = BTreeMap::new();
    for result in out.get("results").and_then(|r| r.as_array()).into_iter().flatten() {
        let src = result.pointer("/source/path").and_then(|p| p.as_str()).unwrap_or("");
        let lockfile = rel(root, src);
        let dir = Path::new(&lockfile).parent().map(|p| p.display().to_string()).unwrap_or_default();
        let dir = if dir.is_empty() { ".".to_string() } else { dir };
        for pkg in result.get("packages").and_then(|p| p.as_array()).into_iter().flatten() {
            let name = pkg.pointer("/package/name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let version = pkg.pointer("/package/version").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let eco = pkg.pointer("/package/ecosystem").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let vulns: Vec<&Value> =
                pkg.get("vulnerabilities").and_then(|v| v.as_array()).into_iter().flatten().collect();
            if name.is_empty() || vulns.is_empty() {
                continue;
            }
            let mut safe: Option<String> = None;
            let mut unfixed = vec![];
            let mut ids = vec![];
            for v in &vulns {
                let id = v.get("id").and_then(|i| i.as_str()).unwrap_or("?").to_string();
                match fixed_for(v, &eco, &name, &version) {
                    Some(Some(fx)) => {
                        if safe.as_deref().is_none_or(|s| cmp_versions(&fx, s) == Ordering::Greater) {
                            safe = Some(fx);
                        }
                    }
                    Some(None) | None => unfixed.push(id.clone()),
                }
                ids.push(id);
            }
            let fp = format!("{eco}|{name}|{version}|{lockfile}");
            let sev = severity_of(pkg);
            let direct = is_direct(root, &dir, &eco, &name);
            let major_bump = safe.as_deref().map(|s| major(s) != major(&version)).unwrap_or(false);
            let title = format!(
                "{name} {version} ({eco}): {} known vulnerabilit{}",
                ids.len(),
                if ids.len() == 1 { "y" } else { "ies" }
            );
            let message = match (&safe, unfixed.is_empty()) {
                (Some(s), true) => format!("Upgrade {name} to {s}; fixes {}.", ids.join(", ")),
                (Some(s), false) => {
                    format!(
                        "Upgrading {name} to {s} fixes some advisories; no fixed version for {}.",
                        unfixed.join(", ")
                    )
                }
                (None, _) => format!("No fixed version is known for {}.", ids.join(", ")),
            };
            let f = Finding::new(MODULE, RULE, sev, title, &fp)
                .with_message(message)
                .at(lockfile.clone(), None)
                .with_data(json!({
                    "ecosystem": eco, "package": name, "version": version, "safe_version": safe,
                    "vulns": ids, "unfixed": unfixed, "lockfile": lockfile, "manifest_dir": dir,
                    "direct": direct, "major_bump": major_bump,
                }));
            match by_id.get_mut(&f.id) {
                Some(existing) => {
                    // same package reported twice (lockfile and inferred): keep the larger set
                    if f.data["vulns"].as_array().map_or(0, |a| a.len())
                        > existing.data["vulns"].as_array().map_or(0, |a| a.len())
                    {
                        *existing = f;
                    }
                }
                None => {
                    by_id.insert(f.id.clone(), f);
                }
            }
        }
    }
    by_id.into_values().collect()
}

fn s(v: &str) -> String {
    v.to_string()
}

fn osv_args(ctx: &Ctx, format: &str, all_packages: bool) -> Vec<String> {
    let mut args: Vec<String> =
        ["scan", "source", "-r", "--format", format, "--verbosity", "error"].iter().map(|x| x.to_string()).collect();
    if all_packages {
        args.push("--all-packages".into());
    }
    args.extend(["--x-exclude".to_string(), ".adbox".to_string()]);
    for e in ctx.config.get("exclude").and_then(|e| e.as_array()).into_iter().flatten() {
        if let Some(e) = e.as_str() {
            args.extend(["--x-exclude".to_string(), e.to_string()]);
        }
    }
    args.push(".".into());
    args
}

/// Software bill of materials of every package in the project's lockfiles, through the pinned
/// OSV-Scanner. `format`: `cyclonedx` (1.5) or `spdx` (2.3). Known vulnerabilities are included.
pub fn sbom(ctx: &Ctx, format: &str) -> Result<Value> {
    let f = match format {
        "cyclonedx" | "cyclonedx-1-5" => "cyclonedx-1-5",
        "spdx" | "spdx-2-3" => "spdx-2-3",
        other => bail!("unknown SBOM format {other}: cyclonedx or spdx"),
    };
    let out = ctx.runner.run("osv-scanner", &osv_args(ctx, f, true), ctx.root)?;
    match out.status {
        0 | 1 => {}
        128 => bail!("no lockfile or manifest found: nothing to put in an SBOM"),
        n => bail!("osv-scanner exited {n}: {}", out.stderr.trim()),
    }
    serde_json::from_str(&out.stdout).map_err(|e| anyhow::anyhow!("SBOM is not JSON ({e})"))
}

impl Module for SupplyChain {
    fn manifest(&self) -> Manifest {
        Manifest {
            id: MODULE.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            summary: "Vulnerable dependencies (OSV-Scanner), upgrade plans, package checks before install".into(),
            provides: vec![s("sca"), s("package-check")],
            requires: vec![],
            permissions: Permissions {
                paths: vec![s(".")],
                hosts: vec![
                    s("api.osv.dev"),
                    s("api.deps.dev"),
                    s("registry.npmjs.org"),
                    s("pypi.org"),
                    s("crates.io"),
                ],
                tools: vec![s("osv-scanner")],
            },
            rules: vec![s(RULE)],
        }
    }

    fn detect(&self, ctx: &Ctx) -> Result<Vec<Finding>> {
        let out = ctx.runner.run("osv-scanner", &osv_args(ctx, "json", false), ctx.root)?;
        match out.status {
            0 | 1 => {}
            128 => return Ok(vec![]), // no packages found
            n => bail!("osv-scanner exited {n}: {}", out.stderr.trim()),
        }
        let json: Value = serde_json::from_str(&out.stdout)
            .map_err(|e| anyhow::anyhow!("osv-scanner output is not JSON ({e}): {}", out.stderr.trim()))?;
        let raw = ctx.evidence_dir.join(format!("osv-{}.json", now().replace(':', "")));
        let _ = std::fs::write(&raw, &out.stdout);
        let mut found = parse_osv(ctx.root, &json);
        for f in &mut found {
            let mut e = Evidence::new("osv-scanner", format!("osv-scanner reported {}", f.data["vulns"]));
            e.raw = Some(rel(ctx.root, &raw.display().to_string()));
            f.evidence.push(e);
        }
        Ok(found)
    }

    fn plan_fix(&self, _ctx: &Ctx, f: &Finding) -> Result<FixPlan> {
        let d = &f.data;
        let get = |k: &str| d.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let (eco, name, version, dir) = (get("ecosystem"), get("package"), get("version"), get("manifest_dir"));
        let safe = d.get("safe_version").and_then(|v| v.as_str()).map(str::to_string);
        let direct = d.get("direct").and_then(|v| v.as_bool()).unwrap_or(false);
        let major_bump = d.get("major_bump").and_then(|v| v.as_bool()).unwrap_or(false);
        let file = |n: &str| if dir == "." || dir.is_empty() { n.to_string() } else { format!("{dir}/{n}") };
        let mut steps = vec![];
        let mut files = vec![];
        let mut human_steps = vec![];
        if let Some(safe) = &safe {
            match eco.as_str() {
                "npm" => {
                    files = vec![file("package.json"), file("package-lock.json")];
                    if !direct {
                        steps.push(FixStep::SetJson {
                            file: file("package.json"),
                            path: vec![s("overrides"), name.clone()],
                            value: json!(safe),
                        });
                    }
                    let mut argv = vec![s("npm"), s("install"), s("--no-audit"), s("--no-fund")];
                    if direct {
                        argv.push(format!("{name}@^{safe}"));
                    }
                    steps.push(FixStep::Run { argv, cwd: dir.clone() });
                }
                "crates.io" => {
                    files = vec![file("Cargo.lock")];
                    steps.push(FixStep::Run {
                        argv: vec![
                            s("cargo"),
                            s("update"),
                            s("-p"),
                            format!("{name}@{version}"),
                            s("--precise"),
                            safe.clone(),
                        ],
                        cwd: dir.clone(),
                    });
                }
                "PyPI" if f.location.as_ref().is_some_and(|l| l.path.ends_with("requirements.txt")) => {
                    files = vec![file("requirements.txt")];
                    steps.push(FixStep::PinRequirement {
                        file: file("requirements.txt"),
                        name: name.clone(),
                        version: safe.clone(),
                    });
                }
                _ => {}
            }
        } else {
            human_steps.push(format!(
                "No fixed version of {name} exists: replace or remove the package, or add a waiver with a reason and expiry (human)."
            ));
        }
        let prompt = format!(
            "Dependency fix (adbox finding {id}).\n\
             Package: {name} {version} ({eco}), manifest dir: {dir}.\n\
             Advisories: {vulns}.\n\
             Target version: {target}.{major}\n\
             Rules: change only {files}; keep the lockfile consistent; do not delete or weaken tests; \
             run the project's tests. When done, run `adbox verify --id {id}`.",
            id = f.id,
            vulns = d["vulns"],
            target = safe.as_deref().unwrap_or("none known: replace or remove the package"),
            major = if major_bump { " This is a MAJOR upgrade: read the changelog and adapt call sites." } else { "" },
            files = if files.is_empty() { "the manifest and lockfile".into() } else { files.join(", ") },
        );
        Ok(FixPlan {
            finding_id: f.id.clone(),
            summary: match &safe {
                Some(sv) => format!("upgrade {name} {version} -> {sv}"),
                None => format!("no fixed version for {name} {version}"),
            },
            risk: RiskClass::Low,
            files,
            steps,
            agent_prompt: prompt,
            human_steps,
        })
    }

    fn prevent(&self, _ctx: &Ctx, f: &Finding) -> Result<Prevention> {
        let name = f.data.get("package").and_then(|v| v.as_str()).unwrap_or("?");
        Ok(Prevention {
            kind: "hook".into(),
            summary: format!(
                "Run the supply-chain gate in CI and before every agent stop so {name} (or any dependency) cannot regress silently"
            ),
            content: Some(
                "# .github/workflows/adbox.yml (step)\n- run: adbox run --command scan --module supply-chain && adbox gate\n".into(),
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(root: &str) -> Value {
        json!({"results": [{
            "source": {"path": format!("{root}/web/package-lock.json"), "type": "lockfile"},
            "packages": [{
                "package": {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"},
                "groups": [{"ids": ["GHSA-1"], "max_severity": "7.4"}],
                "vulnerabilities": [
                    {"id": "GHSA-1", "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]},
                    {"id": "GHSA-2", "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "4.0.0"}, {"fixed": "4.17.23"}]}]},
                        {"package": {"ecosystem": "npm", "name": "lodash-es"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}]}]},
                    {"id": "GHSA-old", "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "3.0.0"}, {"introduced": "4.17.0"}, {"fixed": "4.17.22"}]}]}]}
                ]
            }]
        }]})
    }

    #[test]
    fn picks_minimal_version_fixing_all() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("web")).unwrap();
        std::fs::write(d.path().join("web/package.json"), r#"{"dependencies":{"lodash":"^4.17.20"}}"#).unwrap();
        let root = d.path().display().to_string();
        let f = parse_osv(d.path(), &sample(&root));
        assert_eq!(f.len(), 1);
        let f = &f[0];
        assert_eq!(f.data["safe_version"], "4.17.23", "max over advisories, ignoring other packages' ranges");
        assert_eq!(f.data["direct"], true);
        assert_eq!(f.data["manifest_dir"], "web");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.location.as_ref().unwrap().path, "web/package-lock.json");

        let runner = NoRunner;
        let ctx = Ctx { root: d.path(), runner: &runner, config: Value::Null, evidence_dir: d.path().into() };
        let plan = SupplyChain.plan_fix(&ctx, f).unwrap();
        assert_eq!(plan.files, vec!["web/package.json", "web/package-lock.json"]);
        assert_eq!(
            plan.steps,
            vec![FixStep::Run {
                argv: vec![s("npm"), s("install"), s("--no-audit"), s("--no-fund"), s("lodash@^4.17.23")],
                cwd: s("web")
            }]
        );
    }

    #[test]
    fn last_affected_means_no_fix() {
        let v = json!({"affected": [{"package": {"ecosystem": "PyPI", "name": "Foo_Bar"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "2.0"}]}]}]});
        assert_eq!(fixed_for(&v, "PyPI", "foo-bar", "1.5"), Some(None));
        assert_eq!(fixed_for(&v, "PyPI", "other", "1.5"), None);
    }

    struct NoRunner;
    impl ToolRunner for NoRunner {
        fn run(&self, _: &str, _: &[String], _: &Path) -> Result<ToolOutput> {
            bail!("no tools in unit tests")
        }
    }
}
