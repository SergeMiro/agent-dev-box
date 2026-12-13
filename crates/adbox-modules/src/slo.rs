//! SLOs of a running environment: latency (p95) and error rate per route, from server spans.
//!
//! ```toml
//! [runtime.slo]
//! p95_ms = 300          # per route, over the requests of the commit the environment runs now
//! error_rate = 0.05     # share of requests that fail (5xx or span status ERROR)
//! min_requests = 20     # fewer requests than this: no judgement either way
//! ```
//!
//! The intake records every server span in `state/runtime/requests.jsonl`. `detect` looks at the newest
//! commit seen in each environment, so a fix that is redeployed is judged on its own traffic, not on
//! what the slow commit left in the file. `verify` does not wait for traffic: it starts the app from
//! the working tree and sends `min_requests` requests to the recorded path itself, timing each answer.

use crate::otlp::RequestSample;
use adbox_core::*;
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const RULES: &[&str] = &["slo/latency", "slo/error-rate"];
const MAX_BYTES: u64 = 8 << 20;

#[derive(Debug, Clone)]
pub struct Slo {
    pub p95_ms: Option<f64>,
    pub error_rate: Option<f64>,
    pub min_requests: usize,
    pub severity: Severity,
}

pub fn cfg(runtime: &Value) -> Option<Slo> {
    let s = runtime.get("slo")?;
    let slo = Slo {
        p95_ms: s.get("p95_ms").and_then(|v| v.as_f64()),
        error_rate: s.get("error_rate").and_then(|v| v.as_f64()),
        min_requests: s.get("min_requests").and_then(|v| v.as_u64()).unwrap_or(20).max(1) as usize,
        severity: match s.get("severity").and_then(|v| v.as_str()) {
            Some("medium") => Severity::Medium,
            Some("low") => Severity::Low,
            _ => Severity::High,
        },
    };
    (slo.p95_ms.is_some() || slo.error_rate.is_some()).then_some(slo)
}

pub fn samples_path(state: &Path) -> PathBuf {
    state.join("runtime").join("requests.jsonl")
}

/// Append request samples (called by the OTLP intake). The file keeps its newest half past 8 MiB.
pub fn record(state: &Path, reqs: &[RequestSample]) -> Result<()> {
    if reqs.is_empty() {
        return Ok(());
    }
    let p = samples_path(state);
    std::fs::create_dir_all(p.parent().unwrap())?;
    if std::fs::metadata(&p).is_ok_and(|m| m.len() > MAX_BYTES) {
        let text = std::fs::read_to_string(&p)?;
        let lines: Vec<&str> = text.lines().collect();
        let keep = lines[lines.len() / 2..].join("\n") + "\n";
        let tmp = p.with_extension("trim");
        std::fs::write(&tmp, keep)?;
        std::fs::rename(&tmp, &p)?;
    }
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&p)?;
    for r in reqs {
        writeln!(f, "{}", serde_json::to_string(r)?)?;
    }
    Ok(())
}

fn load(state: &Path) -> Vec<RequestSample> {
    std::fs::read_to_string(samples_path(state))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// Nearest-rank p95.
pub fn p95(ms: &[f64]) -> f64 {
    if ms.is_empty() {
        return 0.0;
    }
    let mut v = ms.to_vec();
    v.sort_by(|a, b| a.total_cmp(b));
    let rank = ((0.95 * v.len() as f64).ceil() as usize).clamp(1, v.len());
    v[rank - 1]
}

/// One route of one environment on one commit.
struct Route<'a> {
    env: &'a str,
    commit: &'a str,
    method: &'a str,
    route: &'a str,
    target: &'a str,
}

type Samples = Vec<(f64, bool)>;

fn finding(slo: &Slo, rule: &str, r: &Route, data: Value, title: String, msg: String) -> Finding {
    let fp = format!("slo|{}|{} {}|{rule}", r.env, r.method, r.route);
    Finding::new(crate::runtime::MODULE, rule, slo.severity, title, &fp).with_message(msg).with_data(data)
}

/// Judge one route's requests. `None` = within the SLO; fewer than `min_requests` is never judged.
fn judge(slo: &Slo, r: &Route, reqs: &[(f64, bool)]) -> Vec<Finding> {
    let Route { env, commit, method, route, target } = *r;
    let mut out = vec![];
    if reqs.len() < slo.min_requests {
        return out;
    }
    let short = &commit[..commit.len().min(12)];
    let base = |kind: &str, value: f64, limit: f64| {
        json!({"kind": "slo", "slo": kind, "environment": env, "commit": commit, "method": method, "route": route,
               "target": target, "requests": reqs.len(), "value": value, "limit": limit})
    };
    if let Some(limit) = slo.p95_ms {
        let v = p95(&reqs.iter().map(|r| r.0).collect::<Vec<_>>());
        if v > limit {
            out.push(finding(
                slo,
                "slo/latency",
                r,
                base("latency", v, limit),
                format!("{method} {route} is slow in {env}: p95 {v:.0} ms (SLO {limit:.0} ms)"),
                format!("p95 latency of {method} {route} over {} requests on {short} in {env} is {v:.1} ms; the SLO is {limit:.0} ms.", reqs.len()),
            ));
        }
    }
    if let Some(limit) = slo.error_rate {
        let failed = reqs.iter().filter(|r| r.1).count();
        let v = failed as f64 / reqs.len() as f64;
        if v > limit {
            out.push(finding(
                slo,
                "slo/error-rate",
                r,
                base("error-rate", v, limit),
                format!("{method} {route} fails too often in {env}: {:.1}% (SLO {:.1}%)", v * 100.0, limit * 100.0),
                format!("{failed} of {} requests to {method} {route} on {short} in {env} failed.", reqs.len()),
            ));
        }
    }
    out
}

/// SLO findings for the newest commit of each environment.
pub fn detect(state: &Path, slo: &Slo) -> Vec<Finding> {
    let all = load(state);
    let mut newest: BTreeMap<&str, (&str, u128)> = BTreeMap::new();
    for r in &all {
        let t: u128 = r.time_unix_nano.parse().unwrap_or(0);
        let e = newest.entry(r.environment.as_str()).or_insert((r.commit.as_str(), t));
        if t >= e.1 {
            *e = (r.commit.as_str(), t);
        }
    }
    let mut routes: BTreeMap<(&str, &str, &str), (String, Samples)> = BTreeMap::new();
    for r in &all {
        if newest.get(r.environment.as_str()).map(|n| n.0) != Some(r.commit.as_str()) {
            continue;
        }
        let e = routes.entry((r.environment.as_str(), r.method.as_str(), r.route.as_str())).or_default();
        e.0 = r.target.clone();
        e.1.push((r.duration_ms, r.error));
    }
    let mut out = vec![];
    for ((env, method, route), (target, reqs)) in routes {
        let commit = newest[env].0;
        out.extend(judge(slo, &Route { env, commit, method, route, target: &target }, &reqs));
    }
    for f in &mut out {
        f.evidence.push(Evidence::new("slo", f.message.clone()));
    }
    out
}

/// Start the app from the working tree and send the recorded request `min_requests` times.
pub fn verify(ctx: &Ctx, slo: &Slo, f: &Finding) -> Result<VerifyOutcome> {
    let d = &f.data;
    let method = d["method"].as_str().unwrap_or("GET");
    let target = d["target"].as_str().unwrap_or("");
    if !method.eq_ignore_ascii_case("GET") || target.is_empty() {
        bail!("{method} {target}: only a GET with a recorded path is replayed; redeploy and let traffic decide");
    }
    let delivery = ctx.config.get("delivery").cloned().unwrap_or(Value::Null);
    let env = crate::runtime::env_cfg(&delivery, d["environment"].as_str())
        .or_else(|_| crate::runtime::env_cfg(&delivery, None))?;
    let port = crate::runtime::free_port()?;
    let log = adbox_runner::scratch_or(&ctx.evidence_dir).join(format!("verify-{}.log", f.id));
    let mut app = crate::runtime::start_app(ctx.root, &env, port, &[], &log)?;
    if let Err(e) = crate::runtime::wait_ready(&mut app, &env.ready, env.ready_timeout) {
        app.stop();
        bail!("verify could not start the app: {e:#} (log {})", log.display());
    }
    let url = format!("http://127.0.0.1:{port}{target}");
    let _ = ureq::get(&url).timeout(Duration::from_secs(30)).call(); // warm-up, not counted
    let mut reqs = vec![];
    for _ in 0..slo.min_requests {
        let t = Instant::now();
        let status = match ureq::get(&url).timeout(Duration::from_secs(30)).call() {
            Ok(r) => r.status(),
            Err(ureq::Error::Status(c, _)) => c,
            Err(_) => 0,
        };
        reqs.push((t.elapsed().as_secs_f64() * 1000.0, status == 0 || status >= 500));
    }
    app.stop();
    let route = d["route"].as_str().unwrap_or("");
    let env_name = d["environment"].as_str().unwrap_or("");
    let again = judge(slo, &Route { env: env_name, commit: "working-tree", method, route, target }, &reqs);
    let still_present = again.iter().any(|x| x.id == f.id);
    let lat = p95(&reqs.iter().map(|r| r.0).collect::<Vec<_>>());
    let failed = reqs.iter().filter(|r| r.1).count();
    let summary = format!(
        "sent {} × GET {target} to the app started from the working tree: p95 {lat:.1} ms, {failed} failed ({})",
        reqs.len(),
        if still_present { "still outside the SLO" } else { "within the SLO" }
    );
    Ok(VerifyOutcome { still_present, evidence: Evidence::new("slo-replay", summary) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(env: &str, commit: &str, route: &str, ms: f64, err: bool, t: u64) -> RequestSample {
        RequestSample {
            environment: env.into(),
            commit: commit.into(),
            method: "GET".into(),
            route: route.into(),
            target: route.into(),
            duration_ms: ms,
            error: err,
            time_unix_nano: t.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn judged_on_the_newest_commit_only() {
        let d = tempfile::tempdir().unwrap();
        let slo = Slo { p95_ms: Some(100.0), error_rate: Some(0.1), min_requests: 10, severity: Severity::High };
        let mut v: Vec<RequestSample> = (0..20).map(|i| s("test", "slow", "/price", 400.0, i < 5, i)).collect();
        v.extend((0..5).map(|i| s("test", "slow", "/rare", 900.0, false, 100 + i)));
        record(d.path(), &v).unwrap();
        let f = detect(d.path(), &slo);
        let rules: Vec<&str> = f.iter().map(|f| f.rule.as_str()).collect();
        assert_eq!(rules, vec!["slo/latency", "slo/error-rate"], "/rare has too few requests: {f:?}");
        let id = f[0].id.clone();
        // the fixed commit is deployed: its own requests decide, the old ones no longer count
        record(d.path(), &(0..20).map(|i| s("test", "fast", "/price", 20.0, false, 1000 + i)).collect::<Vec<_>>())
            .unwrap();
        assert!(detect(d.path(), &slo).is_empty());
        // and the id does not depend on the commit
        record(d.path(), &(0..20).map(|i| s("test", "again", "/price", 500.0, false, 2000 + i)).collect::<Vec<_>>())
            .unwrap();
        assert_eq!(detect(d.path(), &slo)[0].id, id);
        assert_eq!(p95(&[1.0, 2.0, 3.0, 4.0, 100.0]), 100.0);
        assert_eq!(p95(&(1..=100).map(f64::from).collect::<Vec<_>>()), 95.0);
    }
}
