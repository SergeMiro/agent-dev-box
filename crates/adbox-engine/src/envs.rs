//! Test environments: a deploy is an exact commit in its own git worktree, started with OpenTelemetry
//! pointing at adbox, recorded so it can be stopped, listed and rolled back.
//!
//! ```toml
//! [delivery.envs.test]
//! start = ["node", "server.js"]      # listens on $PORT
//! ready = "/health"
//! setup = [["npm", "ci"]]            # run in each fresh deploy
//! ```
//!
//! Telemetry goes to a running `adbox serve` (its port is in `state/serve.json`), authenticated with
//! the ingest token in `state/ingest.token`. The app is told which commit it runs (`vcs.commit`), so
//! an error can be blamed on the commit that caused it.

use crate::engine::Engine;
use adbox_modules::runtime::{self, env_cfg};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

fn dir(e: &Engine, name: &str) -> PathBuf {
    e.store.state_dir().join("envs").join(name)
}

fn record_path(e: &Engine, name: &str) -> PathBuf {
    dir(e, name).join("current.json")
}

fn alive(pid: u64) -> bool {
    pid > 0
        && Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

/// The token OTLP exporters must send (`authorization: Bearer <token>`). Created on first use.
pub fn ingest_token(state: &std::path::Path) -> Result<String> {
    let p = state.join("ingest.token");
    if let Ok(t) = std::fs::read_to_string(&p) {
        if !t.trim().is_empty() {
            return Ok(t.trim().to_string());
        }
    }
    let mut b = [0u8; 24];
    getrandom::getrandom(&mut b).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    let t = hex::encode(b);
    std::fs::write(&p, &t)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(t)
}

fn otlp_endpoint(e: &Engine) -> Option<String> {
    let v: Value = serde_json::from_slice(&std::fs::read(e.store.state_dir().join("serve.json")).ok()?).ok()?;
    let pid = v["pid"].as_u64()?;
    let port = v["port"].as_u64()?;
    alive(pid).then(|| format!("http://127.0.0.1:{port}"))
}

fn read(e: &Engine, name: &str) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(record_path(e, name)).ok()?).ok()
}

fn history(e: &Engine, name: &str) -> Vec<Value> {
    std::fs::read_to_string(dir(e, name).join("history.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

fn stop(e: &Engine, rec: &Value) {
    let pid = rec["pid"].as_u64().unwrap_or(0);
    if alive(pid) {
        let _ = Command::new("kill").args(["-TERM", "--", &format!("-{pid}")]).status();
        for _ in 0..60 {
            if !alive(pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = Command::new("kill").args(["-KILL", "--", &format!("-{pid}")]).status();
    }
    if let Some(d) = rec["dir"].as_str() {
        let _ = adbox_runner::git(&e.root, &["worktree", "remove", "--force", d]);
    }
}

/// Deploy `commit` (default HEAD) to environment `name`, replacing what runs there.
pub fn up(e: &Engine, name: Option<&str>, commit: Option<&str>, reason: &str) -> Result<Value> {
    let cfg = env_cfg(&e.config.section("delivery"), name)?;
    let sha =
        adbox_runner::git(&e.root, &["rev-parse", "--verify", &format!("{}^{{commit}}", commit.unwrap_or("HEAD"))])
            .with_context(|| format!("no commit {}", commit.unwrap_or("HEAD")))?
            .trim()
            .to_string();
    let d = dir(e, &cfg.name);
    std::fs::create_dir_all(&d)?;
    if let Some(old) = read(e, &cfg.name) {
        stop(e, &old);
    }
    let _ = adbox_runner::git(&e.root, &["worktree", "prune"]);
    let wt = d.join(&sha[..12]);
    if wt.exists() {
        let _ = adbox_runner::git(&e.root, &["worktree", "remove", "--force", &wt.display().to_string()]);
        let _ = std::fs::remove_dir_all(&wt);
    }
    adbox_runner::git(&e.root, &["worktree", "add", "--detach", "-q", &wt.display().to_string(), &sha])?;
    for s in &cfg.setup {
        let out = adbox_runner::run_project(s, &wt)?;
        if out.status != 0 {
            bail!("setup `{}` exited {}: {}", s.join(" "), out.status, out.stderr.trim());
        }
    }
    let endpoint = otlp_endpoint(e);
    let token = ingest_token(e.store.state_dir())?;
    let headers = format!("authorization=Bearer {token}");
    let service = e.root.file_name().and_then(|n| n.to_str()).unwrap_or("app").to_string();
    let otel = match &endpoint {
        Some(ep) => runtime::otel_env(ep, Some(&headers), &cfg.name, &sha, &service),
        None => vec![],
    };
    let port = runtime::free_port()?;
    let log = d.join(format!("{}.log", &sha[..12]));
    let mut app = runtime::start_app(&wt, &cfg, port, &otel, &log)?;
    if let Err(err) = runtime::wait_ready(&mut app, &cfg.ready, cfg.ready_timeout) {
        app.stop();
        let _ = adbox_runner::git(&e.root, &["worktree", "remove", "--force", &wt.display().to_string()]);
        e.audit("env.failed", json!({"env": cfg.name, "commit": sha, "error": err.to_string()}));
        bail!("deploy of {} to {} failed: {err:#} (log {})", &sha[..12], cfg.name, log.display());
    }
    let pid = app.child.id();
    std::mem::forget(app); // the environment outlives this command; `adbox env down` stops it
    let rec = json!({
        "name": cfg.name, "commit": sha, "pid": pid, "port": port, "url": format!("http://127.0.0.1:{port}"),
        "dir": wt.display().to_string(), "log": log.display().to_string(), "started": adbox_core::now(),
        "telemetry": endpoint.is_some(), "reason": reason,
    });
    std::fs::write(record_path(e, &cfg.name), serde_json::to_vec_pretty(&rec)?)?;
    let mut h = std::fs::OpenOptions::new().create(true).append(true).open(d.join("history.jsonl"))?;
    use std::io::Write;
    writeln!(h, "{}", json!({"commit": sha, "at": adbox_core::now(), "reason": reason}))?;
    e.audit(
        "env.deployed",
        json!({"env": cfg.name, "commit": sha, "port": port, "telemetry": endpoint.is_some(), "reason": reason}),
    );
    let mut out = rec.clone();
    if endpoint.is_none() {
        out["warning"] =
            json!("no `adbox serve` running: the app runs without telemetry, errors will not become findings");
    }
    Ok(out)
}

pub fn down(e: &Engine, name: Option<&str>) -> Result<Value> {
    let cfg = env_cfg(&e.config.section("delivery"), name)?;
    let rec = read(e, &cfg.name).with_context(|| format!("environment {} was never deployed", cfg.name))?;
    stop(e, &rec);
    let _ = std::fs::remove_file(record_path(e, &cfg.name));
    e.audit("env.stopped", json!({"env": cfg.name, "commit": rec["commit"]}));
    Ok(json!({"stopped": cfg.name, "commit": rec["commit"]}))
}

pub fn status(e: &Engine) -> Result<Value> {
    let delivery = e.config.section("delivery");
    let names: Vec<String> =
        delivery.get("envs").and_then(|v| v.as_object()).map(|m| m.keys().cloned().collect()).unwrap_or_default();
    let mut out = vec![];
    for n in names {
        let rec = read(e, &n);
        let running = rec.as_ref().is_some_and(|r| alive(r["pid"].as_u64().unwrap_or(0)));
        out.push(json!({"name": n, "running": running, "deploy": rec, "history": history(e, &n).len()}));
    }
    Ok(json!({"environments": out}))
}

/// Redeploy the commit that ran before the current one.
pub fn rollback(e: &Engine, name: Option<&str>) -> Result<Value> {
    let cfg = env_cfg(&e.config.section("delivery"), name)?;
    let cur = read(e, &cfg.name).and_then(|r| r["commit"].as_str().map(str::to_string)).unwrap_or_default();
    let prev = history(e, &cfg.name)
        .iter()
        .rev()
        .filter_map(|h| h["commit"].as_str().map(str::to_string))
        .find(|c| *c != cur)
        .with_context(|| format!("{} has no earlier deploy to roll back to", cfg.name))?;
    let mut r = up(e, Some(&cfg.name), Some(&prev), &format!("rollback from {}", &cur[..cur.len().min(12)]))?;
    e.audit("env.rollback", json!({"env": cfg.name, "from": cur, "to": prev}));
    r["rolled_back_from"] = json!(cur);
    Ok(r)
}
