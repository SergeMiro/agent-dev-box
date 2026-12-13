//! Runtime: an error in a running environment becomes a finding with its trace and the commit that
//! caused it.
//!
//! * Intake (OTLP/HTTP JSON, see `otlp`) appends errors to the module's inbox, `state/runtime/inbox.jsonl`.
//!   `detect` drains the inbox: one finding per error fingerprint (exception type + innermost project
//!   frame). A closed finding whose error comes back is reopened by the ledger.
//! * The causing commit: `git blame` of the innermost project frame's line at the commit the
//!   environment ran (resource attribute `vcs.commit`, set by `adbox env up`).
//! * The fix: a revert of the causing commit when there is one (a deterministic plan the fix loop
//!   tests and verifies), else an agent prompt with the trace.
//! * Verify: start the app from the working tree with its own OTLP receiver, replay the failing request,
//!   and look at both the response and the telemetry. A replay that cannot run is not a pass.

use crate::otlp::{frames, ErrorEvent, Frame};
use adbox_core::*;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct Runtime;
pub const MODULE: &str = "runtime";

// ---------- environments (shared with `adbox env`) ----------

#[derive(Debug, Clone)]
pub struct EnvCfg {
    pub name: String,
    pub start: Vec<String>,
    pub ready: String,
    pub setup: Vec<Vec<String>>,
    pub ready_timeout: u64,
}

fn strs(v: &Value) -> Option<Vec<String>> {
    v.as_array()?.iter().map(|x| x.as_str().map(str::to_string)).collect()
}

/// `[delivery.envs.<name>]`: `start` (argv, the app listens on `$PORT`), `ready` (health path),
/// `setup` (argv lists run in a fresh deploy, e.g. `[["npm", "ci"]]`), `ready_timeout` (seconds).
pub fn env_cfg(delivery: &Value, name: Option<&str>) -> Result<EnvCfg> {
    let envs = delivery.get("envs").and_then(|v| v.as_object()).context("no [delivery.envs.<name>] in config.toml")?;
    let (name, v) = match name {
        Some(n) => (n.to_string(), envs.get(n).with_context(|| format!("no environment {n} in [delivery.envs]"))?),
        None => envs.iter().next().map(|(k, v)| (k.clone(), v)).context("[delivery.envs] is empty")?,
    };
    Ok(EnvCfg {
        start: v
            .get("start")
            .and_then(strs)
            .with_context(|| format!("[delivery.envs.{name}] start = [...] is required"))?,
        ready: v.get("ready").and_then(|x| x.as_str()).unwrap_or("/").to_string(),
        setup: v.get("setup").and_then(|x| x.as_array()).into_iter().flatten().filter_map(strs).collect(),
        ready_timeout: v.get("ready_timeout").and_then(|x| x.as_u64()).unwrap_or(60),
        name,
    })
}

pub fn free_port() -> Result<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

/// A running app: its own process group, killed as a whole.
pub struct App {
    pub child: Child,
    pub port: u16,
}

impl App {
    pub fn stop(&mut self) {
        let pid = self.child.id() as i32;
        let _ = Command::new("kill").args(["-TERM", "--", &format!("-{pid}")]).status();
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(3) {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = Command::new("kill").args(["-KILL", "--", &format!("-{pid}")]).status();
        let _ = self.child.wait();
    }
}

impl Drop for App {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            self.stop();
        }
    }
}

/// Start `cfg.start` in `dir` on `port`, output to `log`, in its own process group (jailed in a sandbox
/// session like any project command).
pub fn start_app(dir: &Path, cfg: &EnvCfg, port: u16, env: &[(String, String)], log: &Path) -> Result<App> {
    use std::os::unix::process::CommandExt;
    let (prog, args) = cfg.start.split_first().context("empty start command")?;
    let out = std::fs::File::create(log)?;
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .current_dir(dir)
        .env("PORT", port.to_string())
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(std::process::Stdio::null())
        .stdout(out.try_clone()?)
        .stderr(out)
        .process_group(0);
    for (k, _) in std::env::vars() {
        if adbox_runner::looks_secret(&k) {
            cmd.env_remove(k);
        }
    }
    let child = adbox_runner::spawn(&mut cmd, adbox_runner::Net::Agent)
        .with_context(|| format!("start {}", cfg.start.join(" ")))?;
    Ok(App { child, port })
}

pub fn wait_ready(app: &mut App, path: &str, secs: u64) -> Result<()> {
    let url = format!("http://127.0.0.1:{}{path}", app.port);
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(secs) {
        if let Ok(Some(st)) = app.child.try_wait() {
            bail!("the app exited ({st}) before it was ready");
        }
        if let Ok(r) = ureq::get(&url).timeout(Duration::from_secs(2)).call() {
            if r.status() < 500 {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    bail!("{url} not ready after {secs}s")
}

/// Send one request; returns the status (0 = no answer).
pub fn replay(port: u16, method: &str, target: &str) -> u16 {
    let url = format!("http://127.0.0.1:{port}{target}");
    match ureq::request(if method.is_empty() { "GET" } else { method }, &url).timeout(Duration::from_secs(30)).call() {
        Ok(r) => r.status(),
        Err(ureq::Error::Status(c, _)) => c,
        Err(_) => 0,
    }
}

/// A minimal OTLP/HTTP JSON receiver for one verification run.
pub struct Receiver {
    pub port: u16,
    pub got: Arc<Mutex<Vec<(String, Value)>>>,
}

pub fn receiver() -> Result<Receiver> {
    let l = TcpListener::bind("127.0.0.1:0")?;
    let port = l.local_addr()?.port();
    let got: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
    let g = got.clone();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let g = g.clone();
            std::thread::spawn(move || {
                let _ = serve_one(s, &g);
            });
        }
    });
    Ok(Receiver { port, got })
}

fn serve_one(s: TcpStream, got: &Mutex<Vec<(String, Value)>>) -> Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut out = s.try_clone()?;
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line)?;
    let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
    let mut len = 0usize;
    let mut ct = String::from("application/json");
    loop {
        let mut h = String::new();
        if r.read_line(&mut h)? == 0 || h.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().unwrap_or(0);
            } else if k.trim().eq_ignore_ascii_case("content-type") {
                ct = v.trim().to_string();
            }
        }
    }
    let mut body = vec![0; len.min(16 << 20)];
    r.read_exact(&mut body)?;
    if let Ok(v) = crate::otlp::decode_body(path.ends_with("/v1/logs"), &ct, &body) {
        got.lock().unwrap().push((path, v));
    }
    out.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )?;
    Ok(())
}

impl Receiver {
    pub fn errors(&self) -> Vec<ErrorEvent> {
        let mut out = vec![];
        for (path, v) in self.got.lock().unwrap().iter() {
            if path.ends_with("/v1/logs") {
                out.extend(crate::otlp::errors_from_logs(v));
            } else {
                out.extend(crate::otlp::errors_from_traces(v));
            }
        }
        out
    }
}

/// OpenTelemetry environment for an app: where to export, and what it runs.
pub fn otel_env(
    endpoint: &str,
    headers: Option<&str>,
    env_name: &str,
    commit: &str,
    service: &str,
) -> Vec<(String, String)> {
    let mut v = vec![
        ("OTEL_EXPORTER_OTLP_ENDPOINT".to_string(), endpoint.to_string()),
        ("OTEL_EXPORTER_OTLP_PROTOCOL".to_string(), "http/json".to_string()),
        ("OTEL_RESOURCE_ATTRIBUTES".to_string(), format!("deployment.environment={env_name},vcs.commit={commit}")),
        ("OTEL_SERVICE_NAME".to_string(), service.to_string()),
    ];
    if let Some(h) = headers {
        v.push(("OTEL_EXPORTER_OTLP_HEADERS".to_string(), h.to_string()));
    }
    v
}

// ---------- inbox ----------

pub fn inbox(state: &Path) -> PathBuf {
    state.join("runtime").join("inbox.jsonl")
}

/// Append errors to the inbox (called by the OTLP intake).
pub fn ingest(state: &Path, errs: &[ErrorEvent]) -> Result<()> {
    if errs.is_empty() {
        return Ok(());
    }
    let p = inbox(state);
    std::fs::create_dir_all(p.parent().unwrap())?;
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&p)?;
    for e in errs {
        writeln!(f, "{}", serde_json::to_string(e)?)?;
    }
    Ok(())
}

/// Record request samples for the SLO check (called by the OTLP intake).
pub fn record_requests(state: &Path, reqs: &[crate::otlp::RequestSample]) -> Result<()> {
    crate::slo::record(state, reqs)
}

/// Take everything in the inbox; what was taken is kept in `processed.jsonl`.
fn drain(state: &Path) -> Result<Vec<ErrorEvent>> {
    let p = inbox(state);
    if !p.exists() {
        return Ok(vec![]);
    }
    let taking = p.with_extension(format!("taking-{}", std::process::id()));
    std::fs::rename(&p, &taking)?;
    let text = std::fs::read_to_string(&taking)?;
    let mut done = std::fs::OpenOptions::new().create(true).append(true).open(p.with_file_name("processed.jsonl"))?;
    done.write_all(text.as_bytes())?;
    let _ = std::fs::remove_file(&taking);
    Ok(text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect())
}

// ---------- findings ----------

/// The repository-relative path of a frame's file, whatever directory the app ran from: the longest
/// suffix of the path that is a file in `root`.
pub fn project_path(root: &Path, file: &str) -> Option<String> {
    if ["/node_modules/", "/site-packages/", "/dist-packages/"].iter().any(|d| file.contains(d)) {
        return None; // a dependency's frame, not the project's
    }
    let parts: Vec<&str> = file.trim_start_matches('/').split('/').collect();
    (0..parts.len()).map(|i| parts[i..].join("/")).find(|rel| {
        !rel.contains("node_modules/")
            && !rel.contains("site-packages/")
            // deploys live under .adbox/state/envs: a frame there is the deployed copy of a project file
            && !rel.starts_with(".adbox/")
            && root.join(rel).is_file()
    })
}

fn innermost_project_frame(root: &Path, fr: &[Frame]) -> Option<(Frame, String)> {
    fr.iter().find_map(|f| project_path(root, &f.file).map(|rel| (f.clone(), rel)))
}

fn git_ok(root: &Path, args: &[&str]) -> Option<String> {
    adbox_runner::git(root, args).ok().map(|s| s.trim().to_string())
}

/// The commit that last changed the failing line, as of the commit the environment ran.
pub fn causing_commit(root: &Path, deployed: &str, rel: &str, line: u32) -> Option<Value> {
    let at = if !deployed.is_empty() && git_ok(root, &["cat-file", "-e", &format!("{deployed}^{{commit}}")]).is_some() {
        deployed.to_string()
    } else {
        "HEAD".to_string()
    };
    let range = format!("{line},{line}");
    let blame = git_ok(root, &["blame", "--porcelain", "-L", &range, &at, "--", rel])?;
    let sha = blame.split_whitespace().next()?.to_string();
    if sha.chars().all(|c| c == '0') {
        return None; // uncommitted line
    }
    let subject = git_ok(root, &["show", "-s", "--format=%s", &sha]).unwrap_or_default();
    let files: Vec<String> = git_ok(root, &["show", "--name-only", "--format=", &sha])
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    let is_root = git_ok(root, &["rev-parse", "--verify", "--quiet", &format!("{sha}^")]).is_none();
    Some(
        json!({"sha": sha, "subject": subject, "files": files, "blamed": format!("{rel}:{line}"), "at": at, "root_commit": is_root}),
    )
}

fn pr_context(e: &ErrorEvent, cause: &Value, where_: &str, count: usize) -> String {
    let cause_line = match cause.get("sha").and_then(|s| s.as_str()) {
        Some(sha) => format!(
            "**Causing commit:** `{}` {} (git blame of `{}` at `{}`)",
            &sha[..sha.len().min(12)],
            cause["subject"].as_str().unwrap_or(""),
            cause["blamed"].as_str().unwrap_or(""),
            &cause["at"].as_str().unwrap_or("")[..cause["at"].as_str().unwrap_or("").len().min(12)]
        ),
        None => "**Causing commit:** not found (no project frame in the stack)".to_string(),
    };
    format!(
        "### Runtime error in `{env}` ({service})\n\n`{ty}: {msg}` — seen {count}x\n\n\
         **Request:** `{method} {target}` → {status}\n**Trace:** `{trace}` span `{span}`\n**Deployed commit:** `{commit}`\n\
         **Where:** `{where_}`\n{cause_line}\n\n<details><summary>Stack</summary>\n\n```\n{stack}\n```\n</details>",
        env = e.environment,
        service = e.service,
        ty = e.exception_type,
        msg = e.message,
        method = e.method,
        target = e.target,
        status = e.status_code.map(|s| s.to_string()).unwrap_or("?".into()),
        trace = e.trace_id,
        span = e.span,
        commit = e.commit,
        stack = e.stacktrace.chars().take(4000).collect::<String>(),
    )
}

pub fn to_finding(root: &Path, e: &ErrorEvent, count: usize) -> Finding {
    let fr = frames(&e.stacktrace);
    let top = innermost_project_frame(root, &fr);
    let ty = if e.exception_type.is_empty() { "error" } else { e.exception_type.as_str() };
    let fp = match &top {
        Some((f, rel)) => format!("{ty}|{rel}|{}", f.function),
        None => format!("{ty}|{}|{}", e.span, e.message.chars().take(80).collect::<String>()),
    };
    let cause = top.as_ref().and_then(|(f, rel)| causing_commit(root, &e.commit, rel, f.line)).unwrap_or(Value::Null);
    let where_ =
        top.as_ref().map(|(f, rel)| format!("{rel}:{} in {}", f.line, f.function)).unwrap_or_else(|| e.span.clone());
    let title =
        format!("{ty} in {} at runtime ({})", top.as_ref().map(|t| t.1.as_str()).unwrap_or(&e.span), e.environment);
    let mut f = Finding::new(MODULE, "runtime-error", Severity::High, title, &fp)
        .with_message(format!(
            "{ty}: {} on `{} {}` in environment {} (trace {}). {}",
            e.message,
            e.method,
            e.target,
            e.environment,
            e.trace_id,
            match cause.get("sha").and_then(|s| s.as_str()) {
                Some(s) => format!(
                    "Caused by commit {} \"{}\".",
                    &s[..s.len().min(12)],
                    cause["subject"].as_str().unwrap_or("")
                ),
                None => "No causing commit found.".into(),
            }
        ))
        .with_data(json!({
            "event": e, "frames": fr, "cause": cause, "count": count,
            "pr_context": pr_context(e, &cause, &where_, count),
        }));
    if let Some((fr, rel)) = top {
        f = f.at(rel, Some(fr.line));
    }
    f.evidence.push(Evidence::new("otlp", format!("trace {} span {} ({})", e.trace_id, e.span, e.source)));
    f
}

fn state_dir(ctx: &Ctx) -> PathBuf {
    ctx.cfg_str("state_dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| ctx.evidence_dir.parent().unwrap_or(&ctx.evidence_dir).to_path_buf())
}

fn migration_findings(ctx: &Ctx) -> Vec<Finding> {
    if !ctx.cfg_bool("migrations", true) {
        return vec![];
    }
    let extra: Vec<String> = ctx.config["migration_paths"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    let mut out = crate::migrations::detect(
        ctx.root,
        ctx.cfg_str("base").as_deref(),
        &extra,
        ctx.cfg_bool("migrations_all", false),
    );
    for f in &mut out {
        f.evidence.push(Evidence::new("migration-check", f.message.clone()));
    }
    out
}

impl Module for Runtime {
    fn manifest(&self) -> Manifest {
        Manifest {
            id: MODULE.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            summary: "Errors from running environments (OTLP) with their trace and the causing commit".into(),
            provides: vec!["incidents".into()],
            requires: vec!["otlp-telemetry".into()],
            permissions: Permissions {
                paths: vec![".".into()],
                hosts: vec!["127.0.0.1".into()],
                tools: vec!["git".into()],
            },
            rules: std::iter::once("runtime-error".to_string())
                .chain(crate::migrations::RULES.iter().map(|r| r.to_string()))
                .chain(crate::slo::RULES.iter().map(|r| r.to_string()))
                .collect(),
        }
    }

    fn detect(&self, ctx: &Ctx) -> Result<Vec<Finding>> {
        let errs = drain(&state_dir(ctx))?;
        let mut by_fp: std::collections::BTreeMap<String, (ErrorEvent, usize)> = Default::default();
        for e in errs {
            let f = to_finding(ctx.root, &e, 1);
            let entry = by_fp.entry(f.id).or_insert((e.clone(), 0));
            entry.0 = e;
            entry.1 += 1;
        }
        let mut out: Vec<Finding> = by_fp.into_values().map(|(e, n)| to_finding(ctx.root, &e, n)).collect();
        out.extend(migration_findings(ctx));
        if let Some(slo) = crate::slo::cfg(&ctx.config) {
            out.extend(crate::slo::detect(&state_dir(ctx), &slo));
        }
        Ok(out)
    }

    fn verify_by_detect(&self) -> bool {
        false
    }

    /// Start the app from the working tree, replay the request that failed, watch response and telemetry.
    fn verify(&self, ctx: &Ctx, f: &Finding) -> Result<VerifyOutcome> {
        if f.data["kind"] == "migration" {
            let found = migration_findings(ctx);
            let still_present = found.iter().any(|x| x.id == f.id);
            let summary = format!(
                "re-read the changed migrations: {} ({} migration finding(s) now)",
                if still_present { "the statement is still there" } else { "the statement is gone" },
                found.len()
            );
            return Ok(VerifyOutcome { still_present, evidence: Evidence::new("migration-check", summary) });
        }
        if f.data["kind"] == "slo" {
            let slo = crate::slo::cfg(&ctx.config).context("[runtime.slo] is gone from config.toml")?;
            return crate::slo::verify(ctx, &slo, f);
        }
        let ev: ErrorEvent = serde_json::from_value(f.data["event"].clone()).context("not a runtime finding")?;
        if ev.target.is_empty() {
            bail!("the error has no request to replay (no url.path / http.target): verify it by hand");
        }
        let delivery = ctx.config.get("delivery").cloned().unwrap_or(Value::Null);
        let env = env_cfg(&delivery, Some(&ev.environment)).or_else(|_| env_cfg(&delivery, None))?;
        let rx = receiver()?;
        let port = free_port()?;
        let log = adbox_runner::scratch_or(&ctx.evidence_dir).join(format!("verify-{}.log", f.id));
        let head = git_ok(ctx.root, &["rev-parse", "HEAD"]).unwrap_or_default();
        let otel = otel_env(
            &format!("http://127.0.0.1:{}", rx.port),
            None,
            &format!("verify-{}", env.name),
            &head,
            &ev.service,
        );
        let mut app = start_app(ctx.root, &env, port, &otel, &log)?;
        if let Err(e) = wait_ready(&mut app, &env.ready, env.ready_timeout) {
            app.stop();
            bail!("verify could not start the app: {e:#} (log {})", log.display());
        }
        let status = replay(port, &ev.method, &ev.target);
        std::thread::sleep(Duration::from_millis(800)); // exporters flush after the response
        app.stop();
        let same: Vec<ErrorEvent> = rx.errors().into_iter().filter(|e| to_finding(ctx.root, e, 1).id == f.id).collect();
        let still = status == 0 || status >= 500 || !same.is_empty();
        let summary = format!(
            "replayed `{} {}` against the working tree ({}): HTTP {}, {} matching error(s) in telemetry",
            ev.method,
            ev.target,
            &head[..head.len().min(10)],
            if status == 0 { "no answer".into() } else { status.to_string() },
            same.len()
        );
        Ok(VerifyOutcome { still_present: still, evidence: Evidence::new("replay", summary) })
    }

    fn plan_fix(&self, ctx: &Ctx, f: &Finding) -> Result<FixPlan> {
        if f.data["kind"] == "migration" {
            let path = f.location.as_ref().map(|l| l.path.clone()).unwrap_or_default();
            return Ok(FixPlan {
                finding_id: f.id.clone(),
                summary: format!("make {} safe to roll out", path),
                risk: RiskClass::High,
                files: vec![path],
                steps: vec![],
                agent_prompt: crate::migrations::fix_prompt(f),
                human_steps: vec![
                    "A destructive schema change that is really wanted: accept it with a reason (human).".into(),
                ],
            });
        }
        if f.data["kind"] == "slo" {
            return Ok(FixPlan {
                finding_id: f.id.clone(),
                summary: format!("bring {} back inside its SLO", f.data["route"].as_str().unwrap_or("")),
                risk: RiskClass::Medium,
                files: vec![],
                steps: vec![],
                agent_prompt: format!(
                    "Runtime SLO finding {id}: {msg}\nFind what made {m} {r} slow or failing on commit {c} (compare with the \
                     previous deploy: N+1 queries, a missing index, a blocking call, a retry loop). Do not raise the SLO in \
                     config.toml. Then run `adbox verify --id {id}`: it starts the app and times {n} requests to {t}.",
                    id = f.id,
                    msg = f.message,
                    m = f.data["method"].as_str().unwrap_or(""),
                    r = f.data["route"].as_str().unwrap_or(""),
                    c = f.data["commit"].as_str().unwrap_or(""),
                    n = f.data["requests"],
                    t = f.data["target"].as_str().unwrap_or("")
                ),
                human_steps: vec!["Roll back the environment (`adbox env rollback`) while the fix is made (human).".into()],
            });
        }
        let cause = &f.data["cause"];
        let sha = cause["sha"].as_str().filter(|_| cause["root_commit"] != true);
        let prompt = format!(
            "Runtime finding {id}: {msg}\n\n{ctx}\n\nFind the cause in the causing commit, fix it (do not just catch and hide the \
             error), add a test that fails on the old code with the failing request's input, then run `adbox verify --id {id}`: \
             it starts the app and replays the request.",
            id = f.id,
            msg = f.message,
            ctx = f.data["pr_context"].as_str().unwrap_or("")
        );
        let (steps, files, summary) = match sha {
            Some(s) if git_ok(ctx.root, &["merge-base", "--is-ancestor", s, "HEAD"]).is_some() => (
                vec![FixStep::Run {
                    argv: vec!["git".into(), "revert".into(), "--no-commit".into(), "--no-edit".into(), s.into()],
                    cwd: ".".into(),
                }],
                strs(&cause["files"]).unwrap_or_default(),
                format!(
                    "revert {} \"{}\" (it caused {})",
                    &s[..s.len().min(12)],
                    cause["subject"].as_str().unwrap_or(""),
                    f.title
                ),
            ),
            _ => (vec![], vec![], format!("fix {}", f.title)),
        };
        Ok(FixPlan {
            finding_id: f.id.clone(),
            summary,
            risk: RiskClass::Medium,
            files,
            steps,
            agent_prompt: prompt,
            human_steps: vec![
                "If the revert drops a wanted feature, re-land it with the bug fixed (human review).".into()
            ],
        })
    }

    fn prevent(&self, _ctx: &Ctx, f: &Finding) -> Result<Prevention> {
        if f.data["kind"] == "migration" {
            return Ok(Prevention {
                kind: "policy".into(),
                summary:
                    "Keep runtime enabled: every changed migration is re-read on each scan, and destructive steps block"
                        .into(),
                content: Some(format!("[rules.\"runtime/{}\"]\nmode = \"enforce\"\n", f.rule)),
            });
        }
        if f.data["kind"] == "slo" {
            return Ok(Prevention {
                kind: "test".into(),
                summary: "Add a latency budget test for the route (or a load step in CI) so a slow change fails before deploy"
                    .into(),
                content: None,
            });
        }
        let ev = &f.data["event"];
        Ok(Prevention {
            kind: "test".into(),
            summary: "Add the failing request as a test case so the error cannot come back unnoticed".into(),
            content: Some(format!(
                "{} {} must not answer 5xx",
                ev["method"].as_str().unwrap_or("GET"),
                ev["target"].as_str().unwrap_or("/")
            )),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_paths_from_any_deploy_dir() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("src")).unwrap();
        std::fs::write(d.path().join("src/price.js"), "x").unwrap();
        assert_eq!(project_path(d.path(), "/var/deploys/abc/src/price.js").as_deref(), Some("src/price.js"));
        assert_eq!(project_path(d.path(), "/x/node_modules/src/price.js"), None);
        assert_eq!(project_path(d.path(), "/x/other.js"), None);
        std::fs::create_dir_all(d.path().join(".adbox/state/envs/t/abc/src")).unwrap();
        std::fs::write(d.path().join(".adbox/state/envs/t/abc/src/price.js"), "x").unwrap();
        let deployed = d.path().join(".adbox/state/envs/t/abc/src/price.js").display().to_string();
        assert_eq!(project_path(d.path(), &deployed).as_deref(), Some("src/price.js"), "not the deployed copy");
    }

    #[test]
    fn receiver_collects_errors() {
        let rx = receiver().unwrap();
        let body = serde_json::json!({"resourceSpans": [{"resource": {}, "scopeSpans": [{"spans": [
            {"traceId": "t", "spanId": "s", "name": "n", "status": {"code": 2}}]}]}]});
        let r = ureq::post(&format!("http://127.0.0.1:{}/v1/traces", rx.port)).send_json(body).unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(rx.errors().len(), 1);
    }
}
