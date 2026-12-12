//! `adbox sandbox -- <agent command>`: run a coding agent confined, with adbox's trusted side outside.
//!
//! The trusted side (this process) keeps the state, the journal and the approver key out of the
//! agent's reach, serves the agent's `adbox` calls over HTTP on 127.0.0.1, runs the egress proxies and
//! the secret broker, and confines every process it starts for the agent (tests, engines, git) in the
//! same sandbox. The agent gets `ADBOX_REMOTE` and `ADBOX_TOKEN`; its `adbox` CLI, MCP server and hooks
//! forward to here.

use adbox_engine::Engine;
use adbox_runner::{Jail, Net};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn events_for(root: &Path) -> adbox_sandbox::Events {
    let root = root.to_path_buf();
    Arc::new(move |event: &str, data: Value| {
        if let Ok(e) = Engine::open(&root) {
            e.audit(event, data);
        }
    })
}

pub fn spec(e: &Engine, api_port: Option<u16>) -> Result<adbox_sandbox::SessionSpec> {
    Ok(adbox_sandbox::SessionSpec {
        root: e.root.clone(),
        state_dir: e.store.state_dir().to_path_buf(),
        key_dir: adbox_engine::approvals::key_path().parent().map(Path::to_path_buf),
        cfg: adbox_sandbox::SandboxCfg::from_value(&e.config.section("sandbox"))?,
        api_port,
        events: events_for(&e.root),
    })
}

pub fn run(root: &Path, argv: &[String]) -> Result<i32> {
    if argv.is_empty() {
        bail!("usage: adbox sandbox -- <agent command> [args...]");
    }
    if std::env::var_os("ADBOX_SANDBOX").is_some() {
        bail!("already inside an adbox sandbox");
    }
    let root = Engine::find_root(root)
        .with_context(|| format!("no .adbox/ in {} or its parents: run `adbox init`", root.display()))?;
    let e = Engine::open(&root)?;
    let (server, port) = adbox_web::bind(0)?;
    let session = adbox_sandbox::Session::start(spec(&e, Some(port))?)?;
    let token = adbox_web::new_token()?;
    // from here on, everything this process starts for the agent runs in the sandbox
    adbox_runner::set_jail(Box::new(session.jail.clone()));
    unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    session.register(argv)?;
    e.audit("sandbox.started", json!({"session": session.id, "command": argv, "grants": session.grants}));
    let panel = adbox_web::Panel { root: root.clone(), token: token.clone(), port };
    std::thread::spawn(move || adbox_web::serve_on(server, panel));
    eprintln!(
        "adbox sandbox {}: {} (proxy 127.0.0.1:{}, adbox API 127.0.0.1:{port}; `adbox kill` stops it)",
        session.id,
        argv.join(" "),
        session.agent_proxy
    );

    let mut cmd = std::process::Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .current_dir(std::env::current_dir().unwrap_or(root.clone()))
        .env("ADBOX_REMOTE", format!("http://127.0.0.1:{port}"))
        .env("ADBOX_TOKEN", &token)
        .env("ADBOX_SESSION", &session.id)
        .env("ADBOX_AGENT", "sandbox");
    // the agent's `adbox` is this binary (granted read+execute, nothing else in its directory)
    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)) {
        let path = std::env::var("PATH").unwrap_or_default();
        cmd.env("PATH", format!("{}:{path}", dir.display()));
    }
    let mut child = session.jail.spawn(&mut cmd, Net::Agent)?;
    let me = std::process::id();
    let mut killed = false;
    let code = loop {
        if let Some(st) = child.try_wait()? {
            break st.code().unwrap_or(128 + std::os::unix::process::ExitStatusExt::signal(&st).unwrap_or(9));
        }
        if !killed && session.kill_requested() {
            killed = true;
            adbox_sandbox::kill_tree(me);
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    // nothing the agent started outlives it (daemons were reparented to us: we are their subreaper)
    let leftovers = adbox_sandbox::kill_tree(me);
    let killed = killed || session.kill_requested();
    e.audit(
        "sandbox.ended",
        json!({"session": session.id, "exit": code, "killed": killed, "leftover_processes": leftovers}),
    );
    session.finish();
    Ok(if killed { 137 } else { code })
}

/// `adbox hook <kind>` inside the sandbox: the trusted side decides.
pub fn hook_remote(kind: &str, input: &Value) -> i32 {
    match adbox_engine::registry::forward(&format!("/api/_hook/{kind}"), input) {
        Ok((200, v)) => {
            let out = &v["output"];
            if !out.is_null() {
                println!("{}", serde_json::to_string(out).unwrap_or_default());
            }
            0
        }
        Ok((code, v)) => {
            // fail closed: a hook that cannot reach adbox blocks the tool call
            eprintln!("adbox hook: trusted side answered {code}: {v}");
            2
        }
        Err(err) => {
            eprintln!("adbox hook: {err:#}");
            2
        }
    }
}
