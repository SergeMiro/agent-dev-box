//! Agent Guard budgets: how much one agent session may do before a human looks.
//!
//! Limits live in `policy.toml` `[budget]` (protected): `tool_calls`, `edits`, `commands`, `minutes`.
//! The PreToolUse hook counts every call of a session (`session_id` from the agent); past a limit it
//! refuses every further call, including reads, and the Stop hook hands over instead of sending the
//! agent back. Only a human resets a session (`adbox budget-reset`), so a looping agent cannot buy
//! itself more room.

use crate::engine::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const FILE: &str = "budgets.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Usage {
    pub tool_calls: u32,
    pub edits: u32,
    pub commands: u32,
    /// Unix seconds of the first call.
    pub started: i64,
    /// The limit that ran out, once one has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exhausted: Option<String>,
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub fn session_of(input: &Value) -> String {
    ["session_id", "sessionID", "thread_id"]
        .iter()
        .find_map(|k| input.get(*k).and_then(|v| v.as_str()))
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string()
}

fn load(e: &Engine) -> BTreeMap<String, Usage> {
    e.store.read_json(FILE).unwrap_or_default()
}

/// Count one tool call. Returns the refusal reason when the session is (now) over budget.
pub fn charge(e: &Engine, session: &str, edits: u32, commands: u32) -> Option<String> {
    let b = &e.policy.budget;
    if !b.session_limits() || !e.is_enabled("agent-guard") {
        return None;
    }
    let mut all = load(e);
    let u = all.entry(session.to_string()).or_default();
    if u.started == 0 {
        u.started = now();
    }
    if u.exhausted.is_none() {
        u.tool_calls += 1;
        u.edits += edits;
        u.commands += commands;
        let minutes = ((now() - u.started) / 60) as u32;
        let over = [
            ("tool_calls", u.tool_calls, b.tool_calls),
            ("edits", u.edits, b.edits),
            ("commands", u.commands, b.commands),
            ("minutes", minutes, b.minutes),
        ]
        .into_iter()
        .find(|(_, used, limit)| *limit > 0 && used > limit);
        if let Some((what, used, limit)) = over {
            u.exhausted = Some(format!("{what}: {used} > {limit}"));
            e.audit("budget.exceeded", json!({"session": session, "limit": what, "used": used, "max": limit}));
        }
    }
    let reason = u.exhausted.clone();
    let _ = e.store.write_json(FILE, &all);
    reason.map(|r| {
        format!(
            "adbox: this agent session is over its budget ({r}, policy.toml [budget]). Every further tool call is \
             refused. Stop and summarise what is done and what is left; a human reviews and runs `adbox budget-reset`."
        )
    })
}

pub fn exhausted(e: &Engine, session: &str) -> Option<String> {
    load(e).get(session).and_then(|u| u.exhausted.clone())
}

pub fn status(e: &Engine) -> Value {
    let b = &e.policy.budget;
    json!({
        "limits": {"tool_calls": b.tool_calls, "edits": b.edits, "commands": b.commands, "minutes": b.minutes},
        "enforced": b.session_limits() && e.is_enabled("agent-guard"),
        "sessions": load(e),
    })
}

/// Human-only: forget one session's usage, or every session's.
pub fn reset(e: &Engine, session: Option<&str>) -> anyhow::Result<Value> {
    let mut all = load(e);
    let removed: Vec<String> = match session {
        Some(s) => all.remove(s).map(|_| vec![s.to_string()]).unwrap_or_default(),
        None => std::mem::take(&mut all).into_keys().collect(),
    };
    e.store.write_json(FILE, &all)?;
    e.audit("budget.reset", json!({"sessions": removed}));
    Ok(json!({"reset": removed}))
}
