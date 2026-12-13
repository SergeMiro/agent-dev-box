//! Agent hooks (Claude Code format; Codex sends the same, the OpenCode plugin translates to it). PreToolUse guards installs and `.adbox/`; Stop runs the gate.

use crate::engine::Engine;
use crate::gate;
use adbox_core::{exit, Module};
use adbox_modules::{install, pkgcheck};
use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;

fn deny(reason: String) -> Value {
    json!({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }})
}

fn human_only_re() -> &'static Regex {
    static C: OnceLock<Regex> = OnceLock::new();
    C.get_or_init(|| Regex::new(r"\badbox\s+(approve|deny|tools-pin|budget-reset)\b").unwrap())
}

fn write_op_re() -> &'static Regex {
    static C: OnceLock<Regex> = OnceLock::new();
    C.get_or_init(|| {
        Regex::new(
            r"(>|\btee\b|\brm\b|\bmv\b|\bcp\b|\bsed\s+(-\w*\s+)*-i|\btruncate\b|\bchmod\b|\bln\b|\bdd\b|\binstall\b|\bgit\s+(checkout|restore|rm|mv)\b|\b(python3?|node|perl|ruby|bash|sh)\b)",
        )
        .unwrap()
    })
}

fn touches_adbox(path: &str) -> bool {
    path == ".adbox" || path.starts_with(".adbox/") || path.contains("/.adbox/") || path.ends_with("/.adbox")
}

/// What a tool call is about to do, whatever the agent that sends it.
#[derive(Debug, PartialEq)]
enum Act {
    File(String),
    Command(String),
}

/// Files an `apply_patch` envelope (Codex, OpenCode) adds, updates, deletes or moves to.
fn patch_files(patch: &str) -> Vec<String> {
    static C: OnceLock<Regex> = OnceLock::new();
    let re =
        C.get_or_init(|| Regex::new(r"(?m)^\*\*\* (?:Add File|Update File|Delete File|Move to): (.+?)\s*$").unwrap());
    re.captures_iter(patch).map(|c| c[1].to_string()).collect()
}

fn command_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        // Codex sends argv; `bash -lc "<script>"` keeps the script last
        Value::Array(a) => Some(a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" ")),
        _ => None,
    }
}

/// Claude Code (`Write`, `Edit`, `Bash` ...), Codex (`Bash`, `exec_command`, `apply_patch`) and the
/// OpenCode plugin (`bash`, `write`, `edit`, `apply_patch` with `filePath` / `patchText`) in one shape.
fn acts(tool: &str, ti: &Value) -> Vec<Act> {
    let s = |k: &str| ti.get(k).and_then(|v| v.as_str()).map(str::to_string);
    let patch = ["patch", "patchText", "input", "command"]
        .iter()
        .filter_map(|k| ti.get(*k).and_then(command_text))
        .find(|t| t.contains("*** Begin Patch"));
    if let Some(p) = patch {
        let mut out: Vec<Act> = patch_files(&p).into_iter().map(Act::File).collect();
        if out.is_empty() {
            out.push(Act::File(String::new()));
        }
        return out;
    }
    match tool.to_ascii_lowercase().as_str() {
        "write" | "edit" | "multiedit" | "notebookedit" | "apply_patch" => {
            vec![Act::File(s("file_path").or_else(|| s("filePath")).or_else(|| s("notebook_path")).unwrap_or_default())]
        }
        "bash" | "shell" | "local_shell" | "exec_command" | "unified_exec" | "container.exec" => {
            vec![Act::Command(ti.get("command").or_else(|| ti.get("cmd")).and_then(command_text).unwrap_or_default())]
        }
        _ => vec![],
    }
}

/// Returns the hook's JSON output (Null = allow, no opinion).
pub fn pre_tool_use(e: &Engine, input: &Value, fetch: &dyn pkgcheck::Fetch) -> Value {
    let tool = input.get("tool_name").and_then(|t| t.as_str()).unwrap_or("");
    let ti = input.get("tool_input").cloned().unwrap_or(Value::Null);
    let acts = acts(tool, &ti);
    let edits = acts.iter().filter(|a| matches!(a, Act::File(_))).count() as u32;
    let commands = acts.iter().filter(|a| matches!(a, Act::Command(_))).count() as u32;
    if let Some(reason) = crate::budget::charge(e, &crate::budget::session_of(input), edits, commands) {
        e.audit("hook.denied", json!({"tool": tool, "reason": "budget"}));
        return deny(reason);
    }
    for a in acts {
        let r = match a {
            Act::File(p) => check_file(e, tool, &p),
            Act::Command(c) => check_command(e, tool, &c, fetch),
        };
        if !r.is_null() {
            return r;
        }
    }
    Value::Null
}

fn check_file(e: &Engine, tool: &str, p: &str) -> Value {
    if touches_adbox(p) {
        let r = format!("adbox: {p} is under .adbox/, which only a human changes (then `adbox approve --protected`).");
        e.audit("hook.denied", json!({"tool": tool, "path": p, "reason": "protected"}));
        return deny(r);
    }
    // the active task's approved scope (Task Contract feeds Agent Guard)
    if let Some((task, _, c)) = e.active_task() {
        let abs = std::path::Path::new(p);
        let rel = abs.strip_prefix(&e.root).unwrap_or(abs).to_string_lossy().replace('\\', "/");
        if !p.is_empty() && !rel.starts_with('/') && !c.in_scope(&rel) {
            e.audit("hook.denied", json!({"tool": tool, "path": rel, "reason": "out-of-scope", "task": task}));
            return deny(format!(
                "adbox: {rel} is outside task {task}'s approved scope (allow {:?}, deny {:?}). \
                 Ask the human to widen the contract if the change is really needed.",
                c.scope.allow, c.scope.deny
            ));
        }
    }
    Value::Null
}

fn check_command(e: &Engine, tool: &str, cmd: &str, fetch: &dyn pkgcheck::Fetch) -> Value {
    if human_only_re().is_match(cmd) {
        e.audit("hook.denied", json!({"tool": tool, "command": cmd, "reason": "human-only"}));
        return deny(
            "adbox: approve/deny/tools-pin/budget-reset are human-only. Use `adbox request-approval` and wait.".into(),
        );
    }
    if cmd.contains(".adbox") && write_op_re().is_match(cmd) {
        e.audit("hook.denied", json!({"tool": tool, "command": cmd, "reason": "protected"}));
        return deny("adbox: this command may modify .adbox/, which only a human changes.".into());
    }
    // the package check belongs to supply-chain: off with the module
    let targets = if e.is_enabled("supply-chain") { install::parse(cmd) } else { vec![] };
    if targets.is_empty() {
        return Value::Null;
    }
    let min_age = e.config.section("supply-chain").get("min_package_age_days").and_then(|v| v.as_i64()).unwrap_or(7);
    let mut reasons = vec![];
    for t in &targets {
        match pkgcheck::check(fetch, t.ecosystem, &t.name, min_age) {
            Ok(v) => {
                e.audit("package.checked", serde_json::to_value(&v).unwrap_or_default());
                if v.decision == "block" {
                    reasons.extend(v.reasons);
                }
            }
            Err(err) => reasons.push(format!("could not verify {} on {} ({err}); failing closed", t.name, t.ecosystem)),
        }
    }
    if reasons.is_empty() {
        return Value::Null;
    }
    e.audit("hook.denied", json!({"tool": tool, "command": cmd, "reason": "package", "details": reasons}));
    deny(format!(
        "adbox blocked the install: {}. Use an established package you can name with certainty, or ask the human.",
        reasons.join("; ")
    ))
}

/// Stop hook: re-run the fast checks, then the gate.
pub fn stop(e: &Engine, input: &Value) -> Value {
    // an agent over its budget is not sent back for more: a human takes over
    if let Some(r) = crate::budget::exhausted(e, &crate::budget::session_of(input)) {
        e.audit("stop.handover", json!({"reason": "budget", "limit": r}));
        return json!({"systemMessage": format!(
            "adbox: this agent session is over its budget ({r}); handing over to a human (`adbox budget`, then `adbox budget-reset`).")});
    }
    let vm = adbox_modules::verification::Verification;
    // a disabled module is not run at all: an empty result here would wrongly close its findings
    let fast = if e.is_enabled("verification") {
        Some(vm.detect(&e.ctx_with("verification", json!({"fast": true}))))
    } else {
        None
    };
    match fast {
        None => {}
        Some(fast) => match fast {
            Ok(found) => {
                if let Ok(rep) = e.merge("verification", found) {
                    // fast and deterministic: what this run no longer sees is closed by code, not by the agent
                    for id in rep.not_seen {
                        let integrity = e.store.get(&id).ok().flatten().is_some_and(|f| {
                            ["test-deleted", "test-weakened", "test-skipped"].contains(&f.rule.as_str())
                        });
                        if !integrity {
                            continue;
                        }
                        let ev = adbox_core::Evidence::new("verify", "test-integrity re-run by the Stop hook: gone");
                        let _ = e.close(&id, ev, "stop-hook:test-integrity");
                    }
                }
            }
            Err(err) => eprintln!("adbox: verification failed in stop hook: {err}"),
        },
    }
    let g = match gate::gate(e) {
        Ok(g) => g,
        Err(err) => return json!({"systemMessage": format!("adbox: gate error: {err}")}),
    };
    let max = e.policy.budget.max_stop_blocks;
    match g.exit_code {
        exit::FINDINGS => {
            let n = e.store.counter("stops", "session").unwrap_or(0) + 1;
            if n > max {
                let _ = e.store.set_counter("stops", "session", 0);
                e.audit("stop.handover", json!({"blocks": n - 1}));
                return json!({"systemMessage": format!(
                    "adbox: gate still fails after {} returns to the agent; handing over to a human (exit 3).", n - 1)});
            }
            let _ = e.store.set_counter("stops", "session", n);
            let list: Vec<String> =
                g.blocking.iter().take(5).map(|i| format!("- {} [{}] {}", i.id, i.severity, i.title)).collect();
            e.audit("stop.blocked", json!({"blocking": g.blocking.len(), "round": n}));
            json!({"decision": "block", "reason": format!(
                "adbox gate failed ({} blocking finding(s)):\n{}\nWork them: `adbox next`, fix, then `adbox verify --id <id>`; finish when `adbox gate` exits 0. ({n}/{max})",
                g.blocking.len(), list.join("\n"))})
        }
        exit::HUMAN => {
            let _ = e.store.set_counter("stops", "session", 0);
            json!({"systemMessage": format!("adbox: a human decision is needed before this work is done: {}",
                g.notes.join(" "))})
        }
        _ => {
            let _ = e.store.set_counter("stops", "session", 0);
            Value::Null
        }
    }
}

#[cfg(test)]
mod acts_tests {
    use super::*;

    #[test]
    fn every_agent_format_becomes_files_and_commands() {
        assert_eq!(acts("Write", &json!({"file_path": "/r/a.js"})), vec![Act::File("/r/a.js".into())]);
        assert_eq!(acts("Bash", &json!({"command": "ls"})), vec![Act::Command("ls".into())]);
        // Codex argv
        assert_eq!(
            acts("exec_command", &json!({"command": ["bash", "-lc", "npm i x"]})),
            vec![Act::Command("bash -lc npm i x".into())]
        );
        // Codex / OpenCode apply_patch: every file of the envelope, including a move target
        let p = "*** Begin Patch\n*** Update File: src/a.js\n@@\n-x\n+y\n*** Move to: .adbox/policy.toml\n*** Add File: b.js\n+z\n*** End Patch";
        assert_eq!(
            acts("apply_patch", &json!({"command": p})),
            vec![Act::File("src/a.js".into()), Act::File(".adbox/policy.toml".into()), Act::File("b.js".into())]
        );
        assert_eq!(acts("apply_patch", &json!({"patchText": p})).len(), 3);
        // OpenCode
        assert_eq!(acts("edit", &json!({"filePath": "/r/x.rs"})), vec![Act::File("/r/x.rs".into())]);
        assert_eq!(acts("read", &json!({"filePath": "/r/x.rs"})), vec![]);
    }
}
