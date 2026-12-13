//! The single gate. Exit 0 clean, 1 open findings, 2 run error, 3 human needed.

use crate::approvals;
use crate::engine::Engine;
use adbox_core::{exit, today, Finding};
use adbox_policy::Decision;
use anyhow::Result;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Serialize, Clone)]
pub struct GateItem {
    pub id: String,
    pub module: String,
    pub rule: String,
    pub severity: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiver: Option<String>,
    /// Fix attempts used up: the finding now waits for a human.
    pub exhausted: bool,
}

#[derive(Debug, Serialize)]
pub struct GateReport {
    pub verdict: &'static str,
    pub exit_code: i32,
    pub blocking: Vec<GateItem>,
    pub ask: Vec<GateItem>,
    /// Shadow mode: what enforce would block.
    pub would_block: Vec<GateItem>,
    pub waived: Vec<GateItem>,
    pub ignored: usize,
    /// Open findings of modules switched off in config.toml.
    pub disabled: usize,
    pub pending_approvals: Vec<Value>,
    pub protected: approvals::ProtectedStatus,
    /// findings.json compared with the journal (see ledger).
    pub proof: crate::ledger::ProofCheck,
    pub notes: Vec<String>,
}

pub fn item(e: &Engine, f: &Finding, waiver: Option<String>) -> GateItem {
    let attempts = e.store.counter("attempts", &f.id).unwrap_or(0);
    GateItem {
        id: f.id.clone(),
        module: f.module.clone(),
        rule: f.rule.clone(),
        severity: f.severity.as_str().into(),
        title: f.title.clone(),
        waiver,
        exhausted: attempts >= e.policy.budget.max_fix_attempts,
    }
}

pub fn gate(e: &Engine) -> Result<GateReport> {
    let protected = approvals::protected_status(&e.dir)?;
    let today = today();
    let mut r = GateReport {
        verdict: "pass",
        exit_code: exit::CLEAN,
        blocking: vec![],
        ask: vec![],
        would_block: vec![],
        waived: vec![],
        ignored: 0,
        disabled: 0,
        pending_approvals: vec![],
        notes: vec![],
        protected,
        proof: e.proof_check()?,
    };
    if !r.protected.approved {
        r.notes.push(format!(
            "protected .adbox files are not approved ({}): waivers are ignored and the gate cannot pass until a human runs `adbox approve --protected`",
            r.protected.reason.clone().unwrap_or_default()
        ));
    }
    for f in e.store.findings()?.iter().filter(|f| f.is_open()) {
        if !e.counts(f) {
            r.disabled += 1;
            continue;
        }
        let decision = e.policy.decide(f);
        if decision == Decision::Ignore {
            r.ignored += 1;
            continue;
        }
        if r.protected.approved {
            if let Some(w) = e.waivers.active_for(f, &today) {
                r.waived.push(item(e, f, Some(format!("{} (until {})", w.reason, w.expires))));
                continue;
            }
        }
        match decision {
            Decision::Block => r.blocking.push(item(e, f, None)),
            Decision::Ask => r.ask.push(item(e, f, None)),
            Decision::Shadow => r.would_block.push(item(e, f, None)),
            Decision::Ignore => {}
        }
    }
    if r.disabled > 0 {
        r.notes.push(format!("{} open finding(s) belong to disabled modules and are not counted", r.disabled));
    }
    // the state only counts where the journal agrees with it
    let all = e.store.findings()?;
    for id in r.proof.unproven_closures.clone() {
        let mut it = match all.iter().find(|f| f.id == id) {
            Some(f) => item(e, f, None),
            None => continue,
        };
        it.title = format!("marked fixed without a journalled check: {}", it.title);
        it.exhausted = false;
        r.blocking.push(it);
    }
    for id in r.proof.vanished.clone() {
        r.blocking.push(GateItem {
            id: id.clone(),
            module: "core".into(),
            rule: "finding-vanished".into(),
            severity: "high".into(),
            title: format!("finding {id} was opened by a check and then removed from the state"),
            waiver: None,
            exhausted: false,
        });
    }
    if !r.proof.unproven_closures.is_empty() || !r.proof.vanished.is_empty() {
        r.notes.push(
            "findings.json disagrees with the journal: closures need `adbox verify --id`, never an edit of the state"
                .into(),
        );
    }
    if r.proof.task_state_mismatch {
        r.blocking.push(GateItem {
            id: "core-task-state".into(),
            module: "core".into(),
            rule: "task-state-mismatch".into(),
            severity: "high".into(),
            title: "state/task.json differs from the journalled task-start/stop: use `adbox task-start`".into(),
            waiver: None,
            exhausted: false,
        });
    }
    for err in &e.module_errors {
        r.notes.push(format!("installed module not loaded: {err}"));
    }
    if !r.proof.journal_ok {
        r.notes.push("the journal's hash chain is broken (`adbox audit --verify`): a human has to look".into());
    }
    r.pending_approvals = approvals::pending(e)?.into_iter().filter_map(|p| serde_json::to_value(p).ok()).collect();

    let all_exhausted = !r.blocking.is_empty() && r.blocking.iter().all(|i| i.exhausted);
    if !r.proof.journal_ok || !e.module_errors.is_empty() {
        // a rewritten journal or a swapped module binary makes every other answer untrustworthy
        r.verdict = "human";
        r.exit_code = exit::HUMAN;
    } else if !r.blocking.is_empty() && !all_exhausted {
        r.verdict = "fail";
        r.exit_code = exit::FINDINGS;
    } else if all_exhausted
        || !r.proof.journal_ok
        || !r.ask.is_empty()
        || !r.pending_approvals.is_empty()
        || !r.protected.approved
        || !e.module_errors.is_empty()
    {
        r.verdict = "human";
        r.exit_code = exit::HUMAN;
        if all_exhausted {
            r.notes.push("every blocking finding used up its fix attempts: a human has to look".into());
        }
    }
    Ok(r)
}
