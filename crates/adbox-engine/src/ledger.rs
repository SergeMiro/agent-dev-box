//! The only door through which a finding opens or closes.
//!
//! Phase 2 exit criterion: a fix without a passing check never closes a finding, whatever the agent
//! does. Three rules make that hold:
//!
//! 1. `close` needs the finding's own check to come back clean *and* the project tests to pass
//!    (`[verification] require_tests_to_close`, default on, whenever a test command exists).
//! 2. Every opening and every closing is written to the hash-chained journal.
//! 3. The gate trusts `findings.json` only where the journal agrees: a finding marked fixed without a
//!    `finding.closed` entry, or a finding the journal opened that vanished from the state, counts as
//!    open and blocking. `adbox gate --recheck` goes further and trusts no state at all.

use crate::engine::Engine;
use adbox_core::{Evidence, Finding, Status};
use adbox_modules::verification;
use adbox_store::MergeReport;
use anyhow::Result;
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize)]
pub struct TestsResult {
    pub command: Vec<String>,
    pub exit: i32,
    pub log: String,
}

#[derive(Debug, Serialize)]
pub struct CloseOutcome {
    pub closed: bool,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tests: Option<TestsResult>,
}

/// What the journal says the state should be, compared with what the state says.
#[derive(Debug, Default, Serialize)]
pub struct ProofCheck {
    pub journal_ok: bool,
    /// Marked fixed in findings.json without a journalled closing check.
    pub unproven_closures: Vec<String>,
    /// Opened according to the journal, missing from findings.json.
    pub vanished: Vec<String>,
    /// state/task.json differs from the last journalled task-start / task-stop.
    pub task_state_mismatch: bool,
    /// Module that opened each vanished finding (used by `gate --recheck` to restore it).
    #[serde(skip)]
    pub vanished_modules: BTreeMap<String, String>,
}

impl Engine {
    fn require_tests_to_close(&self) -> bool {
        self.config.section("verification").get("require_tests_to_close").and_then(|v| v.as_bool()).unwrap_or(true)
    }

    /// Project tests, run at most once per engine (one `verify --all` runs them once).
    pub fn tests_once(&self) -> Result<Option<TestsResult>> {
        if let Some(r) = self.tests_cache.get() {
            return Ok(r.clone());
        }
        let r = match self.test_command() {
            None => None,
            Some(cmd) => {
                let t = verification::run_tests(&self.root, &cmd, &self.store.evidence_dir())?;
                Some(TestsResult { command: cmd, exit: t.status, log: t.log })
            }
        };
        let _ = self.tests_cache.set(r.clone());
        Ok(r)
    }

    /// Merge a module's detect run; journal every opening and reopening.
    pub fn merge(&self, module: &str, found: Vec<Finding>) -> Result<MergeReport> {
        let rep = self.store.merge_scan(module, found)?;
        if !rep.new.is_empty() || !rep.reopened.is_empty() {
            self.audit("findings.opened", json!({"module": module, "new": rep.new, "reopened": rep.reopened}));
        }
        Ok(rep)
    }

    /// Record a single finding outside a scan (fix loop, hooks); journalled like a scan.
    pub fn open_finding(&self, f: Finding) -> Result<()> {
        let existed = self.store.get(&f.id)?.is_some_and(|x| x.is_open());
        let (id, module) = (f.id.clone(), f.module.clone());
        self.store.upsert(f)?;
        if !existed {
            self.audit("findings.opened", json!({"module": module, "new": [id]}));
        }
        Ok(())
    }

    /// The check behind a finding still sees it: keep it open, with the evidence.
    pub fn keep_open(&self, id: &str, evidence: Evidence) -> Result<Finding> {
        self.store.record_verify(id, true, evidence)
    }

    /// The check behind a finding came back clean. Close it only if the project tests pass too.
    pub fn close(&self, id: &str, evidence: Evidence, check: &str) -> Result<CloseOutcome> {
        let tests = if self.require_tests_to_close() { self.tests_once()? } else { None };
        if let Some(t) = tests.as_ref().filter(|t| t.exit != 0) {
            let reason = format!(
                "{}; but the project tests fail (`{}` exited {}), so it stays open",
                evidence.summary,
                t.command.join(" "),
                t.exit
            );
            let mut ev = Evidence::new("verify", reason.clone());
            ev.raw = Some(t.log.clone());
            self.store.record_verify(id, true, ev)?;
            self.audit("finding.close_refused", json!({"id": id, "check": check, "tests_exit": t.exit}));
            return Ok(CloseOutcome { closed: false, reason, tests });
        }
        let f = self.store.record_verify(id, false, evidence.clone())?;
        self.audit(
            "finding.closed",
            json!({"id": id, "check": check, "closed_at": f.closed_at, "tests_exit": tests.as_ref().map(|t| t.exit)}),
        );
        Ok(CloseOutcome { closed: true, reason: evidence.summary, tests })
    }

    /// `gate --recheck`, after every module re-ran: a finding the journal opened but the state lost, and
    /// the module no longer sees, is put back and goes through `close` like any other. It closes only
    /// with passing tests; otherwise it stays, open, where everyone can see it.
    pub fn restore_vanished(&self) -> Result<Vec<serde_json::Value>> {
        let p = self.proof_check()?;
        let mut out = vec![];
        for id in &p.vanished {
            let module = p.vanished_modules.get(id).cloned().unwrap_or_default();
            let mut f = Finding::new(
                &module,
                "restored",
                adbox_core::Severity::High,
                format!("finding {id} restored from the journal after it vanished from the state"),
                id,
            );
            f.id = id.clone();
            self.store.upsert(f)?;
            let ev = Evidence::new("recheck", format!("{module} re-ran: {id} not seen; restored from the journal"));
            let c = self.close(id, ev, "recheck")?;
            out.push(json!({"id": id, "closed": c.closed, "reason": c.reason}));
        }
        if !out.is_empty() {
            self.audit("findings.restored", json!({"restored": out}));
        }
        Ok(out)
    }

    /// Compare findings.json with the journal.
    pub fn proof_check(&self) -> Result<ProofCheck> {
        let journal_ok = self.store.verify_audit()?.ok;
        // last journalled transition per finding id: true = opened, false = closed
        let mut last: BTreeMap<String, bool> = BTreeMap::new();
        let mut task: Option<(String, String)> = None;
        let mut opened_by: BTreeMap<String, String> = BTreeMap::new();
        for e in self.store.audit_entries(usize::MAX)? {
            match e.event.as_str() {
                "task.started" => {
                    task = Some((
                        e.data["id"].as_str().unwrap_or_default().to_string(),
                        e.data["base"].as_str().unwrap_or_default().to_string(),
                    ))
                }
                "task.stopped" => task = None,
                "findings.opened" => {
                    let module = e.data["module"].as_str().unwrap_or_default().to_string();
                    for key in ["new", "reopened"] {
                        for id in e.data[key].as_array().into_iter().flatten().filter_map(|v| v.as_str()) {
                            last.insert(id.to_string(), true);
                            opened_by.insert(id.to_string(), module.clone());
                        }
                    }
                }
                "finding.closed" => {
                    if let Some(id) = e.data["id"].as_str() {
                        last.insert(id.to_string(), false);
                    }
                }
                _ => {}
            }
        }
        let state: BTreeMap<String, Status> =
            self.store.findings()?.into_iter().map(|f| (f.id.clone(), f.status)).collect();
        let st: serde_json::Value = self.store.read_json("task.json").unwrap_or_default();
        let in_state = st
            .get("id")
            .and_then(|v| v.as_str())
            .map(|id| (id.to_string(), st["base"].as_str().unwrap_or_default().to_string()));
        let mut r = ProofCheck { journal_ok, task_state_mismatch: in_state != task, ..Default::default() };
        for (id, st) in &state {
            if *st == Status::Fixed && last.get(id) != Some(&false) {
                r.unproven_closures.push(id.clone());
            }
        }
        for (id, opened) in &last {
            if *opened && !state.contains_key(id) {
                r.vanished.push(id.clone());
                r.vanished_modules.insert(id.clone(), opened_by.get(id).cloned().unwrap_or_default());
            }
        }
        Ok(r)
    }
}
