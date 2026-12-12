//! Project state under `.adbox/state/` (never committed; CI rebuilds it) and the audit journal.
//!
//! The journal is a hash chain: every entry carries the hash of the previous one, so removing or
//! rewriting an entry breaks `verify_audit`.

use adbox_core::{now, sha256_hex, Evidence, Finding, Status};
use anyhow::{Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const KEEP_EVIDENCE: usize = 8;

pub struct Store {
    state: PathBuf,
}

#[derive(Debug, Default, Serialize)]
pub struct MergeReport {
    pub new: Vec<String>,
    pub updated: Vec<String>,
    /// Findings that were fixed and came back.
    pub reopened: Vec<String>,
    /// Open findings this run did not report. They stay open until `verify` closes them.
    pub not_seen: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub ts: String,
    pub actor: String,
    pub event: String,
    pub data: Value,
    pub prev: String,
    pub hash: String,
}

#[derive(Debug, Serialize)]
pub struct AuditCheck {
    pub ok: bool,
    pub entries: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broken_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn entry_hash(seq: u64, ts: &str, actor: &str, event: &str, data: &Value, prev: &str) -> String {
    let data = serde_json::to_string(data).unwrap_or_default();
    sha256_hex(format!("{seq}\n{ts}\n{actor}\n{event}\n{data}\n{prev}").as_bytes())
}

impl Store {
    /// `adbox_dir` is the project's `.adbox/` directory.
    pub fn open(adbox_dir: &Path) -> Result<Self> {
        Self::open_at(&adbox_dir.join("state"))
    }

    /// State in any directory (outside the project when agents run sandboxed).
    pub fn open_at(state: &Path) -> Result<Self> {
        let state = state.to_path_buf();
        fs::create_dir_all(state.join("evidence")).with_context(|| format!("create {}", state.display()))?;
        Ok(Self { state })
    }

    pub fn state_dir(&self) -> &Path {
        &self.state
    }

    pub fn evidence_dir(&self) -> PathBuf {
        self.state.join("evidence")
    }

    pub fn read_json<T: DeserializeOwned + Default>(&self, name: &str) -> Result<T> {
        let p = self.state.join(name);
        if !p.exists() {
            return Ok(T::default());
        }
        let s = fs::read_to_string(&p)?;
        serde_json::from_str(&s).with_context(|| format!("parse {}", p.display()))
    }

    pub fn write_json<T: Serialize>(&self, name: &str, v: &T) -> Result<()> {
        let p = self.state.join(name);
        let tmp = p.with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(v)?)?;
        fs::rename(&tmp, &p)?;
        Ok(())
    }

    pub fn findings(&self) -> Result<Vec<Finding>> {
        self.read_json("findings.json")
    }

    pub fn save_findings(&self, f: &[Finding]) -> Result<()> {
        self.write_json("findings.json", &f)
    }

    pub fn get(&self, id: &str) -> Result<Option<Finding>> {
        Ok(self.findings()?.into_iter().find(|f| f.id == id))
    }

    pub fn upsert(&self, finding: Finding) -> Result<()> {
        let mut all = self.findings()?;
        match all.iter_mut().find(|f| f.id == finding.id) {
            Some(slot) => *slot = finding,
            None => all.push(finding),
        }
        self.save_findings(&all)
    }

    /// Merge the result of one module's detect run. `module` scopes the `not_seen` list.
    pub fn merge_scan(&self, module: &str, found: Vec<Finding>) -> Result<MergeReport> {
        let mut all = self.findings()?;
        let mut rep = MergeReport::default();
        let seen: Vec<String> = found.iter().map(|f| f.id.clone()).collect();
        for mut f in found {
            match all.iter_mut().find(|x| x.id == f.id) {
                Some(old) => {
                    let mut evidence = std::mem::take(&mut old.evidence);
                    if old.status == Status::Fixed {
                        rep.reopened.push(f.id.clone());
                        evidence.push(Evidence::new("regression", "fixed finding detected again; reopened"));
                        old.closed_at = None;
                    } else {
                        rep.updated.push(f.id.clone());
                    }
                    evidence.append(&mut f.evidence);
                    let skip = evidence.len().saturating_sub(KEEP_EVIDENCE);
                    old.evidence = evidence.into_iter().skip(skip).collect();
                    old.status = Status::Open;
                    old.severity = f.severity;
                    old.title = f.title;
                    old.message = f.message;
                    old.location = f.location;
                    old.data = f.data;
                    old.last_seen = now();
                }
                None => {
                    rep.new.push(f.id.clone());
                    all.push(f);
                }
            }
        }
        for f in &all {
            if f.module == module && f.is_open() && !seen.contains(&f.id) {
                rep.not_seen.push(f.id.clone());
            }
        }
        self.save_findings(&all)?;
        Ok(rep)
    }

    /// Close or keep a finding according to a verify outcome computed by code.
    pub fn record_verify(&self, id: &str, still_present: bool, evidence: Evidence) -> Result<Finding> {
        let mut all = self.findings()?;
        let f = all.iter_mut().find(|f| f.id == id).with_context(|| format!("no finding {id}"))?;
        f.evidence.push(evidence);
        let skip = f.evidence.len().saturating_sub(KEEP_EVIDENCE);
        f.evidence = f.evidence.split_off(skip);
        if still_present {
            f.status = Status::Open;
            f.closed_at = None;
            f.last_seen = now();
        } else {
            f.status = Status::Fixed;
            f.closed_at = Some(now());
        }
        let out = f.clone();
        self.save_findings(&all)?;
        Ok(out)
    }

    fn audit_path(&self) -> PathBuf {
        self.state.join("audit.jsonl")
    }

    fn last_entry(&self) -> Result<Option<AuditEntry>> {
        let p = self.audit_path();
        if !p.exists() {
            return Ok(None);
        }
        let s = fs::read_to_string(p)?;
        match s.lines().rev().find(|l| !l.trim().is_empty()) {
            Some(l) => Ok(Some(serde_json::from_str(l)?)),
            None => Ok(None),
        }
    }

    /// Append an event to the journal.
    pub fn audit(&self, actor: &str, event: &str, data: Value) -> Result<AuditEntry> {
        // one writer at a time inside this process (panel, proxy and notifier threads share a store)
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let (seq, prev) = match self.last_entry()? {
            Some(e) => (e.seq + 1, e.hash),
            None => (1, GENESIS.to_string()),
        };
        let ts = now();
        let hash = entry_hash(seq, &ts, actor, event, &data, &prev);
        let e = AuditEntry { seq, ts, actor: actor.into(), event: event.into(), data, prev, hash };
        let mut file = fs::OpenOptions::new().create(true).append(true).open(self.audit_path())?;
        writeln!(file, "{}", serde_json::to_string(&e)?)?;
        Ok(e)
    }

    pub fn audit_entries(&self, last: usize) -> Result<Vec<AuditEntry>> {
        let p = self.audit_path();
        if !p.exists() {
            return Ok(vec![]);
        }
        let s = fs::read_to_string(p)?;
        let all: Vec<AuditEntry> =
            s.lines().filter(|l| !l.trim().is_empty()).filter_map(|l| serde_json::from_str(l).ok()).collect();
        let skip = all.len().saturating_sub(last);
        Ok(all.into_iter().skip(skip).collect())
    }

    pub fn verify_audit(&self) -> Result<AuditCheck> {
        let p = self.audit_path();
        if !p.exists() {
            return Ok(AuditCheck { ok: true, entries: 0, broken_at: None, reason: None });
        }
        let s = fs::read_to_string(p)?;
        let mut prev = GENESIS.to_string();
        let mut expect_seq = 1u64;
        for line in s.lines().filter(|l| !l.trim().is_empty()) {
            let bad = |reason: &str| AuditCheck {
                ok: false,
                entries: expect_seq - 1,
                broken_at: Some(expect_seq),
                reason: Some(reason.to_string()),
            };
            let e: AuditEntry = match serde_json::from_str(line) {
                Ok(e) => e,
                Err(_) => return Ok(bad("unparseable entry")),
            };
            if e.seq != expect_seq {
                return Ok(bad("sequence gap: an entry was removed or inserted"));
            }
            if e.prev != prev {
                return Ok(bad("prev hash does not match the previous entry"));
            }
            if entry_hash(e.seq, &e.ts, &e.actor, &e.event, &e.data, &e.prev) != e.hash {
                return Ok(bad("entry content does not match its hash"));
            }
            prev = e.hash;
            expect_seq += 1;
        }
        Ok(AuditCheck { ok: true, entries: expect_seq - 1, broken_at: None, reason: None })
    }

    /// Small counters (fix attempts, stop-hook blocks).
    pub fn counter(&self, name: &str, key: &str) -> Result<u32> {
        let m: serde_json::Map<String, Value> = self.read_json(&format!("{name}.json"))?;
        Ok(m.get(key).and_then(|v| v.as_u64()).unwrap_or(0) as u32)
    }

    pub fn set_counter(&self, name: &str, key: &str, value: u32) -> Result<()> {
        let file = format!("{name}.json");
        let mut m: serde_json::Map<String, Value> = self.read_json(&file)?;
        if value == 0 {
            m.remove(key);
        } else {
            m.insert(key.into(), json!(value));
        }
        self.write_json(&file, &m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use adbox_core::Severity;

    fn f(fp: &str) -> Finding {
        Finding::new("supply-chain", "vulnerable-dependency", Severity::High, "t", fp)
    }

    #[test]
    fn merge_and_verify_cycle() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let r = s.merge_scan("supply-chain", vec![f("a"), f("b")]).unwrap();
        assert_eq!(r.new.len(), 2);
        let r = s.merge_scan("supply-chain", vec![f("a")]).unwrap();
        assert_eq!(r.updated.len(), 1);
        assert_eq!(r.not_seen, vec![f("b").id], "missing finding is not closed by scan");
        assert!(s.get(&f("b").id).unwrap().unwrap().is_open());
        let closed = s.record_verify(&f("b").id, false, Evidence::new("verify", "gone")).unwrap();
        assert_eq!(closed.status, Status::Fixed);
        let r = s.merge_scan("supply-chain", vec![f("b")]).unwrap();
        assert_eq!(r.reopened, vec![f("b").id], "regression reopens");
    }

    #[test]
    fn audit_chain_detects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        for i in 0..4 {
            s.audit("agent", "scan", json!({"i": i})).unwrap();
        }
        assert!(s.verify_audit().unwrap().ok);
        let p = dir.path().join("state/audit.jsonl");
        let text = fs::read_to_string(&p).unwrap();
        // rewrite an entry
        fs::write(&p, text.replace("{\"i\":1}", "{\"i\":9}")).unwrap();
        let c = s.verify_audit().unwrap();
        assert!(!c.ok);
        assert_eq!(c.broken_at, Some(2));
        // delete an entry
        let lines: Vec<&str> = text.lines().collect();
        fs::write(&p, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        assert!(!s.verify_audit().unwrap().ok);
    }
}
