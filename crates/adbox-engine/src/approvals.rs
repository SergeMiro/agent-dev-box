//! Approvals out of the agent's reach.
//!
//! * Protected files (`config.toml`, `policy.toml`, `waivers.toml`, `tools.lock`, `approvers.toml`,
//!   task contracts, installed modules, project memory)
//!   are hashed into `.adbox/approvals.lock` and the list is signed with an ed25519 key that lives
//!   outside the repository (`~/.config/adbox/approver.key`). CI re-computes the hashes.
//! * Requests for risky actions wait in state until a human signs them.
//! * `approve`/`deny` refuse to run inside an agent environment or without a terminal.
//!
//! Honest limit: the environment check is a speed bump. The real barriers are the key living
//! outside the agent's sandbox (phase 3), the public key list under CODEOWNERS, and CI.

use crate::engine::{agent_env, Engine};
use adbox_core::{now, sha256_hex, RiskClass};
use adbox_policy::Approver;
use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

pub const PROTECTED: &[&str] = &["config.toml", "policy.toml", "waivers.toml", "tools.lock", "approvers.toml"];
pub const LOCK: &str = "approvals.lock";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SignedRequest {
    pub id: String,
    pub action: String,
    pub target: String,
    pub reason: String,
    pub decision: String,
    pub decided_at: String,
    pub signer: String,
    pub signature: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Lock {
    pub files: BTreeMap<String, String>,
    pub signer: String,
    pub signature: String,
    pub signed_at: String,
    #[serde(default)]
    pub requests: Vec<SignedRequest>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApproverEntry {
    pub name: String,
    pub public_key: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Approvers {
    #[serde(default, rename = "approver")]
    pub approvers: Vec<ApproverEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub id: String,
    pub action: String,
    pub target: String,
    pub reason: String,
    pub risk: Option<RiskClass>,
    pub requested_at: String,
    pub requested_by: String,
    /// pending | approved | denied | auto
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct ProtectedStatus {
    pub approved: bool,
    pub changed: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub fn key_path() -> PathBuf {
    if let Some(d) = std::env::var_os("ADBOX_KEY_DIR") {
        return PathBuf::from(d).join("approver.key");
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    home.join(".config/adbox/approver.key")
}

fn load_key(create: bool) -> Result<SigningKey> {
    let p = key_path();
    if p.exists() {
        let hexs = std::fs::read_to_string(&p)?;
        let bytes: [u8; 32] = hex::decode(hexs.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
            .with_context(|| format!("bad key file {}", p.display()))?;
        return Ok(SigningKey::from_bytes(&bytes));
    }
    if !create {
        bail!("no approver key at {}", p.display());
    }
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| anyhow::anyhow!("random: {e}"))?;
    std::fs::create_dir_all(p.parent().unwrap())?;
    write_private(&p, &hex::encode(seed))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn write_private(p: &Path, content: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(p)?;
    f.write_all(content.as_bytes())?;
    Ok(())
}

/// Only a human at a terminal may approve.
pub fn human_guard(engine: Option<&Engine>, what: &str) -> Result<()> {
    let refusal = if let Some(v) = agent_env() {
        Some(format!("refused: {what} is human-only and this process runs inside an agent ({v} is set)"))
    } else if !std::io::stdin().is_terminal() {
        Some(format!("refused: {what} needs an interactive terminal"))
    } else {
        None
    };
    if let Some(r) = refusal {
        if let Some(e) = engine {
            e.audit("approval.refused", json!({"what": what, "reason": r}));
        }
        bail!(r);
    }
    Ok(())
}

fn file_hash(dir: &Path, name: &str) -> String {
    std::fs::read(dir.join(name)).map(|b| sha256_hex(&b)).unwrap_or_else(|_| "absent".into())
}

fn files_message(files: &BTreeMap<String, String>) -> String {
    let mut s = String::from("adbox-protected-files-v1\n");
    for (k, v) in files {
        s.push_str(&format!("{k} {v}\n"));
    }
    s
}

fn request_message(r: &SignedRequest) -> String {
    format!("adbox-request-v1\n{}\n{}\n{}\n{}\n{}\n{}", r.id, r.action, r.target, r.reason, r.decision, r.decided_at)
}

pub fn load_lock(dir: &Path) -> Result<Option<Lock>> {
    let p = dir.join(LOCK);
    if !p.exists() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_str(&std::fs::read_to_string(p)?)?))
}

fn save_lock(dir: &Path, lock: &Lock) -> Result<()> {
    std::fs::write(dir.join(LOCK), serde_json::to_string_pretty(lock)? + "\n")?;
    Ok(())
}

pub fn load_approvers(dir: &Path) -> Result<Approvers> {
    let p = dir.join("approvers.toml");
    if !p.exists() {
        return Ok(Approvers::default());
    }
    Ok(toml::from_str(&std::fs::read_to_string(p)?)?)
}

fn verifying(hexkey: &str) -> Option<VerifyingKey> {
    let b: [u8; 32] = hex::decode(hexkey).ok()?.try_into().ok()?;
    VerifyingKey::from_bytes(&b).ok()
}

fn sig_ok(pubhex: &str, msg: &str, sighex: &str) -> bool {
    let (Some(k), Ok(sb)) = (verifying(pubhex), hex::decode(sighex)) else { return false };
    let Ok(sb): Result<[u8; 64], _> = sb.try_into() else { return false };
    k.verify(msg.as_bytes(), &Signature::from_bytes(&sb)).is_ok()
}

/// Protected files: the fixed list, every task contract (`tasks/*.toml`), the installed third-party
/// modules (`modules.lock`, everything under `modules/`) and the project memory (`memory/`), including
/// files the last signature covered that are gone now (deleting an approved file is a change too).
pub fn protected_files(dir: &Path, signed: Option<&BTreeMap<String, String>>) -> Vec<String> {
    fn walk(base: &Path, rel: &str, depth: usize, out: &mut Vec<String>) {
        for e in std::fs::read_dir(base.join(rel)).into_iter().flatten().flatten() {
            let Some(n) = e.file_name().to_str().map(str::to_string) else { continue };
            let r = format!("{rel}/{n}");
            match e.file_type() {
                Ok(t) if t.is_dir() && depth > 0 => walk(base, &r, depth - 1, out),
                Ok(t) if t.is_file() => out.push(r),
                _ => {}
            }
        }
    }
    let mut out: Vec<String> = PROTECTED.iter().map(|s| s.to_string()).collect();
    let mut dynamic: Vec<String> = vec![];
    walk(dir, "tasks", 0, &mut dynamic);
    dynamic.retain(|n| n.ends_with(".toml"));
    walk(dir, "modules", 2, &mut dynamic);
    walk(dir, "memory", 2, &mut dynamic);
    if dir.join("modules.lock").exists() {
        dynamic.push("modules.lock".into());
    }
    let is_dynamic = |k: &str| {
        k.starts_with("tasks/") || k.starts_with("modules/") || k.starts_with("memory/") || k == "modules.lock"
    };
    for k in signed.into_iter().flat_map(|m| m.keys()) {
        if is_dynamic(k) && !dynamic.contains(k) {
            dynamic.push(k.clone());
        }
    }
    dynamic.sort();
    out.extend(dynamic);
    out
}

/// Are the protected files exactly what a listed approver signed?
pub fn protected_status(dir: &Path) -> Result<ProtectedStatus> {
    let Some(lock) = load_lock(dir)? else {
        return Ok(ProtectedStatus {
            approved: false,
            changed: protected_files(dir, None),
            reason: Some("no approvals.lock: a human must run `adbox approve --protected`".into()),
        });
    };
    let approvers = load_approvers(dir)?;
    if !approvers.approvers.iter().any(|a| a.public_key == lock.signer) {
        return Ok(ProtectedStatus {
            approved: false,
            changed: vec![],
            reason: Some("approvals.lock is signed by a key that is not in approvers.toml".into()),
        });
    }
    if !sig_ok(&lock.signer, &files_message(&lock.files), &lock.signature) {
        return Ok(ProtectedStatus {
            approved: false,
            changed: vec![],
            reason: Some("approvals.lock signature is invalid".into()),
        });
    }
    let changed: Vec<String> = protected_files(dir, Some(&lock.files))
        .into_iter()
        .filter(|f| lock.files.get(f).map(String::as_str) != Some(file_hash(dir, f).as_str()))
        .collect();
    Ok(ProtectedStatus {
        approved: changed.is_empty(),
        reason: (!changed.is_empty()).then(|| "protected files changed since they were approved".into()),
        changed,
    })
}

/// Sign the current protected files. Human-only.
pub fn approve_protected(engine: &Engine) -> Result<Value> {
    human_guard(Some(engine), "approve --protected")?;
    sign_protected(&engine.dir, "human")
}

/// Signing without the guard; used by `approve_protected` and `init` after their own checks.
pub fn sign_protected(dir: &Path, name: &str) -> Result<Value> {
    let key = load_key(true)?;
    let pubhex = hex::encode(key.verifying_key().to_bytes());
    let mut approvers = load_approvers(dir)?;
    if approvers.approvers.is_empty() {
        // trust on first use: the first human to sign becomes the approver (reviewed via CODEOWNERS)
        approvers.approvers.push(ApproverEntry { name: name.into(), public_key: pubhex.clone() });
        let text = format!(
            "# Public keys allowed to sign .adbox/approvals.lock. Changes go through CODEOWNERS review.\n{}",
            toml::to_string_pretty(&approvers)?
        );
        std::fs::write(dir.join("approvers.toml"), text)?;
    } else if !approvers.approvers.iter().any(|a| a.public_key == pubhex) {
        bail!("your key {} is not listed in .adbox/approvers.toml", &pubhex[..16]);
    }
    // a deleted contract is simply no longer listed once a human signs the new state
    let files: BTreeMap<String, String> = protected_files(dir, None)
        .into_iter()
        .map(|f| {
            let h = file_hash(dir, &f);
            (f, h)
        })
        .collect();
    let signature = hex::encode(key.sign(files_message(&files).as_bytes()).to_bytes());
    let mut lock = load_lock(dir)?.unwrap_or_default();
    lock.files = files.clone();
    lock.signer = pubhex.clone();
    lock.signature = signature;
    lock.signed_at = now();
    save_lock(dir, &lock)?;
    Ok(json!({"approved": true, "signer": pubhex, "files": files}))
}

pub fn pending(engine: &Engine) -> Result<Vec<Request>> {
    let all: Vec<Request> = engine.store.read_json("approvals.json")?;
    Ok(all.into_iter().filter(|r| r.status == "pending").collect())
}

pub fn request(engine: &Engine, action: &str, target: &str, reason: &str, risk: Option<RiskClass>) -> Result<Request> {
    let mut all: Vec<Request> = engine.store.read_json("approvals.json")?;
    let id = format!("ap-{}", &sha256_hex(format!("{action}\0{target}\0{}", now()).as_bytes())[..10]);
    let auto = engine.policy.approver_for(action, risk) == Approver::Agent;
    let r = Request {
        id,
        action: action.into(),
        target: target.into(),
        reason: reason.into(),
        risk,
        requested_at: now(),
        requested_by: crate::engine::actor(),
        status: if auto { "auto".into() } else { "pending".into() },
    };
    all.push(r.clone());
    engine.store.write_json("approvals.json", &all)?;
    engine.audit("approval.requested", serde_json::to_value(&r)?);
    Ok(r)
}

pub fn decide(engine: &Engine, id: &str, approve: bool) -> Result<Value> {
    human_guard(Some(engine), if approve { "approve" } else { "deny" })?;
    let mut all: Vec<Request> = engine.store.read_json("approvals.json")?;
    let r = all.iter_mut().find(|r| r.id == id).with_context(|| format!("no approval request {id}"))?;
    if r.status != "pending" {
        bail!("request {id} is already {}", r.status);
    }
    let key = load_key(false)?;
    let pubhex = hex::encode(key.verifying_key().to_bytes());
    if !load_approvers(&engine.dir)?.approvers.iter().any(|a| a.public_key == pubhex) {
        bail!("your key is not listed in .adbox/approvers.toml");
    }
    let mut s = SignedRequest {
        id: r.id.clone(),
        action: r.action.clone(),
        target: r.target.clone(),
        reason: r.reason.clone(),
        decision: if approve { "approved".into() } else { "denied".into() },
        decided_at: now(),
        signer: pubhex,
        signature: String::new(),
    };
    s.signature = hex::encode(key.sign(request_message(&s).as_bytes()).to_bytes());
    r.status = s.decision.clone();
    let mut lock = load_lock(&engine.dir)?.unwrap_or_default();
    lock.requests.push(s.clone());
    save_lock(&engine.dir, &lock)?;
    engine.store.write_json("approvals.json", &all)?;
    engine.audit("approval.decided", json!({"id": id, "decision": s.decision}));
    Ok(serde_json::to_value(s)?)
}

/// Is there a valid human signature approving this request?
pub fn is_approved(dir: &Path, id: &str) -> Result<bool> {
    let Some(lock) = load_lock(dir)? else { return Ok(false) };
    let approvers = load_approvers(dir)?;
    Ok(lock.requests.iter().any(|r| {
        r.id == id
            && r.decision == "approved"
            && approvers.approvers.iter().any(|a| a.public_key == r.signer)
            && sig_ok(&r.signer, &request_message(r), &r.signature)
    }))
}

/// CI check: protected files match their signed hashes and every signed request verifies.
pub fn check(dir: &Path) -> Result<Value> {
    let st = protected_status(dir)?;
    let approvers = load_approvers(dir)?;
    let bad_requests: Vec<String> = load_lock(dir)?
        .map(|l| {
            l.requests
                .iter()
                .filter(|r| {
                    !(approvers.approvers.iter().any(|a| a.public_key == r.signer)
                        && sig_ok(&r.signer, &request_message(r), &r.signature))
                })
                .map(|r| r.id.clone())
                .collect()
        })
        .unwrap_or_default();
    Ok(json!({"ok": st.approved && bad_requests.is_empty(), "protected": st, "bad_requests": bad_requests}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_then_tamper() {
        let d = tempfile::tempdir().unwrap();
        let keys = tempfile::tempdir().unwrap();
        std::env::set_var("ADBOX_KEY_DIR", keys.path());
        std::fs::write(d.path().join("policy.toml"), "[defaults]\nmode = \"enforce\"\n").unwrap();
        assert!(!protected_status(d.path()).unwrap().approved);
        sign_protected(d.path(), "tester").unwrap();
        let st = protected_status(d.path()).unwrap();
        assert!(st.approved, "{st:?}");
        // the agent weakens policy
        std::fs::write(d.path().join("policy.toml"), "[defaults]\nmode = \"off\"\n").unwrap();
        let st = protected_status(d.path()).unwrap();
        assert!(!st.approved);
        assert_eq!(st.changed, vec!["policy.toml"]);
        // the agent re-signs with its own key: not an approver
        std::fs::write(d.path().join("policy.toml"), "[defaults]\nmode = \"enforce\"\n").unwrap();
        let mut lock = load_lock(d.path()).unwrap().unwrap();
        let rogue = SigningKey::from_bytes(&[7u8; 32]);
        lock.signer = hex::encode(rogue.verifying_key().to_bytes());
        lock.signature = hex::encode(rogue.sign(files_message(&lock.files).as_bytes()).to_bytes());
        save_lock(d.path(), &lock).unwrap();
        assert!(!protected_status(d.path()).unwrap().approved);
        // the key file is private
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(key_path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
