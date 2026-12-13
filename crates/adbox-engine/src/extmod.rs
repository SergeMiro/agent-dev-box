//! Third-party modules: a registry index, signed packages, and installs that need no rebuild.
//!
//! * A registry is a directory or URL with `index.json`:
//!   `{"adbox_registry": 1, "modules": [{id, version, summary, sha256, url, publisher, signature}]}`.
//!   `url` is relative to the index. `signature` is ed25519 by `publisher` over
//!   `adbox-module-v1\n{id}\n{version}\n{sha256}\n`.
//! * A project trusts publishers by key, in `[registry] trusted = ["<hex>"]` of `.adbox/config.toml`
//!   (a protected file: a human decides whom to trust).
//! * An install puts `module.wasm` and the binary's `manifest.json` under `.adbox/modules/<id>/`,
//!   pins its hash in `.adbox/modules.lock` and enables it. All of that is protected: until a human
//!   reviews the manifest's permissions and runs `adbox approve --protected`, the gate exits 3.
//! * At start the engine loads every locked module whose binary still has the locked hash. A module
//!   runs in the WASM host (`adbox-wasm`): no network, no processes, reads limited by its manifest.

use crate::engine::Engine;
use adbox_core::{sha256_hex, Manifest};
use adbox_wasm::{Limits, WasmModule};
use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub id: String,
    pub version: String,
    #[serde(default)]
    pub summary: String,
    pub sha256: String,
    pub url: String,
    pub publisher: String,
    pub signature: String,
    /// Copied from the manifest at publish time to find providers without downloading. Not signed:
    /// the downloaded binary's own manifest is checked again before anything is installed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Index {
    #[serde(default)]
    pub adbox_registry: u32,
    #[serde(default)]
    pub modules: Vec<Entry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Locked {
    pub id: String,
    pub version: String,
    pub sha256: String,
    pub source: String,
    pub publisher: String,
    pub installed_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModulesLock {
    /// Modules removed from this project: their old findings no longer count.
    #[serde(default)]
    pub removed: Vec<String>,
    #[serde(default, rename = "module")]
    pub modules: Vec<Locked>,
}

pub fn signed_message(id: &str, version: &str, sha: &str) -> String {
    format!("adbox-module-v1\n{id}\n{version}\n{sha}\n")
}

fn verify_sig(publisher: &str, msg: &str, sig: &str) -> bool {
    let Some(k) = hex::decode(publisher).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else { return false };
    let Ok(k) = VerifyingKey::from_bytes(&k) else { return false };
    let Some(s) = hex::decode(sig).ok().and_then(|b| <[u8; 64]>::try_from(b).ok()) else { return false };
    k.verify(msg.as_bytes(), &Signature::from_bytes(&s)).is_ok()
}

/// `1.10.0` > `1.9.3`; non-numeric parts compare as text.
pub fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let parts = |s: &str| s.split(['.', '-']).map(str::to_string).collect::<Vec<_>>();
    let (pa, pb) = (parts(a), parts(b));
    for i in 0..pa.len().max(pb.len()) {
        let (x, y) = (pa.get(i).map(String::as_str).unwrap_or("0"), pb.get(i).map(String::as_str).unwrap_or("0"));
        let o = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(x), Ok(y)) => x.cmp(&y),
            _ => x.cmp(y),
        };
        if o.is_ne() {
            return o;
        }
    }
    std::cmp::Ordering::Equal
}

fn lock_path(e: &Engine) -> PathBuf {
    e.dir.join("modules.lock")
}

pub fn load_lock(dir: &Path) -> ModulesLock {
    std::fs::read_to_string(dir.join("modules.lock")).ok().and_then(|s| toml::from_str(&s).ok()).unwrap_or_default()
}

fn save_lock(e: &Engine, l: &ModulesLock) -> Result<()> {
    let text = format!(
        "# Third-party modules installed from a registry. Protected: a human signs every change.\n{}",
        toml::to_string_pretty(l)?
    );
    std::fs::write(lock_path(e), text)?;
    Ok(())
}

pub fn limits(cfg: &Value) -> Limits {
    let mut l = Limits::default();
    if let Some(f) = cfg.get("fuel").and_then(|v| v.as_u64()) {
        l.fuel = f;
    }
    if let Some(m) = cfg.get("memory_mb").and_then(|v| v.as_u64()) {
        l.memory = (m as usize) << 20;
    }
    l
}

/// The installed modules whose binary matches the lock. Problems are returned, not fatal.
pub fn load_installed(
    dir: &Path,
    builtin: &[String],
    wasm_cfg: &Value,
) -> (Vec<Box<dyn adbox_core::Module>>, Vec<String>) {
    let mut out: Vec<Box<dyn adbox_core::Module>> = vec![];
    let mut errors = vec![];
    for m in load_lock(dir).modules {
        let d = dir.join("modules").join(&m.id);
        let r = (|| -> Result<Box<dyn adbox_core::Module>> {
            if builtin.contains(&m.id) {
                bail!("id {} is taken by a built-in module", m.id);
            }
            let bytes = std::fs::read(d.join("module.wasm")).context("module.wasm missing")?;
            let sha = sha256_hex(&bytes);
            if sha != m.sha256 {
                bail!(
                    "module.wasm changed since it was installed (sha256 {} != locked {})",
                    &sha[..12],
                    &m.sha256[..12]
                );
            }
            let man: Manifest = serde_json::from_slice(&std::fs::read(d.join("manifest.json"))?)?;
            if man.id != m.id || man.version != m.version {
                bail!("manifest.json says {} {}, the lock says {} {}", man.id, man.version, m.id, m.version);
            }
            Ok(Box::new(WasmModule::load(&bytes, man, limits(wasm_cfg))?))
        })();
        match r {
            Ok(w) => out.push(w),
            Err(err) => errors.push(format!("{}: {err:#}", m.id)),
        }
    }
    (out, errors)
}

/// Read a registry location: a directory, `file://`, or `http(s)://` (ending in `index.json` or not).
fn fetch(loc: &str, rel: &str) -> Result<Vec<u8>> {
    if loc.starts_with("http://") || loc.starts_with("https://") {
        let base = loc.trim_end_matches("index.json").trim_end_matches('/');
        let url = format!("{base}/{rel}");
        let resp =
            ureq::get(&url).timeout(std::time::Duration::from_secs(30)).call().with_context(|| format!("GET {url}"))?;
        let mut buf = vec![];
        use std::io::Read;
        resp.into_reader().take(64 << 20).read_to_end(&mut buf)?;
        return Ok(buf);
    }
    let base = PathBuf::from(loc.strip_prefix("file://").unwrap_or(loc));
    let base =
        if base.file_name().is_some_and(|n| n == "index.json") { base.parent().unwrap().to_path_buf() } else { base };
    anyhow::ensure!(!rel.contains("..") && !rel.starts_with('/'), "bad path {rel} in the index");
    std::fs::read(base.join(rel)).with_context(|| format!("read {}", base.join(rel).display()))
}

fn registry_cfg(e: &Engine, override_url: Option<&str>) -> Result<(String, Vec<String>)> {
    let cfg = e.config.section("registry");
    let url = override_url
        .map(str::to_string)
        .or_else(|| cfg.get("url").and_then(|v| v.as_str()).map(str::to_string))
        .context("no registry: set [registry] url in .adbox/config.toml or pass --registry")?;
    let trusted = cfg
        .get("trusted")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    Ok((url, trusted))
}

pub fn index(loc: &str) -> Result<Index> {
    let i: Index = serde_json::from_slice(&fetch(loc, "index.json")?).context("index.json is not a registry index")?;
    anyhow::ensure!(i.adbox_registry == 1, "unsupported registry format {}", i.adbox_registry);
    Ok(i)
}

pub fn search(e: &Engine, registry: Option<&str>) -> Result<Value> {
    let (url, trusted) = registry_cfg(e, registry)?;
    let i = index(&url)?;
    let lock = load_lock(&e.dir);
    let rows: Vec<Value> = i
        .modules
        .iter()
        .map(|m| {
            let installed = lock.modules.iter().find(|l| l.id == m.id).map(|l| l.version.clone());
            json!({"id": m.id, "version": m.version, "summary": m.summary, "publisher": m.publisher,
                   "trusted": trusted.contains(&m.publisher), "installed": installed})
        })
        .collect();
    Ok(json!({"registry": url, "modules": rows}))
}

/// The newest entry for `id` (or exactly `version`) from a trusted publisher with a valid signature.
fn resolve(i: &Index, id: &str, version: Option<&str>, trusted: &[String]) -> Result<Entry> {
    let mut cands: Vec<&Entry> = i.modules.iter().filter(|m| m.id == id).collect();
    anyhow::ensure!(!cands.is_empty(), "no module {id} in the registry");
    if let Some(v) = version {
        cands.retain(|m| m.version == v);
        anyhow::ensure!(!cands.is_empty(), "no version {v} of {id} in the registry");
    }
    cands.sort_by(|a, b| version_cmp(&b.version, &a.version));
    let best = cands[0];
    if !trusted.contains(&best.publisher) {
        bail!(
            "{id} {} is published by {}, which this project does not trust. A human adds the key to \
             [registry] trusted in .adbox/config.toml after deciding to trust that publisher.",
            best.version,
            &best.publisher[..best.publisher.len().min(16)]
        );
    }
    if !verify_sig(&best.publisher, &signed_message(&best.id, &best.version, &best.sha256), &best.signature) {
        bail!("the registry's signature for {id} {} does not verify", best.version);
    }
    Ok(best.clone())
}

fn install_entry(e: &Engine, url: &str, ent: &Entry) -> Result<Value> {
    let bytes = fetch(url, &ent.url)?;
    let sha = sha256_hex(&bytes);
    anyhow::ensure!(
        sha == ent.sha256,
        "downloaded {} has sha256 {}, the signed index says {}",
        ent.url,
        sha,
        ent.sha256
    );
    let lim = limits(&e.config.section("wasm"));
    let man = WasmModule::declared_manifest(&bytes, lim).context("the module does not answer `manifest`")?;
    anyhow::ensure!(
        man.id == ent.id && man.version == ent.version,
        "the binary says it is {} {}, the index says {} {}",
        man.id,
        man.version,
        ent.id,
        ent.version
    );
    let builtin: Vec<String> = adbox_modules::builtin().iter().map(|m| m.manifest().id).collect();
    anyhow::ensure!(!builtin.contains(&man.id), "{} is a built-in module id", man.id);
    let d = e.dir.join("modules").join(&man.id);
    std::fs::create_dir_all(&d)?;
    std::fs::write(d.join("module.wasm"), &bytes)?;
    std::fs::write(d.join("manifest.json"), serde_json::to_string_pretty(&man)? + "\n")?;
    let mut lock = load_lock(&e.dir);
    let prev = lock.modules.iter().find(|l| l.id == man.id).map(|l| l.version.clone());
    lock.modules.retain(|l| l.id != man.id);
    lock.modules.push(Locked {
        id: man.id.clone(),
        version: man.version.clone(),
        sha256: sha,
        source: url.to_string(),
        publisher: ent.publisher.clone(),
        installed_at: adbox_core::now(),
    });
    lock.modules.sort_by(|a, b| a.id.cmp(&b.id));
    lock.removed.retain(|r| *r != man.id);
    save_lock(e, &lock)?;
    // read from disk, not e.config: a dependency installed a moment ago in this run is already enabled there
    let mut enabled = crate::config::Config::load(&e.dir.join("config.toml"))?.modules.enabled;
    if !enabled.contains(&man.id) {
        enabled.push(man.id.clone());
        crate::config::write_enabled(&e.dir.join("config.toml"), &enabled)?;
    }
    e.audit(
        "module.installed",
        json!({"id": man.id, "version": man.version, "from": prev, "publisher": ent.publisher}),
    );
    Ok(json!({"id": man.id, "version": man.version, "previous": prev, "permissions": man.permissions,
              "rules": man.rules, "provides": man.provides, "requires": man.requires}))
}

const REVIEW: &str = "A human reviews the module's permissions and rules, then runs `adbox approve --protected`; \
                      until then the gate exits 3.";

/// Capabilities the project has now: enabled built-ins and installed third-party modules.
fn provided_now(e: &Engine) -> Vec<(String, String)> {
    e.enabled()
        .iter()
        .flat_map(|m| {
            let man = m.manifest();
            man.provides.into_iter().map(move |p| (p, man.id.clone()))
        })
        .collect()
}

/// `ent` and, before it, whatever it requires that the project does not have yet, from the same
/// registry (trusted, signed). A requirement only a disabled built-in provides is an error that names it.
fn plan_install(
    i: &Index,
    ent: Entry,
    trusted: &[String],
    have: &mut Vec<String>,
    stack: &mut Vec<String>,
    out: &mut Vec<Entry>,
) -> Result<()> {
    if stack.contains(&ent.id) {
        bail!("dependency cycle: {} -> {}", stack.join(" -> "), ent.id);
    }
    stack.push(ent.id.clone());
    for r in &ent.requires {
        if have.contains(r) || out.iter().any(|o| o.provides.contains(r)) {
            continue;
        }
        if let Some(b) = adbox_modules::builtin().iter().map(|m| m.manifest()).find(|m| m.provides.contains(r)) {
            bail!(
                "{} requires `{r}`, which the built-in module {} provides, but it is disabled. Enable it first: \
                 `adbox module --enable {}` (a human signs it).",
                ent.id,
                b.id,
                b.id
            );
        }
        // the newest trusted provider, by id, so `resolve` applies the same checks as a direct add
        let mut ids: Vec<&Entry> =
            i.modules.iter().filter(|m| m.provides.contains(r) && trusted.contains(&m.publisher)).collect();
        ids.sort_by(|a, b| version_cmp(&b.version, &a.version));
        let Some(p) = ids.first() else {
            bail!("{} requires `{r}`: nothing installed, built in or in the registry (from a trusted publisher) provides it", ent.id);
        };
        let dep = resolve(i, &p.id, None, trusted)?;
        plan_install(i, dep, trusted, have, stack, out)?;
    }
    stack.pop();
    have.extend(ent.provides.iter().cloned());
    if !out.iter().any(|o| o.id == ent.id) {
        out.push(ent);
    }
    Ok(())
}

pub fn add(e: &Engine, id: &str, version: Option<&str>, registry: Option<&str>) -> Result<Value> {
    let (url, trusted) = registry_cfg(e, registry)?;
    let i = index(&url)?;
    let ent = resolve(&i, id, version, &trusted)?;
    let mut have: Vec<String> = provided_now(e).into_iter().map(|(p, _)| p).collect();
    let mut plan = vec![];
    plan_install(&i, ent, &trusted, &mut have, &mut vec![], &mut plan)?;
    let mut deps = vec![];
    let mut main = Value::Null;
    for ent in &plan {
        let r = install_entry(e, &url, ent)?;
        // the binary's own manifest must really provide what the index promised
        if let Some(missing) =
            ent.provides.iter().find(|p| !r["provides"].as_array().is_some_and(|a| a.iter().any(|x| x == *p)))
        {
            bail!("{} {} does not provide `{missing}` although the index says so", ent.id, ent.version);
        }
        if ent.id == id {
            main = r;
        } else {
            deps.push(r);
        }
    }
    Ok(json!({"installed": main, "dependencies": deps, "next": REVIEW}))
}

/// Errors for enabled third-party modules whose `requires` no other enabled module provides.
pub fn unmet_requires(modules: &[Box<dyn adbox_core::Module>], builtin: &[String], enabled: &[String]) -> Vec<String> {
    let on: Vec<Manifest> = modules.iter().map(|m| m.manifest()).filter(|m| enabled.contains(&m.id)).collect();
    let mut out = vec![];
    for m in on.iter().filter(|m| !builtin.contains(&m.id)) {
        for r in &m.requires {
            if !on.iter().any(|o| o.id != m.id && o.provides.contains(r)) {
                out.push(format!("{}: requires `{r}`, which no enabled module provides", m.id));
            }
        }
    }
    out
}

pub fn update(e: &Engine, id: Option<&str>, registry: Option<&str>) -> Result<Value> {
    let (url, trusted) = registry_cfg(e, registry)?;
    let i = index(&url)?;
    let mut updated = vec![];
    let mut current = vec![];
    for l in load_lock(&e.dir).modules {
        if id.is_some_and(|x| x != l.id) {
            continue;
        }
        let ent = resolve(&i, &l.id, None, &trusted)?;
        if version_cmp(&ent.version, &l.version).is_gt() {
            updated.push(install_entry(e, &url, &ent)?);
        } else {
            current.push(json!({"id": l.id, "version": l.version}));
        }
    }
    Ok(
        json!({"updated": updated, "current": current, "next": if updated.is_empty() { Value::Null } else { json!(REVIEW) }}),
    )
}

pub fn remove(e: &Engine, id: &str) -> Result<Value> {
    let mut lock = load_lock(&e.dir);
    anyhow::ensure!(lock.modules.iter().any(|l| l.id == id), "{id} is not an installed third-party module");
    // refuse to pull a capability from under another installed module
    let man_of = |m: &str| -> Option<Manifest> {
        serde_json::from_slice(&std::fs::read(e.dir.join("modules").join(m).join("manifest.json")).ok()?).ok()
    };
    if let Some(gone) = man_of(id) {
        let others: Vec<Manifest> = lock.modules.iter().filter(|l| l.id != id).filter_map(|l| man_of(&l.id)).collect();
        let remaining: Vec<String> = provided_now(e)
            .into_iter()
            .filter(|(_, by)| by != id)
            .map(|(p, _)| p)
            .chain(others.iter().flat_map(|o| o.provides.clone()))
            .collect();
        for o in &others {
            if let Some(r) = o.requires.iter().find(|r| gone.provides.contains(r) && !remaining.contains(r)) {
                bail!("{} requires `{r}`, which only {id} provides: remove {} first", o.id, o.id);
            }
        }
    }
    lock.modules.retain(|l| l.id != id);
    if !lock.removed.iter().any(|r| r == id) {
        lock.removed.push(id.to_string());
    }
    save_lock(e, &lock)?;
    let _ = std::fs::remove_dir_all(e.dir.join("modules").join(id));
    let enabled: Vec<String> = e.config.modules.enabled.iter().filter(|m| *m != id).cloned().collect();
    crate::config::write_enabled(&e.dir.join("config.toml"), &enabled)?;
    e.audit("module.removed", json!({"id": id}));
    Ok(json!({"removed": id, "next": "a human signs the change with `adbox approve --protected`"}))
}

/// Publisher key: `ADBOX_PUBLISHER_KEY` (a file), else `~/.config/adbox/publisher.key`, created on first use.
fn publisher_key() -> Result<SigningKey> {
    let p = std::env::var_os("ADBOX_PUBLISHER_KEY").map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config/adbox/publisher.key")
    });
    if let Ok(h) = std::fs::read_to_string(&p) {
        let b: [u8; 32] = hex::decode(h.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
            .with_context(|| format!("bad key {}", p.display()))?;
        return Ok(SigningKey::from_bytes(&b));
    }
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| anyhow::anyhow!("random: {e}"))?;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(&p, hex::encode(seed))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(SigningKey::from_bytes(&seed))
}

/// Publisher side: add a module binary to a registry directory and sign its entry.
pub fn publish(wasm: &Path, registry_dir: &Path) -> Result<Value> {
    let bytes = std::fs::read(wasm).with_context(|| format!("read {}", wasm.display()))?;
    let man = WasmModule::declared_manifest(&bytes, Limits::default())?;
    let ok_id = !man.id.is_empty() && man.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    anyhow::ensure!(ok_id, "module id {:?} may use letters, digits, - and _", man.id);
    let sha = sha256_hex(&bytes);
    let key = publisher_key()?;
    let publisher = hex::encode(key.verifying_key().to_bytes());
    let file = format!("{}-{}.wasm", man.id, man.version);
    std::fs::create_dir_all(registry_dir)?;
    std::fs::write(registry_dir.join(&file), &bytes)?;
    let ip = registry_dir.join("index.json");
    let mut i: Index = std::fs::read(&ip).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    i.adbox_registry = 1;
    i.modules.retain(|m| !(m.id == man.id && m.version == man.version));
    i.modules.push(Entry {
        id: man.id.clone(),
        version: man.version.clone(),
        summary: man.summary.clone(),
        sha256: sha.clone(),
        url: file,
        signature: hex::encode(key.sign(signed_message(&man.id, &man.version, &sha).as_bytes()).to_bytes()),
        publisher: publisher.clone(),
        provides: man.provides.clone(),
        requires: man.requires.clone(),
    });
    i.modules.sort_by(|a, b| a.id.cmp(&b.id).then(version_cmp(&a.version, &b.version)));
    std::fs::write(&ip, serde_json::to_string_pretty(&i)? + "\n")?;
    Ok(json!({"published": man.id, "version": man.version, "sha256": sha, "publisher": publisher,
              "index": ip.display().to_string()}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(version_cmp("1.10.0", "1.9.3").is_gt());
        assert!(version_cmp("2.0", "2.0.0").is_eq());
        assert!(version_cmp("0.1.0", "0.2.0").is_lt());
    }
}
