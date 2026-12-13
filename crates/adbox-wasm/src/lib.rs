//! WASM host for third-party modules.
//!
//! A module is a WebAssembly binary that speaks the `adbox-wasm-1` ABI. It runs in an interpreter
//! (wasmi: no JIT, no WASI), with a fuel budget and a memory cap, and sees the world only through the
//! host functions below. It has no network, no clock, no process spawning and no file writes. What it
//! may read is decided by the manifest the human approved at install time, never by the module at
//! run time, and some paths are never readable at all (`.adbox/`, `.git/`, key and env files).
//!
//! ## ABI `adbox-wasm-1`
//!
//! The module exports:
//! * `memory`
//! * `adbox_alloc(len: i32) -> i32`: memory the host may write `len` bytes into
//! * `adbox_call(verb_ptr, verb_len, in_ptr, in_len: i32) -> i64`: runs a verb on a JSON input and
//!   returns `(ptr << 32) | len` of a JSON output in its memory. Verbs: `manifest`, `detect`,
//!   `plan_fix`, `prevent`. An output `{"error": "..."}` is an error.
//!
//! The host provides (import module `adbox`):
//! * `list_files(glob_ptr, glob_len) -> i32`: JSON array of project files matching the glob that the
//!   module may read; returns the byte length of the result, fetched with `take`
//! * `read_file(path_ptr, path_len) -> i32`: a project file's bytes; returns the length, `-1` if the
//!   path is not readable (outside the project, protected, outside the manifest's `paths`, missing),
//!   `-2` if it is larger than the per-file limit or the run's read budget is spent
//! * `take(dst: i32)`: copy the last result into the module's memory at `dst`
//! * `log(ptr, len)`: a line for the run's log
//!
//! `detect` gets `{"config": <the module's [section] of config.toml>}` and returns
//! `{"findings": [{"rule", "severity", "title", "message", "path", "line", "fingerprint", "data"}]}`.
//! The host builds the findings: the module id is the installed one, every rule must be listed in the
//! manifest, and the finding id comes from the fingerprint.

use adbox_core::{Ctx, Finding, FixPlan, FixStep, Manifest, Module, Prevention, RiskClass, Severity};
use anyhow::{anyhow, bail, Context, Result};
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf};
use wasmi::{Caller, Config, Engine, Linker, Memory, Module as WasmBin, Store, StoreLimits, StoreLimitsBuilder};

pub const ABI: &str = "adbox-wasm-1";

#[derive(Debug, Clone)]
pub struct Limits {
    /// Instructions (wasmi fuel) per call.
    pub fuel: u64,
    /// Linear memory cap in bytes.
    pub memory: usize,
    pub max_file: usize,
    /// Bytes a single call may read in total.
    pub read_budget: usize,
    pub max_output: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            fuel: 20_000_000_000,
            memory: 256 << 20,
            max_file: 2 << 20,
            read_budget: 256 << 20,
            max_output: 16 << 20,
        }
    }
}

/// Never readable by a module, whatever its manifest says.
pub fn always_denied(rel: &str) -> bool {
    let first = rel.split('/').next().unwrap_or("");
    let base = rel.rsplit('/').next().unwrap_or("");
    matches!(first, ".adbox" | ".git")
        || rel.split('/').any(|c| c == ".git" || c == ".adbox")
        || base.starts_with(".env")
        || base.starts_with("id_rsa")
        || base.starts_with("id_ed25519")
        || [".pem", ".key", ".p12", ".pfx", ".keystore", ".jks"].iter().any(|s| base.ends_with(s))
        || base == ".npmrc"
        || base == ".pypirc"
        || base == ".netrc"
}

/// `*` within a segment, `**` across segments, `?` one character.
pub fn glob_re(glob: &str) -> Regex {
    let mut re = String::from("^");
    let mut chars = glob.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' if chars.peek() == Some(&'*') => {
                chars.next();
                if chars.peek() == Some(&'/') {
                    chars.next();
                    re.push_str("(?:.*/)?");
                } else {
                    re.push_str(".*");
                }
            }
            '*' => re.push_str("[^/]*"),
            '?' => re.push_str("[^/]"),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
    }
    re.push('$');
    Regex::new(&re).unwrap_or_else(|_| Regex::new("^$").unwrap())
}

/// A clean relative path, or None (absolute, `..`, empty).
fn clean_rel(p: &str) -> Option<String> {
    let path = Path::new(p);
    let mut out = vec![];
    for c in path.components() {
        match c {
            Component::Normal(s) => out.push(s.to_str()?.to_string()),
            Component::CurDir => {}
            _ => return None,
        }
    }
    (!out.is_empty()).then(|| out.join("/"))
}

struct Host {
    root: PathBuf,
    allow: Vec<Regex>,
    limits: Limits,
    pending: Vec<u8>,
    read_total: usize,
    log: Vec<String>,
    store_limits: StoreLimits,
}

impl Host {
    fn may_read(&self, rel: &str) -> bool {
        !always_denied(rel) && (self.allow.is_empty() || self.allow.iter().any(|r| r.is_match(rel)))
    }

    fn read(&mut self, p: &str) -> i32 {
        let Some(rel) = clean_rel(p) else { return -1 };
        if !self.may_read(&rel) {
            return -1;
        }
        // symlinks must not lead out of the project or into a protected path
        let Ok(real) = std::fs::canonicalize(self.root.join(&rel)) else { return -1 };
        let Ok(inside) = real.strip_prefix(&self.root) else { return -1 };
        let inside = inside.to_string_lossy().replace('\\', "/");
        if !self.may_read(&inside) || !real.is_file() {
            return -1;
        }
        let Ok(meta) = std::fs::metadata(&real) else { return -1 };
        let len = meta.len() as usize;
        if len > self.limits.max_file || self.read_total + len > self.limits.read_budget {
            return -2;
        }
        match std::fs::read(&real) {
            Ok(b) => {
                self.read_total += b.len();
                let n = b.len() as i32;
                self.pending = b;
                n
            }
            Err(_) => -1,
        }
    }

    fn list(&mut self, glob: &str) -> i32 {
        let re = glob_re(if glob.is_empty() { "**" } else { glob });
        let mut out = vec![];
        let mut stack = vec![self.root.clone()];
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                let Ok(rel) = p.strip_prefix(&self.root) else { continue };
                let rel = rel.to_string_lossy().replace('\\', "/");
                let Ok(ft) = e.file_type() else { continue };
                if ft.is_dir() {
                    let name = e.file_name();
                    let n = name.to_string_lossy();
                    if !matches!(n.as_ref(), ".git" | ".adbox" | "node_modules" | "target" | ".venv" | "__pycache__") {
                        stack.push(p);
                    }
                } else if ft.is_file() && re.is_match(&rel) && self.may_read(&rel) {
                    out.push(rel);
                }
                if out.len() >= 50_000 {
                    break;
                }
            }
        }
        out.sort();
        self.pending = serde_json::to_vec(&out).unwrap_or_default();
        self.pending.len() as i32
    }
}

fn mem(caller: &Caller<'_, Host>) -> Option<Memory> {
    caller.get_export("memory")?.into_memory()
}

fn read_str(caller: &Caller<'_, Host>, ptr: i32, len: i32) -> Option<String> {
    if !(0..=4096).contains(&len) {
        return None;
    }
    let m = mem(caller)?;
    let mut buf = vec![0u8; len as usize];
    m.read(caller, ptr as u32 as usize, &mut buf).ok()?;
    String::from_utf8(buf).ok()
}

/// A loaded module binary and the manifest it was installed with.
pub struct WasmModule {
    engine: Engine,
    bin: WasmBin,
    manifest: Manifest,
    limits: Limits,
}

impl WasmModule {
    /// `manifest` is the approved one (from `.adbox/modules/<id>/manifest.json`), not what the binary says.
    pub fn load(bytes: &[u8], manifest: Manifest, limits: Limits) -> Result<Self> {
        let mut cfg = Config::default();
        cfg.consume_fuel(true);
        let engine = Engine::new(&cfg);
        let bin = WasmBin::new(&engine, bytes).map_err(|e| anyhow!("not a valid WASM module: {e}"))?;
        for imp in bin.imports() {
            let ok = imp.module() == "adbox" && ["list_files", "read_file", "take", "log"].contains(&imp.name());
            if !ok {
                bail!("the module imports {}.{}, which the host does not provide", imp.module(), imp.name());
            }
        }
        Ok(Self { engine, bin, manifest, limits })
    }

    /// Run one verb in a fresh instance. Returns the JSON output and the module's log lines.
    pub fn call_raw(&self, root: &Path, verb: &str, input: &Value) -> Result<(Value, Vec<String>)> {
        let root = std::fs::canonicalize(root)?;
        let host = Host {
            root,
            allow: self.manifest.permissions.paths.iter().map(|g| glob_re(g)).collect(),
            limits: self.limits.clone(),
            pending: vec![],
            read_total: 0,
            log: vec![],
            store_limits: StoreLimitsBuilder::new()
                .memory_size(self.limits.memory)
                .instances(1)
                .memories(1)
                .tables(4)
                .table_elements(100_000)
                .build(),
        };
        let mut store = Store::new(&self.engine, host);
        store.limiter(|h| &mut h.store_limits);
        store.set_fuel(self.limits.fuel).map_err(|e| anyhow!("{e}"))?;
        let mut linker = Linker::<Host>::new(&self.engine);
        linker
            .func_wrap("adbox", "read_file", |mut c: Caller<'_, Host>, p: i32, l: i32| -> i32 {
                match read_str(&c, p, l) {
                    Some(path) => c.data_mut().read(&path),
                    None => -1,
                }
            })
            .map_err(|e| anyhow!("{e}"))?;
        linker
            .func_wrap("adbox", "list_files", |mut c: Caller<'_, Host>, p: i32, l: i32| -> i32 {
                match read_str(&c, p, l) {
                    Some(g) => c.data_mut().list(&g),
                    None => -1,
                }
            })
            .map_err(|e| anyhow!("{e}"))?;
        linker
            .func_wrap("adbox", "take", |mut c: Caller<'_, Host>, dst: i32| {
                let data = std::mem::take(&mut c.data_mut().pending);
                if let Some(m) = mem(&c) {
                    let _ = m.write(&mut c, dst as u32 as usize, &data);
                }
            })
            .map_err(|e| anyhow!("{e}"))?;
        linker
            .func_wrap("adbox", "log", |mut c: Caller<'_, Host>, p: i32, l: i32| {
                if let Some(s) = read_str(&c, p, l) {
                    let log = &mut c.data_mut().log;
                    if log.len() < 1000 {
                        log.push(s);
                    }
                }
            })
            .map_err(|e| anyhow!("{e}"))?;
        let inst = linker.instantiate_and_start(&mut store, &self.bin).map_err(|e| anyhow!("instantiate: {e}"))?;
        let memory = inst.get_memory(&store, "memory").context("the module exports no `memory`")?;
        let alloc = inst
            .get_typed_func::<i32, i32>(&store, "adbox_alloc")
            .map_err(|e| anyhow!("the module exports no adbox_alloc(i32) -> i32: {e}"))?;
        let call = inst
            .get_typed_func::<(i32, i32, i32, i32), i64>(&store, "adbox_call")
            .map_err(|e| anyhow!("the module exports no adbox_call: {e}"))?;
        let put = |store: &mut Store<Host>, bytes: &[u8]| -> Result<i32> {
            let p = alloc.call(&mut *store, bytes.len() as i32).map_err(|e| anyhow!("adbox_alloc: {e}"))?;
            memory.write(&mut *store, p as u32 as usize, bytes).map_err(|e| anyhow!("write input: {e}"))?;
            Ok(p)
        };
        let input = serde_json::to_vec(input)?;
        let vp = put(&mut store, verb.as_bytes())?;
        let ip = put(&mut store, &input)?;
        let packed = call.call(&mut store, (vp, verb.len() as i32, ip, input.len() as i32)).map_err(|e| {
            if store.get_fuel().ok() == Some(0) || e.to_string().contains("fuel") {
                anyhow!("module {} ran out of fuel in {verb} (limit {})", self.manifest.id, self.limits.fuel)
            } else {
                anyhow!("module {} trapped in {verb}: {e}", self.manifest.id)
            }
        })?;
        let (ptr, len) = ((packed as u64 >> 32) as usize, (packed as u64 & 0xffff_ffff) as usize);
        if len > self.limits.max_output {
            bail!("module {} returned {len} bytes (limit {})", self.manifest.id, self.limits.max_output);
        }
        let mut out = vec![0u8; len];
        memory.read(&store, ptr, &mut out).map_err(|e| anyhow!("read output: {e}"))?;
        let v: Value = serde_json::from_slice(&out)
            .with_context(|| format!("module {} returned invalid JSON from {verb}", self.manifest.id))?;
        if let Some(err) = v.get("error").and_then(|e| e.as_str()) {
            bail!("module {}: {err}", self.manifest.id);
        }
        Ok((v, std::mem::take(&mut store.data_mut().log)))
    }

    pub fn call(&self, root: &Path, verb: &str, input: &Value) -> Result<Value> {
        Ok(self.call_raw(root, verb, input)?.0)
    }

    /// The manifest the binary declares about itself (checked against the index at install).
    pub fn declared_manifest(bytes: &[u8], limits: Limits) -> Result<Manifest> {
        let probe = Manifest {
            id: "probe".into(),
            version: "0".into(),
            summary: String::new(),
            provides: vec![],
            requires: vec![],
            permissions: Default::default(),
            rules: vec![],
        };
        // the manifest verb runs with no readable paths: a glob that matches nothing
        let mut m = probe;
        m.permissions.paths = vec!["\u{0}".into()];
        let w = Self::load(bytes, m, limits)?;
        let dir = std::env::temp_dir();
        let v = w.call(&dir, "manifest", &json!({}))?;
        serde_json::from_value(v).context("the module's manifest is not valid")
    }
}

#[derive(Deserialize)]
struct RawFinding {
    rule: String,
    severity: String,
    title: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    line: Option<u32>,
    fingerprint: String,
    #[serde(default)]
    data: Value,
}

#[derive(Deserialize, Default)]
struct RawPlan {
    #[serde(default)]
    summary: String,
    #[serde(default)]
    risk: Option<RiskClass>,
    #[serde(default)]
    files: Vec<String>,
    #[serde(default)]
    steps: Vec<FixStep>,
    #[serde(default)]
    agent_prompt: String,
    #[serde(default)]
    human_steps: Vec<String>,
}

impl WasmModule {
    fn findings(&self, v: Value) -> Result<Vec<Finding>> {
        let raw: Vec<RawFinding> =
            serde_json::from_value(v.get("findings").cloned().unwrap_or(json!([]))).context("bad findings")?;
        let id = &self.manifest.id;
        raw.into_iter()
            .map(|r| {
                if !self.manifest.rules.contains(&r.rule) {
                    bail!("module {id} reported rule `{}`, which its approved manifest does not list", r.rule);
                }
                let sev = Severity::parse(&r.severity).with_context(|| format!("bad severity {}", r.severity))?;
                let mut f = Finding::new(id, &r.rule, sev, r.title, &r.fingerprint).with_message(r.message);
                if let Some(p) = r.path.as_deref().and_then(clean_rel) {
                    f = f.at(p, r.line);
                }
                f.data = r.data;
                Ok(f)
            })
            .collect()
    }

    /// Steps are checked here, not trusted: commands only from the manifest's `tools`, files only
    /// inside the project and never under `.adbox/`. A plan that breaks this becomes a prompt.
    fn plan(&self, finding: &Finding, raw: RawPlan) -> FixPlan {
        let tools = &self.manifest.permissions.tools;
        let file_ok = |f: &str| clean_rel(f).is_some_and(|r| !always_denied(&r));
        let mut rejected = vec![];
        for s in &raw.steps {
            let ok = match s {
                FixStep::Run { argv, cwd } => {
                    argv.first().is_some_and(|t| tools.contains(t)) && (cwd.is_empty() || cwd == "." || file_ok(cwd))
                }
                FixStep::SetJson { file, .. } | FixStep::PinRequirement { file, .. } => file_ok(file),
            };
            if !ok {
                rejected.push(serde_json::to_string(s).unwrap_or_default());
            }
        }
        let files_ok = raw.files.iter().all(|f| file_ok(f));
        let (steps, mut prompt) = if rejected.is_empty() && files_ok {
            (raw.steps, raw.agent_prompt)
        } else {
            (
                vec![],
                format!(
                    "{}\n\n(adbox dropped the module's steps: {} outside its approved permissions)",
                    raw.agent_prompt,
                    if rejected.is_empty() { "files".to_string() } else { rejected.join(", ") }
                ),
            )
        };
        if prompt.trim().is_empty() {
            prompt = format!("Fix {}: {}\n{}", finding.id, finding.title, finding.message);
        }
        FixPlan {
            finding_id: finding.id.clone(),
            summary: if raw.summary.is_empty() { finding.title.clone() } else { raw.summary },
            // third-party plans never run as Low: someone reviews what they did
            risk: raw.risk.unwrap_or(RiskClass::Medium).max(RiskClass::Medium),
            files: raw.files.into_iter().filter(|f| file_ok(f)).collect(),
            steps,
            agent_prompt: prompt,
            human_steps: raw.human_steps,
        }
    }
}

impl Module for WasmModule {
    fn manifest(&self) -> Manifest {
        self.manifest.clone()
    }

    fn detect(&self, ctx: &Ctx) -> Result<Vec<Finding>> {
        let v = self.call(ctx.root, "detect", &json!({"config": ctx.config}))?;
        self.findings(v)
    }

    fn plan_fix(&self, ctx: &Ctx, finding: &Finding) -> Result<FixPlan> {
        let raw = match self.call(ctx.root, "plan_fix", &json!({"config": ctx.config, "finding": finding})) {
            Ok(v) => serde_json::from_value(v).unwrap_or_default(),
            Err(_) => RawPlan::default(),
        };
        Ok(self.plan(finding, raw))
    }

    fn prevent(&self, ctx: &Ctx, finding: &Finding) -> Result<Prevention> {
        match self.call(ctx.root, "prevent", &json!({"config": ctx.config, "finding": finding})) {
            Ok(v) => serde_json::from_value(v).context("bad prevention"),
            Err(_) => Ok(Prevention {
                kind: "rule".into(),
                summary: format!("{} has no prevention for {}", self.manifest.id, finding.rule),
                content: None,
            }),
        }
    }
}

#[cfg(test)]
mod tests;
