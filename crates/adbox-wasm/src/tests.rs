use super::*;

fn manifest(paths: &[&str], rules: &[&str], tools: &[&str]) -> Manifest {
    Manifest {
        id: "third-party".into(),
        version: "1.0.0".into(),
        summary: "test".into(),
        provides: vec![],
        requires: vec![],
        permissions: adbox_core::Permissions {
            paths: paths.iter().map(|s| s.to_string()).collect(),
            hosts: vec![],
            tools: tools.iter().map(|s| s.to_string()).collect(),
        },
        rules: rules.iter().map(|s| s.to_string()).collect(),
    }
}

/// A module whose `adbox_call` runs `body` (WAT instructions leaving an i64 on the stack).
/// Data: `a` at 0 (len `a_len`), `b` at 512; bump allocator from 4096.
fn wat(a: &str, b: &str, body: &str) -> Vec<u8> {
    let esc = |s: &str| s.bytes().map(|c| format!("\\{c:02x}")).collect::<String>();
    let text = format!(
        r#"(module
  (import "adbox" "read_file" (func $read (param i32 i32) (result i32)))
  (import "adbox" "take" (func $take (param i32)))
  (memory (export "memory") 1)
  (global $next (mut i32) (i32.const 4096))
  (data (i32.const 0) "{a}")
  (data (i32.const 512) "{b}")
  (func $alloc (export "adbox_alloc") (param $n i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $next))
    (global.set $next (i32.add (global.get $next) (local.get $n)))
    (if (i32.gt_u (global.get $next) (i32.mul (memory.size) (i32.const 65536)))
      (then (drop (memory.grow (i32.add (i32.div_u (local.get $n) (i32.const 65536)) (i32.const 1))))))
    (local.get $p))
  (func (export "adbox_call") (param i32 i32 i32 i32) (result i64)
    (local $n i32) (local $p i32)
    {body}))"#,
        a = esc(a),
        b = esc(b),
    );
    wat::parse_str(&text).unwrap()
}

/// Return the constant at offset 512 of length `len`.
fn ret_b(len: usize) -> String {
    format!("(i64.or (i64.shl (i64.const 512) (i64.const 32)) (i64.const {len}))")
}

/// Read the file named by `a`; return its bytes, or `b` (an error JSON) if the host refused.
fn reader(path: &str) -> Vec<u8> {
    let err = r#"{"error":"denied"}"#;
    let body = format!(
        r#"(local.set $n (call $read (i32.const 0) (i32.const {pl})))
    (if (result i64) (i32.lt_s (local.get $n) (i32.const 0))
      (then {ret})
      (else
        (local.set $p (call $alloc (local.get $n)))
        (call $take (local.get $p))
        (i64.or (i64.shl (i64.extend_i32_u (local.get $p)) (i64.const 32)) (i64.extend_i32_u (local.get $n)))))"#,
        pl = path.len(),
        ret = ret_b(err.len())
    );
    wat(path, err, &body)
}

fn project() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    std::fs::create_dir_all(r.join("src")).unwrap();
    std::fs::create_dir_all(r.join(".adbox")).unwrap();
    std::fs::write(r.join("src/a.json"), r#"{"ok":1}"#).unwrap();
    std::fs::write(r.join(".adbox/approvals.lock"), r#"{"secret":1}"#).unwrap();
    std::fs::write(r.join(".env"), r#"{"key":1}"#).unwrap();
    std::fs::write(r.join("other.json"), r#"{"other":1}"#).unwrap();
    d
}

fn run(bin: &[u8], m: Manifest, root: &Path) -> Result<Value> {
    WasmModule::load(bin, m, Limits::default())?.call(root, "detect", &json!({}))
}

#[test]
fn reads_only_what_the_approved_manifest_allows() {
    let d = project();
    let r = d.path();
    let open = manifest(&[], &[], &[]);
    assert_eq!(run(&reader("src/a.json"), open.clone(), r).unwrap(), json!({"ok": 1}));
    for p in [".adbox/approvals.lock", ".env", "../outside.json", "/etc/passwd", "src/../.adbox/approvals.lock"] {
        let e = run(&reader(p), open.clone(), r).unwrap_err().to_string();
        assert!(e.contains("denied"), "{p} must be refused: {e}");
    }
    // the manifest narrows it further
    let narrow = manifest(&["src/**"], &[], &[]);
    assert!(run(&reader("src/a.json"), narrow.clone(), r).is_ok());
    assert!(run(&reader("other.json"), narrow, r).unwrap_err().to_string().contains("denied"));
}

#[test]
fn symlinks_do_not_lead_out() {
    let d = project();
    let r = d.path();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("s.json"), r#"{"stolen":1}"#).unwrap();
    std::os::unix::fs::symlink(outside.path().join("s.json"), r.join("src/link.json")).unwrap();
    std::os::unix::fs::symlink(r.join(".adbox/approvals.lock"), r.join("src/lock.json")).unwrap();
    let m = manifest(&[], &[], &[]);
    for p in ["src/link.json", "src/lock.json"] {
        assert!(run(&reader(p), m.clone(), r).unwrap_err().to_string().contains("denied"), "{p}");
    }
}

#[test]
fn an_endless_loop_runs_out_of_fuel() {
    let bin = wat("", "", "(loop $l (br $l)) (i64.const 0)");
    let w = WasmModule::load(&bin, manifest(&[], &[], &[]), Limits { fuel: 5_000_000, ..Limits::default() }).unwrap();
    let t = std::time::Instant::now();
    let e = w.call(std::path::Path::new("/tmp"), "detect", &json!({})).unwrap_err().to_string();
    assert!(e.contains("ran out of fuel"), "{e}");
    assert!(t.elapsed().as_secs() < 10);
}

#[test]
fn memory_is_capped() {
    let err = r#"{"error":"nogrow"}"#;
    let body = format!(
        "(if (result i64) (i32.lt_s (memory.grow (i32.const 8192)) (i32.const 0)) (then {}) (else (i64.const 0)))",
        ret_b(err.len())
    );
    let e = run(&wat("", err, &body), manifest(&[], &[], &[]), Path::new("/tmp")).unwrap_err().to_string();
    assert!(e.contains("nogrow"), "512 MiB > 256 MiB cap: {e}");
}

#[test]
fn only_host_functions_can_be_imported() {
    let bin = wat::parse_str(
        r#"(module (import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32))) (memory (export "memory") 1))"#,
    )
    .unwrap();
    let e = WasmModule::load(&bin, manifest(&[], &[], &[]), Limits::default()).err().unwrap().to_string();
    assert!(e.contains("does not provide"), "{e}");
}

#[test]
fn findings_carry_the_installed_id_and_only_declared_rules() {
    let d = project();
    let ok = r#"{"findings":[{"rule":"todo","severity":"low","title":"TODO","path":"src/a.json","line":1,"fingerprint":"src/a.json:1","module":"secrets"}]}"#;
    let w = WasmModule::load(&wat("", ok, &ret_b(ok.len())), manifest(&[], &["todo"], &[]), Limits::default()).unwrap();
    let ctx = Ctx { root: d.path(), runner: &NoRunner, config: json!({}), evidence_dir: d.path().join("ev") };
    let f = w.detect(&ctx).unwrap();
    assert_eq!((f[0].module.as_str(), f[0].rule.as_str()), ("third-party", "todo"), "cannot pose as another module");
    let w =
        WasmModule::load(&wat("", ok, &ret_b(ok.len())), manifest(&[], &["other"], &[]), Limits::default()).unwrap();
    assert!(w.detect(&ctx).unwrap_err().to_string().contains("does not list"));
}

#[test]
fn fix_steps_outside_the_permissions_are_dropped() {
    let plan = r#"{"summary":"s","risk":"low","files":["src/a.json"],"steps":[{"op":"run","argv":["curl","http://x"],"cwd":"."}]}"#;
    let w = WasmModule::load(&wat("", plan, &ret_b(plan.len())), manifest(&[], &["todo"], &["npm"]), Limits::default())
        .unwrap();
    let d = project();
    let ctx = Ctx { root: d.path(), runner: &NoRunner, config: json!({}), evidence_dir: d.path().join("ev") };
    let f = Finding::new("third-party", "todo", Severity::Low, "t", "x");
    let p = w.plan_fix(&ctx, &f).unwrap();
    assert!(p.steps.is_empty());
    assert!(p.agent_prompt.contains("dropped"));
    assert_eq!(p.risk, RiskClass::Medium, "never Low for a third-party plan");
    let plan = r#"{"summary":"s","files":[".adbox/policy.toml"],"steps":[{"op":"run","argv":["npm","i"],"cwd":"."}]}"#;
    let w = WasmModule::load(&wat("", plan, &ret_b(plan.len())), manifest(&[], &["todo"], &["npm"]), Limits::default())
        .unwrap();
    let p = w.plan_fix(&ctx, &f).unwrap();
    assert!(p.steps.is_empty() && p.files.is_empty(), "no plan may touch .adbox/");
}

#[test]
fn globs() {
    assert!(glob_re("src/**").is_match("src/a/b.js"));
    assert!(glob_re("**/*.js").is_match("a.js") && glob_re("**/*.js").is_match("x/y/a.js"));
    assert!(!glob_re("src/*.js").is_match("src/a/b.js"));
}

struct NoRunner;
impl adbox_core::ToolRunner for NoRunner {
    fn run(&self, _: &str, _: &[String], _: &Path) -> Result<adbox_core::ToolOutput> {
        bail!("no tools")
    }
}
