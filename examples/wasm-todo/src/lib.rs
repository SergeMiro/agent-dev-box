//! An example third-party module for Agent Dev Box, built outside the platform:
//!
//! ```sh
//! cargo build --release --target wasm32-unknown-unknown            # 1.0.0
//! cargo build --release --target wasm32-unknown-unknown --features v2   # 1.1.0
//! cargo build --release --target wasm32-unknown-unknown --features report   # todo-report 1.0.0 (requires todo-index)
//! adbox module-publish --wasm target/wasm32-unknown-unknown/release/adbox_todo_module.wasm --index <registry dir>
//! ```
//!
//! It speaks the `adbox-wasm-1` ABI (see `crates/adbox-wasm`): it lists and reads project files through
//! the host and returns findings as JSON. It cannot open a socket, start a process or write a file.

use serde_json::{json, Value};

#[link(wasm_import_module = "adbox")]
extern "C" {
    fn list_files(ptr: *const u8, len: i32) -> i32;
    fn read_file(ptr: *const u8, len: i32) -> i32;
    fn take(dst: *mut u8);
}

#[cfg(not(feature = "v2"))]
const VERSION: &str = "1.0.0";
const REPORT: bool = cfg!(feature = "report");
#[cfg(feature = "v2")]
const VERSION: &str = "1.1.0";

fn rules() -> Vec<&'static str> {
    if REPORT {
        vec!["summary"]
    } else if cfg!(feature = "v2") {
        vec!["todo", "fixme-security"]
    } else {
        vec!["todo"]
    }
}

fn host_result(n: i32) -> Option<Vec<u8>> {
    if n < 0 {
        return None;
    }
    let mut buf = vec![0u8; n as usize];
    unsafe { take(buf.as_mut_ptr()) };
    Some(buf)
}

fn files(glob: &str) -> Vec<String> {
    let n = unsafe { list_files(glob.as_ptr(), glob.len() as i32) };
    host_result(n).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn read(path: &str) -> Option<String> {
    let n = unsafe { read_file(path.as_ptr(), path.len() as i32) };
    host_result(n).map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn manifest() -> Value {
    if REPORT {
        return json!({
            "id": "todo-report",
            "version": VERSION,
            "summary": "One summary finding: how many debt markers the project carries",
            "provides": ["debt-report"],
            "requires": ["todo-index"],
            "permissions": {"paths": ["src/**", "lib/**"], "hosts": [], "tools": []},
            "rules": rules(),
        });
    }
    json!({
        "id": "todo-tracker",
        "version": VERSION,
        "summary": "Debt markers (TODO, FIXME(security)) as findings",
        "provides": ["debt", "todo-index"],
        "requires": [],
        "permissions": {"paths": ["src/**", "lib/**", "test/**"], "hosts": [], "tools": []},
        "rules": rules(),
    })
}

fn detect(input: &Value) -> Value {
    if REPORT {
        let n: usize = files("**").iter().filter_map(|f| read(f)).map(|t| t.matches("TODO").count()).sum();
        return json!({"findings": [{"rule": "summary", "severity": "info", "title": format!("{n} debt marker(s)"),
            "message": format!("{n} TODO marker(s) in src/ and lib/"), "fingerprint": "summary"}]});
    }
    let cfg = &input["config"];
    let mut out = vec![];
    // e2e probe: try to read a path and report what the host answered
    if let Some(p) = cfg["probe"].as_str() {
        let got = read(p);
        out.push(json!({"rule": "todo", "severity": "info", "title": format!("probe {p}"),
            "message": match &got { Some(s) => format!("read {} bytes", s.len()), None => "denied".into() },
            "fingerprint": format!("probe:{p}")}));
    }
    for f in files("**") {
        let Some(text) = read(&f) else { continue };
        for (i, line) in text.lines().enumerate() {
            let t = line.trim();
            if cfg!(feature = "v2") && t.contains("FIXME(security)") {
                out.push(json!({"rule": "fixme-security", "severity": "high",
                    "title": format!("security FIXME in {f}"), "message": t, "path": f, "line": i + 1,
                    "fingerprint": format!("{f}:{t}")}));
            } else if t.contains("TODO") {
                out.push(json!({"rule": "todo", "severity": "low", "title": format!("TODO in {f}"),
                    "message": t, "path": f, "line": i + 1, "fingerprint": format!("{f}:{t}")}));
            }
        }
    }
    json!({"findings": out})
}

fn plan_fix(input: &Value) -> Value {
    let f = &input["finding"];
    json!({"summary": format!("resolve the marker: {}", f["title"].as_str().unwrap_or("")),
           "risk": "low", "files": [f["location"]["path"]], "steps": [],
           "agent_prompt": format!("Resolve this marker and remove it: {}", f["message"].as_str().unwrap_or(""))})
}

fn prevent(_input: &Value) -> Value {
    json!({"kind": "rule", "summary": "track debt in issues, not in code comments"})
}

#[no_mangle]
pub extern "C" fn adbox_alloc(len: i32) -> i32 {
    let mut v: Vec<u8> = Vec::with_capacity(len.max(1) as usize);
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p as i32
}

#[no_mangle]
pub extern "C" fn adbox_call(vp: i32, vl: i32, ip: i32, il: i32) -> i64 {
    let verb = unsafe { std::slice::from_raw_parts(vp as *const u8, vl as usize) };
    let input = unsafe { std::slice::from_raw_parts(ip as *const u8, il as usize) };
    let input: Value = serde_json::from_slice(input).unwrap_or(Value::Null);
    let out = match verb {
        b"manifest" => manifest(),
        b"detect" => detect(&input),
        b"plan_fix" => plan_fix(&input),
        b"prevent" => prevent(&input),
        _ => json!({"error": "unknown verb"}),
    };
    let bytes = serde_json::to_vec(&out).unwrap_or_default().into_boxed_slice();
    let (p, n) = (bytes.as_ptr() as i64, bytes.len() as i64);
    std::mem::forget(bytes);
    (p << 32) | n
}
