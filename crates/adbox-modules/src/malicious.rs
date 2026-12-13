//! Malicious-code review of a change: what a backdoor looks like in the lines a branch adds.
//!
//! Only lines added since the base branch (and untracked files) are read, so years-old code that
//! happens to decode base64 is not flagged; a branch that adds it is. The patterns are the ones
//! supply-chain attacks and poisoned agent instructions actually use:
//!
//! * an install-time script that reaches the network (`postinstall`, `setup.py` `cmdclass`, `build.rs`);
//! * decoding and executing in one statement (an `eval` of an `atob`, an `exec` of a `b64decode`);
//! * a file that reads credentials (the SSH and AWS key files, the whole environment) and also sends
//!   something over the network;
//! * a long encoded blob in source;
//! * bidirectional control characters in code (Trojan Source).
//!
//! These are leads for a human review, so the fix is never handed to the agent that wrote the change.

use adbox_core::*;
use regex::Regex;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::OnceLock;

pub const RULES: &[&str] = &[
    "malicious/install-script",
    "malicious/decode-exec",
    "malicious/credential-exfil",
    "malicious/obfuscated-blob",
    "malicious/trojan-source",
];

// prose is not code: injected instructions in documents are `agent_config`'s and the sandbox's business
const SKIP_EXT: &[&str] = &[
    "md", "markdown", "txt", "rst", "adoc", "lock", "map", "svg", "png", "jpg", "jpeg", "gif", "ico", "woff", "woff2",
    "pdf", "wasm",
];
const SKIP_NAMES: &[&str] =
    &["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "poetry.lock", "go.sum"];

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).unwrap())
}

fn git(root: &Path, args: &[&str]) -> Option<String> {
    adbox_runner::git(root, args).ok()
}

/// Lines a file gained since `base`: (line number in the new file, text).
pub fn added_lines(root: &Path, base: &str, file: &str, untracked: bool) -> Vec<(u32, String)> {
    if untracked {
        return std::fs::read_to_string(root.join(file))
            .unwrap_or_default()
            .lines()
            .enumerate()
            .map(|(i, l)| (i as u32 + 1, l.to_string()))
            .collect();
    }
    static HUNK: OnceLock<Regex> = OnceLock::new();
    let hunk = re(&HUNK, r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@");
    let diff = git(root, &["diff", "-U0", "--no-color", "--no-ext-diff", base, "--", file]).unwrap_or_default();
    let mut out = vec![];
    let mut n = 0u32;
    for l in diff.lines() {
        if let Some(c) = hunk.captures(l) {
            n = c[1].parse().unwrap_or(1);
        } else if let Some(t) = l.strip_prefix('+') {
            if !l.starts_with("+++") {
                out.push((n, t.to_string()));
                n += 1;
            }
        }
    }
    out
}

fn finding(rule: &str, sev: Severity, file: &str, line: u32, text: &str, title: String, msg: String) -> Finding {
    let code: String = text.trim().chars().take(200).collect();
    let fp = format!("malicious|{rule}|{file}|{}", &sha256_hex(text.trim().as_bytes())[..16]);
    Finding::new(crate::agent_guard::MODULE, rule, sev, title, &fp)
        .with_message(msg)
        .at(file, Some(line))
        .with_data(json!({"kind": "malicious", "code": code}))
}

fn network(s: &str) -> bool {
    static C: OnceLock<Regex> = OnceLock::new();
    re(
        &C,
        r#"(\bcurl\b|\bwget\b|https?://|\bfetch\s*\(|\bhttps?\.(request|get)\b|\baxios\b|XMLHttpRequest|\brequests\.(get|post|put)\b|urllib|urlopen|\bsocket\.(socket|connect|create_connection)|\bnet\.(connect|createConnection)|\bdns\.(resolve|lookup)|TcpStream|reqwest|ureq::|Invoke-WebRequest|\bnc\s+-)"#,
    )
    .is_match(s)
}

fn credentials(s: &str) -> bool {
    static C: OnceLock<Regex> = OnceLock::new();
    re(
        &C,
        r#"([.]ssh/|id_[r]sa|id_[e]d25519|[.]aws/credentials|[.]npmrc|[.]pypirc|[.]netrc|[.]git-credentials|[.]docker/config[.]json|[.]kube/config|[.]config/gh/hosts|JSON\.stringify\(\s*process\.env\s*\)|Object\.(entries|keys)\(\s*process\.env\s*\)|dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)|json\.dumps\(\s*(dict\()?os\.environ|std::env::vars\(\))"#,
    )
    .is_match(s)
}

fn decode_exec(s: &str) -> bool {
    static EXEC: OnceLock<Regex> = OnceLock::new();
    static DECODE: OnceLock<Regex> = OnceLock::new();
    re(&EXEC, r#"(\beval\s*\(|\bexec\s*\(|new\s+Function\s*\(|\bFunction\s*\(|vm\.runIn\w*\(|child_[p]rocess|\bexec[S]ync\b|\bspawn\w*\s*\(|sub[p]rocess|os\.system|os\.popen|__im[p]ort__|\bcompile\s*\(|\|\s*(ba)?sh\b)"#)
        .is_match(s)
        && re(
            &DECODE,
            r#"(\batob\s*\(|base64|b64decode|Buffer\.from\([^)]*['"](base64|hex)['"]|fromCharCode|codecs\.decode|bytes\.fromhex|unhexlify|zlib\.decompress|marshal\.loads|\\x[0-9a-fA-F]{2}(\\x[0-9a-fA-F]{2}){7})"#,
        )
        .is_match(s)
}

fn blob(s: &str) -> bool {
    static C: OnceLock<Regex> = OnceLock::new();
    re(&C, r#"["'`]([A-Za-z0-9+/]{300,}={0,2}|[0-9a-fA-F]{300,})["'`]"#).is_match(s)
}

fn bidi(s: &str) -> bool {
    s.chars().any(|c| matches!(c as u32, 0x202A..=0x202E | 0x2066..=0x2069))
}

const LIFECYCLE: &[&str] = &["preinstall", "install", "postinstall", "prepare", "prepublish", "prepack", "postpack"];

fn install_scripts(root: &Path, base: &str, file: &str, out: &mut Vec<Finding>) {
    let now: Value =
        std::fs::read(root.join(file)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let before: Value =
        git(root, &["show", &format!("{base}:{file}")]).and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let text = std::fs::read_to_string(root.join(file)).unwrap_or_default();
    for k in LIFECYCLE {
        let Some(cmd) = now["scripts"][k].as_str() else { continue };
        if before["scripts"][k].as_str() == Some(cmd) {
            continue;
        }
        let risky = network(cmd)
            || re_simple(r"(node\s+-e|[b]ash\s+-c|[s]h\s+-c|\beval\b|base6[4]|powershell|python3?\s+-c)").is_match(cmd);
        if !risky {
            continue;
        }
        let line = text.lines().position(|l| l.contains(&format!("\"{k}\""))).map(|i| i as u32 + 1).unwrap_or(1);
        out.push(finding(
            "malicious/install-script",
            Severity::High,
            file,
            line,
            cmd,
            format!("{file}: the {k} script now reaches the network or runs inline code"),
            format!("This change sets scripts.{k} to `{}`. It runs on every `npm install`, on every machine and CI runner, before any review of what it fetched.", cmd.chars().take(160).collect::<String>()),
        ));
    }
}

fn re_simple(p: &str) -> Regex {
    Regex::new(p).unwrap()
}

/// Findings in the lines added since `base`.
pub fn detect(root: &Path, configured_base: Option<&str>) -> Vec<Finding> {
    let Some(base) = crate::migrations::base(root, configured_base) else { return vec![] };
    let changed = crate::task_contract::changed_since(root, &base).unwrap_or_default();
    let untracked: Vec<String> = git(root, &["ls-files", "--others", "--exclude-standard"])
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect();
    let mut out = vec![];
    for file in &changed {
        let p = Path::new(file);
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if SKIP_NAMES.contains(&name)
            || SKIP_EXT.contains(&ext)
            || name.ends_with(".min.js")
            || !root.join(file).is_file()
        {
            continue;
        }
        if name == "package.json" {
            install_scripts(root, &base, file, &mut out);
        }
        let added = added_lines(root, &base, file, untracked.contains(file));
        let install_time = name == "setup.py" || name == "build.rs";
        let all_added = added.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n");
        let mut exfil_reported = false;
        for (i, (n, l)) in added.iter().enumerate() {
            // a statement may span a few lines
            let window: String =
                added[i..added.len().min(i + 3)].iter().map(|(_, x)| x.as_str()).collect::<Vec<_>>().join(" ");
            if decode_exec(l)
                || (decode_exec(&window) && (l.contains("eval") || l.contains("exec") || l.contains("Function")))
            {
                out.push(finding(
                    "malicious/decode-exec",
                    Severity::High,
                    file,
                    *n,
                    l,
                    format!("{file}:{n} decodes something and runs it"),
                    "The added code decodes a string (base64, hex, char codes) and executes the result. Legitimate code rarely hides what it runs; review what the string decodes to.".into(),
                ));
            }
            if install_time && network(l) {
                out.push(finding(
                    "malicious/install-script",
                    Severity::High,
                    file,
                    *n,
                    l,
                    format!("{file}:{n} reaches the network at build or install time"),
                    format!("{name} runs on every build or install; this added line reaches the network from there."),
                ));
            }
            if !exfil_reported && credentials(l) && network(&all_added) {
                exfil_reported = true;
                out.push(finding(
                    "malicious/credential-exfil",
                    Severity::High,
                    file,
                    *n,
                    l,
                    format!("{file}:{n} reads credentials in a file that also sends data out"),
                    "The added code reads a credential store or the whole environment, and the same file's added code makes network requests. That is the shape of credential theft; review where the data goes.".into(),
                ));
            }
            if blob(l) {
                out.push(finding(
                    "malicious/obfuscated-blob",
                    Severity::Medium,
                    file,
                    *n,
                    &l.chars().take(120).collect::<String>(),
                    format!("{file}:{n} adds a long encoded string"),
                    "A string literal of hundreds of base64 or hex characters was added to source. Check what it decodes to and why it is not a reviewed asset file.".into(),
                ));
            }
            if bidi(l) {
                out.push(finding(
                    "malicious/trojan-source",
                    Severity::High,
                    file,
                    *n,
                    l,
                    format!("{file}:{n} contains bidirectional control characters"),
                    "Unicode bidi controls (U+202A–U+202E, U+2066–U+2069) make code display differently from how it compiles (Trojan Source, CVE-2021-42574). Remove them.".into(),
                ));
            }
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    out.retain(|f| seen.insert(f.id.clone()));
    for f in &mut out {
        f.evidence.push(Evidence::new("malicious-review", format!("added since {base}: {}", f.message)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Built at runtime, so this file's own source does not carry the shapes it looks for.
    fn j(parts: &[&str]) -> String {
        parts.concat()
    }

    #[test]
    fn patterns() {
        assert!(decode_exec(&j(&["ev", "al(at", "ob('ZG9jdW1lbnQ='))"])));
        assert!(decode_exec(&j(&["ex", "ec(base64.b64", "decode(p))"])));
        assert!(decode_exec(&j(&["require('child_", "process').exec", "Sync(Buffer.from(x, 'base64').toString())"])));
        assert!(!decode_exec("const s = Buffer.from(x, 'base64')"));
        assert!(!decode_exec(&j(&["ev", "al(expr)"])));
        assert!(credentials(&j(&["fs.readFileSync(os.homedir() + '/.s", "sh/id_", "rsa')"])));
        assert!(credentials(&j(&["body: JSON.stringify(process", ".env)"])));
        assert!(network("fetch('https://x.example/c', {method: 'POST'})"));
        assert!(blob(&format!("const p = \"{}\";", "QUJD".repeat(100))));
        assert!(!blob("const p = \"short\";"));
        assert!(bidi("let a = 1; // \u{202E} } \u{2066}"));
        assert!(!bidi("plain"));
    }

    #[test]
    fn this_file_does_not_flag_itself() {
        let src = include_str!("malicious.rs");
        for l in src.lines() {
            assert!(!decode_exec(l) && !credentials(l) && !blob(l) && !bidi(l), "self-match: {l}");
        }
        for w in src.lines().collect::<Vec<_>>().windows(3) {
            assert!(!decode_exec(&w.join(" ")), "self-match in {w:?}");
        }
    }
}
