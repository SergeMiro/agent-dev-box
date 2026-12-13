//! DAST and API checks: the app is started from the working tree on 127.0.0.1 and probed over HTTP.
//!
//! ```toml
//! [sast]
//! dast = true                  # off by default: it starts the app
//! dast_env = "test"            # which [delivery.envs.<name>] start command to use (default: the first)
//! dast_paths = ["/", "/search?q=x"]
//! openapi = "openapi.json"     # default: openapi.json, docs/openapi.json, api/openapi.json, public/openapi.json
//! ```
//!
//! Only the app adbox started is probed, never a remote host. Probes are read-only requests: a marker in
//! a query parameter (reflected unescaped = XSS), a lone quote (a database error in the answer = likely
//! injection), a redirect parameter pointing at `adbox-redirect.invalid`, a foreign `Origin`, the usual
//! leaked files. Answers are not copied into findings: a leaked `.env` is reported by its shape, not
//! its content. OpenAPI (JSON) adds API checks: an operation that declares security but answers
//! without credentials, and statuses the contract does not list.

use adbox_core::*;
use anyhow::{bail, Context, Result};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

pub const RULES: &[&str] = &[
    "dast/exposed-file",
    "dast/reflected-xss",
    "dast/sql-error",
    "dast/open-redirect",
    "dast/cors-reflect",
    "dast/error-disclosure",
    "dast/missing-csp",
    "dast/missing-nosniff",
    "dast/missing-frame-protection",
    "api/unauthenticated",
    "api/undocumented-status",
    "api/server-error",
];

const MARKER: &str = "adbxQ9<i>z";
const REDIRECT_HOST: &str = "adbox-redirect.invalid";
const ORIGIN: &str = "https://adbox-origin.invalid";
const REDIRECT_PARAMS: &[&str] =
    &["next", "url", "redirect", "redirect_uri", "return", "returnTo", "return_to", "dest", "continue"];
const MAX_URLS: usize = 40;

/// Does a body look like the leaked file it was asked for?
type Looks = fn(&str) -> bool;

pub struct Resp {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

impl Resp {
    fn header(&self, k: &str) -> Option<&str> {
        self.headers.get(&k.to_ascii_lowercase()).map(String::as_str)
    }
    fn html(&self) -> bool {
        self.header("content-type").is_some_and(|c| c.contains("text/html"))
    }
}

struct Client {
    base: String,
    agent: ureq::Agent,
}

impl Client {
    fn new(port: u16) -> Self {
        Self {
            base: format!("http://127.0.0.1:{port}"),
            agent: ureq::AgentBuilder::new().redirects(0).timeout(Duration::from_secs(15)).build(),
        }
    }

    fn get(&self, target: &str, headers: &[(&str, &str)]) -> Option<Resp> {
        let mut rq = self.agent.get(&format!("{}{}", self.base, target));
        for (k, v) in headers {
            rq = rq.set(k, v);
        }
        let r = match rq.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(_) => return None,
        };
        let status = r.status();
        let headers = r
            .headers_names()
            .into_iter()
            .filter_map(|n| Some((n.to_ascii_lowercase(), r.header(&n)?.to_string())))
            .collect();
        let mut body = String::new();
        use std::io::Read;
        let _ = r.into_reader().take(2 << 20).read_to_string(&mut body);
        Some(Resp { status, headers, body })
    }
}

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).unwrap())
}

fn stack_trace(body: &str) -> bool {
    static C: OnceLock<Regex> = OnceLock::new();
    re(&C, r"(?m)(^\s+at .+\(?/?[\w./-]+:\d+:\d+\)?\s*$|Traceback \(most recent call last\)|^\s+File .+, line \d+|\.java:\d+\)|panicked at )").is_match(body)
}

fn sql_error(body: &str) -> Option<String> {
    static C: OnceLock<Regex> = OnceLock::new();
    re(
        &C,
        r"(?i)(SQLITE_ERROR|unrecognized token|syntax error at or near|You have an error in your SQL syntax|SQLSTATE\[|unterminated quoted string|ORA-\d{5}|near .{1,20}: syntax error|incomplete input)",
    )
    .find(body)
    .map(|m| m.as_str().to_string())
}

fn split(target: &str) -> (String, Vec<(String, String)>) {
    let (path, q) = target.split_once('?').unwrap_or((target, ""));
    let params = q
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (k.to_string(), v.to_string())
        })
        .collect();
    (path.to_string(), params)
}

fn enc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn with_param(path: &str, params: &[(String, String)], name: &str, value: &str) -> String {
    let mut q: Vec<String> = params.iter().filter(|(k, _)| k != name).map(|(k, v)| format!("{k}={v}")).collect();
    q.push(format!("{name}={}", enc(value)));
    format!("{path}?{}", q.join("&"))
}

/// Same-origin links and GET form fields of an HTML page.
fn links(body: &str) -> Vec<String> {
    static HREF: OnceLock<Regex> = OnceLock::new();
    static FORM: OnceLock<Regex> = OnceLock::new();
    static INPUT: OnceLock<Regex> = OnceLock::new();
    let mut out = vec![];
    for c in re(&HREF, r#"(?i)(?:href|src)\s*=\s*["'](/[^"'#\s]*)["']"#).captures_iter(body) {
        if !c[1].starts_with("//") {
            out.push(c[1].replace("&amp;", "&"));
        }
    }
    for c in re(&FORM, r#"(?is)<form[^>]*action\s*=\s*["'](/[^"'#\s]*)["'][^>]*>(.*?)</form>"#).captures_iter(body) {
        let head = c.get(0).map(|m| m.as_str()).unwrap_or("");
        if head.to_ascii_lowercase().contains("method=\"post\"") {
            continue;
        }
        let names: Vec<String> = re(&INPUT, r#"(?i)<(?:input|textarea|select)[^>]*name\s*=\s*["']([\w.\-\[\]]+)["']"#)
            .captures_iter(&c[2])
            .map(|n| format!("{}=x", &n[1]))
            .collect();
        out.push(if names.is_empty() { c[1].to_string() } else { format!("{}?{}", &c[1], names.join("&")) });
    }
    out
}

fn finding(rule: &str, sev: Severity, title: String, msg: String, key: &str, data: Value) -> Finding {
    Finding::new(crate::sast::MODULE, rule, sev, title, &format!("dast|{rule}|{key}")).with_message(msg).with_data(data)
}

/// The OpenAPI document, when the project has one (JSON).
fn openapi(root: &Path, configured: Option<&str>) -> Result<Option<Value>> {
    let candidates: Vec<String> = match configured {
        Some(p) => vec![p.to_string()],
        None => {
            ["openapi.json", "docs/openapi.json", "api/openapi.json", "public/openapi.json"].map(String::from).to_vec()
        }
    };
    for c in candidates {
        let p = root.join(&c);
        if p.is_file() {
            let v: Value = serde_json::from_slice(&std::fs::read(&p)?)
                .with_context(|| format!("{c} is not JSON (adbox reads OpenAPI in JSON)"))?;
            return Ok(Some(v));
        }
        if configured.is_some() {
            bail!("[sast] openapi = {c:?}: no such file");
        }
    }
    Ok(None)
}

struct Op {
    target: String,
    path_template: String,
    secured: bool,
    statuses: BTreeSet<String>,
}

fn example(p: &Value) -> String {
    for v in [&p["example"], &p["schema"]["example"], &p["schema"]["default"]] {
        match v {
            Value::String(s) => return s.clone(),
            Value::Number(n) => return n.to_string(),
            Value::Bool(b) => return b.to_string(),
            _ => {}
        }
    }
    "1".into()
}

fn ops(doc: &Value) -> Vec<Op> {
    let global = doc["security"].as_array().is_some_and(|a| !a.is_empty());
    let mut out = vec![];
    for (path, item) in doc["paths"].as_object().into_iter().flatten() {
        let Some(op) = item.get("get") else { continue };
        let secured = match op.get("security") {
            Some(Value::Array(a)) => !a.is_empty(),
            _ => global,
        };
        let params: Vec<&Value> = item["parameters"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(op["parameters"].as_array().into_iter().flatten())
            .collect();
        let mut target = path.clone();
        let mut query = vec![];
        for p in params {
            let name = p["name"].as_str().unwrap_or("");
            match p["in"].as_str() {
                Some("path") => target = target.replace(&format!("{{{name}}}"), &enc(&example(p))),
                Some("query") if p["required"] == true => query.push(format!("{name}={}", enc(&example(p)))),
                _ => {}
            }
        }
        if !query.is_empty() {
            target = format!("{target}?{}", query.join("&"));
        }
        let statuses = op["responses"].as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default();
        out.push(Op { target, path_template: path.clone(), secured, statuses });
    }
    out
}

fn listed(statuses: &BTreeSet<String>, code: u16) -> bool {
    let s = code.to_string();
    statuses.is_empty()
        || statuses.contains("default")
        || statuses.contains(&s)
        || statuses.contains(&format!("{}XX", &s[..1]))
        || statuses.contains(&format!("{}xx", &s[..1]))
}

/// Probe a running app on `port`. `seeds` are the configured paths.
pub fn probe(port: u16, seeds: &[String], api: Option<&Value>) -> Vec<Finding> {
    let c = Client::new(port);
    let mut out: Vec<Finding> = vec![];
    let mut seen_ids = BTreeSet::new();
    let mut push = |f: Finding, out: &mut Vec<Finding>| {
        if seen_ids.insert(f.id.clone()) {
            out.push(f);
        }
    };

    // leaked files
    let leaks: [(&str, &str, Looks); 3] = [
        ("/.env", "a dotenv file", |b| {
            b.lines().any(|l| {
                let l = l.trim();
                l.split_once('=').is_some_and(|(k, _)| {
                    !k.is_empty() && k.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                })
            })
        }),
        ("/.git/config", "a git config", |b| b.contains("[core]")),
        ("/.git/HEAD", "a git HEAD", |b| b.starts_with("ref: refs/")),
    ];
    for (path, what, looks) in leaks {
        if let Some(r) = c.get(path, &[]) {
            if r.status == 200 && looks(&r.body) {
                push(
                    finding(
                        "dast/exposed-file",
                        Severity::High,
                        format!("{path} is served to anyone"),
                        format!(
                            "GET {path} answered 200 with {} bytes shaped like {what}. Its content is not copied here.",
                            r.body.len()
                        ),
                        path,
                        json!({"kind": "dast", "target": path}),
                    ),
                    &mut out,
                );
            }
        }
    }

    // crawl one level from the seeds
    let mut targets: Vec<String> = vec![];
    let add = |t: String, targets: &mut Vec<String>| {
        if targets.len() < MAX_URLS && !targets.contains(&t) && !t.starts_with("/.") {
            targets.push(t);
        }
    };
    for s in seeds {
        add(s.clone(), &mut targets);
    }
    for s in seeds {
        if let Some(r) = c.get(s, &[]) {
            if r.html() {
                for l in links(&r.body) {
                    add(l, &mut targets);
                }
            }
        }
    }
    let api_ops = api.map(ops).unwrap_or_default();
    for o in &api_ops {
        add(o.target.clone(), &mut targets);
    }

    let mut headers_checked = false;
    let mut cors_checked = false;
    for t in &targets {
        let Some(r) = c.get(t, &[("Origin", ORIGIN)]) else { continue };
        let (path, params) = split(t);
        if !headers_checked && r.status < 400 && r.html() {
            headers_checked = true;
            let csp = r.header("content-security-policy");
            for (rule, missing, what) in [
                ("dast/missing-csp", csp.is_none(), "Content-Security-Policy"),
                (
                    "dast/missing-nosniff",
                    r.header("x-content-type-options").is_none_or(|v| !v.eq_ignore_ascii_case("nosniff")),
                    "X-Content-Type-Options: nosniff",
                ),
                (
                    "dast/missing-frame-protection",
                    r.header("x-frame-options").is_none() && !csp.is_some_and(|c| c.contains("frame-ancestors")),
                    "X-Frame-Options or CSP frame-ancestors",
                ),
            ] {
                if missing {
                    push(
                        finding(
                            rule,
                            Severity::Low,
                            format!("pages are served without {what}"),
                            format!("GET {t} answered HTML without {what}."),
                            "app",
                            json!({"kind": "dast", "target": t}),
                        ),
                        &mut out,
                    );
                }
            }
        }
        if !cors_checked {
            if let Some(acao) = r.header("access-control-allow-origin") {
                if acao == ORIGIN {
                    cors_checked = true;
                    let creds =
                        r.header("access-control-allow-credentials").is_some_and(|v| v.eq_ignore_ascii_case("true"));
                    push(
                        finding(
                            "dast/cors-reflect",
                            if creds { Severity::High } else { Severity::Medium },
                            format!("CORS allows any origin{}", if creds { " with credentials" } else { "" }),
                            format!(
                                "GET {t} with Origin {ORIGIN} answered Access-Control-Allow-Origin: {ORIGIN}{}. Any site can read these answers in a visitor's browser.",
                                if creds { " and Access-Control-Allow-Credentials: true" } else { "" }
                            ),
                            "app",
                            json!({"kind": "dast", "target": t, "credentials": creds}),
                        ),
                        &mut out,
                    );
                }
            }
        }
        if r.status >= 500 && stack_trace(&r.body) {
            push(
                finding(
                    "dast/error-disclosure",
                    Severity::Medium,
                    format!("{path} shows a stack trace"),
                    format!("GET {t} answered {} with a stack trace in the body.", r.status),
                    &path,
                    json!({"kind": "dast", "target": t}),
                ),
                &mut out,
            );
        }

        // parameters: the page's own, else a common one
        let names: Vec<String> =
            if params.is_empty() { vec!["q".into()] } else { params.iter().map(|(k, _)| k.clone()).collect() };
        for name in &names {
            let xt = with_param(&path, &params, name, MARKER);
            if let Some(x) = c.get(&xt, &[]) {
                if x.html() && x.body.contains(MARKER) {
                    push(
                        finding(
                            "dast/reflected-xss",
                            Severity::High,
                            format!("{path}: parameter {name} is reflected into HTML unescaped"),
                            format!("GET {xt} answered HTML that contains the marker {MARKER:?} as sent, angle brackets included: a script in the parameter would run."),
                            &format!("{path}|{name}"),
                            json!({"kind": "dast", "target": xt, "param": name}),
                        ),
                        &mut out,
                    );
                }
                if x.status >= 500 && stack_trace(&x.body) {
                    push(
                        finding(
                            "dast/error-disclosure",
                            Severity::Medium,
                            format!("{path} shows a stack trace"),
                            format!("GET {xt} answered {} with a stack trace in the body.", x.status),
                            &path,
                            json!({"kind": "dast", "target": xt}),
                        ),
                        &mut out,
                    );
                }
            }
            let qt = with_param(&path, &params, name, "1'\"");
            if let Some(q) = c.get(&qt, &[]) {
                if let Some(err) = sql_error(&q.body) {
                    push(
                        finding(
                            "dast/sql-error",
                            Severity::High,
                            format!("{path}: a quote in {name} breaks a database query"),
                            format!("GET {qt} answered {} with a database error ({err}): the parameter reaches SQL unparameterized.", q.status),
                            &format!("{path}|{name}"),
                            json!({"kind": "dast", "target": qt, "param": name, "error": err}),
                        ),
                        &mut out,
                    );
                }
            }
        }
        for name in REDIRECT_PARAMS {
            let rt = with_param(&path, &params, name, &format!("https://{REDIRECT_HOST}/x"));
            if let Some(x) = c.get(&rt, &[]) {
                let loc = x.header("location").unwrap_or("");
                if (300..400).contains(&x.status)
                    && (loc.starts_with(&format!("https://{REDIRECT_HOST}"))
                        || loc.starts_with(&format!("//{REDIRECT_HOST}")))
                {
                    push(
                        finding(
                            "dast/open-redirect",
                            Severity::Medium,
                            format!("{path}: parameter {name} redirects anywhere"),
                            format!(
                                "GET {rt} answered {} to {loc}: a link on this site can send visitors to any host.",
                                x.status
                            ),
                            &format!("{path}|{name}"),
                            json!({"kind": "dast", "target": rt, "param": name}),
                        ),
                        &mut out,
                    );
                }
            }
        }
    }

    // the API contract
    for o in &api_ops {
        let Some(r) = c.get(&o.target, &[]) else { continue };
        if o.secured && (200..300).contains(&r.status) {
            push(
                finding(
                    "api/unauthenticated",
                    Severity::High,
                    format!("GET {} answers without credentials", o.path_template),
                    format!("The OpenAPI contract requires security for GET {}, but GET {} without any credentials answered {}.", o.path_template, o.target, r.status),
                    &o.path_template,
                    json!({"kind": "dast", "target": o.target, "operation": o.path_template}),
                ),
                &mut out,
            );
        }
        if r.status >= 500 {
            push(
                finding(
                    "api/server-error",
                    Severity::Medium,
                    format!("GET {} fails with {}", o.path_template, r.status),
                    format!("GET {} (example values from the contract) answered {}.", o.target, r.status),
                    &o.path_template,
                    json!({"kind": "dast", "target": o.target, "operation": o.path_template, "status": r.status}),
                ),
                &mut out,
            );
        } else if !listed(&o.statuses, r.status) {
            push(
                finding(
                    "api/undocumented-status",
                    Severity::Medium,
                    format!("GET {} answers {}, which the contract does not list", o.path_template, r.status),
                    format!("GET {} answered {}; the contract lists {:?}.", o.target, r.status, o.statuses),
                    &format!("{}|{}", o.path_template, r.status),
                    json!({"kind": "dast", "target": o.target, "operation": o.path_template, "status": r.status}),
                ),
                &mut out,
            );
        }
    }
    for f in &mut out {
        f.evidence.push(Evidence::new("dast", f.message.clone()));
    }
    out
}

/// Start the app from the working tree, probe it, stop it.
pub fn detect(ctx: &Ctx) -> Result<Vec<Finding>> {
    let delivery = ctx.config.get("delivery").cloned().unwrap_or(Value::Null);
    let env = crate::runtime::env_cfg(&delivery, ctx.cfg_str("dast_env").as_deref())
        .context("[sast] dast = true needs an app to start: [delivery.envs.<name>] start = [...]")?;
    let seeds: Vec<String> = match ctx.config.get("dast_paths").and_then(|v| v.as_array()) {
        Some(a) => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        None => vec!["/".into()],
    };
    let api = openapi(ctx.root, ctx.cfg_str("openapi").as_deref())?;
    let port = crate::runtime::free_port()?;
    let log = adbox_runner::scratch_or(&ctx.evidence_dir).join(format!("dast-{}.log", std::process::id()));
    let mut app = crate::runtime::start_app(ctx.root, &env, port, &[], &log)?;
    if let Err(e) = crate::runtime::wait_ready(&mut app, &env.ready, env.ready_timeout) {
        app.stop();
        bail!("DAST could not start the app: {e:#} (log {})", log.display());
    }
    let found = probe(port, &seeds, api.as_ref());
    app.stop();
    Ok(found)
}

pub fn fix_prompt(f: &Finding) -> String {
    let how = match f.rule.as_str() {
        "dast/exposed-file" => "Stop serving dotfiles: serve a public directory, not the project root, and deny paths starting with a dot.",
        "dast/reflected-xss" => "Escape the parameter for HTML where it is written into the page (a template that escapes by default), never concatenate it.",
        "dast/sql-error" => "Pass the parameter as a bound query parameter, not by string building; do not show database errors to the client.",
        "dast/open-redirect" => "Redirect only to relative paths or an allow-list of hosts.",
        "dast/cors-reflect" => "Answer CORS only for an explicit list of origins; never echo the request's Origin, least of all with credentials.",
        "dast/error-disclosure" => "Catch errors at the edge and answer a generic message; keep the stack trace in the logs.",
        "api/unauthenticated" => "Require the credentials the contract declares before answering; add a test that calls the operation without them.",
        "api/undocumented-status" | "api/server-error" => "Make the operation answer what its contract lists (or fix the contract if it is the contract that is wrong, with review).",
        _ => "Add the missing header in the server's response middleware.",
    };
    format!(
        "DAST finding {id} ({rule}): {msg}\n{how}\nAdd a test that sends the same request. Then run `adbox verify --id {id}`: it starts the app and probes it again.",
        id = f.id,
        rule = f.rule,
        msg = f.message
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(split("/s?q=1&b=2").1.len(), 2);
        assert_eq!(with_param("/s", &[("q".into(), "1".into())], "q", "<a>"), "/s?q=%3Ca%3E");
        let l = links(
            r#"<a href="/a?x=1&amp;y=2">a</a><a href="//evil/x">e</a><form action="/search"><input name="q"></form>
                     <form method="post" action="/login"><input name="u"></form>"#,
        );
        assert_eq!(l, vec!["/a?x=1&y=2", "/search?q=x"]);
        assert!(stack_trace("Error: x\n    at handler (/srv/app/server.js:12:5)\n"));
        assert!(!stack_trace("all good"));
        assert!(sql_error("Error: SQLITE_ERROR: unrecognized token: \"'\"").is_some());
        let doc = json!({"security": [{"bearer": []}], "paths": {
            "/items/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "example": 7}], "responses": {"200": {}}}},
            "/health": {"get": {"security": [], "responses": {"2XX": {}}}}}});
        let o = ops(&doc);
        assert_eq!((o[0].target.as_str(), o[0].secured), ("/items/7", true));
        assert!(!o[1].secured && listed(&o[1].statuses, 204) && !listed(&o[0].statuses, 404));
    }
}
