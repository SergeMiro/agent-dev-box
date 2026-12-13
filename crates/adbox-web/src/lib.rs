//! Local web panel and HTTP API. The API is generated from the same command registry as the CLI
//! and the MCP tools: `POST /api/<command>` with a JSON object of arguments returns
//! `{exit_code, result}`, exactly what the CLI prints and the MCP tool returns.
//!
//! The panel is a viewer and a remote control for agent-level commands (scan, verify, fix...).
//! It never approves anything: human-only commands are refused here as they are over MCP,
//! because any process on the machine (the agent included) can reach 127.0.0.1.
//!
//! Defences, all on by default:
//! * binds 127.0.0.1 only;
//! * a random token per start, required as `Authorization: Bearer` on every `/api/` call
//!   (the panel gets it from the URL fragment, which browsers never send to a server);
//! * the `Host` header must be 127.0.0.1 or localhost on our port (stops DNS rebinding);
//! * a foreign `Origin` is refused; `POST` must be `application/json` (no form CSRF);
//! * strict Content-Security-Policy, no inline script, bodies capped at 1 MiB.

use adbox_engine::registry::{commands, dispatch, find, input_schema, CommandSpec, Via};
use adbox_engine::Engine;
use anyhow::{Context, Result};
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
use std::path::Path;

const INDEX: &str = include_str!("../assets/index.html");
const APP_JS: &str = include_str!("../assets/app.js");
const APP_CSS: &str = include_str!("../assets/app.css");
const MAX_BODY: u64 = 1 << 20;

/// Commands that set a project up are run once from a terminal, not from the panel;
/// `run` only exists to keep the MCP tool list short.
const NOT_OVER_HTTP: &[&str] = &["run", "init", "agent_install"];

pub fn http_commands() -> Vec<CommandSpec> {
    commands().into_iter().filter(|c| c.agent && !NOT_OVER_HTTP.contains(&c.name)).collect()
}

#[derive(Debug, PartialEq)]
pub struct Resp {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
}

impl Resp {
    fn json(status: u16, v: Value) -> Self {
        Self { status, content_type: "application/json", body: serde_json::to_string(&v).unwrap_or_default() }
    }
    fn err(status: u16, msg: &str) -> Self {
        Self::json(status, json!({"ok": false, "error": msg}))
    }
}

pub const SECURITY_HEADERS: &[(&str, &str)] = &[
    (
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
];

pub struct Panel {
    pub root: std::path::PathBuf,
    pub token: String,
    pub port: u16,
}

pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
}

impl Request<'_> {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// Byte comparison whose time does not depend on where the first difference is.
fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn new_token() -> Result<String> {
    let mut buf = [0u8; 32];
    getrandom::getrandom(&mut buf).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    Ok(hex::encode(buf))
}

impl Panel {
    fn host_ok(&self, req: &Request) -> bool {
        let p = self.port;
        req.header("host").is_some_and(|h| h == format!("127.0.0.1:{p}") || h == format!("localhost:{p}"))
    }

    fn origin_ok(&self, req: &Request) -> bool {
        let p = self.port;
        match req.header("origin") {
            None => true,
            Some(o) => o == format!("http://127.0.0.1:{p}") || o == format!("http://localhost:{p}"),
        }
    }

    fn token_ok(&self, req: &Request) -> bool {
        req.header("authorization").and_then(|v| v.strip_prefix("Bearer ")).is_some_and(|t| same(t.trim(), &self.token))
    }

    pub fn route(&self, req: &Request) -> Resp {
        if !self.host_ok(req) {
            return Resp::err(403, "bad Host header: the panel answers only to 127.0.0.1 and localhost");
        }
        if !self.origin_ok(req) {
            return Resp::err(403, "cross-origin request refused");
        }
        let path = req.path.split(['?', '#']).next().unwrap_or("/");
        match (req.method, path) {
            ("GET", "/") => Resp { status: 200, content_type: "text/html; charset=utf-8", body: INDEX.into() },
            ("GET", "/assets/app.js") => {
                Resp { status: 200, content_type: "text/javascript; charset=utf-8", body: APP_JS.into() }
            }
            ("GET", "/assets/app.css") => {
                Resp { status: 200, content_type: "text/css; charset=utf-8", body: APP_CSS.into() }
            }
            ("POST", "/v1/traces") | ("POST", "/v1/logs") => self.otlp(req, path),
            (_, p) if p.starts_with("/api/") => {
                if !self.token_ok(req) {
                    return Resp::err(401, "missing or wrong token: open the URL `adbox serve` printed");
                }
                self.api(req, &p["/api/".len()..])
            }
            ("GET", _) => Resp::err(404, "not found"),
            _ => Resp::err(405, "method not allowed"),
        }
    }

    fn api(&self, req: &Request, name: &str) -> Resp {
        if name == "commands" {
            if req.method != "GET" {
                return Resp::err(405, "GET /api/commands");
            }
            let list: Vec<Value> = http_commands()
                .iter()
                .map(|c| json!({"name": c.name, "summary": c.summary, "risk": c.risk, "input_schema": input_schema(c)}))
                .collect();
            return Resp::json(200, json!({"commands": list}));
        }
        if req.method != "POST" {
            return Resp::err(405, "commands are POST /api/<command> with a JSON object body");
        }
        if let Some(kind) = name.strip_prefix("_hook/") {
            return self.hook(kind, req.body);
        }
        if !req.header("content-type").is_some_and(|c| c.trim_start().starts_with("application/json")) {
            return Resp::err(415, "Content-Type must be application/json");
        }
        let args: Map<String, Value> = if req.body.iter().all(u8::is_ascii_whitespace) {
            Map::new()
        } else {
            match serde_json::from_slice::<Value>(req.body) {
                Ok(Value::Object(m)) => m,
                Ok(_) => return Resp::err(400, "body must be a JSON object of arguments"),
                Err(e) => return Resp::err(400, &format!("invalid JSON: {e}")),
            }
        };
        let Some(spec) = find(name) else { return Resp::err(404, &format!("unknown command {name}")) };
        if !spec.agent {
            // dispatch refuses and journals the attempt, as it does for MCP
            let o = dispatch(spec.name, &self.root, &args, Via::Http);
            return Resp::json(
                403,
                json!({"exit_code": o.exit, "result": o.json,
                       "note": "approvals are signed in a terminal by a human, never through the panel"}),
            );
        }
        if NOT_OVER_HTTP.contains(&spec.name) {
            return Resp::err(404, &format!("{} is not offered over HTTP; use the CLI", spec.name));
        }
        let o = dispatch(spec.name, &self.root, &args, Via::Http);
        Resp::json(200, json!({"exit_code": o.exit, "result": o.json}))
    }
}

/// Serve until the process is stopped. Prints one JSON line with the URL (token in the fragment).
impl Panel {
    /// OTLP/HTTP intake (JSON or protobuf, uncompressed). Exporters authenticate with the ingest token (`state/ingest.token`,
    /// handed to environments by `adbox env up` as `OTEL_EXPORTER_OTLP_HEADERS`), not the panel token.
    fn otlp(&self, req: &Request, path: &str) -> Resp {
        let e = match Engine::open(&self.root) {
            Ok(e) => e,
            Err(err) => return Resp::err(500, &format!("{err:#}")),
        };
        let token = match adbox_engine::envs::ingest_token(e.store.state_dir()) {
            Ok(t) => t,
            Err(err) => return Resp::err(500, &format!("{err:#}")),
        };
        let given = req.header("authorization").and_then(|v| v.strip_prefix("Bearer ")).map(str::trim);
        if !given.is_some_and(|g| same(g, &token)) {
            e.audit("otlp.refused", json!({"path": path, "reason": "missing or wrong ingest token"}));
            return Resp::err(
                401,
                "missing or wrong ingest token (OTEL_EXPORTER_OTLP_HEADERS=authorization=Bearer <state/ingest.token>)",
            );
        }
        if req.header("content-encoding").is_some_and(|c| !c.trim().eq_ignore_ascii_case("identity")) {
            return Resp::err(415, "adbox takes uncompressed OTLP: unset OTEL_EXPORTER_OTLP_COMPRESSION");
        }
        let ct = req.header("content-type").unwrap_or("").to_string();
        let doc = match adbox_modules::otlp::decode_body(path == "/v1/logs", &ct, req.body) {
            Ok(v) => v,
            Err(err) if ct.contains("json") || ct.contains("protobuf") => {
                return Resp::err(400, &format!("invalid OTLP body: {err:#}"))
            }
            Err(err) => return Resp::err(415, &format!("{err:#}")),
        };
        let protobuf = ct.contains("protobuf");
        let errs = if path == "/v1/logs" {
            adbox_modules::otlp::errors_from_logs(&doc)
        } else {
            adbox_modules::otlp::errors_from_traces(&doc)
        };
        if let Err(err) = adbox_modules::runtime::ingest(e.store.state_dir(), &errs) {
            return Resp::err(500, &format!("{err:#}"));
        }
        if path == "/v1/traces" {
            let reqs = adbox_modules::otlp::requests_from_traces(&doc);
            if let Err(err) = adbox_modules::runtime::record_requests(e.store.state_dir(), &reqs) {
                return Resp::err(500, &format!("{err:#}"));
            }
        }
        let mut new = vec![];
        if !errs.is_empty() {
            e.audit("otlp.errors", json!({"path": path, "errors": errs.len()}));
            if let Some(m) = e.module(adbox_modules::runtime::MODULE) {
                match m
                    .detect(&e.ctx(adbox_modules::runtime::MODULE))
                    .and_then(|f| e.merge(adbox_modules::runtime::MODULE, f))
                {
                    Ok(rep) => {
                        new = rep.new.clone();
                        new.extend(rep.reopened.clone());
                    }
                    Err(err) => e.audit("scan.error", json!({"module": "runtime", "error": err.to_string()})),
                }
            }
        }
        if protobuf {
            // an empty Export*ServiceResponse: full success
            return Resp { status: 200, content_type: "application/x-protobuf", body: String::new() };
        }
        Resp::json(200, json!({"partialSuccess": {}, "adbox": {"errors": errs.len(), "findings": new}}))
    }

    /// Agent hooks of a sandboxed agent, run here on the trusted side against this panel's project
    /// (the `cwd` in the hook input is ignored: the sandbox cannot point adbox at another project).
    fn hook(&self, kind: &str, body: &[u8]) -> Resp {
        let input: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let e = match Engine::open(&self.root) {
            Ok(e) => e,
            Err(err) => return Resp::err(500, &format!("{err:#}")),
        };
        let out = match kind {
            "pre-tool-use" => adbox_engine::hooks::pre_tool_use(&e, &input, &adbox_modules::pkgcheck::Http),
            "stop" => adbox_engine::hooks::stop(&e, &input),
            _ => return Resp::err(404, &format!("no hook {kind}")),
        };
        Resp::json(200, json!({"output": out}))
    }
}

/// Bind 127.0.0.1:`port` (0 = any free port). Returns the server and the port it got.
pub fn bind(port: u16) -> Result<(tiny_http::Server, u16)> {
    let server =
        tiny_http::Server::http(("127.0.0.1", port)).map_err(|e| anyhow::anyhow!("bind 127.0.0.1:{port}: {e}"))?;
    let port = server.server_addr().to_ip().map(|a| a.port()).context("no listening port")?;
    Ok((server, port))
}

/// Serve requests until the server is dropped. Requests are handled one at a time.
pub fn serve_on(server: tiny_http::Server, panel: Panel) {
    for mut rq in server.incoming_requests() {
        let headers: Vec<(String, String)> = rq
            .headers()
            .iter()
            .map(|h| (h.field.as_str().as_str().to_string(), h.value.as_str().to_string()))
            .collect();
        let mut body = vec![];
        let too_big = rq.body_length().is_some_and(|n| n as u64 > MAX_BODY);
        let resp = if too_big {
            Resp::err(413, "body over 1 MiB")
        } else if rq.as_reader().take(MAX_BODY + 1).read_to_end(&mut body).is_err() || body.len() as u64 > MAX_BODY {
            Resp::err(413, "body over 1 MiB or unreadable")
        } else {
            let method = rq.method().as_str().to_string();
            let path = rq.url().to_string();
            panel.route(&Request { method: &method, path: &path, headers: &headers, body: &body })
        };
        let mut r = tiny_http::Response::from_string(resp.body).with_status_code(resp.status);
        let mut hs = vec![("Content-Type", resp.content_type)];
        hs.extend_from_slice(SECURITY_HEADERS);
        for (k, v) in hs {
            if let Ok(h) = tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()) {
                r.add_header(h);
            }
        }
        let _ = rq.respond(r);
    }
}

pub fn serve(root: &Path, port: u16) -> Result<()> {
    let root = Engine::find_root(root)
        .with_context(|| format!("no .adbox/ in {} or its parents: run `adbox init`", root.display()))?;
    let engine = Engine::open(&root)?;
    let (server, port) = bind(port)?;
    let panel = Panel { root: root.clone(), token: new_token()?, port };
    engine.audit("web.started", json!({"addr": format!("127.0.0.1:{port}")}));
    // `adbox env up` finds the OTLP endpoint here
    std::fs::write(
        engine.store.state_dir().join("serve.json"),
        serde_json::to_vec(&json!({"port": port, "pid": std::process::id()}))?,
    )?;
    adbox_engine::envs::ingest_token(engine.store.state_dir())?;
    drop(engine);
    let url = format!("http://127.0.0.1:{port}/#token={}", panel.token);
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", json!({"url": url, "port": port, "root": root.display().to_string()}))?;
    out.flush()?;
    drop(out);
    eprintln!("adbox panel: {url}  (Ctrl-C to stop)");
    serve_on(server, panel);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn panel(root: &Path) -> Panel {
        Panel { root: root.to_path_buf(), token: "t0k".into(), port: 4242 }
    }

    fn req<'a>(method: &'a str, path: &'a str, headers: &'a [(String, String)], body: &'a [u8]) -> Request<'a> {
        Request { method, path, headers, body }
    }

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn host_token_origin_and_content_type() {
        let d = tempfile::tempdir().unwrap();
        let p = panel(d.path());
        let ok =
            h(&[("Host", "127.0.0.1:4242"), ("Authorization", "Bearer t0k"), ("Content-Type", "application/json")]);
        assert_eq!(p.route(&req("GET", "/", &h(&[("Host", "127.0.0.1:4242")]), b"")).status, 200);
        assert_eq!(p.route(&req("GET", "/", &h(&[("Host", "evil.example:4242")]), b"")).status, 403, "DNS rebinding");
        assert_eq!(p.route(&req("GET", "/", &[], b"")).status, 403, "no Host");
        assert_eq!(p.route(&req("GET", "/api/commands", &h(&[("Host", "localhost:4242")]), b"")).status, 401);
        let wrong = h(&[("Host", "localhost:4242"), ("Authorization", "Bearer t0x")]);
        assert_eq!(p.route(&req("GET", "/api/commands", &wrong, b"")).status, 401);
        assert_eq!(p.route(&req("GET", "/api/commands", &ok, b"")).status, 200);
        let mut foreign = ok.clone();
        foreign.push(("Origin".into(), "https://evil.example".into()));
        assert_eq!(p.route(&req("POST", "/api/gate", &foreign, b"{}")).status, 403);
        let form = h(&[("Host", "127.0.0.1:4242"), ("Authorization", "Bearer t0k"), ("Content-Type", "text/plain")]);
        assert_eq!(p.route(&req("POST", "/api/gate", &form, b"{}")).status, 415);
        assert_eq!(p.route(&req("GET", "/api/gate", &ok, b"")).status, 405);
        assert_eq!(p.route(&req("POST", "/api/gate", &ok, b"[1]")).status, 400);
    }

    #[test]
    fn registry_drives_the_api() {
        let d = tempfile::tempdir().unwrap();
        let p = panel(d.path());
        let ok =
            h(&[("Host", "127.0.0.1:4242"), ("Authorization", "Bearer t0k"), ("Content-Type", "application/json")]);
        let r = p.route(&req("GET", "/api/commands", &ok, b""));
        let v: Value = serde_json::from_str(&r.body).unwrap();
        let names: Vec<&str> = v["commands"].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"scan") && names.contains(&"verify") && names.contains(&"gate"));
        for hidden in ["approve", "deny", "tools_pin", "run", "init"] {
            assert!(!names.contains(&hidden), "{hidden} must not be offered");
        }
        let r = p.route(&req("POST", "/api/approve", &ok, br#"{"protected": true}"#));
        assert_eq!(r.status, 403);
        assert!(r.body.contains("human-only"));
        assert_eq!(p.route(&req("POST", "/api/init", &ok, b"")).status, 404);
        assert_eq!(p.route(&req("POST", "/api/nope", &ok, b"")).status, 404);
        let r = p.route(&req("POST", "/api/gate", &ok, b""));
        let v: Value = serde_json::from_str(&r.body).unwrap();
        assert_eq!((r.status, v["exit_code"].as_i64()), (200, Some(2)), "no .adbox here: run error, like the CLI");
    }

    #[test]
    fn token_compare() {
        assert!(same("abc", "abc"));
        assert!(!same("abc", "abd"));
        assert!(!same("abc", "abcd"));
        assert_eq!(new_token().unwrap().len(), 64);
    }
}
