//! Egress proxy and secret broker. The only way out of the sandbox.
//!
//! * `CONNECT host:port` and plain `http://` requests go out only to allow-listed hosts on allowed
//!   ports, and only when the host resolves to a public address (no DNS tricks onto the machine's own
//!   services). Hosts that a broker serves are refused here: an agent holding a key of its own (an
//!   attacker's) could otherwise send the code to the attacker's account through a "trusted" API.
//! * `/broker/<name>/<path>` is a plain-HTTP reverse endpoint. The agent's environment carries a
//!   placeholder key and a base URL pointing here; the broker forwards to the real upstream over TLS
//!   and sets the real credential header itself. The agent never holds the secret.
//! * Outbound bodies and headers the proxy can read (broker, plain HTTP) are checked for every known
//!   secret value (DLP). TLS inside `CONNECT` cannot be read; that is what the allow-list is for.
//!
//! Every refusal is reported through the event callback and ends in adbox's journal.

use crate::seccomp::Events;
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Broker {
    pub name: String,
    /// `https://api.anthropic.com`
    pub upstream: String,
    /// `x-api-key`, `authorization`
    pub header: String,
    /// The full header value, secret included (`Bearer sk-...`). Never leaves the trusted process
    /// except towards `upstream`.
    pub value: String,
}

#[derive(Clone)]
pub struct Egress {
    pub name: String,
    /// `host`, `*.host` or `host:port`. Without a port: 443 for CONNECT, 80 for plain HTTP.
    pub allow: Vec<String>,
    pub brokers: Vec<Broker>,
    /// Secret values that must not leave in a readable request.
    pub dlp: Vec<String>,
    /// Allow destinations that resolve to private, loopback or link-local addresses (off by default).
    pub allow_private: bool,
    pub events: Events,
    pub killed: Arc<AtomicBool>,
}

const MAX_HEAD: usize = 64 * 1024;
const MAX_BODY: usize = 32 * 1024 * 1024;

fn host_of(url: &str) -> Option<String> {
    let rest = url.split("://").nth(1)?;
    let auth = rest.split(['/', '?', '#']).next()?;
    let host = auth.rsplit('@').next()?;
    Some(split_host_port(host, 0).0)
}

pub fn split_host_port(s: &str, default: u16) -> (String, u16) {
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((h, p)) = rest.split_once(']') {
            return (h.to_ascii_lowercase(), p.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(default));
        }
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h.to_ascii_lowercase(), p.parse().unwrap_or(default)),
        _ => (s.to_ascii_lowercase(), default),
    }
}

impl Egress {
    /// Is `host:port` allowed? `default_port` is what a pattern without a port allows.
    pub fn allowed(&self, host: &str, port: u16, default_port: u16) -> Result<(), String> {
        if self.brokers.iter().any(|b| host_of(&b.upstream).as_deref() == Some(host)) {
            return Err(format!("{host} is reached only through the secret broker, never directly"));
        }
        for pat in &self.allow {
            let (ph, pp) = split_host_port(pat, default_port);
            let host_ok = match ph.strip_prefix("*.") {
                Some(suffix) => host.ends_with(&format!(".{suffix}")),
                None => ph == host,
            };
            if host_ok && pp == port {
                return Ok(());
            }
        }
        Err(format!("{host}:{port} is not on the {} allow-list", self.name))
    }

    fn deny(&self, s: &mut TcpStream, target: &str, reason: &str) {
        (self.events)("proxy.denied", json!({"proxy": self.name, "target": target, "reason": reason}));
        let body = format!("adbox egress proxy refused {target}: {reason}\n");
        let _ = write!(
            s,
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
    }

    fn dlp_hit(&self, data: &[u8]) -> bool {
        self.dlp.iter().filter(|s| s.len() >= 8).any(|s| memfind(data, s.as_bytes()))
            || self.brokers.iter().filter_map(|b| secret_part(&b.value)).any(|s| memfind(data, s.as_bytes()))
    }

    fn resolve_public(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        let addrs: Vec<SocketAddr> =
            (host, port).to_socket_addrs().map_err(|e| format!("cannot resolve {host}: {e}"))?.collect();
        if addrs.is_empty() {
            return Err(format!("{host} has no address"));
        }
        if !self.allow_private {
            if let Some(a) = addrs.iter().find(|a| !is_public(a.ip())) {
                return Err(format!("{host} resolves to {} (not a public address)", a.ip()));
            }
        }
        Ok(addrs)
    }
}

/// The secret inside a header value (`Bearer xyz` → `xyz`).
fn secret_part(v: &str) -> Option<String> {
    let s = v.rsplit(' ').next().unwrap_or(v).trim();
    (s.len() >= 8).then(|| s.to_string())
}

pub fn memfind(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !(v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_multicast()
                || v.octets()[0] == 100 && (v.octets()[1] & 0xc0) == 64 // 100.64/10 (CGNAT, tailscale)
                || v.octets()[0] == 0)
        }
        IpAddr::V6(v) => {
            if let Some(m) = v.to_ipv4_mapped() {
                return is_public(IpAddr::V4(m));
            }
            let s = v.segments()[0];
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s & 0xfe00) == 0xfc00
                || (s & 0xffc0) == 0xfe80)
        }
    }
}

struct Head {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
}

impl Head {
    fn get(&self, k: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str())
    }
}

fn read_head(r: &mut BufReader<TcpStream>) -> Result<Head> {
    let mut line = String::new();
    let mut total = 0;
    r.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let (method, target, version) = (
        parts.next().context("empty request")?.to_string(),
        parts.next().context("no target")?.to_string(),
        parts.next().unwrap_or("HTTP/1.1").to_string(),
    );
    let mut headers = vec![];
    loop {
        let mut h = String::new();
        let n = r.read_line(&mut h)?;
        total += n;
        if n == 0 || total > MAX_HEAD {
            bail!("request head too large or truncated");
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok(Head { method, target, version, headers })
}

fn read_body(r: &mut BufReader<TcpStream>, h: &Head) -> Result<Vec<u8>> {
    if h.get("transfer-encoding").is_some() {
        bail!("chunked request bodies are not supported through the proxy");
    }
    let n: usize = h.get("content-length").map(|v| v.parse()).transpose()?.unwrap_or(0);
    if n > MAX_BODY {
        bail!("request body over {MAX_BODY} bytes");
    }
    let mut b = vec![0; n];
    r.read_exact(&mut b)?;
    Ok(b)
}

fn pipe(a: TcpStream, b: TcpStream) {
    let (mut a2, mut b2) = (a.try_clone().unwrap(), b.try_clone().unwrap());
    let t = std::thread::spawn(move || {
        let (mut a, mut b) = (a, b);
        let _ = std::io::copy(&mut a, &mut b);
        let _ = b.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut b2, &mut a2);
    let _ = a2.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

fn connect_any(addrs: &[SocketAddr]) -> Result<TcpStream, String> {
    let mut last = String::new();
    for a in addrs {
        match TcpStream::connect_timeout(a, Duration::from_secs(10)) {
            Ok(s) => return Ok(s),
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!("upstream unreachable: {last}"))
}

impl Egress {
    fn handle(&self, s: TcpStream) -> Result<()> {
        s.set_read_timeout(Some(Duration::from_secs(60)))?;
        let mut out = s.try_clone()?;
        let mut r = BufReader::new(s);
        let h = read_head(&mut r)?;
        if self.killed.load(Ordering::SeqCst) {
            self.deny(&mut out, &h.target, "the session was killed");
            return Ok(());
        }
        if h.method == "CONNECT" {
            let (host, port) = split_host_port(&h.target, 443);
            if let Err(why) = self.allowed(&host, port, 443) {
                self.deny(&mut out, &h.target, &why);
                return Ok(());
            }
            let addrs = match self.resolve_public(&host, port) {
                Ok(a) => a,
                Err(why) => {
                    self.deny(&mut out, &h.target, &why);
                    return Ok(());
                }
            };
            let up = match connect_any(&addrs) {
                Ok(u) => u,
                Err(e) => {
                    let _ = write!(out, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n{e}\n");
                    return Ok(());
                }
            };
            out.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
            let mut up2 = up.try_clone()?;
            // bytes the client already sent after the head (TLS ClientHello)
            let buffered = r.buffer().to_vec();
            up2.write_all(&buffered)?;
            r.get_mut().set_read_timeout(None)?;
            up.set_read_timeout(None)?;
            pipe(r.into_inner(), up);
            return Ok(());
        }
        if let Some(rest) = h.target.strip_prefix("/broker/") {
            return self.broker(&mut r, &mut out, &h, rest);
        }
        if let Some(rest) = h.target.strip_prefix("http://") {
            let (auth, path) = rest.split_once('/').map(|(a, p)| (a, format!("/{p}"))).unwrap_or((rest, "/".into()));
            let (host, port) = split_host_port(auth, 80);
            if let Err(why) = self.allowed(&host, port, 80) {
                self.deny(&mut out, &h.target, &why);
                return Ok(());
            }
            let body = read_body(&mut r, &h)?;
            let mut raw = format!("{} {path} {}\r\n", h.method, h.version);
            for (k, v) in &h.headers {
                if !k.to_ascii_lowercase().starts_with("proxy-") && !k.eq_ignore_ascii_case("connection") {
                    raw.push_str(&format!("{k}: {v}\r\n"));
                }
            }
            raw.push_str("Connection: close\r\n\r\n");
            if self.dlp_hit(raw.as_bytes()) || self.dlp_hit(&body) {
                self.deny(&mut out, &h.target, "the request carries a known secret value (DLP)");
                return Ok(());
            }
            let addrs = match self.resolve_public(&host, port) {
                Ok(a) => a,
                Err(why) => {
                    self.deny(&mut out, &h.target, &why);
                    return Ok(());
                }
            };
            let mut up = connect_any(&addrs).map_err(anyhow::Error::msg)?;
            up.write_all(raw.as_bytes())?;
            up.write_all(&body)?;
            std::io::copy(&mut up, &mut out)?;
            return Ok(());
        }
        self.deny(&mut out, &h.target, "not a proxy request (use CONNECT, an absolute http:// URL or /broker/<name>/)");
        Ok(())
    }

    fn broker(&self, r: &mut BufReader<TcpStream>, out: &mut TcpStream, h: &Head, rest: &str) -> Result<()> {
        let (name, path) = rest.split_once('/').map(|(n, p)| (n, format!("/{p}"))).unwrap_or((rest, "/".into()));
        let Some(b) = self.brokers.iter().find(|b| b.name == name) else {
            self.deny(out, &h.target, &format!("no broker named {name}"));
            return Ok(());
        };
        let body = read_body(r, h)?;
        let headers: Vec<&(String, String)> = h
            .headers
            .iter()
            .filter(|(k, _)| {
                let k = k.to_ascii_lowercase();
                !(k == "host"
                    || k == "connection"
                    || k == "content-length"
                    || k == "accept-encoding"
                    || k.starts_with("proxy-")
                    || k == b.header.to_ascii_lowercase()
                    || k == "authorization"
                    || k == "x-api-key")
            })
            .collect();
        let probe: Vec<u8> =
            headers.iter().flat_map(|(k, v)| format!("{k}: {v}\n").into_bytes()).chain(path.bytes()).collect();
        if self.dlp_hit(&body) || self.dlp_hit(&probe) {
            self.deny(out, &format!("/broker/{name}{path}"), "the request carries a known secret value (DLP)");
            return Ok(());
        }
        let url = format!("{}{}", b.upstream.trim_end_matches('/'), path);
        let mut req = ureq::request(&h.method, &url).timeout(Duration::from_secs(600));
        for (k, v) in headers {
            req = req.set(k, v);
        }
        req = req.set(&b.header, &b.value);
        let resp = if body.is_empty() { req.call() } else { req.send_bytes(&body) };
        let resp = match resp {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => {
                let _ = write!(out, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nbroker {name}: {e}\n");
                return Ok(());
            }
        };
        (self.events)(
            "broker.used",
            json!({"broker": name, "method": h.method, "path": path, "status": resp.status()}),
        );
        write!(out, "HTTP/1.1 {} {}\r\n", resp.status(), resp.status_text())?;
        for k in resp.headers_names() {
            let lk = k.to_ascii_lowercase();
            if lk == "transfer-encoding" || lk == "content-length" || lk == "connection" {
                continue;
            }
            for v in resp.all(&k) {
                write!(out, "{k}: {v}\r\n")?;
            }
        }
        out.write_all(b"Connection: close\r\n\r\n")?;
        let mut rd = resp.into_reader();
        let mut buf = [0u8; 8192];
        loop {
            let n = rd.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            out.flush()?;
        }
        Ok(())
    }

    /// Listen on 127.0.0.1 (any free port), serve in background threads. Returns the port.
    pub fn start(self) -> Result<u16> {
        let l = TcpListener::bind("127.0.0.1:0")?;
        let port = l.local_addr()?.port();
        let me = Arc::new(self);
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let me = me.clone();
                std::thread::spawn(move || {
                    let _ = me.handle(s);
                });
            }
        });
        Ok(port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn egress(allow: &[&str]) -> Egress {
        Egress {
            name: "agent".into(),
            allow: allow.iter().map(|s| s.to_string()).collect(),
            brokers: vec![Broker {
                name: "anthropic".into(),
                upstream: "https://api.anthropic.com".into(),
                header: "x-api-key".into(),
                value: "sk-real-secret-123".into(),
            }],
            dlp: vec!["canary-value-xyz".into()],
            allow_private: false,
            events: Arc::new(|_, _| {}),
            killed: Arc::new(AtomicBool::new(false)),
        }
    }

    #[test]
    fn allow_list() {
        let e = egress(&["registry.npmjs.org", "*.crates.io", "example.org:8443"]);
        assert!(e.allowed("registry.npmjs.org", 443, 443).is_ok());
        assert!(e.allowed("registry.npmjs.org", 22, 443).is_err());
        assert!(e.allowed("static.crates.io", 443, 443).is_ok());
        assert!(e.allowed("crates.io.evil.com", 443, 443).is_err());
        assert!(e.allowed("example.org", 8443, 443).is_ok());
        let err = e.allowed("api.anthropic.com", 443, 443).unwrap_err();
        assert!(err.contains("broker"), "{err}");
    }

    #[test]
    fn dlp_and_addresses() {
        let e = egress(&[]);
        assert!(e.dlp_hit(b"x=canary-value-xyz"));
        assert!(e.dlp_hit(b"key sk-real-secret-123"));
        assert!(!e.dlp_hit(b"harmless"));
        assert!(!is_public("127.0.0.1".parse().unwrap()));
        assert!(!is_public("100.101.1.1".parse().unwrap()));
        assert!(!is_public("::ffff:10.0.0.1".parse().unwrap()));
        assert!(is_public("1.1.1.1".parse().unwrap()));
        assert_eq!(split_host_port("[::1]:80", 1), ("::1".into(), 80));
        assert_eq!(split_host_port("h", 443), ("h".into(), 443));
    }
}
