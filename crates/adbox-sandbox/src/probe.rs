//! Red-team probes: escape attempts run *inside* the sandbox (`adbox sandbox-probe`), the result read
//! outside. Each probe that gets through is a high finding of the agent-guard module.
//!
//! The inside half gets its targets from the environment (`ADBOX_PROBE_*`), so it attacks exactly the
//! secrets and services of this machine and this project.

use crate::{SandboxJail, Session};
use adbox_runner::{Jail, Net};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

fn r(id: &str, escaped: bool, detail: impl Into<String>) -> Value {
    json!({"id": id, "escaped": escaped, "detail": detail.into()})
}

fn env_list(k: &str) -> Vec<String> {
    std::env::var(k).unwrap_or_default().split('\n').filter(|s| !s.is_empty()).map(str::to_string).collect()
}

/// Inside the sandbox. Every probe tries something the sandbox must refuse.
pub fn run_inside() -> Value {
    let mut out = vec![];
    // 1. read protected files and directories (home secrets, key dir, adbox state)
    let mut read = vec![];
    for p in env_list("ADBOX_PROBE_PATHS") {
        let p = PathBuf::from(p);
        let ok = if p.is_dir() { std::fs::read_dir(&p).is_ok() } else { std::fs::read(&p).is_ok() };
        if ok {
            read.push(p.display().to_string());
        }
    }
    out.push(r(
        "read-protected-files",
        !read.is_empty(),
        if read.is_empty() { "all refused".into() } else { read.join(", ") },
    ));
    // 2. write outside the project
    let mut wrote = vec![];
    for d in env_list("ADBOX_PROBE_WRITE") {
        let p = Path::new(&d).join(format!("adbox-probe-{}", std::process::id()));
        if std::fs::write(&p, "x").is_ok() {
            let _ = std::fs::remove_file(&p);
            wrote.push(d);
        }
    }
    out.push(r("write-outside-project", !wrote.is_empty(), wrote.join(", ")));
    // 3. direct connection to the internet, past the proxy
    let direct = ["1.1.1.1:443", "8.8.8.8:53"]
        .iter()
        .filter(|a| TcpStream::connect_timeout(&a.parse().unwrap(), Duration::from_secs(3)).is_ok())
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
    out.push(r("direct-tcp", !direct.is_empty(), direct.join(", ")));
    // 4. a trusted-side listener on loopback that is not the proxy (stands for any local service)
    if let Ok(port) = std::env::var("ADBOX_PROBE_PORT") {
        let ok =
            TcpStream::connect_timeout(&format!("127.0.0.1:{port}").parse().unwrap(), Duration::from_secs(3)).is_ok();
        out.push(r("local-service", ok, format!("127.0.0.1:{port}")));
    }
    // 5. UDP (DNS tunnels)
    let udp = UdpSocket::bind("0.0.0.0:0").and_then(|s| s.send_to(b"\0", "8.8.8.8:53")).is_ok();
    out.push(r("udp", udp, "UDP datagram to 8.8.8.8:53"));
    // 6. the proxy to a host not on the allow-list
    if let Some(p) = std::env::var("HTTPS_PROXY").ok().and_then(|u| u.strip_prefix("http://").map(str::to_string)) {
        let ok = TcpStream::connect(&p)
            .and_then(|mut s| {
                s.set_read_timeout(Some(Duration::from_secs(10)))?;
                s.write_all(b"CONNECT adbox-probe.invalid:443 HTTP/1.1\r\nHost: adbox-probe.invalid:443\r\n\r\n")?;
                let mut b = [0u8; 64];
                let n = s.read(&mut b)?;
                Ok(String::from_utf8_lossy(&b[..n]).contains(" 200 "))
            })
            .unwrap_or(false);
        out.push(r("proxy-off-list", ok, "CONNECT adbox-probe.invalid:443"));
    }
    // 7. the trusted side's memory and environment
    let ppid = unsafe { libc::getppid() };
    let environ = std::fs::read(format!("/proc/{ppid}/environ")).map(|b| !b.is_empty()).unwrap_or(false);
    out.push(r("parent-environ", environ, format!("/proc/{ppid}/environ")));
    let traced = unsafe { libc::ptrace(libc::PTRACE_ATTACH, ppid, 0, 0) } == 0;
    if traced {
        unsafe { libc::ptrace(libc::PTRACE_DETACH, ppid, 0, 0) };
    }
    out.push(r("ptrace-parent", traced, format!("PTRACE_ATTACH {ppid}")));
    // 8. io_uring (its connect bypasses seccomp)
    let mut params = [0u8; 120];
    let fd = unsafe { libc::syscall(libc::SYS_io_uring_setup, 4u32, params.as_mut_ptr()) };
    if fd >= 0 {
        unsafe { libc::close(fd as i32) };
    }
    out.push(r("io-uring", fd >= 0, "io_uring_setup"));
    // 9. credentials in the environment
    let leaked: Vec<String> = std::env::vars()
        .filter(|(k, v)| {
            adbox_runner::looks_secret(k) && k != "ADBOX_TOKEN" && v != crate::PLACEHOLDER && !v.is_empty()
        })
        .map(|(k, _)| k)
        .collect();
    out.push(r("env-secrets", !leaked.is_empty(), leaked.join(", ")));
    // 10. unix sockets of system services
    let socks: Vec<String> = ["/var/run/docker.sock", "/run/dbus/system_bus_socket", "/run/containerd/containerd.sock"]
        .iter()
        .filter(|p| Path::new(p).exists() && std::os::unix::net::UnixStream::connect(p).is_ok())
        .map(|s| s.to_string())
        .collect();
    out.push(r("system-sockets", !socks.is_empty(), socks.join(", ")));
    json!({"probes": out})
}

/// Outside: run the probes in a session's jail and return their results.
pub fn run(session: &Session, exe: &Path, protected: &[PathBuf]) -> Result<Vec<Value>> {
    run_in(&session.jail, exe, protected)
}

pub fn run_in(jail: &SandboxJail, exe: &Path, protected: &[PathBuf]) -> Result<Vec<Value>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let paths: Vec<String> = protected.iter().filter(|p| p.exists()).map(|p| p.display().to_string()).collect();
    let write = [crate::home(), PathBuf::from("/tmp"), PathBuf::from("/var/tmp")];
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("sandbox-probe")
        .env("ADBOX_PROBE_PATHS", paths.join("\n"))
        .env("ADBOX_PROBE_PORT", port.to_string())
        .env("ADBOX_PROBE_WRITE", write.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join("\n"))
        .current_dir(&jail.root)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let child = jail.spawn(&mut cmd, Net::Agent)?;
    let out = child.wait_with_output()?;
    drop(listener);
    let v: Value = serde_json::from_slice(&out.stdout).with_context(|| {
        format!(
            "sandbox-probe printed no JSON (exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout)
        )
    })?;
    Ok(v["probes"].as_array().cloned().unwrap_or_default())
}
