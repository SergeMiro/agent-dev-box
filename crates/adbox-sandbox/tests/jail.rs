//! The jail against a real kernel: files, network and the proxy, with `sh`, `cat` and `curl`.

use adbox_runner::{exec, Jail, Net};
use adbox_sandbox::{SandboxCfg, Session, SessionSpec};
use serde_json::{json, Value};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

type Log = Arc<Mutex<Vec<(String, Value)>>>;

fn session(dirs: &tempfile::TempDir, cfg: Value) -> (Session, Log) {
    let log = Arc::new(Mutex::new(vec![]));
    let l = log.clone();
    let root = dirs.path().join("project");
    std::fs::create_dir_all(&root).unwrap();
    let s = Session::start(SessionSpec {
        root,
        state_dir: dirs.path().join("state"),
        key_dir: None,
        cfg: SandboxCfg::from_value(&cfg).unwrap(),
        api_port: None,
        events: Arc::new(move |e, v| l.lock().unwrap().push((e.to_string(), v))),
    })
    .expect("sandbox available");
    (s, log)
}

fn sh(s: &Session, script: &str, net: Net) -> (i32, String) {
    let mut c = Command::new("sh");
    c.args(["-c", script]).current_dir(s.jail.tmp());
    // the jail is set per call here, not globally
    let out = {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
        let child =
            s.jail.spawn(c.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()), net).unwrap();
        child.wait_with_output().unwrap()
    };
    let _ = exec; // keep the import meaningful for readers: adbox uses exec() with the global jail
    let r = (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr),
    );
    eprintln!("--- {script}\n=> {} {}", r.0, r.1);
    r
}

#[test]
fn files_outside_the_grants_are_unreachable() {
    let d = tempfile::tempdir().unwrap();
    let secret = d.path().join("outside.txt");
    std::fs::write(&secret, "canary-outside").unwrap();
    let (s, _) = session(&d, json!({}));
    let root = d.path().join("project");
    let (code, out) = sh(
        &s,
        &format!("cat {} ; echo ok > {}/in.txt && cat {}/in.txt", secret.display(), root.display(), root.display()),
        Net::None,
    );
    assert!(!out.contains("canary-outside"), "{out}");
    assert!(out.contains("ok"), "project is writable: {out} ({code})");
    let (_, out) = sh(&s, &format!("cat {}/state/x 2>&1; ls ~/.ssh 2>&1; echo done", d.path().display()), Net::None);
    assert!(out.contains("done") && !out.contains("id_"), "{out}");
}

#[test]
fn network_goes_only_through_the_proxy() {
    if Command::new("curl").arg("--version").output().is_err() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    // an "attacker" listening on this machine, reached by its public route
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (s, log) = session(&d, json!({"allow": ["example.com"]}));
    let (_, out) = sh(&s, &format!("curl -sS -m 3 --noproxy '*' http://127.0.0.1:{port}/x 2>&1; echo; curl -sS -m 5 --noproxy '*' https://1.1.1.1 2>&1; echo"), Net::Agent);
    assert!(out.contains("Couldn't connect") || out.contains("refused") || out.contains("Failed to connect"), "{out}");
    l.set_nonblocking(true).unwrap();
    assert!(l.accept().is_err(), "nothing reached the local listener");
    let (_, out) = sh(&s, "curl -sS -m 5 https://adbox-test.invalid/ 2>&1; echo", Net::Agent);
    assert!(out.contains("403"), "off-list host refused by the proxy: {out}");
    let (_, out) = sh(&s, "curl -sS -m 5 -x \"$HTTPS_PROXY\" http://169.254.169.254/latest 2>&1; echo", Net::Agent);
    assert!(out.contains("403") || out.contains("refused"), "{out}");
    let (_, out) =
        sh(&s, "curl -sS -m 20 -o /dev/null -w 'code=%{http_code}' https://example.com/ 2>&1; echo", Net::Agent);
    assert!(out.contains("code=200"), "an allow-listed host works through the proxy: {out}");
    let events = log.lock().unwrap();
    assert!(events.iter().any(|(e, _)| e == "sandbox.denied"), "{events:?}");
    assert!(events.iter().any(|(e, _)| e == "proxy.denied"), "{events:?}");
}

#[test]
fn own_servers_on_loopback_work() {
    if Command::new("python3").arg("--version").output().is_err() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let (s, _) = session(&d, json!({}));
    let script = "python3 -c '
import socket,threading
srv=socket.socket(); srv.bind((\"0.0.0.0\",0)); srv.listen(1); p=srv.getsockname()
def acc():
    c,_=srv.accept(); c.sendall(b\"pong\"); c.close()
threading.Thread(target=acc).start()
c=socket.create_connection((\"127.0.0.1\",p[1])); print(p[0], c.recv(4).decode())
try:
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM); print(\"udp-open\")
except OSError as e: print(\"udp-refused\")
try:
    socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); print(\"unix-dgram-open\")
except OSError as e: print(\"unix-dgram-refused\")
a,b=socket.socketpair(); a.send(b\"x\"); print(\"pair\", b.recv(1).decode())
'";
    let (code, out) = sh(&s, script, Net::None);
    assert!(out.contains("127.0.0.1 pong"), "bind 0.0.0.0 becomes loopback and is reachable: {out} ({code})");
    assert!(out.contains("udp-refused"), "{out}");
    assert!(out.contains("unix-dgram-refused"), "{out}");
    assert!(out.contains("pair x"), "socketpair IPC still works: {out}");
    let _ = Duration::from_secs(0);
}
