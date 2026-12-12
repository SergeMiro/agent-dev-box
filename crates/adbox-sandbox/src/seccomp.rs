//! seccomp: the network a sandboxed tree may use, decided outside it.
//!
//! The filter sends every `connect()` and `bind()` to a supervisor thread in the trusted process
//! (`SECCOMP_RET_USER_NOTIF`). The supervisor copies the address out of the caller's memory, decides,
//! and when it allows the call it performs it itself on a duplicate of the caller's socket
//! (`pidfd_getfd`) with the address it checked. The caller can rewrite its buffer after the check as
//! much as it likes: the kernel never reads it again, so there is no check-then-use race.
//!
//! The rest of the filter closes the side doors: UDP and raw sockets (DNS tunnels, ICMP), unix
//! datagram sockets (they send to an address without connect), io_uring
//! (its connect bypasses seccomp), ptrace and process_vm_*, TCP Fast Open data on sendto/sendmsg,
//! bpf, userfaultfd, perf, unshare/setns, pidfd_getfd, the x32 ABI and any other architecture.

use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[cfg(not(target_arch = "x86_64"))]
compile_error!("the adbox sandbox filter is written for x86_64 syscall numbers");

const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
const X32_BIT: u32 = 0x4000_0000;

mod nr {
    pub const SOCKET: u32 = 41;
    pub const CONNECT: u32 = 42;
    pub const SENDTO: u32 = 44;
    pub const SENDMSG: u32 = 46;
    pub const BIND: u32 = 49;
    pub const PTRACE: u32 = 101;
    pub const UNSHARE: u32 = 272;
    pub const PERF_EVENT_OPEN: u32 = 298;
    pub const SENDMMSG: u32 = 307;
    pub const SETNS: u32 = 308;
    pub const PROCESS_VM_READV: u32 = 310;
    pub const PROCESS_VM_WRITEV: u32 = 311;
    pub const BPF: u32 = 321;
    pub const USERFAULTFD: u32 = 323;
    pub const IO_URING_SETUP: u32 = 425;
    pub const IO_URING_ENTER: u32 = 426;
    pub const IO_URING_REGISTER: u32 = 427;
    pub const PIDFD_GETFD: u32 = 438;
}

const RET_ALLOW: u32 = 0x7fff_0000;
const RET_USER_NOTIF: u32 = 0x7fc0_0000;
const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const MSG_FASTOPEN: u32 = 0x2000_0000;

// BPF opcodes
const LD_W_ABS: u16 = 0x20;
const JEQ_K: u16 = 0x15;
const JGE_K: u16 = 0x35;
const JSET_K: u16 = 0x45;
const AND_K: u16 = 0x54;
const RET_K: u16 = 0x06;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
pub struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const fn arg(i: u32) -> u32 {
    16 + 8 * i
}

#[derive(Clone, Copy, PartialEq)]
enum L {
    Allow,
    Notif,
    Eperm,
    Eacces,
    Eaf,
    Kill,
    Enosys,
    Sock,
    Unix,
    Inet,
    Send3,
    Send2,
    Next,
}

enum I {
    Ld(u32),
    And(u32),
    Jeq(u32, L, L),
    Jge(u32, L, L),
    Jset(u32, L, L),
    Ret(u32),
    Mark(L),
}

/// The filter program. Pure data, built in the parent before fork.
pub fn program() -> Vec<SockFilter> {
    use L::*;
    let deny_eperm = [
        nr::PTRACE,
        nr::PROCESS_VM_READV,
        nr::PROCESS_VM_WRITEV,
        nr::IO_URING_SETUP,
        nr::IO_URING_ENTER,
        nr::IO_URING_REGISTER,
        nr::BPF,
        nr::USERFAULTFD,
        nr::PERF_EVENT_OPEN,
        nr::UNSHARE,
        nr::SETNS,
        nr::PIDFD_GETFD,
    ];
    let mut p = vec![
        I::Ld(4),
        I::Jeq(AUDIT_ARCH_X86_64, Next, Kill),
        I::Mark(Next),
        I::Ld(0),
        I::Jge(X32_BIT, Enosys, Next),
        I::Mark(Next),
        I::Jeq(nr::CONNECT, Notif, Next),
        I::Mark(Next),
        I::Jeq(nr::BIND, Notif, Next),
        I::Mark(Next),
        I::Jeq(nr::SOCKET, Sock, Next),
        I::Mark(Next),
        I::Jeq(nr::SENDTO, Send3, Next),
        I::Mark(Next),
        I::Jeq(nr::SENDMMSG, Send3, Next),
        I::Mark(Next),
        I::Jeq(nr::SENDMSG, Send2, Next),
        I::Mark(Next),
    ];
    for n in deny_eperm {
        p.push(I::Jeq(n, Eperm, Next));
        p.push(I::Mark(Next));
    }
    p.push(I::Ret(RET_ALLOW));
    // socket(domain, type, proto): unix and netlink as they are; inet/inet6 only as streams
    p.extend([
        I::Mark(Sock),
        I::Ld(arg(0)),
        I::Jeq(libc::AF_UNIX as u32, Unix, Next),
        I::Mark(Next),
        I::Jeq(libc::AF_NETLINK as u32, Allow, Next),
        I::Mark(Next),
        I::Jeq(libc::AF_INET as u32, Inet, Next),
        I::Mark(Next),
        I::Jeq(libc::AF_INET6 as u32, Inet, Eaf),
        // unix datagrams can be sent to an address without connect(), past the supervisor
        I::Mark(Unix),
        I::Ld(arg(1)),
        I::And(0xf),
        I::Jeq(libc::SOCK_DGRAM as u32, Eacces, Allow),
        I::Mark(Inet),
        I::Ld(arg(1)),
        I::And(0xf),
        I::Jeq(libc::SOCK_STREAM as u32, Allow, Eacces),
        I::Mark(Send3),
        I::Ld(arg(3)),
        I::Jset(MSG_FASTOPEN, Eperm, Allow),
        I::Mark(Send2),
        I::Ld(arg(2)),
        I::Jset(MSG_FASTOPEN, Eperm, Allow),
        I::Mark(Allow),
        I::Ret(RET_ALLOW),
        I::Mark(Notif),
        I::Ret(RET_USER_NOTIF),
        I::Mark(Eperm),
        I::Ret(RET_ERRNO | libc::EPERM as u32),
        I::Mark(Eacces),
        I::Ret(RET_ERRNO | libc::EACCES as u32),
        I::Mark(Eaf),
        I::Ret(RET_ERRNO | libc::EAFNOSUPPORT as u32),
        I::Mark(Enosys),
        I::Ret(RET_ERRNO | libc::ENOSYS as u32),
        I::Mark(Kill),
        I::Ret(RET_KILL_PROCESS),
    ]);
    assemble(&p)
}

/// Resolve labels. `Next` always means the instruction right after the jump; other labels resolve to
/// the first `Mark` of that label after the jump (all jumps go forward, as BPF requires).
fn assemble(p: &[I]) -> Vec<SockFilter> {
    // index of each real instruction
    let mut pos = vec![0usize; p.len() + 1];
    let mut n = 0;
    for (i, ins) in p.iter().enumerate() {
        pos[i] = n;
        if !matches!(ins, I::Mark(_)) {
            n += 1;
        }
    }
    pos[p.len()] = n;
    let target = |from: usize, l: L| -> u8 {
        if l == L::Next {
            return 0;
        }
        let at = (from + 1..p.len()).find(|&j| matches!(p[j], I::Mark(m) if m == l)).expect("label");
        let off = pos[at] - pos[from] - 1;
        u8::try_from(off).expect("bpf jump too far")
    };
    let mut out = vec![];
    for (i, ins) in p.iter().enumerate() {
        let f = |code, k, jt, jf| SockFilter { code, jt, jf, k };
        match *ins {
            I::Ld(off) => out.push(f(LD_W_ABS, off, 0, 0)),
            I::And(k) => out.push(f(AND_K, k, 0, 0)),
            I::Ret(k) => out.push(f(RET_K, k, 0, 0)),
            I::Jeq(k, t, e) => out.push(f(JEQ_K, k, target(i, t), target(i, e))),
            I::Jge(k, t, e) => out.push(f(JGE_K, k, target(i, t), target(i, e))),
            I::Jset(k, t, e) => out.push(f(JSET_K, k, target(i, t), target(i, e))),
            I::Mark(_) => {}
        }
    }
    out
}

const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
const FILTER_FLAG_NEW_LISTENER: libc::c_ulong = 1 << 3;

/// In the child: install the filter, return the listener fd (or -1). Async-signal-safe.
pub fn install(prog: &SockFprog) -> i32 {
    unsafe { libc::syscall(libc::SYS_seccomp, SECCOMP_SET_MODE_FILTER, FILTER_FLAG_NEW_LISTENER, prog) as i32 }
}

pub fn fprog(f: &[SockFilter]) -> SockFprog {
    SockFprog { len: f.len() as u16, filter: f.as_ptr() }
}

/// In the child: pass `fd` over the unix socket `sock` (SCM_RIGHTS). Async-signal-safe.
pub fn send_fd(sock: RawFd, fd: RawFd) -> bool {
    unsafe {
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
        let mut cbuf = [0u64; 4]; // CMSG_SPACE(sizeof(int)) = 24 on x86_64, aligned
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as usize;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(4) as usize;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<i32>(), fd);
        libc::sendmsg(sock, &msg, 0) == 1
    }
}

pub fn recv_fd(sock: RawFd) -> Result<OwnedFd> {
    unsafe {
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
        let mut cbuf = [0u64; 4];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as usize;
        if libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) != 1 {
            bail!("the sandboxed child did not hand over its seccomp listener: {}", std::io::Error::last_os_error());
        }
        let c = libc::CMSG_FIRSTHDR(&msg);
        if c.is_null() || (*c).cmsg_type != libc::SCM_RIGHTS {
            bail!("no seccomp listener received");
        }
        Ok(OwnedFd::from_raw_fd(std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<i32>())))
    }
}

// ---------- supervisor ----------

#[repr(C)]
#[derive(Default)]
struct SeccompData {
    nr: i32,
    arch: u32,
    ip: u64,
    args: [u64; 6],
}

#[repr(C)]
#[derive(Default)]
struct Notif {
    id: u64,
    pid: u32,
    flags: u32,
    data: SeccompData,
}

#[repr(C)]
#[derive(Default)]
struct NotifResp {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

const IOCTL_RECV: libc::c_ulong = 0xc050_2100;
const IOCTL_SEND: libc::c_ulong = 0xc018_2101;
const IOCTL_ID_VALID: libc::c_ulong = 0x4008_2102;
const FLAG_CONTINUE: u32 = 1;

/// Who the sandboxed tree may talk to.
#[derive(Clone)]
pub struct NetPolicy {
    /// Loopback ports always reachable (the egress proxy, the adbox API, configured local services).
    pub ports: BTreeSet<u16>,
    /// Loopback ports bound by processes of this session (their own test servers); shared.
    pub bound: Arc<Mutex<BTreeSet<u16>>>,
    /// Directories whose unix sockets may be connected to (project, private tmp).
    pub unix_dirs: Vec<PathBuf>,
}

pub type Events = Arc<dyn Fn(&str, Value) + Send + Sync>;

enum Verdict {
    /// The supervisor performed the call; this is its result (0 or -errno).
    Done(i32),
    Continue,
    Deny(i32, String),
}

fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_loopback(),
        IpAddr::V6(v) => v.is_loopback() || v.to_ipv4_mapped().is_some_and(|m| m.is_loopback()),
    }
}

fn parse_inet(b: &[u8]) -> Option<SocketAddr> {
    let fam = u16::from_ne_bytes([*b.first()?, *b.get(1)?]) as i32;
    let port = u16::from_be_bytes([*b.get(2)?, *b.get(3)?]);
    match fam {
        libc::AF_INET if b.len() >= 8 => Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(b[4], b[5], b[6], b[7])), port)),
        libc::AF_INET6 if b.len() >= 24 => {
            let o: [u8; 16] = b[8..24].try_into().ok()?;
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(o)), port))
        }
        _ => None,
    }
}

fn sockaddr_bytes(a: &SocketAddr) -> Vec<u8> {
    match a {
        SocketAddr::V4(v) => {
            let mut b = vec![0u8; 16];
            b[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
            b[2..4].copy_from_slice(&v.port().to_be_bytes());
            b[4..8].copy_from_slice(&v.ip().octets());
            b
        }
        SocketAddr::V6(v) => {
            let mut b = vec![0u8; 28];
            b[0..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
            b[2..4].copy_from_slice(&v.port().to_be_bytes());
            b[8..24].copy_from_slice(&v.ip().octets());
            b[24..28].copy_from_slice(&v.scope_id().to_ne_bytes());
            b
        }
    }
}

fn unix_path_bytes(p: &std::path::Path) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let s = p.as_os_str().as_bytes();
    if s.len() >= 108 {
        return None;
    }
    let mut b = vec![0u8; 2 + s.len() + 1];
    b[0..2].copy_from_slice(&(libc::AF_UNIX as u16).to_ne_bytes());
    b[2..2 + s.len()].copy_from_slice(s);
    Some(b)
}

fn tgid(tid: u32) -> Option<u32> {
    let s = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    s.lines().find_map(|l| l.strip_prefix("Tgid:")).and_then(|v| v.trim().parse().ok())
}

fn read_mem(pid: u32, addr: u64, len: usize) -> Option<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let f = std::fs::File::open(format!("/proc/{pid}/mem")).ok()?;
    let mut b = vec![0u8; len];
    f.read_exact_at(&mut b, addr).ok()?;
    Some(b)
}

fn exe_of(pid: u32) -> String {
    std::fs::read_link(format!("/proc/{pid}/exe")).map(|p| p.display().to_string()).unwrap_or_default()
}

/// Perform `connect`/`bind` on the caller's socket from here, with an address we checked.
fn act_on(pid: u32, fd: u64, nr_: u32, addr: &[u8]) -> (i32, Option<OwnedFd>) {
    unsafe {
        let pidfd = libc::syscall(libc::SYS_pidfd_open, pid, 0u32) as i32;
        if pidfd < 0 {
            return (-std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM), None);
        }
        let pidfd = OwnedFd::from_raw_fd(pidfd);
        let sfd = libc::syscall(libc::SYS_pidfd_getfd, std::os::fd::AsRawFd::as_raw_fd(&pidfd), fd as i32, 0u32) as i32;
        if sfd < 0 {
            return (-std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM), None);
        }
        let sfd = OwnedFd::from_raw_fd(sfd);
        let raw = std::os::fd::AsRawFd::as_raw_fd(&sfd);
        let r = if nr_ == nr::CONNECT {
            libc::connect(raw, addr.as_ptr().cast(), addr.len() as u32)
        } else {
            libc::bind(raw, addr.as_ptr().cast(), addr.len() as u32)
        };
        if r < 0 {
            (-std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM), Some(sfd))
        } else {
            (0, Some(sfd))
        }
    }
}

fn local_port(fd: &OwnedFd) -> Option<u16> {
    unsafe {
        let mut ss: libc::sockaddr_storage = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as u32;
        if libc::getsockname(
            std::os::fd::AsRawFd::as_raw_fd(fd),
            (&mut ss as *mut libc::sockaddr_storage).cast(),
            &mut len,
        ) != 0
        {
            return None;
        }
        let b = std::slice::from_raw_parts((&ss as *const libc::sockaddr_storage).cast::<u8>(), len as usize);
        parse_inet(b).map(|a| a.port())
    }
}

fn decide(n: &Notif, policy: &NetPolicy) -> (Verdict, Value) {
    let nr_ = n.data.nr as u32;
    let call = if nr_ == nr::CONNECT { "connect" } else { "bind" };
    let len = (n.data.args[2] as usize).min(128);
    let Some(pid) = tgid(n.pid) else { return (Verdict::Deny(libc::EPERM, "caller gone".into()), Value::Null) };
    let Some(buf) = read_mem(pid, n.data.args[1], len.max(2)) else {
        return (Verdict::Deny(libc::EFAULT, "unreadable address".into()), Value::Null);
    };
    let fam = u16::from_ne_bytes([buf[0], buf[1]]) as i32;
    let ctx = |extra: Value| json!({"call": call, "pid": pid, "exe": exe_of(pid), "target": extra});
    match fam {
        libc::AF_INET | libc::AF_INET6 => {
            let Some(addr) = parse_inet(&buf[..len.min(buf.len())]) else {
                return (Verdict::Deny(libc::EINVAL, "bad address".into()), ctx(Value::Null));
            };
            let info = ctx(json!(addr.to_string()));
            if nr_ == nr::BIND {
                // servers bind loopback only; "any address" becomes loopback, so nothing listens outside
                let ip = match addr.ip() {
                    IpAddr::V4(v) if v.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(v) if v.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
                    ip => ip,
                };
                if !is_loopback(ip) {
                    return (
                        Verdict::Deny(libc::EACCES, format!("bind to {ip}: only loopback inside the sandbox")),
                        info,
                    );
                }
                let a = SocketAddr::new(ip, addr.port());
                let (r, sock) = act_on(pid, n.data.args[0], nr_, &sockaddr_bytes(&a));
                if r == 0 {
                    if let Some(p) = sock.as_ref().and_then(local_port) {
                        policy.bound.lock().unwrap().insert(p);
                    }
                }
                return (Verdict::Done(r), info);
            }
            if !is_loopback(addr.ip()) {
                return (
                    Verdict::Deny(
                        libc::ECONNREFUSED,
                        "direct connection: traffic leaves only through the egress proxy".into(),
                    ),
                    info,
                );
            }
            let ok = policy.ports.contains(&addr.port()) || policy.bound.lock().unwrap().contains(&addr.port());
            if !ok {
                return (
                    Verdict::Deny(
                        libc::ECONNREFUSED,
                        format!(
                            "loopback port {} is not the proxy, the adbox API or a port this session bound",
                            addr.port()
                        ),
                    ),
                    info,
                );
            }
            let (r, _) = act_on(pid, n.data.args[0], nr_, &sockaddr_bytes(&addr));
            (Verdict::Done(r), info)
        }
        libc::AF_UNIX => {
            if nr_ == nr::BIND {
                // Landlock decides where a socket file may be created; abstract names reach nothing outside
                return (Verdict::Continue, Value::Null);
            }
            let raw = &buf[2..len.min(buf.len())];
            if raw.first().is_none_or(|b| *b == 0) {
                return (
                    Verdict::Deny(libc::ECONNREFUSED, "abstract unix socket outside the sandbox".into()),
                    ctx(json!("@")),
                );
            }
            let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
            let p = PathBuf::from(std::ffi::OsStr::from_bytes_ext(&raw[..end]));
            let p = if p.is_absolute() {
                p
            } else {
                match std::fs::read_link(format!("/proc/{pid}/cwd")) {
                    Ok(cwd) => cwd.join(p),
                    Err(_) => return (Verdict::Deny(libc::EPERM, "no cwd".into()), Value::Null),
                }
            };
            let info = ctx(json!(p.display().to_string()));
            let Ok(real) = std::fs::canonicalize(&p) else {
                return (Verdict::Done(-libc::ENOENT), Value::Null);
            };
            if !policy.unix_dirs.iter().any(|d| real.starts_with(d)) {
                return (
                    Verdict::Deny(libc::EACCES, format!("unix socket {} is outside the project", real.display())),
                    info,
                );
            }
            match unix_path_bytes(&real) {
                Some(b) => (Verdict::Done(act_on(pid, n.data.args[0], nr_, &b).0), Value::Null),
                None => (Verdict::Deny(libc::ENAMETOOLONG, "socket path too long".into()), info),
            }
        }
        // netlink and the rest: no route out of the machine
        _ => (Verdict::Continue, Value::Null),
    }
}

trait FromBytesExt {
    fn from_bytes_ext(b: &[u8]) -> &std::ffi::OsStr;
}
impl FromBytesExt for std::ffi::OsStr {
    fn from_bytes_ext(b: &[u8]) -> &std::ffi::OsStr {
        std::os::unix::ffi::OsStrExt::from_bytes(b)
    }
}

/// Serve one sandboxed tree's notifications until every process in it is gone.
pub fn supervise(listener: OwnedFd, policy: NetPolicy, events: Events) {
    let fd = std::os::fd::AsRawFd::as_raw_fd(&listener);
    loop {
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let r = unsafe { libc::poll(&mut pfd, 1, 1000) };
        if r < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        if r == 0 {
            continue;
        }
        if pfd.revents & libc::POLLIN == 0 {
            return; // POLLHUP: no process uses the filter any more
        }
        let mut n = Notif::default();
        if unsafe { libc::ioctl(fd, IOCTL_RECV, &mut n) } < 0 {
            continue; // the caller died between poll and recv
        }
        let (verdict, info) = decide(&n, &policy);
        let mut resp = NotifResp { id: n.id, ..Default::default() };
        // the pid we read memory of must still be the caller
        if unsafe { libc::ioctl(fd, IOCTL_ID_VALID, &n.id) } < 0 {
            continue;
        }
        match verdict {
            Verdict::Done(r) => resp.error = r.min(0),
            Verdict::Continue => resp.flags = FLAG_CONTINUE,
            Verdict::Deny(errno, reason) => {
                resp.error = -errno;
                events("sandbox.denied", json!({"what": info, "reason": reason}));
            }
        }
        unsafe { libc::ioctl(fd, IOCTL_SEND, &resp) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_assembles() {
        let p = program();
        assert!(p.len() > 30 && p.len() < 100, "{}", p.len());
        assert_eq!(p.last().map(|f| f.k), Some(RET_KILL_PROCESS));
    }

    #[test]
    fn inet_parsing() {
        let a: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(parse_inet(&sockaddr_bytes(&a)), Some(a));
        let b: SocketAddr = "[::ffff:127.0.0.1]:1".parse().unwrap();
        assert!(is_loopback(parse_inet(&sockaddr_bytes(&b)).unwrap().ip()));
        assert!(!is_loopback("10.0.0.1".parse().unwrap()));
    }
}
