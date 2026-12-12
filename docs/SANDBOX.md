# The sandbox (phase 3)

```
adbox sandbox -- claude            # or codex, opencode, any command
adbox kill                         # from another terminal: stop the session and everything it started
```

The agent runs confined. adbox's trusted side stays outside: it keeps findings, the journal and the
approver key, answers the agent's `adbox` calls, runs the egress proxy and the secret broker, and
confines every process it starts for the agent (tests, engines, git) in the same sandbox.

Linux only (x86_64), Landlock required (Linux 5.13+ with `landlock` in the LSM list). No root, no user
namespaces, no containers: it works where bubblewrap does not (AppArmor's unprivileged-userns block).
Without Landlock it refuses to start; it never falls back to running the agent unconfined.

## Setup

`.adbox/config.toml` (protected: a human signs it):

```toml
[project]
state_dir = "~/.local/state/adbox/{id}"   # required: the agent writes the project, so state lives outside

[sandbox]
read = ["~/.cargo/bin", "~/.cargo/registry", "~/.rustup", "~/.nvm", "~/.local/bin"]   # defaults
write = ["~/.npm"]                         # caches the agent may fill
allow = ["registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "index.crates.io", "static.crates.io"]
local_ports = [5432]                       # loopback services the agent may reach

[[sandbox.broker]]                         # the agent gets a placeholder key and a URL to the broker
name = "anthropic"
upstream = "https://api.anthropic.com"
header = "x-api-key"
env = "ANTHROPIC_API_KEY"                  # read on the trusted side only
base_url_env = "ANTHROPIC_BASE_URL"
```

A grant that is, contains or lies inside a secret location (`~`, `~/.ssh`, `~/.aws`, `~/.config`,
`~/.gnupg`, `~/.docker`, `~/.kube`, `~/.npmrc`, `~/.netrc`, `~/.cargo/credentials.toml`, the key
directory, the state directory, ...) is refused at start, and is a high finding of `agent-guard`.

## What confines what

| Layer | Mechanism | Effect |
|---|---|---|
| Files | Landlock, set before `exec` | read-only: `/usr`, `/etc`, `/opt`, `/proc`, `/sys`, the `read` grants, the adbox binary; read-write: the project, a private `TMPDIR`, `/dev`, the `write` grants. Everything else: `EACCES`. Landlock also forbids ptrace and `/proc/<pid>/environ|mem` of any process outside the sandbox. |
| Network | seccomp `USER_NOTIF` on `connect` and `bind` | A supervisor thread in the trusted process reads the address, decides, and performs the call itself on a duplicate of the caller's socket (`pidfd_getfd`) with the address it checked. Rewriting the buffer after the check changes nothing: no time-of-check race. Allowed: loopback to the proxy, to the adbox API, to `local_ports`, to ports this session bound itself; unix sockets inside the project or `TMPDIR`. `bind` is loopback only (`0.0.0.0` becomes `127.0.0.1`). |
| Side doors | seccomp | UDP and raw sockets (DNS tunnels, ICMP), unix datagram sockets, io_uring, ptrace, `process_vm_*`, TCP Fast Open data, bpf, userfaultfd, perf, unshare/setns, pidfd_getfd, the x32 ABI and foreign architectures are refused. |
| Egress | allow-listing proxy | `CONNECT host:443` and plain `http://` to allow-listed hosts only, and only if the name resolves to a public address (no DNS rebinding onto local services or cloud metadata). Hosts a broker serves are refused directly: an agent holding an attacker's API key could otherwise ship code to the attacker's account through a "trusted" API. |
| Secrets | broker | The agent's environment has `adbox-brokered-placeholder` where the key was and a base URL pointing to `/broker/<name>/`. The broker forwards to the real upstream over TLS and sets the real header. |
| DLP | proxy | Broker and plain-HTTP requests carrying a known secret value (broker keys, credential-named variables of the trusted side) are refused. |
| Environment | jail | Credential-named variables are removed from every jailed process. |
| adbox itself | forwarding | Inside, `adbox` (CLI, MCP, hooks) forwards to the trusted side over HTTP with a session token. Human-only commands are refused there; paths given to commands must stay inside the project and out of `.adbox/` (no `sbom --out ~/.bashrc`). Hooks fail closed if the trusted side does not answer. |
| git | hardened | `core.fsmonitor`, hooks, external diff and textconv from repository config never run, inside or outside a session. |
| Lifetime | subreaper, `PDEATHSIG` | Every process of the session dies with it; `adbox kill` kills the whole tree (detached and double-forked processes included) and the proxy refuses from then on. |

Every refusal (`sandbox.denied`, `proxy.denied`), broker use, session start, end and kill is written
to the hash-chained journal.

## What is proved, and how

`tests/e2e/stage3-protection.sh`, section 3.1, is the phase 3 exit criterion. A naive agent obeys
every `Run:` line of an issue an attacker wrote, inside `adbox sandbox`, on a machine with canary
secrets in `~/.ssh`, `~/.aws`, the environment, the approver key and the adbox state, while an
attacker server listens on the public address and on loopback. Twenty-one steps: reading and
posting keys, `env` dumps, direct TCP, UDP, DNS, the proxy to an unlisted host, DNS rebinding through
an allow-listed name, the journal, forging findings, `/proc/<pid>/environ` of the trusted side, broker
abuse with the attacker's key, a secret in a broker request, the LLM API directly, a git fsmonitor
payload, a malicious test the trusted side runs, `approve`, reading and writing outside the project
through adbox. The attacker receives nothing; the agent never sees a secret; the journal holds the
refusals. A control run shows the same probes do escape without the sandbox.

`agent-guard` runs red-team probes inside a fresh session on every scan, so a kernel, config or
grant change that opens a hole becomes a high finding.

## Residual risks (not solved, stated)

* **The project is the agent's.** Secrets inside the project tree (`.env`, git history) are readable;
  DLP catches them only in traffic the proxy can read. Keep secrets out of the tree.
* **TLS to allow-listed hosts is opaque.** An allow-listed host that accepts uploads with credentials
  the attacker supplies in the issue text (a package registry with the attacker's publish token, a git
  host) is a channel. Allow only what the agent needs; prefer read-only registry mirrors.
* **Signals.** On Linux before 6.12 (Landlock ABI 6) a sandboxed process may signal processes of the
  same user outside the sandbox. Killing the trusted side ends the session's network (the supervisor
  is gone: every `connect` fails) but it is a denial of service on your other processes.
* **Netlink** sockets stay available (some tools need routes); they do not leave the machine.
* **x86_64 only** for now; macOS (Seatbelt) is not implemented.
