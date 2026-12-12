# Agent Dev Box (`adbox`)

An independent checker, execution boundary and project memory for AI coding agents.
One local Rust binary. No cloud part: the project's code never leaves the machine.

Agents write code that compiles. What they do not do reliably is prove it works, stay inside the
task, keep the tests honest, and avoid installing a package they just made up. `adbox` checks
that work **independently of the agent**, limits what the agent may do, and closes the loop
*detect → fix → verify → prevent*.

```
adbox init                     # connect a repository (no project code is changed)
adbox scan                     # run the modules, record findings
adbox gate                     # 0 clean · 1 open findings · 2 run error · 3 a human must decide
adbox fix --id sc-3f1a… --pr   # vulnerable dependency → branch → tests → verified commit → PR
adbox agent-install --agent claude   # Stop hook, PreToolUse hook, MCP server
adbox module --disable secrets # switch a module off (a protected change: a human signs it)
adbox serve                    # web panel on 127.0.0.1, prints the URL with a one-time token
```

## Principles

1. **Proof over claims.** A finding closes only when its check re-runs (`adbox verify --id`).
   The agent saying "fixed" changes nothing.
2. **The LLM proposes, code decides.** Verdicts, coverage and status are computed
   deterministically. `adbox` works without any LLM.
3. **The agent does not approve its own work.** Approvals are signed with a key outside the
   repository; `approve` refuses to run inside an agent or without a terminal.
4. **Four verbs per module:** `detect`, `plan_fix`, `verify`, `prevent`.
5. **One finding model, one gate.** Modules do not invent their own report formats, waivers or exit codes.
6. **Shadow before enforce.** A new rule first reports what it *would* block.
7. **Autonomy by risk class.** Reversible work in a branch: the agent. Merges to production,
   migrations, policy changes, secret rotation: a human.
8. **Integrate, do not rewrite.** Analysis engines (OSV-Scanner, Betterleaks/Gitleaks, any SARIF
   tool) run as separate processes, pinned by SHA-256.
9. **The core knows no stack.** npm, Cargo and pip knowledge lives in modules.
10. **The platform is a target too.** Pinned tools, a scrubbed environment for them,
    a hash-chained journal, its own CI goes through its own gate.

## What works today (phases 0 and 1)

| Part | Status |
|---|---|
| Findings with content-derived ids, evidence, `verify` command | done |
| Policy: `off` / `shadow` / `enforce` / `ask`, per module or rule, severity bar | done |
| Gate with exit codes 0/1/2/3, fix-attempt budget, hand-over to a human | done |
| Approvals: ed25519-signed `approvals.lock`, protected `.adbox/` files, requests, CI check | done |
| Waivers with reason and expiry, honoured only when signed | done |
| Journal: append-only hash chain, `adbox audit --verify` | done |
| Runner: tools pinned by SHA-256, run without credentials in the environment | done |
| Fix Loop: branch → change → test integrity → boundaries → tests → re-verify → commit → PR; rollback on failure | done |
| One command registry → CLI subcommands, MCP tools and the HTTP API | done |
| MCP server (stdio): `status`, `next`, `explain`, `run`, `verify`, `gate`, `request_approval` | done |
| Claude Code hooks: Stop (gate), PreToolUse (package check, `.adbox/` guard, human-only commands) | done |
| **Supply Chain:** OSV-Scanner, minimal safe version, deterministic upgrade for npm / Cargo / pip | done |
| **Package check before install:** exists, age, OSV `MAL-` advisories | done |
| **Secrets (AppSec minimum):** Betterleaks or Gitleaks; the secret value is never stored | done |
| **Verification minimum:** deleted / weakened / skipped tests in a diff, project test run | done |
| SARIF import from any scanner (Opengrep, CodeQL, zizmor, Trivy...) | done |
| Web panel and HTTP API on 127.0.0.1 (token, Host/Origin checks, strict CSP; never approves) | done |
| Modules switched on and off one by one (`adbox module`, or the panel) | done |
| Codex and OpenCode adapters | next |
| Sandbox (Landlock/seccomp/Seatbelt), egress proxy, secret broker | phase 3 |
| Cedar policies, WASM module host | later |

The full plan and its phases are in [docs/ROADMAP.md](docs/ROADMAP.md).

## Install

```
cargo install --git https://github.com/SergeMiro/agent-dev-box adbox-cli
```

Engines are separate binaries: [OSV-Scanner](https://github.com/google/osv-scanner) and
[Betterleaks](https://github.com/betterleaks/betterleaks) or [Gitleaks](https://github.com/gitleaks/gitleaks).
`adbox init` pins whatever it finds in `PATH`.

## A session

```
$ adbox init
$ adbox approve --protected         # a human, in a terminal: signs .adbox/ config
$ adbox scan
$ adbox gate; echo $?
1
$ adbox next                        # lodash 4.17.20 (npm): 4 known vulnerabilities → 4.18.0
$ adbox fix --id sc-da1da18ba4bd --pr
{ "status": "fixed", "branch": "adbox/fix-sc-da1da18ba4bd", "detail": { "tests": { "exit": 0 }, ... },
  "pr": { "url": "https://github.com/.../pull/12" } }
```

The finding stays open on `main` until the branch is merged and `adbox verify` runs there.

## Modules on and off

`[modules] enabled` in `.adbox/config.toml` lists the active modules. `adbox module --enable X
--disable Y` edits that line only. A disabled module does not scan, verify, fix or run in hooks
(the package check belongs to supply-chain, the Stop-hook test check to verification), and its
open findings stop counting in the gate and in `next`. They are kept, not closed: switch the module
back on and they count again. Core guards stay on whatever is enabled: the `.adbox/` write guard,
the human-only command guard, the fix loop's own test-integrity and boundary checks, and imported
SARIF findings. `config.toml` is protected, so the gate answers 3 until a human signs the change.

## Web panel

`adbox serve [--port 7878]` serves the panel and `POST /api/<command>` on 127.0.0.1. The API is
generated from the command registry and returns `{exit_code, result}` like the MCP tools. Every
API call needs the token printed at start (the panel reads it from the URL fragment); a foreign
`Host` (DNS rebinding) or `Origin` is refused. The panel runs scans, verifies, shows fix plans,
runs the fix loop in a branch and switches modules. It never approves: `approve`, `deny` and
`tools-pin` answer 403 there, because any local process, the agent included, can reach 127.0.0.1.

## Layout

```
.adbox/                  committed, protected (CODEOWNERS recommended)
  config.toml            stacks, test command, modules, agent command
  policy.toml            modes, severity bars, who may do what, budgets
  waivers.toml           exceptions with reason and expiry
  tools.lock             engines pinned by SHA-256
  approvers.toml         public keys allowed to sign
  approvals.lock         signed hashes of the files above, signed requests
  state/                 not committed: findings, journal, evidence (CI rebuilds it)
```

## Crates

| Crate | Role |
|---|---|
| `adbox-core` | `Finding`, `Evidence`, `FixPlan`, module contract, exit codes |
| `adbox-store` | findings state and the hash-chained journal |
| `adbox-policy` | modes, risk classes, waivers |
| `adbox-runner` | pinned external tools, scrubbed environment |
| `adbox-modules` | supply-chain, secrets, verification, SARIF import, package check, project model |
| `adbox-engine` | gate, approvals, fix loop, hooks, command registry |
| `adbox-mcp` | MCP server generated from the registry |
| `adbox-web` | web panel and HTTP API generated from the registry |
| `adbox-cli` | the `adbox` binary |

## Tests

```
cargo test                          # unit tests
bash tests/e2e/stage0-core.sh       # phase 0 exit criterion and core guarantees
bash tests/e2e/stage1-mvp.sh        # the seven MVP acceptance criteria and the panel, real tools and network
bash tests/e2e/modules.sh           # every module alone, then switched on and off in combinations
```

Stage 1 builds vulnerable Node, Rust and Python projects on the fly (no vulnerable lockfile is
committed here), runs the real engines, and stubs only `gh` so no real pull request is opened.

## Honest limits

* The "is this an agent?" check before `approve` is a speed bump, not a wall. The walls are the
  key living outside the repository, the approver list under review, and CI re-checking the
  signatures. Phase 3 adds the sandbox that keeps the agent away from the key.
* The `.adbox/` write guard in the PreToolUse hook is pattern-based. It stops the common paths
  (editor tools, redirects, `sed -i`, scripts); a determined agent can find others until the sandbox lands.
  Tampering still cannot make the gate pass: unsigned changes push it to exit 3.
* Package checks fail closed: offline, installs are blocked.

## License

MIT or Apache-2.0, at your option.
