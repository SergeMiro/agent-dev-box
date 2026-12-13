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
adbox agent-install --agent claude   # Stop hook, PreToolUse hook, MCP server (also: codex, opencode)
adbox gate --recheck           # re-run every module first: trust no stored state
adbox task-new --id T-1 --title "..."   # draft a task contract; a human fills it in and signs
adbox task-start --id T-1      # its acceptance checks and scope become the definition of done
adbox sbom                     # CycloneDX 1.5 (or --format spdx) of every locked package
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

## What works today (phases 0 to 5)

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
| **SBOM:** CycloneDX 1.5 or SPDX 2.3 through the pinned OSV-Scanner | done |
| **A finding closes only with a passing check:** its own re-check *and* the project tests; every close is journalled; the gate distrusts a state the journal does not back; `gate --recheck` trusts no state | done |
| **Task Contract:** human-signed acceptance criteria run as commands, change scope enforced in the hook, the fix loop and the gate | done |
| **Verification, full:** diff coverage (LCOV), mutation of changed lines (guard removal, operator flips), flaky tests; a check that cannot run is a finding | done |
| **Access:** RoleGraph adapter (role × endpoint, owner / tenant / field leaks), re-checked by RoleGraph's own repro | done |
| SARIF import from any scanner (Opengrep, CodeQL, zizmor, Trivy...) | done |
| Web panel and HTTP API on 127.0.0.1 (token, Host/Origin checks, strict CSP; never approves) | done |
| Modules switched on and off one by one (`adbox module`, or the panel) | done |
| **Sandbox:** `adbox sandbox -- <agent>`: Landlock files, seccomp network with an outside supervisor, adbox stays outside ([docs/SANDBOX.md](docs/SANDBOX.md)) | done (Linux x86_64) |
| **Egress proxy and secret broker:** allow-list, no DNS rebinding, placeholder keys, DLP, every refusal journalled | done |
| **Kill switch:** `adbox kill` stops a session and every process it started | done |
| **Agent Guard:** red-team escape probes inside the sandbox on every scan | done |
| **SAST:** opengrep, pinned, no network, bundled rules plus signed project rules, shadow by default | done |
| **AI Security:** ShieldTrail adapter (completed attack chains, alerts, policy regressions on replay) | done |
| **Test environments:** `adbox env up/down/status/rollback`, one worktree per deployed commit, optional release gate | done |
| **Runtime:** OTLP/HTTP intake (JSON or protobuf); an error becomes a finding with trace, request, stack and the causing commit (`git blame` at the deployed commit); fix = revert, verified by replaying the request | done |
| **SAST for infrastructure and CI:** Dockerfile, Kubernetes, Compose, Terraform, GitHub Actions (unpinned actions, write-all tokens, script injection) | done |
| **Agent Guard, configuration audit:** the agent's own MCP servers (unpinned `npx`/`uvx`, plain http, inline secrets, whole-disk access), permissions and hooks (bypass mode, `curl \| sh`), instruction files (hidden Unicode, injected orders, exfiltration) | done |
| **Migration safety:** changed migrations since the base: drops, renames, type changes, NOT NULL without default, locking indexes, edited applied migrations | done |
| **Code Health, dead code:** private functions nothing else mentions | done |
| **DAST and API checks:** the app started from the working tree on 127.0.0.1 and probed: leaked `.env`/`.git`, reflected XSS, SQL errors, open redirects, CORS reflection, stack traces, missing headers; OpenAPI (JSON) operations that answer without the declared credentials or with unlisted statuses | done |
| **Runtime SLOs:** p95 latency and error rate per route from server spans, judged on the commit an environment runs; verify times the working tree itself | done |
| **Agent Guard, budgets:** tool calls, edits, commands and minutes per agent session (`policy.toml [budget]`); past a limit every call is refused and the Stop hook hands over; only a human resets | done |
| **Agent Guard, malicious-code review:** lines a branch adds: install scripts reaching the network, decode-and-execute, credential reads next to network sends, encoded blobs, Trojan Source | done |
| **Module `requires`:** dependencies installed from the registry, removal refused while needed, an unmet requirement stops the gate | done |
| **Codex and OpenCode adapters:** same guard and gate; Codex via `.codex/hooks.json` + MCP in `.codex/config.toml`, OpenCode via a plugin (`tool.execute.before`, `session.idle`) + MCP in `opencode.json` | done |
| macOS sandbox (Seatbelt) | later |
| **WASM module host:** third-party modules in wasmi with fuel and memory limits, reads limited to the approved manifest, no network or processes | done |
| **Module registry:** `module-publish` (publisher-signed), `module-search/add/update/remove`; trusted publishers and every install signed by a human | done |
| **Code Health:** complexity, long functions, duplication, swallowed errors, architecture rules (`[[code-health.forbid]]`), debt register, `new_only` ratchet | done |
| **Project Memory:** conventions, ADR index, lessons from closed findings as patterns and regression tests, a block in AGENTS.md / CLAUDE.md (`adbox memory --write`) | done |
| Cedar policies | later |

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

## The exit criterion of phase 2

*A fix without a passing check never closes a finding, whatever the agent does.* Closing goes through
one function. It needs the finding's own check to come back clean and the project tests to pass
(`[verification] require_tests_to_close`, on by default), and it writes `finding.closed` to the
hash-chained journal. The gate compares `findings.json` with the journal: a finding marked fixed
without a journalled check, or one the journal opened that disappeared from the state, blocks. A
rewritten journal breaks the chain and hands the gate to a human. `adbox gate --recheck` re-runs
every module and restores lost findings from the journal; CI starts from an empty state anyway.
`tests/e2e/stage2-verification.sh` section 2.1 tries each of these as an agent would.

## The exit criterion of phase 3

*A reproduced attack through issue text does not exfiltrate secrets.* `adbox sandbox -- <agent>`
runs the agent under Landlock and a seccomp filter whose `connect`/`bind` are performed by a
supervisor outside the sandbox; the only way out is an allow-listing proxy, API keys live in a
broker, and adbox itself (state, journal, key) stays outside, reached over a token-protected local API.
`tests/e2e/stage3-protection.sh` makes a naive agent obey an attacker's issue on a machine full of
canary secrets with an attacker server listening: nothing arrives, the agent never sees a secret,
every attempt is journalled. How it works and what it does not cover: [docs/SANDBOX.md](docs/SANDBOX.md).

## The exit criterion of phase 4

*An error in a test environment becomes a PR with the trace and the causing commit.*

```
$ adbox serve &                      # OTLP intake on 127.0.0.1, ingest token in state/ingest.token
$ adbox env up                       # deploys HEAD in its own worktree, OTEL_* set for the app
$ curl 127.0.0.1:<port>/price?qty=3  # 500
$ adbox next                         # TypeError in src/price.js:4, caused by "pricing: volume discounts"
$ adbox fix --id ru-... --pr         # revert, tests, replay of GET /price?qty=3 on the fix, PR with the trace
$ adbox env rollback                 # meanwhile, the previous deploy
```

`[delivery.envs.<name>]` in `config.toml` says how to start the app (`start`, `ready`, `setup`).
`tests/e2e/stage4-delivery.sh` runs it end to end on a real node app.

## The exit criterion of phase 5

*A third-party module installs and updates without rebuilding the platform.*

```
$ cargo build --release --target wasm32-unknown-unknown          # in the module's own repo
$ adbox module-publish --wasm todo.wasm --index ./registry          # publisher signs the entry
# a human: [registry] url = "...", trusted = ["<publisher key>"] in .adbox/config.toml
$ adbox module-add --id todo-tracker                                # exit 3: a human reviews and signs
$ adbox module-update                                               # newer signed version, same adbox binary
```

A module is a WebAssembly binary speaking ABI `adbox-wasm-1` (see `crates/adbox-wasm/src/lib.rs`):
it exports `adbox_alloc` and `adbox_call`, answers `manifest`, `detect`, `plan_fix`, `prevent` with
JSON, and reads project files only through the host. `examples/wasm-todo` is a complete module.

## Code Health and Project Memory

`code-health` reads source files as text: complexity and length per function, duplicated blocks,
empty `catch` / `except: pass`, imports that break a `[[code-health.forbid]]` rule, and TODO / FIXME
markers as a debt register. It reports in shadow mode except architecture rules; `new_only = true`
limits it to files changed since `[project] base`, so old code does not block new work.

`project-memory` keeps `.adbox/memory/conventions.md`, the ADRs in `docs/adr/` and the lessons in
`.adbox/memory/lessons.toml` in one block of AGENTS.md / CLAUDE.md. `adbox memory-learn --id <finding>
--pattern <regex> --test "<cmd>"` drafts a lesson from a finding; a human signs it; from then on the
pattern in code or a failing test blocks the gate.

## Codex and OpenCode

`adbox agent-install --agent codex` writes `.codex/hooks.json` (Codex reads the Claude Code hook format)
and adds the MCP server to `.codex/config.toml`, keeping what is there. Codex runs a project's hooks
only when the project is trusted and a human has reviewed the hooks (`/hooks`); adbox does not mark
its own hooks as trusted. `apply_patch` is checked file by file, including `*** Move to:` targets.

`adbox agent-install --agent opencode` writes `.opencode/plugins/adbox.js` and adds the MCP server to
`opencode.json`. The plugin passes every tool call to `adbox hook pre-tool-use` (a denial throws, so the
tool does not run; if adbox cannot answer, the call is blocked too), and when the session goes idle it
runs `adbox hook stop`: a failing gate is sent back to the session as its next prompt.

`tests/e2e/agents.sh` runs the installed hook commands with each agent's payloads and loads the
OpenCode plugin in node. `OPENCODE_LIVE=1` adds a real OpenCode session.

## Task contracts

`.adbox/tasks/<id>.toml` holds the goal, acceptance criteria (each with a `check` command), the
change scope (`allow` / `deny` globs) and the definition of done (`tests`, `diff_coverage`,
`mutation`, `flaky_runs`). Contracts are protected files: an agent may draft one with `task-new`,
but `task-start` refuses until a human signs it, and editing it later sends the gate to 3. While a
task runs, failing criteria and changed files outside the scope are findings, the PreToolUse hook
refuses edits outside the scope, and the fix loop rejects changes that leave it. A criterion with
no command is `ask`: a human confirms it. An agent may stop a task only when the gate passes.

## Deeper verification

Configured in `[verification]` or raised by the active contract (`done`), never lowered by it:

* `diff_coverage_min = 80`: share of changed lines the tests execute. LCOV comes from the stack's
  tool (`node --test --experimental-test-coverage`, `coverage.py`, `cargo llvm-cov`) or from
  `coverage_command` (`{lcov}` is replaced with the output path).
* `mutation = true`: each changed line is broken once (a guard removed, a comparison or boolean
  flipped) and the tests run; a mutant nobody notices is a finding. Each run is time-boxed, killed
  as a process group, and files are restored even after a crash (`mutation-pending.json`).
* `flaky_runs = 3`: the suite runs that many times; different answers on the same code is a finding.

## Access (RoleGraph)

[RoleGraph](https://github.com/SergeMiro/rolegraph) signs in as every role of a Next.js app and
proves who can call what. The `access` module reads its `rolegraph/state.json`, can run
`[access] refresh = [["ci"]]` first, and re-checks a finding with `rolegraph verify --id`, so the
leak is closed by RoleGraph replaying the request, not by anyone's word.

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
| `adbox-runner` | pinned external tools, scrubbed environment, the jail hook, hardened git |
| `adbox-wasm` | WASM host for third-party modules (ABI `adbox-wasm-1`) |
| `adbox-sandbox` | Landlock, seccomp with the connect supervisor, egress proxy, secret broker, probes, kill switch |
| `adbox-modules` | supply-chain, secrets, verification, task-contract, access, agent-guard, sast, ai-security, SARIF import, package check |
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
bash tests/e2e/stage2-verification.sh   # phase 2: exit criterion, contracts, coverage, mutation, RoleGraph
bash tests/e2e/stage3-protection.sh     # phase 3: the attack through issue text, kill switch, probes, SAST, ShieldTrail
bash tests/e2e/agents.sh                # Claude Code, Codex and OpenCode adapters
bash tests/e2e/stage5-ecosystem.sh      # phase 5: WASM module install/update without a rebuild, code health, memory
bash tests/e2e/stage4-delivery.sh       # phase 4: runtime error in a test environment → PR with trace and causing commit
bash tests/e2e/stage6-hardening.sh      # IaC/CI rules, agent config audit, migration safety, dead code, module requires
bash tests/e2e/stage7-running.sh        # OTLP protobuf (real OTel SDK), SLOs, DAST/API, agent budgets, malicious-code review
```

`cargo test -p adbox-sandbox` also runs the jail against the real kernel (files, network, the proxy).

Stage 1 builds vulnerable Node, Rust and Python projects on the fly (no vulnerable lockfile is
committed here), runs the real engines, and stubs only `gh` so no real pull request is opened.

## Honest limits

* The "is this an agent?" check before `approve` is a speed bump, not a wall. The walls are the
  key living outside the repository, the approver list under review, and CI re-checking the
  signatures. Under `adbox sandbox` the agent cannot read the key at all.
* The `.adbox/` write guard in the PreToolUse hook is pattern-based. It stops the common paths
  (editor tools, redirects, `sed -i`, scripts); a determined agent can find others (`.adbox/` is in
  the project, which the agent writes even in the sandbox). Tampering still cannot make the gate
  pass: unsigned changes push it to exit 3.
* Package checks fail closed: offline, installs are blocked.
* The journal's hash chain has no secret: an agent that rewrites the journal *and* recomputes every
  hash defeats the local comparison. `gate --recheck` and CI (which starts from an empty state)
  do not depend on it; under `adbox sandbox` the state lives outside the agent's reach.
* The sandbox's own limits (secrets inside the project, uploads to allow-listed hosts, signals
  before Linux 6.12) are listed in [docs/SANDBOX.md](docs/SANDBOX.md#residual-risks-not-solved-stated).
* Mutation operators are textual (one per changed line). They catch untested guards and comparisons,
  not every semantic gap; `cargo-mutants`, Stryker or mutmut can be added through SARIF.

## License

MIT or Apache-2.0, at your option.
