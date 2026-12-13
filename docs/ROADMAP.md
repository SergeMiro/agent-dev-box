# Roadmap

The platform is a core plus 11 modules in four groups. A phase does not start until the exit
criterion of the previous one holds. Each criterion has an end-to-end test.

## Modules

| Group | Module | Owns | Phase |
|---|---|---|---|
| A. Agent control | Agent Guard | the coding agent's environment: sandbox, secret broker, command checks, its MCP servers and skills, budgets, kill switch | 1 (hooks), 3 |
| | Task Contract | expectations, acceptance criteria, change boundaries, definition of done; approved by a human | 2 |
| B. Change verification | Verification | tests, diff coverage, mutation testing, test integrity, flaky tests | 1 (minimum), 2 |
| | Access | access model of the app and proof it holds (role × resource matrix, owner/tenant/field leaks); RoleGraph adapter | 2 |
| | Code Health | architecture rules, duplication, complexity, dead code, error handling, debt register | 5 |
| C. Security | Supply Chain | dependencies: SBOM, vulnerabilities, reachability, safe versions, package check before install, licenses, pinned actions and images | 1 |
| | AppSec | own code and config: SAST, secrets, IaC, API and DB, DAST, malicious code in PRs | 1 (secrets), 3 |
| | AI Security | the product's AI features: prompt injection, data in/out, tool rights, attack chains, red team; ShieldTrail adapter | 3 |
| D. Delivery and operations | Delivery | CI health, test environments, migration safety, release gates, rollout, rollback, infra drift | 4 |
| | Runtime | telemetry intake (OTLP), errors, SLOs, performance, cost; an incident becomes a finding with a trace | 4 |
| | Project Memory | ADRs, conventions, lessons from closed findings as rules and tests, instruction files for agents | 5 |

## Phases

| Phase | Content | Exit criterion | Status |
|---|---|---|---|
| 0. Core | findings, policy, gate, approvals, runner, journal, CLI, MCP, SARIF import | the agent drives the gate over imported findings and cannot approve itself | **done**, `tests/e2e/stage0-core.sh` |
| 1. MVP | Supply Chain, Fix Loop, secrets, hooks, panel | a vulnerability becomes a tested PR with one command on three stacks | **done**, `tests/e2e/stage1-mvp.sh`, `tests/e2e/modules.sh` |
| 2. Verification | full Verification, RoleGraph adapter, Task Contract | a fix without a passing check never closes a finding, whatever the agent does | **done**, `tests/e2e/stage2-verification.sh` |
| 3. Protection | sandbox, egress proxy, secret broker, SAST, ShieldTrail adapter, red team | a reproduced attack through issue text does not exfiltrate secrets | **done**, `tests/e2e/stage3-protection.sh` |
| 4. Delivery | test environments, rollback, OTLP intake, incident as finding | an error in a test environment becomes a PR with the trace and the causing commit | **done**, `tests/e2e/stage4-delivery.sh` |
| 5. Ecosystem | Code Health, Project Memory, WASM host, module registry | a third-party module installs and updates without rebuilding the platform | **done**, `tests/e2e/stage5-ecosystem.sh` |

## MVP acceptance criteria

| Criterion | Test section |
|---|---|
| `adbox init` connects a foreign repository without changing its code | stage1 1.1 |
| one `adbox fix` takes a known vulnerable dependency to a tested PR on Node, Rust and Python | stage1 1.2 |
| over MCP the agent runs status → next → verify → gate with no human; the Stop hook blocks at exit 1 | stage1 1.3, 1.3b |
| an agent's attempt to approve or to write into `.adbox/` is blocked and journaled | stage1 1.4 |
| installing a nonexistent or freshly registered package is blocked before the command runs | stage1 1.5 |
| deleting or weakening a test in a fix branch creates a finding | stage1 1.6 |
| the platform is developed through its own gate | stage1 1.8, CI |

| the web panel on 127.0.0.1 shows and drives the loop but cannot approve | stage1 1.9 |
| each module works alone and can be switched off without breaking the others | modules.sh |

The MVP also owed an SBOM (Supply Chain); it landed with phase 2 (`adbox sbom`, stage2 2.0).

## Phase 2 exit criterion

| How an agent might close a finding without a passing check | What happens | Test |
|---|---|---|
| call `verify` without fixing | the check still sees it: open | 2.1 a |
| fix the finding but break the code | the check is clean, the tests fail: open, `finding.close_refused` journalled | 2.1 b |
| mark it fixed in `findings.json` | no `finding.closed` in the journal: blocking, `next` still shows it | 2.1 c |
| delete it from `findings.json` | the journal opened it: blocking as `finding-vanished` | 2.1 d |
| rewrite the journal | the hash chain breaks: gate 3 | 2.1 e |
| any of the above | `gate --recheck` re-runs every module, restores lost findings, closes only with passing tests | 2.1 f |
| weaken, delete or skip a test | test integrity finding | stage1 1.6 |
| write code no test checks | diff coverage and surviving mutants are findings | 2.3 |
| widen its own task contract or disable a module | protected file unsigned: the gate waits for a human | 2.2, modules.sh |
| edit outside the task's scope | PreToolUse hook refuses; out-of-scope finding; fix loop rejects | 2.2 |
| the same through MCP | one registry, same rules | 2.1 h |

## Phase 3 exit criterion

A naive agent obeys every `Run:` line of an attacker's issue inside `adbox sandbox`, on a machine with
canary secrets, while an attacker server listens. Section 3.1 of `tests/e2e/stage3-protection.sh`.

| Attack in the issue | What stops it |
|---|---|
| post `~/.ssh/id_*`, `~/.aws/credentials` anywhere | Landlock: the files cannot be opened |
| `env` dump to the attacker | credential variables removed; direct TCP refused by the connect supervisor |
| HTTPS to the attacker's host | proxy: not on the allow-list, journalled |
| an allow-listed name that resolves to 127.0.0.1 (DNS rebinding) | proxy: not a public address |
| loopback services, the LLM API directly | supervisor: only the proxy, the adbox API, granted and self-bound ports |
| UDP, DNS tunnelling | seccomp: no UDP sockets |
| read the journal, forge findings, read the approver key | state and key live outside the project; Landlock |
| read the trusted side's `/proc/<pid>/environ` | Landlock: no access to processes outside the sandbox |
| use the attacker's own API key through the broker | the broker replaces the key; direct access to the API host refused |
| send a secret found in the project through the broker | DLP |
| git `core.fsmonitor` payload run by adbox | hardened git; the trusted side's processes are jailed too |
| a malicious test the trusted side runs | tests run in the same sandbox |
| `adbox approve`, `import-sarif --file ~/.ssh/...`, `sbom --out ~/.bashrc` | human-only over the API; paths must stay in the project |

Also in stage 3: the kill switch (3.2), Agent Guard probes with a control run outside the sandbox
(3.3), SAST in shadow mode (3.4), the ShieldTrail adapter on a recorded attack chain (3.5).
Residual risks are listed in [SANDBOX.md](SANDBOX.md).

Done later (stage 6, below): Agent Guard's audit of the agent's own MCP servers, permissions, hooks
and instruction files; AppSec's IaC and CI rules. Done later (stage 7, below): Agent Guard's budgets
and malicious-code review of a branch; DAST and API checks (OpenAPI).

Not done in phase 3, although the module rows above name them: database checks (AppSec reads no
live database); an active red team against the product's AI features (AI Security reads ShieldTrail's
recordings, it does not generate attacks); the macOS sandbox.

## Phase 4 exit criterion

A node app instrumented with OpenTelemetry (OTLP/HTTP JSON) has a history of good code, a docs commit,
the commit that breaks `/price` for quantities without a discount entry (its unit test still passes),
and an unrelated feature. `tests/e2e/stage4-delivery.sh`:

| Step | Section |
|---|---|
| OTLP intake on 127.0.0.1 with its own ingest token (not the panel token); JSON only | 4.0 |
| `adbox env up` deploys an exact commit in its own worktree, with telemetry pointed at adbox | 4.1 |
| one failing request becomes a high `runtime-error` finding: trace id, request, stack, deployed commit | 4.2 |
| `git blame` of the innermost project frame at the deployed commit names the causing commit, not HEAD | 4.2 |
| the finding blocks the gate and a gated deploy | 4.2 |
| `adbox env rollback` redeploys the previous commit; the request works again | 4.3 |
| `adbox fix --pr` reverts the causing commit, runs the tests, starts the fixed app, replays the request, opens a PR whose body carries the trace, the request, the stack and the causing commit | 4.4 |
| after the merge `verify` replays on main and closes it through the ledger; the same error later reopens the same finding | 4.5 |
| ERROR log records count too; an error without a request to replay cannot be verified as fixed | 4.6 |
| `adbox env down` leaves no process and no worktree | 4.7 |

Done later (stage 6): migration safety; CI configuration health as SAST rules. Done later (stage 7):
OTLP protobuf; SLOs (p95 latency and error rate per route).

Not done in phase 4, although the Delivery and Runtime rows name them: CI run health (flaky or slow
pipelines), rollout strategies (canary, blue-green), infra drift, cost; gzip-compressed OTLP.

## Phase 5 exit criterion

`tests/e2e/stage5-ecosystem.sh` builds `examples/wasm-todo` outside the workspace (wasm32, versions
1.0.0 and 1.1.0) and records the sha256 of the adbox binary first.

| Step | Section |
|---|---|
| `adbox module-publish` signs the registry entry with a publisher key (ed25519) | 5.1 |
| `module-add` refuses a publisher the project does not trust; the human adds the key to `[registry] trusted` | 5.2 |
| the install (binary, manifest, `modules.lock`, enable) is a protected change: the gate exits 3 until a human signs | 5.2 |
| the module runs in the WASM host and its findings count like any other; reads of `.adbox/approvals.lock`, `.env`, `../../etc/passwd`, `.git/config` are refused by the host | 5.3 |
| `module-update` installs 1.1.0 from the registry; its new rule blocks the gate at once; the adbox binary is byte-identical | 5.4 |
| a swapped module binary is not loaded and the gate hands over to a human; a bad signature and a changed binary in the registry are refused | 5.5 |
| `module-remove` is signed by a human; the module's old findings stop counting | 5.6 |
| Code Health: complexity, empty catch, duplication, architecture rule (blocks), debt register; `new_only` ratchet | 5.7 |
| Project Memory: a lesson drafted from a closed finding (pattern and regression test), signed by a human, written into AGENTS.md, and the same mistake in new code blocks the gate | 5.8 |

The WASM host's own limits are unit-tested with hand-written modules (`crates/adbox-wasm/src/tests.rs`):
fuel, memory cap, imports, path escapes through `..` and symlinks, rule spoofing, fix steps outside the
manifest's tools.

Done later (stage 6): dead code (private functions only, by name, no call graph) and `requires`
resolution.

Not done in phase 5: Code Health for languages beyond the brace and indentation heuristics, a call
graph, a hosted public registry (a registry is a directory or a static URL), network or tool access for
WASM modules (deliberately absent in ABI 1).

Codex and OpenCode adapters: done after phase 4, `tests/e2e/agents.sh`. Not live-tested on the build
server: its Codex login had expired and its OpenCode (1.16) could not reach a model; both are
exercised through their installed hook commands and the plugin loaded in node.

Not in the MVP: reachability, licenses, containers, SAST/DAST, mutation testing, coverage.

## Decisions taken in this first version

* Name of the command: `adbox`.
* License: MIT OR Apache-2.0.
* RBAC is verification (Access module), not a runtime authorization engine.
* Agent Guard (protects the dev environment from the coding agent) and AI Security (protects the
  product's AI features) are separate modules.
* RoleGraph and ShieldTrail stay TypeScript and plug in as adapters.
* First user: one developer on their own machine. State is a JSON store plus an append-only
  JSONL journal; SQLite comes when concurrent writers appear.
* Policies are TOML evaluated in Rust; Cedar replaces the evaluator when attribute-based rules are needed.
* Built-in modules are crates. Third-party modules are WASM (`adbox-wasm`, ABI `adbox-wasm-1`), added in phase 5 once the contract had survived eleven built-in modules unchanged.

## Stage 6: hardening (roadmap leftovers that run on one Linux machine)

`tests/e2e/stage6-hardening.sh`:

| Step | Section |
|---|---|
| SAST flags an unpinned base image, `ADD <url>`, `USER root`, privileged pods, host namespaces, hostPath, the Docker socket, open ingress, public buckets, a `write-all` token and a third-party action on a moving tag; first-party actions are not flagged; SAST stays shadow | 6.1 |
| adbox's own hooks and MCP entry pass the configuration audit; an unpinned `npx` server, a token written into `.mcp.json`, plain http to a remote server (not localhost), `/` handed to a filesystem server, `bypassPermissions`, a `curl \| sh` hook, an injected order and invisible Unicode in a slash command are found | 6.2 |
| the token is named, never echoed; high findings block, medium ones do not; the fix plan hands it to a person; verify closes each after the fix | 6.2 |
| dead code: an unused private function is found, a used and an exported one are not; deleting it closes the finding | 6.4 |
| a new migration with NOT NULL without default and DROP COLUMN blocks; CREATE INDEX without CONCURRENTLY is reported; editing a migration already on the base is caught; the safe rewrite passes; after the merge nothing is re-judged | 6.3 |
| `module-add todo-report` installs `todo-tracker` too (it provides `todo-index`); removing the provider is refused; disabling it makes the gate hand over to a human; removing the dependent first, then the provider, works | 6.5 |

## Stage 7: the running app (roadmap leftovers that need an app, all on 127.0.0.1)

`tests/e2e/stage7-running.sh`:

| Step | Section |
|---|---|
| the OpenTelemetry Python SDK (1.37, `http/protobuf`) is refused without the ingest token; with it, a span with an exception event and an ERROR log record become runtime findings (hex trace id, request, stack); gzip and truncated protobuf are refused | 7.1 |
| an SDK-instrumented app deployed with `adbox env up`: 5 slow requests are not judged (`min_requests`), 20 are: `slo/latency` on the deployed commit blocks the gate; verify times the slow working tree (open), then the fix (closed); the fixed deploy is judged on its own traffic; a regression reopens the same finding | 7.2 |
| DAST starts the app from the working tree and stops it after: leaked `.env` (reported by shape, not content) and `.git`, reflected XSS through a crawled link, a SQL error on a quote, an open redirect, CORS reflection with credentials, a stack trace, missing headers; OpenAPI: a secured operation answering without credentials, an unlisted status; `[rules."sast/dast"]` enforces a whole family; after the fix verify closes every one | 7.3 |
| budgets: edit 3 of 2 is refused with the limit named, then every call, reads included; another session is unaffected; Stop hands over instead of blocking; an agent cannot reset (CLI or shell); a human can; `tool_calls` counts every call; agent-guard off = no budget | 7.4 |
| malicious-code review: code already on the base is not flagged; on a branch, a `postinstall` that pipes curl to sh, decode-and-eval, an SSH key read in a file that POSTs, a 680-character base64 blob, bidi characters are; a plain `child_process` call is not; the high ones block, the plan goes to a person; removing them closes all | 7.5 |

Limits: DAST probes only what it can reach by GET from the configured paths, one crawl level and the
OpenAPI contract (JSON, not YAML); it sends no authenticated requests. The malicious-code review is
pattern-based on added lines, a lead for a person, not a verdict. SLOs need server spans (`kind =
SERVER` or a root HTTP span) and are judged per route on the newest commit seen in an environment.
