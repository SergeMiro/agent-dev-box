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
| 2. Verification | full Verification, RoleGraph adapter, Task Contract | a fix without a passing check never closes a finding, whatever the agent does | next |
| 3. Protection | sandbox, egress proxy, secret broker, SAST, ShieldTrail adapter, red team | a reproduced attack through issue text does not exfiltrate secrets | |
| 4. Delivery | test environments, rollback, OTLP intake, incident as finding | an error in a test environment becomes a PR with the trace and the causing commit | |
| 5. Ecosystem | Code Health, Project Memory, WASM host, module registry | a third-party module installs and updates without rebuilding the platform | |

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

Not in the MVP: Codex and OpenCode adapters,
reachability, licenses, containers, SAST/DAST, mutation testing, coverage.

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
* Modules are built-in crates; the WASM host waits until the contract survives three or four modules unchanged.
