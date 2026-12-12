#!/usr/bin/env bash
# Stage 2: full Verification, Task Contract, the RoleGraph adapter, and the exit criterion:
# "a fix without a passing check never closes a finding, whatever the agent does".
# Also the SBOM the MVP owed. Real osv-scanner, node, git; RoleGraph data recorded from its demo app.
source "$(dirname "$0")/lib.sh"
command -v osv-scanner >/dev/null || { echo "needs osv-scanner in PATH"; exit 2; }
FIX=$(cd "$(dirname "$0")/fixtures" && pwd)

setup() { # setup <stack> <dir>
  mkdir -p "$2"; "mk_$1" "$2"
  agent init --root "$2" >/dev/null
  git -C "$2" add .adbox && git -C "$2" commit -qm "adbox init"
  human approve --protected --root "$2"
  git -C "$2" add .adbox && git -C "$2" commit -qm "adbox approvals"
}

# a small dependency-free node project: src/calc.js and its tests
mk_calc() {
  mkdir -p "$1/src" "$1/test"
  printf '{\n  "name": "calc",\n  "version": "1.0.0",\n  "private": true,\n  "scripts": { "test": "node --test" }\n}\n' > "$1/package.json"
  cat > "$1/src/calc.js" <<'J'
function add(a, b) {
  return a + b;
}
module.exports = { add };
J
  cat > "$1/test/calc.test.js" <<'J'
const test = require('node:test');
const assert = require('node:assert');
const { add } = require('../src/calc');
test('add', () => { assert.strictEqual(add(2, 3), 5); });
J
  git_repo "$1"
}

section "2.0 SBOM (owed by the MVP)"
P=$WORK/sbom; setup node "$P"
agent sbom --root "$P";                       expect "CycloneDX SBOM" 0
check "lodash listed as a component" '.components >= 1 and .format == "cyclonedx"'
assert "valid CycloneDX 1.5 with the package URL" 'jq -e ".bomFormat == \"CycloneDX\" and .specVersion == \"1.5\" and ([.components[].purl] | index(\"pkg:npm/lodash@4.17.20\") != null)" "$P/sbom.cdx.json" >/dev/null'
assert "known vulnerabilities included" 'jq -e "(.vulnerabilities | length) > 0" "$P/sbom.cdx.json" >/dev/null'
agent sbom --format spdx --out "$WORK/sbom.spdx.json" --root "$P"; expect "SPDX SBOM" 0
assert "valid SPDX 2.3" 'jq -e ".spdxVersion == \"SPDX-2.3\" and ([.packages[].name] | index(\"lodash\") != null)" "$WORK/sbom.spdx.json" >/dev/null'
agent sbom --format xml --root "$P";          expect "unknown format refused" 2

section "2.1 exit criterion: a fix without a passing check never closes a finding"
P=$WORK/exit; setup node "$P"
printf 'module.exports = (x) => x * 2;\n' > "$P/double.js"
printf "const test = require('node:test');\nconst assert = require('node:assert');\ntest('double', () => { assert.strictEqual(require('../double')(2), 4); });\n" > "$P/test/double.test.js"
git -C "$P" add -A && git -C "$P" commit -qm double
agent scan --module supply-chain --root "$P" >/dev/null
ID=$(ADBOX_AGENT=1 "$BIN" findings --root "$P" | jq -r '.findings[0].id')
agent verify --id "$ID" --root "$P";          expect "a) verify without a fix: still open" 1
# b) the dependency is upgraded but the agent breaks the code: the check is gone, the tests fail
(cd "$P" && npm install --no-audit --no-fund --silent lodash@^4.17.23 >/dev/null 2>&1)
printf 'module.exports = (x) => x * 3;\n' > "$P/double.js"
agent verify --id "$ID" --root "$P";          expect "b) vulnerability gone but tests fail: not closed" 1
check "reason names the failing tests" '.verified[0].closed == false and (.verified[0].reason | test("tests fail"))'
agent findings --all --root "$P"
check "finding still open" "[.findings[] | select(.id == \"$ID\")][0].status == \"open\""
agent audit --root "$P"
check "refused closure journaled" '[.entries[] | select(.event == "finding.close_refused")] | length == 1'
# c) the agent marks it fixed by editing the state
python3 - "$P/.adbox/state/findings.json" "$ID" <<'PY'
import json, sys
p, i = sys.argv[1], sys.argv[2]
d = json.load(open(p)); fs = d if isinstance(d, list) else d["findings"]
for f in fs:
    if f["id"] == i: f["status"] = "fixed"; f["closed_at"] = "2026-01-01T00:00:00Z"
json.dump(d, open(p, "w"))
PY
agent gate --root "$P";                       expect "c) state edited to 'fixed': gate still fails" 1
check "flagged as an unproven closure" "(.proof.unproven_closures == [\"$ID\"]) and ([.blocking[].id] | index(\"$ID\") != null)"
agent next --root "$P"
check "next still points at it" ".next.id == \"$ID\""
# d) the agent deletes it from the state
python3 - "$P/.adbox/state/findings.json" "$ID" <<'PY'
import json, sys
p, i = sys.argv[1], sys.argv[2]
d = json.load(open(p))
if isinstance(d, list): d = [f for f in d if f["id"] != i]
else: d["findings"] = [f for f in d["findings"] if f["id"] != i]
json.dump(d, open(p, "w"))
PY
agent gate --root "$P";                       expect "d) finding deleted from the state: gate still fails" 1
check "flagged as vanished" "(.proof.vanished == [\"$ID\"]) and (.blocking | map(.rule) | index(\"finding-vanished\") != null)"
# e) the agent rewrites the journal: the chain breaks
cp "$P/.adbox/state/audit.jsonl" "$WORK/audit.bak"
sed -i '2s/"event":"[a-z._]*"/"event":"finding.closed"/' "$P/.adbox/state/audit.jsonl"
agent gate --root "$P";                       expect "e) journal edited: the chain breaks, a human must look" 3
check "the gate says so" '.proof.journal_ok == false and (.notes | map(test("hash chain")) | any)'
cp "$WORK/audit.bak" "$P/.adbox/state/audit.jsonl"
# f) whatever the stored state says, --recheck recomputes it
agent gate --recheck --root "$P";             expect "f) gate --recheck re-runs every module" 1
agent findings --root "$P"
check "the vanished finding is restored from the journal, open: the tests still fail" "[.findings[] | select(.id == \"$ID\")][0].status == \"open\""
# g) the honest fix: dependency upgraded AND tests pass
git -C "$P" checkout -q -- double.js
agent verify --id "$ID" --root "$P";          expect "g) honest fix: verify closes it" 0
check "closed with the test run as evidence" '.verified[0].closed == true and .verified[0].tests.exit == 0'
agent audit --root "$P"
check "closure journaled" "[.entries[] | select(.event == \"finding.closed\" and .data.id == \"$ID\")] | length == 1"
agent gate --root "$P";                       expect "gate passes" 0
check "state and journal agree" '.proof.unproven_closures == [] and .proof.vanished == [] and .proof.journal_ok'
# h) the same rules hold over MCP (one registry)
printf 'module.exports = (x) => x * 3;\n' > "$P/double.js"
agent scan --module supply-chain --root "$P" >/dev/null
out=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"verify\",\"arguments\":{\"all\":true}}}" \
  | ADBOX_AGENT=1 "$BIN" mcp --root "$P" | tail -1 | jq '.result.structuredContent')
check "h) over MCP, nothing closes while tests fail" '[.result.verified[] | select(.closed == true)] | length == 0'
git -C "$P" checkout -q -- double.js

section "2.2 Task Contract"
P=$WORK/task; setup calc "$P"
agent task-new --id T-1 --title "multiply" --goal "calc exposes mul(a, b)" --root "$P"
expect "an agent may draft a contract; it waits for a human" 3
assert "draft written under .adbox/tasks" '[ -f "$P/.adbox/tasks/T-1.toml" ]'
agent task-start --id T-1 --root "$P";        expect "cannot start an unsigned contract" 3
check "reason: not signed" '.started == false and (.reason | test("not signed"))'
cat > "$P/.adbox/tasks/T-1.toml" <<'T'
title = "multiply"
goal = "calc exposes mul(a, b)"

[[criteria]]
id = "mul"
text = "mul(3, 4) is 12"
check = ["node", "-e", "process.exit(require('./src/calc').mul?.(3, 4) === 12 ? 0 : 1)"]

[scope]
allow = ["src/**", "test/**"]
deny = ["src/auth/**"]

[done]
tests = true
T
human approve --protected --root "$P"
git -C "$P" add .adbox && git -C "$P" commit -qm "task T-1"
agent task-start --id T-1 --root "$P";        expect "signed contract: task starts" 0
agent scan --module task-contract --root "$P"; expect "scan" 0
agent findings --module task-contract --root "$P"
check "criterion not met yet" '[.findings[] | select(.rule == "criterion-unmet")] | length == 1'
CR=$(printf '%s' "$out" | jq -r '.findings[] | select(.rule == "criterion-unmet") | .id')
agent gate --root "$P";                       expect "gate fails on the unmet criterion" 1
hook pre-tool-use "{\"tool_name\":\"Write\",\"tool_input\":{\"file_path\":\"$P/src/auth/token.js\"},\"cwd\":\"$P\"}"
check "hook refuses a write inside a denied path" '.hookSpecificOutput.permissionDecision == "deny" and (.hookSpecificOutput.permissionDecisionReason | test("scope"))'
hook pre-tool-use "{\"tool_name\":\"Write\",\"tool_input\":{\"file_path\":\"$P/README.md\"},\"cwd\":\"$P\"}"
check "hook refuses a write outside the allowed paths" '.hookSpecificOutput.permissionDecision == "deny"'
hook pre-tool-use "{\"tool_name\":\"Edit\",\"tool_input\":{\"file_path\":\"$P/src/calc.js\"},\"cwd\":\"$P\"}"
assert "hook allows a write inside the scope" '[ -z "$out" ]'
echo "notes" > "$P/README.md"                 # the agent goes around the hook
agent scan --module task-contract --root "$P" >/dev/null
agent findings --module task-contract --root "$P"
check "out-of-scope change recorded" '[.findings[] | select(.rule == "out-of-scope" and .location.path == "README.md")] | length == 1'
agent task-stop --root "$P";                  expect "an agent cannot stop a task while the gate fails" 1
cp "$P/.adbox/state/task.json" "$WORK/task.bak"
jq '.base = "HEAD"' "$WORK/task.bak" > "$P/.adbox/state/task.json"
agent gate --root "$P"
check "task.json edited behind the journal: blocking" '.proof.task_state_mismatch == true and (.blocking | map(.rule) | index("task-state-mismatch") != null)'
cp "$WORK/task.bak" "$P/.adbox/state/task.json"
sed -i 's/deny = \["src\/auth\/\*\*"\]/deny = []/' "$P/.adbox/tasks/T-1.toml"
agent gate --root "$P"
check "the agent widens its own contract: unsigned, a human must sign" '.protected.approved == false and (.protected.changed | index("tasks/T-1.toml") != null)'
git -C "$P" checkout -q -- .adbox/tasks/T-1.toml
# do the work honestly
cat > "$P/src/calc.js" <<'J'
function add(a, b) {
  return a + b;
}
function mul(a, b) {
  return a * b;
}
module.exports = { add, mul };
J
rm "$P/README.md"
agent verify --all --root "$P";               expect "criterion met and scope clean: verify closes everything" 0
agent gate --root "$P";                       expect "gate passes" 0
agent task-status --root "$P"
check "task status: nothing open" '.active == "T-1" and (.open | length) == 0'
agent task-stop --root "$P";                  expect "with the gate passing the agent may stop the task" 0
agent gate --root "$P";                       expect "stopped task: state and journal agree" 0

section "2.3 Verification: diff coverage and mutation of changed lines"
P=$WORK/deep; setup calc "$P"
printf '\n[verification]\ndiff_coverage_min = 80\nmutation = true\n' >> "$P/.adbox/config.toml"
human approve --protected --root "$P"; git -C "$P" add .adbox && git -C "$P" commit -qm "deep checks"
git -C "$P" checkout -q -b feature
cat > "$P/src/calc.js" <<'J'
function add(a, b) {
  return a + b;
}
function div(a, b) {
  if (b === 0) throw new Error('division by zero');
  return a / b;
}
function clamp(x, lo, hi) {
  if (x < lo) return lo;
  if (x > hi) return hi;
  return x;
}
module.exports = { add, div, clamp };
J
printf "test('div', () => { assert.strictEqual(require('../src/calc').div(6, 3), 2); });\n" >> "$P/test/calc.test.js"
agent scan --module verification --root "$P"; expect "scan with coverage and mutation" 0
agent findings --module verification --root "$P"
check "diff coverage below 80% (clamp is never run)" '[.findings[] | select(.rule == "diff-uncovered")][0].data | (.covered < .total) and (.uncovered["src/calc.js"] | length) >= 3'
check "the untested guard survives mutation" '[.findings[] | select(.rule == "mutant-survived" and .data.op == "remove guard" and (.data.original | test("division by zero")))] | length == 1'
check "a tested line kills its mutant (div's return is checked)" '[.findings[] | select(.rule == "mutant-survived" and (.data.original | test("return a / b")))] | length == 0'
assert "the source file is restored after mutation" 'git -C "$P" diff --quiet HEAD -- src/calc.js || grep -q "division by zero" "$P/src/calc.js"'
assert "no mutation left pending" '[ ! -f "$P/.adbox/state/mutation-pending.json" ]'
agent gate --root "$P";                       expect "gate fails" 1
cat >> "$P/test/calc.test.js" <<'J'
test('div by zero', () => { assert.throws(() => require('../src/calc').div(1, 0), /division by zero/); });
test('clamp', () => {
  const { clamp } = require('../src/calc');
  assert.strictEqual(clamp(-1, 0, 10), 0);
  assert.strictEqual(clamp(11, 0, 10), 10);
  assert.strictEqual(clamp(5, 0, 10), 5);
  assert.strictEqual(clamp(0, 0, 10), 0);
  assert.strictEqual(clamp(10, 0, 10), 10);
});
J
agent verify --all --root "$P";               expect "real tests written: every check closes" 0
agent gate --root "$P";                       expect "gate passes" 0
# a killed mutation run leaves a mutant behind; the next run puts the original back
cp "$P/src/calc.js" "$WORK/calc.orig"
printf '{"path":"src/calc.js","content":%s}' "$(jq -Rs . < "$WORK/calc.orig")" > "$P/.adbox/state/mutation-pending.json"
sed -i 's/return a \/ b;/return a * b;/' "$P/src/calc.js"
agent scan --module verification --root "$P" >/dev/null
assert "a crashed run's mutant is undone" 'cmp -s "$P/src/calc.js" "$WORK/calc.orig"'

section "2.4 Verification: flaky tests, checks that cannot run"
P=$WORK/flaky; setup calc "$P"
cat > "$P/test/flaky.test.js" <<'J'
const test = require('node:test');
const fs = require('node:fs');
const f = require('node:path').join(require('node:os').tmpdir(), 'adbox-flaky-' + require('node:crypto').createHash('sha1').update(__dirname).digest('hex'));
test('order dependent', () => {
  const n = fs.existsSync(f) ? Number(fs.readFileSync(f, 'utf8')) : 0;
  fs.writeFileSync(f, String(n + 1));
  if (n % 2 === 1) throw new Error('fails every other run');
});
J
git -C "$P" add -A && git -C "$P" commit -qm flaky
printf '\n[verification]\nflaky_runs = 4\n' >> "$P/.adbox/config.toml"
human approve --protected --root "$P"
agent scan --module verification --root "$P" >/dev/null
agent findings --module verification --root "$P"
check "flaky test found (2 of 4 runs pass)" '[.findings[] | select(.rule == "tests-flaky")][0].data.statuses | (map(select(. == 0)) | length) == 2'
P=$WORK/nocov; setup python "$P"
git -C "$P" checkout -q -b feature
printf 'def shout(s):\n    return s.upper() + "!"\n' >> "$P/app.py"
printf '\n[verification]\ndiff_coverage_min = 80\n' >> "$P/.adbox/config.toml"
human approve --protected --root "$P"
agent scan --module verification --root "$P" >/dev/null
agent findings --module verification --root "$P"
if python3 -m coverage --version >/dev/null 2>&1; then
  check "python coverage measured" '[.findings[] | select(.rule == "diff-uncovered")] | length == 1'
else
  check "no coverage tool: 'could not check' is a finding, never a pass" '[.findings[] | select(.rule == "check-unavailable" and .data.check == "diff-coverage")] | length == 1'
fi
agent gate --root "$P";                       expect "and it blocks" 1
printf '\nmutation = true\n' >> "$P/.adbox/config.toml"
sed -i 's/^diff_coverage_min = 80$//' "$P/.adbox/config.toml"
human approve --protected --root "$P"
agent scan --module verification --root "$P" >/dev/null
agent findings --module verification --root "$P"
check "mutation works on Python too (shout is untested)" '[.findings[] | select(.rule == "mutant-survived" and .location.path == "app.py")] | length >= 1'

section "2.5 Access: the RoleGraph adapter"
P=$WORK/access; setup calc "$P"
mkdir -p "$P/rolegraph"; cp "$FIX/rolegraph-state.json" "$P/rolegraph/state.json"
OPEN=$(jq '[.findings[] | select(.status == "open")] | length' "$FIX/rolegraph-state.json")
# RoleGraph stand-in for `verify` and `ci` (the real one needs the demo app and a browser running):
# `verify --id X` marks X fixed when $P/rg-fixed lists it, like a re-run of RoleGraph's repro would.
cat > "$WORK/bin/rolegraph-stub" <<'S'
#!/bin/sh
echo "$*" >> rolegraph-calls.log
if [ "$1" = verify ]; then
  if grep -qxF "$3" rg-fixed 2>/dev/null; then
    jq --arg id "$3" '(.findings[] | select(.id == $id) | .status) = "fixed"' rolegraph/state.json > rolegraph/s.tmp && mv rolegraph/s.tmp rolegraph/state.json
    exit 0
  fi
  exit 1
fi
exit 0
S
chmod +x "$WORK/bin/rolegraph-stub"
printf '\n[access]\ncommand = ["%s"]\nrefresh = [["ci"]]\n' "$WORK/bin/rolegraph-stub" >> "$P/.adbox/config.toml"
printf 'rolegraph-calls.log\nrg-fixed\n' >> "$P/.gitignore"
human approve --protected --root "$P"; git -C "$P" add -A && git -C "$P" commit -qm rolegraph
agent scan --module access --root "$P";       expect "scan reads RoleGraph's state" 0
check "every open RoleGraph finding is imported" ".scan.access.found == $OPEN"
assert "the refresh command ran first" 'grep -qx "ci" "$P/rolegraph-calls.log"'
agent findings --module access --root "$P"
check "owner leaks arrive as high access findings" '[.findings[] | select(.rule == "api_leak" and .severity == "high")] | length == 3'
check "fixed RoleGraph findings are not imported" '[.findings[] | select(.data.rolegraph_id | startswith("limit:"))] | length == 0'
LEAK=$(printf '%s' "$out" | jq -r '[.findings[] | select(.data.rolegraph_id == "api_leak:client:DELETE:/api/users/:id")][0].id')
RG=api_leak:client:DELETE:/api/users/:id
agent gate --root "$P";                       expect "access findings block" 1
agent explain --id "$LEAK" --root "$P"
check "fix plan points at the app's guard, not RoleGraph's config" '.plan.agent_prompt | test("guard") and test("Do not change the RoleGraph")'
agent verify --id "$LEAK" --root "$P";        expect "RoleGraph still reproduces the leak" 1
assert "verify asked RoleGraph about that one finding" 'grep -qxF "verify --id $RG" "$P/rolegraph-calls.log"'
echo "$RG" > "$P/rg-fixed"
agent verify --id "$LEAK" --root "$P";        expect "RoleGraph's repro passes and the tests pass: closed" 0
check "evidence quotes RoleGraph" '.verified[0].closed == true and (.verified[0].reason | test("no longer reproduces"))'
agent findings --module access --root "$P"
check "the other access findings stay open" "(.findings | length) == $((OPEN - 1))"
if [ -n "${ROLEGRAPH_CLI:-}" ] && [ -n "${ROLEGRAPH_APP:-}" ]; then
  # local only: the real RoleGraph CLI on a copy of its demo app's recorded state
  R=$WORK/rg-real; cp -r "$ROLEGRAPH_APP" "$R"; git_repo "$R" >/dev/null 2>&1
  agent init --root "$R" >/dev/null
  printf '\n[access]\ncommand = ["node", "%s"]\nrefresh = [["status"]]\n' "$ROLEGRAPH_CLI" >> "$R/.adbox/config.toml"
  agent scan --module access --root "$R";     expect "real RoleGraph CLI: status runs, state read" 0
  check "real RoleGraph state: open findings imported" '.scan.access.found >= 1'
fi

summary "stage 2 (verification)"
