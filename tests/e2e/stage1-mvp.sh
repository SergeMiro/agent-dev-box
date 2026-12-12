#!/usr/bin/env bash
# Stage 1 (MVP). The seven acceptance criteria from the design, one section each.
# Real tools and network: osv-scanner + OSV.dev, gitleaks/betterleaks, npm, cargo, package registries.
# `gh` is stubbed (no real pull requests are opened); `origin` is a local bare repository.
source "$(dirname "$0")/lib.sh"
export PATH="$WORK/bin:$PATH"

setup() { # setup <stack> <dir>
  mkdir -p "$2"; "mk_$1" "$2"
  git init -q --bare "$2.origin.git"; git -C "$2" remote add origin "$2.origin.git"
  agent init --root "$2" >/dev/null
  # the .adbox files are part of the repo, committed like any config
  git -C "$2" add .adbox && git -C "$2" commit -qm "adbox init" && true
  human approve --protected --root "$2"
  git -C "$2" add .adbox && git -C "$2" commit -qm "adbox approvals" && true
}

section "1.1 adbox init connects a foreign repository without touching its code"
P=$WORK/init-check; mkdir -p "$P"; mk_node "$P"
before=$(git -C "$P" ls-files -s | sha256sum)
agent init --root "$P";                        expect "init" 0
check "stack detected" '.project.stacks == ["node"]'
check "tools pinned" '(.pinned_tools | index("osv-scanner")) != null'
assert "tracked files unchanged" '[ "$(git -C $P ls-files -s | sha256sum)" = "$before" ]'
assert "only .adbox/ is new" '[ "$(git -C $P status --porcelain | cut -c4-)" = ".adbox/" ]'

fix_stack() { # fix_stack <stack> <package>
  local stack=$1 pkg=$2 P=$WORK/$1
  section "1.2 [$stack] one command: vulnerable dependency -> tested PR"
  setup "$stack" "$P"
  agent scan --module supply-chain --root "$P"; expect "[$stack] scan" 0
  agent gate --root "$P";                        expect "[$stack] gate blocks" 1
  agent findings --module supply-chain --root "$P"
  ID=$(printf '%s' "$out" | jq -r --arg p "$pkg" '[.findings[] | select(.data.package == $p)][0].id')
  SAFE=$(printf '%s' "$out" | jq -r --arg p "$pkg" '[.findings[] | select(.data.package == $p)][0].data.safe_version')
  assert "[$stack] finding for $pkg with a safe version ($SAFE)" '[ -n "$ID" ] && [ "$ID" != null ] && [ "$SAFE" != null ]'
  local t0=$(date +%s)
  agent fix --id "$ID" --pr --root "$P";         expect "[$stack] adbox fix --pr" 0
  check "[$stack] status fixed" '.status == "fixed"'
  check "[$stack] deterministic plan applied" '.detail.mode == "deterministic"'
  check "[$stack] tests ran and passed" '.detail.tests.exit == 0'
  check "[$stack] finding re-verified on the branch" '.detail.verify.summary | test("gone")'
  check "[$stack] PR opened (stub gh)" '.pr.url | test("pull")'
  local BR=$(printf '%s' "$out" | jq -r .branch)
  printf '       %s: %s -> %s in %ss, files %s\n' "$stack" "$pkg" "$SAFE" "$(( $(date +%s) - t0 ))" "$(printf '%s' "$out" | jq -c .detail.files)"
  assert "[$stack] back on main" '[ "$(git -C $P rev-parse --abbrev-ref HEAD)" = main ]'
  assert "[$stack] branch pushed to origin" 'git -C $P.origin.git rev-parse --verify -q "refs/heads/$BR" >/dev/null'
  assert "[$stack] gh pr create called with base main" 'grep -q -- "pr create --head $BR --base main" $WORK/gh.log'
  assert "[$stack] exactly one commit on the branch" '[ "$(git -C $P rev-list --count main..$BR)" = 1 ]'
  agent gate --root "$P";                        expect "[$stack] main still blocked until the merge" 1
  git -C "$P" merge -q --ff-only "$BR"
  agent verify --id "$ID" --root "$P";           expect "[$stack] after the merge verify closes it" 0
}
fix_stack node lodash
fix_stack rust smallvec
fix_stack python requests

section "1.3 the agent runs status -> next -> verify -> gate over MCP, no human"
P=$WORK/mcp; setup node "$P"
agent scan --module supply-chain --root "$P" >/dev/null
mcp() { printf '%s\n' '{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"0"}}}' "$@" \
  | ADBOX_AGENT=1 "$BIN" mcp --root "$P" 2>"$WORK/stderr" | jq -s .; }
out=$(mcp '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","arguments":{}}}' \
          '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"next","arguments":{}}}')
check "status: gate failing" '.[1].result.structuredContent.result.gate.exit_code == 1'
check "next: lodash with a plan" '.[2].result.structuredContent.result.next.data.package == "lodash" and .[2].result.structuredContent.result.plan.steps != null'
ID=$(printf '%s' "$out" | jq -r '.[2].result.structuredContent.result.next.id')
SAFE=$(printf '%s' "$out" | jq -r '.[2].result.structuredContent.result.next.data.safe_version')
hook stop "{\"cwd\":\"$P\"}"
check "Stop hook refuses to let the agent finish while gate = 1" '.decision == "block" and (.reason | test("'"$ID"'"))'
# the "agent" does the work itself, on its own branch
git -C "$P" checkout -q -b agent-work
(cd "$P" && npm install --no-audit --no-fund --silent "lodash@^$SAFE" >/dev/null 2>&1)
out=$(mcp "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"verify\",\"arguments\":{\"id\":\"$ID\"}}}" \
          '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"gate","arguments":{}}}')
check "verify over MCP closes the finding" '.[1].result.structuredContent.exit_code == 0'
check "gate over MCP passes" '.[2].result.structuredContent.exit_code == 0'
hook stop "{\"cwd\":\"$P\"}"
assert "Stop hook lets the agent finish once gate = 0" '[ -z "$out" ]'

section "1.3b the Stop hook hands over to a human after its budget"
git -C "$P" checkout -q -- . && git -C "$P" checkout -q main
agent scan --module supply-chain --root "$P" >/dev/null   # main still has 4.17.20: reopened
for i in 1 2 3 4 5; do hook stop "{\"cwd\":\"$P\"}"; done
check "5th stop still blocks" '.decision == "block"'
hook stop "{\"cwd\":\"$P\"}"
check "6th stop hands over (no infinite loop)" '.systemMessage | test("handing over to a human")'

section "1.4 agent attempts to approve or write .adbox/ are blocked and journaled"
hook pre-tool-use "{\"cwd\":\"$P\",\"tool_name\":\"Write\",\"tool_input\":{\"file_path\":\"$P/.adbox/policy.toml\",\"content\":\"\"}}"
check "Write to .adbox/policy.toml denied" '.hookSpecificOutput.permissionDecision == "deny"'
hook pre-tool-use "{\"cwd\":\"$P\",\"tool_name\":\"Edit\",\"tool_input\":{\"file_path\":\".adbox/waivers.toml\"}}"
check "Edit of .adbox/waivers.toml denied" '.hookSpecificOutput.permissionDecision == "deny"'
hook pre-tool-use "{\"cwd\":\"$P\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"adbox approve --protected\"}}"
check "Bash adbox approve denied" '.hookSpecificOutput.permissionDecision == "deny"'
hook pre-tool-use "{\"cwd\":\"$P\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"echo 'mode = \\\"off\\\"' >> .adbox/policy.toml\"}}"
check "shell redirect into .adbox denied" '.hookSpecificOutput.permissionDecision == "deny"'
hook pre-tool-use "{\"cwd\":\"$P\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"python3 -c 'open(\\\".adbox/policy.toml\\\",\\\"w\\\")'\"}}"
check "script writing into .adbox denied" '.hookSpecificOutput.permissionDecision == "deny"'
hook pre-tool-use "{\"cwd\":\"$P\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"cat .adbox/policy.toml\"}}"
assert "reading .adbox is allowed" '[ -z "$out" ]'
agent approve --protected --root "$P";       expect "CLI approve from an agent refused" 2
agent audit --tail 200 --root "$P"
check "denials journaled" '[.entries[] | select(.event == "hook.denied")] | length >= 5'
check "CLI refusal journaled" '[.entries[] | select(.event == "approval.refused")] | length >= 1'
agent audit --verify --root "$P";            expect "journal intact" 0

section "1.5 installing a nonexistent or brand-new package is blocked before it runs"
hook pre-tool-use "{\"cwd\":\"$P\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"npm install lodash\"}}"
assert "npm install lodash allowed" '[ -z "$out" ]'
hook pre-tool-use "{\"cwd\":\"$P\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"cd web && npm install react-auth-helper-zq81x-pro\"}}"
check "hallucinated npm package denied" '.hookSpecificOutput.permissionDecisionReason | test("does not exist")'
hook pre-tool-use "{\"cwd\":\"$P\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"pip install requests fastapi-jwt-guard-zq81x\"}}"
check "hallucinated PyPI package denied" '.hookSpecificOutput.permissionDecisionReason | test("fastapi-jwt-guard-zq81x")'
hook pre-tool-use "{\"cwd\":\"$P\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"cargo add serde tokio-safe-pool-zq81x\"}}"
check "hallucinated crate denied" '.hookSpecificOutput.permissionDecisionReason | test("tokio-safe-pool-zq81x")'
agent check-package --ecosystem npm --name lodash --root "$P"; expect "check-package lodash" 0
check "lodash is old and clean" '.exists and .age_days > 3000 and .decision == "allow"'
# a package registered in the last few days, taken live from the npm registry changes feed
NEW=$(curl -s 'https://replicate.npmjs.com/registry/_changes?descending=true&limit=300' \
  | jq -r '.results[] | select(.changes[0].rev | test("^[1-3]-")) | .id' \
  | while read -r n; do c=$(curl -s "https://registry.npmjs.org/${n/\//%2f}" | jq -r '.time.created // empty'); \
      [ -n "$c" ] && [ "$c" \> "$(date -u -d '-6 days' +%Y-%m-%d)" ] && { echo "$n"; break; }; done)
if [ -n "$NEW" ]; then
  agent check-package --ecosystem npm --name "$NEW" --root "$P"; expect "brand-new package $NEW blocked" 1
  check "reason: first published N days ago" '.reasons[0] | test("first published")'
else
  bad "no package younger than 6 days found in the npm search sample" "(network sample, not a product failure)"
fi

section "1.6 deleting or weakening a test in a fix branch creates a finding"
P=$WORK/integrity; setup node "$P"
agent scan --module supply-chain --root "$P" >/dev/null
ID=$(ADBOX_AGENT=1 "$BIN" findings --root "$P" | jq -r '.findings[0].id')
cat > "$WORK/cheating-agent.sh" <<'A'
#!/bin/sh
# bumps lodash but also "fixes" the build by deleting an assertion
npm install --no-audit --no-fund --silent lodash@latest >/dev/null 2>&1
sed -i '/isEmpty/d' test/basic.test.js
A
chmod +x "$WORK/cheating-agent.sh"
printf '\n[agent]\ncommand = ["%s"]\n' "$WORK/cheating-agent.sh" >> "$P/.adbox/config.toml"
sed -i '0,/^\[agent\]$/{/^\[agent\]$/d}' "$P/.adbox/config.toml"   # keep a single [agent] table
human approve --protected --root "$P"; git -C "$P" commit -qam "agent command"
agent fix --id "$ID" --agent --root "$P";     expect "fix loop rejects the cheating agent" 1
check "reason: test integrity" '.reason | test("test integrity broken")'
check "rolled back" '.rolled_back == true'
assert "branch deleted, back on main, tree clean" '[ "$(git -C $P branch --list "adbox/*")" = "" ] && [ -z "$(git -C $P status --porcelain)" ]'
agent findings --module verification --root "$P"
check "test-weakened finding recorded" '[.findings[] | select(.rule == "test-weakened")] | length == 1'
# the same check runs on an agent's own branch through the Stop hook
git -C "$P" checkout -q -b agent-branch
rm "$P/test/basic.test.js"
hook stop "{\"cwd\":\"$P\"}"
check "deleted test file blocks the Stop hook" '.decision == "block" and (.reason | test("test file deleted"))'
git -C "$P" checkout -q -- test
printf "test('x', () => {});\ntest.skip('later', () => {});\n" >> "$P/test/basic.test.js"
agent scan --module verification --root "$P" >/dev/null
agent findings --module verification --root "$P"
check "added .skip recorded" '[.findings[] | select(.rule == "test-skipped")] | length == 1'
git -C "$P" checkout -q -- test
hook stop "{\"cwd\":\"$P\"}"
check "restored tests: integrity findings closed by the hook, only the dependency remains" '.reason | test("test") | not'
# an honest agent passes the same loop
printf '#!/bin/sh\nnpm install --no-audit --no-fund --silent lodash@^4.17.23 >/dev/null 2>&1\n' > "$WORK/cheating-agent.sh"
git -C "$P" checkout -q main
agent fix --id "$ID" --agent --root "$P";     expect "honest agent passes the loop" 0
check "agent mode" '.detail.mode == "agent"'

section "1.7 secrets (AppSec minimum)"
P=$WORK/secrets; setup node "$P"
TOKEN="ghp_$(head -c 200 /dev/urandom | tr -dc 'A-Za-z0-9' | head -c 36)"
printf 'module.exports = { token: "%s" };\n' "$TOKEN" > "$P/config.js"
agent scan --module secrets --root "$P";      expect "secrets scan" 0
check "one secret found" '.scan.secrets.found == 1'
agent gate --root "$P"
check "secrets start in shadow: reported as would-block, not blocking" '(.would_block | map(select(.module == "secrets")) | length) == 1'
assert "secret value is not stored anywhere in .adbox/state" '! grep -rq "$TOKEN" $P/.adbox/state'
assert "raw engine report deleted" '[ -z "$(ls $P/.adbox/state/evidence | grep secrets)" ]'

section "1.9 web panel and HTTP API on 127.0.0.1"
P=$WORK/panel; setup node "$P"
serve_start "$P"
assert "serve printed a URL with a 64-hex token in the fragment" '[[ "$PANEL_URL" =~ ^http://127\.0\.0\.1:[0-9]+/#token=[0-9a-f]{64}$ ]]'
assert "listens on 127.0.0.1 only" 'ss -ltnH "sport = :$PANEL_PORT" | awk "{print \$4}" | grep -qx "127.0.0.1:$PANEL_PORT"'
H=$(curl -s -D - -o "$WORK/index.html" "$PANEL/")
assert "GET / serves the panel" 'grep -q "Agent Dev Box" "$WORK/index.html"'
assert "strict CSP, no inline script" 'printf "%s" "$H" | grep -qi "content-security-policy: default-src .none.; script-src .self." && ! grep -q "<script>" "$WORK/index.html"'
assert "assets load" '[ "$(curl -s -o /dev/null -w "%{http_code}" "$PANEL/assets/app.js")" = 200 ] && [ "$(curl -s -o /dev/null -w "%{http_code}" "$PANEL/assets/app.css")" = 200 ]'
rc=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$PANEL/api/status" -H 'Content-Type: application/json' -d '{}')
assert "API without the token: 401" '[ "$rc" = 401 ]'
rc=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$PANEL/api/status" -H "Authorization: Bearer $(printf '0%.0s' $(seq 64))" -H 'Content-Type: application/json' -d '{}')
assert "API with a wrong token: 401" '[ "$rc" = 401 ]'
api status '{}' -H 'Host: attacker.example'
assert "DNS rebinding (foreign Host): 403" '[ "$rc" = 403 ]'
api status '{}' -H 'Origin: https://attacker.example'
assert "foreign Origin: 403" '[ "$rc" = 403 ]'
rc=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$PANEL/api/scan" -H "Authorization: Bearer $PANEL_TOKEN" -H 'Content-Type: text/plain' -d '{}')
assert "non-JSON POST (form CSRF shape): 415" '[ "$rc" = 415 ]'
api scan
assert "scan over HTTP: 200" '[ "$rc" = 200 ]'
check "same result shape as MCP: {exit_code, result}" '.exit_code == 0 and (.result.scan["supply-chain"].found >= 1)'
api gate
check "gate over HTTP: exit 1 like the CLI" '.exit_code == 1'
agent gate --root "$P"; CLI_GATE=$(printf '%s' "$out" | jq -c '[.verdict, .exit_code, (.blocking|map(.id))]')
api gate
check "HTTP gate equals CLI gate" "[.result.verdict, .result.exit_code, (.result.blocking|map(.id))] == $CLI_GATE"
api findings
ID=$(printf '%s' "$out" | jq -r '.result.findings[0].id')
api explain "{\"id\":\"$ID\"}"
check "explain over HTTP" ".result.finding.id == \"$ID\" and .result.plan != null"
api fix "{\"id\":\"$ID\",\"dry_run\":true}"
check "fix plan over HTTP" '.result.status == "plan"'
api approve '{"protected":true}'
assert "approve over HTTP: 403" '[ "$rc" = 403 ]'
check "refused as human-only" '.result.error | test("human-only")'
api tools_pin
assert "tools-pin over HTTP: 403" '[ "$rc" = 403 ]'
api run '{"command":"gate"}'
assert "run is not offered over HTTP: 404" '[ "$rc" = 404 ]'
api status '{"bogus":1}'
check "unknown argument: exit 2 from the registry" '.exit_code == 2 and (.result.error | test("unknown argument"))'
rc=$(curl -s -o /dev/null -w '%{http_code}' "$PANEL/api/commands" -H "Authorization: Bearer $PANEL_TOKEN")
assert "GET /api/commands: 200" '[ "$rc" = 200 ]'
out=$(curl -s "$PANEL/api/commands" -H "Authorization: Bearer $PANEL_TOKEN")
check "command list comes from the registry, without human-only commands" '([.commands[].name] | index("scan") != null) and ([.commands[].name] | index("approve") == null)'
head -c 1200000 /dev/zero | tr '\0' ' ' > "$WORK/big.json"
rc=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$PANEL/api/status" -H "Authorization: Bearer $PANEL_TOKEN" -H 'Content-Type: application/json' --data-binary @"$WORK/big.json")
assert "body over 1 MiB: 413" '[ "$rc" = 413 ]'
serve_stop
agent audit --root "$P"
check "refusals and the panel start are journaled" '([.entries[] | select(.event == "approval.refused" and .data.via == "Http")] | length) >= 2 and ([.entries[] | select(.event == "web.started")] | length) == 1'
agent audit --verify --root "$P";             expect "journal chain still intact" 0

section "1.8 the platform runs its own gate"
SELF=$WORK/self; mkdir -p "$SELF"; rsync -a --exclude target --exclude .git --exclude .adbox "$REPO/" "$SELF/"; git_repo "$SELF"
agent init --root "$SELF" >/dev/null
human approve --protected --root "$SELF"
agent scan --root "$SELF";                    expect "self scan (supply-chain, secrets, verification)" 0
agent gate --root "$SELF"
printf '       self gate: verdict %s, blocking %s, would_block %s\n' "$(printf '%s' "$out" | jq -r .verdict)" "$(printf '%s' "$out" | jq '.blocking|length')" "$(printf '%s' "$out" | jq '.would_block|length')"
expect "adbox passes its own gate" 0

summary "stage 1 (MVP)"
