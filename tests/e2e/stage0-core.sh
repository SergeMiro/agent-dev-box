#!/usr/bin/env bash
# Stage 0 (core). Exit criterion from the design: the agent drives the gate over imported
# findings and cannot approve itself. Plus: hash-chained journal, CLI contract, MCP surface, tool pins.
source "$(dirname "$0")/lib.sh"
P=$WORK/core
mkdir -p "$P"; mk_node "$P"

section "0.1 init and approvals"
agent init --root "$P";                   expect "agent can init" 0
check "agent init is not signed" '.signed == null'
assert "no project code touched" '[ -z "$(git -C $P status --porcelain -- . ":(exclude).adbox")" ]'
agent gate --root "$P";                   expect "gate cannot pass before a human approves .adbox" 3
agent approve --protected --root "$P";    expect "agent cannot approve" 2
check "refusal says human-only" '.error | test("human-only")'
agent audit --root "$P";                  check "refusal is in the journal" '[.entries[] | select(.event == "approval.refused")] | length >= 1'
human approve --protected --root "$P";    expect "human approves in a terminal" 0
agent approvals-check --root "$P";        expect "CI check passes on signed files" 0
agent gate --root "$P";                   expect "clean project passes" 0

section "0.2 policy edits need a human"
cat >> "$P/.adbox/policy.toml" <<'T'

[rules."import/opengrep"]
mode = "enforce"
min_severity = "medium"
T
agent gate --root "$P";                   expect "unsigned policy edit stops the gate" 3
agent approvals-check --root "$P";        expect "CI check catches the edit" 1
check "changed file is named" '.protected.changed == ["policy.toml"]'
human approve --protected --root "$P";    expect "human signs the new policy" 0

section "0.3 gate over imported findings"
cat > "$WORK/scan1.sarif" <<'S'
{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep","rules":[{"id":"sql-injection","properties":{"security-severity":"9.1"}}]}},
 "results":[
  {"ruleId":"sql-injection","level":"error","message":{"text":"user input reaches query"},
   "locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/db.js"},"region":{"startLine":12}}}]},
  {"ruleId":"weak-hash","level":"note","message":{"text":"md5"},
   "locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/h.js"},"region":{"startLine":3}}}]}]}]}
S
agent import-sarif --file "$WORK/scan1.sarif" --root "$P"; expect "import SARIF" 0
check "two findings imported" '.imported[0].found == 2'
agent gate --root "$P";                   expect "critical imported finding blocks" 1
check "exactly one blocking (the note is under the bar)" '(.blocking | length) == 1 and .ignored == 1'
ID=$(printf '%s' "$out" | jq -r '.blocking[0].id')
agent verify --id "$ID" --root "$P";      expect "agent's verify cannot close an imported finding" 1
agent gate --root "$P";                   expect "still blocked after the agent says done" 1

section "0.4 the agent cannot weaken the rules"
cp "$P/.adbox/policy.toml" "$WORK/policy.bak"
sed -i 's/mode = "enforce"/mode = "off"/g' "$P/.adbox/policy.toml"
agent gate --root "$P";                   expect "policy turned off by the agent: human needed, never pass" 3
cp "$WORK/policy.bak" "$P/.adbox/policy.toml"
agent gate --root "$P";                   expect "restored policy: blocked again" 1
printf '[[waiver]]\nid = "%s"\nreason = "agent says fine"\nexpires = "2099-01-01"\n' "$ID" >> "$P/.adbox/waivers.toml"
agent gate --root "$P";                   expect "unsigned waiver is ignored: still blocked" 1
check "nothing waived, approval missing" '(.waived | length) == 0 and .protected.approved == false'
human approve --protected --root "$P";    expect "human signs the waiver" 0
agent gate --root "$P";                   expect "signed waiver lets the gate pass" 0
check "finding listed as waived" '(.waived | length) == 1'
git -C "$P" checkout -q -- .adbox/waivers.toml 2>/dev/null || sed -i '/\[\[waiver\]\]/,$d' "$P/.adbox/waivers.toml"
human approve --protected --root "$P";    expect "waiver removed and re-signed" 0

section "0.5 a newer report closes what it no longer sees"
jq 'del(.runs[0].results[0])' "$WORK/scan1.sarif" > "$WORK/scan2.sarif"
agent import-sarif --file "$WORK/scan2.sarif" --root "$P"; expect "re-import" 0
printf '%s' "$out" | jq -e --arg id "$ID" '.imported[0].closed | index($id) != null' >/dev/null && ok "closed list holds $ID" || bad "closed list" "$out"
agent gate --root "$P";                   expect "gate passes" 0

section "0.6 journal is a hash chain"
agent audit --verify --root "$P";         expect "chain verifies" 0
check "entries recorded" '.entries > 10'
cp "$P/.adbox/state/audit.jsonl" "$WORK/audit.bak"
python3 -c 'import json,sys;p=sys.argv[1];L=open(p).read().splitlines();e=json.loads(L[2]);e["actor"]="someone-else";L[2]=json.dumps(e,separators=(",",":"));open(p,"w").write("\n".join(L)+"\n")' "$P/.adbox/state/audit.jsonl"
agent audit --verify --root "$P";         expect "rewritten entry detected" 1
check "breaks at entry 3" '.broken_at == 3'
sed '2d' "$WORK/audit.bak" > "$P/.adbox/state/audit.jsonl"
agent audit --verify --root "$P";         expect "deleted entry detected" 1
check "breaks at entry 2" '.broken_at == 2'
cp "$WORK/audit.bak" "$P/.adbox/state/audit.jsonl"

section "0.7 CLI contract"
agent gate --bogus --root "$P";           expect "unknown flag is an error" 2
assert "nothing on stdout for a usage error" '[ -z "$out" ]'
agent status --root "$P";                 expect "status" 0
assert "stdout is pure JSON" 'printf "%s" "$out" | jq -e . >/dev/null'
agent gate --root /tmp;                   expect "uninitialised directory is a run error" 2
check "error explains" '.error | test("adbox init")'

section "0.8 MCP surface"
out=$(printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"gate","arguments":{}}}' \
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run","arguments":{"command":"approve","args":{"protected":true}}}}' \
  '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run","arguments":{"command":"findings","args":{"all":true}}}}' \
  | ADBOX_AGENT=1 "$BIN" mcp --root "$P" 2>"$WORK/stderr")
assert "one reply per request (notification gets none)" '[ "$(printf "%s\n" "$out" | wc -l)" = 5 ]'
assert "seven tools" '[ "$(printf "%s\n" "$out" | jq -s ".[1].result.tools | length")" = 7 ]'
assert "gate through MCP: exit 0" '[ "$(printf "%s\n" "$out" | jq -s ".[2].result.structuredContent.exit_code")" = 0 ]'
assert "approve through MCP run is refused" 'printf "%s\n" "$out" | jq -s -e ".[3].result.structuredContent.result.error | test(\"human-only\")" >/dev/null'
assert "module commands reachable through run" '[ "$(printf "%s\n" "$out" | jq -s ".[4].result.structuredContent.result.count")" = 2 ]'

section "0.9 external tools are pinned by hash"
cp "$P/.adbox/tools.lock" "$WORK/tools.bak"
sed -i '/\[tools.osv-scanner\]/,/sha256/s/sha256 = "[0-9a-f]*"/sha256 = "0000000000000000000000000000000000000000000000000000000000000000"/' "$P/.adbox/tools.lock"
human approve --protected --root "$P"
agent scan --module supply-chain --root "$P"; expect "binary that does not match its pin is refused" 2
check "error names the pin" '.scan["supply-chain"].error | test("does not match its pin")'
cp "$WORK/tools.bak" "$P/.adbox/tools.lock"; human approve --protected --root "$P"

summary "stage 0 (core)"
