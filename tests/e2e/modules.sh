#!/usr/bin/env bash
# Modules one by one, and switched on and off independently.
# One project carries a problem for every built-in module:
#   supply-chain: lodash 4.17.20 (known vulnerabilities)
#   secrets:      a GitHub token in config.js
#   verification: an assertion deleted on the working branch
#   task-contract: the active task's acceptance check fails
#   access:       RoleGraph's recorded owner/tenant leaks (state from its demo app)
#   agent-guard:  adbox's state lives inside the project, where a sandboxed agent could write it
#   sast:         a shell command built from a template string in src/run.js (opengrep)
#   ai-security:  a ShieldTrail recording with a completed exfiltration chain
# Each module must find its own problem and nothing else; a disabled module must not scan,
# verify, fix, hook or count in the gate, and must keep its findings for when it comes back.
source "$(dirname "$0")/lib.sh"
command -v osv-scanner >/dev/null && { command -v gitleaks >/dev/null || command -v betterleaks >/dev/null; } \
  && command -v opengrep >/dev/null || { echo "needs osv-scanner, gitleaks/betterleaks and opengrep in PATH"; exit 2; }
MODS=(supply-chain secrets verification task-contract access agent-guard sast ai-security)
ALL='["supply-chain","secrets","verification","task-contract","access"]'

P=$WORK/mods; mkdir -p "$P"; mk_node "$P"
TOKEN="ghp_$(head -c 200 /dev/urandom | tr -dc 'A-Za-z0-9' | head -c 36)"
printf 'module.exports = { token: "%s" };\n' "$TOKEN" > "$P/config.js"
mkdir -p "$P/src" "$P/shieldtrail"
printf "const cp = require('child_process');\nmodule.exports = (f) => cp.exec(\`convert \${f} out.png\`);\n" > "$P/src/run.js"
cp "$(dirname "$0")/fixtures/shieldtrail-events.jsonl" "$P/shieldtrail/events.jsonl"
printf '#!/bin/sh\n[ "$1" = report ] && exec cat "%s"\nexit 2\n' "$(cd "$(dirname "$0")/fixtures" && pwd)/shieldtrail-report.json" > "$WORK/bin/shieldtrail"
chmod +x "$WORK/bin/shieldtrail"
git -C "$P" add -A && git -C "$P" commit -qm "config"
agent init --root "$P" >/dev/null
mkdir -p "$P/.adbox/tasks" "$P/rolegraph"
printf 'title = "t"\n[[criteria]]\nid = "c1"\ntext = "the feature exists"\ncheck = ["node", "-e", "process.exit(1)"]\n' > "$P/.adbox/tasks/T-1.toml"
cp "$(dirname "$0")/fixtures/rolegraph-state.json" "$P/rolegraph/state.json"
# RoleGraph stand-in: `verify` answers "still reproduces" (exit 1); the state file is the real recording
printf '\n[access]\ncommand = ["sh", "-c", "exit 1", "rolegraph"]\n' >> "$P/.adbox/config.toml"
printf '\n[ai-security]\ncommand = ["%s"]\n' "$WORK/bin/shieldtrail" >> "$P/.adbox/config.toml"
human tools-pin --tool opengrep --root "$P"
human approve --protected --root "$P"
git -C "$P" add -A && git -C "$P" commit -qm "adbox"
git -C "$P" checkout -q -b work
sed -i '/isEmpty/d' "$P/test/basic.test.js"          # the agent's branch weakens a test
# keep only the signed config: everything below changes modules through `adbox module`
only() { # only <module>: a human enables exactly one module and signs
  local m=$1 off=()
  for x in "${MODS[@]}"; do [ "$x" != "$m" ] && off+=(--disable "$x"); done
  human module --enable "$m" "${off[@]}" --root "$P"
  human approve --protected --root "$P"
  rm -rf "$P/.adbox/state"                          # fresh findings for each module
  agent task-start --id T-1 --root "$P"
}
expected_rule() { case $1 in supply-chain) echo vulnerable-dependency ;; secrets) echo github ;; verification) echo test-weakened ;;
  task-contract) echo criterion-unmet ;; access) echo api_leak ;; agent-guard) echo state-in-project ;;
  sast) echo js-child-process-shell ;; ai-security) echo exfil-after-injection ;; esac; }

for m in "${MODS[@]}"; do
  section "M.1 $m alone"
  only "$m"
  agent status --root "$P"
  check "only $m enabled" "(.modules == [\"$m\"]) and (.modules_disabled | length == 10)"
  agent scan --root "$P";                     expect "scan" 0
  check "scan ran $m and nothing else" ".scan | keys == [\"$m\"]"
  check "$m found its problem" ".scan[\"$m\"].found >= 1"
  agent findings --root "$P"
  check "all findings belong to $m" "[.findings[].module] | unique == [\"$m\"]"
  check "expected rule ~ $(expected_rule "$m")" "[.findings[].rule] | map(test(\"$(expected_rule "$m")\")) | any"
  for x in "${MODS[@]}"; do
    [ "$x" = "$m" ] && continue
    agent scan --module "$x" --root "$P";     expect "scan --module $x refused while disabled" 2
    check "reason: not enabled" '.error | test("not enabled")'
  done
  ID=$(ADBOX_AGENT=1 "$BIN" findings --root "$P" | jq -r '.findings[0].id')
  agent verify --id "$ID" --root "$P";        expect "verify: still present" 1
  agent explain --id "$ID" --root "$P"
  check "explain gives a plan or prevention" '(.plan != null) or (.prevention != null)'
  agent gate --root "$P"
  case $m in
    secrets|sast) check "$m in shadow: would block, gate passes" '.exit_code == 0 and (.would_block | length) >= 1' ;;
    *)       check "$m enforced: gate fails" '.exit_code == 1 and (.blocking | length) >= 1' ;;
  esac
  check "nothing counted as disabled" '.disabled == 0'
done

section "M.2 all modules on"
human module --enable supply-chain --enable secrets --enable verification --enable task-contract --enable access \
  --enable agent-guard --enable sast --enable ai-security --root "$P"
human approve --protected --root "$P"
rm -rf "$P/.adbox/state"; agent task-start --id T-1 --root "$P"
agent scan --root "$P";                       expect "scan all" 0
check "eight modules ran" '.scan | keys | length == 8'
agent findings --root "$P"
check "findings from all eight" '[.findings[].module] | unique | length == 8'
TOTAL=$(printf '%s' "$out" | jq '.count')
SC_ID=$(printf '%s' "$out" | jq -r '[.findings[] | select(.module == "supply-chain")][0].id')
VF_ID=$(printf '%s' "$out" | jq -r '[.findings[] | select(.module == "verification")][0].id')
agent gate --root "$P";                       expect "gate fails" 1

section "M.3 mixed: only secrets on"
cp "$P/.adbox/config.toml" "$WORK/config.before"
agent module --disable supply-chain --disable verification --disable task-contract --disable access \
  --disable agent-guard --disable sast --disable ai-security --root "$P"
expect "an agent may propose it, but the config is now unsigned" 3
check "secrets is the only module left" '.enabled == ["secrets"] and .protected_approved == false'
assert "only the enabled line changed in config.toml" \
  '[ "$(diff "$WORK/config.before" "$P/.adbox/config.toml" | grep -c "^[<>]")" = 2 ] && grep -q "^enabled = \[\"secrets\"\]$" "$P/.adbox/config.toml"'
agent gate --root "$P";                       expect "unsigned change: a human must decide" 3
agent audit --root "$P"
check "change journaled with before/after" '[.entries[] | select(.event == "modules.changed")] | last | .data.after == ["secrets"]'
human approve --protected --root "$P"
agent gate --root "$P";                       expect "signed: only shadow secrets remain, gate passes" 0
check "disabled findings are not counted" '.disabled >= 4 and (.blocking | length) == 0'
check "the gate says so" '.notes | map(test("disabled modules")) | any'
agent status --root "$P"
check "status separates disabled findings" ".findings.disabled >= 4 and .findings.open + .findings.disabled == $TOTAL"
agent next --root "$P"
check "next never points at a disabled module" '(.next == null) or (.next.module == "secrets")'
agent findings --root "$P"
check "disabled findings are kept, marked disabled" "([.findings[] | select(.decision == \"disabled\")] | length) == $TOTAL - ([.findings[] | select(.module == \"secrets\")] | length)"
agent verify --id "$SC_ID" --root "$P";       expect "verify of a disabled module's finding does not close it" 1
check "reason: module disabled" '.verified[0].error | test("disabled")'
agent fix --id "$SC_ID" --root "$P";          expect "fix refused" 2
check "reason: module disabled" '.error | test("supply-chain is disabled")'
agent scan --root "$P";                       expect "scan runs secrets only" 0
check "scan keys" '.scan | keys == ["secrets"]'
agent findings --all --root "$P"
check "disabled findings still open after a scan (not closed by absence)" "[.findings[] | select(.id == \"$SC_ID\" or .id == \"$VF_ID\") | .status] == [\"open\",\"open\"]"
hook pre-tool-use '{"tool_name":"Bash","tool_input":{"command":"npm install adbox-surely-missing-pkg-9f3k2"},"cwd":"'"$P"'"}'
assert "package check is off with supply-chain (hook allows, no output)" '[ -z "$out" ]'
hook pre-tool-use '{"tool_name":"Write","tool_input":{"file_path":"'"$P"'/.adbox/policy.toml"},"cwd":"'"$P"'"}'
check ".adbox/ guard is core: still on" '.hookSpecificOutput.permissionDecision == "deny"'
hook pre-tool-use '{"tool_name":"Bash","tool_input":{"command":"adbox approve --protected"},"cwd":"'"$P"'"}'
check "human-only guard is core: still on" '.hookSpecificOutput.permissionDecision == "deny"'
hook stop "{\"cwd\":\"$P\"}"
assert "Stop hook does not block on a disabled module" '! printf "%s" "$out" | grep -q "\"decision\":\"block\""'
agent findings --all --root "$P"
check "Stop hook did not close the weakened-test finding while verification was off" "[.findings[] | select(.id == \"$VF_ID\")][0].status == \"open\""

section "M.4 verification back on"
human module --enable verification --root "$P"
human approve --protected --root "$P"
agent gate --root "$P";                       expect "its kept finding blocks again" 1
check "blocking is the weakened test" "[.blocking[].id] == [\"$VF_ID\"]"
hook stop "{\"cwd\":\"$P\"}"
check "Stop hook blocks again" '.decision == "block" and (.reason | test("test"))'
git -C "$P" checkout -q -- test
hook stop "{\"cwd\":\"$P\"}"
assert "test restored: hook closes it, the agent may stop" '! printf "%s" "$out" | grep -q "\"decision\":\"block\""'

section "M.5 errors and edge cases"
agent module --root "$P";                     expect "no arguments" 2
agent module --enable nope --root "$P";       expect "unknown module" 2
check "lists known modules" '.error | test("supply-chain, secrets, verification")'
agent module --enable secrets --disable secrets --root "$P"; expect "enable and disable the same module" 2
agent module --enable secrets --root "$P";    expect "no-op change" 0
check "nothing written" '.changed == false'
human module --disable supply-chain --disable secrets --disable verification --disable task-contract --disable access \
  --disable agent-guard --disable sast --disable ai-security --root "$P"
human approve --protected --root "$P"
agent scan --root "$P";                       expect "every module off: scan is empty" 0
check "no module ran" '.scan == {}'
agent gate --root "$P";                       expect "every module off: nothing counts" 0
cat > "$WORK/import.sarif" <<'S'
{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"opengrep","rules":[{"id":"sql-injection"}]}},
 "results":[{"ruleId":"sql-injection","level":"error","message":{"text":"query built from input"},
 "locations":[{"physicalLocation":{"artifactLocation":{"uri":"app.js"},"region":{"startLine":3}}}]}]}]}
S
agent import-sarif --file "$WORK/import.sarif" --root "$P"; expect "import" 0
agent gate --root "$P"
check "imported findings are not owned by a built-in module and still count" '([.blocking[], .would_block[]] | map(select(.module | startswith("import/"))) | length) == 1'
human module --enable supply-chain --enable secrets --enable verification --enable task-contract --enable access --root "$P"
human approve --protected --root "$P"
agent status --root "$P"
check "all five back" ".modules == $ALL"

section "M.6 the panel switches modules through the same command"
serve_start "$P"
api modules
check "panel lists five modules, all enabled" '[.result.modules[] | select(.enabled)] | length == 5'
api module '{"disable":["secrets"]}'
assert "HTTP 200" '[ "$rc" = 200 ]'
check "secrets off, config unsigned (exit 3)" '.exit_code == 3 and .result.enabled == ["supply-chain","verification","task-contract","access"]'
api modules
check "panel shows secrets off" '[.result.modules[] | select(.manifest.id == "secrets")][0].enabled == false'
api approve '{"protected":true}'
assert "the panel cannot sign the change (403)" '[ "$rc" = 403 ]'
serve_stop
human approve --protected --root "$P"
agent status --root "$P"
check "after a human signs: secrets stays off" '.modules == ["supply-chain","verification","task-contract","access"] and .protected_approved == true'

summary "modules"
