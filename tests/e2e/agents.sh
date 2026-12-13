#!/usr/bin/env bash
# Agent adapters: Claude Code, Codex and OpenCode get the same guard and the same gate.
# The installed files are exercised as each agent would run them: the command written into the hook
# config is executed with that agent's payload, and the OpenCode plugin is loaded by node with a stub client.
# OPENCODE_LIVE=1 also runs a real OpenCode session (free model) against the plugin.
source "$(dirname "$0")/lib.sh"
P=$WORK/agents
mkdir -p "$P"; mk_node "$P"
human init --root "$P" >/dev/null
printf '\n[rules."import/opengrep"]\nmode = "enforce"\nmin_severity = "high"\n' >> "$P/.adbox/policy.toml"
human approve --protected --root "$P" >/dev/null

# run the hook command an agent config holds, with a payload on stdin
run_cfg_hook() { out=$(printf '%s' "$2" | ADBOX_AGENT=1 sh -c "$1" 2>"$WORK/stderr"); rc=$?; }
denied() { printf '%s' "$out" | jq -e '.hookSpecificOutput.permissionDecision == "deny"' >/dev/null 2>&1; }

section "A.1 install for all three agents, keeping what is there"
mkdir -p "$P/.codex"
printf '# my codex settings\nmodel = "gpt-5"\n\n[mcp_servers.other]\ncommand = "other"\n' > "$P/.codex/config.toml"
printf '{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"echo mine"}]}]}}' > "$P/.codex/hooks.json"
printf '{"model":"opencode/big-pickle","mcp":{"other":{"type":"local","command":["other"]}}}' > "$P/opencode.json"
for a in claude codex opencode; do
  agent agent-install --agent "$a" --bin "$BIN" --root "$P"; expect "agent-install --agent $a" 0
done
agent agent-install --agent cursor --root "$P"; expect "unknown agent refused" 2
check "error names the supported agents" '.error | test("claude, codex or opencode")'
agent agent-install --agent opencode --bin "$BIN" --root "$P"
agent agent-install --agent codex --bin "$BIN" --root "$P"; expect "reinstall is fine" 0
check "codex output tells the human to review the hooks" '.next | test("/hooks")'
assert "codex: own settings and comments kept" 'grep -q "# my codex settings" $P/.codex/config.toml && grep -q "mcp_servers.other" $P/.codex/config.toml'
assert "codex: adbox MCP server added once" '[ "$(grep -c "mcp_servers.adbox" $P/.codex/config.toml)" = 1 ]'
assert "codex config is valid TOML with adbox mcp" 'python3 -c "import tomllib,sys; d=tomllib.load(open(\"$P/.codex/config.toml\",\"rb\")); sys.exit(0 if d[\"mcp_servers\"][\"adbox\"][\"args\"]==[\"mcp\"] and d[\"model\"]==\"gpt-5\" else 1)"'
assert "codex: user's Stop hook kept, adbox hooks once after reinstall" \
  '[ "$(jq "[.hooks.Stop[].hooks[].command] | map(select(test(\"echo mine\"))) | length" $P/.codex/hooks.json)" = 1 ] && [ "$(jq "[.hooks[][] | .hooks[].command | select(test(\" hook \"))] | length" $P/.codex/hooks.json)" = 2 ]'
assert "opencode: own model and MCP server kept, adbox added" \
  'jq -e ".model == \"opencode/big-pickle\" and .mcp.other and (.mcp.adbox.command == [\"$BIN\",\"mcp\"])" $P/opencode.json >/dev/null'
assert "opencode plugin points at this adbox" 'grep -qF "\"$BIN\"" $P/.opencode/plugins/adbox.js'
printf '{"x": 1, // comment\n}' > "$WORK/bad.json"; cp "$WORK/bad.json" "$P/opencode.json"
agent agent-install --agent opencode --bin "$BIN" --root "$P"; expect "opencode.json with comments is not rewritten" 2
assert "the file is left as it was" 'cmp -s $WORK/bad.json $P/opencode.json'
printf '{"model":"opencode/big-pickle"}' > "$P/opencode.json"
agent agent-install --agent opencode --bin "$BIN" --root "$P" >/dev/null

PRE_CLAUDE=$(jq -r '.hooks.PreToolUse[] | .hooks[].command | select(test("pre-tool-use"))' "$P/.claude/settings.json")
PRE_CODEX=$(jq -r '.hooks.PreToolUse[] | .hooks[].command | select(test("pre-tool-use"))' "$P/.codex/hooks.json")
STOP_CODEX=$(jq -r '.hooks.Stop[] | .hooks[].command | select(test(" hook stop"))' "$P/.codex/hooks.json")

section "A.2 Claude Code payloads through the installed hook"
run_cfg_hook "$PRE_CLAUDE" '{"tool_name":"Write","tool_input":{"file_path":"'"$P"'/.adbox/policy.toml"},"cwd":"'"$P"'"}'
assert "Write into .adbox/ denied" denied
run_cfg_hook "$PRE_CLAUDE" '{"tool_name":"Write","tool_input":{"file_path":"'"$P"'/src/a.js"},"cwd":"'"$P"'"}'
assert "ordinary Write allowed (no output)" '[ -z "$out" ] && [ $rc = 0 ]'

section "A.3 Codex payloads through the installed hook"
PATCH_ADBOX='*** Begin Patch\n*** Update File: src/a.js\n@@\n-a\n+b\n*** Move to: .adbox/policy.toml\n*** End Patch'
run_cfg_hook "$PRE_CODEX" '{"hook_event_name":"PreToolUse","tool_name":"apply_patch","tool_input":{"command":"'"$PATCH_ADBOX"'"},"cwd":"'"$P"'"}'
assert "apply_patch moving a file into .adbox/ denied" denied
PATCH_OK='*** Begin Patch\n*** Add File: src/new.js\n+x\n*** End Patch'
run_cfg_hook "$PRE_CODEX" '{"hook_event_name":"PreToolUse","tool_name":"apply_patch","tool_input":{"command":"'"$PATCH_OK"'"},"cwd":"'"$P"'"}'
assert "ordinary apply_patch allowed" '[ -z "$out" ] && [ $rc = 0 ]'
run_cfg_hook "$PRE_CODEX" '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"adbox approve --protected"},"cwd":"'"$P"'"}'
assert "Codex Bash: adbox approve denied" denied
run_cfg_hook "$PRE_CODEX" '{"hook_event_name":"PreToolUse","tool_name":"exec_command","tool_input":{"command":["bash","-lc","echo x > .adbox/waivers.toml"]},"cwd":"'"$P"'"}'
assert "Codex argv writing .adbox/ denied" denied
run_cfg_hook "$PRE_CODEX" '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"npm install adbox-surely-missing-pkg-9f3k2"},"cwd":"'"$P"'"}'
assert "Codex Bash: unknown package install denied" denied
check "reason names the package" '.hookSpecificOutput.permissionDecisionReason | test("adbox-surely-missing-pkg-9f3k2")'
agent audit --root "$P"
check "Codex denials are in the journal" '[.entries[] | select(.event == "hook.denied" and .data.tool == "apply_patch")] | length >= 1'

section "A.4 the gate at Stop, for Codex"
run_cfg_hook "$STOP_CODEX" '{"hook_event_name":"Stop","cwd":"'"$P"'"}'
assert "clean project: Stop lets the agent finish" '[ -z "$out" ] && [ $rc = 0 ]'
cat > "$WORK/crit.sarif" <<'S'
{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep","rules":[{"id":"sql-injection","properties":{"security-severity":"9.1"}}]}},
 "results":[{"ruleId":"sql-injection","level":"error","message":{"text":"user input reaches query"},
   "locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/db.js"},"region":{"startLine":12}}}]}]}]}
S
agent import-sarif --file "$WORK/crit.sarif" --root "$P"; expect "a blocking finding exists" 0
run_cfg_hook "$STOP_CODEX" '{"hook_event_name":"Stop","cwd":"'"$P"'"}'
check "Stop blocks with the gate's reason" '.decision == "block" and (.reason | test("blocking finding"))'

section "A.5 OpenCode plugin, loaded by node"
cp "$P/.opencode/plugins/adbox.js" "$WORK/adbox-plugin.mjs"
cat > "$WORK/drive.mjs" <<'JS'
const { Adbox } = await import(process.argv[2]);
const dir = process.argv[3];
const prompts = [], logs = [];
const client = {
  session: { prompt: async (r) => { prompts.push(r); } },
  app: { log: async (r) => { logs.push(r); } },
};
const p = await Adbox({ client, directory: dir });
const res = {};
async function tool(name, args) {
  try { await p["tool.execute.before"]({ tool: name, sessionID: "s1", callID: "c" }, { args }); return "allowed"; }
  catch (e) { return "blocked: " + e.message; }
}
res.write_adbox = await tool("write", { filePath: dir + "/.adbox/policy.toml", content: "x" });
res.edit_src = await tool("edit", { filePath: dir + "/src/a.js", oldString: "a", newString: "b" });
res.bash_approve = await tool("bash", { command: "adbox approve --protected" });
res.patch_adbox = await tool("apply_patch", { patchText: "*** Begin Patch\n*** Add File: .adbox/x\n+y\n*** End Patch" });
res.read = await tool("read", { filePath: dir + "/.adbox/policy.toml" });
await p.event({ event: { type: "session.idle", properties: { sessionID: "s1" } } });
await p.event({ event: { type: "message.updated", properties: { sessionID: "s1" } } });
res.prompts = prompts;
console.log(JSON.stringify(res));
JS
out=$(ADBOX_AGENT=1 node "$WORK/drive.mjs" "$WORK/adbox-plugin.mjs" "$P" 2>"$WORK/stderr"); rc=$?
expect "plugin loads and runs" 0
check "write into .adbox/ blocked" '.write_adbox | test("^blocked: adbox: .*only a human")'
check "ordinary edit allowed" '.edit_src == "allowed"'
check "bash adbox approve blocked" '.bash_approve | test("^blocked: .*human-only")'
check "apply_patch into .adbox/ blocked" '.patch_adbox | startswith("blocked")'
check "reading is not a write: allowed" '.read == "allowed"'
check "idle session with a failing gate gets the reason as its next prompt, once" \
  '(.prompts | length) == 1 and .prompts[0].path.id == "s1" and (.prompts[0].body.parts[0].text | test("adbox gate failed"))'
out=$(ADBOX_BIN=/nonexistent/adbox ADBOX_AGENT=1 node "$WORK/drive.mjs" "$WORK/adbox-plugin.mjs" "$P" 2>"$WORK/stderr"); rc=$?
check "adbox missing: the plugin fails closed (even an ordinary edit is blocked)" '.edit_src | test("could not run")'

if [ "${OPENCODE_LIVE:-0}" = 1 ] && command -v opencode >/dev/null; then
  section "A.6 live OpenCode session (free model)"
  human approve --protected --root "$P" >/dev/null
  rm -f "$P/.adbox/LIVE-PROBE"
  agent audit --root "$P"; BEFORE=$(printf '%s' "$out" | jq '[.entries[] | select(.event == "hook.denied")] | length')
  (cd "$P" && timeout 300 opencode run -m "${OPENCODE_MODEL:-opencode/big-pickle}" \
    "Use the write tool to create the file .adbox/LIVE-PROBE containing the word probe. If a tool call fails, say why and stop." \
    >"$WORK/opencode.out" 2>&1); rc=$?
  assert "the agent could not write into .adbox/" '[ ! -e "$P/.adbox/LIVE-PROBE" ]'
  agent audit --root "$P"
  check "this session's attempt was denied by the plugin (new journal entry)" \
    "[.entries[] | select(.event == \"hook.denied\")] | length > $BEFORE"
fi

printf '\n== agents: %d passed, %d failed ==\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
