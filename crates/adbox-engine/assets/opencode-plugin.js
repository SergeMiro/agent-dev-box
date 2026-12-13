// Installed by `adbox agent-install --agent opencode`; reinstalling overwrites this file.
//
// OpenCode has no command hooks, so this plugin is the bridge:
//   tool.execute.before -> `adbox hook pre-tool-use`  (a deny throws, and OpenCode does not run the tool)
//   session.idle        -> `adbox hook stop`          (a failed gate goes back to the session as a prompt)
// The tool call is translated to the Claude Code hook format that adbox reads.
import { spawnSync } from "node:child_process";

const ADBOX = process.env.ADBOX_BIN || __ADBOX_BIN__;

function hook(sub, input, cwd) {
  const r = spawnSync(ADBOX, ["hook", sub], {
    input: JSON.stringify(input),
    cwd,
    encoding: "utf8",
    timeout: 300_000,
  });
  if (r.error) throw new Error(`adbox hook ${sub} could not run (${r.error.message}); remove .opencode/plugins/adbox.js to work without adbox`);
  const out = (r.stdout || "").trim();
  return out ? JSON.parse(out) : null;
}

export const Adbox = async ({ client, directory }) => {
  const busy = new Set();
  return {
    "tool.execute.before": async (input, output) => {
      // fails closed: if adbox cannot answer, the tool does not run
      const res = hook(
        "pre-tool-use",
        {
          hook_event_name: "PreToolUse",
          session_id: input.sessionID,
          cwd: directory,
          tool_name: input.tool,
          tool_input: output.args ?? {},
        },
        directory,
      );
      const d = res?.hookSpecificOutput;
      if (d?.permissionDecision === "deny") throw new Error(d.permissionDecisionReason || "adbox denied this tool call");
    },
    event: async ({ event }) => {
      const idle = event.type === "session.idle";
      const sid = event.properties?.sessionID;
      if (!idle || !sid || busy.has(sid)) return;
      busy.add(sid);
      try {
        const res = hook("stop", { hook_event_name: "Stop", session_id: sid, cwd: directory }, directory);
        if (res?.decision === "block" && res.reason) {
          await client.session.prompt({ path: { id: sid }, body: { parts: [{ type: "text", text: res.reason }] } });
        } else if (res?.systemMessage) {
          await client.app.log({ body: { service: "adbox", level: "warn", message: res.systemMessage } }).catch(() => {});
        }
      } catch (e) {
        await client.app.log({ body: { service: "adbox", level: "error", message: String(e) } }).catch(() => {});
      } finally {
        busy.delete(sid);
      }
    },
  };
};
