//! MCP over stdio (newline-delimited JSON-RPC 2.0). The tool list is the `mcp: true` part of the
//! command registry: status, next, explain, run, verify, gate, request_approval. Module commands are
//! reached through `run`, so the tool list stays small in the agent's context.

use adbox_engine::registry::{commands, dispatch, input_schema, Via};
use serde_json::{json, Map, Value};
use std::io::{BufRead, Write};
use std::path::Path;

pub const PROTOCOL: &str = "2025-06-18";

const INSTRUCTIONS: &str =
    "Agent Dev Box checks your work independently. Loop: status -> next -> fix (via run) -> verify -> gate. \
Your word does not close a finding: only `verify` re-running the check does. Gate exit 1 means work remains; \
exit 3 means a human must decide (use request_approval, never try to approve yourself).";

pub fn handle(root: &Path, msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let result: Result<Value, (i64, String)> = match method {
        "initialize" => Ok(json!({
            "protocolVersion": params.get("protocolVersion").and_then(|v| v.as_str()).unwrap_or(PROTOCOL),
            "capabilities": {"tools": {"listChanged": false}},
            "serverInfo": {"name": "adbox", "version": env!("CARGO_PKG_VERSION")},
            "instructions": INSTRUCTIONS,
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": commands().iter().filter(|c| c.mcp).map(|c| json!({
            "name": c.name, "description": c.summary, "inputSchema": input_schema(c),
        })).collect::<Vec<_>>()})),
        "tools/call" => {
            let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args: Map<String, Value> =
                params.get("arguments").and_then(|a| a.as_object()).cloned().unwrap_or_default();
            match commands().into_iter().find(|c| c.name == name && c.mcp) {
                None => Err((-32602, format!("unknown tool {name}"))),
                Some(_) => {
                    let o = dispatch(name, root, &args, Via::Mcp);
                    let body = json!({"exit_code": o.exit, "result": o.json});
                    Ok(json!({
                        "content": [{"type": "text", "text": serde_json::to_string_pretty(&body).unwrap_or_default()}],
                        "structuredContent": body,
                        "isError": o.exit == 2,
                    }))
                }
            }
        }
        m if m.starts_with("notifications/") => return None,
        m => Err((-32601, format!("method not found: {m}"))),
    };
    let id = id?; // requests without id are notifications
    Some(match result {
        Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
        Err((code, message)) => json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}),
    })
}

pub fn serve(root: &Path) -> anyhow::Result<()> {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(root, &msg),
            Err(e) => Some(json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": e.to_string()}})),
        };
        if let Some(r) = reply {
            writeln!(out, "{}", serde_json::to_string(&r)?)?;
            out.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_and_tools() {
        let d = tempfile::tempdir().unwrap();
        let r = handle(
            d.path(),
            &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}),
        )
        .unwrap();
        assert_eq!(r["result"]["protocolVersion"], "2025-03-26");
        assert!(handle(d.path(), &json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).is_none());
        let r = handle(d.path(), &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})).unwrap();
        assert_eq!(r["result"]["tools"].as_array().unwrap().len(), 7);
        let r =
            handle(d.path(), &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "scan"}}))
                .unwrap();
        assert_eq!(r["error"]["code"], -32602, "scan is reached through run, not as a tool");
        let r =
            handle(d.path(), &json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "gate"}}))
                .unwrap();
        assert_eq!(r["result"]["isError"], true, "no .adbox here: run error, exit 2");
        assert_eq!(r["result"]["structuredContent"]["exit_code"], 2);
    }
}
