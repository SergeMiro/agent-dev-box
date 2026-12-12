//! OTLP/HTTP JSON intake: errors out of traces and logs, with their stack and the request that failed.
//!
//! Only what adbox needs is read: spans with status ERROR or an `exception` event, and log records of
//! severity ERROR or above. Everything is keyed by the OpenTelemetry semantic conventions
//! (`exception.*`, `http.request.method`, `url.path`, `url.query`, `http.route`, `service.name`,
//! `deployment.environment`, `vcs.commit`), with the older `http.method` / `http.target` as fallbacks.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// One error seen at runtime.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ErrorEvent {
    pub trace_id: String,
    pub span_id: String,
    pub span: String,
    pub service: String,
    pub environment: String,
    /// Commit the environment runs, from the resource (`vcs.commit`, `vcs.ref.head.revision`).
    pub commit: String,
    pub exception_type: String,
    pub message: String,
    pub stacktrace: String,
    pub method: String,
    /// Path and query of the failing request, replayable.
    pub target: String,
    pub status_code: Option<u16>,
    pub time_unix_nano: String,
    /// `trace` or `log`.
    pub source: String,
}

fn any_value(v: &Value) -> Option<String> {
    for k in ["stringValue", "intValue", "doubleValue", "boolValue"] {
        if let Some(x) = v.get(k) {
            return Some(match x {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            });
        }
    }
    None
}

fn attrs(list: &Value) -> BTreeMap<String, String> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| Some((a["key"].as_str()?.to_string(), any_value(&a["value"])?)))
        .collect()
}

fn pick(m: &BTreeMap<String, String>, keys: &[&str]) -> String {
    keys.iter().find_map(|k| m.get(*k).cloned()).unwrap_or_default()
}

fn resource(r: &Value) -> (String, String, String) {
    let a = attrs(&r["attributes"]);
    (
        pick(&a, &["service.name"]),
        pick(&a, &["deployment.environment.name", "deployment.environment"]),
        pick(&a, &["vcs.commit", "vcs.ref.head.revision", "service.version"]),
    )
}

fn request(a: &BTreeMap<String, String>) -> (String, String, Option<u16>) {
    let method = pick(a, &["http.request.method", "http.method"]);
    let mut target = pick(a, &["http.target"]);
    if target.is_empty() {
        let path = pick(a, &["url.path"]);
        let q = pick(a, &["url.query"]);
        target = if q.is_empty() { path } else { format!("{path}?{q}") };
    }
    let status = pick(a, &["http.response.status_code", "http.status_code"]).parse().ok();
    (method, target, status)
}

/// Errors in an OTLP `ExportTraceServiceRequest` (JSON encoding).
pub fn errors_from_traces(doc: &Value) -> Vec<ErrorEvent> {
    let mut out = vec![];
    for rs in doc["resourceSpans"].as_array().into_iter().flatten() {
        let (service, environment, commit) = resource(&rs["resource"]);
        for ss in rs["scopeSpans"].as_array().into_iter().flatten() {
            for s in ss["spans"].as_array().into_iter().flatten() {
                let a = attrs(&s["attributes"]);
                let exc = s["events"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|e| e["name"] == "exception")
                    .map(|e| attrs(&e["attributes"]));
                let status_error =
                    s["status"]["code"].as_i64() == Some(2) || s["status"]["code"] == "STATUS_CODE_ERROR";
                if exc.is_none() && !status_error {
                    continue;
                }
                let e = exc.unwrap_or_default();
                let (method, target, status_code) = request(&a);
                out.push(ErrorEvent {
                    trace_id: s["traceId"].as_str().unwrap_or("").to_string(),
                    span_id: s["spanId"].as_str().unwrap_or("").to_string(),
                    span: s["name"].as_str().unwrap_or("").to_string(),
                    service: service.clone(),
                    environment: environment.clone(),
                    commit: commit.clone(),
                    exception_type: pick(&e, &["exception.type"]),
                    message: {
                        let m = pick(&e, &["exception.message"]);
                        if m.is_empty() {
                            s["status"]["message"].as_str().unwrap_or("").to_string()
                        } else {
                            m
                        }
                    },
                    stacktrace: pick(&e, &["exception.stacktrace"]),
                    method,
                    target,
                    status_code,
                    time_unix_nano: s["endTimeUnixNano"].as_str().unwrap_or("").to_string(),
                    source: "trace".into(),
                });
            }
        }
    }
    out
}

/// Errors in an OTLP `ExportLogsServiceRequest`: records of severity ERROR (17) or above.
pub fn errors_from_logs(doc: &Value) -> Vec<ErrorEvent> {
    let mut out = vec![];
    for rl in doc["resourceLogs"].as_array().into_iter().flatten() {
        let (service, environment, commit) = resource(&rl["resource"]);
        for sl in rl["scopeLogs"].as_array().into_iter().flatten() {
            for r in sl["logRecords"].as_array().into_iter().flatten() {
                if r["severityNumber"].as_i64().unwrap_or(0) < 17 {
                    continue;
                }
                let a = attrs(&r["attributes"]);
                let (method, target, status_code) = request(&a);
                let body = any_value(&r["body"]).unwrap_or_default();
                out.push(ErrorEvent {
                    trace_id: r["traceId"].as_str().unwrap_or("").to_string(),
                    span_id: r["spanId"].as_str().unwrap_or("").to_string(),
                    span: String::new(),
                    service: service.clone(),
                    environment: environment.clone(),
                    commit: commit.clone(),
                    exception_type: pick(&a, &["exception.type"]),
                    message: {
                        let m = pick(&a, &["exception.message"]);
                        if m.is_empty() {
                            body
                        } else {
                            m
                        }
                    },
                    stacktrace: pick(&a, &["exception.stacktrace"]),
                    method,
                    target,
                    status_code,
                    time_unix_nano: r["timeUnixNano"].as_str().unwrap_or("").to_string(),
                    source: "log".into(),
                });
            }
        }
    }
    out
}

/// A stack frame: file, line, function.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Frame {
    pub file: String,
    pub line: u32,
    pub function: String,
}

/// Node (`at fn (/p/f.js:12:5)`, `at /p/f.js:12:5`) and Python (`File "/p/f.py", line 12, in fn`)
/// stack traces, innermost first.
pub fn frames(stack: &str) -> Vec<Frame> {
    let mut out = vec![];
    let py = regex::Regex::new(r#"File "([^"]+)", line (\d+)(?:, in (\S+))?"#).unwrap();
    let node = regex::Regex::new(r"^\s*at (?:(.+?) \()?(?:file://)?(/[^():]+):(\d+)(?::\d+)?\)?\s*$").unwrap();
    let mut python = vec![];
    for l in stack.lines() {
        if let Some(c) = node.captures(l) {
            out.push(Frame {
                file: c[2].to_string(),
                line: c[3].parse().unwrap_or(0),
                function: c.get(1).map(|m| m.as_str().to_string()).unwrap_or_default(),
            });
        } else if let Some(c) = py.captures(l) {
            python.push(Frame {
                file: c[1].to_string(),
                line: c[2].parse().unwrap_or(0),
                function: c.get(3).map(|m| m.as_str().to_string()).unwrap_or_default(),
            });
        }
    }
    // Python prints the innermost frame last
    python.reverse();
    out.extend(python);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn kv(k: &str, v: &str) -> Value {
        json!({"key": k, "value": {"stringValue": v}})
    }

    #[test]
    fn errors_from_a_trace_export() {
        let doc = json!({"resourceSpans": [{
        "resource": {"attributes": [kv("service.name", "shop"), kv("deployment.environment", "test"), kv("vcs.commit", "abc123")]},
        "scopeSpans": [{"spans": [
            {"traceId": "t1", "spanId": "s1", "name": "GET /price", "status": {"code": 2},
             "attributes": [kv("http.request.method", "GET"), kv("url.path", "/price"), kv("url.query", "qty=3"),
                            {"key": "http.response.status_code", "value": {"intValue": "500"}}],
             "events": [{"name": "exception", "attributes": [kv("exception.type", "TypeError"),
                kv("exception.message", "Cannot read properties of undefined"),
                kv("exception.stacktrace", "TypeError: x\n    at price (/srv/app/src/price.js:4:28)\n    at Server.<anonymous> (/srv/app/server.js:9:20)")]}]},
            {"traceId": "t1", "spanId": "s2", "name": "ok", "status": {"code": 1}}
        ]}]}]});
        let e = errors_from_traces(&doc);
        assert_eq!(e.len(), 1, "only the failing span");
        let e = &e[0];
        assert_eq!((e.service.as_str(), e.environment.as_str(), e.commit.as_str()), ("shop", "test", "abc123"));
        assert_eq!((e.method.as_str(), e.target.as_str(), e.status_code), ("GET", "/price?qty=3", Some(500)));
        let f = frames(&e.stacktrace);
        assert_eq!(f[0], Frame { file: "/srv/app/src/price.js".into(), line: 4, function: "price".into() });
        assert_eq!(f[1].file, "/srv/app/server.js");
    }

    #[test]
    fn python_frames_and_logs() {
        let st = "Traceback (most recent call last):\n  File \"/a/app.py\", line 10, in handler\n    x()\n  File \"/a/lib.py\", line 3, in x\n    1/0\nZeroDivisionError: division by zero";
        let f = frames(st);
        assert_eq!((f[0].file.as_str(), f[0].line, f[0].function.as_str()), ("/a/lib.py", 3, "x"));
        let doc = json!({"resourceLogs": [{"resource": {"attributes": [kv("service.name", "api")]}, "scopeLogs": [{"logRecords": [
            {"severityNumber": 9, "body": {"stringValue": "info"}},
            {"severityNumber": 17, "body": {"stringValue": "boom"}, "traceId": "t9",
             "attributes": [kv("exception.type", "ZeroDivisionError"), kv("exception.stacktrace", st)]}]}]}]});
        let e = errors_from_logs(&doc);
        assert_eq!(e.len(), 1);
        assert_eq!(
            (e[0].exception_type.as_str(), e[0].message.as_str(), e[0].trace_id.as_str()),
            ("ZeroDivisionError", "boom", "t9")
        );
    }
}
