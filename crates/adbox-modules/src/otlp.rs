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

/// One request a server span describes: what the SLO check measures.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RequestSample {
    pub service: String,
    pub environment: String,
    pub commit: String,
    pub method: String,
    /// `http.route` when the framework sets it, else the path without its query.
    pub route: String,
    /// The concrete path and query of this request, replayable.
    pub target: String,
    pub status_code: Option<u16>,
    pub error: bool,
    pub duration_ms: f64,
    pub time_unix_nano: String,
}

fn nanos(v: &Value) -> Option<u128> {
    match v {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.as_u64().map(u128::from),
        _ => None,
    }
}

/// Server spans of an OTLP trace export (kind SERVER, or an HTTP span without a parent).
pub fn requests_from_traces(doc: &Value) -> Vec<RequestSample> {
    let mut out = vec![];
    for rs in doc["resourceSpans"].as_array().into_iter().flatten() {
        let (service, environment, commit) = resource(&rs["resource"]);
        for ss in rs["scopeSpans"].as_array().into_iter().flatten() {
            for s in ss["spans"].as_array().into_iter().flatten() {
                let a = attrs(&s["attributes"]);
                let (method, target, status_code) = request(&a);
                let server = s["kind"].as_i64() == Some(2) || s["kind"] == "SPAN_KIND_SERVER";
                let root = s["parentSpanId"].as_str().unwrap_or("").is_empty();
                if !(server || (root && !method.is_empty())) {
                    continue;
                }
                let (Some(start), Some(end)) = (nanos(&s["startTimeUnixNano"]), nanos(&s["endTimeUnixNano"])) else {
                    continue;
                };
                let mut route = pick(&a, &["http.route"]);
                if route.is_empty() {
                    route = target.split('?').next().unwrap_or("").to_string();
                }
                if route.is_empty() {
                    route = s["name"].as_str().unwrap_or("").to_string();
                }
                let error = s["status"]["code"].as_i64() == Some(2)
                    || s["status"]["code"] == "STATUS_CODE_ERROR"
                    || status_code.is_some_and(|c| c >= 500);
                out.push(RequestSample {
                    service: service.clone(),
                    environment: environment.clone(),
                    commit: commit.clone(),
                    method,
                    route,
                    target,
                    status_code,
                    error,
                    duration_ms: end.saturating_sub(start) as f64 / 1e6,
                    time_unix_nano: end.to_string(),
                });
            }
        }
    }
    out
}

// ---------- OTLP/HTTP protobuf ----------
//
// A protobuf export is turned into the JSON encoding above, so one parser serves both. Only the
// fields adbox reads are decoded (opentelemetry-proto v1 field numbers); everything else is skipped.

enum Field<'a> {
    Varint(u64),
    Fixed64(u64),
    Bytes(&'a [u8]),
    /// read and skipped: no field adbox uses is fixed32
    Fixed32,
}

fn varint(b: &[u8], i: &mut usize) -> anyhow::Result<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *b.get(*i).ok_or_else(|| anyhow::anyhow!("truncated varint"))?;
        *i += 1;
        v |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(v);
        }
    }
    anyhow::bail!("varint too long")
}

fn fields(b: &[u8]) -> anyhow::Result<Vec<(u64, Field<'_>)>> {
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        let key = varint(b, &mut i)?;
        let (num, wire) = (key >> 3, key & 7);
        let take = |i: &mut usize, n: usize| -> anyhow::Result<&[u8]> {
            let s = b.get(*i..*i + n).ok_or_else(|| anyhow::anyhow!("truncated field {num}"))?;
            *i += n;
            Ok(s)
        };
        let f = match wire {
            0 => Field::Varint(varint(b, &mut i)?),
            1 => Field::Fixed64(u64::from_le_bytes(take(&mut i, 8)?.try_into()?)),
            2 => {
                let n = varint(b, &mut i)? as usize;
                Field::Bytes(take(&mut i, n)?)
            }
            5 => {
                take(&mut i, 4)?;
                Field::Fixed32
            }
            w => anyhow::bail!("unsupported wire type {w} (field {num})"),
        };
        out.push((num, f));
    }
    Ok(out)
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn pb_any(b: &[u8]) -> anyhow::Result<Value> {
    let mut v = serde_json::Map::new();
    for (n, f) in fields(b)? {
        match (n, f) {
            (1, Field::Bytes(s)) => v.insert("stringValue".into(), Value::String(text(s))),
            (2, Field::Varint(x)) => v.insert("boolValue".into(), Value::Bool(x != 0)),
            (3, Field::Varint(x)) => v.insert("intValue".into(), Value::String((x as i64).to_string())),
            (4, Field::Fixed64(x)) => v.insert("doubleValue".into(), serde_json::json!(f64::from_bits(x))),
            (7, Field::Bytes(s)) => v.insert("bytesValue".into(), Value::String(hex_of(s))),
            _ => None,
        };
    }
    Ok(Value::Object(v))
}

fn pb_kv(b: &[u8]) -> anyhow::Result<Value> {
    let (mut key, mut value) = (String::new(), Value::Object(Default::default()));
    for (n, f) in fields(b)? {
        match (n, f) {
            (1, Field::Bytes(s)) => key = text(s),
            (2, Field::Bytes(s)) => value = pb_any(s)?,
            _ => {}
        }
    }
    Ok(serde_json::json!({"key": key, "value": value}))
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn pb_resource(b: &[u8]) -> anyhow::Result<Value> {
    let mut attrs = vec![];
    for (n, f) in fields(b)? {
        if let (1, Field::Bytes(s)) = (n, f) {
            attrs.push(pb_kv(s)?);
        }
    }
    Ok(serde_json::json!({"attributes": attrs}))
}

fn pb_event(b: &[u8]) -> anyhow::Result<Value> {
    let mut e = serde_json::json!({"attributes": []});
    for (n, f) in fields(b)? {
        match (n, f) {
            (1, Field::Fixed64(t)) => e["timeUnixNano"] = Value::String(t.to_string()),
            (2, Field::Bytes(s)) => e["name"] = Value::String(text(s)),
            (3, Field::Bytes(s)) => e["attributes"].as_array_mut().unwrap().push(pb_kv(s)?),
            _ => {}
        }
    }
    Ok(e)
}

fn pb_span(b: &[u8]) -> anyhow::Result<Value> {
    let mut s = serde_json::json!({"attributes": [], "events": []});
    for (n, f) in fields(b)? {
        match (n, f) {
            (1, Field::Bytes(x)) => s["traceId"] = Value::String(hex_of(x)),
            (2, Field::Bytes(x)) => s["spanId"] = Value::String(hex_of(x)),
            (4, Field::Bytes(x)) => s["parentSpanId"] = Value::String(hex_of(x)),
            (5, Field::Bytes(x)) => s["name"] = Value::String(text(x)),
            (6, Field::Varint(k)) => s["kind"] = serde_json::json!(k),
            (7, Field::Fixed64(t)) => s["startTimeUnixNano"] = Value::String(t.to_string()),
            (8, Field::Fixed64(t)) => s["endTimeUnixNano"] = Value::String(t.to_string()),
            (9, Field::Bytes(x)) => s["attributes"].as_array_mut().unwrap().push(pb_kv(x)?),
            (11, Field::Bytes(x)) => s["events"].as_array_mut().unwrap().push(pb_event(x)?),
            (15, Field::Bytes(x)) => {
                let mut st = serde_json::json!({});
                for (n, f) in fields(x)? {
                    match (n, f) {
                        (2, Field::Bytes(m)) => st["message"] = Value::String(text(m)),
                        (3, Field::Varint(c)) => st["code"] = serde_json::json!(c),
                        _ => {}
                    }
                }
                s["status"] = st;
            }
            _ => {}
        }
    }
    Ok(s)
}

fn pb_log(b: &[u8]) -> anyhow::Result<Value> {
    let mut r = serde_json::json!({"attributes": []});
    for (n, f) in fields(b)? {
        match (n, f) {
            (1, Field::Fixed64(t)) => r["timeUnixNano"] = Value::String(t.to_string()),
            (2, Field::Varint(s)) => r["severityNumber"] = serde_json::json!(s),
            (3, Field::Bytes(x)) => r["severityText"] = Value::String(text(x)),
            (5, Field::Bytes(x)) => r["body"] = pb_any(x)?,
            (6, Field::Bytes(x)) => r["attributes"].as_array_mut().unwrap().push(pb_kv(x)?),
            (9, Field::Bytes(x)) => r["traceId"] = Value::String(hex_of(x)),
            (10, Field::Bytes(x)) => r["spanId"] = Value::String(hex_of(x)),
            _ => {}
        }
    }
    Ok(r)
}

/// `ExportTraceServiceRequest` or `ExportLogsServiceRequest` (protobuf) → the OTLP JSON encoding.
pub fn proto_to_json(logs: bool, b: &[u8]) -> anyhow::Result<Value> {
    let (outer, inner, leaf) =
        if logs { ("resourceLogs", "scopeLogs", "logRecords") } else { ("resourceSpans", "scopeSpans", "spans") };
    let mut resources = vec![];
    for (n, f) in fields(b)? {
        let (1, Field::Bytes(rb)) = (n, f) else { continue };
        let mut res = serde_json::json!({"resource": {"attributes": []}, inner: []});
        for (n, f) in fields(rb)? {
            match (n, f) {
                (1, Field::Bytes(x)) => res["resource"] = pb_resource(x)?,
                (2, Field::Bytes(x)) => {
                    let mut items = vec![];
                    for (n, f) in fields(x)? {
                        if let (2, Field::Bytes(y)) = (n, f) {
                            items.push(if logs { pb_log(y)? } else { pb_span(y)? });
                        }
                    }
                    res[inner].as_array_mut().unwrap().push(serde_json::json!({ leaf: items }));
                }
                _ => {}
            }
        }
        resources.push(res);
    }
    Ok(serde_json::json!({ outer: resources }))
}

/// Parse an OTLP/HTTP body by its content type: JSON or protobuf. Anything else is refused.
pub fn decode_body(logs: bool, content_type: &str, body: &[u8]) -> anyhow::Result<Value> {
    let ct = content_type.trim_start().to_ascii_lowercase();
    if ct.starts_with("application/json") {
        Ok(serde_json::from_slice(body)?)
    } else if ct.starts_with("application/x-protobuf") || ct.starts_with("application/protobuf") {
        proto_to_json(logs, body)
    } else {
        anyhow::bail!(
            "unsupported content type {content_type:?}: OTLP/HTTP is application/json or application/x-protobuf"
        )
    }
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
