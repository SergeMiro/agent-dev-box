//! SARIF 2.1.0 import: any scanner that speaks SARIF (Opengrep, CodeQL, Trivy, zizmor...) becomes findings.

use adbox_core::*;
use serde_json::{json, Value};

pub fn level_to_severity(result: &Value, rules: &Value) -> Severity {
    // security-severity (GitHub convention) beats level
    let rule_id = result.get("ruleId").and_then(|r| r.as_str()).unwrap_or("");
    let ss = rules
        .as_array()
        .and_then(|rs| rs.iter().find(|r| r.get("id").and_then(|i| i.as_str()) == Some(rule_id)))
        .and_then(|r| r.pointer("/properties/security-severity"))
        .and_then(|s| s.as_str().and_then(|s| s.parse::<f64>().ok()).or_else(|| s.as_f64()));
    if let Some(s) = ss {
        return Severity::from_cvss(s);
    }
    match result.get("level").and_then(|l| l.as_str()).unwrap_or("warning") {
        "error" => Severity::High,
        "warning" => Severity::Medium,
        "note" => Severity::Low,
        _ => Severity::Info,
    }
}

/// Returns (tool name, findings). `module` defaults to `import/<tool>`.
pub fn parse(sarif: &Value, module: Option<&str>) -> Vec<(String, Vec<Finding>)> {
    let mut out = vec![];
    for run in sarif.get("runs").and_then(|r| r.as_array()).into_iter().flatten() {
        let tool = run.pointer("/tool/driver/name").and_then(|n| n.as_str()).unwrap_or("sarif").to_ascii_lowercase();
        let module = module.map(str::to_string).unwrap_or_else(|| format!("import/{tool}"));
        let rules = run.pointer("/tool/driver/rules").cloned().unwrap_or(Value::Null);
        let mut fs = vec![];
        for r in run.get("results").and_then(|r| r.as_array()).into_iter().flatten() {
            let rule = r.get("ruleId").and_then(|x| x.as_str()).unwrap_or("unknown");
            let msg = r.pointer("/message/text").and_then(|x| x.as_str()).unwrap_or("");
            let loc = r.pointer("/locations/0/physicalLocation");
            let path = loc
                .and_then(|l| l.pointer("/artifactLocation/uri"))
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim_start_matches("file://")
                .to_string();
            let line = loc.and_then(|l| l.pointer("/region/startLine")).and_then(|x| x.as_u64()).map(|l| l as u32);
            let pfp = r
                .get("partialFingerprints")
                .and_then(|p| p.as_object())
                .and_then(|m| m.values().next())
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| format!("{}|{}", line.unwrap_or(0), sha256_hex(msg.as_bytes())));
            let fp = format!("{tool}|{rule}|{path}|{pfp}");
            let title = if path.is_empty() { rule.to_string() } else { format!("{rule} in {path}") };
            let mut f = Finding::new(&module, rule, level_to_severity(r, &rules), title, &fp)
                .with_message(msg)
                .with_data(json!({"tool": tool}))
                .with_evidence(Evidence::new("sarif", format!("{tool} reported {rule}")));
            if !path.is_empty() {
                f = f.at(path, line);
            }
            fs.push(f);
        }
        out.push((module, fs));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sarif() {
        let s = json!({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Opengrep", "rules": [{"id": "sql-injection", "properties": {"security-severity": "9.1"}}]}},
        "results": [
            {"ruleId": "sql-injection", "level": "error", "message": {"text": "tainted query"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/db.ts"}, "region": {"startLine": 12}}}]},
            {"ruleId": "weak-hash", "level": "note", "message": {"text": "md5"}}
        ]}]});
        let r = parse(&s, None);
        assert_eq!(r[0].0, "import/opengrep");
        let f = &r[0].1;
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[0].location.as_ref().unwrap().line, Some(12));
        assert_eq!(f[1].severity, Severity::Low);
        assert!(f[0].id.starts_with("op-"));
    }
}
