//! Check a package before it is installed: does it exist, how old is it, is it known malware.
//!
//! Answers the "slopsquatting" problem: models invent package names, attackers register them.

use anyhow::Result;
use serde::Serialize;
use serde_json::{json, Value};

/// Minimal HTTP surface, so tests can run without the network.
pub trait Fetch {
    /// GET returning parsed JSON, or None on 404.
    fn get(&self, url: &str) -> Result<Option<Value>>;
    fn post(&self, url: &str, body: &Value) -> Result<Value>;
}

pub struct Http;

const UA: &str = concat!("adbox/", env!("CARGO_PKG_VERSION"), " (+https://github.com/SergeMiro/agent-dev-box)");

impl Fetch for Http {
    fn get(&self, url: &str) -> Result<Option<Value>> {
        match ureq::get(url).set("User-Agent", UA).timeout(std::time::Duration::from_secs(15)).call() {
            Ok(r) => Ok(Some(r.into_json()?)),
            Err(ureq::Error::Status(404, _)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    fn post(&self, url: &str, body: &Value) -> Result<Value> {
        let r = ureq::post(url)
            .set("User-Agent", UA)
            .timeout(std::time::Duration::from_secs(15))
            .send_json(body.clone())?;
        Ok(r.into_json()?)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PackageVerdict {
    pub ecosystem: String,
    pub name: String,
    pub exists: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_days: Option<i64>,
    pub malicious: Vec<String>,
    /// "allow" | "block"
    pub decision: String,
    pub reasons: Vec<String>,
}

/// Registry lookup: Ok(None) = package does not exist; Ok(Some(created)) = exists.
fn registry_created(f: &dyn Fetch, ecosystem: &str, name: &str) -> Result<Option<Option<String>>> {
    Ok(match ecosystem {
        "npm" => {
            let url = format!("https://registry.npmjs.org/{}", name.replace('/', "%2f"));
            f.get(&url)?.map(|v| v.pointer("/time/created").and_then(|t| t.as_str()).map(str::to_string))
        }
        "PyPI" => f.get(&format!("https://pypi.org/pypi/{name}/json"))?.map(|v| {
            let mut times: Vec<String> = v
                .get("releases")
                .and_then(|r| r.as_object())
                .map(|m| {
                    m.values()
                        .filter_map(|files| files.as_array())
                        .flatten()
                        .filter_map(|file| file.get("upload_time_iso_8601").and_then(|t| t.as_str()))
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            times.sort();
            times.into_iter().next()
        }),
        "crates.io" => f
            .get(&format!("https://crates.io/api/v1/crates/{name}"))?
            .map(|v| v.pointer("/crate/created_at").and_then(|t| t.as_str()).map(str::to_string)),
        other => anyhow::bail!("unsupported ecosystem {other}"),
    })
}

pub fn check(f: &dyn Fetch, ecosystem: &str, name: &str, min_age_days: i64) -> Result<PackageVerdict> {
    let mut v = PackageVerdict {
        ecosystem: ecosystem.into(),
        name: name.into(),
        exists: false,
        created: None,
        age_days: None,
        malicious: vec![],
        decision: "allow".into(),
        reasons: vec![],
    };
    match registry_created(f, ecosystem, name)? {
        None => {
            v.reasons.push(format!(
                "{name} does not exist on the {ecosystem} registry (a hallucinated name is exactly what squatters register)"
            ));
        }
        Some(created) => {
            v.exists = true;
            if let Some(age) = created.as_deref().and_then(adbox_core::age_days) {
                v.age_days = Some(age);
                if age < min_age_days {
                    v.reasons.push(format!("{name} was first published {age} day(s) ago (minimum {min_age_days})"));
                }
            }
            v.created = created;
        }
    }
    let osv = f.post("https://api.osv.dev/v1/query", &json!({"package": {"name": name, "ecosystem": ecosystem}}))?;
    if let Some(vulns) = osv.get("vulns").and_then(|x| x.as_array()) {
        for vuln in vulns {
            if let Some(id) = vuln.get("id").and_then(|i| i.as_str()) {
                if id.starts_with("MAL-") {
                    v.malicious.push(id.to_string());
                }
            }
        }
    }
    if !v.malicious.is_empty() {
        v.reasons.push(format!("{name} is flagged as malicious by OSV: {}", v.malicious.join(", ")));
    }
    if !v.reasons.is_empty() {
        v.decision = "block".into();
    }
    Ok(v)
}

#[cfg(test)]
pub mod fake {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    pub struct FakeFetch {
        pub get: HashMap<String, Value>,
        pub osv: HashMap<String, Value>,
    }
    impl Fetch for FakeFetch {
        fn get(&self, url: &str) -> Result<Option<Value>> {
            Ok(self.get.get(url).cloned())
        }
        fn post(&self, _url: &str, body: &Value) -> Result<Value> {
            let n = body.pointer("/package/name").and_then(|v| v.as_str()).unwrap_or("");
            Ok(self.osv.get(n).cloned().unwrap_or(json!({})))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeFetch;
    use super::*;

    #[test]
    fn verdicts() {
        let mut f = FakeFetch::default();
        f.get.insert(
            "https://registry.npmjs.org/lodash".into(),
            json!({"time": {"created": "2012-04-23T16:37:11.912Z"}}),
        );
        let fresh = adbox_core::days_ago(2);
        f.get.insert("https://registry.npmjs.org/fresh-pkg".into(), json!({"time": {"created": fresh}}));
        f.get.insert("https://registry.npmjs.org/evil".into(), json!({"time": {"created": "2015-01-01T00:00:00Z"}}));
        f.osv.insert("evil".into(), json!({"vulns": [{"id": "MAL-2025-1"}]}));

        assert_eq!(check(&f, "npm", "lodash", 7).unwrap().decision, "allow");
        let v = check(&f, "npm", "react-utils-pro-helper", 7).unwrap();
        assert_eq!((v.exists, v.decision.as_str()), (false, "block"));
        let v = check(&f, "npm", "fresh-pkg", 7).unwrap();
        assert_eq!((v.age_days, v.decision.as_str()), (Some(2), "block"));
        let v = check(&f, "npm", "evil", 7).unwrap();
        assert_eq!(v.malicious, vec!["MAL-2025-1"]);
        assert_eq!(v.decision, "block");
    }
}
