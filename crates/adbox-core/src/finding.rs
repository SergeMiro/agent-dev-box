use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "info" | "note" | "none" => Self::Info,
            "low" => Self::Low,
            "medium" | "moderate" | "warning" => Self::Medium,
            "high" | "error" => Self::High,
            "critical" => Self::Critical,
            _ => return None,
        })
    }

    /// CVSS base score to severity (CVSS v3 bands).
    pub fn from_cvss(score: f64) -> Self {
        if score >= 9.0 {
            Self::Critical
        } else if score >= 7.0 {
            Self::High
        } else if score >= 4.0 {
            Self::Medium
        } else if score > 0.0 {
            Self::Low
        } else {
            Self::Info
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Open,
    Fixed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

/// A piece of proof. `raw` points to a file under `.adbox/state/evidence/` when raw tool output is kept.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub kind: String,
    pub summary: String,
    pub at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
}

impl Evidence {
    pub fn new(kind: impl Into<String>, summary: impl Into<String>) -> Self {
        Self { kind: kind.into(), summary: summary.into(), at: crate::now(), raw: None }
    }
}

/// The single finding model every module produces.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable id derived from content: module, rule and fingerprint. Never from position in a list.
    pub id: String,
    pub module: String,
    pub rule: String,
    pub severity: Severity,
    pub title: String,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<Location>,
    pub status: Status,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    /// Module-specific structured data (package, versions, rule details).
    #[serde(default)]
    pub data: Value,
    /// Command that re-checks this one finding.
    pub verify: String,
    pub first_seen: String,
    pub last_seen: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<String>,
}

impl Finding {
    pub fn new(module: &str, rule: &str, severity: Severity, title: impl Into<String>, fingerprint: &str) -> Self {
        let id = stable_id(module, rule, fingerprint);
        let now = crate::now();
        Self {
            verify: format!("adbox verify --id {id}"),
            id,
            module: module.to_string(),
            rule: rule.to_string(),
            severity,
            title: title.into(),
            message: String::new(),
            location: None,
            status: Status::Open,
            evidence: Vec::new(),
            data: Value::Null,
            first_seen: now.clone(),
            last_seen: now,
            closed_at: None,
        }
    }

    pub fn with_message(mut self, m: impl Into<String>) -> Self {
        self.message = m.into();
        self
    }

    pub fn at(mut self, path: impl Into<String>, line: Option<u32>) -> Self {
        self.location = Some(Location { path: path.into(), line });
        self
    }

    pub fn with_data(mut self, data: Value) -> Self {
        self.data = data;
        self
    }

    pub fn with_evidence(mut self, e: Evidence) -> Self {
        self.evidence.push(e);
        self
    }

    pub fn is_open(&self) -> bool {
        self.status == Status::Open
    }
}

/// `<prefix>-<12 hex>`, where prefix is the module's initials ("supply-chain" -> "sc").
pub fn stable_id(module: &str, rule: &str, fingerprint: &str) -> String {
    let digest = crate::sha256_hex(format!("{module}\0{rule}\0{fingerprint}").as_bytes());
    format!("{}-{}", module_prefix(module), &digest[..12])
}

pub fn module_prefix(module: &str) -> String {
    let base = module.rsplit('/').next().unwrap_or(module);
    let parts: Vec<&str> = base.split(['-', '_']).filter(|p| !p.is_empty()).collect();
    let p: String = if parts.len() > 1 {
        parts.iter().filter_map(|p| p.chars().next()).take(3).collect()
    } else {
        base.chars().filter(|c| c.is_ascii_alphanumeric()).take(2).collect()
    };
    if p.is_empty() {
        "f".into()
    } else {
        p.to_ascii_lowercase()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_is_stable_and_content_derived() {
        let a = Finding::new("supply-chain", "vulnerable-dependency", Severity::High, "x", "npm|lodash|4.17.20");
        let b =
            Finding::new("supply-chain", "vulnerable-dependency", Severity::Low, "other title", "npm|lodash|4.17.20");
        let c = Finding::new("supply-chain", "vulnerable-dependency", Severity::High, "x", "npm|lodash|4.17.21");
        assert_eq!(a.id, b.id, "title and severity do not change identity");
        assert_ne!(a.id, c.id);
        assert!(a.id.starts_with("sc-"));
        assert_eq!(a.id.len(), 3 + 12);
        assert_eq!(a.verify, format!("adbox verify --id {}", a.id));
    }

    #[test]
    fn prefixes() {
        assert_eq!(module_prefix("supply-chain"), "sc");
        assert_eq!(module_prefix("secrets"), "se");
        assert_eq!(module_prefix("verification"), "ve");
        assert_eq!(module_prefix("import/opengrep"), "op");
    }

    #[test]
    fn severity_parsing() {
        assert_eq!(Severity::parse("MODERATE"), Some(Severity::Medium));
        assert_eq!(Severity::from_cvss(9.8), Severity::Critical);
        assert_eq!(Severity::from_cvss(7.5), Severity::High);
        assert!(Severity::Critical > Severity::High);
    }
}
