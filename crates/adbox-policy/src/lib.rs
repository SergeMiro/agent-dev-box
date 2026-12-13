//! Policy: what blocks, what only watches, what needs a human.
//!
//! Rules are keyed by `module`, `module/rule`, or a prefix of a nested rule (`sast/dast`); the most specific key wins.

use adbox_core::{Finding, RiskClass, Severity};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Off,
    Shadow,
    Enforce,
    Ask,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Defaults {
    /// New rules start in shadow (principle 6).
    #[serde(default = "shadow")]
    pub mode: Mode,
    #[serde(default = "high")]
    pub min_severity: Severity,
}

fn shadow() -> Mode {
    Mode::Shadow
}
fn high() -> Severity {
    Severity::High
}

impl Default for Defaults {
    fn default() -> Self {
        Self { mode: Mode::Shadow, min_severity: Severity::High }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleCfg {
    pub mode: Option<Mode>,
    pub min_severity: Option<Severity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Approver {
    Agent,
    Human,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Budget {
    /// Fix attempts per finding before it goes to a human (exit 3).
    #[serde(default = "three")]
    pub max_fix_attempts: u32,
    /// Times the Stop hook may send the agent back before handing over to a human.
    #[serde(default = "five")]
    pub max_stop_blocks: u32,
    /// Per agent session (Agent Guard): tool calls of any kind. 0 = no limit.
    #[serde(default)]
    pub tool_calls: u32,
    /// Per agent session: file writes and edits. 0 = no limit.
    #[serde(default)]
    pub edits: u32,
    /// Per agent session: shell commands. 0 = no limit.
    #[serde(default)]
    pub commands: u32,
    /// Per agent session: minutes from its first tool call. 0 = no limit.
    #[serde(default)]
    pub minutes: u32,
}

impl Budget {
    pub fn session_limits(&self) -> bool {
        self.tool_calls + self.edits + self.commands + self.minutes > 0
    }
}

fn three() -> u32 {
    3
}
fn five() -> u32 {
    5
}

impl Default for Budget {
    fn default() -> Self {
        Self { max_fix_attempts: 3, max_stop_blocks: 5, tool_calls: 0, edits: 0, commands: 0, minutes: 0 }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(default)]
    pub rules: BTreeMap<String, RuleCfg>,
    /// Who may perform an action: `merge.production = "human"`.
    #[serde(default)]
    pub actions: BTreeMap<String, Approver>,
    #[serde(default)]
    pub budget: Budget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Rule is off or the finding is under the severity bar.
    Ignore,
    /// Reported as "would block".
    Shadow,
    Block,
    /// Needs a human decision (exit 3).
    Ask,
}

/// Actions that always need a human unless policy says otherwise.
pub const HUMAN_ACTIONS: &[&str] = &[
    "merge.preprod",
    "merge.production",
    "migration",
    "policy.change",
    "secret.rotate",
    "waiver",
    "deploy.production",
];

impl Policy {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let s = std::fs::read_to_string(path)?;
        toml::from_str(&s).with_context(|| format!("parse {}", path.display()))
    }

    pub fn rule_cfg(&self, module: &str, rule: &str) -> (Mode, Severity) {
        let mut mode = self.defaults.mode;
        let mut sev = self.defaults.min_severity;
        // `sast`, then `sast/dast`, then `sast/dast/exposed-file`: the most specific key wins
        let mut keys = vec![module.to_string()];
        let mut acc = module.to_string();
        for part in rule.split('/') {
            acc = format!("{acc}/{part}");
            keys.push(acc.clone());
        }
        for key in keys {
            if let Some(c) = self.rules.get(&key) {
                if let Some(m) = c.mode {
                    mode = m;
                }
                if let Some(s) = c.min_severity {
                    sev = s;
                }
            }
        }
        (mode, sev)
    }

    pub fn decide(&self, f: &Finding) -> Decision {
        let (mode, min) = self.rule_cfg(&f.module, &f.rule);
        if mode == Mode::Off || f.severity < min {
            return Decision::Ignore;
        }
        match mode {
            Mode::Off => Decision::Ignore,
            Mode::Shadow => Decision::Shadow,
            Mode::Enforce => Decision::Block,
            Mode::Ask => Decision::Ask,
        }
    }

    pub fn approver_for(&self, action: &str, risk: Option<RiskClass>) -> Approver {
        if let Some(a) = self.actions.get(action) {
            return *a;
        }
        if HUMAN_ACTIONS.contains(&action) || risk == Some(RiskClass::High) {
            Approver::Human
        } else {
            Approver::Agent
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Waiver {
    /// A finding id, or `module/rule` for a whole rule.
    pub id: String,
    pub reason: String,
    /// YYYY-MM-DD, inclusive.
    pub expires: String,
    #[serde(default)]
    pub by: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Waivers {
    #[serde(default, rename = "waiver")]
    pub waivers: Vec<Waiver>,
}

impl Waivers {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let s = std::fs::read_to_string(path)?;
        toml::from_str(&s).with_context(|| format!("parse {}", path.display()))
    }

    /// An active waiver needs a reason and an expiry date that has not passed.
    pub fn active_for<'a>(&'a self, f: &Finding, today: &str) -> Option<&'a Waiver> {
        let rule_key = format!("{}/{}", f.module, f.rule);
        self.waivers.iter().find(|w| {
            (w.id == f.id || w.id == rule_key)
                && !w.reason.trim().is_empty()
                && w.expires.len() == 10
                && w.expires.as_str() >= today
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(sev: Severity) -> Finding {
        Finding::new("supply-chain", "vulnerable-dependency", sev, "t", "x")
    }

    #[test]
    fn most_specific_rule_wins() {
        let p: Policy = toml::from_str(
            r#"
            [defaults]
            mode = "shadow"
            [rules.supply-chain]
            mode = "enforce"
            min_severity = "medium"
            [rules."supply-chain/vulnerable-dependency"]
            mode = "ask"
        "#,
        )
        .unwrap();
        assert_eq!(p.decide(&finding(Severity::High)), Decision::Ask);
        assert_eq!(p.decide(&finding(Severity::Low)), Decision::Ignore);
        let other = Finding::new("secrets", "aws", Severity::Critical, "t", "x");
        assert_eq!(p.decide(&other), Decision::Shadow, "unknown rules start in shadow");
    }

    #[test]
    fn human_actions() {
        let p = Policy::default();
        assert_eq!(p.approver_for("merge.production", None), Approver::Human);
        assert_eq!(p.approver_for("pr.create", None), Approver::Agent);
        assert_eq!(p.approver_for("pr.create", Some(RiskClass::High)), Approver::Human);
    }

    #[test]
    fn waivers_need_reason_and_unexpired_date() {
        let f = finding(Severity::High);
        let w: Waivers = toml::from_str(&format!(
            r#"
            [[waiver]]
            id = "{id}"
            reason = ""
            expires = "2099-01-01"
            [[waiver]]
            id = "{id}"
            reason = "dev-only tool"
            expires = "2020-01-01"
        "#,
            id = f.id
        ))
        .unwrap();
        assert!(w.active_for(&f, "2026-12-11").is_none());
        let w: Waivers = toml::from_str(
            r#"
            [[waiver]]
            id = "supply-chain/vulnerable-dependency"
            reason = "dev-only tool"
            expires = "2027-01-01"
        "#,
        )
        .unwrap();
        assert!(w.active_for(&f, "2026-12-11").is_some());
        assert!(w.active_for(&f, "2027-01-02").is_none());
    }
}
