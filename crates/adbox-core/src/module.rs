//! The module contract: a manifest and four verbs (detect, plan_fix, verify, prevent).

use crate::{Evidence, Finding};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Permissions {
    /// Paths the module may read (relative to the project root). Empty = project root, read-only.
    pub paths: Vec<String>,
    /// Hosts the module may contact.
    pub hosts: Vec<String>,
    /// External tools the module runs through the Runner.
    pub tools: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub id: String,
    pub version: String,
    pub summary: String,
    /// Capabilities this module provides ("sca", "secrets", "test-integrity").
    pub provides: Vec<String>,
    /// Capabilities it needs from others.
    pub requires: Vec<String>,
    pub permissions: Permissions,
    /// Rules (finding kinds) it emits.
    pub rules: Vec<String>,
}

/// How dangerous an action is. Decides whether the agent may do it alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskClass {
    /// Reversible, in the agent's work branch.
    Low,
    /// Leaves the machine but stays reviewable (push a branch, open a PR).
    Medium,
    /// Merge to pre-production/production, data migration, policy change, secret rotation.
    High,
}

/// One deterministic step of a fix plan. Interpreted by the Fix Loop, not by the module.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FixStep {
    /// Run a command (argv, no shell) in `cwd` relative to the project root.
    Run { argv: Vec<String>, cwd: String },
    /// Set a value inside a JSON file at a path of object keys.
    SetJson { file: String, path: Vec<String>, value: Value },
    /// Pin `name==version` in a requirements-style file.
    PinRequirement { file: String, name: String, version: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixPlan {
    pub finding_id: String,
    pub summary: String,
    pub risk: RiskClass,
    /// Files the fix is allowed to touch. Anything else fails the fix.
    pub files: Vec<String>,
    /// Deterministic steps; empty means an agent (or a human) must do the change.
    pub steps: Vec<FixStep>,
    /// Context handed to a coding agent when no deterministic steps exist (or `--agent`).
    pub agent_prompt: String,
    /// Steps only a human may do (rotate a secret, approve a major upgrade).
    pub human_steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Prevention {
    /// "rule" | "test" | "policy" | "hook"
    pub kind: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyOutcome {
    pub still_present: bool,
    pub evidence: Evidence,
}

#[derive(Debug, Clone, Default)]
pub struct ToolOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

/// The only way a module reaches external tools.
pub trait ToolRunner: Send + Sync {
    fn run(&self, tool: &str, args: &[String], cwd: &Path) -> anyhow::Result<ToolOutput>;
}

pub struct Ctx<'a> {
    pub root: &'a Path,
    pub runner: &'a dyn ToolRunner,
    /// The module's own config section (`[<module>]` in config.toml), or Null.
    pub config: Value,
    /// Where modules may keep raw tool output as evidence.
    pub evidence_dir: PathBuf,
}

impl Ctx<'_> {
    pub fn cfg_str(&self, key: &str) -> Option<String> {
        self.config.get(key).and_then(|v| v.as_str()).map(str::to_string)
    }
    pub fn cfg_bool(&self, key: &str, default: bool) -> bool {
        self.config.get(key).and_then(|v| v.as_bool()).unwrap_or(default)
    }
    pub fn cfg_i64(&self, key: &str, default: i64) -> i64 {
        self.config.get(key).and_then(|v| v.as_i64()).unwrap_or(default)
    }
}

pub trait Module: Send + Sync {
    fn manifest(&self) -> Manifest;

    /// Find problems.
    fn detect(&self, ctx: &Ctx) -> anyhow::Result<Vec<Finding>>;

    /// Plan a fix for one finding.
    fn plan_fix(&self, ctx: &Ctx, finding: &Finding) -> anyhow::Result<FixPlan>;

    /// Re-run the one check behind a finding. Default: detect again and look for the same id.
    fn verify(&self, ctx: &Ctx, finding: &Finding) -> anyhow::Result<VerifyOutcome> {
        let found = self.detect(ctx)?;
        let still_present = found.iter().any(|f| f.id == finding.id);
        let summary = if still_present {
            format!("{} re-ran detect: finding still present", self.manifest().id)
        } else {
            format!("{} re-ran detect: finding gone ({} other findings)", self.manifest().id, found.len())
        };
        Ok(VerifyOutcome { still_present, evidence: Evidence::new("verify", summary) })
    }

    /// `verify` is "detect again and look for the id", so one detect can serve many findings.
    /// Adapters with their own per-finding re-check return false.
    fn verify_by_detect(&self) -> bool {
        true
    }

    /// Propose a rule, test or policy so the problem does not come back.
    fn prevent(&self, ctx: &Ctx, finding: &Finding) -> anyhow::Result<Prevention>;
}
