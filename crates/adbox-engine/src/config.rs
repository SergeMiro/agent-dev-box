use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProjectCfg {
    /// Branch the change is measured against (test integrity). Default: origin/main, main, master.
    pub base: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TestCfg {
    /// Overrides the detected test command, e.g. ["npm", "test"].
    pub command: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModulesCfg {
    #[serde(default = "all_modules")]
    pub enabled: Vec<String>,
}

fn all_modules() -> Vec<String> {
    vec!["supply-chain".into(), "secrets".into(), "verification".into()]
}

impl Default for ModulesCfg {
    fn default() -> Self {
        Self { enabled: all_modules() }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentCfg {
    /// Headless agent used by `adbox fix` when there is no deterministic plan.
    /// The task prompt is appended as the last argument. Example: ["claude", "-p"].
    pub command: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerCfg {
    #[serde(default = "yes")]
    pub require_pins: bool,
}

fn yes() -> bool {
    true
}

impl Default for RunnerCfg {
    fn default() -> Self {
        Self { require_pins: true }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub project: ProjectCfg,
    #[serde(default)]
    pub test: TestCfg,
    #[serde(default)]
    pub modules: ModulesCfg,
    #[serde(default)]
    pub agent: AgentCfg,
    #[serde(default)]
    pub runner: RunnerCfg,
    /// Per-module sections: `[supply-chain]`, `[secrets]`, `[verification]`.
    #[serde(flatten)]
    pub sections: BTreeMap<String, toml::Value>,
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let s = std::fs::read_to_string(path)?;
        toml::from_str(&s).map_err(|e| anyhow::anyhow!("parse {}: {e}", path.display()))
    }

    pub fn section(&self, module: &str) -> serde_json::Value {
        self.sections.get(module).and_then(|v| serde_json::to_value(v).ok()).unwrap_or(serde_json::Value::Null)
    }
}
