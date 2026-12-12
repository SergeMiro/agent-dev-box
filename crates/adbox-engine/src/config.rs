use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProjectCfg {
    /// Branch the change is measured against (test integrity). Default: origin/main, main, master.
    pub base: Option<String>,
    /// Where findings and the journal live. Default `.adbox/state`. `adbox sandbox` needs it outside
    /// the project, where a sandboxed agent cannot write: e.g. "~/.local/state/adbox/{id}".
    pub state_dir: Option<String>,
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
    vec!["supply-chain".into(), "secrets".into(), "verification".into(), "task-contract".into(), "access".into()]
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

/// Rewrite only the `enabled = [...]` line of `[modules]`, keeping comments and everything else.
pub fn write_enabled(path: &std::path::Path, enabled: &[String]) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(path)?;
    let line = format!("enabled = [{}]", enabled.iter().map(|m| format!("\"{m}\"")).collect::<Vec<_>>().join(", "));
    let mut out = Vec::new();
    let (mut in_modules, mut done) = (false, false);
    for l in text.lines() {
        let t = l.trim_start();
        if t.starts_with('[') {
            if in_modules && !done {
                out.push(line.clone());
                done = true;
            }
            in_modules = t.starts_with("[modules]");
        }
        if in_modules && !done && t.starts_with("enabled") && t[7..].trim_start().starts_with('=') {
            out.push(line.clone());
            done = true;
            continue;
        }
        out.push(l.to_string());
    }
    if !done {
        if !in_modules {
            out.push(String::new());
            out.push("[modules]".into());
        }
        out.push(line);
    }
    let mut s = out.join("\n");
    s.push('\n');
    // the result must still parse, or nothing is written
    let _: Config = toml::from_str(&s)?;
    std::fs::write(path, s)?;
    Ok(())
}

#[cfg(test)]
mod write_tests {
    use super::*;

    #[test]
    fn rewrites_only_the_enabled_line() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("config.toml");
        std::fs::write(&p, "# head\n[modules]\nenabled = [\"a\", \"b\"]   # note\n\n[runner]\nrequire_pins = true\n")
            .unwrap();
        write_enabled(&p, &["b".into()]).unwrap();
        let s = std::fs::read_to_string(&p).unwrap();
        assert_eq!(s, "# head\n[modules]\nenabled = [\"b\"]\n\n[runner]\nrequire_pins = true\n");
        std::fs::write(&p, "[runner]\nrequire_pins = true\n").unwrap();
        write_enabled(&p, &[]).unwrap();
        let c: Config = toml::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert!(c.modules.enabled.is_empty());
    }
}
