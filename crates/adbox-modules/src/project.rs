//! Project Model: what stack a repository uses, where its manifests are, how to run its tests.

use serde::Serialize;
use serde_json::Value;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct ProjectModel {
    pub stacks: Vec<String>,
    pub manifests: Vec<String>,
    pub test_command: Option<Vec<String>>,
    pub git: bool,
}

const NPM_PLACEHOLDER: &str = "no test specified";

pub fn detect(root: &Path) -> ProjectModel {
    let mut stacks = vec![];
    let mut manifests = vec![];
    let has = |f: &str| root.join(f).exists();
    let mut test_command = None;

    if has("package.json") {
        stacks.push("node".to_string());
        manifests.push("package.json".into());
        for l in ["package-lock.json", "pnpm-lock.yaml", "yarn.lock"] {
            if has(l) {
                manifests.push(l.into());
            }
        }
        let pkg: Value = std::fs::read_to_string(root.join("package.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(Value::Null);
        if let Some(t) = pkg.pointer("/scripts/test").and_then(|v| v.as_str()) {
            if !t.contains(NPM_PLACEHOLDER) {
                test_command = Some(vec!["npm".into(), "test".into(), "--silent".into()]);
            }
        }
    }
    if has("Cargo.toml") {
        stacks.push("rust".into());
        manifests.push("Cargo.toml".into());
        if has("Cargo.lock") {
            manifests.push("Cargo.lock".into());
        }
        test_command.get_or_insert_with(|| vec!["cargo".into(), "test".into(), "--quiet".into()]);
    }
    let py = ["requirements.txt", "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile.lock"];
    if py.iter().any(|f| has(f)) {
        stacks.push("python".into());
        manifests.extend(py.iter().filter(|f| has(f)).map(|s| s.to_string()));
        test_command.get_or_insert_with(|| {
            let pytest = std::process::Command::new("python3")
                .args(["-c", "import pytest"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if pytest {
                vec!["python3".into(), "-m".into(), "pytest".into(), "-q".into()]
            } else {
                vec!["python3".into(), "-m".into(), "unittest".into(), "discover".into(), "-q".into()]
            }
        });
    }
    ProjectModel { stacks, manifests, test_command, git: root.join(".git").exists() }
}
