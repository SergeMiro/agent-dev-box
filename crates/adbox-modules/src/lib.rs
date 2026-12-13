//! Built-in modules. Each implements the four verbs of `adbox_core::Module`.

pub mod access;
pub mod agent_config;
pub mod agent_guard;
pub mod ai_security;
pub mod code_health;
pub mod dast;
pub mod deep;
pub mod install;
pub mod malicious;
pub mod migrations;
pub mod otlp;
pub mod pkgcheck;
pub mod project;
pub mod project_memory;
pub mod runtime;
pub mod sarif;
pub mod sast;
pub mod secrets;
pub mod slo;
pub mod supply_chain;
pub mod task_contract;
pub mod verification;

use adbox_core::Module;

/// All built-in modules, in a fixed order.
pub fn builtin() -> Vec<Box<dyn Module>> {
    vec![
        Box::new(supply_chain::SupplyChain),
        Box::new(secrets::Secrets),
        Box::new(verification::Verification),
        Box::new(task_contract::TaskContract),
        Box::new(access::Access),
        Box::new(agent_guard::AgentGuard),
        Box::new(sast::Sast),
        Box::new(ai_security::AiSecurity),
        Box::new(runtime::Runtime),
        Box::new(code_health::CodeHealth),
        Box::new(project_memory::ProjectMemory),
    ]
}

/// Path relative to root, with forward slashes.
pub(crate) fn rel(root: &std::path::Path, p: &str) -> String {
    let path = std::path::Path::new(p);
    let r = path.strip_prefix(root).unwrap_or(path);
    let s = r.display().to_string();
    let s = s.trim_start_matches("./").to_string();
    if s.is_empty() {
        ".".into()
    } else {
        s
    }
}
