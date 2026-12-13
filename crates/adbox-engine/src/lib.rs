//! The engine ties the core services together. Interfaces (CLI, MCP, hooks) hold no logic:
//! they call commands from `registry`, which call the engine.

pub mod approvals;
pub mod budget;
pub mod config;
pub mod engine;
pub mod envs;
pub mod extmod;
pub mod fixloop;
pub mod gate;
pub mod hooks;
pub mod init;
pub mod ledger;
pub mod registry;

pub use engine::{agent_env, Engine};
