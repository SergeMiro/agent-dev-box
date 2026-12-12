//! `adbox` command line. stdout carries JSON only; logs go to stderr; an unknown flag is an error.
//! Exit codes: 0 clean, 1 open findings, 2 run error, 3 a human must decide.

use adbox_engine::registry::{commands, dispatch, Kind, Via};
use adbox_engine::{hooks, Engine};
use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{json, Map, Value};
use std::io::Read;
use std::path::PathBuf;

mod sandbox;

fn cli() -> Command {
    let mut app = Command::new("adbox")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Agent Dev Box: checks an AI agent's work independently of the agent")
        .after_help("Exit codes: 0 clean, 1 open findings, 2 run error, 3 a human must decide.")
        .subcommand_required(true)
        .arg(Arg::new("root").long("root").global(true).value_name("DIR").help("project directory (default: current)"));
    for spec in commands() {
        let mut sub = Command::new(spec.name.replace('_', "-")).about(spec.summary);
        for a in &spec.args {
            let mut arg = Arg::new(a.name).long(a.name.replace('_', "-")).help(a.help);
            arg = match a.kind {
                Kind::Bool => arg.action(ArgAction::SetTrue),
                Kind::List => arg.action(ArgAction::Append),
                Kind::Int => arg.value_parser(clap::value_parser!(i64)).required(a.required),
                Kind::Str | Kind::Json => arg.required(a.required),
            };
            sub = sub.arg(arg);
        }
        app = app.subcommand(sub);
    }
    app.subcommand(
        Command::new("hook")
            .about("Agent hook entry points (read the hook JSON on stdin)")
            .subcommand_required(true)
            .subcommand(Command::new("pre-tool-use").about("guard package installs, .adbox/ and human-only commands"))
            .subcommand(Command::new("stop").about("re-run fast checks and the gate before the agent may stop")),
    )
    .subcommand(Command::new("mcp").about("MCP server on stdio"))
    .subcommand(
        Command::new("sandbox")
            .about("Run a coding agent confined (Landlock, seccomp, egress proxy, secret broker); adbox stays outside")
            .arg(
                Arg::new("command")
                    .num_args(1..)
                    .trailing_var_arg(true)
                    .allow_hyphen_values(true)
                    .required(true)
                    .help("agent command after --, e.g. -- claude"),
            ),
    )
    .subcommand(Command::new("sandbox-probe").hide(true).about("escape probes, run inside the sandbox by agent-guard"))
    .subcommand(
        Command::new("serve").about("Web panel and HTTP API on 127.0.0.1 (prints the URL with a one-time token)").arg(
            Arg::new("port")
                .long("port")
                .value_parser(clap::value_parser!(u16))
                .default_value("7878")
                .help("port on 127.0.0.1 (0 = any free port)"),
        ),
    )
}

fn args_of(m: &ArgMatches, name: &str) -> Result<Map<String, Value>, String> {
    let spec = commands().into_iter().find(|c| c.name == name).unwrap();
    let mut out = Map::new();
    for a in &spec.args {
        match a.kind {
            Kind::Bool => {
                if m.get_flag(a.name) {
                    out.insert(a.name.into(), json!(true));
                }
            }
            Kind::Str => {
                if let Some(v) = m.get_one::<String>(a.name) {
                    out.insert(a.name.into(), json!(v));
                }
            }
            Kind::Int => {
                if let Some(v) = m.get_one::<i64>(a.name) {
                    out.insert(a.name.into(), json!(v));
                }
            }
            Kind::Json => {
                if let Some(v) = m.get_one::<String>(a.name) {
                    let parsed: Value =
                        serde_json::from_str(v).map_err(|e| format!("--{}: invalid JSON: {e}", a.name))?;
                    out.insert(a.name.into(), parsed);
                }
            }
            Kind::List => {
                if let Some(vs) = m.get_many::<String>(a.name) {
                    out.insert(a.name.into(), json!(vs.cloned().collect::<Vec<_>>()));
                }
            }
        }
    }
    Ok(out)
}

fn print(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn hook(kind: &str, default_root: PathBuf) -> i32 {
    let mut buf = String::new();
    let _ = std::io::stdin().read_to_string(&mut buf);
    let input: Value = serde_json::from_str(&buf).unwrap_or(Value::Null);
    if adbox_engine::registry::remote().is_some() {
        return sandbox::hook_remote(kind, &input);
    }
    let start = input.get("cwd").and_then(|c| c.as_str()).map(PathBuf::from).unwrap_or(default_root);
    let Some(root) = Engine::find_root(&start) else { return 0 };
    let e = match Engine::open(&root) {
        Ok(e) => e,
        Err(err) => {
            eprintln!("adbox hook: {err:#}");
            return 0;
        }
    };
    let out = match kind {
        "pre-tool-use" => hooks::pre_tool_use(&e, &input, &adbox_modules::pkgcheck::Http),
        _ => hooks::stop(&e, &input),
    };
    if !out.is_null() {
        println!("{}", serde_json::to_string(&out).unwrap_or_default());
    }
    0
}

fn main() {
    let m = cli().get_matches();
    let root = m
        .get_one::<String>("root")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let code = match m.subcommand() {
        Some(("hook", sub)) => hook(sub.subcommand_name().unwrap_or("stop"), root),
        Some(("mcp", _)) => match adbox_mcp::serve(&Engine::find_root(&root).unwrap_or(root)) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("adbox mcp: {e:#}");
                2
            }
        },
        Some(("sandbox", sub)) => {
            let argv: Vec<String> = sub.get_many::<String>("command").into_iter().flatten().cloned().collect();
            match sandbox::run(&root, &argv) {
                Ok(c) => c,
                Err(e) => {
                    print(&json!({"ok": false, "error": format!("{e:#}")}));
                    2
                }
            }
        }
        Some(("sandbox-probe", _)) => {
            print(&adbox_sandbox::probe::run_inside());
            0
        }
        Some(("serve", sub)) => match adbox_web::serve(&root, *sub.get_one::<u16>("port").unwrap_or(&7878)) {
            Ok(()) => 0,
            Err(e) => {
                print(&json!({"ok": false, "error": format!("{e:#}")}));
                2
            }
        },
        Some((name, sub)) => {
            let name = name.replace('-', "_");
            match args_of(sub, &name) {
                Ok(args) => {
                    let o = dispatch(&name, &root, &args, Via::Cli);
                    print(&o.json);
                    o.exit
                }
                Err(e) => {
                    print(&json!({"ok": false, "error": e}));
                    2
                }
            }
        }
        None => 2,
    };
    std::process::exit(code);
}
