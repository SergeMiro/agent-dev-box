//! Recognise package-install commands an agent is about to run.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallTarget {
    /// OSV ecosystem name: "npm", "PyPI", "crates.io".
    pub ecosystem: &'static str,
    pub name: String,
}

fn strip_quotes(s: &str) -> &str {
    s.trim_matches(|c| c == '"' || c == '\'')
}

fn npm_name(spec: &str) -> Option<String> {
    let spec = strip_quotes(spec);
    if spec.is_empty()
        || spec.starts_with('.')
        || spec.starts_with('/')
        || spec.contains("://")
        || spec.starts_with("git+")
        || spec.starts_with("github:")
        || spec.starts_with("file:")
        || spec.starts_with("npm:")
        || spec.ends_with(".tgz")
    {
        return None;
    }
    let name = if let Some(rest) = spec.strip_prefix('@') {
        let at = rest.find('@').map(|i| i + 1).unwrap_or(spec.len());
        &spec[..at]
    } else {
        spec.split('@').next().unwrap_or(spec)
    };
    (!name.is_empty()).then(|| name.to_string())
}

fn pip_name(spec: &str) -> Option<String> {
    let spec = strip_quotes(spec);
    if spec.is_empty()
        || spec.starts_with('.')
        || spec.starts_with('/')
        || spec.contains("://")
        || spec.ends_with(".whl")
    {
        return None;
    }
    let end = spec.find(|c: char| "=<>!~[;@ ".contains(c)).unwrap_or(spec.len());
    let n = &spec[..end];
    (!n.is_empty()).then(|| n.to_string())
}

fn cargo_name(spec: &str) -> Option<String> {
    let spec = strip_quotes(spec);
    let n = spec.split('@').next().unwrap_or(spec);
    (!n.is_empty() && !n.contains('/')).then(|| n.to_string())
}

/// Parse a shell command line into the packages it would install.
pub fn parse(command: &str) -> Vec<InstallTarget> {
    let mut out = vec![];
    for seg in command.split(['\n', ';', '|', '&']) {
        let toks: Vec<&str> = seg.split_whitespace().collect();
        let mut i = 0;
        // skip env assignments and sudo
        while i < toks.len() && (toks[i].contains('=') || toks[i] == "sudo") {
            i += 1;
        }
        let t = &toks[i.min(toks.len())..];
        if t.is_empty() {
            continue;
        }
        let (eco, args): (&'static str, &[&str]) = match t {
            [pm, sub, rest @ ..]
                if ["npm", "pnpm", "yarn", "bun"].contains(pm)
                    && ["install", "i", "add", "in", "isntall"].contains(sub) =>
            {
                ("npm", rest)
            }
            [pip, "install", rest @ ..] if pip.starts_with("pip") => ("PyPI", rest),
            [py, "-m", "pip", "install", rest @ ..] if py.starts_with("python") => ("PyPI", rest),
            ["uv", "pip", "install", rest @ ..] | ["uv", "add", rest @ ..] | ["poetry", "add", rest @ ..] => {
                ("PyPI", rest)
            }
            ["cargo", "add", rest @ ..] => ("crates.io", rest),
            _ => continue,
        };
        let mut skip_next = false;
        for a in args {
            if skip_next {
                skip_next = false;
                continue;
            }
            if a.starts_with('-') {
                // flags that take a value
                if [
                    "-r",
                    "--requirement",
                    "-c",
                    "--constraint",
                    "-e",
                    "--editable",
                    "--registry",
                    "--index-url",
                    "-i",
                    "--features",
                    "-F",
                    "--rename",
                    "--path",
                    "--git",
                    "--branch",
                    "--tag",
                    "--rev",
                    "--package",
                    "-p",
                    "--prefix",
                    "--target",
                ]
                .contains(a)
                {
                    skip_next = true;
                }
                continue;
            }
            let name = match eco {
                "npm" => npm_name(a),
                "PyPI" => pip_name(a),
                _ => cargo_name(a),
            };
            if let Some(name) = name {
                out.push(InstallTarget { ecosystem: eco, name });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(c: &str) -> Vec<(String, String)> {
        parse(c).into_iter().map(|t| (t.ecosystem.to_string(), t.name)).collect()
    }

    #[test]
    fn parses_installs() {
        assert_eq!(
            names("npm install lodash@4.17.21 -D @types/node"),
            vec![("npm".into(), "lodash".into()), ("npm".into(), "@types/node".into())]
        );
        assert_eq!(names("cd web && pnpm add react"), vec![("npm".into(), "react".into())]);
        assert_eq!(names("npm install"), vec![]);
        assert_eq!(names("npm ci"), vec![]);
        assert_eq!(
            names("pip install -r req.txt requests==2.32.0 'flask[async]>=3'"),
            vec![("PyPI".into(), "requests".into()), ("PyPI".into(), "flask".into())]
        );
        assert_eq!(names("python3 -m pip install --user numpy"), vec![("PyPI".into(), "numpy".into())]);
        assert_eq!(names("cargo add serde@1 --features derive"), vec![("crates.io".into(), "serde".into())]);
        assert_eq!(names("npm install ./local.tgz git+https://x/y"), vec![]);
        assert_eq!(names("echo npm install x"), vec![]);
    }
}
