//! Migration safety (part of Runtime / Delivery): a schema change that breaks the version still
//! running during a rollout, locks a table, or loses data.
//!
//! Scope: migration files new or changed since the base (`[project] base`, else the first of
//! `origin/HEAD`, `origin/main`, `main`, `master` that exists), plus uncommitted ones. Already-applied
//! migrations are not re-judged, except that editing one is itself a finding.
//!
//! The parser is deliberately small: comments stripped, statements split on `;`, each statement
//! matched against a few patterns. Plain SQL, plus Alembic, Django and Rails operations.

use adbox_core::*;
use regex::Regex;
use serde_json::json;
use std::path::Path;
use std::sync::OnceLock;

pub const RULES: &[&str] = &[
    "migration/drop-table",
    "migration/drop-column",
    "migration/rename",
    "migration/type-change",
    "migration/not-null-without-default",
    "migration/set-not-null",
    "migration/index-locks-table",
    "migration/delete-all-rows",
    "migration/edited-after-apply",
];

/// Is `path` a migration file?
pub fn is_migration(path: &str, extra: &[String]) -> bool {
    if extra.iter().any(|p| path.starts_with(p.trim_end_matches("**").trim_end_matches('/'))) {
        return true;
    }
    let segs: Vec<&str> = path.split('/').collect();
    let dir = |n: &str| segs[..segs.len().saturating_sub(1)].contains(&n);
    let ext = path.rsplit('.').next().unwrap_or("");
    match ext {
        "sql" => dir("migrations") || dir("migrate") || dir("migration") || dir("schema_migrations"),
        "py" => (dir("versions") && dir("alembic")) || (dir("migrations") && !path.ends_with("__init__.py")),
        "rb" => path.contains("db/migrate/"),
        _ => false,
    }
}

fn strip_comments(s: &str) -> String {
    static BLOCK: OnceLock<Regex> = OnceLock::new();
    let s = BLOCK.get_or_init(|| Regex::new(r"(?s)/\*.*?\*/").unwrap()).replace_all(s, " ");
    s.lines()
        .map(|l| match l.find("--") {
            Some(i) => &l[..i],
            None => l,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

struct Pat {
    rule: &'static str,
    sev: Severity,
    re: Regex,
    unless: Option<Regex>,
    why: &'static str,
}

fn pats() -> &'static [Pat] {
    static P: OnceLock<Vec<Pat>> = OnceLock::new();
    P.get_or_init(|| {
        let p = |rule, sev, re: &str, unless: Option<&str>, why| Pat {
            rule,
            sev,
            re: Regex::new(re).unwrap(),
            unless: unless.map(|u| Regex::new(u).unwrap()),
            why,
        };
        vec![
            p(
                "migration/drop-table",
                Severity::High,
                r"(?is)\bdrop\s+table\b|op\.drop_table\(|migrations\.DeleteModel\(|\bdrop_table\s",
                None,
                "drops a table: the version still running during the rollout reads it, and the data is gone for good",
            ),
            p(
                "migration/drop-column",
                Severity::High,
                r"(?is)\bdrop\s+column\b|op\.drop_column\(|migrations\.RemoveField\(|\bremove_column\s",
                None,
                "drops a column the running version may still read or write",
            ),
            p(
                "migration/drop-column",
                Severity::High,
                r"(?is)\balter\s+table\s+\S+\s+drop\s+\w+",
                Some(r"(?is)\bdrop\s+(constraint|index|default|not|primary|foreign|column|table)\b"),
                "drops a column the running version may still read or write",
            ),
            p(
                "migration/rename",
                Severity::High,
                r"(?is)\brename\s+(column\s+)?\w+\s+to\b|\balter\s+table\s+\S+\s+rename\s+to\b|new_column_name\s*=|migrations\.Rename(Field|Model)\(|\brename_(column|table)\s",
                None,
                "renames a table or column: the running version still uses the old name, so it breaks until it is replaced",
            ),
            p(
                "migration/type-change",
                Severity::High,
                r"(?is)\balter\s+column\s+\w+\s+(set\s+data\s+)?type\b|\bmodify\s+(column\s+)?\w+\s+\w+|type_\s*=|migrations\.AlterField\(|\bchange_column\s",
                None,
                "changes a column's type: a rewrite that locks the table, and values the running version writes may no longer fit",
            ),
            p(
                "migration/not-null-without-default",
                Severity::High,
                r"(?is)\badd\s+(column\s+)?\w+\s+[^,;]*\bnot\s+null\b|op\.add_column\(.*nullable\s*=\s*False|\badd_column\s.*null:\s*false",
                Some(r"(?is)\bdefault\b|server_default|default:|\badd\s+constraint\b"),
                "adds a NOT NULL column without a default: it fails on a table with rows, and inserts from the running version fail",
            ),
            p(
                "migration/set-not-null",
                Severity::Medium,
                r"(?is)\balter\s+column\s+\w+\s+set\s+not\s+null\b|change_column_null\s",
                None,
                "SET NOT NULL scans the whole table under a lock and fails if any row is NULL; add a CHECK ... NOT VALID constraint, validate it, then set NOT NULL",
            ),
            p(
                "migration/index-locks-table",
                Severity::Medium,
                r"(?is)\bcreate\s+(unique\s+)?index\b",
                Some(r"(?is)\bconcurrently\b"),
                "CREATE INDEX without CONCURRENTLY blocks writes to the table while it builds (PostgreSQL); use CREATE INDEX CONCURRENTLY outside a transaction",
            ),
            p(
                "migration/delete-all-rows",
                Severity::High,
                r"(?is)^\s*(truncate\b|delete\s+from\s+\S+\s*$)",
                None,
                "deletes every row of a table",
            ),
        ]
    })
}

fn statements(text: &str) -> Vec<(u32, String)> {
    let clean = strip_comments(text);
    let mut out = vec![];
    let mut line = 1u32;
    for part in clean.split(';') {
        let lead = part.len() - part.trim_start().len();
        let start = line + part[..lead].matches('\n').count() as u32;
        let st = part.trim().to_string();
        if !st.is_empty() {
            out.push((start, st));
        }
        line += part.matches('\n').count() as u32;
    }
    out
}

fn finding(path: &str, line: u32, rule: &str, sev: Severity, why: &str, stmt: &str) -> Finding {
    let short: String = stmt.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(200).collect();
    Finding::new(
        crate::runtime::MODULE,
        rule,
        sev,
        format!("{} in {path}", rule.trim_start_matches("migration/")),
        &format!("{path}|{rule}|{}", &sha256_hex(short.as_bytes())[..16]),
    )
    .with_message(format!("{path}:{line}: `{short}` {why}."))
    .at(path.to_string(), Some(line))
    .with_data(json!({"statement": short, "kind": "migration"}))
}

/// Check one migration file's text.
pub fn check(path: &str, text: &str) -> Vec<Finding> {
    let mut out: Vec<Finding> = vec![];
    for (line, st) in statements(text) {
        for p in pats() {
            if p.re.is_match(&st) && !p.unless.as_ref().is_some_and(|u| u.is_match(&st)) {
                let f = finding(path, line, p.rule, p.sev, p.why, &st);
                if !out.iter().any(|o| o.id == f.id) {
                    out.push(f);
                }
            }
        }
    }
    out
}

fn git_ok(root: &Path, args: &[&str]) -> Option<String> {
    adbox_runner::git(root, args).ok().map(|s| s.trim().to_string())
}

/// The base to compare against: configured, else the default branch if one is found.
pub fn base(root: &Path, configured: Option<&str>) -> Option<String> {
    let cands: Vec<&str> = match configured {
        Some(b) => vec![b],
        None => vec!["origin/HEAD", "origin/main", "origin/master", "main", "master"],
    };
    cands
        .into_iter()
        .find(|b| git_ok(root, &["rev-parse", "--verify", "--quiet", &format!("{b}^{{commit}}")]).is_some())
        .map(str::to_string)
}

/// Migration findings for the project.
pub fn detect(root: &Path, configured_base: Option<&str>, extra: &[String], all: bool) -> Vec<Finding> {
    let base = base(root, configured_base);
    let files: Vec<String> = if all {
        git_ok(root, &["ls-files", "--cached", "--others", "--exclude-standard"])
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    } else {
        match &base {
            Some(b) => crate::task_contract::changed_since(root, b).unwrap_or_default(),
            None => {
                let mut v: Vec<String> = git_ok(root, &["diff", "--name-only", "HEAD"])
                    .unwrap_or_default()
                    .lines()
                    .map(str::to_string)
                    .collect();
                v.extend(
                    git_ok(root, &["ls-files", "--others", "--exclude-standard"])
                        .unwrap_or_default()
                        .lines()
                        .map(str::to_string),
                );
                v
            }
        }
    };
    let mut out = vec![];
    for f in files.iter().filter(|f| is_migration(f, extra)) {
        let Ok(text) = std::fs::read_to_string(root.join(f)) else { continue };
        if let Some(b) = &base {
            if let Some(old) = git_ok(root, &["show", &format!("{b}:{f}")]) {
                if old.trim() != text.trim() {
                    out.push(finding(
                        f,
                        1,
                        "migration/edited-after-apply",
                        Severity::High,
                        "changes a migration that is already on the base branch: environments that ran it keep the old \
                         version, so their schema now differs from a fresh install. Add a new migration instead",
                        &format!("edited since {b}"),
                    ));
                    continue;
                }
                if !all {
                    continue; // unchanged and already applied
                }
            }
        }
        out.extend(check(f, &text));
    }
    out
}

pub fn fix_prompt(f: &Finding) -> String {
    format!(
        "Migration finding {id} ({rule}): {msg}\n\nRewrite it as expand/contract so the running version and the new one both \
         work at every step: add the new column/table (nullable or with a default), deploy code that writes both, backfill in \
         batches, switch reads, and only in a later release drop the old one. Create indexes CONCURRENTLY. Never edit a \
         migration that is already applied: add a new one. If the destructive step is really wanted now, a human accepts it \
         with `adbox accept --id {id}` and a reason.",
        id = f.id,
        rule = f.rule,
        msg = f.message
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(sql: &str) -> Vec<String> {
        check("db/migrations/001.sql", sql).into_iter().map(|f| f.rule).collect()
    }

    #[test]
    fn which_files_are_migrations() {
        assert!(is_migration("db/migrations/001_init.sql", &[]));
        assert!(is_migration("supabase/migrations/2024_x.sql", &[]));
        assert!(is_migration("alembic/versions/abc.py", &[]));
        assert!(is_migration("app/migrations/0002_auto.py", &[]));
        assert!(is_migration("db/migrate/2024_add.rb", &[]));
        assert!(!is_migration("src/db.sql.ts", &[]));
        assert!(!is_migration("app/migrations/__init__.py", &[]));
        assert!(!is_migration("schema.sql", &[]));
        assert!(is_migration("sql/changes/7.sql", &["sql/changes/**".into()]));
    }

    #[test]
    fn unsafe_statements() {
        assert_eq!(rules("DROP TABLE users;"), ["migration/drop-table"]);
        assert_eq!(rules("ALTER TABLE users DROP COLUMN email;"), ["migration/drop-column"]);
        assert_eq!(rules("alter table users drop email"), ["migration/drop-column"]);
        assert_eq!(rules("ALTER TABLE users RENAME COLUMN email TO mail;"), ["migration/rename"]);
        assert_eq!(rules("ALTER TABLE users ALTER COLUMN age TYPE bigint;"), ["migration/type-change"]);
        assert_eq!(rules("ALTER TABLE users ADD COLUMN plan text NOT NULL;"), ["migration/not-null-without-default"]);
        assert_eq!(rules("ALTER TABLE users ALTER COLUMN plan SET NOT NULL;"), ["migration/set-not-null"]);
        assert_eq!(rules("CREATE INDEX i ON users(email);"), ["migration/index-locks-table"]);
        assert_eq!(rules("DELETE FROM sessions;"), ["migration/delete-all-rows"]);
        assert_eq!(rules("TRUNCATE audit;"), ["migration/delete-all-rows"]);
        assert_eq!(rules("op.drop_column('users', 'email')"), ["migration/drop-column"]);
    }

    #[test]
    fn safe_statements() {
        for ok in [
            "CREATE TABLE plans (id serial primary key);",
            "ALTER TABLE users ADD COLUMN plan text;",
            "ALTER TABLE users ADD COLUMN plan text NOT NULL DEFAULT 'free';",
            "CREATE INDEX CONCURRENTLY i ON users(email);",
            "ALTER TABLE users DROP CONSTRAINT users_email_key;",
            "DELETE FROM sessions WHERE expires < now();",
            "-- DROP TABLE users;\nSELECT 1;",
            "/* ALTER TABLE users DROP COLUMN x; */ SELECT 1;",
            "ALTER TABLE users ADD CONSTRAINT c CHECK (plan IS NOT NULL) NOT VALID;",
            "CREATE TABLE t (id int NOT NULL);",
        ] {
            assert_eq!(rules(ok), Vec::<String>::new(), "{ok}");
        }
    }

    #[test]
    fn line_numbers_point_at_the_statement() {
        let f = check("m.sql", "CREATE TABLE a (id int);\n\n-- note\nDROP TABLE b;\n");
        assert_eq!(f[0].location.as_ref().unwrap().line, Some(4));
    }
}
